import { describe, it, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import { createApp, resetRateLimitStore } from '../../src/app.js';
import { logger, metricsCollector } from '../../src/common/observability/logger.js';
import { signJwt } from '../../src/common/utils/jwt.js';
import { prisma } from '../../src/lib/prisma.js';
import { UserRole } from '@prisma/client';

describe('Integration — Observabilité, En-têtes HTTP, Gestion d’erreurs & Sécurité Middleware', () => {
  let server: http.Server;
  let baseUrl: string;

  before(async () => {
    server = http.createServer(createApp());
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  beforeEach(() => {
    resetRateLimitStore();
    metricsCollector.reset();
    logger.clearBuffers();
  });

  after(async () => {
    await new Promise<void>(resolve => server.close(() => resolve()));
    await prisma.$disconnect();
  });

  it('génère X-Request-ID + X-Response-Time et propage un X-Request-ID entrant valide', async () => {
    const res1 = await fetch(`${baseUrl}/health/live`);
    assert.equal(res1.status, 200);
    assert.ok(res1.headers.get('x-request-id'));
    assert.match(res1.headers.get('x-response-time') || '', /^\d+\.\d+ms$/);

    const customId = 'req-trace-gfasc-001';
    const res2 = await fetch(`${baseUrl}/health/live`, {
      headers: { 'X-Request-ID': customId }
    });
    assert.equal(res2.status, 200);
    assert.equal(res2.headers.get('x-request-id'), customId);
    const body2 = (await res2.json()) as any;
    assert.equal(body2.requestId, customId);
  });

  it('expose les sondes /health/live, /health et /health/ready avec statut PostgreSQL & stockage', async () => {
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    const h = (await healthRes.json()) as any;
    assert.equal(h.status, 'UP');
    assert.equal(h.dbStatus, 'CONNECTED');
    assert.equal(typeof h.dbLatencyMs, 'number');
    assert.equal(h.storageWritable, true);

    const readyRes = await fetch(`${baseUrl}/health/ready`);
    assert.equal(readyRes.status, 200);
    const r = (await readyRes.json()) as any;
    assert.equal(r.status, 'READY');
  });

  it('retourne 404 ROUTE_NOT_FOUND en JSON traçable pour toute route inexistante', async () => {
    const res = await fetch(`${baseUrl}/api/v1/unknown-endpoint-check`);
    assert.equal(res.status, 404);
    const body = (await res.json()) as any;
    assert.equal(body.success, false);
    assert.equal(body.code, 'ROUTE_NOT_FOUND');
    assert.ok(body.requestId);
  });

  it('retourne 400 INVALID_JSON sur un corps JSON mal formé', async () => {
    const res = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"email": "broken"'
    });
    assert.equal(res.status, 400);
    const body = (await res.json()) as any;
    assert.equal(body.success, false);
    assert.equal(body.code, 'INVALID_JSON');
    assert.ok(body.requestId);
  });

  it('retourne 422 VALIDATION_ERROR détaillé quand le schéma Zod échoue', async () => {
    const res = await fetch(`${baseUrl}/api/v1/auth/candidate/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'invalid-email', password: '123' })
    });
    assert.equal(res.status, 422);
    const body = (await res.json()) as any;
    assert.equal(body.success, false);
    assert.equal(body.code, 'VALIDATION_ERROR');
    assert.ok(Array.isArray(body.details) && body.details.length >= 1);
    assert.ok(body.requestId);
  });

  it('applique les en-têtes Helmet/Zero-Trust et rejette les accès sans jeton (401) ou sans rôle (403)', async () => {
    const unauth = await fetch(`${baseUrl}/api/v1/admin/observability`);
    assert.equal(unauth.status, 401);
    assert.equal(unauth.headers.get('x-frame-options'), 'DENY');
    assert.equal(unauth.headers.get('x-content-type-options'), 'nosniff');
    assert.match(unauth.headers.get('cache-control') || '', /no-store/i);
    assert.match(unauth.headers.get('x-robots-tag') || '', /noindex/i);

    const candJwt = signJwt({
      userId: 'cand-id',
      email: 'cand@test.local',
      role: UserRole.CANDIDATE,
      scope: 'STANDARD'
    });
    const wrongRole = await fetch(`${baseUrl}/api/v1/bank/analytics`, {
      headers: { Authorization: `Bearer ${candJwt}` }
    });
    assert.equal(wrongRole.status, 403);
  });

  it('collecte les métriques et masque les secrets dans les journaux lors d’une requête authentifiée', async () => {
    const prevLevel = process.env.LOG_LEVEL;
    process.env.LOG_LEVEL = 'debug';
    try {
      await fetch(`${baseUrl}/health/live`);
      await fetch(`${baseUrl}/api/v1/auth/admin/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Forwarded-For': '192.0.2.55'
        },
        body: JSON.stringify({
          email: 'admin@gfasc.ca',
          password: 'WrongPasswordForLogTest!',
          accessKey: 'WRONG-VAULT-KEY-000'
        })
      });

      const snap = metricsCollector.getSnapshot();
      assert.ok(snap.totalRequests >= 2);
      assert.ok(snap.statusClasses['2xx'] >= 1);
      assert.ok(snap.statusClasses['4xx'] >= 1);

      const serializedLogs = JSON.stringify(logger.getRecentLogs(20));
      assert.equal(serializedLogs.includes('WrongPasswordForLogTest!'), false);
      assert.equal(serializedLogs.includes('WRONG-VAULT-KEY-000'), false);
    } finally {
      process.env.LOG_LEVEL = prevLevel || 'silent';
    }
  });

  it('applique la limitation de débit (429 TOO_MANY_REQUESTS) après dépassement du quota', async () => {
    const ip = '192.0.2.99';
    let lastStatus = 0;
    for (let i = 0; i < 21; i++) {
      const res = await fetch(`${baseUrl}/api/v1/auth/admin/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': ip },
        body: JSON.stringify({ email: 'notfound@gfasc.ca', password: 'x', accessKey: '12345678' })
      });
      lastStatus = res.status;
    }
    assert.equal(lastStatus, 429);
  });
});
