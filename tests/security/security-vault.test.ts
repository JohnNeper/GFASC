import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { AddressInfo } from 'node:net';
import { createApp, resetRateLimitStore } from '../../src/app.js';
import { prisma } from '../../src/lib/prisma.js';
import { config } from '../../src/config/env.js';
import { signJwt } from '../../src/common/utils/jwt.js';
import { hashPassword } from '../../src/common/utils/password.js';

function hasPasswordKeyDeep(value: unknown): boolean {
  if (!value || typeof value !== 'object') return false;
  if (Array.isArray(value)) return value.some(hasPasswordKeyDeep);
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (k === 'password') return true;
    if (hasPasswordKeyDeep(v)) return true;
  }
  return false;
}

async function reqJson(url: string, options: RequestInit = {}) {
  const res = await fetch(url, options);
  const text = await res.text();
  let json: any = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = { raw: text };
  }
  return { status: res.status, ok: res.ok, headers: res.headers, json };
}

describe('Security E2E — Zero-Trust Admin Vault, 3FA, Brute-Force Lockout & Anti-Leak', () => {
  const tag = `${Date.now()}_${crypto.randomInt(1000, 9999)}`;
  const testStart = new Date();
  const candEmail = `sdlc_sec_cand_${tag}@gfasc-sdlc.local`;
  let server: http.Server;
  let apiBase = '';
  let testUserId: string | null = null;
  let testProfileId: string | null = null;
  let testDocId: string | null = null;
  let testFileDiskPath: string | null = null;

  before(async () => {
    resetRateLimitStore();
    server = http.createServer(createApp());
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server.address() as AddressInfo;
    apiBase = `http://127.0.0.1:${addr.port}/api/v1`;
    await prisma.$queryRaw`SELECT 1`;
  });

  after(async () => {
    await new Promise<void>(resolve => server.close(() => resolve()));

    try {
      if (testDocId) await prisma.candidateDocument.deleteMany({ where: { id: testDocId } });
      if (testProfileId) await prisma.candidateProfile.deleteMany({ where: { id: testProfileId } });
      if (testUserId) await prisma.user.deleteMany({ where: { id: testUserId } });
      await prisma.auditLog.deleteMany({
        where: {
          timestamp: { gte: testStart },
          OR: [
            { entity: 'AdminVault' },
            { action: { in: ['ADMIN_DOCUMENT_INSPECTED', 'ADMIN_DB_EXPORT', 'ADMIN_LOGOUT'] } }
          ]
        }
      });
    } finally {
      if (testFileDiskPath) {
        try {
          await fs.unlink(testFileDiskPath);
        } catch {}
      }
      await prisma.$disconnect();
    }
  });

  it('applique la sécurité Zero-Trust 3FA, le verrouillage brute-force, l’audit d’observabilité et l’absence de fuite de mots de passe', async () => {
    const adminUser = await prisma.user.findUnique({
      where: { email: config.adminEmail.toLowerCase().trim() }
    });
    assert.ok(adminUser, 'ADMIN_EMAIL doit exister en base PostgreSQL');
    assert.ok(config.adminAccessKey, 'ADMIN_ACCESS_KEY doit être configuré');

    const candUser = await prisma.user.create({
      data: {
        email: candEmail,
        password: await hashPassword('VaultSecCand123!'),
        fullName: 'Sec Vault Test',
        role: 'CANDIDATE'
      }
    });
    testUserId = candUser.id;

    const candProfile = await prisma.candidateProfile.create({
      data: {
        userId: candUser.id,
        reference: `CAN-SEC-${tag}`,
        firstName: 'Sec',
        lastName: 'Vault',
        dateOfBirth: new Date('1998-04-04'),
        nationality: 'CM',
        residenceCountry: 'CM',
        isEmailVerified: true
      }
    });
    testProfileId = candProfile.id;

    const pdfBytes = Buffer.from(`%PDF-1.4\n% SEC VAULT ${tag}\n%%EOF\n`, 'utf8');
    const storageKey = `candidates/CAN-SEC-${tag}/${Date.now()}_sec.pdf`;
    testFileDiskPath = path.resolve(config.uploadDir, storageKey);
    await fs.mkdir(path.dirname(testFileDiskPath), { recursive: true });
    await fs.writeFile(testFileDiskPath, pdfBytes);

    const doc = await prisma.candidateDocument.create({
      data: {
        candidateId: candProfile.id,
        type: 'BANK_STATEMENT_6M',
        fileName: 'sec.pdf',
        fileSize: pdfBytes.length,
        mimeType: 'application/pdf',
        storageKey,
        fileUrl: `/uploads/${storageKey}`,
        checksumSha256: crypto.createHash('sha256').update(pdfBytes).digest('hex'),
        isVerified: true
      }
    });
    testDocId = doc.id;

    // 1. Le endpoint standard /auth/login bloque la passerelle admin
    const genericRes = await reqJson(`${apiBase}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '198.51.100.11' },
      body: JSON.stringify({ email: config.adminEmail, password: config.adminPassword, role: 'GFASC_ADMIN' })
    });
    assert.equal(genericRes.status, 403);
    assert.equal(genericRes.json?.code, 'ADMIN_PORTAL_REQUIRED');

    // 2. Brute-force 5 échecs sur /auth/admin/login -> 429 ADMIN_LOCKED
    const bruteIp = '198.51.100.78';
    let lastRes = null;
    for (let i = 1; i <= config.adminMaxLoginAttempts; i++) {
      lastRes = await reqJson(`${apiBase}/auth/admin/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': bruteIp },
        body: JSON.stringify({
          email: config.adminEmail,
          password: config.adminPassword,
          accessKey: 'WRONG-ACCESS-KEY-0000'
        })
      });
    }
    assert.equal(lastRes?.status, 429);
    assert.equal(lastRes?.json?.code, 'ADMIN_LOCKED');

    // 3. Rejet jeton STANDARD, jeton fantôme et rôle non-admin
    const unscoped = signJwt({ userId: adminUser.id, email: adminUser.email, role: adminUser.role, scope: 'STANDARD' });
    assert.equal(
      (await reqJson(`${apiBase}/admin/database/overview`, { headers: { Authorization: `Bearer ${unscoped}` } })).status,
      403
    );

    const ghost = signJwt({
      userId: 'ghost-admin-id',
      email: adminUser.email,
      role: 'GFASC_ADMIN',
      scope: 'ADMIN_VAULT'
    });
    assert.equal(
      (await reqJson(`${apiBase}/admin/session/verify`, { headers: { Authorization: `Bearer ${ghost}` } })).status,
      401
    );

    const nonAdmin = signJwt({
      userId: candUser.id,
      email: candUser.email,
      role: 'CANDIDATE',
      scope: 'ADMIN_VAULT'
    });
    assert.equal(
      (await reqJson(`${apiBase}/admin/database/overview`, { headers: { Authorization: `Bearer ${nonAdmin}` } })).status,
      403
    );

    // 4. Connexion 3FA légitime + Observabilité + Zéro fuite de mot de passe + Stream document
    const validLogin = await reqJson(`${apiBase}/auth/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '198.51.100.89' },
      body: JSON.stringify({
        email: config.adminEmail,
        password: config.adminPassword,
        accessKey: config.adminAccessKey
      })
    });
    assert.equal(validLogin.status, 200);
    const adminToken = validLogin.json?.data?.token as string;
    assert.equal(validLogin.json?.data?.scope, 'ADMIN_VAULT');

    const obsRes = await reqJson(`${apiBase}/admin/observability?limit=15`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.equal(obsRes.status, 200);
    assert.equal(obsRes.json?.data?.dependencies?.postgresql?.status, 'CONNECTED');
    assert.equal(hasPasswordKeyDeep(obsRes.json), false);
    assert.equal(JSON.stringify(obsRes.json).includes(config.adminPassword), false);
    assert.equal(JSON.stringify(obsRes.json).includes(config.adminAccessKey), false);

    for (const tbl of ['candidates', 'applications', 'banks', 'users', 'recovery', 'audits', 'emails', 'notifications']) {
      const tRes = await reqJson(`${apiBase}/admin/database/table/${tbl}`, {
        headers: { Authorization: `Bearer ${adminToken}` }
      });
      assert.equal(tRes.status, 200);
      assert.equal(hasPasswordKeyDeep(tRes.json), false);
    }

    const streamRes = await fetch(`${apiBase}/admin/database/files/candidate/${testDocId}`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.equal(streamRes.status, 200);
    assert.equal(Buffer.compare(Buffer.from(await streamRes.arrayBuffer()), pdfBytes), 0);

    const logoutRes = await reqJson(`${apiBase}/admin/logout`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.equal(logoutRes.status, 200);
  });
});
