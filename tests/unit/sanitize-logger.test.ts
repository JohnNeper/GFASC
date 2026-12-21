import { describe, it, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { sanitizePayload } from '../../src/common/utils/sanitize.js';
import { redactSensitiveData, metricsCollector, logger } from '../../src/common/observability/logger.js';

describe('Unit — Assainissement XSS, Rédaction des secrets & Collecteur de métriques', () => {
  beforeEach(() => {
    metricsCollector.reset();
    logger.clearBuffers();
  });

  it('supprime les balises <script> et bloque les clés prototype pollution dans sanitizePayload', () => {
    const raw = JSON.parse(
      '{"name":"Jean <script>alert(1)</script>Dupont","__proto__":{"polluted":true},"nested":{"constructor":"bad","items":["ok","<script>x()</script>safe"]}}'
    );
    const cleaned = sanitizePayload(raw) as Record<string, any>;

    assert.equal(cleaned.name, 'Jean Dupont');
    assert.equal(Object.prototype.hasOwnProperty.call(cleaned, '__proto__'), false);
    assert.equal(({} as any).polluted, undefined);
    assert.equal(Object.prototype.hasOwnProperty.call(cleaned.nested, 'constructor'), false);
    assert.deepEqual(cleaned.nested.items, ['ok', 'safe']);
  });

  it('masque récursivement les clés sensibles (password, accessKey, token, authorization) dans les logs', () => {
    const redacted = redactSensitiveData({
      email: 'admin@gfasc.ca',
      password: 'SuperSecretPassword!',
      accessKey: 'GFASC-VAULT-KEY',
      nested: {
        authorization: 'Bearer eyJabc',
        refreshToken: 'tok-999',
        fileBuffer: Buffer.from('hello')
      }
    }) as Record<string, any>;

    assert.equal(redacted.email, 'admin@gfasc.ca');
    assert.equal(redacted.password, '[REDACTED]');
    assert.equal(redacted.accessKey, '[REDACTED]');
    assert.equal(redacted.nested.authorization, '[REDACTED]');
    assert.equal(redacted.nested.refreshToken, '[REDACTED]');
    assert.equal(redacted.nested.fileBuffer, '<Buffer 5 bytes>');
  });

  it('calcule fidèlement p50/p95/p99, compteurs de statuts et erreurs dans metricsCollector', () => {
    const durations = [10, 20, 30, 40, 50, 60, 70, 80, 90, 600];
    for (const d of durations) {
      metricsCollector.recordHttpRequest('GET /api/v1/test', d >= 500 ? 500 : 200, d, 500);
    }
    metricsCollector.recordHttpRequest('GET /api/v1/missing', 404, 15, 500);
    metricsCollector.recordDbQuery(250, true);
    metricsCollector.recordDbError();

    const snap = metricsCollector.getSnapshot();
    assert.equal(snap.totalRequests, 11);
    assert.equal(snap.statusClasses['2xx'], 9);
    assert.equal(snap.statusClasses['4xx'], 1);
    assert.equal(snap.statusClasses['5xx'], 1);
    assert.equal(snap.slowRequestCount, 1);
    assert.equal(snap.database.queryCount, 1);
    assert.equal(snap.database.slowQueryCount, 1);
    assert.equal(snap.database.errorCount, 1);
    assert.ok(snap.latency.p95Ms >= 90);
    assert.ok(snap.latency.p99Ms === 600);
  });

  it('conserve le ring-buffer des derniers logs et des dernières erreurs avec rédaction automatique', () => {
    logger.info('AUTH', 'Connexion test', { password: 'PlainPassword123', user: 'u@test.local' });
    logger.error('SERVER', 'Erreur critique test', { token: 'jwt-secret-123' });

    const logs = logger.getRecentLogs(10);
    const errors = logger.getRecentErrors(10);

    assert.equal(logs.length, 2);
    assert.equal(logs[0]!.level, 'error');
    assert.equal(logs[0]!.meta?.token, '[REDACTED]');
    assert.equal(logs[1]!.meta?.password, '[REDACTED]');
    assert.equal(logs[1]!.meta?.user, 'u@test.local');
    assert.equal(errors.length, 1);
  });
});
