import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { hashPassword, comparePassword } from '../../src/common/utils/password.js';
import { signJwt, verifyJwt, getTokenExpiryIso } from '../../src/common/utils/jwt.js';
import { safeCompareSecret } from '../../src/modules/auth/auth.service.js';
import {
  computeSha256Checksum,
  generateCandidateReference,
  generateApplicationReference
} from '../../src/common/utils/reference.js';
import { UserRole } from '@prisma/client';

describe('Unit — Cryptographie, JWT, Références & Constant-Time Compare', () => {
  it('hache et vérifie les mots de passe via bcrypt sans jamais stocker en clair', async () => {
    const plain = 'Gfasc#SdlcPass2026!';
    const hashed = await hashPassword(plain);
    assert.notEqual(hashed, plain);
    assert.ok(hashed.startsWith('$2'));
    assert.equal(await comparePassword(plain, hashed), true);
    assert.equal(await comparePassword('WrongPassword!', hashed), false);
  });

  it('signe et vérifie les jetons JWT (scopes STANDARD / ADMIN_VAULT) et rejette toute altération', () => {
    const token = signJwt({
      userId: 'u-123',
      email: 'admin@gfasc.ca',
      role: UserRole.GFASC_ADMIN,
      scope: 'ADMIN_VAULT',
      sessionId: 'sess-xyz'
    });

    const decoded = verifyJwt(token);
    assert.equal(decoded.userId, 'u-123');
    assert.equal(decoded.scope, 'ADMIN_VAULT');
    assert.equal(decoded.role, UserRole.GFASC_ADMIN);

    const expiry = getTokenExpiryIso(token);
    assert.ok(Date.parse(expiry) > Date.now());

    const parts = token.split('.');
    const tampered = `${parts[0]}.${parts[1]}.tamperedSignature123`;
    assert.throws(() => verifyJwt(tampered));
  });

  it('compare les clés secrètes en temps constant (safeCompareSecret)', () => {
    assert.equal(safeCompareSecret('GFASC-KEY-123456', 'GFASC-KEY-123456'), true);
    assert.equal(safeCompareSecret('GFASC-KEY-123456', 'GFASC-KEY-999999'), false);
    assert.equal(safeCompareSecret('short', 'longer-secret'), false);
    assert.equal(safeCompareSecret('', ''), false);
  });

  it('calcule des empreintes SHA-256 déterministes et génère des références conformes', () => {
    const h1 = computeSha256Checksum(Buffer.from('GFASC-RVD-DOC'));
    const h2 = computeSha256Checksum(Buffer.from('GFASC-RVD-DOC'));
    const h3 = computeSha256Checksum(Buffer.from('GFASC-RVD-DOC-2'));

    assert.equal(h1.length, 64);
    assert.equal(h1, h2);
    assert.notEqual(h1, h3);

    assert.match(generateCandidateReference(), /^CAN-\d{4}-\d{5}$/);
    assert.match(generateApplicationReference(), /^APP-\d{4}-\d{5}$/);
  });
});
