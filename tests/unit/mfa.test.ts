import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { hashOtpCode, maskEmail, mfaService, verifyOtpHash } from '../../src/modules/auth/mfa.service.js';

describe('Unit — MFA & Confirmation E-mail (OTP HMAC-SHA256)', () => {
  it('masque proprement les adresses courriel pour l’affichage sécurisé', () => {
    assert.equal(maskEmail('terence@gfasc.ca'), 'te***e@gfasc.ca');
    assert.equal(maskEmail('ab@bank.cm'), 'a***@bank.cm');
    assert.equal(maskEmail('ADMIN@GFASC.CA'), 'ad***n@gfasc.ca');
  });

  it('hache un code OTP à 6 chiffres et le vérifie en temps constant', () => {
    const challengeId = 'OTP-TEST123456';
    const hash = hashOtpCode(challengeId, '482910');
    assert.equal(hash.length, 64);
    assert.equal(verifyOtpHash(challengeId, '482910', hash), true);
    assert.equal(verifyOtpHash(challengeId, '482911', hash), false);
    assert.equal(verifyOtpHash('OTP-OTHER', '482910', hash), false);
  });

  it('applique la politique isMfaEnforced selon NODE_ENV et requireMfa explicite', () => {
    assert.equal(mfaService.isMfaEnforced(true), true);
    assert.equal(mfaService.isMfaEnforced(false), false);
  });
});
