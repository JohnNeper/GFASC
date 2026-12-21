import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'crypto';
import {
  getStripeMode,
  verifyStripeWebhookSignature
} from '../../src/modules/payments/stripe.service.js';

describe('Unit — Stripe Service (Mode & Webhook HMAC-SHA256)', () => {
  it('détecte correctement le mode Stripe (test, live, unconfigured)', () => {
    assert.equal(getStripeMode(''), 'unconfigured');
    assert.equal(getStripeMode('sk_test_51ABC123'), 'test');
    assert.equal(getStripeMode('sk_live_51XYZ999'), 'live');
    assert.equal(getStripeMode('rk_live_999'), 'live');
  });

  it('valide une signature Webhook Stripe HMAC-SHA256 authentique et rejette toute altération ou expiration', () => {
    const secret = 'whsec_test_secret_gfasc_2026';
    const rawBody = JSON.stringify({ id: 'evt_123', type: 'checkout.session.completed' });
    const nowTs = Math.floor(Date.now() / 1000);

    const validSig = crypto
      .createHmac('sha256', secret)
      .update(`${nowTs}.${rawBody}`, 'utf8')
      .digest('hex');

    assert.equal(
      verifyStripeWebhookSignature(Buffer.from(rawBody, 'utf8'), `t=${nowTs},v1=${validSig}`, secret),
      true
    );

    // Payload altéré -> rejeté
    assert.equal(
      verifyStripeWebhookSignature(
        Buffer.from(rawBody.replace('evt_123', 'evt_999'), 'utf8'),
        `t=${nowTs},v1=${validSig}`,
        secret
      ),
      false
    );

    // Timestamp expiré (> 5 min) -> rejeté
    const oldTs = nowTs - 600;
    const oldSig = crypto
      .createHmac('sha256', secret)
      .update(`${oldTs}.${rawBody}`, 'utf8')
      .digest('hex');
    assert.equal(
      verifyStripeWebhookSignature(rawBody, `t=${oldTs},v1=${oldSig}`, secret),
      false
    );

    // En-tête manquant -> rejeté
    assert.equal(verifyStripeWebhookSignature(rawBody, undefined, secret), false);
  });
});
