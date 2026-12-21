import crypto from 'crypto';
import { config } from '../../config/env.js';
import { AppError, BadRequestError } from '../../common/errors/app-error.js';
import { logger } from '../../common/observability/logger.js';

const STRIPE_API_BASE = 'https://api.stripe.com/v1';

export type StripeMode = 'live' | 'test' | 'unconfigured';

export interface StripeCheckoutSessionResult {
  id: string;
  url: string;
  status: string;
  payment_status: string;
  amount_total: number | null;
  currency: string | null;
  client_reference_id: string | null;
  metadata?: Record<string, string>;
  payment_intent?:
    | string
    | {
        id: string;
        status?: string;
        latest_charge?:
          | string
          | {
              id: string;
              receipt_url?: string | null;
              payment_method_details?: {
                card?: {
                  brand?: string;
                  last4?: string;
                };
              };
            };
      }
    | null;
}

export function getStripeSecretKey(): string {
  return (process.env.STRIPE_SECRET_KEY || config.stripe.secretKey || '').trim();
}

export function getStripeWebhookSecret(): string {
  return (process.env.STRIPE_WEBHOOK_SECRET || config.stripe.webhookSecret || '').trim();
}

export function getStripePublishableKey(): string {
  return (process.env.STRIPE_PUBLISHABLE_KEY || config.stripe.publishableKey || '').trim();
}

export function getStripeMode(secretKey = getStripeSecretKey()): StripeMode {
  if (!secretKey) return 'unconfigured';
  if (secretKey.startsWith('sk_live_') || secretKey.startsWith('rk_live_')) return 'live';
  if (secretKey.startsWith('sk_test_') || secretKey.startsWith('rk_test_')) return 'test';
  return 'test';
}

export function isStripeConfigured(): boolean {
  return Boolean(getStripeSecretKey());
}

export function getStripePublicConfig() {
  const secretKey = getStripeSecretKey();
  const publishableKey = getStripePublishableKey();
  const mode = getStripeMode(secretKey);
  return {
    configured: Boolean(secretKey),
    mode,
    amountCad: config.stripe.candidateFeeCad,
    currency: 'CAD' as const,
    publishableKey: publishableKey || null,
    webhookConfigured: Boolean(getStripeWebhookSecret())
  };
}

/**
 * Crée une session Stripe Checkout hébergée (Carte bancaire uniquement, PCI-DSS SAQ-A)
 */
export async function createCandidateCheckoutSession(params: {
  applicationId: string;
  applicationReference: string;
  candidateId: string;
  userId: string;
  candidateEmail: string;
  candidateName: string;
  bankName: string;
  amountCad?: number;
  frontendBaseUrl?: string;
}): Promise<{
  sessionId: string;
  checkoutUrl: string;
  amountCad: number;
  currency: 'CAD';
  mode: StripeMode;
}> {
  const secretKey = getStripeSecretKey();
  if (!secretKey) {
    throw new AppError(
      'Stripe n’est pas encore configuré sur le serveur. Ajoutez STRIPE_SECRET_KEY dans Backend-GFass/.env puis redémarrez le backend.',
      503,
      undefined,
      'STRIPE_NOT_CONFIGURED'
    );
  }

  const amountCad = params.amountCad || config.stripe.candidateFeeCad || 350;
  const unitAmountCents = Math.round(amountCad * 100);
  const baseFrontend = (params.frontendBaseUrl || config.frontendUrl || 'http://localhost:5173').replace(/\/$/, '');

  const form = new URLSearchParams();
  form.set('mode', 'payment');
  form.set('payment_method_types[0]', 'card');
  form.set('customer_email', params.candidateEmail);
  form.set('client_reference_id', params.applicationId);
  form.set(
    'success_url',
    `${baseFrontend}/candidate/verification/payment?stripe_status=success&session_id={CHECKOUT_SESSION_ID}`
  );
  form.set(
    'cancel_url',
    `${baseFrontend}/candidate/verification/payment?stripe_status=cancelled`
  );
  form.set('line_items[0][quantity]', '1');
  form.set('line_items[0][price_data][currency]', 'cad');
  form.set('line_items[0][price_data][unit_amount]', String(unitAmountCents));
  form.set(
    'line_items[0][price_data][product_data][name]',
    `Vérification Financière CanVerify™ — Dossier ${params.applicationReference}`
  );
  form.set(
    'line_items[0][price_data][product_data][description]',
    `Frais officiels d’authentification bancaire GFASC Canada (${params.bankName}) pour ${params.candidateName}`
  );
  form.set('metadata[applicationId]', params.applicationId);
  form.set('metadata[applicationReference]', params.applicationReference);
  form.set('metadata[candidateId]', params.candidateId);
  form.set('metadata[userId]', params.userId);
  form.set('payment_intent_data[description]', `GFASC CanVerify ${params.applicationReference} - ${params.candidateName}`);
  form.set('payment_intent_data[metadata][applicationId]', params.applicationId);
  form.set('payment_intent_data[metadata][applicationReference]', params.applicationReference);
  form.set('locale', 'fr-CA');

  const response = await fetch(`${STRIPE_API_BASE}/checkout/sessions`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${secretKey}`,
      'Content-Type': 'application/x-www-form-urlencoded'
    },
    body: form.toString()
  });

  const payload: any = await response.json().catch(() => ({}));
  if (!response.ok || !payload?.id || !payload?.url) {
    const stripeErrMsg = payload?.error?.message || `Erreur API Stripe (HTTP ${response.status})`;
    logger.error('STRIPE', `Échec création Checkout Session: ${stripeErrMsg}`, {
      status: response.status,
      stripeCode: payload?.error?.code,
      applicationReference: params.applicationReference
    });
    throw new AppError(
      `Impossible d’initialiser la session Stripe : ${stripeErrMsg}`,
      response.status >= 400 && response.status < 500 ? 400 : 502,
      undefined,
      'STRIPE_CHECKOUT_ERROR'
    );
  }

  return {
    sessionId: payload.id,
    checkoutUrl: payload.url,
    amountCad,
    currency: 'CAD',
    mode: getStripeMode(secretKey)
  };
}

/**
 * Récupère l'état vérifié d'une session Stripe Checkout directement auprès de Stripe
 */
export async function retrieveCheckoutSession(sessionId: string): Promise<StripeCheckoutSessionResult> {
  const secretKey = getStripeSecretKey();
  if (!secretKey) {
    throw new AppError(
      'STRIPE_SECRET_KEY manquante sur le serveur.',
      503,
      undefined,
      'STRIPE_NOT_CONFIGURED'
    );
  }

  const cleanId = sessionId.trim();
  if (!/^cs_(test_|live_)?[a-zA-Z0-9_]+$/.test(cleanId)) {
    throw new BadRequestError('Identifiant de session Stripe invalide.');
  }

  const url = `${STRIPE_API_BASE}/checkout/sessions/${encodeURIComponent(cleanId)}?expand[]=payment_intent.latest_charge`;
  const response = await fetch(url, {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${secretKey}`
    }
  });

  const payload: any = await response.json().catch(() => ({}));
  if (!response.ok || !payload?.id) {
    const stripeErrMsg = payload?.error?.message || `Erreur Stripe (HTTP ${response.status})`;
    throw new AppError(
      `Impossible de vérifier la session Stripe : ${stripeErrMsg}`,
      response.status >= 400 && response.status < 500 ? 400 : 502,
      undefined,
      'STRIPE_RETRIEVE_ERROR'
    );
  }

  return payload as StripeCheckoutSessionResult;
}

/**
 * Vérification cryptographique officielle de la signature Webhook Stripe (HMAC-SHA256 + anti-rejeu)
 */
export function verifyStripeWebhookSignature(
  rawBody: Buffer | string,
  signatureHeader: string | undefined,
  webhookSecret = getStripeWebhookSecret(),
  toleranceSeconds = 300
): boolean {
  if (!signatureHeader || !webhookSecret) return false;

  const elements = signatureHeader.split(',').map(part => part.trim());
  let timestamp: string | null = null;
  const signatures: string[] = [];

  for (const el of elements) {
    const idx = el.indexOf('=');
    if (idx === -1) continue;
    const key = el.slice(0, idx);
    const val = el.slice(idx + 1);
    if (key === 't') timestamp = val;
    if (key === 'v1' && val) signatures.push(val);
  }

  if (!timestamp || signatures.length === 0) return false;
  const tsNum = Number(timestamp);
  if (!Number.isFinite(tsNum)) return false;

  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - tsNum) > toleranceSeconds) {
    return false;
  }

  const payloadStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody);
  const signedPayload = `${timestamp}.${payloadStr}`;
  const expectedHex = crypto
    .createHmac('sha256', webhookSecret)
    .update(signedPayload, 'utf8')
    .digest('hex');

  const expectedBuf = Buffer.from(expectedHex, 'hex');
  return signatures.some(sig => {
    try {
      const providedBuf = Buffer.from(sig, 'hex');
      if (providedBuf.length !== expectedBuf.length) return false;
      return crypto.timingSafeEqual(expectedBuf, providedBuf);
    } catch {
      return false;
    }
  });
}

export function extractStripeCardSummary(session: StripeCheckoutSessionResult): {
  paymentIntentId: string | null;
  receiptUrl: string | null;
  cardBrand: string | null;
  cardLast4: string | null;
} {
  const pi = session.payment_intent;
  if (!pi) {
    return { paymentIntentId: null, receiptUrl: null, cardBrand: null, cardLast4: null };
  }
  if (typeof pi === 'string') {
    return { paymentIntentId: pi, receiptUrl: null, cardBrand: null, cardLast4: null };
  }
  const charge = typeof pi.latest_charge === 'object' && pi.latest_charge ? pi.latest_charge : null;
  return {
    paymentIntentId: pi.id,
    receiptUrl: charge?.receipt_url || null,
    cardBrand: charge?.payment_method_details?.card?.brand || null,
    cardLast4: charge?.payment_method_details?.card?.last4 || null
  };
}
