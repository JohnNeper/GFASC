import crypto from 'crypto';
import { prisma } from '../../lib/prisma.js';
import { config } from '../../config/env.js';
import { AppError, BadRequestError, NotFoundError } from '../../common/errors/app-error.js';
import { UserRole } from '@prisma/client';

export type OtpPurpose = 'EMAIL_CONFIRMATION' | 'MFA_LOGIN';

export interface OtpChallengeRecord {
  challengeId: string;
  code: string;
  maskedEmail: string;
  expiresAt: string;
  expiresInSeconds: number;
}

export interface VerifiedOtpChallenge {
  challengeId: string;
  purpose: OtpPurpose;
  userId: string;
  email: string;
  role: UserRole;
  entityLabel: string;
  targetEntityId?: string;
  extra: Record<string, any>;
}

const MAX_OTP_ATTEMPTS = 5;
const DEFAULT_OTP_MINUTES = 10;

export function maskEmail(email: string): string {
  const clean = email.trim().toLowerCase();
  const [local, domain] = clean.split('@');
  if (!local || !domain) return clean;
  if (local.length <= 2) {
    return `${local[0] || '*'}***@${domain}`;
  }
  return `${local.slice(0, 2)}***${local.slice(-1)}@${domain}`;
}

export function hashOtpCode(challengeId: string, code: string): string {
  return crypto
    .createHmac('sha256', config.jwtSecret)
    .update(`${challengeId}:${code.trim()}`)
    .digest('hex');
}

export function verifyOtpHash(challengeId: string, code: string, expectedHash: string): boolean {
  if (!challengeId || !code || !expectedHash) return false;
  const actualBuf = Buffer.from(hashOtpCode(challengeId, code), 'hex');
  const expectedBuf = Buffer.from(expectedHash, 'hex');
  if (actualBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

export class MfaService {
  /**
   * Détermine si l'authentification multi-facteurs (MFA par e-mail) doit être exigée.
   * Toujours active en production et en développement ; dans les tests automatisés (NODE_ENV=test),
   * active uniquement si explicitement demandée (requireMfa=true) afin de préserver la suite SDLC.
   */
  isMfaEnforced(explicitRequireMfa?: boolean): boolean {
    if (explicitRequireMfa === true) return true;
    if (explicitRequireMfa === false && config.nodeEnv === 'test') return false;
    return config.nodeEnv !== 'test';
  }

  /**
   * Génère un défi OTP à 6 chiffres, stocke uniquement son empreinte HMAC-SHA256 en base PostgreSQL
   */
  async createChallenge(params: {
    purpose: OtpPurpose;
    userId: string;
    email: string;
    role: UserRole;
    entityLabel: string;
    targetEntityId?: string;
    extra?: Record<string, any>;
    expiresMinutes?: number;
    ipAddress?: string;
  }): Promise<OtpChallengeRecord> {
    const email = params.email.toLowerCase().trim();
    const challengeId = `OTP-${crypto.randomBytes(12).toString('hex').toUpperCase()}`;
    const code = String(crypto.randomInt(100000, 999999));
    const expiresMinutes = params.expiresMinutes ?? DEFAULT_OTP_MINUTES;
    const expiresAtDate = new Date(Date.now() + expiresMinutes * 60_000);
    const codeHash = hashOtpCode(challengeId, code);

    await prisma.auditLog.create({
      data: {
        actorEmail: email,
        action: 'OTP_CHALLENGE_ISSUED',
        entity: params.purpose,
        entityId: challengeId,
        ipAddress: params.ipAddress || null,
        metadata: {
          userId: params.userId,
          role: params.role,
          entityLabel: params.entityLabel,
          targetEntityId: params.targetEntityId || null,
          codeHash,
          expiresAt: expiresAtDate.toISOString(),
          extra: params.extra || {}
        }
      }
    });

    return {
      challengeId,
      code,
      maskedEmail: maskEmail(email),
      expiresAt: expiresAtDate.toISOString(),
      expiresInSeconds: expiresMinutes * 60
    };
  }

  /**
   * Vérifie un code à 6 chiffres (usage unique, expiration 10 min, max 5 tentatives)
   */
  async verifyChallenge(
    challengeId: string,
    inputCode: string,
    expectedPurpose?: OtpPurpose,
    ipAddress?: string
  ): Promise<VerifiedOtpChallenge> {
    const cleanId = challengeId.trim();
    const cleanCode = inputCode.trim();

    if (!/^\d{6}$/.test(cleanCode)) {
      throw new BadRequestError('Veuillez saisir un code valide composé de 6 chiffres.');
    }

    const issued = await prisma.auditLog.findFirst({
      where: {
        action: 'OTP_CHALLENGE_ISSUED',
        entityId: cleanId
      },
      orderBy: { timestamp: 'desc' }
    });

    if (!issued) {
      throw new NotFoundError('Session de vérification introuvable ou expirée. Veuillez recommencer.');
    }

    const purpose = issued.entity as OtpPurpose;
    if (expectedPurpose && purpose !== expectedPurpose) {
      throw new BadRequestError('Type de vérification invalide pour cette opération.');
    }

    const [alreadyVerified, replaced, failedCount] = await Promise.all([
      prisma.auditLog.findFirst({
        where: { action: 'OTP_CHALLENGE_VERIFIED', entityId: cleanId }
      }),
      prisma.auditLog.findFirst({
        where: { action: 'OTP_CHALLENGE_REPLACED', entityId: cleanId }
      }),
      prisma.auditLog.count({
        where: { action: 'OTP_CHALLENGE_FAILED', entityId: cleanId }
      })
    ]);

    if (alreadyVerified) {
      throw new BadRequestError('Ce code de confirmation a déjà été utilisé.');
    }
    if (replaced) {
      throw new BadRequestError(
        'Un nouveau code plus récent a été envoyé par e-mail. Veuillez saisir le dernier code reçu.'
      );
    }
    if (failedCount >= MAX_OTP_ATTEMPTS) {
      throw new AppError(
        'Nombre maximal de tentatives atteint (5/5). Veuillez demander un nouveau code par e-mail.',
        429,
        undefined,
        'OTP_MAX_ATTEMPTS'
      );
    }

    const meta = (issued.metadata || {}) as Record<string, any>;
    if (!meta.expiresAt || new Date() > new Date(meta.expiresAt)) {
      throw new BadRequestError(
        'Ce code de confirmation a expiré. Cliquez sur « Renvoyer un nouveau code » pour en recevoir un autre.'
      );
    }

    const valid = verifyOtpHash(cleanId, cleanCode, String(meta.codeHash || ''));
    if (!valid) {
      const nextFails = failedCount + 1;
      await prisma.auditLog.create({
        data: {
          actorEmail: issued.actorEmail,
          action: 'OTP_CHALLENGE_FAILED',
          entity: purpose,
          entityId: cleanId,
          ipAddress: ipAddress || null,
          metadata: { attempts: nextFails }
        }
      });
      const remaining = Math.max(0, MAX_OTP_ATTEMPTS - nextFails);
      if (remaining === 0) {
        throw new AppError(
          'Code incorrect (5/5 tentatives). Ce code est invalidé ; demandez un nouveau code par e-mail.',
          429,
          undefined,
          'OTP_MAX_ATTEMPTS'
        );
      }
      throw new BadRequestError(
        `Code de confirmation incorrect (${remaining} tentative(s) restante(s)). Vérifiez votre boîte e-mail.`
      );
    }

    await prisma.auditLog.create({
      data: {
        actorEmail: issued.actorEmail,
        action: 'OTP_CHALLENGE_VERIFIED',
        entity: purpose,
        entityId: cleanId,
        ipAddress: ipAddress || null,
        metadata: {
          userId: meta.userId,
          role: meta.role,
          targetEntityId: meta.targetEntityId || null
        }
      }
    });

    return {
      challengeId: cleanId,
      purpose,
      userId: String(meta.userId),
      email: issued.actorEmail,
      role: meta.role as UserRole,
      entityLabel: String(meta.entityLabel || 'GFASC'),
      targetEntityId: meta.targetEntityId ? String(meta.targetEntityId) : undefined,
      extra: (meta.extra || {}) as Record<string, any>
    };
  }

  /**
   * Invalide le défi précédent et en émet un nouveau avec les mêmes paramètres
   */
  async reissueChallenge(oldChallengeId: string, ipAddress?: string) {
    const cleanId = oldChallengeId.trim();
    const issued = await prisma.auditLog.findFirst({
      where: {
        action: 'OTP_CHALLENGE_ISSUED',
        entityId: cleanId
      },
      orderBy: { timestamp: 'desc' }
    });

    if (!issued) {
      throw new NotFoundError('Demande de vérification introuvable. Veuillez recommencer la procédure.');
    }

    const alreadyVerified = await prisma.auditLog.findFirst({
      where: { action: 'OTP_CHALLENGE_VERIFIED', entityId: cleanId }
    });
    if (alreadyVerified) {
      throw new BadRequestError('Cette vérification a déjà été complétée.');
    }

    await prisma.auditLog.create({
      data: {
        actorEmail: issued.actorEmail,
        action: 'OTP_CHALLENGE_REPLACED',
        entity: issued.entity,
        entityId: cleanId,
        ipAddress: ipAddress || null
      }
    });

    const meta = (issued.metadata || {}) as Record<string, any>;
    const next = await this.createChallenge({
      purpose: issued.entity as OtpPurpose,
      userId: String(meta.userId),
      email: issued.actorEmail,
      role: meta.role as UserRole,
      entityLabel: String(meta.entityLabel || 'GFASC'),
      targetEntityId: meta.targetEntityId ? String(meta.targetEntityId) : undefined,
      extra: (meta.extra || {}) as Record<string, any>,
      ipAddress
    });

    return {
      ...next,
      purpose: issued.entity as OtpPurpose,
      email: issued.actorEmail,
      userId: String(meta.userId),
      role: meta.role as UserRole,
      entityLabel: String(meta.entityLabel || 'GFASC'),
      targetEntityId: meta.targetEntityId ? String(meta.targetEntityId) : undefined,
      extra: (meta.extra || {}) as Record<string, any>
    };
  }

  /**
   * Enregistre qu'une entité (Banque, Autorité, Candidat) a bien confirmé son adresse e-mail à l'inscription
   */
  async markEntityEmailConfirmed(params: {
    userId: string;
    email: string;
    role: UserRole;
    targetEntityId?: string;
  }): Promise<void> {
    await prisma.auditLog.create({
      data: {
        actorEmail: params.email.toLowerCase().trim(),
        action: 'EMAIL_CONFIRMATION_COMPLETED',
        entity: params.role,
        entityId: params.userId,
        metadata: {
          targetEntityId: params.targetEntityId || null,
          confirmedAt: new Date().toISOString()
        }
      }
    });
  }

  /**
   * Vérifie si un utilisateur nouvellement inscrit a complété sa confirmation e-mail obligatoire
   */
  async hasPendingUnconfirmedRegistration(email: string, userId: string): Promise<boolean> {
    const cleanEmail = email.toLowerCase().trim();
    const [issuedRegOtp, completed] = await Promise.all([
      prisma.auditLog.findFirst({
        where: {
          actorEmail: cleanEmail,
          action: 'OTP_CHALLENGE_ISSUED',
          entity: 'EMAIL_CONFIRMATION'
        }
      }),
      prisma.auditLog.findFirst({
        where: {
          action: 'EMAIL_CONFIRMATION_COMPLETED',
          entityId: userId
        }
      })
    ]);

    return Boolean(issuedRegOtp) && !completed;
  }
}

export const mfaService = new MfaService();
