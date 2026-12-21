import nodemailer, { type Transporter } from 'nodemailer';
import { prisma } from '../../lib/prisma.js';
import { config } from '../../config/env.js';
import { UserRole } from '@prisma/client';
import { logger } from '../../common/observability/logger.js';

export interface EffectiveMailConfig {
  source: 'DATABASE' | 'ENV' | 'UNCONFIGURED';
  host: string;
  port: number;
  secure: boolean;
  username: string;
  password: string;
  hasPassword: boolean;
  fromName: string;
  fromEmail: string;
  replyTo?: string | null;
  adminNotifyEmail?: string | null;
  rejectUnauthorized: boolean;
  isActive: boolean;
  lastVerifiedAt?: string | null;
  lastVerifyStatus?: string | null;
  lastVerifyError?: string | null;
}

export interface SendMailParams {
  to: string | string[];
  cc?: string;
  subject: string;
  html: string;
  text: string;
  template: string;
  entityType?: string;
  entityId?: string;
  sentByEmail?: string;
}

function escapeHtml(val: string): string {
  return String(val)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function wrapInstitutionalHtml(title: string, badge: string, contentHtml: string): string {
  return `
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; max-width: 620px; margin: 0 auto; background: #ffffff; border-radius: 12px; overflow: hidden; border: 1px solid #e2e8f0; color: #0f172a;">
      <div style="background: #0f172a; padding: 26px 28px; border-bottom: 3px solid #0284c7;">
        <div style="font-size: 11px; font-weight: 700; letter-spacing: 0.1em; text-transform: uppercase; color: #38bdf8; margin-bottom: 6px;">
          ${escapeHtml(badge)}
        </div>
        <h1 style="color: #ffffff; font-size: 20px; margin: 0; font-weight: 800; letter-spacing: -0.02em;">
          GFASC Inc.
        </h1>
        <p style="color: #94a3b8; font-size: 12px; margin: 4px 0 0 0;">
          Standardisation &amp; Vérification Financière · ${escapeHtml(title)}
        </p>
      </div>
      <div style="padding: 28px; font-size: 14px; line-height: 1.65; color: #334155;">
        ${contentHtml}
      </div>
      <div style="background: #f8fafc; padding: 18px 28px; border-top: 1px solid #e2e8f0; font-size: 11px; color: #64748b; line-height: 1.5;">
        <strong style="color: #0f172a;">GFASC Inc.</strong> — L'infrastructure de confiance pour la mobilité internationale.<br />
        Standardisation &amp; Vérification Financière · Rapport de Vérification Documentaire (RVD) vérifiable par QR code.<br />
        Ce courriel a été émis automatiquement par le serveur de messagerie officiel GFASC Inc.
      </div>
    </div>
  `;
}

export class MailService {
  /**
   * Récupère la configuration SMTP active exclusivement depuis le fichier `.env`
   * (la table PostgreSQL `MailServerConfig` est volontairement ignorée pour le moment)
   */
  async getEffectiveConfig(): Promise<EffectiveMailConfig> {
    const cleanVal = (v?: string | null) =>
      String(v || '')
        .trim()
        .replace(/^["']|["']$/g, '')
        .trim();

    const host = cleanVal(config.smtp.host);
    const username = cleanVal(config.smtp.username);
    const password = String(config.smtp.password || '').trim();
    const fromName =
      cleanVal(config.smtp.fromName)
        .replace(/<[^>]*>/g, '')
        .replace(/"/g, '')
        .trim() || 'GFASC Inc.';
    const fromEmail = cleanVal(config.smtp.fromEmail) || username;
    const replyTo = cleanVal(config.smtp.replyTo) || null;
    const adminNotifyEmail = cleanVal(config.smtp.adminNotifyEmail) || null;

    if (host && username && password) {
      return {
        source: 'ENV',
        host,
        port: config.smtp.port,
        secure: config.smtp.secure,
        username,
        password,
        hasPassword: true,
        fromName,
        fromEmail,
        replyTo,
        adminNotifyEmail,
        rejectUnauthorized: config.smtp.rejectUnauthorized,
        isActive: true,
        lastVerifiedAt: null,
        lastVerifyStatus: null,
        lastVerifyError: null
      };
    }

    return {
      source: 'UNCONFIGURED',
      host,
      port: config.smtp.port,
      secure: config.smtp.secure,
      username,
      password: '',
      hasPassword: false,
      fromName,
      fromEmail,
      replyTo,
      adminNotifyEmail,
      rejectUnauthorized: config.smtp.rejectUnauthorized,
      isActive: false,
      lastVerifiedAt: null,
      lastVerifyStatus: null,
      lastVerifyError: null
    };
  }

  /**
   * Construit un transporteur Nodemailer pour une configuration donnée
   */
  createTransporter(cfg: {
    host: string;
    port: number;
    secure: boolean;
    username: string;
    password: string;
    rejectUnauthorized?: boolean;
  }): Transporter {
    return nodemailer.createTransport({
      host: cfg.host,
      port: cfg.port,
      secure: cfg.secure,
      auth: {
        user: cfg.username,
        pass: cfg.password
      },
      tls: {
        rejectUnauthorized: cfg.rejectUnauthorized !== false
      },
      connectionTimeout: 10000,
      greetingTimeout: 10000
    });
  }

  /**
   * Vérifie la connexion au serveur SMTP en direct
   */
  async verifyConnection(override?: {
    host?: string;
    port?: number;
    secure?: boolean;
    username?: string;
    password?: string;
    rejectUnauthorized?: boolean;
  }) {
    const baseCfg = await this.getEffectiveConfig();
    const resolvedPassword =
      override?.password && override.password !== '********'
        ? override.password
        : baseCfg.password;

    const target = {
      host: (override?.host ?? baseCfg.host).trim(),
      port: Number(override?.port ?? baseCfg.port) || 587,
      secure: override?.secure ?? baseCfg.secure,
      username: (override?.username ?? baseCfg.username).trim(),
      password: resolvedPassword,
      rejectUnauthorized: override?.rejectUnauthorized ?? baseCfg.rejectUnauthorized
    };

    if (!target.host || !target.username || !target.password) {
      return {
        ok: false,
        source: baseCfg.source,
        error: 'Configuration SMTP incomplète (hôte, identifiant et mot de passe requis).'
      };
    }

    const transporter = this.createTransporter(target);
    try {
      await transporter.verify();

      const existingDb = await prisma.mailServerConfig.findUnique({ where: { id: 'default' } }).catch(() => null);
      if (existingDb) {
        await prisma.mailServerConfig.update({
          where: { id: 'default' },
          data: {
            lastVerifiedAt: new Date(),
            lastVerifyStatus: 'OK',
            lastVerifyError: null
          }
        }).catch(() => { });
      }

      return {
        ok: true,
        source: override?.host ? 'CUSTOM_TEST' : baseCfg.source,
        host: target.host,
        port: target.port,
        verifiedAt: new Date().toISOString()
      };
    } catch (err: any) {
      const errorMsg = err?.message || 'Erreur inconnue lors de la connexion au serveur SMTP.';
      const existingDb = await prisma.mailServerConfig.findUnique({ where: { id: 'default' } }).catch(() => null);
      if (existingDb) {
        await prisma.mailServerConfig.update({
          where: { id: 'default' },
          data: {
            lastVerifiedAt: new Date(),
            lastVerifyStatus: 'ERROR',
            lastVerifyError: errorMsg
          }
        }).catch(() => { });
      }
      return {
        ok: false,
        source: baseCfg.source,
        host: target.host,
        port: target.port,
        error: errorMsg
      };
    }
  }

  /**
   * Envoie un e-mail via le serveur SMTP configuré et enregistre toujours la trace dans PostgreSQL (`EmailLog`)
   */
  async sendMail(params: SendMailParams): Promise<{
    sent: boolean;
    notConfigured?: boolean;
    messageId?: string;
    error?: string;
    logId?: string;
  }> {
    const toStr = Array.isArray(params.to) ? params.to.filter(Boolean).join(', ') : params.to;
    if (!toStr) {
      return { sent: false, error: 'Aucun destinataire spécifié.' };
    }

    const isDryRun = config.mailDryRun || process.env.MAIL_DRY_RUN === 'true';
    if (isDryRun) {
      const dryMessageId = `dry-run-${Date.now()}@gfasc.local`;
      const log = await prisma.emailLog.create({
        data: {
          to: toStr,
          cc: params.cc || null,
          subject: params.subject,
          template: params.template,
          htmlPreview: params.html.slice(0, 8000),
          textBody: params.text.slice(0, 4000),
          status: 'DRY_RUN',
          messageId: dryMessageId,
          entityType: params.entityType || null,
          entityId: params.entityId || null,
          sentByEmail: params.sentByEmail || null
        }
      });
      logger.info('MAIL', `Mode DRY_RUN — courriel simulé vers ${toStr} (${params.template})`, {
        template: params.template,
        messageId: dryMessageId,
        logId: log.id
      });
      return { sent: true, messageId: dryMessageId, logId: log.id };
    }

    const cfg = await this.getEffectiveConfig();
    if (cfg.source === 'UNCONFIGURED' || !cfg.host || !cfg.username || !cfg.password) {
      const log = await prisma.emailLog.create({
        data: {
          to: toStr,
          cc: params.cc || null,
          subject: params.subject,
          template: params.template,
          htmlPreview: params.html.slice(0, 8000),
          textBody: params.text.slice(0, 4000),
          status: 'NOT_CONFIGURED',
          errorMessage: 'Serveur SMTP non configuré (veuillez renseigner les identifiants dans Paramètres SMTP ou .env).',
          entityType: params.entityType || null,
          entityId: params.entityId || null,
          sentByEmail: params.sentByEmail || null
        }
      });
      logger.warn('MAIL', `SMTP non configuré — courriel non envoyé à ${toStr} (${params.template}).`, {
        template: params.template,
        logId: log.id
      });
      return {
        sent: false,
        notConfigured: true,
        logId: log.id,
        error: 'Serveur SMTP non configuré.'
      };
    }

    if (!cfg.isActive) {
      return {
        sent: false,
        error: 'Le serveur SMTP est actuellement désactivé dans Administration → Paramètres.'
      };
    }

    const transporter = this.createTransporter(cfg);
    const safeFromName = cfg.fromName.replace(/<[^>]*>/g, '').replace(/"/g, '').trim() || 'GFASC Inc.';
    const fromHeader = `"${safeFromName}" <${cfg.fromEmail}>`;

    try {
      const info = await transporter.sendMail({
        from: fromHeader,
        to: toStr,
        ...(params.cc ? { cc: params.cc } : {}),
        ...(cfg.replyTo ? { replyTo: cfg.replyTo } : {}),
        subject: params.subject,
        text: params.text,
        html: params.html
      });

      const log = await prisma.emailLog.create({
        data: {
          to: toStr,
          cc: params.cc || null,
          subject: params.subject,
          template: params.template,
          htmlPreview: params.html.slice(0, 8000),
          textBody: params.text.slice(0, 4000),
          status: 'SENT',
          messageId: info.messageId || null,
          entityType: params.entityType || null,
          entityId: params.entityId || null,
          sentByEmail: params.sentByEmail || null
        }
      });

      logger.info('MAIL', `Courriel envoyé (${params.template}) -> ${toStr}`, {
        template: params.template,
        messageId: info.messageId,
        logId: log.id
      });

      return { sent: true, messageId: info.messageId, logId: log.id };
    } catch (err: any) {
      const errMsg = err?.message || 'Erreur SMTP lors de l’expédition du courriel.';
      const log = await prisma.emailLog.create({
        data: {
          to: toStr,
          cc: params.cc || null,
          subject: params.subject,
          template: params.template,
          htmlPreview: params.html.slice(0, 8000),
          textBody: params.text.slice(0, 4000),
          status: 'FAILED',
          errorMessage: errMsg,
          entityType: params.entityType || null,
          entityId: params.entityId || null,
          sentByEmail: params.sentByEmail || null
        }
      });
      logger.error('MAIL', `Échec SMTP [${cfg.source} ${cfg.host}:${cfg.port} / ${cfg.username}] vers ${toStr}: ${errMsg}`, {
        template: params.template,
        source: cfg.source,
        host: cfg.host,
        port: cfg.port,
        logId: log.id
      });
      return { sent: false, error: errMsg, logId: log.id };
    }
  }

  /**
   * Crée une notification réelle en base PostgreSQL pour un utilisateur ou un rôle
   */
  async createNotification(opts: {
    userId?: string;
    role?: UserRole;
    title: string;
    body: string;
    category?: string;
    channel?: string;
    link?: string;
    metadata?: Record<string, any>;
  }) {
    try {
      return await prisma.notification.create({
        data: {
          userId: opts.userId || null,
          role: opts.role || null,
          title: opts.title,
          body: opts.body,
          category: opts.category || 'SYSTEM',
          channel: opts.channel || 'IN_APP',
          status: 'SENT',
          link: opts.link || null,
          metadata: opts.metadata ?? undefined
        }
      });
    } catch (err) {
      console.error('[MailService] Erreur création notification:', err);
      return null;
    }
  }

  /**
   * 1. Code OTP de vérification d'adresse e-mail candidat
   */
  async sendVerificationCode(opts: { email: string; code: string; firstName?: string }) {
    const greeting = opts.firstName ? `Bonjour ${escapeHtml(opts.firstName)},` : 'Bonjour,';
    const html = wrapInstitutionalHtml(
      'Vérification de votre adresse courriel',
      'AUTHENTIFICATION CANDIDAT',
      `
        <p>${greeting}</p>
        <p>Vous avez créé votre compte sur la plateforme <strong>GFASC Inc.</strong> pour initier une demande de Rapport de Vérification Documentaire (RVD).</p>
        <p>Veuillez saisir le code de confirmation à 6 chiffres ci-dessous (valable 15 minutes) :</p>
        <div style="background: #f1f5f9; border: 2px dashed #94a3b8; border-radius: 10px; padding: 20px; text-align: center; margin: 22px 0;">
          <span style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 32px; font-weight: 800; letter-spacing: 8px; color: #0284c7;">
            ${escapeHtml(opts.code)}
          </span>
        </div>
        <p style="font-size: 12px; color: #64748b;">Si vous n'êtes pas à l'origine de cette demande, veuillez ignorer ce message.</p>
      `
    );

    const text = `${opts.firstName ? `Bonjour ${opts.firstName},` : 'Bonjour,'}\n\nVotre code de vérification GFASC Inc. est : ${opts.code}\nCe code expire dans 15 minutes.`;

    return this.sendMail({
      to: opts.email,
      subject: `GFASC Inc. — Code de vérification : ${opts.code}`,
      html,
      text,
      template: 'CANDIDATE_EMAIL_VERIFICATION',
      entityType: 'CandidateProfile',
      entityId: opts.email
    });
  }

  /**
   * 2. Accusé d'enregistrement KYB d'une banque + Alerte Administration GFASC
   */
  async sendBankRegistrationReceived(opts: {
    bankName: string;
    kybReference: string;
    email: string;
    contactName: string;
    swiftCode: string;
    country: string;
  }) {
    const bankHtml = wrapInstitutionalHtml(
      'Accusé de réception — Dossier d’agrément KYB Banque',
      'RÉSEAU BANCAIRE PARTENAIRE',
      `
        <p>Bonjour <strong>${escapeHtml(opts.contactName)}</strong>,</p>
        <p>Nous accusons bonne réception de la demande d'accréditation KYB soumise pour l'établissement bancaire <strong>${escapeHtml(opts.bankName)}</strong>.</p>
        <div style="background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 16px; margin: 18px 0; font-size: 13px;">
          <div><strong>Référence KYB :</strong> ${escapeHtml(opts.kybReference)}</div>
          <div><strong>Code SWIFT / BIC :</strong> ${escapeHtml(opts.swiftCode)}</div>
          <div><strong>Pays :</strong> ${escapeHtml(opts.country)}</div>
          <div><strong>Statut actuel :</strong> En attente de validation par l'Administration GFASC Inc.</div>
        </div>
        <p>L'accès à votre Portail Organisation Bancaire sera activé dès l'examen favorable et l'approbation de votre agrément bancaire par notre direction de la conformité.</p>
      `
    );

    const bankResult = await this.sendMail({
      to: opts.email,
      subject: `[GFASC Inc.] Réception demande KYB Banque — ${opts.bankName} (${opts.kybReference})`,
      html: bankHtml,
      text: `Bonjour ${opts.contactName},\n\nVotre demande KYB pour ${opts.bankName} (${opts.kybReference}) est enregistrée et en attente de validation par GFASC Inc.`,
      template: 'BANK_KYB_RECEIVED',
      entityType: 'BankInstitution',
      entityId: opts.kybReference
    });

    const cfg = await this.getEffectiveConfig();
    if (cfg.adminNotifyEmail) {
      const adminHtml = wrapInstitutionalHtml(
        'Nouvelle banque partenaire en attente de validation KYB',
        'ADMINISTRATION GFASC · ACTION REQUISE',
        `
          <p>Une nouvelle demande d'enrôlement bancaire vient d'être déposée sur la plateforme :</p>
          <div style="background: #fffbeb; border: 1px solid #fcd34d; border-radius: 8px; padding: 16px; margin: 16px 0; font-size: 13px;">
            <div><strong>Banque :</strong> ${escapeHtml(opts.bankName)}</div>
            <div><strong>Référence KYB :</strong> ${escapeHtml(opts.kybReference)}</div>
            <div><strong>SWIFT / BIC :</strong> ${escapeHtml(opts.swiftCode)} (${escapeHtml(opts.country)})</div>
            <div><strong>Officier Conformité :</strong> ${escapeHtml(opts.contactName)} (${escapeHtml(opts.email)})</div>
          </div>
          <p><a href="${escapeHtml(config.frontendUrl)}/admin/partners" style="display:inline-block; background:#0284c7; color:#ffffff; padding:10px 18px; border-radius:8px; text-decoration:none; font-weight:700;">Examiner la demande KYB dans la Console Admin</a></p>
        `
      );

      await this.sendMail({
        to: cfg.adminNotifyEmail,
        subject: `[Action Admin] Nouvelle banque à valider : ${opts.bankName} (${opts.kybReference})`,
        html: adminHtml,
        text: `Nouvelle demande KYB banque : ${opts.bankName} (${opts.kybReference}) - ${opts.email}`,
        template: 'ADMIN_BANK_KYB_ALERT',
        entityType: 'BankInstitution',
        entityId: opts.kybReference
      });
    }

    return bankResult;
  }

  /**
   * 3. Décision de l'Administration GFASC sur l'agrément KYB d'une banque
   */
  async sendBankApprovalDecision(opts: {
    bankName: string;
    email: string;
    contactName: string;
    status: 'ACTIVE' | 'REJECTED' | 'SUSPENDED';
    reason?: string;
    kybReference?: string;
  }) {
    const approved = opts.status === 'ACTIVE';
    const suspended = opts.status === 'SUSPENDED';
    const title = approved
      ? 'Agrément KYB Approuvé — Accès Portail Bancaire Activé'
      : suspended
        ? 'Accès Organisation Bancaire Suspendu'
        : 'Décision sur votre demande d’agrément KYB';

    const statusBadgeColor = approved ? '#059669' : suspended ? '#d97706' : '#dc2626';
    const loginUrl = `${config.frontendUrl}/bank/login`;

    const html = wrapInstitutionalHtml(
      title,
      'CONFORMITÉ & ACCRÉDITATION KYB',
      `
        <p>Bonjour <strong>${escapeHtml(opts.contactName || opts.bankName)}</strong>,</p>
        <p>La Direction de la Conformité de <strong>GFASC Inc.</strong> a statué sur le dossier de l'établissement <strong>${escapeHtml(opts.bankName)}</strong>${opts.kybReference ? ` (${escapeHtml(opts.kybReference)})` : ''} :</p>
        <div style="margin: 18px 0; padding: 14px 18px; border-radius: 8px; border-left: 4px solid ${statusBadgeColor}; background: #f8fafc;">
          <strong style="color: ${statusBadgeColor}; font-size: 15px;">
            ${approved ? 'BANQUE ACCRÉDITÉE & ACTIVE' : suspended ? 'ACCÈS BANQUE SUSPENDU' : 'DEMANDE REJETÉE'}
          </strong>
          ${opts.reason ? `<p style="margin: 8px 0 0 0; font-size: 13px;"><strong>Motif / Observations :</strong> ${escapeHtml(opts.reason)}</p>` : ''}
        </div>
        ${approved
        ? `<p>Votre établissement bancaire est désormais actif dans le référentiel officiel et peut recevoir, auditer et certifier les dossiers de preuves de fonds des candidats.</p>
               <p><a href="${escapeHtml(loginUrl)}" style="display:inline-block; background:#0f172a; color:#ffffff; padding:11px 20px; border-radius:8px; text-decoration:none; font-weight:700;">Se connecter au Portail Banque</a></p>`
        : `<p>Pour toute précision complémentaire ou réexamen de votre dossier, veuillez répondre à la direction de la conformité GFASC Inc.</p>`
      }
      `
    );

    return this.sendMail({
      to: opts.email,
      subject: `[GFASC Inc.] ${title} — ${opts.bankName}`,
      html,
      text: `${title}\nÉtablissement: ${opts.bankName}\nStatut: ${opts.status}${opts.reason ? `\nMotif: ${opts.reason}` : ''}`,
      template: 'BANK_APPROVAL_DECISION',
      entityType: 'BankInstitution',
      entityId: opts.kybReference || opts.bankName
    });
  }

  /**
   * 4. Création d'un nouvel agent / officier de conformité dans une organisation bancaire
   */
  async sendBankAgentInvited(opts: {
    bankName: string;
    email: string;
    fullName: string;
    invitedBy: string;
  }) {
    const loginUrl = `${config.frontendUrl}/bank/login`;
    const html = wrapInstitutionalHtml(
      'Activation d’un compte Officier de Conformité Bancaire',
      'ORGANISATION BANCAIRE',
      `
        <p>Bonjour <strong>${escapeHtml(opts.fullName)}</strong>,</p>
        <p>Votre compte d'officier de conformité vient d'être créé au sein de l'organisation <strong>${escapeHtml(opts.bankName)}</strong> par ${escapeHtml(opts.invitedBy)}.</p>
        <p>Vous êtes désormais habilité à consulter les mandats signés, examiner les relevés bancaires 6 mois et émettre les lettres de confirmation bancaire (BCL) sur le Portail Banque GFASC Inc.</p>
        <p><a href="${escapeHtml(loginUrl)}" style="display:inline-block; background:#0284c7; color:#ffffff; padding:11px 20px; border-radius:8px; text-decoration:none; font-weight:700;">Accéder au Portail Banque</a></p>
      `
    );

    return this.sendMail({
      to: opts.email,
      subject: `[GFASC Inc.] Accès Portail Banque activé — ${opts.bankName}`,
      html,
      text: `Bonjour ${opts.fullName}, votre compte agent bancaire pour ${opts.bankName} est actif sur ${loginUrl}.`,
      template: 'BANK_AGENT_CREATED',
      entityType: 'User',
      entityId: opts.email
    });
  }

  /**
   * 5. Notification au candidat & à sa banque après paiement et transmission du dossier complet
   */
  async sendCandidateFileSubmittedToBank(opts: {
    candidateEmail: string;
    candidateName: string;
    caseReference: string;
    bankName: string;
    bankEmails: string[];
    school: string;
    accountNumber: string;
  }) {
    const candHtml = wrapInstitutionalHtml(
      'Dossier complet transmis à votre institution bancaire',
      'SUIVI CANDIDAT · ÉTAPE 4 VALIDÉE',
      `
        <p>Bonjour <strong>${escapeHtml(opts.candidateName)}</strong>,</p>
        <p>Vos pièces justificatives (relevé bancaire sur 6 mois, attestation de solde et pièces d'identité) ainsi que le règlement des frais de traitement ont été validés.</p>
        <div style="background:#f8fafc; border:1px solid #cbd5e1; border-radius:8px; padding:16px; margin:16px 0; font-size:13px;">
          <div><strong>Référence dossier :</strong> ${escapeHtml(opts.caseReference)}</div>
          <div><strong>Banque destinataire :</strong> ${escapeHtml(opts.bankName)}</div>
          <div><strong>Établissement d'accueil :</strong> ${escapeHtml(opts.school)}</div>
        </div>
        <p>Votre banque partenaire procède actuellement à l'authentification à la source et à l'émission de votre Lettre de Confirmation Bancaire (BCL).</p>
      `
    );

    await this.sendMail({
      to: opts.candidateEmail,
      subject: `[GFASC Inc.] Dossier ${opts.caseReference} transmis à ${opts.bankName}`,
      html: candHtml,
      text: `Votre dossier ${opts.caseReference} a été transmis à ${opts.bankName}.`,
      template: 'CANDIDATE_SUBMITTED_TO_BANK',
      entityType: 'CandidateApplication',
      entityId: opts.caseReference
    });

    if (opts.bankEmails.length > 0) {
      const bankHtml = wrapInstitutionalHtml(
        'Nouveau dossier candidat à vérifier (BCL requise)',
        'PORTAIL BANQUE · VÉRIFICATION FINANCIÈRE',
        `
          <p>Madame, Monsieur,</p>
          <p>Un nouveau dossier de preuve de fonds avec mandat signé et pièces justificatives complètes a été assigné à <strong>${escapeHtml(opts.bankName)}</strong> :</p>
          <div style="background:#eff6ff; border:1px solid #bfdbfe; border-radius:8px; padding:16px; margin:16px 0; font-size:13px;">
            <div><strong>Référence dossier :</strong> ${escapeHtml(opts.caseReference)}</div>
            <div><strong>Candidat :</strong> ${escapeHtml(opts.candidateName)}</div>
            <div><strong>Compte déclaré :</strong> ${escapeHtml(opts.accountNumber)}</div>
          </div>
          <p><a href="${escapeHtml(config.frontendUrl)}/bank/verifications" style="display:inline-block; background:#0284c7; color:#ffffff; padding:11px 20px; border-radius:8px; text-decoration:none; font-weight:700;">Auditer le dossier sur le Portail Banque</a></p>
        `
      );

      await this.sendMail({
        to: opts.bankEmails,
        subject: `[GFASC Inc.] Nouveau dossier à auditer : ${opts.caseReference} (${opts.candidateName})`,
        html: bankHtml,
        text: `Nouveau dossier ${opts.caseReference} pour ${opts.candidateName} en attente d'audit bancaire.`,
        template: 'BANK_NEW_CASE_ASSIGNED',
        entityType: 'CandidateApplication',
        entityId: opts.caseReference
      });
    }
  }

  /**
   * 6. Décision de la banque partenaire (BCL validée ou dossier rejeté) -> Candidat + Admin GFASC
   */
  async sendBankValidationDecision(opts: {
    candidateEmail: string;
    candidateName: string;
    caseReference: string;
    bankName: string;
    status: 'BANK_VERIFIED' | 'REJECTED';
    cadBalance?: number;
    bclRef?: string;
    reason?: string;
    comment?: string;
  }) {
    const verified = opts.status === 'BANK_VERIFIED';
    const subject = verified
      ? `[GFASC Inc.] Vérification bancaire confirmée — ${opts.caseReference}`
      : `[GFASC Inc.] Décision bancaire sur votre dossier ${opts.caseReference}`;

    const html = wrapInstitutionalHtml(
      verified ? 'Lettre de Confirmation Bancaire (BCL) émise' : 'Signalement / Rejet bancaire du dossier',
      'OPÉRATIONS BANCAIRES',
      verified
        ? `
          <p>Bonjour <strong>${escapeHtml(opts.candidateName)}</strong>,</p>
          <p>Votre établissement bancaire <strong>${escapeHtml(opts.bankName)}</strong> a certifié la disponibilité de vos fonds et transmis la Lettre de Confirmation Bancaire (BCL) à GFASC Inc.</p>
          <div style="background:#ecfdf5; border:1px solid #6ee7b7; border-radius:8px; padding:16px; margin:16px 0; font-size:13px;">
            <div><strong>Dossier :</strong> ${escapeHtml(opts.caseReference)}</div>
            ${opts.bclRef ? `<div><strong>Référence BCL :</strong> ${escapeHtml(opts.bclRef)}</div>` : ''}
            ${opts.cadBalance !== undefined ? `<div><strong>Solde certifié (CAD) :</strong> ${opts.cadBalance.toLocaleString('fr-CA', { minimumFractionDigits: 2 })} $ CAD</div>` : ''}
          </div>
          <p>Votre dossier passe désormais en revue finale par l'Administration GFASC Inc. pour l'émission de votre Rapport de Vérification Documentaire (RVD).</p>
        `
        : `
          <p>Bonjour <strong>${escapeHtml(opts.candidateName)}</strong>,</p>
          <p>L'établissement bancaire <strong>${escapeHtml(opts.bankName)}</strong> n'a pas pu valider votre dossier <strong>${escapeHtml(opts.caseReference)}</strong>.</p>
          <div style="background:#fef2f2; border:1px solid #fca5a5; border-radius:8px; padding:16px; margin:16px 0; font-size:13px;">
            <div><strong>Motif :</strong> ${escapeHtml(opts.reason || 'Non précisé')}</div>
            ${opts.comment ? `<div style="margin-top:6px;"><strong>Précisions :</strong> ${escapeHtml(opts.comment)}</div>` : ''}
          </div>
        `
    );

    await this.sendMail({
      to: opts.candidateEmail,
      subject,
      html,
      text: `${subject}\nBanque: ${opts.bankName}\nStatut: ${opts.status}`,
      template: 'BANK_CASE_DECISION',
      entityType: 'CandidateApplication',
      entityId: opts.caseReference
    });

    const cfg = await this.getEffectiveConfig();
    if (cfg.adminNotifyEmail) {
      await this.sendMail({
        to: cfg.adminNotifyEmail,
        subject: `[GFASC Admin] Décision banque (${opts.status}) — ${opts.caseReference}`,
        html,
        text: `Décision banque ${opts.bankName} pour ${opts.caseReference}: ${opts.status}`,
        template: 'ADMIN_BANK_CASE_DECISION',
        entityType: 'CandidateApplication',
        entityId: opts.caseReference
      });
    }
  }

  /**
   * 7. Décision finale de l'Administration GFASC (Certification RVD/AVF, Revue, Suspension, Rejet)
   */
  async sendAdminFinalDecision(opts: {
    candidateEmail: string;
    candidateName: string;
    caseReference: string;
    status: string;
    certificateRef?: string;
    certificateHash?: string;
    reason?: string;
  }) {
    const isCompleted = opts.status === 'COMPLETED';
    const subject = isCompleted
      ? `[GFASC Inc.] Attestation RVD officielle délivrée — ${opts.certificateRef || opts.caseReference}`
      : `[GFASC Inc.] Mise à jour de votre dossier ${opts.caseReference} (${opts.status})`;

    const html = wrapInstitutionalHtml(
      isCompleted ? 'Attestation RVD Officielle Délivrée' : 'Mise à jour du statut de votre dossier',
      'ADMINISTRATION CENTRALE GFASC INC.',
      isCompleted
        ? `
          <p>Bonjour <strong>${escapeHtml(opts.candidateName)}</strong>,</p>
          <p>Votre dossier <strong>${escapeHtml(opts.caseReference)}</strong> a été formellement certifié conforme par GFASC Inc.</p>
          <div style="background:#ecfdf5; border:1px solid #6ee7b7; border-radius:8px; padding:16px; margin:16px 0; font-size:13px;">
            <div><strong>Référence Attestation RVD :</strong> ${escapeHtml(opts.certificateRef || opts.caseReference)}</div>
            ${opts.certificateHash ? `<div><strong>Sceau cryptographique :</strong> ${escapeHtml(opts.certificateHash)}</div>` : ''}
          </div>
          <p><a href="${escapeHtml(config.frontendUrl)}/candidate/verification/result" style="display:inline-block; background:#059669; color:#ffffff; padding:11px 20px; border-radius:8px; text-decoration:none; font-weight:700;">Télécharger mon Attestation Officielle</a></p>
        `
        : `
          <p>Bonjour <strong>${escapeHtml(opts.candidateName)}</strong>,</p>
          <p>Le statut de votre dossier <strong>${escapeHtml(opts.caseReference)}</strong> a été mis à jour : <strong>${escapeHtml(opts.status)}</strong>.</p>
          ${opts.reason ? `<p><strong>Observations :</strong> ${escapeHtml(opts.reason)}</p>` : ''}
        `
    );

    return this.sendMail({
      to: opts.candidateEmail,
      subject,
      html,
      text: `Dossier ${opts.caseReference} -> ${opts.status}${opts.certificateRef ? ` (${opts.certificateRef})` : ''}`,
      template: 'ADMIN_FINAL_DECISION',
      entityType: 'CandidateApplication',
      entityId: opts.caseReference
    });
  }

  /**
   * 8. Demande de compléments / clarification émise par la banque partenaire
   */
  async sendBankClarificationRequested(opts: {
    candidateEmail: string;
    candidateName: string;
    caseReference: string;
    bankName: string;
    reason: string;
    message: string;
    requiredDocuments?: string[];
  }) {
    const docsHtml =
      opts.requiredDocuments && opts.requiredDocuments.length > 0
        ? `<div style="margin-top:10px;"><strong>Pièces complémentaires demandées :</strong><ul style="margin:6px 0 0 18px; padding:0;">${opts.requiredDocuments
          .map(d => `<li>${escapeHtml(d)}</li>`)
          .join('')}</ul></div>`
        : '';

    const html = wrapInstitutionalHtml(
      'Demande de pièces ou précisions complémentaires (Banque)',
      'CONFORMITÉ BANCAIRE · ACTION REQUISE',
      `
        <p>Bonjour <strong>${escapeHtml(opts.candidateName)}</strong>,</p>
        <p>L’institution bancaire <strong>${escapeHtml(opts.bankName)}</strong> examine votre dossier <strong>${escapeHtml(opts.caseReference)}</strong> et requiert des éléments complémentaires avant de pouvoir émettre votre Lettre de Confirmation Bancaire (BCL).</p>
        <div style="background:#fffbeb; border:1px solid #fcd34d; border-radius:8px; padding:16px; margin:16px 0; font-size:13px;">
          <div><strong>Motif principal :</strong> ${escapeHtml(opts.reason)}</div>
          <div style="margin-top:8px;"><strong>Instructions de la banque :</strong><br />${escapeHtml(opts.message).replace(/\n/g, '<br />')}</div>
          ${docsHtml}
        </div>
        <p><a href="${escapeHtml(config.frontendUrl)}/candidate/documents" style="display:inline-block; background:#d97706; color:#ffffff; padding:11px 20px; border-radius:8px; text-decoration:none; font-weight:700;">Déposer les compléments sur mon espace</a></p>
      `
    );

    await this.sendMail({
      to: opts.candidateEmail,
      subject: `[GFASC Inc.] Action requise : complément demandé par ${opts.bankName} (${opts.caseReference})`,
      html,
      text: `Dossier ${opts.caseReference} suspendu pour complément par ${opts.bankName}.\nMotif : ${opts.reason}\nInstructions : ${opts.message}`,
      template: 'BANK_CLARIFICATION_REQUESTED',
      entityType: 'CandidateApplication',
      entityId: opts.caseReference
    });

    const cfg = await this.getEffectiveConfig();
    if (cfg.adminNotifyEmail) {
      await this.sendMail({
        to: cfg.adminNotifyEmail,
        subject: `[GFASC Admin] Demande de complément banque — ${opts.caseReference}`,
        html,
        text: `Banque ${opts.bankName} a suspendu ${opts.caseReference} (${opts.reason}).`,
        template: 'ADMIN_BANK_CLARIFICATION_ALERT',
        entityType: 'CandidateApplication',
        entityId: opts.caseReference
      });
    }
  }

  /**
   * 9. Envoi d'un courriel personnalisé depuis la plateforme (Admin / Banque)
   */
  async sendCustomEmail(opts: {
    to: string;
    cc?: string;
    subject: string;
    body: string;
    sentByEmail: string;
    entityType?: string;
    entityId?: string;
  }) {
    const safeParagraphs = opts.body
      .split(/\n{2,}/)
      .map(p => `<p style="margin:0 0 12px 0;">${escapeHtml(p).replace(/\n/g, '<br />')}</p>`)
      .join('');

    const html = wrapInstitutionalHtml(
      opts.subject,
      'MESSAGERIE INSTITUTIONNELLE GFASC INC.',
      `
        ${safeParagraphs}
        <hr style="border:none; border-top:1px solid #e2e8f0; margin:18px 0;" />
        <p style="font-size:12px; color:#64748b; margin:0;">
          Message transmis via le serveur de messagerie GFASC Inc. par <strong>${escapeHtml(opts.sentByEmail)}</strong>.
        </p>
      `
    );

    return this.sendMail({
      to: opts.to,
      cc: opts.cc,
      subject: opts.subject,
      html,
      text: opts.body,
      template: 'CUSTOM_MESSAGE',
      entityType: opts.entityType,
      entityId: opts.entityId,
      sentByEmail: opts.sentByEmail
    });
  }

  /**
   * 10. Code de confirmation e-mail à 6 chiffres lors de l'inscription (Banque, Autorité, Candidat)
   */
  async sendEntityRegistrationConfirmationCode(opts: {
    email: string;
    fullName: string;
    entityLabel: string;
    institutionName?: string;
    reference: string;
    code: string;
    expiresMinutes?: number;
  }) {
    const minutes = opts.expiresMinutes ?? 10;
    const html = wrapInstitutionalHtml(
      `Confirmation d’inscription — ${opts.entityLabel}`,
      `CONFIRMATION E-MAIL · ${opts.entityLabel.toUpperCase()}`,
      `
        <p>Bonjour <strong>${escapeHtml(opts.fullName)}</strong>,</p>
        <p>Votre demande d’inscription sur la plateforme <strong>GFASC Inc.</strong>${opts.institutionName ? ` pour <strong>${escapeHtml(opts.institutionName)}</strong>` : ''} a bien été enregistrée.</p>
        <p>Avant de passer à l’étape suivante, veuillez confirmer votre adresse courriel en saisissant le code confidentiel à 6 chiffres ci-dessous (valable ${minutes} minutes) :</p>
        <div style="background: #f1f5f9; border: 2px dashed #0284c7; border-radius: 10px; padding: 20px; text-align: center; margin: 22px 0;">
          <span style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 34px; font-weight: 800; letter-spacing: 8px; color: #0f172a;">
            ${escapeHtml(opts.code)}
          </span>
        </div>
        <div style="background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 14px; font-size: 13px; margin: 16px 0;">
          <div><strong>Espace concerné :</strong> ${escapeHtml(opts.entityLabel)}</div>
          ${opts.institutionName ? `<div><strong>Organisation :</strong> ${escapeHtml(opts.institutionName)}</div>` : ''}
          <div><strong>Référence dossier :</strong> ${escapeHtml(opts.reference)}</div>
        </div>
        <p style="font-size: 12px; color: #64748b;">Ne partagez jamais ce code. Si vous n’êtes pas à l’origine de cette inscription, ignorez simplement ce message.</p>
      `
    );

    const text = `Bonjour ${opts.fullName},\n\nVotre code de confirmation d'inscription GFASC Inc. (${opts.entityLabel} — Réf. ${opts.reference}) est : ${opts.code}\nCe code expire dans ${minutes} minutes.`;

    return this.sendMail({
      to: opts.email,
      subject: `[GFASC Inc.] Code de confirmation d’inscription (${opts.code}) — ${opts.entityLabel}`,
      html,
      text,
      template: 'ENTITY_REGISTRATION_OTP',
      entityType: opts.entityLabel,
      entityId: opts.reference
    });
  }

  /**
   * 11. Code d'authentification multi-facteurs (MFA) lors de la connexion de chaque entité
   */
  async sendMfaLoginCode(opts: {
    email: string;
    fullName: string;
    entityLabel: string;
    code: string;
    ipAddress?: string;
    expiresMinutes?: number;
  }) {
    const minutes = opts.expiresMinutes ?? 10;
    const html = wrapInstitutionalHtml(
      `Code de connexion sécurisée (MFA) — ${opts.entityLabel}`,
      `AUTHENTIFICATION MULTI-FACTEURS · ${opts.entityLabel.toUpperCase()}`,
      `
        <p>Bonjour <strong>${escapeHtml(opts.fullName)}</strong>,</p>
        <p>Une tentative de connexion à votre espace <strong>${escapeHtml(opts.entityLabel)}</strong> sur <strong>GFASC Inc.</strong> nécessite une confirmation par code de sécurité.</p>
        <p>Saisissez le code à usage unique ci-dessous pour finaliser votre connexion (valable ${minutes} minutes) :</p>
        <div style="background: #0f172a; border: 2px solid #c8922a; border-radius: 10px; padding: 20px; text-align: center; margin: 22px 0;">
          <span style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 34px; font-weight: 800; letter-spacing: 8px; color: #facc15;">
            ${escapeHtml(opts.code)}
          </span>
        </div>
        <div style="background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px 14px; font-size: 12px; color: #475569;">
          <div><strong>Portail :</strong> ${escapeHtml(opts.entityLabel)}</div>
          <div><strong>Date / Heure :</strong> ${escapeHtml(new Date().toLocaleString('fr-FR'))}</div>
          ${opts.ipAddress ? `<div><strong>Origine réseau :</strong> ${escapeHtml(opts.ipAddress)}</div>` : ''}
        </div>
        <p style="font-size: 12px; color: #dc2626; margin-top: 14px;"><strong>Sécurité :</strong> Si vous n’êtes pas à l’origine de cette connexion, changez immédiatement votre mot de passe et contactez l’équipe GFASC Inc.</p>
      `
    );

    const text = `Bonjour ${opts.fullName},\n\nVotre code de connexion sécurisée (MFA) GFASC Inc. pour ${opts.entityLabel} est : ${opts.code}\nCe code expire dans ${minutes} minutes.`;

    return this.sendMail({
      to: opts.email,
      subject: `[GFASC Inc.] Code de connexion sécurisée : ${opts.code}`,
      html,
      text,
      template: 'MFA_LOGIN_CODE',
      entityType: opts.entityLabel,
      entityId: opts.email
    });
  }

  /**
   * 12. Accusé d'accréditation Autorité / Consulat après confirmation e-mail + Envoi de la Clé Souveraine
   */
  async sendAuthorityAccreditationEmail(opts: {
    email: string;
    officerName: string;
    institutionName: string;
    badgeNumber: string;
    accreditationRef: string;
    status: 'PENDING_CONFIRMED' | 'ACTIVE' | 'KEY_ROTATED' | 'SUSPENDED' | 'REJECTED';
    accessKey?: string;
    clearanceLevel?: string;
    reason?: string;
  }) {
    const loginUrl = `${config.frontendUrl}/authority/login`;
    const isKeyEvent = opts.status === 'ACTIVE' || opts.status === 'KEY_ROTATED';
    const title =
      opts.status === 'PENDING_CONFIRMED'
        ? 'Demande d’accréditation confirmée et transmise à GFASC'
        : opts.status === 'ACTIVE'
          ? 'Accréditation Autorité Activée — Vos Accès Officiels'
          : opts.status === 'KEY_ROTATED'
            ? 'Renouvellement de votre Clé d’Accès Autorité'
            : opts.status === 'SUSPENDED'
              ? 'Accès Autorité Temporairement Suspendu'
              : 'Décision concernant votre demande d’accréditation';

    const keyBlock = opts.accessKey
      ? `
        <div style="background: #0f172a; border: 2px solid #c8922a; border-radius: 10px; padding: 18px; margin: 18px 0; color: #f8fafc;">
          <div style="font-size: 11px; text-transform: uppercase; letter-spacing: 0.1em; color: #facc15; font-weight: 700; margin-bottom: 8px;">
            Clé d’Habilitation Officielle (Confidentielle)
          </div>
          <div style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 16px; font-weight: 800; color: #fde047; word-break: break-all;">
            ${escapeHtml(opts.accessKey)}
          </div>
          <div style="font-size: 11px; color: #cbd5e1; margin-top: 8px;">
            Conservez cette clé en lieu sûr. Elle vous sera demandée avec votre badge (${escapeHtml(opts.badgeNumber)}) et un code e-mail à chaque connexion.
          </div>
        </div>
      `
      : '';

    const html = wrapInstitutionalHtml(
      title,
      'PORTAIL AUTORITÉS, CONSULATS & GOUVERNEMENTS',
      `
        <p>Bonjour <strong>${escapeHtml(opts.officerName)}</strong>,</p>
        <p>Concernant l’institution <strong>${escapeHtml(opts.institutionName)}</strong> (Référence : <strong>${escapeHtml(opts.accreditationRef)}</strong> · Badge : <strong>${escapeHtml(opts.badgeNumber)}</strong>) :</p>
        ${opts.status === 'PENDING_CONFIRMED'
        ? `<p>Votre adresse e-mail officielle est confirmée. Votre dossier d’accréditation a été transmis à l’Administration GFASC Inc. Vous recevrez votre clé d’habilitation officielle par e-mail dès validation.</p>`
        : isKeyEvent
          ? `<p>Votre accès officiel au Portail Autorités GFASC Inc. est actif${opts.clearanceLevel ? ` (habilitation : <strong>${escapeHtml(opts.clearanceLevel)}</strong>)` : ''}.</p>
                 ${keyBlock}
                 <p><a href="${escapeHtml(loginUrl)}" style="display:inline-block; background:#0f172a; color:#facc15; padding:11px 20px; border-radius:8px; text-decoration:none; font-weight:700;">Accéder au Portail Autorités</a></p>`
          : `<p>Statut mis à jour : <strong>${escapeHtml(opts.status)}</strong>.${opts.reason ? `<br />Motif : ${escapeHtml(opts.reason)}` : ''}</p>`
      }
      `
    );

    const text = [
      `Bonjour ${opts.officerName},`,
      `${title} — ${opts.institutionName} (${opts.accreditationRef}, Badge: ${opts.badgeNumber})`,
      opts.accessKey ? `Clé d'habilitation officielle : ${opts.accessKey}` : '',
      opts.reason ? `Motif : ${opts.reason}` : '',
      isKeyEvent ? `Portail de connexion : ${loginUrl}` : ''
    ]
      .filter(Boolean)
      .join('\n\n');

    return this.sendMail({
      to: opts.email,
      subject: `[GFASC Inc.] ${title} — ${opts.institutionName}`,
      html,
      text,
      template: 'AUTHORITY_ACCREDITATION',
      entityType: 'AuthorityProfile',
      entityId: opts.accreditationRef
    });
  }
}

export const mailService = new MailService();

