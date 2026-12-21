import { Router, Request, Response, NextFunction } from 'express';
import { prisma } from '../../lib/prisma.js';
import { authenticate, requireAdminVault, requireRole } from '../../common/middlewares/auth.middleware.js';
import { sendSuccess } from '../../common/utils/response.js';
import { BadRequestError } from '../../common/errors/app-error.js';
import { UserRole } from '@prisma/client';
import { config } from '../../config/env.js';
import { mailService } from './mail.service.js';

export const adminMailRouter = Router();

adminMailRouter.use(requireAdminVault);

// GET /api/v1/admin/mail/config
adminMailRouter.get('/config', async (_req: Request, res: Response, next: NextFunction) => {
  try {
    const cfg = await mailService.getEffectiveConfig();
    sendSuccess(res, {
      source: cfg.source,
      host: cfg.host,
      port: cfg.port,
      secure: cfg.secure,
      username: cfg.username,
      hasPassword: cfg.hasPassword,
      fromName: cfg.fromName,
      fromEmail: cfg.fromEmail,
      replyTo: cfg.replyTo || '',
      adminNotifyEmail: cfg.adminNotifyEmail || '',
      rejectUnauthorized: cfg.rejectUnauthorized,
      isActive: cfg.isActive,
      lastVerifiedAt: cfg.lastVerifiedAt,
      lastVerifyStatus: cfg.lastVerifyStatus,
      lastVerifyError: cfg.lastVerifyError
    });
  } catch (err) {
    next(err);
  }
});

// PUT /api/v1/admin/mail/config
adminMailRouter.put('/config', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const actor = req.user;
    const {
      host,
      port,
      secure,
      username,
      password,
      fromName,
      fromEmail,
      replyTo,
      adminNotifyEmail,
      rejectUnauthorized,
      isActive
    } = req.body;

    if (!host || !username) {
      throw new BadRequestError('L’hôte SMTP et l’identifiant (username) sont obligatoires.');
    }

    const existing = await prisma.mailServerConfig.findUnique({ where: { id: 'default' } });
    const rawPwd = typeof password === 'string' ? password.trim() : '';
    const incomingPwd =
      rawPwd !== '' && rawPwd !== '********'
        ? rawPwd
        : existing?.password || config.smtp.password || '';

    if (!incomingPwd) {
      throw new BadRequestError('Le mot de passe ou jeton d’application SMTP est requis.');
    }

    const cleanFromName =
      String(fromName || 'GFASC Inc.')
        .replace(/<[^>]*>/g, '')
        .replace(/"/g, '')
        .trim() || 'GFASC Inc.';

    const parsedPort = Number(port) || 587;
    const saved = await prisma.mailServerConfig.upsert({
      where: { id: 'default' },
      update: {
        host: String(host).trim(),
        port: parsedPort,
        secure: typeof secure === 'boolean' ? secure : parsedPort === 465,
        username: String(username).trim(),
        password: incomingPwd,
        fromName: cleanFromName,
        fromEmail: String(fromEmail || username).trim(),
        replyTo: replyTo ? String(replyTo).trim() : null,
        adminNotifyEmail: adminNotifyEmail ? String(adminNotifyEmail).trim() : null,
        rejectUnauthorized: rejectUnauthorized !== false,
        isActive: isActive !== false,
        lastVerifiedAt: null,
        lastVerifyStatus: null,
        lastVerifyError: null,
        updatedByEmail: actor?.email || null
      },
      create: {
        id: 'default',
        host: String(host).trim(),
        port: parsedPort,
        secure: typeof secure === 'boolean' ? secure : parsedPort === 465,
        username: String(username).trim(),
        password: incomingPwd,
        fromName: cleanFromName,
        fromEmail: String(fromEmail || username).trim(),
        replyTo: replyTo ? String(replyTo).trim() : null,
        adminNotifyEmail: adminNotifyEmail ? String(adminNotifyEmail).trim() : null,
        rejectUnauthorized: rejectUnauthorized !== false,
        isActive: isActive !== false,
        updatedByEmail: actor?.email || null
      }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: actor?.email || 'admin@gfasc.ca',
        action: 'SMTP_SERVER_CONFIGURED',
        entity: 'MailServerConfig',
        entityId: `${saved.host}:${saved.port}`,
        ipAddress: req.ip || '127.0.0.1',
        metadata: {
          host: saved.host,
          port: saved.port,
          secure: saved.secure,
          fromEmail: saved.fromEmail,
          isActive: saved.isActive
        }
      }
    });

    sendSuccess(
      res,
      {
        source: 'DATABASE',
        host: saved.host,
        port: saved.port,
        secure: saved.secure,
        username: saved.username,
        hasPassword: Boolean(saved.password),
        fromName: saved.fromName,
        fromEmail: saved.fromEmail,
        replyTo: saved.replyTo || '',
        adminNotifyEmail: saved.adminNotifyEmail || '',
        rejectUnauthorized: saved.rejectUnauthorized,
        isActive: saved.isActive,
        lastVerifiedAt: null,
        lastVerifyStatus: null,
        lastVerifyError: null
      },
      'Configuration du serveur de messagerie SMTP enregistrée en base PostgreSQL.'
    );
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/admin/mail/verify
adminMailRouter.post('/verify', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const result = await mailService.verifyConnection(req.body);
    sendSuccess(res, result, result.ok ? 'Connexion au serveur SMTP réussie.' : 'Échec de connexion au serveur SMTP.');
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/admin/mail/test
adminMailRouter.post('/test', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const actor = req.user;
    const to = (req.body.to || actor?.email || '').trim();
    if (!to || !to.includes('@')) {
      throw new BadRequestError('Veuillez fournir une adresse e-mail destinataire valide pour le test.');
    }

    const resMail = await mailService.sendCustomEmail({
      to,
      subject: 'Test serveur de messagerie SMTP — GFASC Inc.',
      body: `Ceci est un courriel de test émis en direct depuis votre serveur SMTP configuré sur GFASC Inc.\n\nSi vous recevez ce message, la configuration de votre serveur de messagerie est opérationnelle.`,
      sentByEmail: actor?.email || 'admin@gfasc.ca',
      entityType: 'MailServerConfig',
      entityId: 'smtp-test'
    });

    sendSuccess(
      res,
      resMail,
      resMail.sent
        ? `Courriel de test envoyé avec succès à ${to}.`
        : `Échec de l’envoi du courriel de test : ${resMail.error || 'SMTP non configuré'}`
    );
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/admin/mail/send
adminMailRouter.post('/send', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const actor = req.user;
    const { to, cc, subject, body, entityType, entityId } = req.body;
    if (!to || !subject || !body) {
      throw new BadRequestError('Destinataire, objet et message sont obligatoires.');
    }

    const result = await mailService.sendCustomEmail({
      to: String(to).trim(),
      cc: cc ? String(cc).trim() : undefined,
      subject: String(subject).trim(),
      body: String(body),
      sentByEmail: actor?.email || 'admin@gfasc.ca',
      entityType,
      entityId
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: actor?.email || 'admin@gfasc.ca',
        action: 'EMAIL_SENT_DIRECT',
        entity: entityType || 'EmailLog',
        entityId: result.logId || String(to),
        ipAddress: req.ip || '127.0.0.1',
        metadata: { to, subject, sent: result.sent }
      }
    });

    sendSuccess(
      res,
      result,
      result.sent
        ? `Courriel envoyé avec succès à ${to}.`
        : `Courriel journalisé mais non transmis : ${result.error || 'SMTP non configuré'}`
    );
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/admin/mail/logs
adminMailRouter.get('/logs', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { status, search, page = '1', limit = '50' } = req.query as Record<string, string>;
    const take = Math.min(200, Math.max(1, parseInt(limit || '50', 10)));
    const skip = (Math.max(1, parseInt(page || '1', 10)) - 1) * take;

    const where: any = {};
    if (status) where.status = status;
    if (search) {
      where.OR = [
        { to: { contains: search, mode: 'insensitive' } },
        { subject: { contains: search, mode: 'insensitive' } },
        { template: { contains: search, mode: 'insensitive' } },
        { entityId: { contains: search, mode: 'insensitive' } }
      ];
    }

    const [logs, total] = await Promise.all([
      prisma.emailLog.findMany({ where, skip, take, orderBy: { createdAt: 'desc' } }),
      prisma.emailLog.count({ where })
    ]);

    sendSuccess(res, { logs, total, page: parseInt(page || '1', 10), limit: take });
  } catch (err) {
    next(err);
  }
});

// Routeur messagerie partagé pour Banques actives & Admin GFASC
export const messagingRouter = Router();

messagingRouter.post(
  '/send',
  authenticate,
  requireRole(UserRole.BANK_AGENT, UserRole.GFASC_ADMIN, UserRole.GFASC_OFFICER),
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const actor = req.user!;
      if (actor.role === UserRole.BANK_AGENT) {
        if (!actor.bankId) {
          throw new BadRequestError('Aucune institution bancaire associée à ce compte.');
        }
        const bank = await prisma.bankInstitution.findUnique({ where: { id: actor.bankId } });
        if (!bank || bank.status !== 'ACTIVE') {
          throw new BadRequestError('Votre banque doit être validée (ACTIVE) par GFASC Inc. avant d’envoyer des messages.');
        }
      }

      const { to, cc, subject, body, entityType, entityId } = req.body;
      if (!to || !subject || !body) {
        throw new BadRequestError('Destinataire, objet et message sont obligatoires.');
      }

      const result = await mailService.sendCustomEmail({
        to: String(to).trim(),
        cc: cc ? String(cc).trim() : undefined,
        subject: String(subject).trim(),
        body: String(body),
        sentByEmail: actor.email,
        entityType: entityType || 'DirectMessage',
        entityId: entityId || actor.bankId || actor.userId
      });

      await prisma.auditLog.create({
        data: {
          actorEmail: actor.email,
          action: 'MESSAGING_EMAIL_SENT',
          entity: entityType || 'DirectMessage',
          entityId: result.logId || String(to),
          ipAddress: req.ip || '127.0.0.1',
          metadata: { to, subject, sent: result.sent }
        }
      });

      sendSuccess(
        res,
        result,
        result.sent
          ? `Courriel envoyé avec succès à ${to}.`
          : `Message journalisé mais non envoyé : ${result.error || 'SMTP non configuré'}`
      );
    } catch (err) {
      next(err);
    }
  }
);

