import { Router, Request, Response, NextFunction } from 'express';
import crypto from 'crypto';
import { prisma } from '../../lib/prisma.js';
import { config } from '../../config/env.js';
import { requireAdminVault } from '../../common/middlewares/auth.middleware.js';
import { sendSuccess } from '../../common/utils/response.js';
import { BadRequestError, ForbiddenError, NotFoundError, UnauthorizedError } from '../../common/errors/app-error.js';
import { ApplicationStatus, AuthorityStatus, AuthorityType, BankStatus, ClearanceLevel, UserRole } from '@prisma/client';
import { mailService } from '../mail/mail.service.js';
import { logger, metricsCollector } from '../../common/observability/logger.js';
import { comparePassword, hashPassword } from '../../common/utils/password.js';
import { safeCompareSecret } from '../auth/auth.service.js';
import { buildBankConventionDocument } from '../institution/convention.template.js';
import {
  buildNoteTagForAuthority,
  CLEARANCE_PRESETS,
  extractAuthorityWindowMeta,
  extractPolicyFromProfile,
  generateAuthorityAccessKey
} from '../authority/sovereignty-policy.js';
import {
  getDatabaseOverview,
  listVaultDocuments,
  queryVaultTable,
  resolveVaultFile,
  sanitizeNoPasswords
} from './admin-vault.service.js';

const adminRouter = Router();

adminRouter.use(requireAdminVault);

// GET /api/v1/admin/session/verify — Contrôle Zero-Trust en direct de la session administrateur
adminRouter.get('/session/verify', async (req: Request, res: Response) => {
  sendSuccess(res, {
    valid: true,
    user: req.user,
    serverTime: new Date().toISOString()
  });
});

// POST /api/v1/admin/logout — Révocation / journalisation de déconnexion Console Administration
adminRouter.post('/logout', async (req: Request, res: Response, next: NextFunction) => {
  try {
    await prisma.auditLog.create({
      data: {
        actorEmail: req.user!.email,
        action: 'ADMIN_LOGOUT',
        entity: 'AdminVault',
        entityId: req.user!.sessionId || req.user!.userId,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { role: req.user!.role }
      }
    });
    sendSuccess(res, { loggedOut: true }, 'Session administrateur verrouillée.');
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/admin/security/change-password — Rotation sécurisée du mot de passe administrateur
adminRouter.post('/security/change-password', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { currentPassword, accessKey, newPassword } = req.body;
    if (!currentPassword || !accessKey || !newPassword) {
      throw new BadRequestError(
        'Le mot de passe actuel, la clé d’accès sécurisée et le nouveau mot de passe sont obligatoires.'
      );
    }

    if (!config.adminAccessKey || !safeCompareSecret(String(accessKey).trim(), config.adminAccessKey)) {
      throw new ForbiddenError('Clé d’accès sécurisée (Vault Key) invalide.', 'INVALID_ACCESS_KEY');
    }

    const pwd = String(newPassword);
    const isStrong =
      pwd.length >= 10 && /[A-Z]/.test(pwd) && /[a-z]/.test(pwd) && /[0-9]/.test(pwd) && /[^A-Za-z0-9]/.test(pwd);
    if (!isStrong) {
      throw new BadRequestError(
        'Le nouveau mot de passe doit contenir au moins 10 caractères, avec majuscule, minuscule, chiffre et caractère spécial.'
      );
    }

    const adminUser = await prisma.user.findUnique({ where: { id: req.user!.userId } });
    if (!adminUser) {
      throw new NotFoundError('Compte administrateur introuvable.');
    }

    const matches = await comparePassword(String(currentPassword), adminUser.password);
    if (!matches) {
      throw new UnauthorizedError('Le mot de passe actuel est incorrect.');
    }

    const updatedHash = await hashPassword(pwd);
    await prisma.user.update({
      where: { id: adminUser.id },
      data: { password: updatedHash }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: adminUser.email,
        action: 'ADMIN_PASSWORD_CHANGED',
        entity: 'User',
        entityId: adminUser.id,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { changedAt: new Date().toISOString() }
      }
    });

    sendSuccess(
      res,
      { updated: true },
      'Mot de passe administrateur mis à jour avec succès dans PostgreSQL.'
    );
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/admin/database/overview — Compteurs temps réel de la base PostgreSQL & stockage disque
adminRouter.get('/database/overview', async (_req: Request, res: Response, next: NextFunction) => {
  try {
    const overview = await getDatabaseOverview();
    sendSuccess(res, overview);
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/admin/database/documents — Inventaire unifié des documents et images stockés
adminRouter.get('/database/documents', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { source, search } = req.query as Record<string, string>;
    const documents = await listVaultDocuments({ source, search });
    sendSuccess(res, documents);
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/admin/database/files/:source/:id — Aperçu / téléchargement sécurisé authentifié
adminRouter.get('/database/files/:source/:id', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { source, id } = req.params;
    const forceDownload = req.query.download === '1' || req.query.download === 'true';
    const { fullPath, fileName, mimeType } = await resolveVaultFile(source, id);

    await prisma.auditLog.create({
      data: {
        actorEmail: req.user!.email,
        action: 'ADMIN_DOCUMENT_INSPECTED',
        entity: `Vault:${source}`,
        entityId: id,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { fileName, download: forceDownload }
      }
    });

    const safeDisplayName = fileName.replace(/[^a-zA-Z0-9._ -]/g, '_');
    res.removeHeader('X-Frame-Options');
    res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
    res.setHeader('Content-Type', mimeType);
    res.setHeader(
      'Content-Disposition',
      `${forceDownload ? 'attachment' : 'inline'}; filename="${safeDisplayName}"`
    );
    res.sendFile(fullPath);
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/admin/database/table/:table — Consultation paginée & filtrée de toutes les tables PostgreSQL
adminRouter.get('/database/table/:table', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { table } = req.params;
    const { search, page = '1', limit = '50' } = req.query as Record<string, string>;
    const result = await queryVaultTable({
      table,
      search,
      page: parseInt(page || '1', 10),
      limit: parseInt(limit || '50', 10)
    });
    sendSuccess(res, result);
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/admin/database/export/:table — Export JSON assaini & journalisé
adminRouter.get('/database/export/:table', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { table } = req.params;
    const result = await queryVaultTable({ table, page: 1, limit: 250 });
    const sanitized = sanitizeNoPasswords(result.rows);

    await prisma.auditLog.create({
      data: {
        actorEmail: req.user!.email,
        action: 'ADMIN_DB_EXPORT',
        entity: `Table:${table}`,
        entityId: table,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { count: sanitized.length }
      }
    });

    sendSuccess(res, {
      exportedAt: new Date().toISOString(),
      exportedBy: req.user!.email,
      table,
      count: sanitized.length,
      totalInDatabase: result.total,
      rows: sanitized
    });
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/admin/dashboard — Statistiques 100% réelles PostgreSQL (incluant graphique mensuel réel)
adminRouter.get('/dashboard', async (_req: Request, res: Response, next: NextFunction) => {
  try {
    const [
      totalApplications,
      pendingApplications,
      completedApplications,
      rejectedApplications,
      totalCandidates,
      totalBanks,
      activeBanks,
      pendingBanks,
      totalAuthorities,
      activeAuthorities,
      pendingAuthorities,
      emailsSent,
      emailsFailed,
      recentAppsDates
    ] = await Promise.all([
      prisma.candidateApplication.count(),
      prisma.candidateApplication.count({
        where: {
          status: { in: ['SUBMITTED', 'DOCUMENTS_VALIDATED', 'WAITING_BANK', 'BANK_VERIFIED', 'GFASC_REVIEW'] }
        }
      }),
      prisma.candidateApplication.count({ where: { status: 'COMPLETED' } }),
      prisma.candidateApplication.count({ where: { status: 'REJECTED' } }),
      prisma.candidateProfile.count(),
      prisma.bankInstitution.count(),
      prisma.bankInstitution.count({ where: { status: BankStatus.ACTIVE } }),
      prisma.bankInstitution.count({ where: { status: BankStatus.PENDING } }),
      prisma.authorityProfile.count(),
      prisma.authorityProfile.count({ where: { status: AuthorityStatus.ACTIVE } }),
      prisma.authorityProfile.count({ where: { status: AuthorityStatus.PENDING } }),
      prisma.emailLog.count({ where: { status: 'SENT' } }),
      prisma.emailLog.count({ where: { status: 'FAILED' } }),
      prisma.candidateApplication.findMany({
        select: { submittedAt: true, status: true }
      })
    ]);

    // Agrégation réelle sur les 6 derniers mois
    const now = new Date();
    const monthlyVolume: { month: string; received: number; completed: number }[] = [];
    for (let i = 5; i >= 0; i--) {
      const d = new Date(now.getFullYear(), now.getMonth() - i, 1);
      const y = d.getFullYear();
      const m = d.getMonth();
      const label = `${String(m + 1).padStart(2, '0')}/${String(y).slice(-2)}`;
      const inMonth = recentAppsDates.filter((a: { submittedAt: Date; status: ApplicationStatus }) => {
        const ad = new Date(a.submittedAt);
        return ad.getFullYear() === y && ad.getMonth() === m;
      });
      monthlyVolume.push({
        month: label,
        received: inMonth.length,
        completed: inMonth.filter((a: { submittedAt: Date; status: ApplicationStatus }) => a.status === 'COMPLETED').length
      });
    }

    sendSuccess(res, {
      totalApplications,
      pendingApplications,
      completedApplications,
      rejectedApplications,
      totalCandidates,
      totalBanks,
      activeBanks,
      pendingBanks,
      totalAuthorities,
      activeAuthorities,
      pendingAuthorities,
      emailsSent,
      emailsFailed,
      monthlyVolume
    });
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/admin/applications
adminRouter.get('/applications', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { status, search, page = '1', limit = '50' } = req.query as Record<string, string>;
    const skip = (Math.max(1, parseInt(page || '1', 10)) - 1) * parseInt(limit || '50', 10);

    const where: any = {};
    if (status) where.status = status;
    if (search) {
      where.OR = [
        { reference: { contains: search, mode: 'insensitive' } },
        { applicantFirstName: { contains: search, mode: 'insensitive' } },
        { applicantLastName: { contains: search, mode: 'insensitive' } },
        { bankName: { contains: search, mode: 'insensitive' } }
      ];
    }

    const [applications, total] = await Promise.all([
      prisma.candidateApplication.findMany({
        where,
        skip,
        take: parseInt(limit || '50', 10),
        orderBy: { submittedAt: 'desc' },
        include: {
          bank: { select: { id: true, name: true, swiftCode: true, country: true, status: true } },
          candidate: {
            include: { user: { select: { email: true } } }
          },
          _count: { select: { documents: true } }
        }
      }),
      prisma.candidateApplication.count({ where })
    ]);

    sendSuccess(res, {
      applications,
      total,
      page: parseInt(page || '1', 10),
      limit: parseInt(limit || '50', 10)
    });
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/admin/applications/:id — Inclut tous les documents réels (application + candidat) et bclData
adminRouter.get('/applications/:id', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const app = await prisma.candidateApplication.findFirst({
      where: { OR: [{ id: req.params.id }, { reference: req.params.id }] },
      include: {
        bank: true,
        candidate: {
          include: {
            user: { select: { id: true, email: true, createdAt: true } },
            documents: { orderBy: { uploadedAt: 'desc' } }
          }
        },
        documents: { orderBy: { uploadedAt: 'desc' } }
      }
    });
    if (!app) {
      throw new NotFoundError('Dossier introuvable en base de données.');
    }

    const seen = new Set<string>();
    const allDocs = [...(app.documents || []), ...(app.candidate?.documents || [])].filter(d => {
      if (seen.has(d.id)) return false;
      seen.add(d.id);
      return true;
    });

    sendSuccess(res, {
      ...app,
      cadBalance: app.cadBalance ? Number(app.cadBalance) : 0,
      localBalance: app.localBalance ? Number(app.localBalance) : 0,
      exchangeRate: app.exchangeRate ? Number(app.exchangeRate) : 0,
      paymentAmount: app.paymentAmount ? Number(app.paymentAmount) : 350,
      bclLetter: app.bclData || undefined,
      documents: allDocs.map(d => ({
        id: d.id,
        name: d.fileName,
        size: d.fileSize,
        type: d.mimeType,
        category: d.type,
        fileUrl: d.fileUrl,
        checksumSha256: d.checksumSha256,
        status: d.isVerified ? 'VALIDATED' : 'PENDING',
        date: d.uploadedAt.toISOString().split('T')[0],
        uploadedAt: d.uploadedAt.toISOString()
      }))
    });
  } catch (err) {
    next(err);
  }
});

// PATCH /api/v1/admin/applications/:id/status
adminRouter.patch('/applications/:id/status', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { status, reason, comment } = req.body;
    const actor = req.user!;

    const application = await prisma.candidateApplication.findFirst({
      where: { OR: [{ id: req.params.id }, { reference: req.params.id }] },
      include: {
        candidate: { include: { user: true } }
      }
    });
    if (!application) {
      throw new NotFoundError('Dossier introuvable.');
    }

    const updateData: any = {
      status: status as ApplicationStatus,
      ...(reason ? { rejectionReason: String(reason).trim() } : {}),
      ...(comment ? { rejectionComment: String(comment).trim() } : {})
    };

    if (status === ApplicationStatus.COMPLETED && !application.certificateRef) {
      const certRef = `RVD-${new Date().getFullYear()}-${String(crypto.randomInt(10000, 99999))}`;
      const issuedAt = new Date();
      const expiresAt = new Date(Date.now() + 365 * 24 * 3600 * 1000);
      const rawSeal = `${certRef}|${application.reference}|${application.applicantPassportNumber}|${issuedAt.toISOString()}`;
      const certHash =
        'SHA256-' + crypto.createHash('sha256').update(rawSeal).digest('hex').slice(0, 16).toUpperCase();

      updateData.certificateRef = certRef;
      updateData.certificateHash = certHash;
      updateData.certificateIssuedAt = issuedAt;
      updateData.certificateExpiresAt = expiresAt;
      updateData.certificateStatus = 'VALID';
    }

    const updated = await prisma.candidateApplication.update({
      where: { id: application.id },
      data: updateData
    });

    let nextStep = application.candidate.currentStep;
    if (status === 'GFASC_REVIEW') nextStep = Math.max(nextStep, 6);
    if (status === 'COMPLETED') nextStep = 7;

    if (nextStep !== application.candidate.currentStep) {
      await prisma.candidateProfile.update({
        where: { id: application.candidateId },
        data: { currentStep: nextStep }
      });
    }

    await prisma.auditLog.create({
      data: {
        actorEmail: actor.email,
        action: `ADMIN_${status}`,
        entity: 'CandidateApplication',
        entityId: updated.reference,
        ipAddress: req.ip || '127.0.0.1',
        metadata: {
          status,
          reason,
          comment,
          certificateRef: updated.certificateRef
        }
      }
    });

    const candidateEmail = application.candidate?.user?.email;
    const candidateName = `${application.applicantFirstName} ${application.applicantLastName}`;

    await mailService.createNotification({
      userId: application.candidate?.user?.id,
      title:
        status === 'COMPLETED'
          ? `Attestation RVD délivrée (${updated.certificateRef})`
          : `Mise à jour de votre dossier (${status})`,
      body:
        status === 'COMPLETED'
          ? `Félicitations ! Votre Rapport de Vérification Documentaire (${updated.certificateRef}) est prêt et vérifiable par QR code.`
          : `Décision administrative : ${status}${reason ? ` — ${reason}` : ''}`,
      category: 'GFASC_DECISION',
      link: status === 'COMPLETED' ? '/candidate/verification/result' : '/candidate/verification/status'
    });

    if (candidateEmail) {
      await mailService.sendAdminFinalDecision({
        candidateEmail,
        candidateName,
        caseReference: updated.reference,
        status,
        certificateRef: updated.certificateRef || undefined,
        certificateHash: updated.certificateHash || undefined,
        reason: reason || comment || undefined
      });
    }

    sendSuccess(res, updated, `Dossier ${updated.reference} mis à jour (${status}).`);
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/admin/candidates — Fiches complètes de tous les candidats (identité, photo caméra, pièces, dossiers, BCL, RVD)
adminRouter.get('/candidates', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { search } = req.query as Record<string, string>;
    const where: any = {};
    if (search) {
      where.OR = [
        { firstName: { contains: search, mode: 'insensitive' } },
        { lastName: { contains: search, mode: 'insensitive' } },
        { reference: { contains: search, mode: 'insensitive' } },
        { passportNumber: { contains: search, mode: 'insensitive' } },
        { phone: { contains: search, mode: 'insensitive' } },
        { user: { email: { contains: search, mode: 'insensitive' } } }
      ];
    }
    const candidates = await prisma.candidateProfile.findMany({
      where,
      include: {
        user: { select: { id: true, email: true, fullName: true, createdAt: true } },
        documents: { orderBy: { uploadedAt: 'desc' } },
        applications: {
          orderBy: { submittedAt: 'desc' },
          include: {
            bank: { select: { id: true, name: true, swiftCode: true, country: true, status: true } },
            documents: { orderBy: { uploadedAt: 'desc' } }
          }
        },
        _count: { select: { documents: true, applications: true } }
      },
      orderBy: { createdAt: 'desc' }
    });

    const mapped = candidates.map(c => ({
      ...c,
      verificationCode: undefined,
      applications: c.applications.map(a => ({
        ...a,
        cadBalance: a.cadBalance ? Number(a.cadBalance) : 0,
        localBalance: a.localBalance ? Number(a.localBalance) : 0,
        exchangeRate: a.exchangeRate ? Number(a.exchangeRate) : 0,
        paymentAmount: a.paymentAmount ? Number(a.paymentAmount) : 350
      }))
    }));
    sendSuccess(res, mapped);
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/admin/banks — Liste complète de toutes les banques + statut de signature de la Convention GFASC
adminRouter.get('/banks', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { status, search } = req.query as Record<string, string>;
    const where: any = {};
    if (status && status !== 'ALL') {
      where.status = status as BankStatus;
    }
    if (search) {
      where.OR = [
        { name: { contains: search, mode: 'insensitive' } },
        { code: { contains: search, mode: 'insensitive' } },
        { swiftCode: { contains: search, mode: 'insensitive' } },
        { kybReference: { contains: search, mode: 'insensitive' } },
        { representativeEmail: { contains: search, mode: 'insensitive' } }
      ];
    }

    const banks = await prisma.bankInstitution.findMany({
      where,
      include: {
        users: {
          select: { id: true, email: true, fullName: true, role: true, createdAt: true }
        },
        _count: {
          select: { applications: true, cases: true }
        }
      },
      orderBy: [{ status: 'asc' }, { createdAt: 'desc' }]
    });

    const bankIds = banks.map(b => b.id);
    const signLogs = bankIds.length
      ? await prisma.auditLog.findMany({
        where: {
          action: 'BANK_CONVENTION_ACCEPTED',
          entity: 'BankConvention',
          entityId: { in: bankIds }
        },
        orderBy: { timestamp: 'desc' }
      })
      : [];

    const signByBankId = new Map<string, (typeof signLogs)[number]>();
    for (const log of signLogs) {
      if (!signByBankId.has(log.entityId)) {
        signByBankId.set(log.entityId, log);
      }
    }

    const enriched = banks.map(b => {
      const signLog = signByBankId.get(b.id);
      const meta =
        signLog?.metadata && typeof signLog.metadata === 'object'
          ? (signLog.metadata as Record<string, any>)
          : {};
      const convPreview = buildBankConventionDocument(
        b,
        signLog
          ? {
            signed: true,
            signedAt: meta.signedAt || signLog.timestamp.toISOString(),
            signatoryName: meta.signatoryName || b.representativeName || signLog.actorEmail,
            signatoryTitle: meta.signatoryTitle || b.representativeTitle || 'Représentant Habilité',
            city: meta.city || '',
            signedByEmail: signLog.actorEmail,
            sealHash: meta.sealHash || undefined
          }
          : { signed: false }
      );

      return {
        ...b,
        convention: {
          conventionRef: convPreview.conventionRef,
          contractHash: convPreview.contractHash,
          ...convPreview.acceptance
        }
      };
    });

    sendSuccess(res, enriched);
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/admin/banks/:id
adminRouter.get('/banks/:id', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bank = await prisma.bankInstitution.findUnique({
      where: { id: req.params.id },
      include: {
        users: {
          select: { id: true, email: true, fullName: true, role: true, createdAt: true }
        },
        _count: {
          select: { applications: true, cases: true }
        }
      }
    });
    if (!bank) throw new NotFoundError('Banque partenaire introuvable.');
    sendSuccess(res, bank);
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/admin/banks/:id/convention — Consulter la Convention de Collaboration et son statut de signature
adminRouter.get('/banks/:id/convention', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bank = await prisma.bankInstitution.findUnique({ where: { id: req.params.id } });
    if (!bank) throw new NotFoundError('Banque partenaire introuvable.');

    const latestSign = await prisma.auditLog.findFirst({
      where: {
        action: 'BANK_CONVENTION_ACCEPTED',
        entity: 'BankConvention',
        entityId: bank.id
      },
      orderBy: { timestamp: 'desc' }
    });

    const meta = (latestSign?.metadata && typeof latestSign.metadata === 'object'
      ? latestSign.metadata
      : {}) as Record<string, any>;

    const acceptance = latestSign
      ? {
        signed: true,
        signedAt: meta.signedAt || latestSign.timestamp.toISOString(),
        signatoryName: meta.signatoryName || bank.representativeName || latestSign.actorEmail,
        signatoryTitle: meta.signatoryTitle || bank.representativeTitle || 'Représentant Habilité',
        city: meta.city || '',
        signedByEmail: latestSign.actorEmail,
        sealHash: meta.sealHash || undefined
      }
      : { signed: false };

    sendSuccess(res, buildBankConventionDocument(bank, acceptance));
  } catch (err) {
    next(err);
  }
});

// PATCH /api/v1/admin/banks/:id/review — Validation / Rejet / Suspension KYB d'une banque partenaire
adminRouter.patch('/banks/:id/review', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const actor = req.user!;
    const { status, reason } = req.body;

    if (!['ACTIVE', 'REJECTED', 'SUSPENDED'].includes(status)) {
      throw new BadRequestError('Statut de validation invalide. Valeurs attendues : ACTIVE, REJECTED, SUSPENDED.');
    }

    if ((status === 'REJECTED' || status === 'SUSPENDED') && (!reason || String(reason).trim().length < 3)) {
      throw new BadRequestError('Veuillez indiquer un motif pour le rejet ou la suspension.');
    }

    const bank = await prisma.bankInstitution.findUnique({
      where: { id: req.params.id },
      include: { users: { select: { id: true, email: true, fullName: true } } }
    });

    if (!bank) {
      throw new NotFoundError('Banque partenaire introuvable.');
    }

    const nextStatus = status as BankStatus;
    const updated = await prisma.bankInstitution.update({
      where: { id: bank.id },
      data: {
        status: nextStatus,
        reviewedByEmail: actor.email,
        reviewedAt: new Date(),
        rejectionReason: nextStatus === BankStatus.ACTIVE ? null : String(reason).trim()
      },
      include: {
        users: { select: { id: true, email: true, fullName: true, role: true, createdAt: true } },
        _count: { select: { applications: true, cases: true } }
      }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: actor.email,
        action: `BANK_KYB_${nextStatus}`,
        entity: 'BankInstitution',
        entityId: bank.kybReference || bank.code,
        ipAddress: req.ip || '127.0.0.1',
        metadata: {
          bankId: bank.id,
          bankName: bank.name,
          status: nextStatus,
          reason: updated.rejectionReason
        }
      }
    });

    const recipientEmails = new Set<string>();
    if (bank.representativeEmail) recipientEmails.add(bank.representativeEmail);
    bank.users.forEach(u => recipientEmails.add(u.email));

    let emailSent = false;
    for (const targetEmail of recipientEmails) {
      const resMail = await mailService.sendBankApprovalDecision({
        bankName: bank.name,
        email: targetEmail,
        contactName: bank.representativeName || bank.name,
        status: nextStatus as 'ACTIVE' | 'REJECTED' | 'SUSPENDED',
        reason: updated.rejectionReason || undefined,
        kybReference: bank.kybReference || bank.code
      });
      if (resMail.sent) emailSent = true;
    }

    for (const u of bank.users) {
      await mailService.createNotification({
        userId: u.id,
        title:
          nextStatus === 'ACTIVE'
            ? `Organisation ${bank.name} approuvée et activée`
            : `Statut organisation ${bank.name} : ${nextStatus}`,
        body:
          nextStatus === 'ACTIVE'
            ? 'Votre agrément KYB a été validé par GFASC Inc. Vous pouvez désormais auditer les dossiers candidats.'
            : `Motif : ${updated.rejectionReason}`,
        category: 'BANK_KYB',
        link: '/bank/dashboard'
      });
    }

    sendSuccess(
      res,
      { bank: updated, emailSent },
      nextStatus === BankStatus.ACTIVE
        ? `${bank.name} approuvée et activée.`
        : `${bank.name} mise à jour (${nextStatus}).`
    );
  } catch (err) {
    next(err);
  }
});

// PATCH /api/v1/admin/banks/:id — Modifier les informations d'une banque
adminRouter.patch('/banks/:id', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bank = await prisma.bankInstitution.findUnique({ where: { id: req.params.id } });
    if (!bank) throw new NotFoundError('Banque introuvable.');

    const { name, swiftCode, country, licenseNumber, hqAddress, currencies } = req.body;
    const updated = await prisma.bankInstitution.update({
      where: { id: bank.id },
      data: {
        ...(name ? { name: String(name).trim() } : {}),
        ...(swiftCode ? { swiftCode: String(swiftCode).trim().toUpperCase() } : {}),
        ...(country ? { country: String(country).trim().toUpperCase() } : {}),
        ...(licenseNumber !== undefined ? { licenseNumber: String(licenseNumber).trim() || null } : {}),
        ...(hqAddress !== undefined ? { hqAddress: String(hqAddress).trim() || null } : {}),
        ...(Array.isArray(currencies) ? { currencies } : {})
      }
    });
    sendSuccess(res, updated, 'Banque mise à jour.');
  } catch (err) {
    next(err);
  }
});

// DELETE /api/v1/admin/banks/:id
adminRouter.delete('/banks/:id', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bank = await prisma.bankInstitution.findUnique({ where: { id: req.params.id } });
    if (!bank) throw new NotFoundError('Banque introuvable.');
    await prisma.bankInstitution.delete({ where: { id: bank.id } });
    await prisma.auditLog.create({
      data: {
        actorEmail: req.user!.email,
        action: 'BANK_DELETED',
        entity: 'BankInstitution',
        entityId: bank.id,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { name: bank.name }
      }
    });
    sendSuccess(res, { deleted: true }, `Banque ${bank.name} supprimée.`);
  } catch (err) {
    next(err);
  }
});

// ===========================================================================
// GESTION SOUVERAINE DES AUTORITÉS ADMINISTRATIVES, CONSULATS & GOUVERNEMENTS
// ===========================================================================

// GET /api/v1/admin/authorities — Liste complète des autorités accréditées & demandes en attente
adminRouter.get('/authorities', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { status, search } = req.query as Record<string, string>;
    const where: any = {};
    if (status && status !== 'ALL') {
      where.status = status as AuthorityStatus;
    }
    if (search && search.trim()) {
      where.OR = [
        { institutionName: { contains: search.trim(), mode: 'insensitive' } },
        { badgeNumber: { contains: search.trim(), mode: 'insensitive' } },
        { accreditationRef: { contains: search.trim(), mode: 'insensitive' } },
        { country: { contains: search.trim(), mode: 'insensitive' } },
        { user: { email: { contains: search.trim(), mode: 'insensitive' } } }
      ];
    }

    const profiles = await prisma.authorityProfile.findMany({
      where,
      include: {
        user: { select: { id: true, email: true, fullName: true, createdAt: true } }
      },
      orderBy: [{ status: 'asc' }, { createdAt: 'desc' }]
    });

    const profileById = new Map(profiles.map(p => [p.id, p]));
    const agentsByParent = new Map<string, any[]>();
    for (const p of profiles) {
      const meta = extractAuthorityWindowMeta(p);
      if (meta.parentManagerId) {
        const list = agentsByParent.get(meta.parentManagerId) || [];
        list.push({
          id: p.id,
          officerName: p.user.fullName,
          email: p.user.email,
          badgeNumber: p.badgeNumber,
          accreditationRef: p.accreditationRef,
          department: p.department,
          status: p.status,
          accessKeyHint: p.accessKeyHint,
          totalInspections: p.totalInspections,
          lastInspectionAt: p.lastInspectionAt,
          createdAt: p.createdAt,
          actorLabel: meta.actorLabel,
          allowedVerificationLevel: meta.allowedVerificationLevel
        });
        agentsByParent.set(meta.parentManagerId, list);
      }
    }

    sendSuccess(
      res,
      profiles.map(p => {
        const meta = extractAuthorityWindowMeta(p);
        const parent = meta.parentManagerId ? profileById.get(meta.parentManagerId) : null;
        const attachedAgents = agentsByParent.get(p.id) || [];
        return {
          ...p,
          accessKeyHash: undefined,
          hasAccessKey: Boolean(p.accessKeyHash),
          ...meta,
          parentAuthority: parent
            ? {
                id: parent.id,
                institutionName: parent.institutionName,
                officerName: parent.user.fullName,
                email: parent.user.email,
                badgeNumber: parent.badgeNumber
              }
            : null,
          agentsCount: attachedAgents.length,
          attachedAgents,
          policy: extractPolicyFromProfile(p)
        };
      })
    );
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/admin/authorities — Création directe & accréditation immédiate par l'Admin GFASC (avec Clé Souveraine)
adminRouter.post('/authorities', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const actor = req.user!;
    const {
      institutionName,
      windowType = 'SPECIFIC',
      irccRole,
      specificCategory,
      verificationLevel,
      authorityType = 'CONSULATE',
      country = 'CA',
      department,
      badgeNumber,
      diplomaticNoteRef,
      officerName,
      email,
      password,
      clearanceLevel,
      allowedCountries
    } = req.body || {};

    if (!institutionName || !badgeNumber || !officerName || !email || !password || String(password).length < 8) {
      throw new BadRequestError(
        'Nom institution, matricule, officier, courriel officiel et mot de passe (min. 8 car.) requis.'
      );
    }

    const cleanEmail = String(email).toLowerCase().trim();
    const cleanBadge = String(badgeNumber).trim().toUpperCase();

    const [existingUser, existingBadge] = await Promise.all([
      prisma.user.findUnique({ where: { email: cleanEmail } }),
      prisma.authorityProfile.findUnique({ where: { badgeNumber: cleanBadge } })
    ]);
    if (existingUser) throw new BadRequestError('Un compte utilisateur existe déjà avec ce courriel.');
    if (existingBadge) throw new BadRequestError('Ce matricule / badge est déjà attribué.');

    const resolvedWindow = windowType === 'IRCC' ? 'IRCC' : 'SPECIFIC';
    const resolvedIrccRole = resolvedWindow === 'IRCC' ? (irccRole === 'AGENT' ? 'AGENT' : 'MANAGER') : null;
    const effectiveAuthorityType: AuthorityType =
      resolvedWindow === 'IRCC'
        ? AuthorityType.IMMIGRATION_AGENCY
        : ((authorityType as AuthorityType) || AuthorityType.CONSULATE);

    let level: ClearanceLevel;
    if (resolvedWindow === 'IRCC') {
      level = ClearanceLevel.LEVEL_3_SOVEREIGN_AUDIT;
    } else if (verificationLevel === 'DEEP') {
      level = ClearanceLevel.LEVEL_3_SOVEREIGN_AUDIT;
    } else if (verificationLevel === 'RVD_ONLY') {
      level = ClearanceLevel.LEVEL_1_AUTHENTICITY;
    } else if (clearanceLevel && ['LEVEL_1_AUTHENTICITY', 'LEVEL_2_CONSULAR_VISA', 'LEVEL_3_SOVEREIGN_AUDIT'].includes(clearanceLevel)) {
      level = clearanceLevel as ClearanceLevel;
    } else {
      level = ClearanceLevel.LEVEL_1_AUTHENTICITY;
    }

    const preset = CLEARANCE_PRESETS[level];
    const { plainKey, keyHash, keyHint } = generateAuthorityAccessKey();
    const accreditationRef = `ACC-GOV-${new Date().getFullYear()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
    const taggedNoteRef = buildNoteTagForAuthority({
      windowType: resolvedWindow,
      irccRole: resolvedIrccRole,
      specificCategory: resolvedWindow === 'SPECIFIC' ? (specificCategory ? String(specificCategory).trim() : null) : null,
      userNoteRef: diplomaticNoteRef ? String(diplomaticNoteRef).trim() : null
    });

    const createdUser = await prisma.user.create({
      data: {
        email: cleanEmail,
        password: await hashPassword(String(password)),
        fullName: String(officerName).trim(),
        role: UserRole.PUBLIC_AUTHORITY,
        authorityName: String(institutionName).trim(),
        authorityCountry: String(country).toUpperCase(),
        authorityBadge: cleanBadge,
        authorityProfile: {
          create: {
            institutionName: String(institutionName).trim(),
            authorityType: effectiveAuthorityType,
            country: String(country).toUpperCase(),
            department: department ? String(department).trim() : null,
            badgeNumber: cleanBadge,
            officialDomain: cleanEmail.split('@')[1] || null,
            diplomaticNoteRef: taggedNoteRef,
            accreditationRef,
            status: AuthorityStatus.ACTIVE,
            accessKeyHash: keyHash,
            accessKeyHint: keyHint,
            ...preset,
            allowedCountries:
              Array.isArray(allowedCountries) && allowedCountries.length > 0
                ? allowedCountries.map((c: string) => String(c).trim().toUpperCase())
                : ['*'],
            reviewedByEmail: actor.email,
            reviewedAt: new Date()
          }
        }
      },
      include: {
        authorityProfile: true
      }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: actor.email,
        action: 'AUTHORITY_CREATED_AND_ACCREDITED',
        entity: 'AuthorityProfile',
        entityId: accreditationRef,
        ipAddress: req.ip || '127.0.0.1',
        metadata: {
          institutionName: createdUser.authorityProfile!.institutionName,
          badgeNumber: cleanBadge,
          clearanceLevel: level
        }
      }
    });

    const profile = createdUser.authorityProfile!;
    await mailService.sendAuthorityAccreditationEmail({
      email: createdUser.email,
      officerName: createdUser.fullName,
      institutionName: profile.institutionName,
      badgeNumber: profile.badgeNumber,
      accreditationRef: profile.accreditationRef,
      status: 'ACTIVE',
      accessKey: plainKey,
      clearanceLevel: profile.clearanceLevel
    });

    sendSuccess(
      res,
      {
        authority: {
          ...profile,
          accessKeyHash: undefined,
          hasAccessKey: true,
          user: { id: createdUser.id, email: createdUser.email, fullName: createdUser.fullName },
          ...extractAuthorityWindowMeta(profile),
          policy: extractPolicyFromProfile(profile)
        },
        generatedAccessKey: plainKey
      },
      `Autorité ${profile.institutionName} accréditée avec succès. Conservez et transmettez sa Clé Souveraine de manière sécurisée.`
    );
  } catch (err) {
    next(err);
  }
});

// PATCH /api/v1/admin/authorities/:id/review — Approuver (génère la Clé Souveraine), Suspendre ou Rejeter une autorité
adminRouter.patch('/authorities/:id/review', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const actor = req.user!;
    const { status, reason, clearanceLevel, verificationLevel } = req.body || {};

    if (!['ACTIVE', 'SUSPENDED', 'REJECTED'].includes(status)) {
      throw new BadRequestError('Statut invalide. Valeurs attendues : ACTIVE, SUSPENDED, REJECTED.');
    }
    if ((status === 'REJECTED' || status === 'SUSPENDED') && (!reason || String(reason).trim().length < 3)) {
      throw new BadRequestError('Veuillez indiquer un motif pour la suspension ou le refus.');
    }

    const profile = await prisma.authorityProfile.findUnique({
      where: { id: req.params.id },
      include: { user: { select: { id: true, email: true, fullName: true } } }
    });
    if (!profile) throw new NotFoundError('Profil d’autorité introuvable.');

    const nextStatus = status as AuthorityStatus;
    let generatedAccessKey: string | undefined;
    const updateData: any = {
      status: nextStatus,
      reviewedByEmail: actor.email,
      reviewedAt: new Date(),
      rejectionReason: nextStatus === AuthorityStatus.ACTIVE ? null : String(reason).trim()
    };

    if (nextStatus === AuthorityStatus.ACTIVE && !profile.accessKeyHash) {
      const gen = generateAuthorityAccessKey();
      generatedAccessKey = gen.plainKey;
      updateData.accessKeyHash = gen.keyHash;
      updateData.accessKeyHint = gen.keyHint;
    }

    if (verificationLevel === 'RVD_ONLY') {
      Object.assign(updateData, CLEARANCE_PRESETS[ClearanceLevel.LEVEL_1_AUTHENTICITY]);
    } else if (verificationLevel === 'DEEP') {
      Object.assign(updateData, CLEARANCE_PRESETS[ClearanceLevel.LEVEL_3_SOVEREIGN_AUDIT]);
    } else if (
      clearanceLevel &&
      ['LEVEL_1_AUTHENTICITY', 'LEVEL_2_CONSULAR_VISA', 'LEVEL_3_SOVEREIGN_AUDIT'].includes(clearanceLevel)
    ) {
      Object.assign(updateData, CLEARANCE_PRESETS[clearanceLevel as ClearanceLevel]);
    }

    const updated = await prisma.authorityProfile.update({
      where: { id: profile.id },
      data: updateData,
      include: { user: { select: { id: true, email: true, fullName: true, createdAt: true } } }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: actor.email,
        action: `AUTHORITY_ACCREDITATION_${nextStatus}`,
        entity: 'AuthorityProfile',
        entityId: updated.accreditationRef,
        ipAddress: req.ip || '127.0.0.1',
        metadata: {
          institutionName: updated.institutionName,
          badgeNumber: updated.badgeNumber,
          status: nextStatus,
          reason: updated.rejectionReason,
          clearanceLevel: updated.clearanceLevel,
          keyGenerated: Boolean(generatedAccessKey)
        }
      }
    });

    await mailService.sendAuthorityAccreditationEmail({
      email: updated.user.email,
      officerName: updated.user.fullName,
      institutionName: updated.institutionName,
      badgeNumber: updated.badgeNumber,
      accreditationRef: updated.accreditationRef,
      status: nextStatus as 'ACTIVE' | 'SUSPENDED' | 'REJECTED',
      accessKey: generatedAccessKey,
      clearanceLevel: updated.clearanceLevel,
      reason: updated.rejectionReason || undefined
    });

    sendSuccess(
      res,
      {
        authority: {
          ...updated,
          accessKeyHash: undefined,
          hasAccessKey: Boolean(updated.accessKeyHash),
          ...extractAuthorityWindowMeta(updated),
          policy: extractPolicyFromProfile(updated)
        },
        generatedAccessKey
      },
      nextStatus === AuthorityStatus.ACTIVE
        ? `${updated.institutionName} accréditée et activée.`
        : `${updated.institutionName} mise à jour (${nextStatus}).`
    );
  } catch (err) {
    next(err);
  }
});

// PATCH /api/v1/admin/authorities/:id/policy — Configurer la Politique de Souveraineté des Données d'une autorité
adminRouter.patch('/authorities/:id/policy', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const actor = req.user!;
    const profile = await prisma.authorityProfile.findUnique({ where: { id: req.params.id } });
    if (!profile) throw new NotFoundError('Profil d’autorité introuvable.');

    const body = req.body || {};
    const updateData: any = {};

    // Support des 2 niveaux officiels GFASC (RVD_ONLY = Niveau 1, DEEP = Niveau 2)
    if (body.verificationLevel === 'RVD_ONLY') {
      Object.assign(updateData, CLEARANCE_PRESETS[ClearanceLevel.LEVEL_1_AUTHENTICITY]);
    } else if (body.verificationLevel === 'DEEP') {
      Object.assign(updateData, CLEARANCE_PRESETS[ClearanceLevel.LEVEL_3_SOVEREIGN_AUDIT]);
    } else if (
      body.applyPreset &&
      body.clearanceLevel &&
      ['LEVEL_1_AUTHENTICITY', 'LEVEL_2_CONSULAR_VISA', 'LEVEL_3_SOVEREIGN_AUDIT'].includes(body.clearanceLevel)
    ) {
      Object.assign(updateData, CLEARANCE_PRESETS[body.clearanceLevel as ClearanceLevel]);
    } else if (
      body.clearanceLevel &&
      ['LEVEL_1_AUTHENTICITY', 'LEVEL_2_CONSULAR_VISA', 'LEVEL_3_SOVEREIGN_AUDIT'].includes(body.clearanceLevel)
    ) {
      updateData.clearanceLevel = body.clearanceLevel as ClearanceLevel;
    }

    if (body.windowType === 'IRCC' || body.windowType === 'SPECIFIC') {
      const nextWindow = body.windowType as 'IRCC' | 'SPECIFIC';
      const nextIrccRole = nextWindow === 'IRCC' ? (body.irccRole === 'AGENT' ? 'AGENT' : 'MANAGER') : null;
      updateData.diplomaticNoteRef = buildNoteTagForAuthority({
        windowType: nextWindow,
        irccRole: nextIrccRole,
        specificCategory: nextWindow === 'SPECIFIC' ? (body.specificCategory || null) : null,
        userNoteRef: profile.diplomaticNoteRef
      });
      if (nextWindow === 'IRCC') {
        updateData.authorityType = AuthorityType.IMMIGRATION_AGENCY;
        Object.assign(updateData, CLEARANCE_PRESETS[ClearanceLevel.LEVEL_3_SOVEREIGN_AUDIT]);
      }
    }

    const booleanFields = [
      'canViewCandidateIdentity',
      'canViewFullPassport',
      'canViewCertifiedBalanceCad',
      'canViewLocalBalance',
      'canViewAccountNumber',
      'canViewSponsorDetails',
      'canViewBclSummary',
      'canViewDocumentsList',
      'canDownloadDocuments',
      'allowDirectoryListing',
      'requireInspectionReason'
    ] as const;

    for (const field of booleanFields) {
      if (typeof body[field] === 'boolean') {
        updateData[field] = body[field];
      }
    }

    if (Array.isArray(body.allowedCountries)) {
      const cleaned = body.allowedCountries
        .map((c: unknown) => String(c).trim().toUpperCase())
        .filter(Boolean);
      updateData.allowedCountries = cleaned.length > 0 ? cleaned : ['*'];
    }

    const updated = await prisma.authorityProfile.update({
      where: { id: profile.id },
      data: updateData,
      include: { user: { select: { id: true, email: true, fullName: true, createdAt: true } } }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: actor.email,
        action: 'AUTHORITY_SOVEREIGNTY_POLICY_UPDATED',
        entity: 'AuthorityProfile',
        entityId: updated.accreditationRef,
        ipAddress: req.ip || '127.0.0.1',
        metadata: {
          institutionName: updated.institutionName,
          policy: extractPolicyFromProfile(updated) as unknown as Record<string, any>
        }
      }
    });

    sendSuccess(
      res,
      {
        ...updated,
        accessKeyHash: undefined,
        hasAccessKey: Boolean(updated.accessKeyHash),
        ...extractAuthorityWindowMeta(updated),
        policy: extractPolicyFromProfile(updated)
      },
      `Politique de souveraineté des données mise à jour pour ${updated.institutionName}.`
    );
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/admin/authorities/:id/rotate-key — Régénérer la Clé d'Habilitation Souveraine (3e facteur)
adminRouter.post('/authorities/:id/rotate-key', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const actor = req.user!;
    const profile = await prisma.authorityProfile.findUnique({
      where: { id: req.params.id },
      include: { user: { select: { email: true, fullName: true } } }
    });
    if (!profile) throw new NotFoundError('Profil d’autorité introuvable.');

    const { plainKey, keyHash, keyHint } = generateAuthorityAccessKey();
    const updated = await prisma.authorityProfile.update({
      where: { id: profile.id },
      data: { accessKeyHash: keyHash, accessKeyHint: keyHint }
    });

    await mailService.sendAuthorityAccreditationEmail({
      email: profile.user.email,
      officerName: profile.user.fullName,
      institutionName: updated.institutionName,
      badgeNumber: updated.badgeNumber,
      accreditationRef: updated.accreditationRef,
      status: 'KEY_ROTATED',
      accessKey: plainKey,
      clearanceLevel: updated.clearanceLevel
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: actor.email,
        action: 'AUTHORITY_KEY_ROTATED',
        entity: 'AuthorityProfile',
        entityId: updated.accreditationRef,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { institutionName: updated.institutionName, keyHint }
      }
    });

    sendSuccess(
      res,
      {
        accreditationRef: updated.accreditationRef,
        accessKeyHint: keyHint,
        generatedAccessKey: plainKey
      },
      `Nouvelle Clé d’Habilitation Souveraine générée pour ${updated.institutionName}. L’ancienne clé est révoquée.`
    );
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/admin/authorities/:id/agents — L'Admin GFASC ajoute un Agent rattaché à une autorité (IRCC ou Spécifique)
adminRouter.post('/authorities/:id/agents', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const actor = req.user!;
    const parent = await prisma.authorityProfile.findUnique({
      where: { id: req.params.id },
      include: { user: { select: { email: true, fullName: true } } }
    });
    if (!parent) throw new NotFoundError('Autorité parente introuvable.');

    const parentMeta = extractAuthorityWindowMeta(parent);
    const parentPolicy = extractPolicyFromProfile(parent);
    const { officerName, email, password, badgeNumber, department } = req.body || {};

    if (!officerName || !email || !password || !badgeNumber || String(password).length < 8) {
      throw new BadRequestError(
        'Nom complet, courriel officiel, matricule/badge et mot de passe (min. 8 car.) requis.'
      );
    }

    const cleanEmail = String(email).toLowerCase().trim();
    const cleanBadge = String(badgeNumber).trim().toUpperCase();

    const [existingUser, existingBadge] = await Promise.all([
      prisma.user.findUnique({ where: { email: cleanEmail } }),
      prisma.authorityProfile.findUnique({ where: { badgeNumber: cleanBadge } })
    ]);
    if (existingUser) throw new BadRequestError('Un compte utilisateur existe déjà avec ce courriel.');
    if (existingBadge) throw new BadRequestError('Ce matricule / badge est déjà attribué.');

    const isIrcc = parentMeta.windowType === 'IRCC';
    const { plainKey, keyHash, keyHint } = generateAuthorityAccessKey();
    const accreditationRef = `${isIrcc ? 'ACC-IRCC' : 'ACC-AGT'}-${new Date().getFullYear()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;

    const inheritedFlags = isIrcc
      ? CLEARANCE_PRESETS[ClearanceLevel.LEVEL_3_SOVEREIGN_AUDIT]
      : {
          clearanceLevel: parent.clearanceLevel,
          canViewCandidateIdentity: parent.canViewCandidateIdentity,
          canViewFullPassport: parent.canViewFullPassport,
          canViewCertifiedBalanceCad: parent.canViewCertifiedBalanceCad,
          canViewLocalBalance: parent.canViewLocalBalance,
          canViewAccountNumber: parent.canViewAccountNumber,
          canViewSponsorDetails: parent.canViewSponsorDetails,
          canViewBclSummary: parent.canViewBclSummary,
          canViewDocumentsList: parent.canViewDocumentsList,
          canDownloadDocuments: parent.canDownloadDocuments,
          allowDirectoryListing: parent.allowDirectoryListing,
          requireInspectionReason: parent.requireInspectionReason
        };

    const noteTag = buildNoteTagForAuthority({
      windowType: parentMeta.windowType,
      actorRole: 'AGENT',
      irccRole: isIrcc ? 'AGENT' : null,
      parentManagerId: parent.id,
      specificCategory: parentMeta.specificCategory,
      userNoteRef: `Agent créé par Admin GFASC (${actor.email})`
    });

    const createdUser = await prisma.user.create({
      data: {
        email: cleanEmail,
        password: await hashPassword(String(password)),
        fullName: String(officerName).trim(),
        role: UserRole.PUBLIC_AUTHORITY,
        authorityName: parent.institutionName,
        authorityCountry: parent.country,
        authorityBadge: cleanBadge,
        authorityProfile: {
          create: {
            institutionName: parent.institutionName,
            authorityType: isIrcc ? AuthorityType.IMMIGRATION_AGENCY : parent.authorityType,
            country: parent.country,
            department: department ? String(department).trim() : parent.department || 'Unité de Vérification',
            badgeNumber: cleanBadge,
            officialDomain: cleanEmail.split('@')[1] || null,
            diplomaticNoteRef: noteTag,
            accreditationRef,
            status: AuthorityStatus.ACTIVE,
            accessKeyHash: keyHash,
            accessKeyHint: keyHint,
            ...inheritedFlags,
            allowedCountries: parentPolicy.allowedCountries,
            reviewedByEmail: actor.email,
            reviewedAt: new Date()
          }
        }
      },
      include: { authorityProfile: true }
    });

    const agentProfile = createdUser.authorityProfile!;
    const agentMeta = extractAuthorityWindowMeta(agentProfile);

    await Promise.all([
      prisma.auditLog.create({
        data: {
          actorEmail: actor.email,
          action: 'ADMIN_AUTHORITY_AGENT_CREATED',
          entity: 'AuthorityProfile',
          entityId: accreditationRef,
          ipAddress: req.ip || '127.0.0.1',
          metadata: {
            parentId: parent.id,
            parentInstitution: parent.institutionName,
            agentEmail: cleanEmail,
            agentBadge: cleanBadge,
            windowType: agentMeta.windowType,
            allowedVerificationLevel: agentMeta.allowedVerificationLevel
          }
        }
      }),
      mailService.sendAuthorityAccreditationEmail({
        email: cleanEmail,
        officerName: createdUser.fullName,
        institutionName: `${parent.institutionName} (${agentMeta.actorLabel})`,
        badgeNumber: cleanBadge,
        accreditationRef,
        status: 'ACTIVE',
        accessKey: plainKey,
        clearanceLevel:
          agentMeta.allowedVerificationLevel === 'DEEP'
            ? 'Niveau 1 (RVD) + Niveau 2 (Vérification Approfondie)'
            : 'Niveau 1 (RVD uniquement)'
      })
    ]);

    sendSuccess(
      res,
      {
        agent: {
          ...agentProfile,
          accessKeyHash: undefined,
          hasAccessKey: true,
          user: { id: createdUser.id, email: createdUser.email, fullName: createdUser.fullName },
          ...agentMeta,
          policy: extractPolicyFromProfile(agentProfile)
        },
        generatedAccessKey: plainKey
      },
      `Agent ${createdUser.fullName} rattaché à ${parent.institutionName} et activé.`
    );
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/admin/authorities/:id/audit — Journal d'audit dédié à une autorité ou un agent
adminRouter.get('/authorities/:id/audit', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const profile = await prisma.authorityProfile.findUnique({
      where: { id: req.params.id },
      include: { user: { select: { email: true } } }
    });
    if (!profile) throw new NotFoundError('Profil d’autorité introuvable.');

    const logs = await prisma.auditLog.findMany({
      where: {
        OR: [
          { actorEmail: profile.user.email },
          { entityId: profile.accreditationRef },
          { entityId: profile.badgeNumber }
        ]
      },
      orderBy: { timestamp: 'desc' },
      take: 40
    });
    sendSuccess(res, logs);
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/admin/users — Liste complète des utilisateurs PostgreSQL
adminRouter.get('/users', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { role, search } = req.query as Record<string, string>;
    const where: any = {};
    if (role && role !== 'ALL') where.role = role as UserRole;
    if (search) {
      where.OR = [
        { email: { contains: search, mode: 'insensitive' } },
        { fullName: { contains: search, mode: 'insensitive' } }
      ];
    }

    const users = await prisma.user.findMany({
      where,
      select: {
        id: true,
        email: true,
        fullName: true,
        role: true,
        bankId: true,
        bank: { select: { id: true, name: true, status: true, country: true } },
        authorityName: true,
        authorityCountry: true,
        authorityBadge: true,
        candidateProfile: { select: { id: true, reference: true, isEmailVerified: true } },
        createdAt: true
      },
      orderBy: { createdAt: 'desc' }
    });

    sendSuccess(res, users);
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/admin/audit — Journaux d'audit
adminRouter.get('/audit', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { page = '1', limit = '50', search } = req.query as Record<string, string>;
    const skip = (Math.max(1, parseInt(page || '1', 10)) - 1) * parseInt(limit || '50', 10);
    const where: any = {};
    if (search) {
      where.OR = [
        { actorEmail: { contains: search, mode: 'insensitive' } },
        { entityId: { contains: search, mode: 'insensitive' } },
        { action: { contains: search, mode: 'insensitive' } }
      ];
    }
    const [logs, total] = await Promise.all([
      prisma.auditLog.findMany({ where, skip, take: parseInt(limit || '50', 10), orderBy: { timestamp: 'desc' } }),
      prisma.auditLog.count({ where })
    ]);
    sendSuccess(res, { logs, total });
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/admin/observability — Télémétrie temps réel, latences p50/p95/p99, santé DB/SMTP et derniers logs
adminRouter.get('/observability', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const requestedLimit = parseInt(String(req.query.limit || '50'), 10);
    const logLimit = Number.isFinite(requestedLimit) ? requestedLimit : 50;

    const dbStart = process.hrtime.bigint();
    let dbConnected = false;
    try {
      await prisma.$queryRaw`SELECT 1`;
      dbConnected = true;
    } catch {
      dbConnected = false;
    }
    const dbLatencyMs = Number((Number(process.hrtime.bigint() - dbStart) / 1e6).toFixed(2));

    const mailCfg = await mailService.getEffectiveConfig();
    const mem = process.memoryUsage();

    sendSuccess(res, {
      timestamp: new Date().toISOString(),
      environment: config.nodeEnv,
      logging: {
        level: process.env.LOG_LEVEL || config.logLevel,
        format: process.env.LOG_FORMAT || config.logFormat,
        sqlLogging: process.env.LOG_SQL === 'true' || config.logSql,
        slowRequestMs: config.slowRequestMs
      },
      process: {
        pid: process.pid,
        nodeVersion: process.version,
        uptimeSeconds: Math.floor(process.uptime()),
        memoryMb: {
          rss: Number((mem.rss / 1024 / 1024).toFixed(2)),
          heapUsed: Number((mem.heapUsed / 1024 / 1024).toFixed(2)),
          heapTotal: Number((mem.heapTotal / 1024 / 1024).toFixed(2))
        }
      },
      dependencies: {
        postgresql: {
          status: dbConnected ? 'CONNECTED' : 'DISCONNECTED',
          latencyMs: dbLatencyMs
        },
        smtp: {
          source: mailCfg.source,
          configured: mailCfg.source !== 'UNCONFIGURED',
          host: mailCfg.host || null,
          port: mailCfg.port,
          isActive: mailCfg.isActive,
          lastVerifyStatus: mailCfg.lastVerifyStatus || null,
          lastVerifiedAt: mailCfg.lastVerifiedAt || null
        }
      },
      metrics: metricsCollector.getSnapshot(),
      recentLogs: logger.getRecentLogs(logLimit),
      recentErrors: logger.getRecentErrors(25)
    });
  } catch (err) {
    next(err);
  }
});

export { adminRouter };
