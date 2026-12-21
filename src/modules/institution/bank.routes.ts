import { Router, Request, Response, NextFunction } from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import multer from 'multer';
import { prisma } from '../../lib/prisma.js';
import { config } from '../../config/env.js';
import { authenticate, requireRole } from '../../common/middlewares/auth.middleware.js';
import { sendSuccess, sendCreated } from '../../common/utils/response.js';
import {
  BadRequestError,
  ConflictError,
  ForbiddenError,
  NotFoundError,
  UnauthorizedError,
  ValidationError
} from '../../common/errors/app-error.js';
import { ApplicationStatus, BankStatus, UserRole } from '@prisma/client';
import { comparePassword, hashPassword } from '../../common/utils/password.js';
import { assertValidMagicBytes, resolveUploadDiskPath } from '../../common/utils/file-security.js';
import { mailService } from '../mail/mail.service.js';
import { mapDbApplicationToCase } from '../verification/case-mapper.js';
import {
  buildBankConventionDocument,
  type ConventionAcceptanceRecord
} from './convention.template.js';

export const bankRouter = Router();

const bclUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 15 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const allowed = ['application/pdf', 'image/jpeg', 'image/png', 'image/webp'];
    if (!allowed.includes(file.mimetype)) {
      return cb(new ValidationError('Format non supporté pour la BCL signée (PDF, JPG, PNG, WEBP).'));
    }
    cb(null, true);
  }
});

/**
 * Vérifie que l'utilisateur connecté est un BANK_AGENT rattaché à une banque ACTIVE (validée par GFASC Admin)
 */
async function requireActiveBank(req: Request, _res: Response, next: NextFunction) {
  try {
    const actor = req.user;
    if (!actor || actor.role !== UserRole.BANK_AGENT) {
      return next(new ForbiddenError('Accès réservé aux officiers de conformité des banques partenaires.'));
    }
    if (!actor.bankId) {
      return next(new ForbiddenError('Aucune banque partenaire n’est rattachée à ce compte.', 'BANK_NOT_LINKED'));
    }

    const bank = await prisma.bankInstitution.findUnique({ where: { id: actor.bankId } });
    if (!bank) {
      return next(new NotFoundError('Institution bancaire introuvable en base de données.'));
    }

    if (bank.status !== BankStatus.ACTIVE) {
      return next(
        new ForbiddenError(
          `Votre organisation bancaire (${bank.name}) n'est pas encore activée (statut : ${bank.status}).`,
          bank.status === BankStatus.PENDING
            ? 'BANK_PENDING_APPROVAL'
            : bank.status === BankStatus.REJECTED
              ? 'BANK_REJECTED'
              : 'BANK_SUSPENDED'
        )
      );
    }

    (req as any).bank = bank;
    next();
  } catch (err) {
    next(err);
  }
}

async function fetchFullBankCase(bankId: string, idOrRef: string) {
  return prisma.candidateApplication.findFirst({
    where: {
      bankId,
      OR: [{ id: idOrRef }, { reference: idOrRef }]
    },
    include: {
      bank: true,
      candidate: {
        include: {
          user: { select: { id: true, email: true } },
          documents: { orderBy: { uploadedAt: 'desc' } }
        }
      },
      documents: { orderBy: { uploadedAt: 'desc' } }
    }
  });
}

bankRouter.use(authenticate, requireRole(UserRole.BANK_AGENT), requireActiveBank);

// GET /api/v1/bank/me - Profil organisation complet de la banque connectée + agents + statistiques réelles
bankRouter.get('/me', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bankId = req.user!.bankId!;
    const [bank, agents, apps, recoveryCount] = await Promise.all([
      prisma.bankInstitution.findUnique({ where: { id: bankId } }),
      prisma.user.findMany({
        where: { bankId, role: UserRole.BANK_AGENT },
        select: { id: true, email: true, fullName: true, role: true, createdAt: true },
        orderBy: { createdAt: 'asc' }
      }),
      prisma.candidateApplication.findMany({
        where: { bankId },
        select: { id: true, status: true, cadBalance: true }
      }),
      prisma.recoveryCase.count({ where: { bankId } })
    ]);

    if (!bank) throw new NotFoundError('Banque introuvable.');

    const pendingCount = apps.filter(a =>
      ['SUBMITTED', 'DOCUMENTS_VALIDATED', 'MANDATE_SIGNED', 'PAYMENT_CONFIRMED', 'WAITING_BANK'].includes(a.status)
    ).length;
    const verifiedCount = apps.filter(a =>
      ['BANK_VERIFIED', 'GFASC_REVIEW', 'COMPLETED'].includes(a.status)
    ).length;
    const rejectedCount = apps.filter(a => a.status === 'REJECTED').length;
    const totalCadVerified = apps.reduce((acc, a) => acc + (a.cadBalance ? Number(a.cadBalance) : 0), 0);

    sendSuccess(res, {
      bank,
      agents,
      stats: {
        totalCases: apps.length,
        pendingCases: pendingCount,
        verifiedCases: verifiedCount,
        rejectedCases: rejectedCount,
        totalCadVerified,
        recoveryCases: recoveryCount
      }
    });
  } catch (err) {
    next(err);
  }
});

// PATCH /api/v1/bank/me - Mettre à jour les informations de l'organisation bancaire
bankRouter.patch('/me', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bankId = req.user!.bankId!;
    const {
      hqAddress,
      website,
      regulatorAuthority,
      representativePhone,
      currencies,
      accountTypes
    } = req.body;

    const updated = await prisma.bankInstitution.update({
      where: { id: bankId },
      data: {
        ...(hqAddress !== undefined ? { hqAddress: String(hqAddress).trim() || null } : {}),
        ...(website !== undefined ? { website: String(website).trim() || null } : {}),
        ...(regulatorAuthority !== undefined ? { regulatorAuthority: String(regulatorAuthority).trim() || null } : {}),
        ...(representativePhone !== undefined ? { representativePhone: String(representativePhone).trim() || null } : {}),
        ...(Array.isArray(currencies) && currencies.length > 0 ? { currencies } : {}),
        ...(Array.isArray(accountTypes) && accountTypes.length > 0 ? { accountTypes } : {})
      }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: req.user!.email,
        action: 'BANK_PROFILE_UPDATED',
        entity: 'BankInstitution',
        entityId: updated.id,
        ipAddress: req.ip || '127.0.0.1'
      }
    });

    sendSuccess(res, updated, 'Informations de votre organisation bancaire mises à jour.');
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/bank/security/change-password - Rotation du mot de passe d'un officier bancaire
bankRouter.post('/security/change-password', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { currentPassword, newPassword } = req.body;
    if (!currentPassword || !newPassword) {
      throw new BadRequestError('Le mot de passe actuel et le nouveau mot de passe sont obligatoires.');
    }

    const pwd = String(newPassword);
    const validStrength = pwd.length >= 8 && /[A-Z]/.test(pwd) && /[a-z]/.test(pwd) && /[0-9]/.test(pwd);
    if (!validStrength) {
      throw new BadRequestError(
        'Le nouveau mot de passe doit comporter au moins 8 caractères dont 1 majuscule, 1 minuscule et 1 chiffre.'
      );
    }

    const user = await prisma.user.findUnique({ where: { id: req.user!.userId } });
    if (!user) throw new NotFoundError('Compte officier bancaire introuvable.');

    const ok = await comparePassword(String(currentPassword), user.password);
    if (!ok) {
      throw new UnauthorizedError('Le mot de passe actuel saisi est incorrect.');
    }

    const nextHash = await hashPassword(pwd);
    await prisma.user.update({
      where: { id: user.id },
      data: { password: nextHash }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: user.email,
        action: 'BANK_PASSWORD_CHANGED',
        entity: 'User',
        entityId: user.id,
        ipAddress: req.ip || '127.0.0.1'
      }
    });

    sendSuccess(res, { updated: true }, 'Mot de passe de l’officier bancaire mis à jour.');
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/bank/agents - Ajouter un officier de conformité / agent rattaché à la banque connectée
bankRouter.post('/agents', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bank = (req as any).bank;
    const { fullName, email, password } = req.body;

    if (!fullName || !email || !password || String(password).length < 8) {
      throw new BadRequestError('Nom complet, courriel professionnel et mot de passe (min. 8 car.) requis.');
    }

    const cleanEmail = String(email).toLowerCase().trim();
    const existing = await prisma.user.findUnique({ where: { email: cleanEmail } });
    if (existing) {
      throw new ConflictError('Un compte utilisateur existe déjà avec cette adresse e-mail.');
    }

    const hashedPassword = await hashPassword(String(password));
    const agent = await prisma.user.create({
      data: {
        email: cleanEmail,
        password: hashedPassword,
        fullName: String(fullName).trim(),
        role: UserRole.BANK_AGENT,
        bankId: bank.id
      },
      select: { id: true, email: true, fullName: true, role: true, createdAt: true }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: req.user!.email,
        action: 'BANK_AGENT_CREATED',
        entity: 'User',
        entityId: agent.id,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { bankId: bank.id, bankName: bank.name, agentEmail: cleanEmail }
      }
    });

    const mailRes = await mailService.sendBankAgentInvited({
      bankName: bank.name,
      email: cleanEmail,
      fullName: agent.fullName,
      invitedBy: req.user!.email
    });

    sendCreated(
      res,
      { agent, emailSent: mailRes.sent },
      `Officier de conformité ${agent.fullName} ajouté à ${bank.name}.`
    );
  } catch (err) {
    next(err);
  }
});

// DELETE /api/v1/bank/agents/:agentId - Révoquer un officier de conformité de la banque connectée
bankRouter.delete('/agents/:agentId', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bankId = req.user!.bankId!;
    const { agentId } = req.params;

    if (agentId === req.user!.userId) {
      throw new BadRequestError('Vous ne pouvez pas supprimer votre propre compte officier en cours d’utilisation.');
    }

    const target = await prisma.user.findFirst({
      where: { id: agentId, bankId, role: UserRole.BANK_AGENT }
    });
    if (!target) {
      throw new NotFoundError('Officier bancaire introuvable dans votre établissement.');
    }

    const totalAgents = await prisma.user.count({
      where: { bankId, role: UserRole.BANK_AGENT }
    });
    if (totalAgents <= 1) {
      throw new BadRequestError('Impossible de supprimer le dernier officier actif de l’institution bancaire.');
    }

    await prisma.user.delete({ where: { id: target.id } });

    await prisma.auditLog.create({
      data: {
        actorEmail: req.user!.email,
        action: 'BANK_AGENT_REMOVED',
        entity: 'User',
        entityId: target.id,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { bankId, removedEmail: target.email }
      }
    });

    sendSuccess(res, { removed: true, id: target.id }, `Accès révoqué pour ${target.fullName}.`);
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/bank/analytics - Analytiques et métriques 100% PostgreSQL cloisonnées par bankId
bankRouter.get('/analytics', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bankId = req.user!.bankId!;
    const apps = await prisma.candidateApplication.findMany({
      where: { bankId },
      select: { id: true, status: true, cadBalance: true, currency: true, submittedAt: true }
    });

    const totalCases = apps.length;
    const pendingStatuses = [
      'SUBMITTED',
      'DOCUMENTS_VALIDATED',
      'MANDATE_PENDING',
      'MANDATE_SIGNED',
      'PAYMENT_PENDING',
      'PAYMENT_CONFIRMED',
      'WAITING_BANK'
    ];
    const verifiedStatuses = ['BANK_VERIFIED', 'GFASC_REVIEW', 'COMPLETED'];

    const pendingCases = apps.filter(a => pendingStatuses.includes(a.status)).length;
    const verifiedCases = apps.filter(a => verifiedStatuses.includes(a.status)).length;
    const completedCases = apps.filter(a => a.status === 'COMPLETED').length;
    const suspendedCases = apps.filter(a => a.status === 'SUSPENDED').length;
    const rejectedCases = apps.filter(a => a.status === 'REJECTED').length;
    const totalCadVerified = apps.reduce((acc, a) => acc + (a.cadBalance ? Number(a.cadBalance) : 0), 0);

    const certificationRate = totalCases > 0 ? Math.round((verifiedCases / totalCases) * 100) : 0;
    const rejectionRate = totalCases > 0 ? Math.round((rejectedCases / totalCases) * 100) : 0;

    const now = new Date();
    const monthlyVolume: { month: string; received: number; verified: number; rejected: number }[] = [];
    for (let i = 5; i >= 0; i--) {
      const d = new Date(now.getFullYear(), now.getMonth() - i, 1);
      const y = d.getFullYear();
      const m = d.getMonth();
      const label = `${String(m + 1).padStart(2, '0')}/${String(y).slice(-2)}`;
      const inMonth = apps.filter(a => {
        const ad = new Date(a.submittedAt);
        return ad.getFullYear() === y && ad.getMonth() === m;
      });
      monthlyVolume.push({
        month: label,
        received: inMonth.length,
        verified: inMonth.filter(a => verifiedStatuses.includes(a.status)).length,
        rejected: inMonth.filter(a => a.status === 'REJECTED').length
      });
    }

    const statusCounts: Record<string, number> = {};
    const currencyMap: Record<string, { currency: string; count: number; totalCad: number }> = {};

    for (const a of apps) {
      statusCounts[a.status] = (statusCounts[a.status] || 0) + 1;
      const cur = a.currency || 'XAF';
      if (!currencyMap[cur]) {
        currencyMap[cur] = { currency: cur, count: 0, totalCad: 0 };
      }
      currencyMap[cur]!.count += 1;
      currencyMap[cur]!.totalCad += a.cadBalance ? Number(a.cadBalance) : 0;
    }

    sendSuccess(res, {
      totalCases,
      pendingCases,
      verifiedCases,
      completedCases,
      suspendedCases,
      rejectedCases,
      totalCadVerified,
      certificationRate,
      rejectionRate,
      monthlyVolume,
      statusDistribution: Object.entries(statusCounts).map(([status, count]) => ({ status, count })),
      currencyBreakdown: Object.values(currencyMap)
    });
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/bank/audit - Journaux d'audit PostgreSQL filtrés sur l'organisation bancaire
bankRouter.get('/audit', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bank = (req as any).bank;
    const [agents, apps] = await Promise.all([
      prisma.user.findMany({ where: { bankId: bank.id }, select: { email: true } }),
      prisma.candidateApplication.findMany({ where: { bankId: bank.id }, select: { reference: true } })
    ]);

    const actorEmails = Array.from(new Set(agents.map(a => a.email)));
    const entityIds = Array.from(
      new Set([bank.id, bank.code, bank.kybReference, ...apps.map(a => a.reference)].filter(Boolean) as string[])
    );

    const logs = await prisma.auditLog.findMany({
      where: {
        OR: [
          ...(actorEmails.length > 0 ? [{ actorEmail: { in: actorEmails } }] : []),
          ...(entityIds.length > 0 ? [{ entityId: { in: entityIds } }] : [])
        ]
      },
      orderBy: { timestamp: 'desc' },
      take: 80
    });

    sendSuccess(res, logs);
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/bank/convention - Contrat / Convention de Collaboration officielle GFASC <-> Banque
bankRouter.get('/convention', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bank = (req as any).bank;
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

    const acceptance: ConventionAcceptanceRecord = latestSign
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

    const doc = buildBankConventionDocument(bank, acceptance);
    sendSuccess(res, doc);
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/bank/convention/accept - Signature électronique et scellement SHA-256 de la Convention GFASC
bankRouter.post('/convention/accept', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bank = (req as any).bank;
    const actor = req.user!;
    const { signatoryName, signatoryTitle, city } = req.body || {};

    const cleanName = String(signatoryName || bank.representativeName || actor.email).trim();
    const cleanTitle = String(signatoryTitle || bank.representativeTitle || 'Directeur Conformité').trim();
    const cleanCity = String(city || '').trim();

    if (cleanName.length < 2) {
      throw new BadRequestError('Le nom complet du signataire habilité de la banque est obligatoire.');
    }

    const baseDoc = buildBankConventionDocument(bank, null);
    const signedAt = new Date().toISOString();
    const sealHash =
      'SHA256-' +
      crypto
        .createHash('sha256')
        .update(
          `${baseDoc.conventionRef}|${baseDoc.contractHash}|${bank.id}|${cleanName}|${cleanTitle}|${actor.email}|${signedAt}`
        )
        .digest('hex')
        .slice(0, 20)
        .toUpperCase();

    const acceptance: ConventionAcceptanceRecord = {
      signed: true,
      signedAt,
      signatoryName: cleanName,
      signatoryTitle: cleanTitle,
      city: cleanCity,
      signedByEmail: actor.email,
      sealHash
    };

    await prisma.auditLog.create({
      data: {
        actorEmail: actor.email,
        action: 'BANK_CONVENTION_ACCEPTED',
        entity: 'BankConvention',
        entityId: bank.id,
        ipAddress: req.ip || '127.0.0.1',
        metadata: {
          conventionRef: baseDoc.conventionRef,
          contractHash: baseDoc.contractHash,
          bankName: bank.name,
          signatoryName: cleanName,
          signatoryTitle: cleanTitle,
          city: cleanCity,
          signedAt,
          sealHash
        }
      }
    });

    await mailService.createNotification({
      role: UserRole.GFASC_ADMIN,
      title: `Convention GFASC signée — ${bank.name}`,
      body: `${cleanName} (${cleanTitle}) a contresigné électroniquement la Convention ${baseDoc.conventionRef} (Scellé ${sealHash}).`,
      category: 'BANK_CONVENTION',
      link: '/admin/partners'
    });

    const signedDoc = buildBankConventionDocument(bank, acceptance);
    sendCreated(res, signedDoc, `Convention ${baseDoc.conventionRef} signée et scellée électroniquement.`);
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/bank/documents - Poste central d'authentification des documents candidats issus de la banque
bankRouter.get('/documents', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bankId = req.user!.bankId!;
    const { status, search } = req.query as Record<string, string>;

    const apps = await prisma.candidateApplication.findMany({
      where: { bankId },
      orderBy: { submittedAt: 'desc' },
      include: {
        bank: true,
        candidate: {
          include: {
            user: { select: { id: true, email: true } },
            documents: { orderBy: { uploadedAt: 'desc' } }
          }
        },
        documents: { orderBy: { uploadedAt: 'desc' } }
      }
    });

    const items: Array<{
      id: string;
      caseId: string;
      caseReference: string;
      caseStatus: string;
      candidateName: string;
      candidateEmail: string;
      candidatePassport: string;
      accountNumber: string;
      currency: string;
      name: string;
      category: string;
      mimeType: string;
      size: number;
      fileUrl: string | null;
      checksumSha256: string | null;
      uploadedAt: string;
      bankReview: {
        status: 'PENDING' | 'VERIFIED' | 'FLAGGED';
        note?: string;
        reviewedBy?: string;
        reviewedAt?: string;
      };
    }> = [];

    for (const app of apps) {
      const seen = new Set<string>();
      const rawDocs = [...(app.documents || []), ...(app.candidate?.documents || [])];
      for (const d of rawDocs) {
        if (seen.has(d.id)) continue;
        seen.add(d.id);

        const ocr =
          d.ocrData && typeof d.ocrData === 'object' && !Array.isArray(d.ocrData)
            ? (d.ocrData as Record<string, any>)
            : {};
        const review = ocr.bankReview && typeof ocr.bankReview === 'object' ? ocr.bankReview : null;
        const reviewStatus: 'PENDING' | 'VERIFIED' | 'FLAGGED' =
          review?.status === 'FLAGGED'
            ? 'FLAGGED'
            : review?.status === 'VERIFIED'
              ? 'VERIFIED'
              : 'PENDING';

        items.push({
          id: d.id,
          caseId: app.id,
          caseReference: app.reference,
          caseStatus: app.status,
          candidateName: `${app.applicantFirstName} ${app.applicantLastName}`.trim(),
          candidateEmail: app.candidate?.user?.email || '',
          candidatePassport: app.applicantPassportNumber || '',
          accountNumber: app.accountNumber || '',
          currency: app.currency || 'XAF',
          name: d.fileName,
          category: d.type,
          mimeType: d.mimeType,
          size: d.fileSize,
          fileUrl: d.fileUrl || null,
          checksumSha256: d.checksumSha256 || null,
          uploadedAt: d.uploadedAt.toISOString(),
          bankReview: {
            status: reviewStatus,
            note: review?.note,
            reviewedBy: review?.reviewedBy,
            reviewedAt: review?.reviewedAt
          }
        });
      }
    }

    const summary = {
      total: items.length,
      pending: items.filter(i => i.bankReview.status === 'PENDING').length,
      verified: items.filter(i => i.bankReview.status === 'VERIFIED').length,
      flagged: items.filter(i => i.bankReview.status === 'FLAGGED').length
    };

    let filtered = items;
    if (status && ['PENDING', 'VERIFIED', 'FLAGGED'].includes(status.toUpperCase())) {
      const target = status.toUpperCase();
      filtered = filtered.filter(i => i.bankReview.status === target);
    }
    if (search && search.trim()) {
      const q = search.trim().toLowerCase();
      filtered = filtered.filter(i =>
        `${i.name} ${i.category} ${i.candidateName} ${i.caseReference} ${i.accountNumber} ${i.candidatePassport}`
          .toLowerCase()
          .includes(q)
      );
    }

    sendSuccess(res, { summary, documents: filtered });
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/bank/cases - Liste des dossiers candidats assignés exclusivement à la banque connectée
bankRouter.get('/cases', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bankId = req.user!.bankId!;
    const { filter, search } = req.query as Record<string, string>;

    const apps = await prisma.candidateApplication.findMany({
      where: { bankId },
      orderBy: { submittedAt: 'desc' },
      include: {
        bank: true,
        candidate: {
          include: {
            user: { select: { id: true, email: true } },
            documents: { orderBy: { uploadedAt: 'desc' } }
          }
        },
        documents: { orderBy: { uploadedAt: 'desc' } }
      }
    });

    let mapped = apps.map(mapDbApplicationToCase);

    if (filter === 'pending') {
      mapped = mapped.filter(
        c => !['BANK_VERIFIED', 'GFASC_REVIEW', 'COMPLETED', 'REJECTED'].includes(c.status)
      );
    } else if (filter === 'completed') {
      mapped = mapped.filter(c => ['BANK_VERIFIED', 'GFASC_REVIEW', 'COMPLETED'].includes(c.status));
    } else if (filter === 'rejected') {
      mapped = mapped.filter(c => c.status === 'REJECTED');
    }

    if (search) {
      const q = search.toLowerCase();
      mapped = mapped.filter(c =>
        `${c.reference} ${c.candidate.firstName} ${c.candidate.lastName} ${c.candidate.passportNumber}`
          .toLowerCase()
          .includes(q)
      );
    }

    sendSuccess(res, mapped);
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/bank/cases/:id - Détail d'un dossier candidat de la banque connectée
bankRouter.get('/cases/:id', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bankId = req.user!.bankId!;
    const app = await fetchFullBankCase(bankId, req.params.id);

    if (!app) {
      throw new NotFoundError('Dossier introuvable ou non assigné à votre établissement bancaire.');
    }

    sendSuccess(res, mapDbApplicationToCase(app));
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/bank/cases/:id/documents/:docId/verify - Contrôle de conformité pièce par pièce par la banque
bankRouter.post(
  '/cases/:id/documents/:docId/verify',
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const bankId = req.user!.bankId!;
      const actor = req.user!;
      const { id, docId } = req.params;
      const { status, note } = req.body;

      if (status !== 'VERIFIED' && status !== 'FLAGGED') {
        throw new BadRequestError('Statut de contrôle invalide. Valeurs attendues : VERIFIED ou FLAGGED.');
      }

      const app = await fetchFullBankCase(bankId, id);
      if (!app) {
        throw new NotFoundError('Dossier introuvable ou non rattaché à votre établissement bancaire.');
      }

      const doc = await prisma.candidateDocument.findUnique({ where: { id: docId } });
      if (!doc || (doc.applicationId !== app.id && doc.candidateId !== app.candidateId)) {
        throw new NotFoundError('Document introuvable pour ce dossier candidat.');
      }

      const existingOcr =
        doc.ocrData && typeof doc.ocrData === 'object' && !Array.isArray(doc.ocrData)
          ? (doc.ocrData as Record<string, any>)
          : {};

      const bankReview = {
        status,
        note: note ? String(note).trim() : undefined,
        reviewedBy: actor.email,
        reviewedAt: new Date().toISOString()
      };

      await prisma.candidateDocument.update({
        where: { id: doc.id },
        data: {
          isVerified: status === 'VERIFIED',
          ocrData: {
            ...existingOcr,
            bankReview
          }
        }
      });

      await prisma.auditLog.create({
        data: {
          actorEmail: actor.email,
          action: 'BANK_DOCUMENT_REVIEWED',
          entity: 'CandidateDocument',
          entityId: doc.id,
          ipAddress: req.ip || '127.0.0.1',
          metadata: {
            caseReference: app.reference,
            fileName: doc.fileName,
            status,
            note: bankReview.note
          }
        }
      });

      const refreshed = await fetchFullBankCase(bankId, app.id);
      sendSuccess(
        res,
        mapDbApplicationToCase(refreshed!),
        status === 'VERIFIED'
          ? `Document "${doc.fileName}" marqué authentifié par la banque.`
          : `Anomalie signalée sur "${doc.fileName}".`
      );
    } catch (err) {
      next(err);
    }
  }
);

// GET /api/v1/bank/cases/:id/documents/:docId/file - Streaming sécurisé authentifié d'une pièce justificative
bankRouter.get(
  '/cases/:id/documents/:docId/file',
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const bankId = req.user!.bankId!;
      const actor = req.user!;
      const { id, docId } = req.params;
      const forceDownload = req.query.download === '1' || req.query.download === 'true';

      const app = await fetchFullBankCase(bankId, id);
      if (!app) {
        throw new NotFoundError('Dossier introuvable ou non rattaché à votre établissement bancaire.');
      }

      const doc = await prisma.candidateDocument.findUnique({ where: { id: docId } });
      if (!doc || (doc.applicationId !== app.id && doc.candidateId !== app.candidateId)) {
        throw new NotFoundError('Document introuvable pour ce dossier candidat.');
      }

      const fullDiskPath = resolveUploadDiskPath(doc.storageKey || doc.fileUrl);
      if (!fs.existsSync(fullDiskPath)) {
        throw new NotFoundError('Le fichier physique est introuvable sur le serveur.');
      }

      await prisma.auditLog.create({
        data: {
          actorEmail: actor.email,
          action: 'BANK_DOCUMENT_VIEWED',
          entity: 'CandidateDocument',
          entityId: doc.id,
          ipAddress: req.ip || '127.0.0.1',
          metadata: { caseReference: app.reference, fileName: doc.fileName, download: forceDownload }
        }
      });

      const safeDisplayName = doc.fileName.replace(/[^a-zA-Z0-9._ -]/g, '_');
      res.removeHeader('X-Frame-Options');
      res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
      res.setHeader('Content-Type', doc.mimeType || 'application/octet-stream');
      res.setHeader(
        'Content-Disposition',
        `${forceDownload ? 'attachment' : 'inline'}; filename="${safeDisplayName}"`
      );
      res.sendFile(fullDiskPath);
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/v1/bank/cases/:id/clarify - Demander des compléments au candidat (statut SUSPENDED)
bankRouter.post('/cases/:id/clarify', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bank = (req as any).bank;
    const actor = req.user!;
    const { id } = req.params;
    const { reason, message, requiredDocuments } = req.body;

    const cleanReason = String(reason || '').trim();
    const cleanMessage = String(message || '').trim();
    if (!cleanReason || !cleanMessage) {
      throw new BadRequestError('Un motif et des instructions détaillées sont obligatoires pour demander un complément.');
    }

    const app = await fetchFullBankCase(bank.id, id);
    if (!app) {
      throw new NotFoundError('Dossier introuvable ou non rattaché à votre établissement bancaire.');
    }

    if (app.status === ApplicationStatus.COMPLETED) {
      throw new BadRequestError('Ce dossier est déjà certifié RVD par GFASC Inc. et ne peut plus être suspendu par la banque.');
    }

    const docsList: string[] = Array.isArray(requiredDocuments)
      ? requiredDocuments.map(x => String(x).trim()).filter(Boolean)
      : [];

    const combinedComment =
      docsList.length > 0
        ? `${cleanMessage}\nPièces demandées : ${docsList.join(', ')}`
        : cleanMessage;

    const updated = await prisma.candidateApplication.update({
      where: { id: app.id },
      data: {
        status: ApplicationStatus.SUSPENDED,
        rejectionReason: cleanReason,
        rejectionComment: combinedComment
      },
      include: {
        bank: true,
        candidate: {
          include: {
            user: { select: { id: true, email: true } },
            documents: { orderBy: { uploadedAt: 'desc' } }
          }
        },
        documents: { orderBy: { uploadedAt: 'desc' } }
      }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: actor.email,
        action: 'BANK_CLARIFICATION_REQUESTED',
        entity: 'CandidateApplication',
        entityId: updated.reference,
        ipAddress: req.ip || '127.0.0.1',
        metadata: {
          bankId: bank.id,
          bankName: bank.name,
          reason: cleanReason,
          requiredDocuments: docsList
        }
      }
    });

    const candidateEmail = updated.candidate?.user?.email;
    const candidateName = `${updated.applicantFirstName} ${updated.applicantLastName}`;

    await Promise.all([
      mailService.createNotification({
        userId: updated.candidate?.user?.id,
        title: `Complément demandé par ${bank.name} (${updated.reference})`,
        body: `${cleanReason} — ${combinedComment}`,
        category: 'BANK_CLARIFICATION',
        link: '/candidate/documents'
      }),
      mailService.createNotification({
        role: UserRole.GFASC_ADMIN,
        title: `Dossier suspendu pour complément — ${updated.reference}`,
        body: `${bank.name} requiert des compléments pour ${candidateName} : ${cleanReason}`,
        category: 'ADMIN_REVIEW',
        link: `/admin/verifications/${updated.id}`
      })
    ]);

    if (candidateEmail) {
      await mailService.sendBankClarificationRequested({
        candidateEmail,
        candidateName,
        caseReference: updated.reference,
        bankName: bank.name,
        reason: cleanReason,
        message: cleanMessage,
        requiredDocuments: docsList
      });
    }

    sendSuccess(
      res,
      mapDbApplicationToCase(updated),
      `Demande de complément envoyée au candidat (${updated.reference} suspendu).`
    );
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/bank/cases/:id/bcl-document - Téléverser le scan officiel signé/tamponné de la BCL
bankRouter.post(
  '/cases/:id/bcl-document',
  bclUpload.single('bclFile'),
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const bank = (req as any).bank;
      const actor = req.user!;
      const { id } = req.params;

      if (!req.file?.buffer) {
        throw new BadRequestError('Veuillez sélectionner un fichier PDF ou image pour le scan BCL tamponné.');
      }

      assertValidMagicBytes(req.file.buffer, req.file.mimetype);

      const app = await fetchFullBankCase(bank.id, id);
      if (!app) {
        throw new NotFoundError('Dossier introuvable ou non rattaché à votre établissement bancaire.');
      }

      const safeName = req.file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_');
      const storageKey = `bcl/${app.reference}/${Date.now()}_${safeName}`;
      const fullDiskPath = path.resolve(config.uploadDir, storageKey);
      await fs.promises.mkdir(path.dirname(fullDiskPath), { recursive: true });
      await fs.promises.writeFile(fullDiskPath, req.file.buffer);

      const checksum = crypto.createHash('sha256').update(req.file.buffer).digest('hex');
      const fileUrl = `/uploads/${storageKey}`;
      const existingBcl =
        app.bclData && typeof app.bclData === 'object' && !Array.isArray(app.bclData)
          ? (app.bclData as Record<string, any>)
          : {};

      const updated = await prisma.candidateApplication.update({
        where: { id: app.id },
        data: {
          bclData: {
            ...existingBcl,
            stampedFileName: req.file.originalname,
            stampedFileUrl: fileUrl,
            stampedStorageKey: storageKey,
            stampedMimeType: req.file.mimetype,
            stampedFileSize: req.file.size,
            stampedChecksum: checksum,
            stampedUploadedAt: new Date().toISOString(),
            stampedUploadedBy: actor.email
          }
        },
        include: {
          bank: true,
          candidate: {
            include: {
              user: { select: { id: true, email: true } },
              documents: { orderBy: { uploadedAt: 'desc' } }
            }
          },
          documents: { orderBy: { uploadedAt: 'desc' } }
        }
      });

      await prisma.auditLog.create({
        data: {
          actorEmail: actor.email,
          action: 'BANK_BCL_DOCUMENT_UPLOADED',
          entity: 'CandidateApplication',
          entityId: updated.reference,
          ipAddress: req.ip || '127.0.0.1',
          metadata: {
            bankId: bank.id,
            fileName: req.file.originalname,
            checksum
          }
        }
      });

      sendSuccess(
        res,
        mapDbApplicationToCase(updated),
        `Scan officiel de la lettre BCL (${req.file.originalname}) archivé avec succès.`
      );
    } catch (err) {
      next(err);
    }
  }
);

// GET /api/v1/bank/cases/:id/bcl-document/file - Streaming sécurisé du scan BCL tamponné
bankRouter.get(
  '/cases/:id/bcl-document/file',
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const bankId = req.user!.bankId!;
      const { id } = req.params;
      const forceDownload = req.query.download === '1' || req.query.download === 'true';

      const app = await fetchFullBankCase(bankId, id);
      if (!app) {
        throw new NotFoundError('Dossier introuvable ou non rattaché à votre établissement bancaire.');
      }

      const bcl = (app.bclData as Record<string, any> | null) || null;
      if (!bcl?.stampedStorageKey && !bcl?.stampedFileUrl) {
        throw new NotFoundError('Aucun scan BCL tamponné n’a été téléversé pour ce dossier.');
      }

      const fullDiskPath = resolveUploadDiskPath(bcl.stampedStorageKey || bcl.stampedFileUrl);
      if (!fs.existsSync(fullDiskPath)) {
        throw new NotFoundError('Le fichier BCL tamponné est introuvable sur le serveur.');
      }

      const fileName = String(bcl.stampedFileName || `BCL_${app.reference}.pdf`);
      const safeDisplayName = fileName.replace(/[^a-zA-Z0-9._ -]/g, '_');
      res.removeHeader('X-Frame-Options');
      res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
      res.setHeader('Content-Type', bcl.stampedMimeType || 'application/pdf');
      res.setHeader(
        'Content-Disposition',
        `${forceDownload ? 'attachment' : 'inline'}; filename="${safeDisplayName}"`
      );
      res.sendFile(fullDiskPath);
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/v1/bank/cases/:id/validate - Validation financière et émission Lettre BCL par la banque
bankRouter.post('/cases/:id/validate', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bank = (req as any).bank;
    const actor = req.user!;
    const { id } = req.params;
    const {
      localBalance,
      cadBalance,
      rate,
      currency,
      signatoryName,
      signatoryTitle,
      city,
      signatureData,
      complianceChecks,
      internalNotes
    } = req.body;

    const app = await prisma.candidateApplication.findFirst({
      where: {
        bankId: bank.id,
        OR: [{ id }, { reference: id }]
      },
      include: {
        candidate: { include: { user: true } }
      }
    });

    if (!app) {
      throw new NotFoundError('Dossier introuvable ou non rattaché à votre établissement bancaire.');
    }

    if (app.status === ApplicationStatus.COMPLETED) {
      throw new BadRequestError('Ce dossier est déjà certifié RVD par GFASC Inc. et ne peut plus être modifié.');
    }

    if (!app.mandateSigned) {
      throw new BadRequestError(
        'Le mandat électronique de divulgation bancaire (Étape 3) doit être signé avant d’émettre une lettre BCL.'
      );
    }

    const numLocal = Number(localBalance);
    const numRate = Number(rate) || 1;
    const numCad =
      cadBalance !== undefined ? Number(cadBalance) : Math.round((numLocal / numRate) * 100) / 100;

    if (!numLocal || numLocal <= 0) {
      throw new BadRequestError('Le solde vérifié en devise locale doit être supérieur à zéro.');
    }

    const signatureDate = new Date().toISOString();
    const cleanSignatory = String(signatoryName || actor.email).trim();
    const bclRef = `BCL-${app.reference}-${crypto.randomInt(1000, 9999)}`;
    const bclHash =
      'SHA256-' +
      crypto
        .createHash('sha256')
        .update(
          `${bclRef}|${app.reference}|${bank.swiftCode || bank.code}|${numLocal}|${numCad}|${cleanSignatory}|${signatureDate}`
        )
        .digest('hex')
        .slice(0, 16)
        .toUpperCase();

    const existingBcl =
      app.bclData && typeof app.bclData === 'object' && !Array.isArray(app.bclData)
        ? (app.bclData as Record<string, any>)
        : {};

    const bclData = {
      ...existingBcl,
      bankName: bank.name,
      bankSwift: bank.swiftCode,
      bankCountry: bank.country,
      bankLicenseNumber: bank.licenseNumber,
      verifiedBalanceLocal: numLocal,
      verifiedBalanceXaf: numLocal,
      verifiedBalanceCad: numCad,
      currency: currency || app.currency || 'XAF',
      rate: numRate,
      signatoryName: cleanSignatory,
      signatoryTitle: signatoryTitle || 'Officier de Conformité Bancaire',
      signatoryEmail: actor.email,
      city: city || '',
      signatureDate,
      signatureData: signatureData || `${cleanSignatory} · ${bank.code} · CERTIFIED`,
      bclRef,
      bclHash,
      complianceChecks: complianceChecks || { mandate: true, noLien: true, originals: true },
      internalNotes: internalNotes ? String(internalNotes).trim() : undefined
    };

    const updated = await prisma.candidateApplication.update({
      where: { id: app.id },
      data: {
        status: ApplicationStatus.BANK_VERIFIED,
        localBalance: numLocal,
        cadBalance: numCad,
        exchangeRate: numRate,
        currency: currency || app.currency || 'XAF',
        rejectionReason: null,
        rejectionComment: null,
        bclData
      },
      include: {
        bank: true,
        candidate: {
          include: {
            user: { select: { id: true, email: true } },
            documents: { orderBy: { uploadedAt: 'desc' } }
          }
        },
        documents: { orderBy: { uploadedAt: 'desc' } }
      }
    });

    await prisma.candidateProfile.update({
      where: { id: app.candidateId },
      data: { currentStep: Math.max(app.candidate.currentStep, 5) }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: actor.email,
        action: 'BANK_BCL_ISSUED',
        entity: 'CandidateApplication',
        entityId: updated.reference,
        ipAddress: req.ip || '127.0.0.1',
        metadata: {
          bankId: bank.id,
          bankName: bank.name,
          bclRef,
          bclHash,
          localBalance: numLocal,
          cadBalance: numCad,
          currency: updated.currency
        }
      }
    });

    const candidateEmail = updated.candidate?.user?.email;
    const candidateName = `${updated.applicantFirstName} ${updated.applicantLastName}`;

    await Promise.all([
      mailService.createNotification({
        userId: updated.candidate?.user?.id,
        title: `Lettre BCL émise par ${bank.name}`,
        body: `Votre solde (${numCad.toLocaleString('fr-CA', { minimumFractionDigits: 2 })} $ CAD) a été certifié par ${bank.name} (${bclRef}).`,
        category: 'BANK_VALIDATION',
        link: '/candidate/verification/status'
      }),
      mailService.createNotification({
        role: UserRole.GFASC_ADMIN,
        title: `BCL reçue — ${updated.reference}`,
        body: `${bank.name} a certifié le dossier de ${candidateName} (${bclRef}). Revue finale GFASC requise.`,
        category: 'ADMIN_REVIEW',
        link: `/admin/verifications/${updated.id}`
      })
    ]);

    if (candidateEmail) {
      await mailService.sendBankValidationDecision({
        candidateEmail,
        candidateName,
        caseReference: updated.reference,
        bankName: bank.name,
        status: 'BANK_VERIFIED',
        cadBalance: numCad,
        bclRef
      });
    }

    sendSuccess(
      res,
      mapDbApplicationToCase(updated),
      `Lettre BCL (${bclRef}) signée et transmise à GFASC Inc.`
    );
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/bank/cases/:id/reject - Rejet / Signalement motivé d'un dossier par la banque
bankRouter.post('/cases/:id/reject', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bank = (req as any).bank;
    const actor = req.user!;
    const { id } = req.params;
    const { reason, rejectionReason, comment, rejectionComment } = req.body;

    const finalReason = (rejectionReason || reason || '').trim();
    if (!finalReason) {
      throw new BadRequestError('Un motif de rejet est obligatoire.');
    }

    const app = await prisma.candidateApplication.findFirst({
      where: {
        bankId: bank.id,
        OR: [{ id }, { reference: id }]
      },
      include: {
        candidate: { include: { user: true } }
      }
    });

    if (!app) {
      throw new NotFoundError('Dossier introuvable ou non rattaché à votre établissement bancaire.');
    }

    if (app.status === ApplicationStatus.COMPLETED) {
      throw new BadRequestError('Un dossier déjà certifié RVD ne peut plus être rejeté par la banque.');
    }

    const updated = await prisma.candidateApplication.update({
      where: { id: app.id },
      data: {
        status: ApplicationStatus.REJECTED,
        rejectionReason: finalReason,
        rejectionComment: (rejectionComment || comment || '').trim() || null
      },
      include: {
        bank: true,
        candidate: {
          include: {
            user: { select: { id: true, email: true } },
            documents: { orderBy: { uploadedAt: 'desc' } }
          }
        },
        documents: { orderBy: { uploadedAt: 'desc' } }
      }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: actor.email,
        action: 'BANK_CASE_REJECTED',
        entity: 'CandidateApplication',
        entityId: updated.reference,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { bankId: bank.id, bankName: bank.name, reason: finalReason }
      }
    });

    const candidateEmail = updated.candidate?.user?.email;
    const candidateName = `${updated.applicantFirstName} ${updated.applicantLastName}`;

    await Promise.all([
      mailService.createNotification({
        userId: updated.candidate?.user?.id,
        title: `Dossier rejeté par ${bank.name}`,
        body: `Motif : ${finalReason}. ${updated.rejectionComment || ''}`,
        category: 'BANK_REJECTION',
        link: '/candidate/verification/status'
      }),
      mailService.createNotification({
        role: UserRole.GFASC_ADMIN,
        title: `Rejet bancaire — ${updated.reference}`,
        body: `${bank.name} a signalé/rejeté le dossier de ${candidateName} (${finalReason}).`,
        category: 'FRAUD_ALERT',
        link: `/admin/verifications/${updated.id}`
      })
    ]);

    if (candidateEmail) {
      await mailService.sendBankValidationDecision({
        candidateEmail,
        candidateName,
        caseReference: updated.reference,
        bankName: bank.name,
        status: 'REJECTED',
        reason: finalReason,
        comment: updated.rejectionComment || undefined
      });
    }

    sendSuccess(res, mapDbApplicationToCase(updated), `Dossier ${updated.reference} rejeté.`);
  } catch (err) {
    next(err);
  }
});
