import { Router, Request, Response, NextFunction } from 'express';
import crypto from 'crypto';
import { prisma } from '../../lib/prisma.js';
import { authenticate, requireRole } from '../../common/middlewares/auth.middleware.js';
import { sendSuccess, sendCreated } from '../../common/utils/response.js';
import { NotFoundError, BadRequestError, ForbiddenError } from '../../common/errors/app-error.js';
import { mapDbApplicationToCase } from './case-mapper.js';
import { ApplicationStatus, UserRole } from '@prisma/client';
import { mailService } from '../mail/mail.service.js';

export const verificationRouter = Router();
verificationRouter.use(authenticate);

// POST /api/v1/verifications (Initialise la vérification pour un candidat)
verificationRouter.post('/', async (_req: Request, res: Response, next: NextFunction) => {
  try {
    sendSuccess(res, { started: true, step: 1 }, 'Vérification financière initiée.');
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/verifications (Liste scopée par rôle)
verificationRouter.get('/', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const actor = req.user!;
    const where: any = {};

    if (actor.role === UserRole.CANDIDATE) {
      where.candidate = { userId: actor.userId };
    } else if (actor.role === UserRole.BANK_AGENT) {
      where.bankId = actor.bankId || '__NONE__';
    } else if (actor.role === UserRole.PUBLIC_AUTHORITY) {
      throw new ForbiddenError(
        'Les autorités administratives et consulaires doivent utiliser le Portail Souverain (/api/v1/authority/*).',
        'AUTHORITY_VAULT_REQUIRED'
      );
    }

    const apps = await prisma.candidateApplication.findMany({
      where,
      orderBy: { submittedAt: 'desc' },
      include: {
        bank: true,
        candidate: {
          include: {
            user: { select: { email: true } },
            documents: { orderBy: { uploadedAt: 'desc' } }
          }
        },
        documents: { orderBy: { uploadedAt: 'desc' } }
      }
    });

    sendSuccess(res, apps.map(mapDbApplicationToCase));
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/verifications/:id (Détail complet scopé)
verificationRouter.get('/:id', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const actor = req.user!;
    const { id } = req.params;
    const app = await prisma.candidateApplication.findFirst({
      where: {
        OR: [{ id }, { reference: id }, { certificateRef: id }]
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

    if (!app) {
      throw new NotFoundError(`Dossier de vérification "${id}" introuvable en base de données.`);
    }

    if (actor.role === UserRole.CANDIDATE && app.candidate.userId !== actor.userId) {
      throw new ForbiddenError('Vous ne pouvez consulter que vos propres dossiers.');
    }
    if (actor.role === UserRole.BANK_AGENT && app.bankId !== actor.bankId) {
      throw new ForbiddenError('Ce dossier n’est pas assigné à votre banque.');
    }
    if (actor.role === UserRole.PUBLIC_AUTHORITY) {
      throw new ForbiddenError(
        'Les autorités administratives doivent utiliser l’inspection souveraine (/api/v1/authority/inspect).',
        'AUTHORITY_VAULT_REQUIRED'
      );
    }

    sendSuccess(res, mapDbApplicationToCase(app));
  } catch (err) {
    next(err);
  }
});

// PATCH /api/v1/verifications/:id (Décision administrative ou confirmation BCL banque)
verificationRouter.patch(
  '/:id',
  requireRole(UserRole.BANK_AGENT, UserRole.GFASC_ADMIN, UserRole.GFASC_OFFICER),
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const actor = req.user!;
      const { id } = req.params;
      const {
        status,
        reason,
        cadBalance,
        localBalance,
        rate,
        currency,
        rejectionReason,
        rejectionComment,
        bclLetter
      } = req.body;

      const app = await prisma.candidateApplication.findFirst({
        where: { OR: [{ id }, { reference: id }] },
        include: {
          bank: true,
          candidate: { include: { user: true } }
        }
      });

      if (!app) {
        throw new NotFoundError(`Dossier "${id}" introuvable en base de données.`);
      }

      if (actor.role === UserRole.BANK_AGENT && app.bankId !== actor.bankId) {
        throw new ForbiddenError('Ce dossier n’appartient pas à votre institution bancaire.');
      }

      const updateData: any = {};
      if (status) updateData.status = status as ApplicationStatus;
      if (cadBalance !== undefined) updateData.cadBalance = Number(cadBalance);
      if (localBalance !== undefined) updateData.localBalance = Number(localBalance);
      if (rate !== undefined) updateData.exchangeRate = Number(rate);
      if (currency !== undefined) updateData.currency = currency;
      if (bclLetter !== undefined) updateData.bclData = bclLetter;
      if (rejectionReason !== undefined) updateData.rejectionReason = rejectionReason;
      if (rejectionComment !== undefined) updateData.rejectionComment = rejectionComment;
      if (reason !== undefined && !rejectionReason) updateData.rejectionReason = reason;

      if (status === 'COMPLETED' && !app.certificateRef) {
        const certRef = `RVD-${new Date().getFullYear()}-${String(crypto.randomInt(10000, 99999))}`;
        const issuedAt = new Date();
        const expiresAt = new Date(Date.now() + 365 * 24 * 3600 * 1000);
        const rawSeal = `${certRef}|${app.reference}|${app.applicantPassportNumber}|${issuedAt.toISOString()}`;
        const certHash =
          'SHA256-' + crypto.createHash('sha256').update(rawSeal).digest('hex').slice(0, 16).toUpperCase();

        updateData.certificateRef = certRef;
        updateData.certificateHash = certHash;
        updateData.certificateIssuedAt = issuedAt;
        updateData.certificateExpiresAt = expiresAt;
        updateData.certificateStatus = 'VALID';
      }

      const updatedApp = await prisma.candidateApplication.update({
        where: { id: app.id },
        data: updateData,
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

      let nextStep = app.candidate.currentStep;
      if (status === 'BANK_VERIFIED') nextStep = Math.max(nextStep, 5);
      if (status === 'GFASC_REVIEW') nextStep = Math.max(nextStep, 6);
      if (status === 'COMPLETED') nextStep = 7;

      if (nextStep !== app.candidate.currentStep) {
        await prisma.candidateProfile.update({
          where: { id: app.candidateId },
          data: { currentStep: nextStep }
        });
      }

      await prisma.auditLog.create({
        data: {
          actorEmail: actor.email,
          action: `STATUS_UPDATED_${status}`,
          entity: 'CandidateApplication',
          entityId: updatedApp.reference,
          ipAddress: req.ip || '127.0.0.1',
          metadata: {
            status,
            cadBalance: updatedApp.cadBalance ? Number(updatedApp.cadBalance) : undefined,
            localBalance: updatedApp.localBalance ? Number(updatedApp.localBalance) : undefined,
            rejectionReason: updatedApp.rejectionReason
          }
        }
      });

      const candEmail = updatedApp.candidate?.user?.email;
      const candName = `${updatedApp.applicantFirstName} ${updatedApp.applicantLastName}`;

      if (status === 'BANK_VERIFIED' || (actor.role === UserRole.BANK_AGENT && status === 'REJECTED')) {
        if (candEmail) {
          await mailService.sendBankValidationDecision({
            candidateEmail: candEmail,
            candidateName: candName,
            caseReference: updatedApp.reference,
            bankName: updatedApp.bank?.name || updatedApp.bankName,
            status: status as 'BANK_VERIFIED' | 'REJECTED',
            cadBalance: updatedApp.cadBalance ? Number(updatedApp.cadBalance) : undefined,
            bclRef: bclLetter?.bclRef,
            reason: updatedApp.rejectionReason || undefined,
            comment: updatedApp.rejectionComment || undefined
          });
        }
      } else if (candEmail) {
        await mailService.sendAdminFinalDecision({
          candidateEmail: candEmail,
          candidateName: candName,
          caseReference: updatedApp.reference,
          status,
          certificateRef: updatedApp.certificateRef || undefined,
          certificateHash: updatedApp.certificateHash || undefined,
          reason: updatedApp.rejectionReason || updatedApp.rejectionComment || undefined
        });
      }

      sendSuccess(
        res,
        mapDbApplicationToCase(updatedApp),
        `Dossier ${updatedApp.reference} mis à jour avec le statut ${status}.`
      );
    } catch (err) {
      next(err);
    }
  }
);

// ATTESTATION (RVD/AVF) ROUTER
export const rvdRouter = Router();
rvdRouter.use(authenticate, requireRole(UserRole.GFASC_ADMIN, UserRole.GFASC_OFFICER));

rvdRouter.post('/', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const actor = req.user!;
    const { id } = req.body;
    if (!id) {
      throw new BadRequestError('Identifiant ou référence du dossier requis.');
    }

    const targetApp = await prisma.candidateApplication.findFirst({
      where: { OR: [{ id }, { reference: id }] },
      include: { candidate: { include: { user: true } } }
    });

    if (!targetApp) {
      throw new NotFoundError('Aucun dossier candidat trouvé pour émettre une attestation.');
    }

    const refNumber =
      targetApp.certificateRef || `RVD-${new Date().getFullYear()}-${String(crypto.randomInt(10000, 99999))}`;
    const issuedAt = new Date();
    const expiresAt = new Date(Date.now() + 365 * 24 * 3600 * 1000);
    const rawSeal = `${refNumber}|${targetApp.reference}|${targetApp.applicantPassportNumber}|${issuedAt.toISOString()}`;
    const hash = 'SHA256-' + crypto.createHash('sha256').update(rawSeal).digest('hex').slice(0, 16).toUpperCase();

    const updated = await prisma.candidateApplication.update({
      where: { id: targetApp.id },
      data: {
        status: ApplicationStatus.COMPLETED,
        certificateRef: refNumber,
        certificateHash: hash,
        certificateIssuedAt: issuedAt,
        certificateExpiresAt: expiresAt,
        certificateStatus: 'VALID'
      }
    });

    await prisma.candidateProfile.update({
      where: { id: targetApp.candidateId },
      data: { currentStep: 7 }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: actor.email,
        action: 'RVD_CERTIFICATE_ISSUED',
        entity: 'CandidateApplication',
        entityId: refNumber,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { applicationRef: updated.reference, hash }
      }
    });

    if (targetApp.candidate?.user?.email) {
      await mailService.sendAdminFinalDecision({
        candidateEmail: targetApp.candidate.user.email,
        candidateName: `${updated.applicantFirstName} ${updated.applicantLastName}`,
        caseReference: updated.reference,
        status: 'COMPLETED',
        certificateRef: refNumber,
        certificateHash: hash
      });
    }

    sendCreated(
      res,
      {
        reference: refNumber,
        caseReference: updated.reference,
        candidateId: updated.candidateId,
        candidateName: `${updated.applicantFirstName} ${updated.applicantLastName}`,
        passportNumber: updated.applicantPassportNumber,
        status: 'VALID' as const,
        issuedAt: issuedAt.toISOString().split('T')[0]!,
        expiresAt: expiresAt.toISOString().split('T')[0]!,
        bank: updated.bankName,
        cadBalance: updated.cadBalance ? Number(updated.cadBalance) : 0,
        hash
      },
      'Rapport de Vérification Documentaire (RVD) émis et scellé en base de données.'
    );
  } catch (err) {
    next(err);
  }
});

rvdRouter.patch('/:reference', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const actor = req.user!;
    const { reference } = req.params;
    const app = await prisma.candidateApplication.findFirst({
      where: {
        OR: [
          { certificateRef: { equals: reference, mode: 'insensitive' } },
          { reference: { equals: reference, mode: 'insensitive' } }
        ]
      }
    });

    if (!app) {
      throw new NotFoundError('Attestation introuvable en base de données.');
    }

    const updated = await prisma.candidateApplication.update({
      where: { id: app.id },
      data: { certificateStatus: 'REVOKED' }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: actor.email,
        action: 'RVD_CERTIFICATE_REVOKED',
        entity: 'CandidateApplication',
        entityId: updated.certificateRef || updated.reference,
        ipAddress: req.ip || '127.0.0.1'
      }
    });

    sendSuccess(
      res,
      {
        reference: updated.certificateRef || updated.reference,
        candidateId: updated.candidateId,
        status: 'REVOKED',
        issuedAt: updated.certificateIssuedAt ? updated.certificateIssuedAt.toISOString().split('T')[0] : '',
        expiresAt: updated.certificateExpiresAt ? updated.certificateExpiresAt.toISOString().split('T')[0] : '',
        bank: updated.bankName,
        cadBalance: updated.cadBalance ? Number(updated.cadBalance) : 0,
        hash: updated.certificateHash || ''
      },
      'Attestation révoquée en base de données.'
    );
  } catch (err) {
    next(err);
  }
});

// PUBLIC & AUTHORITY VERIFICATION ROUTER
export const publicRouter = Router();

publicRouter.get('/verify/:reference', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const ref = decodeURIComponent(req.params.reference).trim();
    const app = await prisma.candidateApplication.findFirst({
      where: {
        OR: [
          { certificateRef: { equals: ref, mode: 'insensitive' } },
          { reference: { equals: ref, mode: 'insensitive' } },
          { applicantPassportNumber: { equals: ref, mode: 'insensitive' } }
        ]
      },
      include: {
        bank: true,
        candidate: {
          include: {
            user: { select: { email: true } },
            documents: true
          }
        },
        documents: true
      }
    });

    if (!app) {
      return sendSuccess(res, null);
    }

    const doc = {
      reference: app.certificateRef || app.reference,
      caseReference: app.reference,
      candidateId: app.candidateId,
      candidateName: `${app.applicantFirstName} ${app.applicantLastName}`,
      passportNumber: app.applicantPassportNumber,
      school: app.school,
      applicationType: app.applicationType,
      status: (app.certificateStatus ||
        (app.status === 'COMPLETED' ? 'VALID' : app.status === 'REJECTED' ? 'REVOKED' : 'VALID')) as
        | 'VALID'
        | 'REVOKED'
        | 'EXPIRED',
      applicationStatus: app.status,
      issuedAt: (app.certificateIssuedAt || app.submittedAt).toISOString().split('T')[0]!,
      expiresAt: (app.certificateExpiresAt || new Date(Date.now() + 365 * 24 * 3600 * 1000))
        .toISOString()
        .split('T')[0]!,
      bank: app.bank?.name || app.bankName,
      cadBalance: app.cadBalance ? Number(app.cadBalance) : 0,
      localBalance: app.localBalance ? Number(app.localBalance) : 0,
      currency: app.currency || 'XAF',
      hash: app.certificateHash || app.mandateHash || 'SHA256-PENDING',
      bclData: app.bclData || null,
      documentsCount: app.documents.length
    };

    await prisma.auditLog.create({
      data: {
        actorEmail: 'verification-publique@gfasc.ca',
        action: 'AUTHORITY_DOCUMENT_VERIFIED',
        entity: 'CandidateApplication',
        entityId: app.reference,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { searchedReference: ref }
      }
    });

    sendSuccess(res, {
      document: doc,
      caseDetails: mapDbApplicationToCase(app)
    });
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/public/challenge — Vérification stricte des 4 derniers caractères du passeport (sans code magique)
publicRouter.post('/challenge', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { reference, suffix } = req.body;
    const cleanRef = (reference || '').trim();
    const cleanSuffix = (suffix || '').trim().toUpperCase();

    if (!cleanRef || !cleanSuffix) {
      throw new BadRequestError('Référence et 4 derniers caractères du passeport requis.');
    }

    const app = await prisma.candidateApplication.findFirst({
      where: {
        OR: [
          { certificateRef: { equals: cleanRef, mode: 'insensitive' } },
          { reference: { equals: cleanRef, mode: 'insensitive' } },
          { applicantPassportNumber: { equals: cleanRef, mode: 'insensitive' } }
        ]
      },
      include: {
        bank: true,
        candidate: {
          include: {
            user: { select: { email: true } },
            documents: true
          }
        },
        documents: true
      }
    });

    if (!app) {
      throw new BadRequestError('Référence de dossier ou d’attestation introuvable.');
    }

    const actualSuffix = (app.applicantPassportNumber || app.candidate?.passportNumber || '').slice(-4).toUpperCase();
    if (!actualSuffix || cleanSuffix !== actualSuffix) {
      throw new BadRequestError('Les 4 derniers caractères du numéro de passeport ne correspondent pas au titulaire du dossier.');
    }

    const doc = {
      reference: app.certificateRef || app.reference,
      caseReference: app.reference,
      candidateId: app.candidateId,
      status: (app.certificateStatus || 'VALID') as 'VALID' | 'REVOKED' | 'EXPIRED',
      issuedAt: (app.certificateIssuedAt || app.submittedAt).toISOString().split('T')[0]!,
      expiresAt: (app.certificateExpiresAt || new Date(Date.now() + 365 * 24 * 3600 * 1000))
        .toISOString()
        .split('T')[0]!,
      bank: app.bank?.name || app.bankName,
      cadBalance: app.cadBalance ? Number(app.cadBalance) : 0,
      hash: app.certificateHash || app.mandateHash || 'SHA256-VERIFIED'
    };

    await prisma.auditLog.create({
      data: {
        actorEmail: 'autorite-consulaire@gfasc.ca',
        action: 'AUTHORITY_IDENTITY_UNLOCKED',
        entity: 'CandidateApplication',
        entityId: app.reference,
        ipAddress: req.ip || '127.0.0.1'
      }
    });

    sendSuccess(res, {
      document: doc,
      extended: {
        firstName: app.applicantFirstName,
        lastName: app.applicantLastName,
        dateOfBirth: app.applicantDateOfBirth.toISOString().split('T')[0],
        nationality: app.candidate.nationality,
        passportNumber: app.applicantPassportNumber,
        school: app.school,
        applicationType: app.applicationType,
        accountNumber: app.accountNumber,
        fundSource: app.fundSource,
        bclData: app.bclData
      },
      caseDetails: mapDbApplicationToCase(app)
    });
  } catch (err) {
    next(err);
  }
});
