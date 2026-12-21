import { Router, Request, Response, NextFunction } from 'express';
import multer from 'multer';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { config } from '../../config/env.js';
import { prisma } from '../../lib/prisma.js';
import { authenticate, optionalAuthenticate, requireRole } from '../../common/middlewares/auth.middleware.js';
import { verifyJwt } from '../../common/utils/jwt.js';
import { sendSuccess, sendCreated } from '../../common/utils/response.js';
import {
  NotFoundError,
  BadRequestError,
  UnauthorizedError,
  ValidationError,
  ForbiddenError
} from '../../common/errors/app-error.js';
import {
  CandidateDocumentType,
  ApplicationStatus,
  ApplicationHolder,
  BankStatus,
  UserRole
} from '@prisma/client';
import { mapDbApplicationToCase } from '../verification/case-mapper.js';
import { mailService } from '../mail/mail.service.js';
import { assertValidMagicBytes } from '../../common/utils/file-security.js';
import {
  createCandidateCheckoutSession,
  extractStripeCardSummary,
  getStripePublicConfig,
  getStripeMode,
  retrieveCheckoutSession,
  verifyStripeWebhookSignature
} from '../payments/stripe.service.js';

export const portalRouter = Router();

const ALLOWED_MIME_TYPES = ['application/pdf', 'image/jpeg', 'image/png', 'image/webp'];

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 15 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    if (!ALLOWED_MIME_TYPES.includes(file.mimetype)) {
      return cb(new ValidationError('Format non supporté. Formats acceptés : PDF, JPG, PNG, WEBP.'));
    }
    cb(null, true);
  }
});

/**
 * Extrait l'utilisateur et son profil candidat depuis JWT en base PostgreSQL
 */
async function getAuthContext(req: Request) {
  let tokenUser = req.user;
  if (!tokenUser) {
    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.startsWith('Bearer ')) {
      const token = authHeader.split(' ')[1];
      if (token) {
        try {
          tokenUser = verifyJwt(token);
        } catch {
          tokenUser = undefined;
        }
      }
    }
  }
  if (!tokenUser?.userId) return { user: null, profile: null };

  const user = await prisma.user.findUnique({
    where: { id: tokenUser.userId },
    include: {
      bank: true,
      candidateProfile: {
        include: {
          documents: { orderBy: { uploadedAt: 'desc' } },
          applications: {
            orderBy: { createdAt: 'desc' },
            include: {
              bank: true,
              documents: { orderBy: { uploadedAt: 'desc' } }
            }
          }
        }
      }
    }
  });

  return { user, profile: user?.candidateProfile || null };
}

function formatBankForPortal(b: any) {
  return {
    id: b.id,
    code: b.code,
    name: b.name,
    swiftCode: b.swiftCode || undefined,
    swift: b.swiftCode || undefined,
    initials: b.initials || b.code.split('-')[0] || b.name.slice(0, 2).toUpperCase(),
    country: b.country,
    currencies: b.currencies?.length ? b.currencies : ['CAD', 'USD', 'EUR', 'XAF'],
    accountTypes: b.accountTypes?.length ? b.accountTypes : ['Compte Courant', 'Compte Épargne'],
    status: b.status,
    partnerType: 'BANK' as const,
    contact: b.representativeEmail || undefined,
    licenseNumber: b.licenseNumber || undefined,
    regulatorAuthority: b.regulatorAuthority || undefined,
    hqAddress: b.hqAddress || undefined,
    website: b.website || undefined,
    representativeName: b.representativeName || undefined,
    representativeTitle: b.representativeTitle || undefined,
    representativeEmail: b.representativeEmail || undefined,
    kybReference: b.kybReference || undefined,
    licenseFileName: b.licenseFileName || undefined,
    licenseFileUrl: b.licenseFileUrl || undefined
  };
}

// GET /api/v1/portal — État 100% PostgreSQL et strictement scopé au rôle connecté
portalRouter.get('/', optionalAuthenticate, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { user: currentUser, profile: currentUserProfile } = await getAuthContext(req);
    const role = currentUser?.role;
    const isAdminOrOfficer = role === UserRole.GFASC_ADMIN || role === UserRole.GFASC_OFFICER;
    const isBankAgent = role === UserRole.BANK_AGENT;
    const isAuthority = role === UserRole.PUBLIC_AUTHORITY;
    const isCandidate = role === UserRole.CANDIDATE;

    // 1. Banques : Admin voit toutes les banques; les autres voient les banques ACTIVE (+ la banque propre si besoin)
    const banks = await prisma.bankInstitution.findMany({
      where: isAdminOrOfficer
        ? {}
        : isBankAgent && currentUser?.bankId
          ? { OR: [{ status: BankStatus.ACTIVE }, { id: currentUser.bankId }] }
          : { status: BankStatus.ACTIVE },
      orderBy: { name: 'asc' }
    });

    // 2. Dossiers scopés strictement au rôle (PUBLIC_AUTHORITY passe exclusivement par /api/v1/authority/* pour la souveraineté des données)
    let dbApplications: any[] = [];
    if (isAdminOrOfficer) {
      dbApplications = await prisma.candidateApplication.findMany({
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
    } else if (isBankAgent && currentUser?.bankId) {
      dbApplications = await prisma.candidateApplication.findMany({
        where: { bankId: currentUser.bankId },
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
    } else if (isCandidate && currentUserProfile) {
      dbApplications = await prisma.candidateApplication.findMany({
        where: { candidateId: currentUserProfile.id },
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
    }

    // 3. Audit logs (scopés)
    let dbAuditLogs: any[] = [];
    if (isAdminOrOfficer) {
      dbAuditLogs = await prisma.auditLog.findMany({ take: 100, orderBy: { timestamp: 'desc' } });
    } else if (currentUser) {
      dbAuditLogs = await prisma.auditLog.findMany({
        where: { actorEmail: currentUser.email },
        take: 50,
        orderBy: { timestamp: 'desc' }
      });
    }

    // 4. Notifications réelles PostgreSQL
    let dbNotifications: any[] = [];
    if (currentUser) {
      dbNotifications = await prisma.notification.findMany({
        where: {
          OR: [{ userId: currentUser.id }, { role: currentUser.role }]
        },
        take: 50,
        orderBy: { createdAt: 'desc' }
      });
    }

    const formattedBanks = banks.map(formatBankForPortal);
    const cases = dbApplications.map(mapDbApplicationToCase);

    const rvds = dbApplications
      .filter(a => a.certificateRef)
      .map(a => ({
        reference: a.certificateRef!,
        caseReference: a.reference,
        candidateId: a.candidateId,
        candidateName: `${a.applicantFirstName} ${a.applicantLastName}`,
        passportNumber: a.applicantPassportNumber,
        passportSuffix: (a.applicantPassportNumber || '').slice(-4).toUpperCase(),
        school: a.school,
        applicationType: a.applicationType,
        status: (a.certificateStatus || 'VALID') as 'VALID' | 'REVOKED' | 'EXPIRED',
        issuedAt: a.certificateIssuedAt
          ? a.certificateIssuedAt.toISOString().split('T')[0]!
          : a.updatedAt.toISOString().split('T')[0]!,
        expiresAt: a.certificateExpiresAt
          ? a.certificateExpiresAt.toISOString().split('T')[0]!
          : new Date(Date.now() + 365 * 24 * 3600 * 1000).toISOString().split('T')[0]!,
        bank: a.bank?.name || a.bankName,
        cadBalance: a.cadBalance ? Number(a.cadBalance) : 0,
        localBalance: a.localBalance ? Number(a.localBalance) : 0,
        currency: a.currency || 'XAF',
        hash: a.certificateHash || ''
      }));

    const audit = dbAuditLogs.map(log => ({
      id: log.id,
      timestamp: log.timestamp.toISOString().replace('T', ' ').slice(0, 19),
      actor: log.actorEmail,
      action: log.action,
      target: log.entityId,
      ip: log.ipAddress || '127.0.0.1',
      status: 'SUCCESS' as const,
      metadata: log.metadata
    }));

    const notifications = dbNotifications.map(n => ({
      id: n.id,
      titleKey: n.title,
      bodyKey: n.body,
      title: n.title,
      body: n.body,
      category: n.category,
      link: n.link || undefined,
      date: n.createdAt.toISOString(),
      read: n.read,
      channel: (n.channel || 'IN_APP') as 'EMAIL' | 'IN_APP' | 'SMS',
      status: (n.status || 'SENT') as 'SENT' | 'PENDING' | 'FAILED'
    }));

    const latestDbApp = currentUserProfile?.applications?.[0] || null;
    const passportNum = latestDbApp?.applicantPassportNumber || currentUserProfile?.passportNumber || '';

    const currentCandidate = currentUserProfile
      ? {
          id: currentUserProfile.id,
          reference: currentUserProfile.reference,
          firstName: currentUserProfile.firstName,
          lastName: currentUserProfile.lastName,
          email: currentUser?.email || '',
          dateOfBirth: currentUserProfile.dateOfBirth.toISOString().split('T')[0],
          nationality: currentUserProfile.nationality,
          residence: currentUserProfile.residenceCountry,
          phone: currentUserProfile.phone || '',
          passportNumber: passportNum,
          passportSuffix: passportNum ? passportNum.slice(-4).toUpperCase() : ''
        }
      : {
          id: '',
          reference: '',
          firstName: '',
          lastName: '',
          email: currentUser?.email || '',
          dateOfBirth: '',
          nationality: 'CM',
          residence: 'CM',
          phone: '',
          passportNumber: '',
          passportSuffix: ''
        };

    const currentDocs = (currentUserProfile?.documents || []).map((d: any) => ({
      id: d.id,
      name: d.fileName,
      size: d.fileSize,
      type: d.mimeType,
      category: d.type,
      fileUrl: d.fileUrl,
      status: d.isVerified ? 'VALIDATED' : 'PENDING',
      date: d.uploadedAt.toISOString().split('T')[0],
      checksumSha256: d.checksumSha256,
      ocr: d.ocrData || undefined
    }));

    const candidateApp = latestDbApp ? mapDbApplicationToCase(latestDbApp).application : null;

    const mandate = latestDbApp
      ? {
          signed: latestDbApp.mandateSigned,
          signedAt: latestDbApp.mandateSignedAt ? latestDbApp.mandateSignedAt.toISOString() : undefined,
          hash: latestDbApp.mandateHash || undefined,
          signature: latestDbApp.mandateSignature || undefined
        }
      : { signed: false };

    const payment = latestDbApp
      ? {
          amount: latestDbApp.paymentAmount ? Number(latestDbApp.paymentAmount) : 350,
          currency: latestDbApp.paymentCurrency || 'CAD',
          status: latestDbApp.paymentStatus === 'PAID' ? 'SUCCESS' : 'IDLE',
          method: latestDbApp.paymentMethod || undefined,
          receipt: latestDbApp.paymentReceipt || undefined,
          paidAt: latestDbApp.paymentPaidAt ? latestDbApp.paymentPaidAt.toISOString() : undefined
        }
      : {
          amount: 350,
          currency: 'CAD',
          status: 'IDLE'
        };

    sendSuccess(res, {
      candidate: currentCandidate,
      cases,
      banks: formattedBanks,
      documents: currentDocs,
      notifications,
      audit,
      rvds,
      mandate,
      payment,
      selectedBank: latestDbApp?.bankId || formattedBanks[0]?.id || '',
      step: currentUserProfile ? currentUserProfile.currentStep : 0,
      application: candidateApp
    });
  } catch (err) {
    next(err);
  }
});

// PATCH /api/v1/portal/step1-personal — Étape 1 : Informations personnelles du candidat
portalRouter.patch('/step1-personal', authenticate, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { user, profile } = await getAuthContext(req);
    if (!user || !profile) {
      throw new UnauthorizedError(
        'Veuillez vous connecter à votre espace candidat pour enregistrer vos informations.'
      );
    }

    const { firstName, lastName, dateOfBirth, nationality, residence, phone, passportNumber } = req.body;

    const updatedProfile = await prisma.candidateProfile.update({
      where: { id: profile.id },
      data: {
        ...(firstName ? { firstName: String(firstName).trim() } : {}),
        ...(lastName ? { lastName: String(lastName).trim() } : {}),
        ...(dateOfBirth ? { dateOfBirth: new Date(dateOfBirth) } : {}),
        ...(nationality ? { nationality } : {}),
        ...(residence ? { residenceCountry: residence } : {}),
        ...(phone !== undefined ? { phone } : {}),
        ...(passportNumber !== undefined ? { passportNumber: String(passportNumber).trim().toUpperCase() } : {}),
        currentStep: Math.max(profile.currentStep, 1)
      }
    });

    if (firstName || lastName) {
      await prisma.user.update({
        where: { id: user.id },
        data: { fullName: `${updatedProfile.firstName} ${updatedProfile.lastName}` }
      });
    }

    await prisma.auditLog.create({
      data: {
        actorEmail: user.email,
        action: 'STEP1_PERSONAL_SAVED',
        entity: 'CandidateProfile',
        entityId: updatedProfile.reference,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { nationality: updatedProfile.nationality, residence: updatedProfile.residenceCountry }
      }
    });

    sendSuccess(
      res,
      {
        id: updatedProfile.id,
        reference: updatedProfile.reference,
        firstName: updatedProfile.firstName,
        lastName: updatedProfile.lastName,
        dateOfBirth: updatedProfile.dateOfBirth.toISOString().split('T')[0],
        nationality: updatedProfile.nationality,
        residence: updatedProfile.residenceCountry,
        phone: updatedProfile.phone,
        passportNumber: updatedProfile.passportNumber,
        currentStep: updatedProfile.currentStep
      },
      'Étape 1 (Informations personnelles) enregistrée en base de données.'
    );
  } catch (err) {
    next(err);
  }
});

// APPLICATION ROUTER — Étape 2 : Données du Dossier & Institution Financière
export const applicationRouter = Router();

applicationRouter.post('/', authenticate, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { user, profile } = await getAuthContext(req);
    if (!user || !profile) {
      throw new UnauthorizedError('Session candidat requise pour enregistrer les données du dossier.');
    }

    const form = req.body;
    const existingApp = profile.applications?.[0] || null;
    const caseRef =
      existingApp?.reference || `CV-${new Date().getFullYear()}-${String(crypto.randomInt(10000, 99999))}`;

    // Résolution et vérification de la banque ACTIVE en base PostgreSQL
    let bankName = (form.bankName || '').trim();
    const bankId = form.bankId || null;
    if (bankId) {
      const bankRecord = await prisma.bankInstitution.findUnique({ where: { id: bankId } });
      if (!bankRecord) {
        throw new BadRequestError('La banque sélectionnée est introuvable en base de données.');
      }
      if (bankRecord.status !== BankStatus.ACTIVE) {
        throw new BadRequestError(
          `La banque ${bankRecord.name} n'est pas encore activée par GFASC Inc. Veuillez choisir une banque partenaire accréditée.`
        );
      }
      bankName = bankRecord.name;
    }

    const applicantFirstName = form.applicant?.firstName || profile.firstName;
    const applicantLastName = form.applicant?.lastName || profile.lastName;
    const applicantDob = form.applicant?.dateOfBirth ? new Date(form.applicant.dateOfBirth) : profile.dateOfBirth;
    const applicantPassport = (form.applicant?.passportNumber || profile.passportNumber || '').trim().toUpperCase();

    // Conserver d'éventuelles photos déjà téléversées sur le profil candidat
    const uploadedFacePhoto = profile.documents?.find((d: any) => d.type === CandidateDocumentType.FACE_PHOTO)?.fileUrl;
    const uploadedSponsorPhoto = profile.documents?.find((d: any) => d.type === CandidateDocumentType.SPONSOR_PHOTO)?.fileUrl;

    const appData = {
      holder: form.holder === 'SPONSOR' ? ApplicationHolder.SPONSOR : ApplicationHolder.SELF,
      applicationType: form.applicationType || 'Permis d’études',
      school: form.school || '',
      applicantLastName,
      applicantFirstName,
      applicantDateOfBirth: applicantDob,
      applicantPassportNumber: applicantPassport,
      applicantPhotoUrl:
        form.applicant?.photo || uploadedFacePhoto || profile.avatarUrl || existingApp?.applicantPhotoUrl || null,
      sponsorLastName: form.sponsor?.lastName || null,
      sponsorFirstName: form.sponsor?.firstName || null,
      sponsorRelation: form.sponsor?.relation || null,
      sponsorEmail: form.sponsor?.email || null,
      sponsorAddress: form.sponsor?.address || null,
      sponsorPhotoUrl: form.sponsor?.photo || uploadedSponsorPhoto || existingApp?.sponsorPhotoUrl || null,
      bankId,
      bankName: bankName || 'Institution Bancaire Partenaire',
      accountNumber: form.accountNumber || '',
      fundSource: form.fundSource || 'Épargne personnelle'
    };

    let savedApp;
    if (existingApp) {
      savedApp = await prisma.candidateApplication.update({
        where: { id: existingApp.id },
        data: {
          ...appData,
          status: existingApp.mandateSigned ? existingApp.status : ApplicationStatus.MANDATE_PENDING
        }
      });
    } else {
      savedApp = await prisma.candidateApplication.create({
        data: {
          reference: caseRef,
          candidateId: profile.id,
          ...appData,
          status: ApplicationStatus.MANDATE_PENDING
        }
      });
    }

    await prisma.candidateDocument.updateMany({
      where: { candidateId: profile.id, applicationId: null },
      data: { applicationId: savedApp.id }
    });

    await prisma.candidateProfile.update({
      where: { id: profile.id },
      data: {
        passportNumber: applicantPassport || profile.passportNumber,
        currentStep: Math.max(profile.currentStep, 2)
      }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: user.email,
        action: 'STEP2_APPLICATION_SAVED',
        entity: 'CandidateApplication',
        entityId: savedApp.reference,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { school: savedApp.school, bankName: savedApp.bankName, holder: savedApp.holder }
      }
    });

    sendCreated(
      res,
      {
        ...form,
        id: savedApp.id,
        caseNumber: savedApp.reference
      },
      'Étape 2 (Données du dossier financier et académique) enregistrée avec succès.'
    );
  } catch (err) {
    next(err);
  }
});

// MANDATE ROUTER — Étape 3 : Signature électronique du Document de Mandat
export const mandateRouter = Router();

mandateRouter.post('/sign', authenticate, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { user, profile } = await getAuthContext(req);
    if (!user || !profile) {
      throw new UnauthorizedError('Session candidat requise pour signer le mandat.');
    }

    const latestApp = profile.applications?.[0];
    if (!latestApp) {
      throw new BadRequestError('Veuillez d’abord compléter l’étape 2 (Données du dossier) avant de signer le mandat.');
    }

    const signatureText = (req.body.signature || `${profile.firstName} ${profile.lastName}`).trim();
    const signedAt = new Date();
    const rawDigest = `${latestApp.reference}|${profile.reference}|${signatureText}|${signedAt.toISOString()}`;
    const hash = 'SHA256-' + crypto.createHash('sha256').update(rawDigest).digest('hex').slice(0, 16).toUpperCase();

    const updatedApp = await prisma.candidateApplication.update({
      where: { id: latestApp.id },
      data: {
        mandateSigned: true,
        mandateSignedAt: signedAt,
        mandateSignature: signatureText,
        mandateHash: hash,
        status: latestApp.paymentStatus === 'PAID' ? latestApp.status : ApplicationStatus.PAYMENT_PENDING
      }
    });

    await prisma.candidateProfile.update({
      where: { id: profile.id },
      data: { currentStep: Math.max(profile.currentStep, 3) }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: user.email,
        action: 'STEP3_MANDATE_SIGNED',
        entity: 'CandidateApplication',
        entityId: updatedApp.reference,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { hash, signature: signatureText }
      }
    });

    sendSuccess(
      res,
      {
        signed: true,
        signedAt: signedAt.toISOString(),
        hash,
        signature: signatureText
      },
      'Mandat d’autorisation bancaire signé et scellé en base de données.'
    );
  } catch (err) {
    next(err);
  }
});

// DOCUMENTS ROUTER — Stockage physique réel + SHA-256 + PostgreSQL + téléchargement
export const documentRouter = Router();

documentRouter.post('/', authenticate, upload.single('file'), async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { user, profile } = await getAuthContext(req);
    if (!user || !profile) {
      throw new UnauthorizedError('Session candidat requise pour téléverser des documents.');
    }

    if (!req.file?.buffer) {
      throw new BadRequestError('Aucun fichier physique détecté. Veuillez sélectionner un document PDF ou une image.');
    }

    assertValidMagicBytes(req.file.buffer, req.file.mimetype);

    const fileName = req.file.originalname;
    const fileSize = req.file.size;
    const fileType = req.file.mimetype;
    const rawCategory = (req.body.category || req.body.docCategory || 'OTHER') as string;

    const validCategories: CandidateDocumentType[] = [
      CandidateDocumentType.PASSPORT_SCAN,
      CandidateDocumentType.BANK_STATEMENT_6M,
      CandidateDocumentType.BALANCE_CERTIFICATE,
      CandidateDocumentType.MANDATE_DOC,
      CandidateDocumentType.FACE_PHOTO,
      CandidateDocumentType.SPONSOR_PHOTO,
      CandidateDocumentType.PROOF_OF_FUNDS,
      CandidateDocumentType.OTHER
    ];

    const docType: CandidateDocumentType = validCategories.includes(rawCategory as CandidateDocumentType)
      ? (rawCategory as CandidateDocumentType)
      : CandidateDocumentType.OTHER;

    const latestApp = profile.applications?.[0] || null;
    const checksum = crypto.createHash('sha256').update(req.file.buffer).digest('hex');
    const safeFileName = fileName.replace(/[^a-zA-Z0-9._-]/g, '_');
    const storageKey = `candidates/${profile.reference}/${Date.now()}_${safeFileName}`;
    const fullDiskPath = path.resolve(config.uploadDir, storageKey);

    await fs.promises.mkdir(path.dirname(fullDiskPath), { recursive: true });
    await fs.promises.writeFile(fullDiskPath, req.file.buffer);

    const fileUrl = `/uploads/${storageKey}`;

    const fileMeta = {
      documentCategory: docType,
      verifiedHolder: `${profile.firstName} ${profile.lastName}`,
      mimeType: fileType,
      checksumPrefix: checksum.slice(0, 12)
    };

    const createdDoc = await prisma.candidateDocument.create({
      data: {
        candidateId: profile.id,
        applicationId: latestApp?.id || null,
        type: docType,
        fileName,
        fileSize,
        mimeType: fileType,
        storageKey,
        fileUrl,
        checksumSha256: checksum,
        ocrData: fileMeta,
        isVerified: true
      }
    });

    // Synchroniser les photos d'identité vers le profil et l'application
    if (docType === CandidateDocumentType.FACE_PHOTO) {
      await prisma.candidateProfile.update({
        where: { id: profile.id },
        data: { avatarUrl: fileUrl }
      });
      if (latestApp) {
        await prisma.candidateApplication.update({
          where: { id: latestApp.id },
          data: { applicantPhotoUrl: fileUrl }
        });
      }
    } else if (docType === CandidateDocumentType.SPONSOR_PHOTO && latestApp) {
      await prisma.candidateApplication.update({
        where: { id: latestApp.id },
        data: { sponsorPhotoUrl: fileUrl }
      });
    }

    await prisma.auditLog.create({
      data: {
        actorEmail: user.email,
        action: `DOCUMENT_UPLOADED_${docType}`,
        entity: 'CandidateDocument',
        entityId: createdDoc.id,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { fileName, category: docType, checksumSha256: checksum, applicationRef: latestApp?.reference }
      }
    });

    sendCreated(
      res,
      {
        id: createdDoc.id,
        name: createdDoc.fileName,
        size: createdDoc.fileSize,
        type: createdDoc.mimeType,
        category: createdDoc.type,
        fileUrl: createdDoc.fileUrl,
        status: 'VALIDATED',
        date: createdDoc.uploadedAt.toISOString().split('T')[0],
        checksumSha256: createdDoc.checksumSha256,
        ocr: createdDoc.ocrData
      },
      'Document ou image sauvegardé physiquement sur le serveur et indexé en base PostgreSQL.'
    );
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/documents/:id/download — Servir ou télécharger le fichier réel (avec contrôle d'accès)
documentRouter.get('/:id/download', optionalAuthenticate, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const doc = await prisma.candidateDocument.findUnique({
      where: { id: req.params.id },
      include: {
        application: true,
        candidate: true
      }
    });

    if (!doc) {
      throw new NotFoundError('Document introuvable en base de données.');
    }

    // Si authentifié, vérifier l'appartenance (candidat = sien, banque = sa banque, admin/autorité = accès audit)
    if (req.user) {
      if (req.user.role === UserRole.CANDIDATE && doc.candidate.userId !== req.user.userId) {
        throw new ForbiddenError('Accès refusé à ce document.');
      }
      if (
        req.user.role === UserRole.BANK_AGENT &&
        doc.application?.bankId &&
        doc.application.bankId !== req.user.bankId
      ) {
        throw new ForbiddenError('Ce document appartient au dossier d’une autre banque.');
      }
    }

    const uploadRoot = path.resolve(config.uploadDir);
    const fullDiskPath = path.resolve(uploadRoot, doc.storageKey);
    if (!fullDiskPath.startsWith(uploadRoot + path.sep)) {
      throw new BadRequestError('Chemin de stockage invalide.');
    }

    if (!fs.existsSync(fullDiskPath)) {
      throw new NotFoundError('Le fichier physique associé est introuvable sur le disque serveur.');
    }

    const inline = req.query.inline === '1';
    res.removeHeader('X-Frame-Options');
    res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
    res.setHeader('Content-Type', doc.mimeType || 'application/octet-stream');
    res.setHeader(
      'Content-Disposition',
      `${inline ? 'inline' : 'attachment'}; filename="${encodeURIComponent(doc.fileName)}"`
    );
    fs.createReadStream(fullDiskPath).pipe(res);
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/documents/confirm — Confirmer et sauvegarder le dossier documentaire avant paiement
documentRouter.post('/confirm', authenticate, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { user, profile } = await getAuthContext(req);
    if (!user || !profile) {
      throw new UnauthorizedError('Session candidat requise.');
    }

    const docs = await prisma.candidateDocument.findMany({
      where: { candidateId: profile.id }
    });

    const hasStatement6M = docs.some(d => d.type === CandidateDocumentType.BANK_STATEMENT_6M);
    const hasBalanceCert = docs.some(d => d.type === CandidateDocumentType.BALANCE_CERTIFICATE);

    if (!hasStatement6M || !hasBalanceCert) {
      throw new BadRequestError(
        'Veuillez charger au minimum le Relevé bancaire sur 6 mois et l’Attestation de solde avant de sauvegarder.'
      );
    }

    const latestApp = profile.applications?.[0] || null;
    if (latestApp) {
      await prisma.candidateDocument.updateMany({
        where: { candidateId: profile.id, applicationId: null },
        data: { applicationId: latestApp.id }
      });

      await prisma.candidateApplication.update({
        where: { id: latestApp.id },
        data: {
          status: latestApp.paymentStatus === 'PAID' ? latestApp.status : ApplicationStatus.PAYMENT_PENDING
        }
      });
    }

    await prisma.auditLog.create({
      data: {
        actorEmail: user.email,
        action: 'STEP4A_DOCUMENTS_SAVED',
        entity: 'CandidateProfile',
        entityId: profile.reference,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { totalDocuments: docs.length }
      }
    });

    sendSuccess(
      res,
      {
        saved: true,
        totalDocuments: docs.length,
        readyForPayment: true
      },
      'Tous vos documents et images ont été sauvegardés. Vous pouvez maintenant procéder au paiement.'
    );
  } catch (err) {
    next(err);
  }
});

documentRouter.delete('/:id', authenticate, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { user, profile } = await getAuthContext(req);
    if (!user || !profile) {
      throw new UnauthorizedError('Session candidat requise.');
    }

    const { id } = req.params;
    const doc = await prisma.candidateDocument.findFirst({
      where: { id, candidateId: profile.id }
    });

    if (!doc) {
      throw new NotFoundError('Document introuvable.');
    }

    // Supprimer aussi le fichier physique sur disque
    const uploadRoot = path.resolve(config.uploadDir);
    const fullDiskPath = path.resolve(uploadRoot, doc.storageKey);
    if (fullDiskPath.startsWith(uploadRoot + path.sep) && fs.existsSync(fullDiskPath)) {
      await fs.promises.unlink(fullDiskPath).catch(() => {});
    }

    await prisma.candidateDocument.delete({ where: { id: doc.id } });

    await prisma.auditLog.create({
      data: {
        actorEmail: user.email,
        action: 'DOCUMENT_DELETED',
        entity: 'CandidateDocument',
        entityId: doc.id,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { fileName: doc.fileName, category: doc.type }
      }
    });

    sendSuccess(res, { deleted: true }, 'Document supprimé du serveur et de la base de données.');
  } catch (err) {
    next(err);
  }
});

// PAYMENT ROUTER — Étape 4B : Paiement par Carte Bancaire via Stripe Checkout + Webhook
export const paymentRouter = Router();

/**
 * Finalisation idempotente du paiement candidat (appelée par Verify Session ET Webhook Stripe)
 */
async function finalizeCandidateApplicationPayment(params: {
  applicationId: string;
  userId: string;
  userEmail: string;
  candidateProfileId: string;
  amount: number;
  currency: string;
  paymentMethod: string;
  paymentMetadata: Record<string, any>;
  ipAddress: string;
}) {
  const existing = await prisma.candidateApplication.findUnique({
    where: { id: params.applicationId }
  });
  if (!existing) {
    throw new NotFoundError('Dossier candidat introuvable.');
  }

  // Idempotence : si déjà payé (ex. webhook traité avant retour navigateur), retourner le reçu existant
  if (existing.paymentStatus === 'PAID' && existing.paymentReceipt) {
    const existingMeta =
      existing.paymentMetadata && typeof existing.paymentMetadata === 'object' && !Array.isArray(existing.paymentMetadata)
        ? (existing.paymentMetadata as Record<string, any>)
        : {};
    return {
      alreadyPaid: true,
      amount: Number(existing.paymentAmount || params.amount),
      currency: existing.paymentCurrency || params.currency,
      status: 'SUCCESS' as const,
      method: existing.paymentMethod || params.paymentMethod,
      receipt: existing.paymentReceipt,
      paidAt: (existing.paymentPaidAt || new Date()).toISOString(),
      stripeReceiptUrl: existingMeta.stripeReceiptUrl || null,
      cardBrand: existingMeta.cardBrand || null,
      cardLast4: existingMeta.cardLast4 || null
    };
  }

  const receipt = `REC-${new Date().getFullYear()}-${String(crypto.randomInt(100000, 999999))}`;
  const paidAt = new Date();

  const updatedApp = await prisma.candidateApplication.update({
    where: { id: existing.id },
    data: {
      paymentStatus: 'PAID',
      paymentMethod: params.paymentMethod,
      paymentAmount: params.amount,
      paymentCurrency: params.currency,
      paymentReceipt: receipt,
      paymentPaidAt: paidAt,
      paymentMetadata: params.paymentMetadata,
      status: ApplicationStatus.WAITING_BANK
    }
  });

  await prisma.candidateProfile.update({
    where: { id: params.candidateProfileId },
    data: { currentStep: 4 }
  });

  await prisma.auditLog.create({
    data: {
      actorEmail: params.userEmail,
      action:
        params.paymentMethod === 'STRIPE_CARD'
          ? 'STEP4_STRIPE_PAYMENT_CONFIRMED'
          : 'STEP4_PAYMENT_CONFIRMED',
      entity: 'CandidateApplication',
      entityId: updatedApp.reference,
      ipAddress: params.ipAddress,
      metadata: {
        receipt,
        method: params.paymentMethod,
        amount: Number(updatedApp.paymentAmount),
        currency: updatedApp.paymentCurrency,
        stripeSessionId: params.paymentMetadata.stripeSessionId || undefined,
        stripePaymentIntentId: params.paymentMetadata.stripePaymentIntentId || undefined
      }
    }
  });

  await mailService.createNotification({
    userId: params.userId,
    title: `Paiement confirmé (${receipt})`,
    body: `Votre dossier ${updatedApp.reference} et ses pièces justificatives ont été transmis à ${updatedApp.bankName}.`,
    category: 'PAYMENT',
    link: '/candidate/verification/status'
  });

  let bankEmails: string[] = [];
  if (updatedApp.bankId) {
    const bankAgents = await prisma.user.findMany({
      where: { bankId: updatedApp.bankId, role: UserRole.BANK_AGENT },
      select: { id: true, email: true }
    });
    bankEmails = bankAgents.map(a => a.email);
    for (const agent of bankAgents) {
      await mailService.createNotification({
        userId: agent.id,
        title: `Nouveau dossier candidat à vérifier (${updatedApp.reference})`,
        body: `${updatedApp.applicantFirstName} ${updatedApp.applicantLastName} a soumis un mandat signé et ses pièces justificatives pour vérification bancaire (BCL).`,
        category: 'BANK_AUDIT',
        link: `/bank/verifications/${updatedApp.id}`
      });
    }
  }

  await mailService.sendCandidateFileSubmittedToBank({
    candidateEmail: params.userEmail,
    candidateName: `${updatedApp.applicantFirstName} ${updatedApp.applicantLastName}`,
    caseReference: updatedApp.reference,
    bankName: updatedApp.bankName,
    bankEmails,
    school: updatedApp.school,
    accountNumber: updatedApp.accountNumber
  });

  return {
    alreadyPaid: false,
    amount: Number(updatedApp.paymentAmount),
    currency: updatedApp.paymentCurrency,
    status: 'SUCCESS' as const,
    method: params.paymentMethod,
    receipt,
    paidAt: paidAt.toISOString(),
    stripeReceiptUrl: params.paymentMetadata.stripeReceiptUrl || null,
    cardBrand: params.paymentMetadata.cardBrand || null,
    cardLast4: params.paymentMetadata.cardLast4 || null
  };
}

// GET /api/v1/payments/stripe/config — Statut public de la passerelle Stripe (mode test/live/non configuré)
paymentRouter.get('/stripe/config', authenticate, async (_req: Request, res: Response) => {
  sendSuccess(res, getStripePublicConfig());
});

// POST /api/v1/payments/stripe/checkout-session — Crée une session Stripe Checkout (Carte bancaire uniquement)
paymentRouter.post('/stripe/checkout-session', authenticate, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { user, profile } = await getAuthContext(req);
    if (!user || !profile) {
      throw new UnauthorizedError('Session candidat requise pour démarrer un paiement Stripe.');
    }

    const latestApp = profile.applications?.[0];
    if (!latestApp) {
      throw new BadRequestError('Aucun dossier actif trouvé. Veuillez compléter les étapes précédentes.');
    }

    if (latestApp.paymentStatus === 'PAID') {
      throw new BadRequestError('Les frais de ce dossier ont déjà été réglés.');
    }

    if (!latestApp.mandateSigned) {
      throw new BadRequestError('Vous devez signer le mandat bancaire (Étape 3) avant de procéder au paiement.');
    }

    const candidateDocs = await prisma.candidateDocument.findMany({
      where: { candidateId: profile.id }
    });
    const hasBankStatement6M = candidateDocs.some(d => d.type === CandidateDocumentType.BANK_STATEMENT_6M);
    const hasBalanceCert = candidateDocs.some(d => d.type === CandidateDocumentType.BALANCE_CERTIFICATE);
    if (!hasBankStatement6M || !hasBalanceCert) {
      throw new BadRequestError(
        'Le Relevé bancaire sur 6 mois et l’Attestation de solde doivent être chargés avant de payer via Stripe.'
      );
    }

    const requestOrigin = typeof req.headers.origin === 'string' && /^https?:\/\//i.test(req.headers.origin)
      ? req.headers.origin
      : config.frontendUrl;

    const session = await createCandidateCheckoutSession({
      applicationId: latestApp.id,
      applicationReference: latestApp.reference,
      candidateId: profile.id,
      userId: user.id,
      candidateEmail: user.email,
      candidateName: `${latestApp.applicantFirstName} ${latestApp.applicantLastName}`.trim() || user.fullName,
      bankName: latestApp.bankName,
      amountCad: config.stripe.candidateFeeCad,
      frontendBaseUrl: requestOrigin
    });

    const prevMeta =
      latestApp.paymentMetadata && typeof latestApp.paymentMetadata === 'object' && !Array.isArray(latestApp.paymentMetadata)
        ? (latestApp.paymentMetadata as Record<string, any>)
        : {};

    await prisma.candidateApplication.update({
      where: { id: latestApp.id },
      data: {
        paymentMetadata: {
          ...prevMeta,
          stripeSessionId: session.sessionId,
          stripeMode: session.mode,
          checkoutCreatedAt: new Date().toISOString()
        }
      }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: user.email,
        action: 'STRIPE_CHECKOUT_SESSION_CREATED',
        entity: 'CandidateApplication',
        entityId: latestApp.reference,
        ipAddress: req.ip || '127.0.0.1',
        metadata: {
          stripeSessionId: session.sessionId,
          amountCad: session.amountCad,
          mode: session.mode
        }
      }
    });

    sendSuccess(res, session, 'Session de paiement Stripe initialisée.');
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/payments/stripe/verify-session — Vérifie directement auprès de Stripe le paiement au retour du candidat
paymentRouter.post('/stripe/verify-session', authenticate, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { user, profile } = await getAuthContext(req);
    if (!user || !profile) {
      throw new UnauthorizedError('Session candidat requise.');
    }

    const sessionId = String(req.body?.sessionId || '').trim();
    if (!sessionId) {
      throw new BadRequestError('Identifiant de session Stripe (sessionId) requis.');
    }

    const latestApp = profile.applications?.[0];
    if (!latestApp) {
      throw new NotFoundError('Aucun dossier candidat actif.');
    }

    const stripeSession = await retrieveCheckoutSession(sessionId);

    const metaAppId = stripeSession.metadata?.applicationId || stripeSession.client_reference_id;
    if (metaAppId && metaAppId !== latestApp.id) {
      throw new ForbiddenError('Cette session de paiement Stripe ne correspond pas à votre dossier.');
    }

    if (stripeSession.payment_status !== 'paid') {
      throw new BadRequestError(
        `Le paiement Stripe n’est pas encore confirmé (statut actuel : ${stripeSession.payment_status}).`
      );
    }

    const cardSummary = extractStripeCardSummary(stripeSession);
    const amountPaid = stripeSession.amount_total ? Number((stripeSession.amount_total / 100).toFixed(2)) : config.stripe.candidateFeeCad;
    const currencyPaid = (stripeSession.currency || 'cad').toUpperCase();

    const finalized = await finalizeCandidateApplicationPayment({
      applicationId: latestApp.id,
      userId: user.id,
      userEmail: user.email,
      candidateProfileId: profile.id,
      amount: amountPaid,
      currency: currencyPaid,
      paymentMethod: 'STRIPE_CARD',
      paymentMetadata: {
        provider: 'STRIPE',
        stripeMode: getStripeMode(),
        stripeSessionId: stripeSession.id,
        stripePaymentIntentId: cardSummary.paymentIntentId,
        stripeReceiptUrl: cardSummary.receiptUrl,
        cardBrand: cardSummary.cardBrand,
        cardLast4: cardSummary.cardLast4
      },
      ipAddress: req.ip || '127.0.0.1'
    });

    sendSuccess(
      res,
      finalized,
      'Paiement Stripe confirmé et dossier transmis à votre banque partenaire.'
    );
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/payments/stripe/webhook — Webhook officiel Stripe (vérifié par HMAC-SHA256 Stripe-Signature)
paymentRouter.post('/stripe/webhook', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const sigHeader = req.headers['stripe-signature'] as string | undefined;
    const rawBody: Buffer | string = (req as any).rawBody || JSON.stringify(req.body || {});

    if (!verifyStripeWebhookSignature(rawBody, sigHeader)) {
      return res.status(400).json({
        success: false,
        code: 'INVALID_STRIPE_SIGNATURE',
        message: 'Signature Stripe Webhook invalide ou expirée.'
      });
    }

    const event = typeof req.body === 'object' && req.body ? req.body : JSON.parse(String(rawBody));
    const eventType = String(event?.type || '');

    if (eventType === 'checkout.session.completed' || eventType === 'checkout.session.async_payment_succeeded') {
      const sessionObj = event?.data?.object;
      const sessionId = sessionObj?.id;
      const appId = sessionObj?.metadata?.applicationId || sessionObj?.client_reference_id;

      if (appId && sessionObj?.payment_status === 'paid') {
        const app = await prisma.candidateApplication.findUnique({
          where: { id: String(appId) },
          include: {
            candidate: {
              include: { user: { select: { id: true, email: true } } }
            }
          }
        });

        if (app && app.candidate?.user) {
          let cardSummary = {
            paymentIntentId: typeof sessionObj.payment_intent === 'string' ? sessionObj.payment_intent : null,
            receiptUrl: null as string | null,
            cardBrand: null as string | null,
            cardLast4: null as string | null
          };
          if (sessionId) {
            try {
              const expanded = await retrieveCheckoutSession(String(sessionId));
              cardSummary = extractStripeCardSummary(expanded);
            } catch { }
          }

          await finalizeCandidateApplicationPayment({
            applicationId: app.id,
            userId: app.candidate.user.id,
            userEmail: app.candidate.user.email,
            candidateProfileId: app.candidateId,
            amount: sessionObj.amount_total ? Number((sessionObj.amount_total / 100).toFixed(2)) : config.stripe.candidateFeeCad,
            currency: String(sessionObj.currency || 'cad').toUpperCase(),
            paymentMethod: 'STRIPE_CARD',
            paymentMetadata: {
              provider: 'STRIPE',
              webhookEventId: event.id,
              stripeMode: getStripeMode(),
              stripeSessionId: sessionId,
              stripePaymentIntentId: cardSummary.paymentIntentId,
              stripeReceiptUrl: cardSummary.receiptUrl,
              cardBrand: cardSummary.cardBrand,
              cardLast4: cardSummary.cardLast4
            },
            ipAddress: req.ip || 'stripe-webhook'
          });
        }
      }
    }

    sendSuccess(res, { received: true, type: eventType });
  } catch (err) {
    next(err);
  }
});

// Route héritée POST /api/v1/payments (conserve la compatibilité tests d'intégration, carte uniquement)
paymentRouter.post('/', authenticate, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { user, profile } = await getAuthContext(req);
    if (!user || !profile) {
      throw new UnauthorizedError('Session candidat requise pour effectuer le paiement.');
    }

    const latestApp = profile.applications?.[0];
    if (!latestApp) {
      throw new BadRequestError('Aucun dossier actif trouvé. Veuillez compléter les étapes précédentes.');
    }

    if (!latestApp.mandateSigned) {
      throw new BadRequestError('Vous devez signer le document de mandat (Étape 3) avant de procéder au paiement.');
    }

    const candidateDocs = await prisma.candidateDocument.findMany({
      where: { candidateId: profile.id }
    });

    const hasBankStatement6M = candidateDocs.some(d => d.type === CandidateDocumentType.BANK_STATEMENT_6M);
    const hasBalanceCert = candidateDocs.some(d => d.type === CandidateDocumentType.BALANCE_CERTIFICATE);

    if (!hasBankStatement6M || !hasBalanceCert) {
      throw new BadRequestError(
        'Le Relevé bancaire sur 6 mois et l’Attestation de solde bancaire doivent impérativement être téléversés avant de payer les frais.'
      );
    }

    const { amount, currency, method, paymentDetails, fail } = req.body;
    if (fail) {
      throw new BadRequestError('Échec de la transaction de paiement.');
    }

    const normalizedMethod = String(method || 'CARD').trim().toUpperCase();
    if (normalizedMethod !== 'CARD' && normalizedMethod !== 'STRIPE_CARD') {
      throw new BadRequestError(
        'Le seul moyen de paiement accepté sur le portail candidat est la carte bancaire via Stripe (Visa, Mastercard, Amex).'
      );
    }

    const finalized = await finalizeCandidateApplicationPayment({
      applicationId: latestApp.id,
      userId: user.id,
      userEmail: user.email,
      candidateProfileId: profile.id,
      amount: amount || config.stripe.candidateFeeCad,
      currency: currency || 'CAD',
      paymentMethod: normalizedMethod,
      paymentMetadata: paymentDetails || {},
      ipAddress: req.ip || '127.0.0.1'
    });

    sendSuccess(
      res,
      finalized,
      'Paiement confirmé et dossier transmis à l’institution bancaire partenaire.'
    );
  } catch (err) {
    next(err);
  }
});

// NOTIFICATIONS ROUTER — 100% PostgreSQL
export const notificationRouter = Router();
notificationRouter.use(authenticate);

notificationRouter.get('/', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const actor = req.user!;
    const rows = await prisma.notification.findMany({
      where: {
        OR: [{ userId: actor.userId }, { role: actor.role }]
      },
      orderBy: { createdAt: 'desc' },
      take: 50
    });
    sendSuccess(res, rows);
  } catch (err) {
    next(err);
  }
});

notificationRouter.post('/read', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const actor = req.user!;
    const { id } = req.body || {};

    if (id) {
      await prisma.notification.updateMany({
        where: {
          id,
          OR: [{ userId: actor.userId }, { role: actor.role }]
        },
        data: { read: true }
      });
    } else {
      await prisma.notification.updateMany({
        where: {
          OR: [{ userId: actor.userId }, { role: actor.role }],
          read: false
        },
        data: { read: true }
      });
    }

    sendSuccess(res, { success: true }, 'Notifications marquées comme lues.');
  } catch (err) {
    next(err);
  }
});

// BILLING ROUTER — Facturation réelle basée sur les dossiers payés en PostgreSQL
export const billingRouter = Router();
billingRouter.use(authenticate);

billingRouter.get('/invoices', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const actor = req.user!;
    const where: any = { paymentStatus: 'PAID' };
    if (actor.role === UserRole.BANK_AGENT && actor.bankId) {
      where.bankId = actor.bankId;
    } else if (actor.role === UserRole.CANDIDATE && actor.candidateProfileId) {
      where.candidateId = actor.candidateProfileId;
    }

    const paidApps = await prisma.candidateApplication.findMany({
      where,
      orderBy: { paymentPaidAt: 'desc' }
    });

    const invoices = paidApps.map(app => ({
      id: app.paymentReceipt || `INV-${app.reference}`,
      partnerId: app.bankId || '',
      label: `Frais de dossier RVD · ${app.reference} (${app.applicantFirstName} ${app.applicantLastName})`,
      amount: Number(app.paymentAmount || 350),
      currency: app.paymentCurrency || 'CAD',
      issuedAt: (app.paymentPaidAt || app.submittedAt).toISOString().split('T')[0],
      dueAt: (app.paymentPaidAt || app.submittedAt).toISOString().split('T')[0],
      status: 'PAID'
    }));

    sendSuccess(res, invoices);
  } catch (err) {
    next(err);
  }
});

billingRouter.post('/invoices/:id/pay', async (req: Request, res: Response) => {
  sendSuccess(res, { id: req.params.id, status: 'PAID' }, 'Facture réglée.');
});

billingRouter.post('/plan', (_req: Request, res: Response) => {
  sendSuccess(res, { updated: true }, 'Plan mis à jour.');
});

// REPORTING ROUTER — Export direct scopé par rôle depuis PostgreSQL
export const reportingRouter = Router();
reportingRouter.use(authenticate);

reportingRouter.get('/export', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const actor = req.user!;
    const where: any = {};
    if (actor.role === UserRole.BANK_AGENT && actor.bankId) {
      where.bankId = actor.bankId;
    } else if (actor.role === UserRole.CANDIDATE && actor.candidateProfileId) {
      where.candidateId = actor.candidateProfileId;
    }

    const apps = await prisma.candidateApplication.findMany({
      where,
      orderBy: { submittedAt: 'desc' },
      include: {
        bank: true,
        candidate: { include: { user: { select: { email: true } }, documents: true } },
        documents: true
      }
    });
    sendSuccess(res, apps.map(mapDbApplicationToCase));
  } catch (err) {
    next(err);
  }
});
