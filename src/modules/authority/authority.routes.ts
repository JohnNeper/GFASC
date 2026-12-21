import { Router, Request, Response, NextFunction } from 'express';
import fs from 'fs';
import crypto from 'crypto';
import { prisma } from '../../lib/prisma.js';
import { requireAuthorityVault } from '../../common/middlewares/auth.middleware.js';
import { sendSuccess, sendCreated } from '../../common/utils/response.js';
import { BadRequestError, ConflictError, ForbiddenError, NotFoundError } from '../../common/errors/app-error.js';
import { resolveUploadDiskPath } from '../../common/utils/file-security.js';
import { hashPassword } from '../../common/utils/password.js';
import { AuthorityStatus, AuthorityType, ClearanceLevel, UserRole } from '@prisma/client';
import { mailService } from '../mail/mail.service.js';
import {
  CLEARANCE_PRESETS,
  buildNoteTagForAuthority,
  extractAuthorityWindowMeta,
  extractPolicyFromProfile,
  generateAuthorityAccessKey,
  isCaseWithinTerritory,
  projectApplicationForAuthority,
  type VerificationLevelMode
} from './sovereignty-policy.js';

export const authorityRouter = Router();

// Toutes les routes /api/v1/authority/* exigent un jeton AUTHORITY_VAULT + statut ACTIVE live PostgreSQL
authorityRouter.use(requireAuthorityVault);

// GET /api/v1/authority/session/verify — Vérification Zero-Trust + Fiche complète Acteur + Responsable parent
authorityRouter.get('/session/verify', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const profile = req.authorityProfile;
    const policy = extractPolicyFromProfile(profile);
    const windowMeta = extractAuthorityWindowMeta(profile);

    const userRecord = await prisma.user.findUnique({
      where: { id: req.user!.userId },
      select: { fullName: true, email: true, createdAt: true }
    });

    let parentAuthority: {
      id: string;
      institutionName: string;
      officerName: string;
      email: string;
      badgeNumber: string;
      accreditationRef: string;
    } | null = null;

    if (windowMeta.parentManagerId) {
      const parentProfile = await prisma.authorityProfile.findUnique({
        where: { id: windowMeta.parentManagerId },
        include: { user: { select: { fullName: true, email: true } } }
      });
      if (parentProfile) {
        parentAuthority = {
          id: parentProfile.id,
          institutionName: parentProfile.institutionName,
          officerName: parentProfile.user.fullName,
          email: parentProfile.user.email,
          badgeNumber: parentProfile.badgeNumber,
          accreditationRef: parentProfile.accreditationRef
        };
      }
    }

    sendSuccess(res, {
      valid: true,
      serverTime: new Date().toISOString(),
      authority: {
        id: profile.id,
        userId: req.user!.userId,
        email: userRecord?.email || req.user!.email,
        officerName: userRecord?.fullName || req.user!.email,
        institutionName: profile.institutionName,
        authorityType: profile.authorityType,
        country: profile.country,
        department: profile.department,
        badgeNumber: profile.badgeNumber,
        officialDomain: profile.officialDomain,
        accreditationRef: profile.accreditationRef,
        status: profile.status,
        clearanceLevel: profile.clearanceLevel,
        accessKeyHint: profile.accessKeyHint,
        totalInspections: profile.totalInspections,
        lastInspectionAt: profile.lastInspectionAt,
        reviewedByEmail: profile.reviewedByEmail,
        reviewedAt: profile.reviewedAt,
        createdAt: profile.createdAt,
        parentAuthority,
        ...windowMeta
      },
      policy
    });
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/authority/logout — Journalisation de déconnexion
authorityRouter.post('/logout', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const profile = req.authorityProfile;
    await prisma.auditLog.create({
      data: {
        actorEmail: req.user!.email,
        action: 'AUTHORITY_LOGOUT',
        entity: 'AuthorityVault',
        entityId: profile.accreditationRef,
        ipAddress: req.ip || '127.0.0.1',
        metadata: {
          institutionName: profile.institutionName,
          badgeNumber: profile.badgeNumber
        }
      }
    });
    sendSuccess(res, { loggedOut: true }, 'Session autorité verrouillée et journalisée.');
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/authority/cases — Répertoire selon autorisation territoriale & niveau
authorityRouter.get('/cases', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const profile = req.authorityProfile;
    const policy = extractPolicyFromProfile(profile);
    const windowMeta = extractAuthorityWindowMeta(profile);
    const requestedLevel =
      req.query.level === 'RVD_ONLY' || req.query.level === 'DEEP'
        ? (req.query.level as VerificationLevelMode)
        : undefined;

    if (!policy.allowDirectoryListing && windowMeta.windowType !== 'IRCC') {
      return sendSuccess(res, {
        directoryAllowed: false,
        policy,
        cases: [],
        notice:
          'Mode recherche ciblée actif : saisissez directement la référence RVD, le numéro de dossier ou le passeport.'
      });
    }

    const { status, search } = req.query as Record<string, string>;
    const where: any = {};
    if (status && status !== 'ALL') {
      where.status = status;
    }

    const apps = await prisma.candidateApplication.findMany({
      where,
      orderBy: { submittedAt: 'desc' },
      take: 100,
      include: {
        bank: true,
        candidate: {
          include: {
            documents: { orderBy: { uploadedAt: 'desc' } }
          }
        },
        documents: { orderBy: { uploadedAt: 'desc' } }
      }
    });

    let scoped = apps.filter(app => isCaseWithinTerritory(app, policy.allowedCountries));
    if (search && search.trim()) {
      const q = search.trim().toLowerCase();
      scoped = scoped.filter(app =>
        `${app.reference} ${app.certificateRef || ''} ${app.bank?.name || app.bankName} ${app.applicantFirstName} ${app.applicantLastName}`
          .toLowerCase()
          .includes(q)
      );
    }

    const effectiveListLevel: VerificationLevelMode =
      requestedLevel === 'DEEP' && windowMeta.allowedVerificationLevel === 'DEEP'
        ? 'DEEP'
        : 'RVD_ONLY';

    const projected = scoped.map(app => projectApplicationForAuthority(app, profile, effectiveListLevel));

    sendSuccess(res, {
      directoryAllowed: true,
      policy,
      cases: projected
    });
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/authority/inspect — Inspection à 2 Niveaux (Niveau 1: RVD uniquement / Niveau 2: Vérification Approfondie)
// - Agents & Responsables IRCC : choisissent librement RVD_ONLY ou DEEP sans demander d'autorisation.
// - Autorités Spécifiques : strictement limitées au niveau accordé par GFASC (RVD_ONLY ou DEEP).
authorityRouter.post('/inspect', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const profile = req.authorityProfile;
    const policy = extractPolicyFromProfile(profile);
    const windowMeta = extractAuthorityWindowMeta(profile);
    const { reference, reason, passportSuffix, verificationLevel } = req.body || {};

    const cleanRef = String(reference || '').trim();
    const cleanReason = String(reason || '').trim();

    if (!cleanRef) {
      throw new BadRequestError('Veuillez indiquer une référence RVD, un numéro de dossier ou un passeport.');
    }

    const requestedLevel: VerificationLevelMode =
      verificationLevel === 'RVD_ONLY' || verificationLevel === 'DEEP'
        ? verificationLevel
        : windowMeta.windowType === 'IRCC'
          ? 'RVD_ONLY'
          : windowMeta.allowedVerificationLevel;

    // Contrôle strict côté serveur pour les Autorités Spécifiques limitées au Niveau 1 (RVD uniquement)
    if (requestedLevel === 'DEEP' && windowMeta.allowedVerificationLevel !== 'DEEP') {
      throw new ForbiddenError(
        'Accès Niveau 2 (Vérification Approfondie) non autorisé : votre accréditation Autorité Spécifique est limitée au Niveau 1 (Rapport RVD uniquement). Contactez GFASC pour étendre votre habilitation.',
        'DEEP_VERIFICATION_NOT_ALLOWED'
      );
    }

    // Les agents IRCC peuvent vérifier librement sans blocage de motif ; pour les Autorités Spécifiques si requis
    if (windowMeta.windowType === 'SPECIFIC' && policy.requireInspectionReason && cleanReason.length < 3) {
      throw new BadRequestError(
        'Veuillez indiquer un motif administratif d’inspection (ex. N° dossier d’admission ou demande provinciale).',
        undefined,
        'INSPECTION_REASON_REQUIRED'
      );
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
            documents: { orderBy: { uploadedAt: 'desc' } }
          }
        },
        documents: { orderBy: { uploadedAt: 'desc' } }
      }
    });

    if (!app) {
      await prisma.auditLog.create({
        data: {
          actorEmail: req.user!.email,
          action: 'AUTHORITY_INSPECT_NOT_FOUND',
          entity: 'CandidateApplication',
          entityId: cleanRef,
          ipAddress: req.ip || '127.0.0.1',
          metadata: {
            windowType: windowMeta.windowType,
            institutionName: profile.institutionName,
            badgeNumber: profile.badgeNumber,
            requestedLevel,
            reason: cleanReason || undefined
          }
        }
      });
      throw new NotFoundError(`Aucun dossier ou certificat RVD trouvé pour « ${cleanRef} ».`);
    }

    if (!isCaseWithinTerritory(app, policy.allowedCountries)) {
      await prisma.auditLog.create({
        data: {
          actorEmail: req.user!.email,
          action: 'AUTHORITY_TERRITORY_DENIED',
          entity: 'CandidateApplication',
          entityId: app.reference,
          ipAddress: req.ip || '127.0.0.1',
          metadata: {
            institutionName: profile.institutionName,
            badgeNumber: profile.badgeNumber,
            allowedCountries: policy.allowedCountries
          }
        }
      });
      throw new ForbiddenError(
        'Accès refusé par politique territoriale : ce dossier ne relève pas de votre juridiction habilitée.',
        'SOVEREIGNTY_TERRITORY_DENIED'
      );
    }

    let passportMatchVerified = false;
    if (passportSuffix && String(passportSuffix).trim()) {
      const provided = String(passportSuffix).trim().toUpperCase();
      const actual = (app.applicantPassportNumber || app.candidate?.passportNumber || '')
        .slice(-4)
        .toUpperCase();
      if (!actual || provided !== actual) {
        throw new BadRequestError(
          'Les 4 derniers caractères du passeport ne correspondent pas au titulaire du dossier.',
          undefined,
          'PASSPORT_SUFFIX_MISMATCH'
        );
      }
      passportMatchVerified = true;
    }

    const projected = projectApplicationForAuthority(app, profile, requestedLevel);
    const inspectionReceipt = `INSP-${new Date().getFullYear()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;

    await Promise.all([
      prisma.authorityProfile.update({
        where: { id: profile.id },
        data: {
          totalInspections: { increment: 1 },
          lastInspectionAt: new Date()
        }
      }),
      prisma.auditLog.create({
        data: {
          actorEmail: req.user!.email,
          action: 'AUTHORITY_CASE_INSPECTED',
          entity: 'CandidateApplication',
          entityId: app.reference,
          ipAddress: req.ip || '127.0.0.1',
          metadata: {
            inspectionReceipt,
            windowType: windowMeta.windowType,
            irccRole: windowMeta.irccRole,
            verificationLevelUsed: requestedLevel,
            institutionName: profile.institutionName,
            authorityType: profile.authorityType,
            badgeNumber: profile.badgeNumber,
            clearanceLevel: profile.clearanceLevel,
            reason: cleanReason || (requestedLevel === 'DEEP' ? 'Vérification approfondie' : 'Vérification RVD'),
            passportMatchVerified,
            redactedFields: projected.sovereignty.redactedFields
          }
        }
      })
    ]);

    sendSuccess(
      res,
      {
        inspectionReceipt,
        inspectedAt: new Date().toISOString(),
        verificationLevelUsed: requestedLevel,
        reason: cleanReason || (requestedLevel === 'DEEP' ? 'Vérification approfondie' : 'Vérification RVD'),
        passportMatchVerified,
        policy,
        record: projected
      },
      `Vérification ${requestedLevel === 'DEEP' ? 'approfondie (Niveau 2)' : 'RVD (Niveau 1)'} effectuée (${inspectionReceipt}).`
    );
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/authority/cases/:id/documents/:docId/file — Consultation / téléchargement pièces brutes (Niveau 2 Approfondi requis)
authorityRouter.get(
  '/cases/:id/documents/:docId/file',
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const profile = req.authorityProfile;
      const policy = extractPolicyFromProfile(profile);
      const windowMeta = extractAuthorityWindowMeta(profile);

      if (windowMeta.allowedVerificationLevel !== 'DEEP') {
        throw new ForbiddenError(
          'Consultation des pièces brutes réservée au Niveau 2 (Vérification Approfondie).',
          'SOVEREIGNTY_POLICY_DENIED'
        );
      }

      const { id, docId } = req.params;
      const app = await prisma.candidateApplication.findFirst({
        where: { OR: [{ id }, { reference: id }, { certificateRef: id }] },
        include: { bank: true, candidate: true }
      });

      if (!app) {
        throw new NotFoundError('Dossier introuvable.');
      }

      if (!isCaseWithinTerritory(app, policy.allowedCountries)) {
        throw new ForbiddenError('Accès refusé par politique territoriale.', 'SOVEREIGNTY_TERRITORY_DENIED');
      }

      const doc = await prisma.candidateDocument.findUnique({ where: { id: docId } });
      if (!doc || (doc.applicationId !== app.id && doc.candidateId !== app.candidateId)) {
        throw new NotFoundError('Pièce justificative introuvable pour ce dossier.');
      }

      const fullDiskPath = resolveUploadDiskPath(doc.storageKey || doc.fileUrl);
      if (!fs.existsSync(fullDiskPath)) {
        throw new NotFoundError('Fichier physique introuvable sur le serveur.');
      }

      await prisma.auditLog.create({
        data: {
          actorEmail: req.user!.email,
          action: 'AUTHORITY_DOCUMENT_ACCESSED',
          entity: 'CandidateDocument',
          entityId: doc.id,
          ipAddress: req.ip || '127.0.0.1',
          metadata: {
            windowType: windowMeta.windowType,
            institutionName: profile.institutionName,
            badgeNumber: profile.badgeNumber,
            caseReference: app.reference,
            fileName: doc.fileName
          }
        }
      });

      const forceDownload = req.query.download === '1' || req.query.download === 'true';
      const safeName = doc.fileName.replace(/[^a-zA-Z0-9._ -]/g, '_');
      res.removeHeader('X-Frame-Options');
      res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
      res.setHeader('Content-Type', doc.mimeType || 'application/octet-stream');
      res.setHeader(
        'Content-Disposition',
        `${forceDownload ? 'attachment' : 'inline'}; filename="${safeName}"`
      );
      res.sendFile(fullDiskPath);
    } catch (err) {
      next(err);
    }
  }
);

// ============================================================================
// GESTION & ACCRÉDITATION DES AGENTS PAR TOUT RESPONSABLE (IRCC OU SPÉCIFIQUE)
// Routes exposées sous /agents ET aliasées sous /ircc/agents
// ============================================================================

function assertAuthorityManager(profile: any) {
  const meta = extractAuthorityWindowMeta(profile);
  if (!meta.canManageAgents) {
    throw new ForbiddenError(
      'Action réservée au Responsable accrédité (IRCC ou Autorité Spécifique).',
      'AUTHORITY_MANAGER_REQUIRED'
    );
  }
  return meta;
}

function getAgentTagPrefixForManager(manager: any, meta: ReturnType<typeof extractAuthorityWindowMeta>): string {
  if (meta.windowType === 'IRCC') {
    return `[IRCC-AGENT:${manager.id}]`;
  }
  const cat = (meta.specificCategory || 'OTHER_AUTHORITY').toUpperCase();
  return `[SPECIFIC-AGENT:${cat}:${manager.id}]`;
}

function isAgentOwnedByManager(agent: any, manager: any): boolean {
  const note = String(agent?.diplomaticNoteRef || '');
  return (
    note.startsWith(`[IRCC-AGENT:${manager.id}]`) ||
    new RegExp(`^\\[SPECIFIC-AGENT:[^:\\]]+:${manager.id}\\]`).test(note)
  );
}

const listManagedAgentsHandler = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const manager = req.authorityProfile;
    const managerMeta = assertAuthorityManager(manager);

    const allProfiles = await prisma.authorityProfile.findMany({
      where: {
        diplomaticNoteRef: { contains: `:${manager.id}]` }
      },
      include: {
        user: { select: { id: true, email: true, fullName: true, createdAt: true } }
      },
      orderBy: { createdAt: 'desc' }
    });

    const agents = allProfiles.filter(a => isAgentOwnedByManager(a, manager));

    sendSuccess(
      res,
      agents.map(a => {
        const aMeta = extractAuthorityWindowMeta(a);
        return {
          id: a.id,
          accreditationRef: a.accreditationRef,
          badgeNumber: a.badgeNumber,
          institutionName: a.institutionName,
          country: a.country,
          department: a.department,
          status: a.status,
          accessKeyHint: a.accessKeyHint,
          totalInspections: a.totalInspections,
          lastInspectionAt: a.lastInspectionAt,
          createdAt: a.createdAt,
          officerName: a.user.fullName,
          email: a.user.email,
          windowType: aMeta.windowType,
          actorRole: aMeta.actorRole,
          actorLabel: aMeta.actorLabel,
          irccRole: aMeta.irccRole,
          specificCategory: aMeta.specificCategory,
          allowedVerificationLevel: aMeta.allowedVerificationLevel,
          canChooseLevelFreely: aMeta.canChooseLevelFreely,
          managerWindow: managerMeta.windowType
        };
      })
    );
  } catch (err) {
    next(err);
  }
};

const createManagedAgentHandler = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const manager = req.authorityProfile;
    const managerMeta = assertAuthorityManager(manager);
    const managerPolicy = extractPolicyFromProfile(manager);

    const { officerName, email, password, badgeNumber, department } = req.body || {};
    if (!officerName || !email || !password || !badgeNumber || String(password).length < 8) {
      throw new BadRequestError(
        'Nom complet, courriel officiel, matricule/badge et mot de passe (min. 8 car.) sont obligatoires.'
      );
    }

    const cleanEmail = String(email).toLowerCase().trim();
    const cleanBadge = String(badgeNumber).trim().toUpperCase();

    const [existingUser, existingBadge] = await Promise.all([
      prisma.user.findUnique({ where: { email: cleanEmail } }),
      prisma.authorityProfile.findUnique({ where: { badgeNumber: cleanBadge } })
    ]);
    if (existingUser) throw new ConflictError('Un compte existe déjà avec cette adresse e-mail.');
    if (existingBadge) throw new ConflictError('Ce matricule / badge est déjà attribué.');

    const { plainKey, keyHash, keyHint } = generateAuthorityAccessKey();
    const isIrcc = managerMeta.windowType === 'IRCC';
    const accreditationRef = `${isIrcc ? 'ACC-IRCC' : 'ACC-AGT'}-${new Date().getFullYear()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;

    const inheritedPreset = isIrcc
      ? CLEARANCE_PRESETS[ClearanceLevel.LEVEL_3_SOVEREIGN_AUDIT]
      : {
          clearanceLevel: manager.clearanceLevel,
          canViewCandidateIdentity: manager.canViewCandidateIdentity,
          canViewFullPassport: manager.canViewFullPassport,
          canViewCertifiedBalanceCad: manager.canViewCertifiedBalanceCad,
          canViewLocalBalance: manager.canViewLocalBalance,
          canViewAccountNumber: manager.canViewAccountNumber,
          canViewSponsorDetails: manager.canViewSponsorDetails,
          canViewBclSummary: manager.canViewBclSummary,
          canViewDocumentsList: manager.canViewDocumentsList,
          canDownloadDocuments: manager.canDownloadDocuments,
          allowDirectoryListing: manager.allowDirectoryListing,
          requireInspectionReason: manager.requireInspectionReason
        };

    const noteTag = buildNoteTagForAuthority({
      windowType: managerMeta.windowType,
      actorRole: 'AGENT',
      irccRole: isIrcc ? 'AGENT' : null,
      parentManagerId: manager.id,
      specificCategory: managerMeta.specificCategory,
      userNoteRef: `Agent accrédité par ${req.user!.email}`
    });

    const createdUser = await prisma.user.create({
      data: {
        email: cleanEmail,
        password: await hashPassword(String(password)),
        fullName: String(officerName).trim(),
        role: UserRole.PUBLIC_AUTHORITY,
        authorityName: manager.institutionName,
        authorityCountry: manager.country,
        authorityBadge: cleanBadge,
        authorityProfile: {
          create: {
            institutionName: manager.institutionName,
            authorityType: isIrcc ? AuthorityType.IMMIGRATION_AGENCY : manager.authorityType,
            country: manager.country,
            department: department ? String(department).trim() : manager.department || 'Unité de Vérification',
            badgeNumber: cleanBadge,
            officialDomain: cleanEmail.split('@')[1] || null,
            diplomaticNoteRef: noteTag,
            accreditationRef,
            status: AuthorityStatus.ACTIVE,
            accessKeyHash: keyHash,
            accessKeyHint: keyHint,
            ...inheritedPreset,
            allowedCountries: managerPolicy.allowedCountries,
            reviewedByEmail: req.user!.email,
            reviewedAt: new Date()
          }
        }
      },
      include: { authorityProfile: true }
    });

    const agentProfile = createdUser.authorityProfile!;
    const agentMeta = extractAuthorityWindowMeta(agentProfile);
    const levelLabel =
      agentMeta.allowedVerificationLevel === 'DEEP'
        ? isIrcc
          ? 'Niveau 1 (RVD) + Niveau 2 (Vérification Approfondie — Libre choix)'
          : 'Niveau 1 (RVD) + Niveau 2 (Vérification Approfondie)'
        : 'Niveau 1 (Vérification RVD uniquement)';

    const [, mailRes] = await Promise.all([
      prisma.auditLog.create({
        data: {
          actorEmail: req.user!.email,
          action: isIrcc ? 'IRCC_AGENT_ACCREDITED' : 'SPECIFIC_AUTHORITY_AGENT_ACCREDITED',
          entity: 'AuthorityProfile',
          entityId: accreditationRef,
          ipAddress: req.ip || '127.0.0.1',
          metadata: {
            managerId: manager.id,
            managerBadge: manager.badgeNumber,
            windowType: managerMeta.windowType,
            agentEmail: cleanEmail,
            agentBadge: cleanBadge,
            allowedVerificationLevel: agentMeta.allowedVerificationLevel
          }
        }
      }),
      mailService.sendAuthorityAccreditationEmail({
        email: cleanEmail,
        officerName: createdUser.fullName,
        institutionName: `${manager.institutionName} (${agentMeta.actorLabel})`,
        badgeNumber: cleanBadge,
        accreditationRef,
        status: 'ACTIVE',
        accessKey: plainKey,
        clearanceLevel: levelLabel
      })
    ]);

    sendCreated(
      res,
      {
        agent: {
          id: agentProfile.id,
          accreditationRef: agentProfile.accreditationRef,
          badgeNumber: agentProfile.badgeNumber,
          institutionName: agentProfile.institutionName,
          country: agentProfile.country,
          department: agentProfile.department,
          status: agentProfile.status,
          accessKeyHint: agentProfile.accessKeyHint,
          totalInspections: 0,
          lastInspectionAt: null,
          createdAt: agentProfile.createdAt,
          officerName: createdUser.fullName,
          email: createdUser.email,
          windowType: agentMeta.windowType,
          actorRole: agentMeta.actorRole,
          actorLabel: agentMeta.actorLabel,
          irccRole: agentMeta.irccRole,
          specificCategory: agentMeta.specificCategory,
          allowedVerificationLevel: agentMeta.allowedVerificationLevel,
          canChooseLevelFreely: agentMeta.canChooseLevelFreely
        },
        generatedAccessKey: plainKey,
        emailSent: Boolean(mailRes?.sent)
      },
      `Agent ${createdUser.fullName} accrédité (${levelLabel}).`
    );
  } catch (err) {
    next(err);
  }
};

const updateManagedAgentStatusHandler = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const manager = req.authorityProfile;
    assertAuthorityManager(manager);

    const { status, reason } = req.body || {};
    if (!['ACTIVE', 'SUSPENDED'].includes(status)) {
      throw new BadRequestError('Statut invalide. Valeurs attendues : ACTIVE ou SUSPENDED.');
    }

    const agent = await prisma.authorityProfile.findUnique({
      where: { id: req.params.id },
      include: { user: { select: { email: true, fullName: true } } }
    });
    if (!agent || !isAgentOwnedByManager(agent, manager)) {
      throw new NotFoundError('Agent introuvable sous votre autorité.');
    }

    const updated = await prisma.authorityProfile.update({
      where: { id: agent.id },
      data: {
        status: status as AuthorityStatus,
        rejectionReason: status === 'ACTIVE' ? null : String(reason || 'Suspendu par le Responsable')
      }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: req.user!.email,
        action: `AUTHORITY_AGENT_${status}`,
        entity: 'AuthorityProfile',
        entityId: updated.accreditationRef,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { managerId: manager.id, agentBadge: updated.badgeNumber, reason: updated.rejectionReason }
      }
    });

    sendSuccess(
      res,
      { id: updated.id, status: updated.status, badgeNumber: updated.badgeNumber },
      status === 'ACTIVE' ? 'Accès de l’agent réactivé.' : 'Accès de l’agent suspendu.'
    );
  } catch (err) {
    next(err);
  }
};

const rotateManagedAgentKeyHandler = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const manager = req.authorityProfile;
    assertAuthorityManager(manager);

    const agent = await prisma.authorityProfile.findUnique({
      where: { id: req.params.id },
      include: { user: { select: { email: true, fullName: true } } }
    });
    if (!agent || !isAgentOwnedByManager(agent, manager)) {
      throw new NotFoundError('Agent introuvable sous votre autorité.');
    }

    const agentMeta = extractAuthorityWindowMeta(agent);
    const { plainKey, keyHash, keyHint } = generateAuthorityAccessKey();
    await prisma.authorityProfile.update({
      where: { id: agent.id },
      data: { accessKeyHash: keyHash, accessKeyHint: keyHint }
    });

    const mailRes = await mailService.sendAuthorityAccreditationEmail({
      email: agent.user.email,
      officerName: agent.user.fullName,
      institutionName: `${agent.institutionName} (${agentMeta.actorLabel})`,
      badgeNumber: agent.badgeNumber,
      accreditationRef: agent.accreditationRef,
      status: 'KEY_ROTATED',
      accessKey: plainKey,
      clearanceLevel:
        agentMeta.allowedVerificationLevel === 'DEEP'
          ? 'Niveau 1 (RVD) + Niveau 2 (Vérification Approfondie)'
          : 'Niveau 1 (RVD uniquement)'
    });

    sendSuccess(
      res,
      {
        accreditationRef: agent.accreditationRef,
        accessKeyHint: keyHint,
        generatedAccessKey: plainKey,
        emailSent: Boolean(mailRes?.sent)
      },
      'Nouvelle clé générée et envoyée par e-mail à l’agent.'
    );
  } catch (err) {
    next(err);
  }
};

// Routes génériques (Responsable IRCC + Responsable Autorité Spécifique)
authorityRouter.get('/agents', listManagedAgentsHandler);
authorityRouter.post('/agents', createManagedAgentHandler);
authorityRouter.patch('/agents/:id', updateManagedAgentStatusHandler);
authorityRouter.post('/agents/:id/rotate-key', rotateManagedAgentKeyHandler);

// Alias rétrocompatibles IRCC
authorityRouter.get('/ircc/agents', listManagedAgentsHandler);
authorityRouter.post('/ircc/agents', createManagedAgentHandler);
authorityRouter.patch('/ircc/agents/:id', updateManagedAgentStatusHandler);
authorityRouter.post('/ircc/agents/:id/rotate-key', rotateManagedAgentKeyHandler);

// Suppression de la fonction helper inutilisée (préfixe conservé pour clarté)
void getAgentTagPrefixForManager;

// GET /api/v1/authority/audit — Historique des inspections réalisées par cette autorité
authorityRouter.get('/audit', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const logs = await prisma.auditLog.findMany({
      where: { actorEmail: req.user!.email },
      orderBy: { timestamp: 'desc' },
      take: 60
    });
    sendSuccess(res, logs);
  } catch (err) {
    next(err);
  }
});
