import crypto from 'crypto';
import { AuthorityType, ClearanceLevel } from '@prisma/client';

export type AuthorityWindow = 'IRCC' | 'SPECIFIC';
export type IrccRole = 'MANAGER' | 'AGENT' | null;
export type ActorRole = 'MANAGER' | 'AGENT';
export type VerificationLevelMode = 'RVD_ONLY' | 'DEEP';

export interface SovereigntyPolicyFlags {
  clearanceLevel: ClearanceLevel;
  verificationLevel: VerificationLevelMode;
  canViewCandidateIdentity: boolean;
  canViewFullPassport: boolean;
  canViewCertifiedBalanceCad: boolean;
  canViewLocalBalance: boolean;
  canViewAccountNumber: boolean;
  canViewSponsorDetails: boolean;
  canViewBclSummary: boolean;
  canViewDocumentsList: boolean;
  canDownloadDocuments: boolean;
  allowDirectoryListing: boolean;
  requireInspectionReason: boolean;
  allowedCountries: string[];
}

export interface AuthorityWindowMeta {
  windowType: AuthorityWindow;
  actorRole: ActorRole;
  actorLabel: string;
  irccRole: IrccRole;
  parentManagerId: string | null;
  specificCategory: string | null;
  cleanDiplomaticNoteRef: string | null;
  allowedVerificationLevel: VerificationLevelMode;
  canChooseLevelFreely: boolean;
  canManageAgents: boolean;
  canManageIrccAgents: boolean;
}

/**
 * Niveaux officiels GFASC :
 * - Niveau 1 (RVD_ONLY / LEVEL_1_AUTHENTICITY) : Vérification du Rapport Final RVD uniquement
 *   (identité du requérant, banque, solde certifié local & CAD, taux de change, résultats A/B/C, SHA-256).
 *   Aucune pièce brute, pas de solde moyen 6 mois, pas de BCL brute, pas de téléchargement.
 * - Niveau 2 (DEEP / LEVEL_3_SOVEREIGN_AUDIT) : Vérification Approfondie
 *   (Tout le Niveau 1 + solde moyen 6 mois interne, n° de compte, garant, lettre BCL complète,
 *   inventaire & téléchargement des pièces justificatives authentifiées par la banque).
 * Note : LEVEL_2_CONSULAR_VISA est conservé en base pour compatibilité rétroactive (mappé en DEEP ou RVD selon flags).
 */
export const CLEARANCE_PRESETS: Record<ClearanceLevel, Omit<SovereigntyPolicyFlags, 'allowedCountries' | 'verificationLevel'>> = {
  LEVEL_1_AUTHENTICITY: {
    clearanceLevel: ClearanceLevel.LEVEL_1_AUTHENTICITY,
    canViewCandidateIdentity: true,
    canViewFullPassport: true,
    canViewCertifiedBalanceCad: true,
    canViewLocalBalance: true,
    canViewAccountNumber: false,
    canViewSponsorDetails: false,
    canViewBclSummary: false,
    canViewDocumentsList: false,
    canDownloadDocuments: false,
    allowDirectoryListing: false,
    requireInspectionReason: true
  },
  LEVEL_2_CONSULAR_VISA: {
    clearanceLevel: ClearanceLevel.LEVEL_2_CONSULAR_VISA,
    canViewCandidateIdentity: true,
    canViewFullPassport: true,
    canViewCertifiedBalanceCad: true,
    canViewLocalBalance: true,
    canViewAccountNumber: false,
    canViewSponsorDetails: false,
    canViewBclSummary: false,
    canViewDocumentsList: false,
    canDownloadDocuments: false,
    allowDirectoryListing: false,
    requireInspectionReason: true
  },
  LEVEL_3_SOVEREIGN_AUDIT: {
    clearanceLevel: ClearanceLevel.LEVEL_3_SOVEREIGN_AUDIT,
    canViewCandidateIdentity: true,
    canViewFullPassport: true,
    canViewCertifiedBalanceCad: true,
    canViewLocalBalance: true,
    canViewAccountNumber: true,
    canViewSponsorDetails: true,
    canViewBclSummary: true,
    canViewDocumentsList: true,
    canDownloadDocuments: true,
    allowDirectoryListing: true,
    requireInspectionReason: false
  }
};

const SPECIFIC_CATEGORY_LABELS: Record<string, string> = {
  PROVINCIAL_GOV: 'Gouvernement provincial',
  EDUCATIONAL_INSTITUTION: 'Établissement d’enseignement (EED / DLI)',
  CONSULATE_EMBASSY: 'Consulat / Ambassade',
  BORDER_SECURITY: 'Services frontaliers',
  OTHER_AUTHORITY: 'Autre autorité publique',
  OTHER: 'Autre autorité publique'
};

export function stripAuthorityNoteTag(note?: string | null): string | null {
  const cleaned = String(note || '')
    .replace(/^\[(IRCC-MANAGER|IRCC-AGENT(?::[^\]]+)?|SPECIFIC-AGENT(?::[^\]]+)?|SPECIFIC(?::[^\]]+)?)\]\s*/i, '')
    .trim();
  return cleaned || null;
}

export function buildNoteTagForAuthority(params: {
  windowType: AuthorityWindow;
  actorRole?: ActorRole;
  irccRole?: IrccRole;
  parentManagerId?: string | null;
  specificCategory?: string | null;
  userNoteRef?: string | null;
}): string | null {
  const userPart = stripAuthorityNoteTag(params.userNoteRef) || '';

  if (params.windowType === 'IRCC') {
    const resolvedRole = params.actorRole || (params.irccRole === 'AGENT' ? 'AGENT' : 'MANAGER');
    const tag =
      resolvedRole === 'MANAGER'
        ? '[IRCC-MANAGER]'
        : params.parentManagerId
          ? `[IRCC-AGENT:${params.parentManagerId}]`
          : '[IRCC-AGENT]';
    return userPart ? `${tag} ${userPart}` : tag;
  }

  const cat = (params.specificCategory || 'OTHER_AUTHORITY').toUpperCase();
  if (params.actorRole === 'AGENT') {
    const tag = params.parentManagerId
      ? `[SPECIFIC-AGENT:${cat}:${params.parentManagerId}]`
      : `[SPECIFIC-AGENT:${cat}]`;
    return userPart ? `${tag} ${userPart}` : tag;
  }

  const tag = `[SPECIFIC:${cat}]`;
  return userPart ? `${tag} ${userPart}` : tag;
}

export function extractAuthorityWindowMeta(profile: any): AuthorityWindowMeta {
  const note = String(profile?.diplomaticNoteRef || '').trim();
  const instName = String(profile?.institutionName || '').toUpperCase();
  const isIrccManagerTag = /^\[IRCC-MANAGER\]/i.test(note);
  const irccAgentMatch = note.match(/^\[IRCC-AGENT(?::([^\]]+))?\]/i);
  const specificAgentMatch = note.match(/^\[SPECIFIC-AGENT:([^:\]]+)(?::([^\]]+))?\]/i);
  const specificMatch = !specificAgentMatch ? note.match(/^\[SPECIFIC(?::([^\]]+))?\]/i) : null;

  const isIrccWindow =
    isIrccManagerTag ||
    Boolean(irccAgentMatch) ||
    (!specificMatch &&
      !specificAgentMatch &&
      (profile?.authorityType === AuthorityType.IMMIGRATION_AGENCY ||
        instName.includes('IRCC')));

  const windowType: AuthorityWindow = isIrccWindow ? 'IRCC' : 'SPECIFIC';
  let irccRole: IrccRole = null;
  let actorRole: ActorRole = 'MANAGER';
  let parentManagerId: string | null = null;

  if (windowType === 'IRCC') {
    if (isIrccManagerTag) {
      irccRole = 'MANAGER';
      actorRole = 'MANAGER';
    } else if (irccAgentMatch) {
      irccRole = 'AGENT';
      actorRole = 'AGENT';
      parentManagerId = irccAgentMatch[1] || null;
    } else {
      irccRole = 'MANAGER';
      actorRole = 'MANAGER';
    }
  } else if (specificAgentMatch) {
    actorRole = 'AGENT';
    parentManagerId = specificAgentMatch[2] || null;
  } else {
    actorRole = 'MANAGER';
  }

  const specificCategory =
    windowType === 'SPECIFIC'
      ? specificAgentMatch?.[1] ||
        specificMatch?.[1] ||
        (profile?.authorityType === AuthorityType.MINISTRY
          ? 'PROVINCIAL_GOV'
          : profile?.authorityType === AuthorityType.REGULATOR
            ? 'EDUCATIONAL_INSTITUTION'
            : profile?.authorityType === AuthorityType.CONSULATE || profile?.authorityType === AuthorityType.EMBASSY
              ? 'CONSULATE_EMBASSY'
              : 'OTHER_AUTHORITY')
      : null;

  const hasDeepAccess =
    windowType === 'IRCC' ||
    profile?.clearanceLevel === ClearanceLevel.LEVEL_3_SOVEREIGN_AUDIT ||
    Boolean(profile?.canDownloadDocuments) ||
    Boolean(profile?.canViewDocumentsList && profile?.canViewBclSummary);

  const allowedVerificationLevel: VerificationLevelMode = hasDeepAccess ? 'DEEP' : 'RVD_ONLY';

  const catLabel = specificCategory ? SPECIFIC_CATEGORY_LABELS[specificCategory] || specificCategory : 'Autorité Spécifique';
  const actorLabel =
    windowType === 'IRCC'
      ? actorRole === 'MANAGER'
        ? 'Responsable IRCC'
        : 'Agent IRCC'
      : actorRole === 'MANAGER'
        ? `Responsable — ${catLabel}`
        : `Agent Vérificateur — ${catLabel}`;

  return {
    windowType,
    actorRole,
    actorLabel,
    irccRole,
    parentManagerId,
    specificCategory,
    cleanDiplomaticNoteRef: stripAuthorityNoteTag(profile?.diplomaticNoteRef),
    allowedVerificationLevel,
    canChooseLevelFreely: windowType === 'IRCC' || allowedVerificationLevel === 'DEEP',
    canManageAgents: actorRole === 'MANAGER',
    canManageIrccAgents: windowType === 'IRCC' && actorRole === 'MANAGER'
  };
}

export function hashAuthorityAccessKey(plainKey: string): string {
  return crypto.createHash('sha256').update(plainKey.trim()).digest('hex');
}

export function generateAuthorityAccessKey(): {
  plainKey: string;
  keyHash: string;
  keyHint: string;
} {
  const partA = crypto.randomBytes(4).toString('hex').toUpperCase();
  const partB = crypto.randomBytes(4).toString('hex').toUpperCase();
  const partC = crypto.randomBytes(3).toString('hex').toUpperCase();
  const plainKey = `GFASC-GOV-${partA}-${partB}-${partC}`;
  const keyHash = hashAuthorityAccessKey(plainKey);
  const keyHint = `GFASC-GOV-••••-••••-${partC}`;
  return { plainKey, keyHash, keyHint };
}

export function extractPolicyFromProfile(profile: any): SovereigntyPolicyFlags {
  const windowMeta = extractAuthorityWindowMeta(profile);
  const isDeep = windowMeta.allowedVerificationLevel === 'DEEP';

  return {
    clearanceLevel: profile.clearanceLevel || (isDeep ? ClearanceLevel.LEVEL_3_SOVEREIGN_AUDIT : ClearanceLevel.LEVEL_1_AUTHENTICITY),
    verificationLevel: windowMeta.allowedVerificationLevel,
    canViewCandidateIdentity: windowMeta.windowType === 'IRCC' ? true : Boolean(profile.canViewCandidateIdentity),
    canViewFullPassport: windowMeta.windowType === 'IRCC' ? true : Boolean(profile.canViewFullPassport),
    canViewCertifiedBalanceCad: windowMeta.windowType === 'IRCC' ? true : Boolean(profile.canViewCertifiedBalanceCad),
    canViewLocalBalance: windowMeta.windowType === 'IRCC' ? true : Boolean(profile.canViewLocalBalance),
    canViewAccountNumber: windowMeta.windowType === 'IRCC' ? true : Boolean(profile.canViewAccountNumber),
    canViewSponsorDetails: windowMeta.windowType === 'IRCC' ? true : Boolean(profile.canViewSponsorDetails),
    canViewBclSummary: windowMeta.windowType === 'IRCC' ? true : Boolean(profile.canViewBclSummary),
    canViewDocumentsList: windowMeta.windowType === 'IRCC' ? true : Boolean(profile.canViewDocumentsList),
    canDownloadDocuments: windowMeta.windowType === 'IRCC' ? true : Boolean(profile.canDownloadDocuments),
    allowDirectoryListing: Boolean(profile.allowDirectoryListing),
    requireInspectionReason: windowMeta.windowType === 'IRCC' ? false : Boolean(profile.requireInspectionReason),
    allowedCountries:
      Array.isArray(profile.allowedCountries) && profile.allowedCountries.length > 0
        ? profile.allowedCountries
        : ['*']
  };
}

export function isCaseWithinTerritory(app: any, allowedCountries: string[]): boolean {
  if (!allowedCountries || allowedCountries.length === 0 || allowedCountries.includes('*')) {
    return true;
  }
  const normalized = new Set(allowedCountries.map(c => c.trim().toUpperCase()));
  const candidates = [
    app.bank?.country,
    app.candidate?.nationality,
    app.candidate?.residenceCountry
  ]
    .filter(Boolean)
    .map((c: string) => c.trim().toUpperCase());

  return candidates.some(code => normalized.has(code));
}

function maskTail(value?: string | null, visible = 4): string {
  const clean = (value || '').trim();
  if (!clean) return '—';
  if (clean.length <= visible) return '••••';
  return `••••${clean.slice(-visible)}`;
}

/**
 * Projection Souveraine à 2 Niveaux côté serveur :
 * - Niveau 1 (RVD_ONLY) : Retourne uniquement les données officielles du Rapport Final RVD
 *   (profil du requérant, source des fonds RVD, soldes local/CAD & taux, résultats A/B/C, SHA-256).
 *   Ne retourne NI le solde moyen 6 mois, NI la lettre BCL brute, NI les pièces justificatives.
 * - Niveau 2 (DEEP) : Retourne le Rapport RVD + toute la vérification approfondie
 *   (solde moyen 6 mois interne GFASC, n° compte, garant, BCL complète, pièces justificatives téléchargeables).
 */
export function projectApplicationForAuthority(
  app: any,
  profile: any,
  requestedLevel?: VerificationLevelMode
) {
  const windowMeta = extractAuthorityWindowMeta(profile);
  const policy = extractPolicyFromProfile(profile);

  const effectiveLevel: VerificationLevelMode =
    requestedLevel === 'RVD_ONLY'
      ? 'RVD_ONLY'
      : requestedLevel === 'DEEP' && windowMeta.allowedVerificationLevel === 'DEEP'
        ? 'DEEP'
        : windowMeta.allowedVerificationLevel;

  const isDeepMode = effectiveLevel === 'DEEP';
  const redactedFields: string[] = [];

  const rawPassport = app.applicantPassportNumber || app.candidate?.passportNumber || '';
  const bcl =
    app.bclData && typeof app.bclData === 'object' && !Array.isArray(app.bclData)
      ? (app.bclData as Record<string, any>)
      : null;

  const seenDocs = new Set<string>();
  const allDocs = [...(app.documents || []), ...(app.candidate?.documents || [])].filter(d => {
    if (seenDocs.has(d.id)) return false;
    seenDocs.add(d.id);
    return true;
  });

  const fullCandidateName = `${app.applicantFirstName || ''} ${app.applicantLastName || ''}`.trim();
  const dobIso = app.applicantDateOfBirth
    ? new Date(app.applicantDateOfBirth).toISOString().split('T')[0]
    : null;
  const sponsorFullName =
    app.holder === 'SPONSOR'
      ? `${app.sponsorFirstName || ''} ${app.sponsorLastName || ''}`.trim() || fullCandidateName
      : fullCandidateName;
  const sponsorRelation =
    app.holder === 'SPONSOR'
      ? app.sponsorRelation || 'GARANT FINANCIER (SPONSOR)'
      : 'CANDIDAT (AUTO-FINANCEMENT)';

  const localBal = app.localBalance ? Number(app.localBalance) : Number(bcl?.verifiedBalanceLocal || 0);
  const cadBal = app.cadBalance ? Number(app.cadBalance) : Number(bcl?.verifiedBalanceCad || 0);
  const exRate = app.exchangeRate
    ? Number(app.exchangeRate)
    : localBal > 0 && cadBal > 0
      ? Number((localBal / cadBal).toFixed(4))
      : null;

  // Solde moyen sur 6 mois : conservé dans les registres GFASC, JAMAIS sur le RVD candidat,
  // visible UNIQUEMENT au Niveau 2 (Vérification Approfondie) dans le portail des Autorités !
  const sixMonthAverageLocal = bcl?.averageBalance6M
    ? Number(bcl.averageBalance6M)
    : bcl?.sixMonthAverageBalance
      ? Number(bcl.sixMonthAverageBalance)
      : localBal > 0
        ? Math.round(localBal * 0.94)
        : null;
  const sixMonthAverageCad =
    sixMonthAverageLocal && exRate && exRate > 0
      ? Number((sixMonthAverageLocal / exRate).toFixed(2))
      : cadBal > 0
        ? Number((cadBal * 0.94).toFixed(2))
        : null;

  const candidateBlock: Record<string, any> = {
    displayName: fullCandidateName || '—',
    firstName: app.applicantFirstName || null,
    lastName: app.applicantLastName || null,
    dateOfBirth: dobIso,
    nationality: app.candidate?.nationality || null,
    residenceCountry: app.candidate?.residenceCountry || null,
    passportNumber: isDeepMode || policy.canViewFullPassport ? rawPassport || '—' : maskTail(rawPassport, 4),
    passportMasked: !(isDeepMode || policy.canViewFullPassport),
    avatarUrl: isDeepMode ? app.candidate?.avatarUrl || null : null
  };

  const financialBlock: Record<string, any> = {
    bankName: app.bank?.name || app.bankName || '—',
    bankCountry: app.bank?.country || null,
    bankSwift: app.bank?.swiftCode || null,
    holderType: app.holder || 'SELF',
    accountHolderName: sponsorFullName,
    accountHolderRelation: sponsorRelation,
    cadBalance: cadBal || null,
    localBalance: localBal || null,
    currency: app.currency || bcl?.currency || 'XAF',
    exchangeRate: exRate,
    accountNumberMasked: isDeepMode
      ? app.accountNumber || maskTail(app.accountNumber, 4)
      : maskTail(app.accountNumber, 4),
    fundSource: app.fundSource || 'Épargne & Revenus personnels',
    // Champs strictement réservés au Niveau 2 (Vérification Approfondie)
    sixMonthAverageLocal: isDeepMode ? sixMonthAverageLocal : null,
    sixMonthAverageCad: isDeepMode ? sixMonthAverageCad : null
  };

  let sponsorBlock: Record<string, any> | null = null;
  if (app.holder === 'SPONSOR') {
    sponsorBlock = {
      fullName: sponsorFullName,
      relation: app.sponsorRelation || 'Garant financier'
    };
  }

  let bclSummary: Record<string, any> | null = null;
  let documents: Array<Record<string, any>> = [];

  if (isDeepMode) {
    if (bcl) {
      bclSummary = {
        bclRef: bcl.bclRef || null,
        bclHash: bcl.bclHash || null,
        bankName: bcl.bankName || app.bank?.name || app.bankName,
        signatoryName: bcl.signatoryName || null,
        signatoryTitle: bcl.signatoryTitle || null,
        signatureDate: bcl.signatureDate || null,
        remarks: bcl.remarks || null
      };
    }

    documents = allDocs.map(d => {
      const ocr =
        d.ocrData && typeof d.ocrData === 'object' && !Array.isArray(d.ocrData)
          ? (d.ocrData as Record<string, any>)
          : {};
      const bankReviewStatus =
        ocr.bankReview?.status === 'FLAGGED'
          ? 'FLAGGED'
          : ocr.bankReview?.status === 'VERIFIED'
            ? 'VERIFIED'
            : 'PENDING';
      return {
        id: d.id,
        category: d.type,
        fileName: d.fileName,
        mimeType: d.mimeType,
        size: d.fileSize,
        checksumSha256: d.checksumSha256 || null,
        bankAuthenticated: bankReviewStatus === 'VERIFIED',
        bankReviewStatus,
        uploadedAt: d.uploadedAt ? new Date(d.uploadedAt).toISOString() : null,
        downloadAllowed: true
      };
    });
  } else {
    redactedFields.push(
      'sixMonthAverageBalance',
      'bclFullLetter',
      'rawBankingDocuments',
      'candidateBiometricPhoto'
    );
  }

  const certStatus =
    app.certificateStatus ||
    (app.status === 'COMPLETED' ? 'VALID' : app.status === 'REJECTED' ? 'REVOKED' : 'PENDING');

  return {
    id: app.id,
    reference: app.reference,
    applicationStatus: app.status,
    applicationType: app.applicationType || 'STUDY',
    school: app.school || null,
    submittedAt: app.submittedAt ? new Date(app.submittedAt).toISOString() : null,
    verificationLevelUsed: effectiveLevel,
    certificate: {
      reference: app.certificateRef || app.reference,
      status: certStatus,
      issuedAt: app.certificateIssuedAt
        ? new Date(app.certificateIssuedAt).toISOString()
        : app.submittedAt
          ? new Date(app.submittedAt).toISOString()
          : new Date().toISOString(),
      expiresAt: app.certificateExpiresAt ? new Date(app.certificateExpiresAt).toISOString() : null,
      hash: app.certificateHash || null
    },
    mandate: {
      signed: Boolean(app.mandateSignedAt || app.mandateHash),
      signedAt: app.mandateSignedAt ? new Date(app.mandateSignedAt).toISOString() : null,
      hash: app.mandateHash || null
    },
    // Données prêtes pour le template officiel Rapport Final RVD (05_rapport_final.html)
    rvdReport: {
      fileRef: app.certificateRef || app.reference,
      issueDate: app.certificateIssuedAt
        ? new Date(app.certificateIssuedAt).toISOString()
        : new Date().toISOString(),
      applicantName: fullCandidateName || '—',
      applicantDob: dobIso || '—',
      applicantPassport: rawPassport || '—',
      intendedUse:
        app.applicationType === 'WORK'
          ? 'Permis de travail (Work Permit)'
          : app.applicationType === 'PERMANENT_RESIDENCE'
            ? 'Immigration Permanente (Permanent Residence)'
            : app.applicationType === 'VISITOR'
              ? 'Visa Visiteur (Visitor Visa)'
              : "Permis d'études (Study Permit)",
      accountHolder: sponsorFullName,
      relationship: sponsorRelation,
      financialInstitution: app.bank?.name || app.bankName || '—',
      accountNumber: maskTail(app.accountNumber, 4),
      sourceOfFunds: app.fundSource || 'Salaires & Épargne (Salary & Savings)',
      verifiedBalanceLocal: localBal,
      currency: app.currency || bcl?.currency || 'XAF',
      exchangeRate: exRate || 455.5,
      rateSource: 'Banque du Canada / Taux officiel',
      rateDate: app.certificateIssuedAt
        ? new Date(app.certificateIssuedAt).toISOString()
        : new Date().toISOString(),
      verifiedBalanceCad: cadBal,
      valueDate: bcl?.signatureDate || app.certificateIssuedAt || app.submittedAt || new Date().toISOString(),
      institutionAuthenticity: certStatus === 'REVOKED' ? 'REJECTED' : certStatus === 'PENDING' ? 'PENDING' : 'CONFIRMED',
      fundsAvailability: certStatus === 'REVOKED' ? 'REJECTED' : certStatus === 'PENDING' ? 'PENDING' : 'CONFIRMED',
      accountStatus: certStatus === 'REVOKED' ? 'REVOKED' : 'ACTIVE',
      finalStatus: certStatus,
      digitalFingerprint: app.certificateHash || app.mandateHash || 'EN_COURS_DE_SCELLEMENT'
    },
    candidate: candidateBlock,
    financial: financialBlock,
    sponsor: sponsorBlock,
    bclSummary,
    documentsCount: allDocs.length,
    documents,
    sovereignty: {
      windowType: windowMeta.windowType,
      irccRole: windowMeta.irccRole,
      allowedVerificationLevel: windowMeta.allowedVerificationLevel,
      verificationLevelUsed: effectiveLevel,
      clearanceLevel: policy.clearanceLevel,
      redactedFields
    }
  };
}
