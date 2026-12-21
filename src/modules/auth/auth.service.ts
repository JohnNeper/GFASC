import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { prisma } from '../../lib/prisma.js';
import { config } from '../../config/env.js';
import {
  RegisterCandidateInput,
  LoginInput,
  AdminLoginInput,
  VerifyEmailInput,
  RegisterBankInput,
  RegisterAuthorityInput,
  AuthorityLoginInput
} from './auth.schemas.js';
import {
  AppError,
  ConflictError,
  UnauthorizedError,
  NotFoundError,
  BadRequestError,
  ForbiddenError
} from '../../common/errors/app-error.js';
import { hashPassword, comparePassword } from '../../common/utils/password.js';
import { signJwt, getTokenExpiryIso } from '../../common/utils/jwt.js';
import { generateCandidateReference, computeSha256Checksum } from '../../common/utils/reference.js';
import { assertValidMagicBytes } from '../../common/utils/file-security.js';
import { AuthorityStatus, AuthorityType, BankStatus, CandidateDocumentType, ClearanceLevel, UserRole } from '@prisma/client';
import { mailService } from '../mail/mail.service.js';
import { mfaService } from './mfa.service.js';
import {
  buildNoteTagForAuthority,
  CLEARANCE_PRESETS,
  extractAuthorityWindowMeta,
  extractPolicyFromProfile,
  hashAuthorityAccessKey
} from '../authority/sovereignty-policy.js';

const DUMMY_BCRYPT_HASH = '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy';
const adminLockoutMap = new Map<string, { failures: number; lockedUntil: number | null }>();
const authorityLockoutMap = new Map<string, { failures: number; lockedUntil: number | null }>();

export function safeCompareSecret(provided: string, expected: string): boolean {
  if (!provided || !expected) return false;
  const digestA = crypto.createHash('sha256').update(String(provided)).digest();
  const digestB = crypto.createHash('sha256').update(String(expected)).digest();
  return crypto.timingSafeEqual(digestA, digestB);
}

export function clearAdminLockouts(): void {
  adminLockoutMap.clear();
  authorityLockoutMap.clear();
}

export class AuthService {
  /**
   * Inscription d'un nouveau candidat avec capture photo caméra réelle enregistrée à son nom,
   * génération OTP en base PostgreSQL et envoi e-mail SMTP
   */
  async registerCandidate(data: RegisterCandidateInput, facePhotoFile?: Express.Multer.File) {
    const email = data.email.toLowerCase().trim();
    const existing = await prisma.user.findUnique({
      where: { email }
    });

    if (existing) {
      throw new ConflictError('Un compte existe déjà avec cette adresse e-mail.');
    }

    const hashedPassword = await hashPassword(data.password);
    const candidateReference = generateCandidateReference();
    const dob = new Date(data.dateOfBirth);
    const verificationCode = String(crypto.randomInt(100000, 999999));
    const verificationExpiresAt = new Date(Date.now() + 15 * 60 * 1000);
    const fullName = `${data.firstName.trim()} ${data.lastName.trim()}`.trim();

    // Sauvegarde physique de la photo réelle capturée par caméra avec le nom complet du candidat
    let savedPhoto: {
      fileName: string;
      storageKey: string;
      fileUrl: string;
      mimeType: string;
      fileSize: number;
      checksumSha256: string;
    } | null = null;

    if (facePhotoFile?.buffer && facePhotoFile.buffer.length > 0) {
      assertValidMagicBytes(facePhotoFile.buffer, facePhotoFile.mimetype);
      const ext =
        facePhotoFile.mimetype === 'image/png'
          ? 'png'
          : facePhotoFile.mimetype === 'image/webp'
            ? 'webp'
            : 'jpg';
      const normalizedName = fullName
        .normalize('NFD')
        .replace(/[\u0300-\u036f]/g, '')
        .replace(/[^a-zA-Z0-9]+/g, '_')
        .replace(/^_+|_+$/g, '') || 'Candidat';

      const displayFileName = `${normalizedName}_${candidateReference}.${ext}`;
      const storageKey = `candidates/photos/${normalizedName}_${candidateReference}_${Date.now()}.${ext}`;
      const fullDiskPath = path.resolve(config.uploadDir, storageKey);
      await fs.promises.mkdir(path.dirname(fullDiskPath), { recursive: true });
      await fs.promises.writeFile(fullDiskPath, facePhotoFile.buffer);

      savedPhoto = {
        fileName: displayFileName,
        storageKey,
        fileUrl: `/uploads/${storageKey}`,
        mimeType: facePhotoFile.mimetype,
        fileSize: facePhotoFile.size || facePhotoFile.buffer.length,
        checksumSha256: computeSha256Checksum(facePhotoFile.buffer)
      };
    }

    const result = await prisma.$transaction(async (tx) => {
      const user = await tx.user.create({
        data: {
          email,
          password: hashedPassword,
          fullName,
          role: UserRole.CANDIDATE
        }
      });

      const profile = await tx.candidateProfile.create({
        data: {
          userId: user.id,
          reference: candidateReference,
          firstName: data.firstName.trim(),
          lastName: data.lastName.trim(),
          dateOfBirth: dob,
          nationality: data.nationality,
          residenceCountry: data.residence,
          phone: data.phone || null,
          passportNumber: data.passportNumber ? data.passportNumber.trim().toUpperCase() : null,
          avatarUrl: savedPhoto?.fileUrl || null,
          isEmailVerified: false,
          verificationCode,
          verificationExpiresAt,
          currentStep: 0
        }
      });

      let faceDocument: { id: string; fileName: string; fileUrl: string | null; checksumSha256: string } | null = null;
      if (savedPhoto) {
        const createdDoc = await tx.candidateDocument.create({
          data: {
            candidateId: profile.id,
            type: CandidateDocumentType.FACE_PHOTO,
            fileName: savedPhoto.fileName,
            fileSize: savedPhoto.fileSize,
            mimeType: savedPhoto.mimeType,
            storageKey: savedPhoto.storageKey,
            fileUrl: savedPhoto.fileUrl,
            checksumSha256: savedPhoto.checksumSha256,
            isVerified: true,
            ocrData: {
              captureMethod: 'LIVE_CAMERA_REGISTRATION',
              candidateFullName: fullName,
              candidateReference,
              capturedAt: new Date().toISOString()
            }
          }
        });
        faceDocument = {
          id: createdDoc.id,
          fileName: createdDoc.fileName,
          fileUrl: createdDoc.fileUrl,
          checksumSha256: createdDoc.checksumSha256
        };
      }

      await tx.auditLog.create({
        data: {
          actorEmail: email,
          action: 'CANDIDATE_REGISTERED',
          entity: 'CandidateProfile',
          entityId: profile.reference,
          metadata: {
            firstName: data.firstName,
            lastName: data.lastName,
            nationality: data.nationality,
            liveCameraPhotoCaptured: Boolean(savedPhoto),
            facePhotoFileName: savedPhoto?.fileName || null,
            facePhotoChecksum: savedPhoto?.checksumSha256 || null
          }
        }
      });

      return { user, profile, faceDocument };
    });

    const mailRes = await mailService.sendVerificationCode({
      email,
      code: verificationCode,
      firstName: data.firstName
    });

    await mailService.createNotification({
      userId: result.user.id,
      title: 'Bienvenue sur GFASC Inc.',
      body: `Votre profil candidat ${result.profile.reference} a été créé. Confirmez votre adresse e-mail pour démarrer l'Étape 1.`,
      category: 'AUTH',
      channel: mailRes.sent ? 'EMAIL' : 'IN_APP',
      link: '/candidate/verify-email'
    });

    const token = signJwt({
      userId: result.user.id,
      email: result.user.email,
      role: result.user.role,
      candidateProfileId: result.profile.id,
      candidateReference: result.profile.reference
    });

    return {
      token,
      emailSent: mailRes.sent,
      smtpConfigured: !mailRes.notConfigured,
      mailError: mailRes.error,
      facePhoto: result.faceDocument,
      candidate: {
        id: result.profile.id,
        reference: result.profile.reference,
        email: result.user.email,
        firstName: result.profile.firstName,
        lastName: result.profile.lastName,
        dateOfBirth: result.profile.dateOfBirth.toISOString().split('T')[0],
        nationality: result.profile.nationality,
        residenceCountry: result.profile.residenceCountry,
        phone: result.profile.phone,
        passportNumber: result.profile.passportNumber,
        avatarUrl: result.profile.avatarUrl,
        isEmailVerified: result.profile.isEmailVerified,
        currentStep: result.profile.currentStep
      }
    };
  }

  /**
   * Confirmation stricte d'adresse e-mail avec code OTP stocké en base PostgreSQL
   */
  async verifyCandidateEmail(data: VerifyEmailInput) {
    const emailToVerify = data.email.toLowerCase().trim();
    const inputCode = data.code.trim();

    const user = await prisma.user.findUnique({
      where: { email: emailToVerify },
      include: { candidateProfile: true }
    });

    if (!user || !user.candidateProfile) {
      throw new NotFoundError('Profil candidat introuvable pour cette adresse e-mail.');
    }

    if (!user.candidateProfile.isEmailVerified) {
      const storedCode = user.candidateProfile.verificationCode;
      const expiresAt = user.candidateProfile.verificationExpiresAt;

      if (!storedCode) {
        throw new BadRequestError('Aucun code actif trouvé. Veuillez demander l’envoi d’un nouveau code.');
      }

      if (inputCode !== storedCode) {
        throw new BadRequestError('Code de vérification incorrect. Veuillez vérifier votre boîte de réception.');
      }

      if (expiresAt && new Date() > expiresAt) {
        throw new BadRequestError('Ce code de vérification a expiré (validité 15 min). Veuillez demander un nouveau code.');
      }
    }

    const updatedProfile = await prisma.candidateProfile.update({
      where: { id: user.candidateProfile.id },
      data: {
        isEmailVerified: true,
        verificationCode: null,
        verificationExpiresAt: null
      }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: user.email,
        action: 'EMAIL_VERIFIED',
        entity: 'CandidateProfile',
        entityId: updatedProfile.reference
      }
    });

    const token = signJwt({
      userId: user.id,
      email: user.email,
      role: user.role,
      candidateProfileId: updatedProfile.id,
      candidateReference: updatedProfile.reference
    });

    return {
      email: user.email,
      verified: true,
      token,
      candidate: {
        id: updatedProfile.id,
        reference: updatedProfile.reference,
        email: user.email,
        firstName: updatedProfile.firstName,
        lastName: updatedProfile.lastName,
        isEmailVerified: true,
        currentStep: updatedProfile.currentStep
      }
    };
  }

  /**
   * Renvoi d'un nouveau code de vérification d'e-mail via SMTP
   */
  async resendVerificationCode(email: string) {
    const cleanEmail = email.toLowerCase().trim();
    const user = await prisma.user.findUnique({
      where: { email: cleanEmail },
      include: { candidateProfile: true }
    });

    if (!user || !user.candidateProfile) {
      throw new NotFoundError('Aucun profil candidat trouvé pour cette adresse.');
    }

    const newCode = String(crypto.randomInt(100000, 999999));
    const verificationExpiresAt = new Date(Date.now() + 15 * 60 * 1000);

    await prisma.candidateProfile.update({
      where: { id: user.candidateProfile.id },
      data: {
        verificationCode: newCode,
        verificationExpiresAt
      }
    });

    const mailRes = await mailService.sendVerificationCode({
      email: cleanEmail,
      code: newCode,
      firstName: user.candidateProfile.firstName
    });

    return {
      success: true,
      emailSent: mailRes.sent,
      smtpConfigured: !mailRes.notConfigured,
      message: mailRes.sent
        ? `Un nouveau code de vérification a été envoyé à ${cleanEmail}.`
        : `Code régénéré en base. Attention : serveur SMTP non configuré (${mailRes.error || 'configurez SMTP dans Administration'}).`
    };
  }

  /**
   * Connexion stricte du candidat sur base PostgreSQL
   */
  async loginCandidate(data: LoginInput) {
    const email = data.email.toLowerCase().trim();
    const user = await prisma.user.findUnique({
      where: { email },
      include: { candidateProfile: true }
    });

    if (!user || user.role !== UserRole.CANDIDATE) {
      throw new UnauthorizedError('Identifiants incorrects. Aucun compte candidat trouvé avec cette adresse e-mail.');
    }

    const isMatch = await comparePassword(data.password, user.password);
    if (!isMatch) {
      throw new UnauthorizedError('Mot de passe incorrect.');
    }

    const profile = user.candidateProfile;
    if (!profile) {
      throw new NotFoundError('Profil candidat introuvable pour ce compte.');
    }

    if (!profile.isEmailVerified && mfaService.isMfaEnforced(data.requireMfa)) {
      const resendRes = await this.resendVerificationCode(user.email);
      throw new ForbiddenError(
        'Votre adresse e-mail n’est pas encore confirmée. Un nouveau code à 6 chiffres vient de vous être envoyé par e-mail.',
        'EMAIL_NOT_VERIFIED',
        {
          email: user.email,
          candidateReference: profile.reference,
          emailSent: resendRes.emailSent
        }
      );
    }

    if (mfaService.isMfaEnforced(data.requireMfa)) {
      const challenge = await mfaService.createChallenge({
        purpose: 'MFA_LOGIN',
        userId: user.id,
        email: user.email,
        role: UserRole.CANDIDATE,
        entityLabel: 'Espace Candidat',
        targetEntityId: profile.reference
      });
      const mailRes = await mailService.sendMfaLoginCode({
        email: user.email,
        fullName: `${profile.firstName} ${profile.lastName}`.trim() || user.fullName,
        entityLabel: 'Espace Candidat',
        code: challenge.code
      });
      return {
        mfaRequired: true as const,
        challengeId: challenge.challengeId,
        maskedEmail: challenge.maskedEmail,
        email: user.email,
        role: UserRole.CANDIDATE,
        entityLabel: 'Espace Candidat',
        expiresInSeconds: challenge.expiresInSeconds,
        emailSent: mailRes.sent
      };
    }

    await prisma.auditLog.create({
      data: {
        actorEmail: user.email,
        action: 'CANDIDATE_LOGIN',
        entity: 'CandidateProfile',
        entityId: profile.reference,
        metadata: { role: user.role }
      }
    });

    const token = signJwt({
      userId: user.id,
      email: user.email,
      role: UserRole.CANDIDATE,
      candidateProfileId: profile.id,
      candidateReference: profile.reference
    });

    return {
      token,
      role: UserRole.CANDIDATE,
      email: user.email,
      name: `${profile.firstName} ${profile.lastName}`.trim() || user.fullName,
      candidateReference: profile.reference,
      candidate: {
        id: profile.id,
        reference: profile.reference,
        email: user.email,
        firstName: profile.firstName,
        lastName: profile.lastName,
        dateOfBirth: profile.dateOfBirth.toISOString().split('T')[0],
        nationality: profile.nationality,
        residenceCountry: profile.residenceCountry,
        phone: profile.phone,
        passportNumber: profile.passportNumber,
        isEmailVerified: profile.isEmailVerified,
        currentStep: profile.currentStep
      }
    };
  }

  /**
   * Enrôlement d'une Banque Partenaire (KYB) avec document d'agrément physique -> statut initial PENDING (sous validation GFASC)
   */
  async registerBank(data: RegisterBankInput, licenseFile?: Express.Multer.File) {
    const email = data.email.toLowerCase().trim();
    const existing = await prisma.user.findUnique({
      where: { email }
    });

    if (existing) {
      throw new ConflictError('Un compte utilisateur existe déjà avec cette adresse e-mail institutionnelle.');
    }

    if (!licenseFile?.buffer) {
      throw new BadRequestError(
        'Le fichier officiel d’agrément ou licence bancaire (PDF ou image) est obligatoire pour enregistrer votre banque.'
      );
    }

    assertValidMagicBytes(licenseFile.buffer, licenseFile.mimetype);

    const swift = data.swiftCode.trim().toUpperCase();
    const duplicateSwift = await prisma.bankInstitution.findFirst({
      where: {
        swiftCode: swift,
        status: { in: [BankStatus.ACTIVE, BankStatus.PENDING] }
      }
    });

    if (duplicateSwift) {
      throw new ConflictError(
        `Une banque avec le code SWIFT ${swift} (${duplicateSwift.name}) est déjà enregistrée ou en cours d'examen.`
      );
    }

    const kybReference = `KYB-BANK-${new Date().getFullYear()}-${String(crypto.randomInt(1000, 9999))}`;
    const kybHash =
      'SHA256-' +
      crypto
        .createHash('sha256')
        .update(`${kybReference}|${data.name}|${swift}|${email}|${Date.now()}`)
        .digest('hex')
        .slice(0, 16)
        .toUpperCase();

    const codeBase = (
      (data.initials || data.name)
        .replace(/[^a-zA-Z0-9]/g, '')
        .slice(0, 6) +
      '-' +
      data.country
    ).toUpperCase();
    let uniqueCode = codeBase;
    let counter = 1;
    while (await prisma.bankInstitution.findUnique({ where: { code: uniqueCode } })) {
      uniqueCode = `${codeBase}-${counter++}`;
    }

    // Sauvegarde physique réelle de l'arrêté d'agrément bancaire sur disque
    const safeFileName = licenseFile.originalname.replace(/[^a-zA-Z0-9._-]/g, '_');
    const licenseStorageKey = `banks/${kybReference}/${Date.now()}_${safeFileName}`;
    const fullDiskPath = path.resolve(config.uploadDir, licenseStorageKey);
    await fs.promises.mkdir(path.dirname(fullDiskPath), { recursive: true });
    await fs.promises.writeFile(fullDiskPath, licenseFile.buffer);
    const licenseChecksum = computeSha256Checksum(licenseFile.buffer);
    const licenseFileUrl = `/uploads/${licenseStorageKey}`;

    const hashedPassword = await hashPassword(data.password);

    const { bank, user } = await prisma.$transaction(async (tx) => {
      const createdBank = await tx.bankInstitution.create({
        data: {
          code: uniqueCode,
          name: data.name.trim(),
          initials: (data.initials || data.name.slice(0, 4)).trim().toUpperCase(),
          bankCategory: data.bankCategory || 'COMMERCIAL_BANK',
          country: data.country.trim().toUpperCase(),
          swiftCode: swift,
          licenseNumber: data.licenseNumber.trim(),
          regulatorAuthority: data.regulatorAuthority?.trim() || null,
          hqAddress: data.hqAddress?.trim() || null,
          website: data.website?.trim() || null,
          currencies: data.currencies && data.currencies.length > 0 ? data.currencies : ['CAD', 'USD', 'EUR', 'XAF'],
          accountTypes:
            data.accountTypes && data.accountTypes.length > 0
              ? data.accountTypes
              : ['Compte Courant', 'Compte Épargne'],
          representativeName: data.contactName.trim(),
          representativeTitle: data.representativeTitle?.trim() || 'Officier de Conformité KYB',
          representativeEmail: email,
          representativePhone: data.representativePhone?.trim() || null,
          agentMatricule: data.agentMatricule?.trim() || null,
          kybReference,
          kybHash,
          licenseFileName: licenseFile.originalname,
          licenseFileUrl,
          licenseStorageKey,
          licenseMimeType: licenseFile.mimetype,
          licenseFileSize: licenseFile.size,
          licenseChecksum,
          status: BankStatus.PENDING
        }
      });

      const createdUser = await tx.user.create({
        data: {
          email,
          password: hashedPassword,
          fullName: data.contactName.trim(),
          role: UserRole.BANK_AGENT,
          bankId: createdBank.id
        }
      });

      await tx.auditLog.create({
        data: {
          actorEmail: email,
          action: 'BANK_KYB_SUBMITTED',
          entity: 'BankInstitution',
          entityId: kybReference,
          metadata: {
            bankId: createdBank.id,
            name: createdBank.name,
            swiftCode: swift,
            country: createdBank.country,
            licenseNumber: createdBank.licenseNumber,
            licenseFileName: createdBank.licenseFileName
          }
        }
      });

      return { bank: createdBank, user: createdUser };
    });

    const regOtp = await mfaService.createChallenge({
      purpose: 'EMAIL_CONFIRMATION',
      userId: user.id,
      email: user.email,
      role: UserRole.BANK_AGENT,
      entityLabel: 'Banque Partenaire',
      targetEntityId: kybReference,
      extra: {
        bankId: bank.id,
        bankName: bank.name,
        kybReference,
        contactName: data.contactName.trim(),
        swiftCode: swift,
        country: bank.country
      }
    });

    const mailRes = await mailService.sendEntityRegistrationConfirmationCode({
      email,
      fullName: data.contactName.trim(),
      entityLabel: 'Banque Partenaire',
      institutionName: bank.name,
      reference: kybReference,
      code: regOtp.code
    });

    await mailService.createNotification({
      role: UserRole.GFASC_ADMIN,
      title: `Nouvelle demande d’agrément Banque : ${bank.name}`,
      body: `${bank.name} (${bank.country}, SWIFT: ${bank.swiftCode}) a initié son inscription (réf. ${kybReference}).`,
      category: 'BANK_KYB',
      link: '/admin/partners',
      metadata: { bankId: bank.id, kybReference }
    });

    return {
      requiresEmailVerification: true,
      challengeId: regOtp.challengeId,
      maskedEmail: regOtp.maskedEmail,
      expiresInSeconds: regOtp.expiresInSeconds,
      requiresApproval: true,
      emailSent: mailRes.sent,
      bank: {
        id: bank.id,
        code: bank.code,
        name: bank.name,
        initials: bank.initials,
        country: bank.country,
        swiftCode: bank.swiftCode,
        status: bank.status,
        kybReference: bank.kybReference,
        kybHash: bank.kybHash,
        licenseFileName: bank.licenseFileName,
        licenseFileUrl: bank.licenseFileUrl
      },
      user: {
        id: user.id,
        email: user.email,
        name: user.fullName,
        role: user.role
      }
    };
  }

  /**
   * Demande d'accréditation d'une Autorité Administrative, Consulaire ou Gouvernementale
   * Statut initial PENDING — exige validation GFASC Admin + génération de Clé Souveraine + configuration de politique de données
   */
  async registerAuthority(data: RegisterAuthorityInput) {
    const email = data.email.toLowerCase().trim();
    const badgeNumber = data.badgeNumber.trim().toUpperCase();

    const [existingUser, existingBadge] = await Promise.all([
      prisma.user.findUnique({ where: { email } }),
      prisma.authorityProfile.findUnique({ where: { badgeNumber } })
    ]);

    if (existingUser) {
      throw new ConflictError('Un compte utilisateur existe déjà avec cette adresse e-mail.');
    }
    if (existingBadge) {
      throw new ConflictError('Ce matricule / badge diplomatique est déjà enregistré.');
    }

    const hashedPassword = await hashPassword(data.password);
    const accreditationRef = `ACC-GOV-${new Date().getFullYear()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
    const officialDomain = email.includes('@') ? email.split('@')[1] : undefined;

    const windowType = data.authorityWindow === 'IRCC' ? 'IRCC' : 'SPECIFIC';
    const irccRole = windowType === 'IRCC' ? (data.irccRole || 'MANAGER') : null;
    const targetLevel =
      windowType === 'IRCC' || data.requestedLevel === 'DEEP'
        ? ClearanceLevel.LEVEL_3_SOVEREIGN_AUDIT
        : ClearanceLevel.LEVEL_1_AUTHENTICITY;
    const defaultPreset = CLEARANCE_PRESETS[targetLevel];
    const effectiveAuthorityType: AuthorityType =
      windowType === 'IRCC'
        ? AuthorityType.IMMIGRATION_AGENCY
        : ((data.authorityType as AuthorityType) || AuthorityType.CONSULATE);
    const taggedNoteRef = buildNoteTagForAuthority({
      windowType,
      irccRole,
      specificCategory: windowType === 'SPECIFIC' ? (data.specificCategory || null) : null,
      userNoteRef: data.diplomaticNoteRef || null
    });

    const user = await prisma.user.create({
      data: {
        email,
        password: hashedPassword,
        fullName: data.officerName.trim(),
        role: UserRole.PUBLIC_AUTHORITY,
        authorityName: data.authorityName.trim(),
        authorityCountry: data.country,
        authorityBadge: badgeNumber,
        authorityProfile: {
          create: {
            institutionName: data.authorityName.trim(),
            authorityType: effectiveAuthorityType,
            country: data.country.toUpperCase(),
            department: data.department?.trim() || null,
            badgeNumber,
            officialDomain: officialDomain || null,
            diplomaticNoteRef: taggedNoteRef,
            accreditationRef,
            status: AuthorityStatus.PENDING,
            ...defaultPreset,
            allowedCountries: ['*']
          }
        }
      },
      include: { authorityProfile: true }
    });

    await Promise.all([
      prisma.auditLog.create({
        data: {
          actorEmail: email,
          action: 'AUTHORITY_APPLICATION_SUBMITTED',
          entity: 'AuthorityProfile',
          entityId: accreditationRef,
          metadata: {
            authorityName: data.authorityName.trim(),
            authorityType: data.authorityType || 'CONSULATE',
            officerName: data.officerName.trim(),
            country: data.country,
            badgeNumber
          }
        }
      }),
      mailService.createNotification({
        role: UserRole.GFASC_ADMIN,
        title: `Nouvelle demande d’accréditation Autorité — ${data.authorityName.trim()}`,
        body: `${data.officerName.trim()} (${badgeNumber}, ${data.country}) sollicite un accès Souverain Autorité. Validation + attribution de Clé Souveraine requises.`,
        category: 'AUTHORITY_ACCREDITATION',
        link: '/admin/authorities'
      })
    ]);

    const regOtp = await mfaService.createChallenge({
      purpose: 'EMAIL_CONFIRMATION',
      userId: user.id,
      email: user.email,
      role: UserRole.PUBLIC_AUTHORITY,
      entityLabel: 'Autorité / Consulat',
      targetEntityId: accreditationRef,
      extra: {
        authorityId: user.authorityProfile!.id,
        institutionName: user.authorityProfile!.institutionName,
        officerName: user.fullName,
        badgeNumber,
        accreditationRef
      }
    });

    const mailRes = await mailService.sendEntityRegistrationConfirmationCode({
      email,
      fullName: user.fullName,
      entityLabel: 'Autorité / Consulat',
      institutionName: user.authorityProfile!.institutionName,
      reference: accreditationRef,
      code: regOtp.code
    });

    return {
      requiresEmailVerification: true,
      challengeId: regOtp.challengeId,
      maskedEmail: regOtp.maskedEmail,
      expiresInSeconds: regOtp.expiresInSeconds,
      emailSent: mailRes.sent,
      pendingApproval: true,
      accreditationRef,
      status: AuthorityStatus.PENDING,
      authority: {
        id: user.authorityProfile!.id,
        accreditationRef,
        institutionName: user.authorityProfile!.institutionName,
        authorityType: user.authorityProfile!.authorityType,
        country: user.authorityProfile!.country,
        badgeNumber: user.authorityProfile!.badgeNumber,
        officerName: user.fullName,
        email: user.email,
        status: AuthorityStatus.PENDING
      }
    };
  }

  /**
   * Connexion Haute Sécurité 3 Facteurs réservée aux Autorités Administratives, Consulats & Gouvernements (/authority/login)
   * Facteur 1 : Email officiel + Mot de passe (bcrypt)
   * Facteur 2 : Matricule / Badge Diplomatique officiel
   * Facteur 3 : Clé d'Habilitation Souveraine (GFASC-GOV-..., comparée en temps constant via SHA-256)
   */
  async loginAuthority(data: AuthorityLoginInput, meta: { ip?: string; userAgent?: string } = {}) {
    const email = data.email.toLowerCase().trim();
    const badge = data.badgeNumber.trim().toUpperCase();
    const clientIp = (meta.ip || '127.0.0.1').trim();
    const lockKey = `${clientIp}::${email}`;

    const now = Date.now();
    const lockRecord = authorityLockoutMap.get(lockKey);
    if (lockRecord?.lockedUntil && now < lockRecord.lockedUntil) {
      const remainingMinutes = Math.max(1, Math.ceil((lockRecord.lockedUntil - now) / 60000));
      await prisma.auditLog.create({
        data: {
          actorEmail: email,
          action: 'AUTHORITY_LOGIN_LOCKED',
          entity: 'AuthorityVault',
          entityId: badge,
          ipAddress: clientIp,
          metadata: { remainingMinutes, userAgent: meta.userAgent }
        }
      });
      throw new AppError(
        `Passerelle diplomatique temporairement verrouillée suite à trop de tentatives. Réessayez dans ${remainingMinutes} minute(s).`,
        429,
        undefined,
        'AUTHORITY_LOCKED'
      );
    }

    const recordFailure = async (reason: string) => {
      const prev = authorityLockoutMap.get(lockKey) || { failures: 0, lockedUntil: null };
      const nextFailures = prev.failures + 1;
      const lockedUntil = nextFailures >= 5 ? now + 15 * 60 * 1000 : null;
      authorityLockoutMap.set(lockKey, { failures: nextFailures, lockedUntil });

      await prisma.auditLog.create({
        data: {
          actorEmail: email,
          action: 'AUTHORITY_LOGIN_FAILED',
          entity: 'AuthorityVault',
          entityId: badge,
          ipAddress: clientIp,
          metadata: { reason, failures: nextFailures, locked: Boolean(lockedUntil), userAgent: meta.userAgent }
        }
      });
    };

    const user = await prisma.user.findUnique({
      where: { email },
      include: { authorityProfile: true }
    });

    const passwordOk = user
      ? await comparePassword(data.password, user.password)
      : await comparePassword(data.password, DUMMY_BCRYPT_HASH).then(() => false);

    if (!user || user.role !== UserRole.PUBLIC_AUTHORITY || !user.authorityProfile) {
      await recordFailure('UNKNOWN_OR_NON_AUTHORITY');
      throw new UnauthorizedError('Accès diplomatique refusé : identifiants ou accréditation invalides.', 'AUTHORITY_INVALID_CREDENTIALS');
    }

    const profile = user.authorityProfile;

    if (profile.status === AuthorityStatus.PENDING) {
      throw new ForbiddenError(
        `Votre demande d’accréditation (${profile.institutionName}, réf. ${profile.accreditationRef}) est en attente de validation par l’Administration GFASC Inc.`,
        'AUTHORITY_PENDING'
      );
    }
    if (profile.status === AuthorityStatus.REJECTED) {
      throw new ForbiddenError(
        `La demande d’accréditation de ${profile.institutionName} a été refusée.${profile.rejectionReason ? ` Motif : ${profile.rejectionReason}` : ''}`,
        'AUTHORITY_REJECTED'
      );
    }
    if (profile.status === AuthorityStatus.SUSPENDED) {
      throw new ForbiddenError(
        `L’accès souverain de ${profile.institutionName} est actuellement suspendu.${profile.rejectionReason ? ` Motif : ${profile.rejectionReason}` : ''}`,
        'AUTHORITY_SUSPENDED'
      );
    }

    const badgeMatches = safeCompareSecret(badge, profile.badgeNumber.toUpperCase());
    const providedKeyHash = hashAuthorityAccessKey(data.accessKey);
    const keyMatches = Boolean(profile.accessKeyHash) && safeCompareSecret(providedKeyHash, profile.accessKeyHash!);

    if (!passwordOk || !badgeMatches || !keyMatches) {
      await recordFailure(!passwordOk ? 'BAD_PASSWORD' : !badgeMatches ? 'BAD_BADGE' : 'BAD_CLEARANCE_KEY');
      throw new UnauthorizedError(
        'Authentification 3 facteurs refusée : vérifiez votre mot de passe, matricule diplomatique et clé d’habilitation souveraine.',
        'AUTHORITY_INVALID_CREDENTIALS'
      );
    }

    const windowMeta = extractAuthorityWindowMeta(profile);
    if (data.authorityWindow && data.authorityWindow !== windowMeta.windowType) {
      const expectedLabel =
        windowMeta.windowType === 'IRCC'
          ? 'Fenêtre 1 — Autorités IRCC'
          : 'Fenêtre 2 — Autorités Spécifiques';
      throw new ForbiddenError(
        `Ce compte appartient à la ${expectedLabel}. Veuillez sélectionner l’onglet correspondant pour vous connecter.`,
        'AUTHORITY_WINDOW_MISMATCH'
      );
    }

    authorityLockoutMap.delete(lockKey);

    if (mfaService.isMfaEnforced(data.requireMfa)) {
      const challenge = await mfaService.createChallenge({
        purpose: 'MFA_LOGIN',
        userId: user.id,
        email: user.email,
        role: UserRole.PUBLIC_AUTHORITY,
        entityLabel: `Autorité · ${profile.institutionName}`,
        targetEntityId: profile.accreditationRef,
        ipAddress: clientIp,
        extra: { userAgent: meta.userAgent || 'unknown' }
      });
      const mailRes = await mailService.sendMfaLoginCode({
        email: user.email,
        fullName: user.fullName,
        entityLabel: `Portail Autorités (${profile.institutionName})`,
        code: challenge.code,
        ipAddress: clientIp
      });
      return {
        mfaRequired: true as const,
        challengeId: challenge.challengeId,
        maskedEmail: challenge.maskedEmail,
        email: user.email,
        role: user.role,
        entityLabel: `Portail Autorités (${profile.institutionName})`,
        expiresInSeconds: challenge.expiresInSeconds,
        emailSent: mailRes.sent
      };
    }

    const sessionId = `AUTHV-${crypto.randomBytes(6).toString('hex').toUpperCase()}`;
    const token = signJwt(
      {
        userId: user.id,
        email: user.email,
        role: user.role,
        authorityProfileId: profile.id,
        authorityBadge: profile.badgeNumber,
        scope: 'AUTHORITY_VAULT',
        sessionId
      },
      '4h'
    );

    const expiresAt = getTokenExpiryIso(token);
    const policy = extractPolicyFromProfile(profile);

    await prisma.auditLog.create({
      data: {
        actorEmail: user.email,
        action: 'AUTHORITY_VAULT_LOGIN_SUCCESS',
        entity: 'AuthorityVault',
        entityId: profile.accreditationRef,
        ipAddress: clientIp,
        metadata: {
          sessionId,
          institutionName: profile.institutionName,
          authorityType: profile.authorityType,
          badgeNumber: profile.badgeNumber,
          clearanceLevel: profile.clearanceLevel,
          userAgent: meta.userAgent
        }
      }
    });

    return {
      token,
      scope: 'AUTHORITY_VAULT' as const,
      sessionId,
      expiresAt,
      role: user.role,
      email: user.email,
      name: user.fullName,
      authorityName: profile.institutionName,
      authorityType: profile.authorityType,
      authorityCountry: profile.country,
      authorityBadge: profile.badgeNumber,
      accreditationRef: profile.accreditationRef,
      clearanceLevel: profile.clearanceLevel,
      ...windowMeta,
      policy
    };
  }

  /**
   * Connexion haute sécurité (3 facteurs) réservée aux Super-Admins / Officiers GFASC (/admin/login)
   */
  async loginAdmin(data: AdminLoginInput, meta: { ip?: string; userAgent?: string } = {}) {
    const email = data.email.toLowerCase().trim();
    const clientIp = (meta.ip || '127.0.0.1').trim();
    const lockKey = `${clientIp}::${email}`;

    if (!config.adminAccessKey) {
      throw new ForbiddenError(
        'Passerelle Console Souveraine verrouillée : ADMIN_ACCESS_KEY non configurée sur le serveur.',
        'ADMIN_VAULT_MISCONFIGURED'
      );
    }

    const now = Date.now();
    const lockRecord = adminLockoutMap.get(lockKey);
    if (lockRecord?.lockedUntil && now < lockRecord.lockedUntil) {
      const remainingMinutes = Math.max(1, Math.ceil((lockRecord.lockedUntil - now) / 60000));
      await prisma.auditLog.create({
        data: {
          actorEmail: email,
          action: 'ADMIN_LOGIN_LOCKED_ATTEMPT',
          entity: 'AdminVault',
          entityId: email,
          ipAddress: clientIp,
          metadata: {
            failures: lockRecord.failures,
            remainingMinutes,
            userAgent: meta.userAgent || 'unknown'
          }
        }
      });
      throw new AppError(
        `Accès administrateur temporairement verrouillé suite à plusieurs tentatives échouées. Réessayez dans ${remainingMinutes} minute(s).`,
        429,
        { remainingMinutes },
        'ADMIN_LOCKED'
      );
    }

    const user = await prisma.user.findUnique({ where: { email } });
    const isAdminUser =
      Boolean(user) &&
      (user!.role === UserRole.GFASC_ADMIN || user!.role === UserRole.GFASC_OFFICER);

    // Exécuter systématiquement la vérification bcrypt + timingSafeEqual sans divulguer quel facteur a échoué
    const passwordMatches = await comparePassword(
      data.password,
      user?.password || DUMMY_BCRYPT_HASH
    );
    const keyMatches = safeCompareSecret(data.accessKey.trim(), config.adminAccessKey);

    if (!isAdminUser || !passwordMatches || !keyMatches) {
      const nextFailures = (lockRecord && (!lockRecord.lockedUntil || now >= lockRecord.lockedUntil) ? lockRecord.failures : 0) + 1;
      const maxAttempts = config.adminMaxLoginAttempts;
      const shouldLock = nextFailures >= maxAttempts;
      const lockedUntil = shouldLock ? now + config.adminLockoutMinutes * 60_000 : null;

      adminLockoutMap.set(lockKey, { failures: nextFailures, lockedUntil });

      const reason = !keyMatches
        ? 'INVALID_ACCESS_KEY'
        : !isAdminUser
          ? 'NON_ADMIN_OR_UNKNOWN_ACCOUNT'
          : 'INVALID_PASSWORD';

      await prisma.auditLog.create({
        data: {
          actorEmail: email,
          action: 'ADMIN_LOGIN_FAILED',
          entity: 'AdminVault',
          entityId: email,
          ipAddress: clientIp,
          metadata: {
            reason,
            attempts: nextFailures,
            locked: shouldLock,
            userAgent: meta.userAgent || 'unknown'
          }
        }
      });

      if (shouldLock) {
        throw new AppError(
          `Trop de tentatives administrateur infructueuses (${nextFailures}/${maxAttempts}). Compte verrouillé pendant ${config.adminLockoutMinutes} minute(s).`,
          429,
          { remainingMinutes: config.adminLockoutMinutes },
          'ADMIN_LOCKED'
        );
      }

      throw new UnauthorizedError(
        `Échec d’authentification Console Administration (${maxAttempts - nextFailures} tentative(s) restante(s) avant verrouillage).`,
        'ADMIN_AUTH_FAILED'
      );
    }

    adminLockoutMap.delete(lockKey);

    const sessionId = crypto.randomUUID();
    const token = signJwt(
      {
        userId: user!.id,
        email: user!.email,
        role: user!.role,
        scope: 'ADMIN_VAULT',
        sessionId
      },
      config.adminJwtExpiresIn as any
    );
    const expiresAt = getTokenExpiryIso(token);

    await prisma.auditLog.create({
      data: {
        actorEmail: user!.email,
        action: 'ADMIN_LOGIN_SUCCESS',
        entity: 'AdminVault',
        entityId: sessionId,
        ipAddress: clientIp,
        metadata: {
          role: user!.role,
          scope: 'ADMIN_VAULT',
          expiresAt,
          userAgent: meta.userAgent || 'unknown'
        }
      }
    });

    return {
      token,
      expiresAt,
      sessionId,
      scope: 'ADMIN_VAULT' as const,
      role: user!.role,
      email: user!.email,
      name: user!.fullName
    };
  }

  /**
   * Connexion stricte et sécurisée sur la base de données PostgreSQL (avec MFA e-mail)
   */
  async loginGeneral(
    data: { email: string; password: string; role?: string; requireMfa?: boolean },
    meta: { ip?: string; userAgent?: string } = {}
  ) {
    const email = data.email.toLowerCase().trim();
    const user = await prisma.user.findUnique({
      where: { email },
      include: { bank: true, candidateProfile: true }
    });

    if (!user) {
      throw new UnauthorizedError(
        'Identifiants incorrects. Aucun compte enregistré avec cette adresse e-mail.'
      );
    }

    const isMatch = await comparePassword(data.password, user.password);
    if (!isMatch) {
      throw new UnauthorizedError('Mot de passe incorrect.');
    }

    if (user.role === UserRole.GFASC_ADMIN || user.role === UserRole.GFASC_OFFICER) {
      throw new ForbiddenError(
        'L’accès administrateur exige la passerelle sécurisée /admin/login avec clé d’accès.',
        'ADMIN_PORTAL_REQUIRED'
      );
    }

    if (user.role === UserRole.PUBLIC_AUTHORITY) {
      throw new ForbiddenError(
        'L’accès Autorité Consulaire / Gouvernement exige la passerelle 3FA sécurisée /authority/login (Badge + Clé d’habilitation).',
        'AUTHORITY_PORTAL_REQUIRED'
      );
    }

    // Vérifier la correspondance avec le portail demandé
    if (data.role) {
      const requestedRole = data.role;
      const roleMatches = requestedRole === user.role;

      if (!roleMatches) {
        throw new ForbiddenError(
          `Ce compte appartient au profil ${user.role} et ne peut pas se connecter sur ce portail.`,
          'ROLE_MISMATCH'
        );
      }
    }

    // Contrôle obligatoire de l'agrément KYB pour les banques partenaires
    if (user.role === UserRole.BANK_AGENT) {
      if (!user.bank) {
        throw new ForbiddenError(
          'Aucune organisation bancaire n’est rattachée à ce compte.',
          'BANK_NOT_LINKED'
        );
      }
      if (user.bank.status === BankStatus.PENDING) {
        throw new ForbiddenError(
          `Votre établissement (${user.bank.name}, réf. ${user.bank.kybReference || user.bank.code}) est actuellement en cours d’examen KYB par l’Administration GFASC Inc. Vous recevrez un courriel dès l’activation de votre accès.`,
          'BANK_PENDING_APPROVAL',
          { bankName: user.bank.name, kybReference: user.bank.kybReference, status: user.bank.status }
        );
      }
      if (user.bank.status === BankStatus.REJECTED) {
        throw new ForbiddenError(
          `La demande d’accréditation KYB de ${user.bank.name} a été refusée.${user.bank.rejectionReason ? ` Motif : ${user.bank.rejectionReason}` : ''}`,
          'BANK_REJECTED',
          { bankName: user.bank.name, reason: user.bank.rejectionReason, status: user.bank.status }
        );
      }
      if (user.bank.status === BankStatus.SUSPENDED) {
        throw new ForbiddenError(
          `L’accès partenaire de ${user.bank.name} est temporairement suspendu par l’Administration GFASC Inc.${user.bank.rejectionReason ? ` Motif : ${user.bank.rejectionReason}` : ''}`,
          'BANK_SUSPENDED',
          { bankName: user.bank.name, reason: user.bank.rejectionReason, status: user.bank.status }
        );
      }
    }

    const candidateProfile = user.candidateProfile;

    // Bloquer la connexion si l'adresse e-mail d'inscription n'a pas encore été confirmée
    if (mfaService.isMfaEnforced(data.requireMfa)) {
      if (user.role === UserRole.CANDIDATE && candidateProfile && !candidateProfile.isEmailVerified) {
        const resendRes = await this.resendVerificationCode(user.email);
        throw new ForbiddenError(
          'Veuillez d’abord confirmer votre adresse e-mail. Un nouveau code à 6 chiffres vient de vous être envoyé.',
          'EMAIL_NOT_VERIFIED',
          {
            email: user.email,
            candidateReference: candidateProfile.reference,
            emailSent: resendRes.emailSent
          }
        );
      }

      if (user.role === UserRole.BANK_AGENT) {
        const pendingEmail = await mfaService.hasPendingUnconfirmedRegistration(user.email, user.id);
        if (pendingEmail) {
          const regOtp = await mfaService.createChallenge({
            purpose: 'EMAIL_CONFIRMATION',
            userId: user.id,
            email: user.email,
            role: UserRole.BANK_AGENT,
            entityLabel: 'Banque Partenaire',
            targetEntityId: user.bank?.kybReference || user.bank?.code || user.id,
            extra: {
              bankId: user.bank?.id,
              bankName: user.bank?.name,
              kybReference: user.bank?.kybReference || user.bank?.code,
              contactName: user.fullName,
              swiftCode: user.bank?.swiftCode || '',
              country: user.bank?.country || ''
            }
          });
          await mailService.sendEntityRegistrationConfirmationCode({
            email: user.email,
            fullName: user.fullName,
            entityLabel: 'Banque Partenaire',
            institutionName: user.bank?.name,
            reference: user.bank?.kybReference || user.bank?.code || user.id,
            code: regOtp.code
          });
          throw new ForbiddenError(
            'Veuillez d’abord confirmer l’adresse e-mail de votre organisation bancaire avec le code envoyé.',
            'EMAIL_NOT_VERIFIED',
            {
              challengeId: regOtp.challengeId,
              maskedEmail: regOtp.maskedEmail,
              email: user.email
            }
          );
        }
      }

      const entityLabel =
        user.role === UserRole.BANK_AGENT
          ? `Espace Banque (${user.bank?.name || 'Partenaire'})`
          : 'Espace Candidat';
      const challenge = await mfaService.createChallenge({
        purpose: 'MFA_LOGIN',
        userId: user.id,
        email: user.email,
        role: user.role,
        entityLabel,
        targetEntityId: user.bank?.code || candidateProfile?.reference || user.id,
        ipAddress: meta.ip
      });
      const mailRes = await mailService.sendMfaLoginCode({
        email: user.email,
        fullName: candidateProfile
          ? `${candidateProfile.firstName} ${candidateProfile.lastName}`.trim() || user.fullName
          : user.fullName,
        entityLabel,
        code: challenge.code,
        ipAddress: meta.ip
      });
      return {
        mfaRequired: true as const,
        challengeId: challenge.challengeId,
        maskedEmail: challenge.maskedEmail,
        email: user.email,
        role: user.role,
        entityLabel,
        expiresInSeconds: challenge.expiresInSeconds,
        emailSent: mailRes.sent
      };
    }

    await prisma.auditLog.create({
      data: {
        actorEmail: user.email,
        action: 'USER_LOGIN',
        entity: 'User',
        entityId: user.id,
        metadata: { role: user.role, bankId: user.bankId || undefined }
      }
    });

    const token = signJwt({
      userId: user.id,
      email: user.email,
      role: user.role,
      bankId: user.bankId || undefined,
      candidateProfileId: candidateProfile?.id,
      candidateReference: candidateProfile?.reference
    });

    return {
      token,
      role: user.role,
      email: user.email,
      name: candidateProfile
        ? `${candidateProfile.firstName} ${candidateProfile.lastName}`.trim() || user.fullName
        : user.fullName,
      bankId: user.bankId,
      bankName: user.bank?.name,
      bankCode: user.bank?.code,
      bankStatus: user.bank?.status,
      swiftCode: user.bank?.swiftCode,
      country: user.bank?.country,
      hqAddress: user.bank?.hqAddress,
      licenseNumber: user.bank?.licenseNumber,
      authorityName: user.authorityName,
      authorityCountry: user.authorityCountry,
      authorityBadge: user.authorityBadge,
      candidateReference: candidateProfile?.reference,
      candidate: candidateProfile
        ? {
          id: candidateProfile.id,
          reference: candidateProfile.reference,
          email: user.email,
          firstName: candidateProfile.firstName,
          lastName: candidateProfile.lastName,
          dateOfBirth: candidateProfile.dateOfBirth.toISOString().split('T')[0],
          nationality: candidateProfile.nationality,
          residenceCountry: candidateProfile.residenceCountry,
          phone: candidateProfile.phone,
          passportNumber: candidateProfile.passportNumber,
          isEmailVerified: candidateProfile.isEmailVerified,
          currentStep: candidateProfile.currentStep
        }
        : undefined
    };
  }

  /**
   * Confirmation du code e-mail à 6 chiffres à l'inscription (Banque, Autorité ou Candidat)
   * Obligatoire avant de passer à l'étape suivante.
   */
  async confirmRegistrationOtp(challengeId: string, code: string, meta: { ip?: string } = {}) {
    const verified = await mfaService.verifyChallenge(challengeId, code, 'EMAIL_CONFIRMATION', meta.ip);

    await mfaService.markEntityEmailConfirmed({
      userId: verified.userId,
      email: verified.email,
      role: verified.role,
      targetEntityId: verified.targetEntityId
    });

    if (verified.role === UserRole.BANK_AGENT) {
      const mailRes = await mailService.sendBankRegistrationReceived({
        bankName: String(verified.extra.bankName || 'Banque Partenaire'),
        kybReference: String(verified.extra.kybReference || verified.targetEntityId || 'KYB-BANK'),
        email: verified.email,
        contactName: String(verified.extra.contactName || verified.email),
        swiftCode: String(verified.extra.swiftCode || ''),
        country: String(verified.extra.country || '')
      });

      return {
        verified: true,
        entity: 'BANK' as const,
        email: verified.email,
        reference: verified.targetEntityId,
        emailSent: mailRes.sent
      };
    }

    if (verified.role === UserRole.PUBLIC_AUTHORITY) {
      const mailRes = await mailService.sendAuthorityAccreditationEmail({
        email: verified.email,
        officerName: String(verified.extra.officerName || verified.email),
        institutionName: String(verified.extra.institutionName || 'Autorité'),
        badgeNumber: String(verified.extra.badgeNumber || ''),
        accreditationRef: String(verified.extra.accreditationRef || verified.targetEntityId || ''),
        status: 'PENDING_CONFIRMED'
      });

      return {
        verified: true,
        entity: 'AUTHORITY' as const,
        email: verified.email,
        reference: verified.targetEntityId,
        emailSent: mailRes.sent
      };
    }

    // Candidat
    const user = await prisma.user.findUnique({
      where: { id: verified.userId },
      include: { candidateProfile: true }
    });
    if (user?.candidateProfile) {
      await prisma.candidateProfile.update({
        where: { id: user.candidateProfile.id },
        data: { isEmailVerified: true, verificationCode: null, verificationExpiresAt: null }
      });
    }

    return {
      verified: true,
      entity: 'CANDIDATE' as const,
      email: verified.email,
      reference: verified.targetEntityId
    };
  }

  /**
   * Validation du code MFA à 6 chiffres reçu par e-mail -> délivre le jeton de session final
   * pour Candidat, Banque, Autorité ou Administrateur GFASC
   */
  async verifyMfaLogin(challengeId: string, code: string, meta: { ip?: string; userAgent?: string } = {}) {
    const clientIp = (meta.ip || '127.0.0.1').trim();
    const verified = await mfaService.verifyChallenge(challengeId, code, 'MFA_LOGIN', clientIp);

    const user = await prisma.user.findUnique({
      where: { id: verified.userId },
      include: { bank: true, candidateProfile: true, authorityProfile: true }
    });

    if (!user) {
      throw new UnauthorizedError('Compte utilisateur introuvable.');
    }

    // 1. Administrateur GFASC
    if (user.role === UserRole.GFASC_ADMIN || user.role === UserRole.GFASC_OFFICER) {
      const sessionId = crypto.randomUUID();
      const token = signJwt(
        {
          userId: user.id,
          email: user.email,
          role: user.role,
          scope: 'ADMIN_VAULT',
          sessionId
        },
        config.adminJwtExpiresIn as any
      );
      const expiresAt = getTokenExpiryIso(token);

      await prisma.auditLog.create({
        data: {
          actorEmail: user.email,
          action: 'ADMIN_LOGIN_SUCCESS',
          entity: 'AdminVault',
          entityId: sessionId,
          ipAddress: clientIp,
          metadata: {
            role: user.role,
            scope: 'ADMIN_VAULT',
            mfaVerified: true,
            expiresAt,
            userAgent: meta.userAgent || 'unknown'
          }
        }
      });

      return {
        token,
        expiresAt,
        sessionId,
        scope: 'ADMIN_VAULT' as const,
        role: user.role,
        email: user.email,
        name: user.fullName
      };
    }

    // 2. Autorité Consulaire / Gouvernement
    if (user.role === UserRole.PUBLIC_AUTHORITY) {
      const profile = user.authorityProfile;
      if (!profile || profile.status !== AuthorityStatus.ACTIVE) {
        throw new ForbiddenError('Votre accréditation autorité n’est plus active.');
      }

      const sessionId = `AUTHV-${crypto.randomBytes(6).toString('hex').toUpperCase()}`;
      const token = signJwt(
        {
          userId: user.id,
          email: user.email,
          role: user.role,
          authorityProfileId: profile.id,
          authorityBadge: profile.badgeNumber,
          scope: 'AUTHORITY_VAULT',
          sessionId
        },
        '4h'
      );
      const expiresAt = getTokenExpiryIso(token);
      const policy = extractPolicyFromProfile(profile);
      const windowMeta = extractAuthorityWindowMeta(profile);

      await prisma.auditLog.create({
        data: {
          actorEmail: user.email,
          action: 'AUTHORITY_VAULT_LOGIN_SUCCESS',
          entity: 'AuthorityVault',
          entityId: profile.accreditationRef,
          ipAddress: clientIp,
          metadata: {
            sessionId,
            mfaVerified: true,
            institutionName: profile.institutionName,
            authorityType: profile.authorityType,
            windowType: windowMeta.windowType,
            irccRole: windowMeta.irccRole,
            badgeNumber: profile.badgeNumber,
            clearanceLevel: profile.clearanceLevel,
            userAgent: meta.userAgent || 'unknown'
          }
        }
      });

      return {
        token,
        scope: 'AUTHORITY_VAULT' as const,
        sessionId,
        expiresAt,
        role: user.role,
        email: user.email,
        name: user.fullName,
        authorityName: profile.institutionName,
        authorityType: profile.authorityType,
        authorityCountry: profile.country,
        authorityBadge: profile.badgeNumber,
        accreditationRef: profile.accreditationRef,
        clearanceLevel: profile.clearanceLevel,
        ...windowMeta,
        policy
      };
    }

    // 3. Banque Partenaire ou Candidat
    if (user.role === UserRole.BANK_AGENT && (!user.bank || user.bank.status !== BankStatus.ACTIVE)) {
      throw new ForbiddenError('Le compte organisation bancaire n’est pas actif.');
    }

    const candidateProfile = user.candidateProfile;

    await prisma.auditLog.create({
      data: {
        actorEmail: user.email,
        action: user.role === UserRole.CANDIDATE ? 'CANDIDATE_LOGIN' : 'USER_LOGIN',
        entity: user.role === UserRole.CANDIDATE ? 'CandidateProfile' : 'User',
        entityId: candidateProfile?.reference || user.id,
        ipAddress: clientIp,
        metadata: { role: user.role, bankId: user.bankId || undefined, mfaVerified: true }
      }
    });

    const token = signJwt({
      userId: user.id,
      email: user.email,
      role: user.role,
      bankId: user.bankId || undefined,
      candidateProfileId: candidateProfile?.id,
      candidateReference: candidateProfile?.reference
    });

    return {
      token,
      role: user.role,
      email: user.email,
      name: candidateProfile
        ? `${candidateProfile.firstName} ${candidateProfile.lastName}`.trim() || user.fullName
        : user.fullName,
      bankId: user.bankId,
      bankName: user.bank?.name,
      bankCode: user.bank?.code,
      bankStatus: user.bank?.status,
      swiftCode: user.bank?.swiftCode,
      country: user.bank?.country,
      hqAddress: user.bank?.hqAddress,
      licenseNumber: user.bank?.licenseNumber,
      authorityName: user.authorityName,
      authorityCountry: user.authorityCountry,
      authorityBadge: user.authorityBadge,
      candidateReference: candidateProfile?.reference,
      candidate: candidateProfile
        ? {
          id: candidateProfile.id,
          reference: candidateProfile.reference,
          email: user.email,
          firstName: candidateProfile.firstName,
          lastName: candidateProfile.lastName,
          dateOfBirth: candidateProfile.dateOfBirth.toISOString().split('T')[0],
          nationality: candidateProfile.nationality,
          residenceCountry: candidateProfile.residenceCountry,
          phone: candidateProfile.phone,
          passportNumber: candidateProfile.passportNumber,
          isEmailVerified: candidateProfile.isEmailVerified,
          currentStep: candidateProfile.currentStep
        }
        : undefined
    };
  }

  /**
   * Renvoie un nouveau code à 6 chiffres par e-mail (confirmation d'inscription ou MFA connexion)
   */
  async resendOtpChallenge(challengeId: string, meta: { ip?: string } = {}) {
    const next = await mfaService.reissueChallenge(challengeId, meta.ip);
    const user = await prisma.user.findUnique({ where: { id: next.userId } });
    const fullName = user?.fullName || next.email;

    const mailRes =
      next.purpose === 'MFA_LOGIN'
        ? await mailService.sendMfaLoginCode({
          email: next.email,
          fullName,
          entityLabel: next.entityLabel,
          code: next.code,
          ipAddress: meta.ip
        })
        : await mailService.sendEntityRegistrationConfirmationCode({
          email: next.email,
          fullName,
          entityLabel: next.entityLabel,
          institutionName: next.extra?.bankName || next.extra?.institutionName,
          reference: next.targetEntityId || next.challengeId,
          code: next.code
        });

    return {
      challengeId: next.challengeId,
      maskedEmail: next.maskedEmail,
      expiresInSeconds: next.expiresInSeconds,
      emailSent: mailRes.sent,
      message: mailRes.sent
        ? `Un nouveau code à 6 chiffres a été envoyé à ${next.maskedEmail}.`
        : 'Nouveau code généré. Vérifiez la configuration du serveur de messagerie.'
    };
  }
}

export const authService = new AuthService();
