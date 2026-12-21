import fs from 'fs';
import path from 'path';
import { prisma } from '../../lib/prisma.js';
import { config } from '../../config/env.js';
import { SubmitApplicationInput, UpdateProfileInput } from './candidate.schemas.js';
import { NotFoundError, BadRequestError } from '../../common/errors/app-error.js';
import { generateApplicationReference, computeSha256Checksum } from '../../common/utils/reference.js';
import { ApplicationStatus, ApplicationHolder, CandidateDocumentType } from '@prisma/client';

export class CandidateService {
  /**
   * Récupère le profil complet du candidat connecté depuis PostgreSQL
   */
  async getProfile(candidateProfileId: string) {
    const profile = await prisma.candidateProfile.findFirst({
      where: {
        OR: [{ id: candidateProfileId }, { reference: candidateProfileId }]
      },
      include: {
        user: {
          select: {
            id: true,
            email: true,
            fullName: true,
            role: true,
            createdAt: true
          }
        },
        documents: {
          orderBy: { uploadedAt: 'desc' }
        },
        applications: {
          orderBy: { createdAt: 'desc' },
          take: 1
        }
      }
    });

    if (!profile) {
      throw new NotFoundError('Profil candidat introuvable en base de données');
    }

    const currentApplication = profile.applications[0] || null;

    return {
      candidate: {
        id: profile.id,
        reference: profile.reference,
        email: profile.user.email,
        firstName: profile.firstName,
        lastName: profile.lastName,
        dateOfBirth: profile.dateOfBirth.toISOString().split('T')[0],
        nationality: profile.nationality,
        residenceCountry: profile.residenceCountry,
        passportNumber: profile.passportNumber,
        phone: profile.phone,
        avatarUrl: profile.avatarUrl,
        isEmailVerified: profile.isEmailVerified,
        currentStep: profile.currentStep
      },
      documents: profile.documents,
      currentApplication
    };
  }

  /**
   * Met à jour les informations personnelles du profil candidat dans PostgreSQL
   */
  async updateProfile(candidateProfileId: string, data: UpdateProfileInput) {
    const found = await prisma.candidateProfile.findFirst({
      where: {
        OR: [{ id: candidateProfileId }, { reference: candidateProfileId }]
      },
      include: { user: true }
    });
    if (!found) throw new NotFoundError('Profil candidat introuvable en base de données');

    const residence = data.residenceCountry || data.residence;
    const updated = await prisma.candidateProfile.update({
      where: { id: found.id },
      data: {
        ...(data.firstName ? { firstName: data.firstName } : {}),
        ...(data.lastName ? { lastName: data.lastName } : {}),
        ...(data.dateOfBirth ? { dateOfBirth: new Date(data.dateOfBirth) } : {}),
        ...(data.nationality ? { nationality: data.nationality } : {}),
        ...(residence ? { residenceCountry: residence } : {}),
        ...(data.phone ? { phone: data.phone } : {}),
        ...(data.avatarUrl ? { avatarUrl: data.avatarUrl } : {})
      }
    });

    if (data.firstName || data.lastName) {
      const newFullName = `${data.firstName || found.firstName} ${data.lastName || found.lastName}`;
      await prisma.user.update({
        where: { id: found.userId },
        data: { fullName: newFullName }
      });
    }

    return updated;
  }

  /**
   * Téléversement physique sur disque et indexation sécurisée en base PostgreSQL
   */
  async uploadDocument(
    candidateProfileId: string,
    file: Express.Multer.File,
    type: CandidateDocumentType = CandidateDocumentType.PASSPORT_SCAN
  ) {
    if (!file?.buffer) {
      throw new BadRequestError('Fichier physique requis.');
    }

    const checksum = computeSha256Checksum(file.buffer);

    const profile = await prisma.candidateProfile.findFirst({
      where: { OR: [{ id: candidateProfileId }, { reference: candidateProfileId }] }
    });

    if (!profile) {
      throw new NotFoundError('Profil candidat introuvable en base de données');
    }

    const safeFileName = file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_');
    const storageKey = `candidates/${profile.reference}/${Date.now()}_${safeFileName}`;
    const fullDiskPath = path.resolve(config.uploadDir, storageKey);

    await fs.promises.mkdir(path.dirname(fullDiskPath), { recursive: true });
    await fs.promises.writeFile(fullDiskPath, file.buffer);

    const fileUrl = `/uploads/${storageKey}`;

    const metadata = {
      documentCategory: type,
      verifiedHolder: `${profile.firstName} ${profile.lastName}`,
      mimeType: file.mimetype,
      checksumPrefix: checksum.slice(0, 12)
    };

    const document = await prisma.candidateDocument.create({
      data: {
        candidateId: profile.id,
        type,
        fileName: file.originalname,
        fileSize: file.size,
        mimeType: file.mimetype,
        storageKey,
        fileUrl,
        checksumSha256: checksum,
        ocrData: metadata,
        isVerified: true
      }
    });

    return document;
  }

  /**
   * Soumission officielle du Dossier de demande dans PostgreSQL
   */
  async submitApplication(candidateProfileId: string, data: SubmitApplicationInput) {
    const profile = await prisma.candidateProfile.findFirst({
      where: {
        OR: [{ id: candidateProfileId }, { reference: candidateProfileId }]
      },
      include: { documents: true }
    });

    if (!profile) {
      throw new NotFoundError('Profil candidat introuvable en base de données');
    }

    const reference = generateApplicationReference();
    const applicantDob = new Date(data.applicant.dateOfBirth);

    const application = await prisma.$transaction(async (tx) => {
      const app = await tx.candidateApplication.create({
        data: {
          reference,
          candidateId: profile.id,
          holder: data.holder as ApplicationHolder,
          applicationType: data.applicationType,
          school: data.school,
          applicantLastName: data.applicant.lastName,
          applicantFirstName: data.applicant.firstName,
          applicantDateOfBirth: applicantDob,
          applicantPassportNumber: data.applicant.passportNumber,
          applicantPhotoUrl: data.applicant.photo,
          sponsorLastName: data.sponsor?.lastName,
          sponsorFirstName: data.sponsor?.firstName,
          sponsorRelation: data.sponsor?.relation,
          sponsorEmail: data.sponsor?.email,
          sponsorAddress: data.sponsor?.address,
          sponsorPhotoUrl: data.sponsor?.photo,
          bankId: data.bankId,
          bankName: data.bankName,
          accountNumber: data.accountNumber,
          fundSource: data.fundSource,
          status: ApplicationStatus.MANDATE_PENDING,
          submittedAt: new Date()
        }
      });

      await tx.candidateDocument.updateMany({
        where: { candidateId: profile.id, applicationId: null },
        data: { applicationId: app.id }
      });

      await tx.candidateProfile.update({
        where: { id: profile.id },
        data: { currentStep: 2 }
      });

      return app;
    });

    const fullApp = await prisma.candidateApplication.findUnique({
      where: { id: application.id },
      include: { documents: true }
    });

    return {
      application: fullApp,
      nextStep: {
        stepNumber: 3,
        action: 'SIGN_MANDATE',
        description: 'Veuillez procéder à la signature électronique du Mandat de vérification bancaire'
      }
    };
  }

  /**
   * Récupère la dernière demande du candidat depuis PostgreSQL
   */
  async getCurrentApplication(candidateProfileId: string) {
    const profile = await prisma.candidateProfile.findFirst({
      where: { OR: [{ id: candidateProfileId }, { reference: candidateProfileId }] }
    });
    const targetId = profile?.id || candidateProfileId;

    const app = await prisma.candidateApplication.findFirst({
      where: { candidateId: targetId },
      orderBy: { createdAt: 'desc' },
      include: { documents: true }
    });
    return app;
  }
}

export const candidateService = new CandidateService();
