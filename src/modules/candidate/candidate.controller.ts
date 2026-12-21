import { Request, Response, NextFunction } from 'express';
import { prisma } from '../../lib/prisma.js';
import { candidateService } from './candidate.service.js';
import { sendSuccess, sendCreated } from '../../common/utils/response.js';
import { ValidationError, UnauthorizedError } from '../../common/errors/app-error.js';
import { CandidateDocumentType } from '@prisma/client';

async function resolveProfileId(req: Request): Promise<string> {
  if (req.user?.candidateProfileId) return req.user.candidateProfileId;
  if (req.user?.userId) {
    const profile = await prisma.candidateProfile.findUnique({
      where: { userId: req.user.userId }
    });
    if (profile) return profile.id;
  }
  return 'candidate-demo';
}

export class CandidateController {
  getProfile = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const profileId = await resolveProfileId(req);
      const data = await candidateService.getProfile(profileId);
      sendSuccess(res, data, 'Profil candidat récupéré avec succès');
    } catch (err) {
      next(err);
    }
  };

  updateProfile = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const profileId = await resolveProfileId(req);
      const updated = await candidateService.updateProfile(profileId, req.body);
      sendSuccess(res, updated, 'Profil mis à jour');
    } catch (err) {
      next(err);
    }
  };

  uploadDocument = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const profileId = await resolveProfileId(req);

      if (!req.file) {
        throw new ValidationError('Fichier manquant (champ "file" requis)');
      }

      const rawType = (req.body.type || req.query.type || 'PASSPORT_SCAN') as string;
      const type = (Object.values(CandidateDocumentType).includes(rawType as CandidateDocumentType)
        ? rawType
        : CandidateDocumentType.PASSPORT_SCAN) as CandidateDocumentType;

      const document = await candidateService.uploadDocument(profileId, req.file, type);
      sendCreated(res, document, 'Document téléversé et vérifié avec succès');
    } catch (err) {
      next(err);
    }
  };

  submitApplication = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const profileId = await resolveProfileId(req);
      const result = await candidateService.submitApplication(profileId, req.body);
      sendCreated(res, result, 'Dossier soumis avec succès. Référence de demande générée.');
    } catch (err) {
      next(err);
    }
  };

  getCurrentApplication = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const profileId = await resolveProfileId(req);
      const app = await candidateService.getCurrentApplication(profileId);
      sendSuccess(res, app, 'Dossier en cours');
    } catch (err) {
      next(err);
    }
  };
}

export const candidateController = new CandidateController();
