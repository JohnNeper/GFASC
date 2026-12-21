import { Router } from 'express';
import multer from 'multer';
import { candidateController } from './candidate.controller.js';
import { authenticate, requireRole } from '../../common/middlewares/auth.middleware.js';
import { validateBody } from '../../common/middlewares/validate.middleware.js';
import { submitApplicationSchema, updateProfileSchema } from './candidate.schemas.js';
import { UserRole } from '@prisma/client';
import { ValidationError } from '../../common/errors/app-error.js';

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 10 * 1024 * 1024 // 10 Mo max
  },
  fileFilter: (_req, file, cb) => {
    const allowed = ['application/pdf', 'image/jpeg', 'image/png', 'image/webp'];
    if (!allowed.includes(file.mimetype)) {
      return cb(new ValidationError('Format non supporté. Formats acceptés : PDF, JPG, PNG, WEBP.'));
    }
    cb(null, true);
  }
});

export const candidateRouter = Router();

// Toutes les routes candidat nécessitent une authentification et le rôle CANDIDATE
candidateRouter.use(authenticate, requireRole(UserRole.CANDIDATE));

// Profil et Onboarding
candidateRouter.get('/me', candidateController.getProfile);
candidateRouter.patch('/me', validateBody(updateProfileSchema), candidateController.updateProfile);

// Téléversement de pièces justificatives (Passeport, photos)
candidateRouter.post('/documents', upload.single('file'), candidateController.uploadDocument);

// Soumission du Dossier CanVerify (Étape Données & Titulaire des fonds)
candidateRouter.post('/applications', validateBody(submitApplicationSchema), candidateController.submitApplication);
candidateRouter.get('/applications/current', candidateController.getCurrentApplication);
