import { Router, Request, Response, NextFunction } from 'express';
import multer from 'multer';
import { authController } from './auth.controller.js';
import { validateBody } from '../../common/middlewares/validate.middleware.js';
import { authenticate } from '../../common/middlewares/auth.middleware.js';
import { ValidationError } from '../../common/errors/app-error.js';
import {
  registerCandidateSchema,
  loginSchema,
  adminLoginSchema,
  verifyEmailSchema,
  resendCodeSchema,
  registerBankSchema,
  registerAuthoritySchema,
  authorityLoginSchema,
  verifyOtpChallengeSchema,
  resendOtpChallengeSchema
} from './auth.schemas.js';

const bankLicenseUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 15 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const allowed = ['application/pdf', 'image/jpeg', 'image/png', 'image/webp'];
    if (!allowed.includes(file.mimetype)) {
      return cb(new ValidationError('Format non supporté pour la licence bancaire (PDF, JPG, PNG, WEBP).'));
    }
    cb(null, true);
  }
});

const candidateFacePhotoUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const allowed = ['image/jpeg', 'image/png', 'image/webp'];
    if (!allowed.includes(file.mimetype)) {
      return cb(
        new ValidationError('Format photo candidat non supporté. Formats acceptés : JPG, PNG, WEBP.')
      );
    }
    cb(null, true);
  }
});

function optionalCandidatePhotoMiddleware(req: Request, res: Response, next: NextFunction) {
  if (req.is('multipart/form-data')) {
    return candidateFacePhotoUpload.single('facePhoto')(req, res, next);
  }
  return next();
}

export const authRouter = Router();

// Routes spécifiques candidat (accepte JSON ou multipart/form-data avec capture photo caméra facePhoto)
authRouter.post(
  '/candidate/register',
  optionalCandidatePhotoMiddleware,
  validateBody(registerCandidateSchema),
  authController.register
);
authRouter.post('/candidate/verify-email', validateBody(verifyEmailSchema), authController.verifyEmail);
authRouter.post('/candidate/resend-code', validateBody(resendCodeSchema), authController.resendCode);
authRouter.post('/candidate/login', validateBody(loginSchema), authController.login);

// Routes institutions bancaires (upload réel du justificatif d'agrément KYB)
authRouter.post(
  '/bank/register',
  bankLicenseUpload.single('licenseFile'),
  validateBody(registerBankSchema),
  authController.registerBank
);
authRouter.post('/bank/login', validateBody(loginSchema), authController.loginGeneral);

// Routes autorités consulaires et services gouvernementaux (3FA Souverain)
authRouter.post('/authority/register', validateBody(registerAuthoritySchema), authController.registerAuthority);
authRouter.post('/authority/login', validateBody(authorityLoginSchema), authController.loginAuthority);

// Route haute sécurité Console Administration GFASC (3 facteurs + anti-brute-force)
authRouter.post('/admin/login', validateBody(adminLoginSchema), authController.loginAdmin);

// Routes universelles
authRouter.post('/login', validateBody(loginSchema), authController.loginGeneral);
authRouter.post(
  '/register',
  optionalCandidatePhotoMiddleware,
  validateBody(registerCandidateSchema),
  authController.register
);
authRouter.post('/verify-email', validateBody(verifyEmailSchema), authController.verifyEmail);
authRouter.post('/resend-code', validateBody(resendCodeSchema), authController.resendCode);

// Routes universelles MFA (Connexion) & Confirmation d'inscription par code e-mail (toutes entités)
authRouter.post('/mfa/verify', validateBody(verifyOtpChallengeSchema), authController.verifyMfa);
authRouter.post('/otp/verify-registration', validateBody(verifyOtpChallengeSchema), authController.confirmRegistrationOtp);
authRouter.post('/otp/resend', validateBody(resendOtpChallengeSchema), authController.resendOtpChallenge);

authRouter.get('/me', authenticate, authController.getMe);
