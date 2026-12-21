import { Request, Response, NextFunction } from 'express';
import { authService } from './auth.service.js';
import { sendCreated, sendSuccess } from '../../common/utils/response.js';

export class AuthController {
  async register(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const result = await authService.registerCandidate(req.body, req.file);
      sendCreated(
        res,
        result,
        result.emailSent
          ? 'Inscription réussie. Le code de vérification a été expédié à votre adresse e-mail.'
          : 'Compte enregistré en base de données. Veuillez valider votre adresse e-mail.'
      );
    } catch (err) {
      next(err);
    }
  }

  async verifyEmail(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const result = await authService.verifyCandidateEmail(req.body);
      sendSuccess(res, result, 'Adresse e-mail vérifiée avec succès. Compte activé.');
    } catch (err) {
      next(err);
    }
  }

  async resendCode(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const result = await authService.resendVerificationCode(req.body.email);
      sendSuccess(res, result, result.message);
    } catch (err) {
      next(err);
    }
  }

  async registerBank(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const result = await authService.registerBank(req.body, req.file);
      sendCreated(
        res,
        result,
        'Demande d’agrément bancaire (KYB) enregistrée et transmise à l’Administration GFASC Inc. pour validation.'
      );
    } catch (err) {
      next(err);
    }
  }

  async registerAuthority(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const result = await authService.registerAuthority(req.body);
      sendCreated(
        res,
        result,
        'Demande d’accréditation diplomatique/gouvernementale enregistrée. Elle est en attente de validation et d’attribution de clé souveraine par GFASC Administration.'
      );
    } catch (err) {
      next(err);
    }
  }

  async loginAuthority(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const ip = (req.headers['x-forwarded-for'] as string)?.split(',')[0]?.trim() || req.ip || '127.0.0.1';
      const userAgent = req.get('user-agent') || 'unknown';
      const result = await authService.loginAuthority(req.body, { ip, userAgent });
      sendSuccess(res, result, 'Accès Souverain Autorité / Consulat authentifié (3FA).');
    } catch (err) {
      next(err);
    }
  }

  async login(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const result = await authService.loginCandidate(req.body);
      sendSuccess(res, result, 'Connexion réussie.');
    } catch (err) {
      next(err);
    }
  }

  async loginGeneral(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const ip = (req.headers['x-forwarded-for'] as string)?.split(',')[0]?.trim() || req.ip || '127.0.0.1';
      const userAgent = req.get('user-agent') || 'unknown';
      const result = await authService.loginGeneral(req.body, { ip, userAgent });
      sendSuccess(
        res,
        result,
        (result as any)?.mfaRequired
          ? 'Code de sécurité à 6 chiffres envoyé par e-mail. Confirmez pour finaliser la connexion.'
          : 'Connexion réussie.'
      );
    } catch (err) {
      next(err);
    }
  }

  async verifyMfa(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const ip = (req.headers['x-forwarded-for'] as string)?.split(',')[0]?.trim() || req.ip || '127.0.0.1';
      const userAgent = req.get('user-agent') || 'unknown';
      const result = await authService.verifyMfaLogin(req.body.challengeId, req.body.code, { ip, userAgent });
      sendSuccess(res, result, 'Authentification multi-facteurs confirmée. Session ouverte.');
    } catch (err) {
      next(err);
    }
  }

  async confirmRegistrationOtp(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const ip = (req.headers['x-forwarded-for'] as string)?.split(',')[0]?.trim() || req.ip || '127.0.0.1';
      const result = await authService.confirmRegistrationOtp(req.body.challengeId, req.body.code, { ip });
      sendSuccess(res, result, 'Adresse e-mail confirmée avec succès. Vous pouvez passer à l’étape suivante.');
    } catch (err) {
      next(err);
    }
  }

  async resendOtpChallenge(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const ip = (req.headers['x-forwarded-for'] as string)?.split(',')[0]?.trim() || req.ip || '127.0.0.1';
      const result = await authService.resendOtpChallenge(req.body.challengeId, { ip });
      sendSuccess(res, result, result.message);
    } catch (err) {
      next(err);
    }
  }

  async loginAdmin(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const ip = (req.headers['x-forwarded-for'] as string)?.split(',')[0]?.trim() || req.ip || '127.0.0.1';
      const userAgent = req.get('user-agent') || 'unknown';
      const result = await authService.loginAdmin(req.body, { ip, userAgent });
      sendSuccess(res, result, 'Accès Console Souveraine authentifié.');
    } catch (err) {
      next(err);
    }
  }

  async getMe(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      sendSuccess(res, { user: req.user });
    } catch (err) {
      next(err);
    }
  }
}

export const authController = new AuthController();
