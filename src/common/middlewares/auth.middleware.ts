import { Request, Response, NextFunction } from 'express';
import { verifyJwt, TokenPayload } from '../utils/jwt.js';
import { UnauthorizedError, ForbiddenError } from '../errors/app-error.js';
import { prisma } from '../../lib/prisma.js';
import { AuthorityStatus, UserRole } from '@prisma/client';

declare global {
  namespace Express {
    interface Request {
      user?: TokenPayload;
      authorityProfile?: any;
    }
  }
}

export function applyVaultSecurityHeaders(res: Response): void {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive');
  res.setHeader('X-Content-Type-Options', 'nosniff');
}

export function authenticate(req: Request, _res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return next(new UnauthorizedError('Jeton d’authentification manquant (Bearer token requis).'));
  }

  const token = authHeader.split(' ')[1];
  if (!token) {
    return next(new UnauthorizedError('Jeton d’authentification manquant.'));
  }

  try {
    const payload = verifyJwt(token);
    req.user = payload;
    next();
  } catch (_err) {
    next(new UnauthorizedError('Jeton d’authentification invalide ou expiré.'));
  }
}

export function optionalAuthenticate(req: Request, _res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const token = authHeader.split(' ')[1];
    if (token) {
      try {
        req.user = verifyJwt(token);
      } catch {
        req.user = undefined;
      }
    }
  }
  next();
}

export function requireRole(...roles: UserRole[]) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    if (!req.user) {
      return next(new UnauthorizedError('Authentification requise'));
    }

    if (!roles.includes(req.user.role)) {
      return next(new ForbiddenError(`Accès réservé aux rôles : ${roles.join(', ')}`));
    }

    if (
      (req.user.role === UserRole.GFASC_ADMIN || req.user.role === UserRole.GFASC_OFFICER) &&
      req.user.scope !== 'ADMIN_VAULT'
    ) {
      return next(
        new ForbiddenError(
          'Session administrateur non scellée. Veuillez vous authentifier via le portail Console Souveraine (/admin/login).',
          'ADMIN_VAULT_REQUIRED'
        )
      );
    }

    next();
  };
}

/**
 * Middleware Zero-Trust pour la Console d'Administration GFASC :
 * 1. Vérifie le JWT Bearer + portée explicite ADMIN_VAULT
 * 2. Revalide en direct l'existence et le rôle du compte dans PostgreSQL
 * 3. Applique des en-têtes stricts anti-cache & noindex
 */
export async function requireAdminVault(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    applyVaultSecurityHeaders(res);

    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return next(new UnauthorizedError('Accès protégé : authentification administrateur requise.', 'ADMIN_AUTH_REQUIRED'));
    }

    const token = authHeader.split(' ')[1];
    if (!token) {
      return next(new UnauthorizedError('Jeton administrateur manquant.', 'ADMIN_AUTH_REQUIRED'));
    }

    let payload: TokenPayload;
    try {
      payload = verifyJwt(token);
    } catch {
      return next(new UnauthorizedError('Session administrateur expirée ou signature invalide.', 'ADMIN_SESSION_EXPIRED'));
    }

    if (payload.role !== UserRole.GFASC_ADMIN && payload.role !== UserRole.GFASC_OFFICER) {
      return next(
        new ForbiddenError(
          'Accès refusé : privilèges d’administration GFASC requis.',
          'ADMIN_ROLE_REQUIRED'
        )
      );
    }

    if (payload.scope !== 'ADMIN_VAULT') {
      return next(
        new ForbiddenError(
          'Jeton de session insuffisant : veuillez vous connecter via /admin/login avec la clé d’accès sécurisée.',
          'ADMIN_VAULT_REQUIRED'
        )
      );
    }

    const liveAdmin = await prisma.user.findUnique({
      where: { id: payload.userId },
      select: { id: true, email: true, fullName: true, role: true }
    });

    if (
      !liveAdmin ||
      (liveAdmin.role !== UserRole.GFASC_ADMIN && liveAdmin.role !== UserRole.GFASC_OFFICER)
    ) {
      return next(
        new UnauthorizedError(
          'Compte administrateur introuvable ou privilèges révoqués en base PostgreSQL.',
          'SESSION_REVOKED'
        )
      );
    }

    req.user = {
      ...payload,
      userId: liveAdmin.id,
      email: liveAdmin.email,
      role: liveAdmin.role
    };
    next();
  } catch (err) {
    next(err);
  }
}

/**
 * Middleware Zero-Trust pour le Portail Autorités Administratives, Consulats & Gouvernements :
 * 1. Vérifie le JWT Bearer + portée explicite AUTHORITY_VAULT (obtenue uniquement via /auth/authority/login 3FA)
 * 2. Revalide en direct PostgreSQL le compte User + AuthorityProfile.status === ACTIVE
 * 3. Attache req.authorityProfile (incluant la Politique de Souveraineté des Données)
 * 4. Applique les en-têtes stricts anti-cache & noindex
 */
export async function requireAuthorityVault(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    applyVaultSecurityHeaders(res);

    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return next(
        new UnauthorizedError(
          'Accès souverain protégé : authentification consulaire / gouvernementale requise.',
          'AUTHORITY_AUTH_REQUIRED'
        )
      );
    }

    const token = authHeader.split(' ')[1];
    if (!token) {
      return next(new UnauthorizedError('Jeton d’autorité manquant.', 'AUTHORITY_AUTH_REQUIRED'));
    }

    let payload: TokenPayload;
    try {
      payload = verifyJwt(token);
    } catch {
      return next(
        new UnauthorizedError(
          'Session diplomatique expirée ou signature invalide. Veuillez vous reconnecter.',
          'AUTHORITY_SESSION_EXPIRED'
        )
      );
    }

    if (payload.role !== UserRole.PUBLIC_AUTHORITY) {
      return next(
        new ForbiddenError(
          'Accès strictement réservé aux autorités administratives, consulats et services gouvernementaux.',
          'AUTHORITY_ROLE_REQUIRED'
        )
      );
    }

    if (payload.scope !== 'AUTHORITY_VAULT') {
      return next(
        new ForbiddenError(
          'Session non scellée : authentification 3 facteurs (Badge + Clé d’habilitation) requise sur /authority/login.',
          'AUTHORITY_VAULT_REQUIRED'
        )
      );
    }

    const liveUser = await prisma.user.findUnique({
      where: { id: payload.userId },
      include: { authorityProfile: true }
    });

    if (!liveUser || liveUser.role !== UserRole.PUBLIC_AUTHORITY || !liveUser.authorityProfile) {
      return next(
        new UnauthorizedError(
          'Profil d’autorité introuvable ou révoqué en base PostgreSQL.',
          'AUTHORITY_REVOKED'
        )
      );
    }

    if (liveUser.authorityProfile.status !== AuthorityStatus.ACTIVE) {
      return next(
        new ForbiddenError(
          `Accréditation ${liveUser.authorityProfile.institutionName} non active (statut : ${liveUser.authorityProfile.status}).`,
          `AUTHORITY_${liveUser.authorityProfile.status}`
        )
      );
    }

    req.user = {
      ...payload,
      userId: liveUser.id,
      email: liveUser.email,
      role: liveUser.role,
      authorityProfileId: liveUser.authorityProfile.id,
      authorityBadge: liveUser.authorityProfile.badgeNumber
    };
    req.authorityProfile = liveUser.authorityProfile;
    next();
  } catch (err) {
    next(err);
  }
}
