import jwt from 'jsonwebtoken';
import { config } from '../../config/env.js';
import { UserRole } from '@prisma/client';

export interface TokenPayload {
  userId: string;
  email: string;
  role: UserRole;
  bankId?: string;
  authorityProfileId?: string;
  authorityBadge?: string;
  candidateProfileId?: string;
  candidateReference?: string;
  scope?: 'ADMIN_VAULT' | 'AUTHORITY_VAULT' | 'STANDARD';
  sessionId?: string;
}

export function signJwt(
  payload: TokenPayload,
  expiresIn: jwt.SignOptions['expiresIn'] = config.jwtExpiresIn as jwt.SignOptions['expiresIn']
): string {
  return jwt.sign(payload, config.jwtSecret, { expiresIn });
}

export function verifyJwt(token: string): TokenPayload {
  return jwt.verify(token, config.jwtSecret) as TokenPayload;
}

export function getTokenExpiryIso(token: string): string {
  const decoded = jwt.decode(token) as { exp?: number } | null;
  if (decoded?.exp) {
    return new Date(decoded.exp * 1000).toISOString();
  }
  return new Date(Date.now() + 2 * 60 * 60 * 1000).toISOString();
}
