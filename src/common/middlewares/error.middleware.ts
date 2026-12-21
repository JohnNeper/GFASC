import { Request, Response, NextFunction } from 'express';
import multer from 'multer';
import { AppError } from '../errors/app-error.js';
import { config } from '../../config/env.js';
import { logger } from '../observability/logger.js';

export function errorHandler(
  err: Error & { code?: string; status?: number; type?: string; meta?: unknown },
  req: Request,
  res: Response,
  _next: NextFunction
): void {
  const requestId = req.requestId;
  const actor = req.user?.email || 'anonymous';

  if (err instanceof AppError) {
    const level = err.statusCode >= 500 ? 'error' : 'warn';
    logger[level]('ERROR', `${err.code || 'APP_ERROR'} (${err.statusCode}) on ${req.method} ${req.originalUrl}: ${err.message}`, {
      requestId,
      method: req.method,
      path: req.originalUrl,
      statusCode: err.statusCode,
      code: err.code,
      actor,
      ...(err.details ? { details: err.details } : {})
    });

    res.status(err.statusCode).json({
      success: false,
      ...(err.code ? { code: err.code } : {}),
      message: err.message,
      ...(requestId ? { requestId } : {}),
      ...(err.details ? { details: err.details } : {})
    });
    return;
  }

  // Corps JSON mal formé envoyé par le client
  if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
    logger.warn('ERROR', `Malformed JSON body on ${req.method} ${req.originalUrl}`, {
      requestId,
      method: req.method,
      path: req.originalUrl,
      statusCode: 400,
      actor
    });

    res.status(400).json({
      success: false,
      code: 'INVALID_JSON',
      message: 'Corps JSON mal formé dans la requête.',
      ...(requestId ? { requestId } : {})
    });
    return;
  }

  // Erreurs Multer d'upload (taille dépassée, champ inattendu)
  if (err instanceof multer.MulterError) {
    const isTooLarge = err.code === 'LIMIT_FILE_SIZE';
    const statusCode = isTooLarge ? 413 : 400;
    const code = isTooLarge ? 'FILE_TOO_LARGE' : 'UPLOAD_ERROR';
    const message = isTooLarge
      ? 'Fichier trop volumineux pour la limite autorisée sur cette route.'
      : `Erreur lors du téléversement du fichier (${err.message}).`;

    logger.warn('ERROR', `${code} (${statusCode}) on ${req.method} ${req.originalUrl}: ${err.message}`, {
      requestId,
      method: req.method,
      path: req.originalUrl,
      statusCode,
      code,
      actor
    });

    res.status(statusCode).json({
      success: false,
      code,
      message,
      ...(requestId ? { requestId } : {})
    });
    return;
  }

  // Erreurs Prisma connues (contrainte unique, introuvable, base injoignable)
  if (err.code === 'P2002') {
    logger.warn('DB', `Prisma P2002 unique constraint conflict on ${req.method} ${req.originalUrl}`, {
      requestId,
      method: req.method,
      path: req.originalUrl,
      meta: err.meta
    });
    res.status(409).json({
      success: false,
      code: 'UNIQUE_CONFLICT',
      message: 'Un enregistrement possédant ces valeurs uniques existe déjà.',
      ...(requestId ? { requestId } : {})
    });
    return;
  }

  if (err.code === 'P2025') {
    logger.warn('DB', `Prisma P2025 record not found on ${req.method} ${req.originalUrl}`, {
      requestId,
      method: req.method,
      path: req.originalUrl
    });
    res.status(404).json({
      success: false,
      code: 'RECORD_NOT_FOUND',
      message: 'Enregistrement introuvable en base de données.',
      ...(requestId ? { requestId } : {})
    });
    return;
  }

  if (err.code === 'P1001' || err.code === 'P1002') {
    logger.error('DB', `PostgreSQL unreachable (${err.code}) on ${req.method} ${req.originalUrl}`, {
      requestId,
      method: req.method,
      path: req.originalUrl,
      error: err.message
    });
    res.status(503).json({
      success: false,
      code: 'DATABASE_UNAVAILABLE',
      message: 'La base de données PostgreSQL est temporairement indisponible.',
      ...(requestId ? { requestId } : {})
    });
    return;
  }

  logger.error('SERVER', `Unhandled exception on ${req.method} ${req.originalUrl}: ${err.message}`, {
    requestId,
    method: req.method,
    path: req.originalUrl,
    actor,
    stack: err.stack
  });

  res.status(500).json({
    success: false,
    code: 'INTERNAL_ERROR',
    message: 'Une erreur interne est survenue sur le serveur GFASS',
    ...(requestId ? { requestId } : {}),
    ...(config.nodeEnv === 'development' ? { stack: err.stack, error: err.message } : {})
  });
}
