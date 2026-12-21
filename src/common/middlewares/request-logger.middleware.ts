import crypto from 'crypto';
import { Request, Response, NextFunction } from 'express';
import { config } from '../../config/env.js';
import { logger, metricsCollector } from '../observability/logger.js';

declare global {
  namespace Express {
    interface Request {
      requestId?: string;
    }
  }
}

const VALID_REQUEST_ID = /^[A-Za-z0-9._-]{1,64}$/;

export function requestLoggerMiddleware(req: Request, res: Response, next: NextFunction): void {
  const incomingId = req.headers['x-request-id'];
  const requestId =
    typeof incomingId === 'string' && VALID_REQUEST_ID.test(incomingId.trim())
      ? incomingId.trim()
      : crypto.randomUUID();

  req.requestId = requestId;
  res.setHeader('X-Request-ID', requestId);

  const startNs = process.hrtime.bigint();

  // Attacher X-Response-Time juste avant l'envoi des en-têtes
  const originalEnd = res.end.bind(res) as (...args: any[]) => Response;
  res.end = ((...args: any[]): Response => {
    const durationMs = Number(process.hrtime.bigint() - startNs) / 1e6;
    if (!res.headersSent) {
      res.setHeader('X-Response-Time', `${durationMs.toFixed(2)}ms`);
    }
    return originalEnd(...args);
  }) as typeof res.end;

  res.on('finish', () => {
    const durationMs = Number(process.hrtime.bigint() - startNs) / 1e6;
    const ip = (req.headers['x-forwarded-for'] as string)?.split(',')[0]?.trim() || req.ip || 'unknown';
    const actor = req.user?.email || 'anonymous';
    const role = req.user?.role || 'PUBLIC';
    const routePattern = req.route?.path ? `${req.baseUrl}${String(req.route.path)}` : req.baseUrl || req.path;
    const routeKey = `${req.method} ${routePattern}`.replace(/\/+/g, '/');

    metricsCollector.recordHttpRequest(routeKey, res.statusCode, durationMs, config.slowRequestMs);

    const status = res.statusCode;
    const summary = `${req.method} ${req.originalUrl} -> ${status} (${durationMs.toFixed(1)}ms) | req=${requestId} | user=${actor} | ip=${ip}`;
    const meta: Record<string, unknown> = {
      requestId,
      method: req.method,
      path: req.originalUrl,
      statusCode: status,
      durationMs: Number(durationMs.toFixed(2)),
      actor,
      role,
      ip
    };

    if (process.env.LOG_LEVEL === 'debug' || config.logLevel === 'debug') {
      if (Object.keys(req.query || {}).length > 0) {
        meta.query = req.query;
      }
      if (req.body && typeof req.body === 'object' && Object.keys(req.body).length > 0) {
        meta.body = req.body;
      }
    }

    if (status >= 500) {
      logger.error('HTTP', summary, meta);
    } else if (status >= 400 || durationMs >= config.slowRequestMs) {
      logger.warn('HTTP', summary, meta);
    } else {
      logger.info('HTTP', summary, meta);
    }
  });

  next();
}
