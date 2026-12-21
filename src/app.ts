import express, { Express, Request, Response, NextFunction } from 'express';
import cors from 'cors';
import helmet from 'helmet';
import fs from 'fs';
import path from 'path';
import { config } from './config/env.js';
import { prisma } from './lib/prisma.js';
import { sanitizePayload } from './common/utils/sanitize.js';
import { logger } from './common/observability/logger.js';
import { requestLoggerMiddleware } from './common/middlewares/request-logger.middleware.js';
import { authRouter } from './modules/auth/auth.routes.js';
import { candidateRouter } from './modules/candidate/candidate.routes.js';
import { institutionRouter, partnerRouter } from './modules/institution/institution.routes.js';
import { bankRouter } from './modules/institution/bank.routes.js';
import { verificationRouter, rvdRouter, publicRouter } from './modules/verification/verification.routes.js';
import {
  portalRouter,
  mandateRouter,
  paymentRouter,
  documentRouter,
  notificationRouter,
  billingRouter,
  reportingRouter,
  applicationRouter
} from './modules/portal/portal.routes.js';
import {
  bankRecoveryRouter,
  gfascRecoveryRouter,
  gfascInvestigationRouter,
  unifiedRecoveryRouter
} from './modules/recovery/recovery.routes.js';
import { adminRouter } from './modules/admin/admin.routes.js';
import { authorityRouter } from './modules/authority/authority.routes.js';
import { adminMailRouter, messagingRouter } from './modules/mail/mail.routes.js';
import { errorHandler } from './common/middlewares/error.middleware.js';

// ---------------------------------------------------------------------------
// Cybersécurité GFASC Inc. : Rate Limiting & Assainissement des requêtes
// ---------------------------------------------------------------------------
const rateLimitStore = new Map<string, { count: number; resetAt: number }>();

export function resetRateLimitStore(): void {
  rateLimitStore.clear();
}

function createRateLimiter(maxRequests: number, windowMs: number) {
  return (req: Request, res: Response, next: NextFunction) => {
    const ip = (req.headers['x-forwarded-for'] as string)?.split(',')[0]?.trim() || req.ip || 'unknown';
    const key = `${req.baseUrl}:${ip}`;
    const now = Date.now();
    const record = rateLimitStore.get(key);

    if (!record || now > record.resetAt) {
      rateLimitStore.set(key, { count: 1, resetAt: now + windowMs });
      res.setHeader('X-RateLimit-Limit', String(maxRequests));
      res.setHeader('X-RateLimit-Remaining', String(maxRequests - 1));
      return next();
    }

    record.count += 1;
    const remaining = Math.max(0, maxRequests - record.count);
    res.setHeader('X-RateLimit-Limit', String(maxRequests));
    res.setHeader('X-RateLimit-Remaining', String(remaining));

    if (record.count > maxRequests) {
      logger.warn('SECURITY', `Rate limit exceeded on ${req.baseUrl || req.originalUrl}`, {
        requestId: req.requestId,
        ip,
        baseUrl: req.baseUrl,
        count: record.count,
        limit: maxRequests
      });

      res.status(429).json({
        success: false,
        code: 'TOO_MANY_REQUESTS',
        message: 'Trop de requêtes détectées depuis cette adresse. Veuillez patienter avant de réessayer.',
        ...(req.requestId ? { requestId: req.requestId } : {})
      });
      return;
    }

    next();
  };
}

async function checkReadinessDependencies() {
  const dbStart = process.hrtime.bigint();
  let dbOk = false;
  try {
    await prisma.$queryRaw`SELECT 1`;
    dbOk = true;
  } catch {
    dbOk = false;
  }
  const dbLatencyMs = Number((Number(process.hrtime.bigint() - dbStart) / 1e6).toFixed(2));

  let storageWritable = false;
  try {
    const uploadRoot = path.resolve(config.uploadDir);
    await fs.promises.mkdir(uploadRoot, { recursive: true });
    await fs.promises.access(uploadRoot, fs.constants.W_OK);
    storageWritable = true;
  } catch {
    storageWritable = false;
  }

  let smtpConfigured = Boolean(config.smtp.host && config.smtp.username && config.smtp.password);
  if (dbOk && !smtpConfigured) {
    const dbMail = await prisma.mailServerConfig
      .findUnique({ where: { id: 'default' }, select: { isActive: true, host: true } })
      .catch(() => null);
    smtpConfigured = Boolean(dbMail?.isActive && dbMail?.host);
  }

  return { dbOk, dbLatencyMs, storageWritable, smtpConfigured };
}

export function createApp(): Express {
  const app = express();

  app.disable('x-powered-by');

  app.use(
    helmet({
      crossOriginResourcePolicy: false,
      frameguard: { action: 'deny' },
      noSniff: true,
      referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
      hsts: {
        maxAge: 31536000,
        includeSubDomains: true,
        preload: true
      }
    })
  );

  app.use((req: Request, res: Response, next: NextFunction) => {
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
    res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
    if (req.path.startsWith('/api/v1/auth') || req.path.startsWith('/api/v1/admin')) {
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
      res.setHeader('Pragma', 'no-cache');
    }
    if (req.path.startsWith('/api/v1/auth/admin') || req.path.startsWith('/api/v1/admin')) {
      res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive');
    }
    next();
  });

  // Journalisation structurée & X-Request-ID / X-Response-Time sur TOUTES les requêtes
  app.use(requestLoggerMiddleware);

  app.use(
    cors({
      origin: true,
      credentials: true,
      methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Content-Type', 'Authorization', 'X-Request-ID', 'Idempotency-Key']
    })
  );
  app.use(
    express.json({
      limit: '25mb',
      verify: (req, _res, buf) => {
        if (req.url && req.url.includes('/payments/stripe/webhook')) {
          (req as any).rawBody = buf;
        }
      }
    })
  );
  app.use(express.urlencoded({ extended: true, limit: '25mb' }));

  app.use((req: Request, _res: Response, next: NextFunction) => {
    if (req.body && typeof req.body === 'object') {
      req.body = sanitizePayload(req.body);
    }
    next();
  });

  // Dossier statique pour les fichiers uploadés — autoriser l'affichage iframe/img cross-origin (5173 <-> 4000)
  const frameAncestors = Array.from(
    new Set(["'self'", 'http://localhost:5173', 'http://localhost:3000', config.corsOrigin, config.frontendUrl])
  ).join(' ');

  app.use(
    '/uploads',
    (_req: Request, res: Response, next: NextFunction) => {
      res.removeHeader('X-Frame-Options');
      res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
      res.setHeader('Content-Security-Policy', `frame-ancestors ${frameAncestors}`);
      next();
    },
    express.static(path.resolve(config.uploadDir))
  );

  // Liveness probe instantané (sans dépendance)
  app.get('/health/live', (req: Request, res: Response) => {
    res.json({
      status: 'UP',
      service: 'GFASS-Backend-Platform',
      uptimeSeconds: Math.floor(process.uptime()),
      timestamp: new Date().toISOString(),
      requestId: req.requestId
    });
  });

  // Readiness probe (PostgreSQL + Stockage)
  app.get('/health/ready', async (req: Request, res: Response) => {
    const deps = await checkReadinessDependencies();
    const ready = deps.dbOk && deps.storageWritable;
    res.status(ready ? 200 : 503).json({
      status: ready ? 'READY' : 'NOT_READY',
      service: 'GFASS-Backend-Platform',
      timestamp: new Date().toISOString(),
      dependencies: {
        postgresql: { status: deps.dbOk ? 'CONNECTED' : 'DISCONNECTED', latencyMs: deps.dbLatencyMs },
        storage: { writable: deps.storageWritable },
        smtp: { configured: deps.smtpConfigured }
      },
      requestId: req.requestId
    });
  });

  // Health check enrichi rétro-compatible
  app.get('/health', async (req: Request, res: Response) => {
    const deps = await checkReadinessDependencies();
    const mem = process.memoryUsage();
    res.json({
      status: deps.dbOk ? 'UP' : 'DEGRADED',
      service: 'GFASS-Backend-Platform',
      timestamp: new Date().toISOString(),
      version: '1.0.0',
      env: config.nodeEnv,
      database: 'PostgreSQL 17',
      dbStatus: deps.dbOk ? 'CONNECTED' : 'DISCONNECTED',
      dbLatencyMs: deps.dbLatencyMs,
      storageWritable: deps.storageWritable,
      smtpConfigured: deps.smtpConfigured,
      uptimeSeconds: Math.floor(process.uptime()),
      memoryMb: {
        rss: Number((mem.rss / 1024 / 1024).toFixed(2)),
        heapUsed: Number((mem.heapUsed / 1024 / 1024).toFixed(2))
      },
      requestId: req.requestId
    });
  });

  // Catalogue API
  app.get('/', (_req: Request, res: Response) => {
    res.json({
      name: 'GFASS Unified Backend API',
      version: '1.0.0',
      modules: {
        auth: '/api/v1/auth',
        candidateCanVerify: '/api/v1/candidates',
        applications: '/api/v1/applications',
        portal: '/api/v1/portal',
        bankInstitutions: '/api/v1/institutions',
        bankOrganization: '/api/v1/bank',
        partners: '/api/v1/partners',
        verifications: '/api/v1/verifications',
        rvd: '/api/v1/rvd',
        publicVerification: '/api/v1/public',
        authorityVault: '/api/v1/authority',
        admin: '/api/v1/admin',
        adminObservability: '/api/v1/admin/observability',
        adminMail: '/api/v1/admin/mail',
        messaging: '/api/v1/mail',
        bankRecovery: '/api/v1/bank/recovery',
        gfascRecovery: '/api/v1/gfasc/recovery',
        gfascInvestigations: '/api/v1/gfasc/investigations',
        recovery: '/api/v1/recovery',
        healthLive: '/health/live',
        healthReady: '/health/ready'
      }
    });
  });

  // 1. Authentification (limiteurs dédiés stricts pour les passerelles Admin 3FA et Autorité Souveraine 3FA)
  app.use('/api/v1/auth/admin', createRateLimiter(20, 15 * 60 * 1000));
  app.use('/api/v1/auth/authority', createRateLimiter(20, 15 * 60 * 1000));
  app.use('/api/v1/auth', createRateLimiter(80, 15 * 60 * 1000), authRouter);

  // 2. Domaine Candidat & Demandes
  app.use('/api/v1/candidates', candidateRouter);
  app.use('/api/v1/applications', applicationRouter);

  // 3. Institutions bancaires & Portail Organisation Banque
  app.use('/api/v1/institutions', institutionRouter);
  app.use('/api/v1/bank', bankRouter);
  app.use('/api/v1/partners', partnerRouter);

  // 4. Vérifications financières et RVD
  app.use('/api/v1/verifications', verificationRouter);
  app.use('/api/v1/rvd', rvdRouter);
  app.use('/api/v1/public', createRateLimiter(120, 15 * 60 * 1000), publicRouter);

  // 5. Portail, Mandat, Paiements, Documents, Notifications, Facturation
  app.use('/api/v1/portal', portalRouter);
  app.use('/api/v1/mandates', mandateRouter);
  app.use('/api/v1/payments', paymentRouter);
  app.use('/api/v1/documents', documentRouter);
  app.use('/api/v1/notifications', notificationRouter);
  app.use('/api/v1/billing', billingRouter);
  app.use('/api/v1/reports', reportingRouter);

  // 6. Messagerie SMTP & Journaux
  app.use('/api/v1/admin/mail', adminMailRouter);
  app.use('/api/v1/mail', messagingRouter);

  // 7. Recouvrement & Dépistage
  app.use('/api/v1/bank/recovery', bankRecoveryRouter);
  app.use('/api/v1/gfasc/recovery', gfascRecoveryRouter);
  app.use('/api/v1/gfasc/investigations', gfascInvestigationRouter);
  app.use('/api/v1/recovery', unifiedRecoveryRouter);

  // 8. Administration GFASC & Passerelle Souveraine Autorités (Consulats / Gouvernements)
  app.use('/api/v1/authority', authorityRouter);
  app.use('/api/v1/admin', adminRouter);

  // Fallback explicite 404 JSON traçable
  app.use((req: Request, res: Response) => {
    res.status(404).json({
      success: false,
      code: 'ROUTE_NOT_FOUND',
      message: `Route introuvable : ${req.method} ${req.originalUrl}`,
      ...(req.requestId ? { requestId: req.requestId } : {})
    });
  });

  app.use(errorHandler);

  return app;
}
