import dotenv from 'dotenv';

dotenv.config();

export const config = {
  port: parseInt(process.env.PORT || '4000', 10),
  nodeEnv: process.env.NODE_ENV || 'development',
  logLevel: (process.env.LOG_LEVEL || (process.env.NODE_ENV === 'test' ? 'error' : 'info')).toLowerCase(),
  logFormat: (process.env.LOG_FORMAT || (process.env.NODE_ENV === 'production' ? 'json' : 'pretty')).toLowerCase(),
  logSql: process.env.LOG_SQL === 'true',
  slowRequestMs: Math.max(50, parseInt(process.env.SLOW_REQUEST_MS || '500', 10)),
  mailDryRun: process.env.MAIL_DRY_RUN === 'true',
  jwtSecret: process.env.JWT_SECRET || 'gfass-secret-jwt-key-2026-production-ready',
  jwtExpiresIn: process.env.JWT_EXPIRES_IN || '7d',
  corsOrigin: process.env.CORS_ORIGIN || 'http://localhost:5173',
  frontendUrl: (process.env.FRONTEND_URL || process.env.CORS_ORIGIN || 'http://localhost:5173').replace(/\/$/, ''),
  uploadDir: process.env.UPLOAD_DIR || './uploads',
  adminEmail: process.env.ADMIN_EMAIL || 'admin@gfasc.ca',
  adminPassword: process.env.ADMIN_PASSWORD || 'Gfasc#Vault2026!',
  adminAccessKey: (process.env.ADMIN_ACCESS_KEY || '').trim(),
  adminJwtExpiresIn: process.env.ADMIN_JWT_EXPIRES_IN || '2h',
  adminMaxLoginAttempts: Math.max(3, parseInt(process.env.ADMIN_MAX_LOGIN_ATTEMPTS || '5', 10)),
  adminLockoutMinutes: Math.max(1, parseInt(process.env.ADMIN_LOCKOUT_MINUTES || '15', 10)),
  smtp: {
    host: (process.env.SMTP_HOST || '').trim(),
    port: parseInt(process.env.SMTP_PORT || '587', 10),
    secure: process.env.SMTP_SECURE === 'true' || process.env.SMTP_PORT === '465',
    username: (process.env.SMTP_USER || '').trim(),
    password: process.env.SMTP_PASS || '',
    fromName: (process.env.SMTP_FROM_NAME || 'GFASC Inc.').trim(),
    fromEmail: (process.env.SMTP_FROM_EMAIL || process.env.SMTP_USER || 'noreply@gfasc.ca').trim(),
    replyTo: (process.env.SMTP_REPLY_TO || '').trim(),
    adminNotifyEmail: (process.env.SMTP_ADMIN_EMAIL || process.env.ADMIN_EMAIL || 'admin@gfasc.ca').trim(),
    rejectUnauthorized: process.env.SMTP_REJECT_UNAUTHORIZED !== 'false'
  },
  stripe: {
    secretKey: (process.env.STRIPE_SECRET_KEY || '').trim(),
    publishableKey: (process.env.STRIPE_PUBLISHABLE_KEY || '').trim(),
    webhookSecret: (process.env.STRIPE_WEBHOOK_SECRET || '').trim(),
    candidateFeeCad: Math.max(1, Number(process.env.STRIPE_CANDIDATE_FEE_CAD || '350'))
  }
};
