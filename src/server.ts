import http from 'http';
import { createApp } from './app.js';
import { config } from './config/env.js';
import { prisma } from './lib/prisma.js';
import { hashPassword } from './common/utils/password.js';
import { logger } from './common/observability/logger.js';
import { mailService } from './modules/mail/mail.service.js';
import { UserRole } from '@prisma/client';
import { execSync } from 'child_process';
import fs from 'fs';
import path from 'path';

const app = createApp();
let httpServer: http.Server | null = null;
let isShuttingDown = false;

async function initializeDatabase() {
  const uploadRoot = path.resolve(config.uploadDir);

  try {
    // 0. S'assurer que le dossier de stockage physique des documents existe et est accessible en écriture
    await fs.promises.mkdir(uploadRoot, { recursive: true });
    await fs.promises.access(uploadRoot, fs.constants.W_OK);

    // 1. Vérifier / démarrer PostgreSQL 17 sur le port 5433 si arrêté
    try {
      await prisma.$queryRaw`SELECT 1`;
    } catch {
      logger.warn('DB', 'PostgreSQL 17 non joignable — tentative de démarrage automatique sur le port 5433...');
      try {
        execSync(`/usr/local/bin/pg_isready -h 127.0.0.1 -p 5433`, { stdio: 'pipe' });
      } catch {
        try {
          execSync(
            `LC_ALL=C /usr/local/bin/pg_ctl -D /usr/local/var/postgresql@17 -l /tmp/postgres5433.log -o "-p 5433" start`,
            { stdio: 'pipe' }
          );
        } catch {
          try {
            execSync(`rm -f /usr/local/var/postgresql@17/postmaster.pid`, { stdio: 'pipe' });
            execSync(
              `LC_ALL=C /usr/local/bin/pg_ctl -D /usr/local/var/postgresql@17 -l /tmp/postgres5433.log -o "-p 5433" start`,
              { stdio: 'pipe' }
            );
          } catch (startErr) {
            logger.error('DB', 'Impossible de démarrer PostgreSQL 17 automatiquement', { error: startErr });
          }
        }
      }
    }

    // 2. Nettoyer toute donnée fictive historique de démo si présente
    await prisma.candidateApplication
      .deleteMany({ where: { reference: 'APP-CV-2026-00001' } })
      .catch(() => {});

    await prisma.user
      .deleteMany({
        where: {
          email: {
            in: [
              'candidate@demo.gfasc.ca',
              'bank@demo.gfasc.ca',
              'officer@demo.gfasc.ca',
              'investigator@demo.gfasc.ca',
              'admin@demo.gfasc.ca'
            ]
          }
        }
      })
      .catch(() => {});

    // 3. Garantir l'existence du compte Super-Administrateur GFASC (via ENV)
    const existingAdmin = await prisma.user.findUnique({
      where: { email: config.adminEmail.toLowerCase().trim() }
    });

    if (!existingAdmin) {
      const adminPwd = await hashPassword(config.adminPassword);
      await prisma.user.create({
        data: {
          email: config.adminEmail.toLowerCase().trim(),
          password: adminPwd,
          fullName: 'Direction Générale GFASC Inc.',
          role: UserRole.GFASC_ADMIN
        }
      });
      logger.info('AUTH', `Compte Super-Admin initialisé : ${config.adminEmail}`);
    }

    // 4. Snapshot temps réel des compteurs et latence PostgreSQL
    const dbStart = process.hrtime.bigint();
    const [userCount, bankCount, appCount, docCount] = await Promise.all([
      prisma.user.count(),
      prisma.bankInstitution.count(),
      prisma.candidateApplication.count(),
      prisma.candidateDocument.count()
    ]);
    const dbLatencyMs = Number((Number(process.hrtime.bigint() - dbStart) / 1e6).toFixed(2));
    const mailCfg = await mailService.getEffectiveConfig();

    logger.info('SERVER', 'Initialisation PostgreSQL et composants terminée', {
      database: 'PostgreSQL 17 (CONNECTED)',
      dbLatencyMs,
      counts: { users: userCount, banks: bankCount, applications: appCount, documents: docCount },
      uploadDir: uploadRoot,
      smtp: mailCfg.source === 'UNCONFIGURED' ? 'UNCONFIGURED' : `${mailCfg.source} (${mailCfg.host}:${mailCfg.port})`,
      adminVaultConfigured: Boolean(config.adminAccessKey)
    });
  } catch (err) {
    logger.error('SERVER', 'Erreur lors de l’initialisation du serveur et de PostgreSQL', { error: err });
  }
}

async function shutdown(signal: string): Promise<void> {
  if (isShuttingDown) return;
  isShuttingDown = true;
  logger.warn('SERVER', `Signal ${signal} reçu — fermeture propre du serveur et déconnexion PostgreSQL...`);

  const forceTimer = setTimeout(() => {
    logger.error('SERVER', 'Timeout arrêt gracieux dépassé (5s) — arrêt forcé.');
    process.exit(1);
  }, 5000);
  forceTimer.unref();

  try {
    if (httpServer) {
      await new Promise<void>((resolve, reject) => {
        httpServer!.close(err => (err ? reject(err) : resolve()));
      });
    }
    await prisma.$disconnect();
    logger.info('SERVER', 'Serveur HTTP et connexion PostgreSQL arrêtés proprement.');
    process.exit(0);
  } catch (err) {
    logger.error('SERVER', 'Erreur lors de la fermeture propre', { error: err });
    process.exit(1);
  }
}

process.on('SIGINT', () => void shutdown('SIGINT'));
process.on('SIGTERM', () => void shutdown('SIGTERM'));
process.on('unhandledRejection', reason => {
  logger.error('SERVER', 'Promesse rejetée non gérée (unhandledRejection)', {
    reason: reason instanceof Error ? { message: reason.message, stack: reason.stack } : reason
  });
});
process.on('uncaughtException', err => {
  logger.error('SERVER', `Exception non interceptée (uncaughtException): ${err.message}`, {
    stack: err.stack
  });
});

initializeDatabase().then(() => {
  httpServer = app.listen(config.port, () => {
    logger.info('SERVER', `GFASS Backend en écoute sur http://localhost:${config.port}`, {
      env: config.nodeEnv,
      logLevel: config.logLevel,
      logFormat: config.logFormat,
      logSql: config.logSql,
      endpoints: {
        health: `http://localhost:${config.port}/health`,
        ready: `http://localhost:${config.port}/health/ready`,
        live: `http://localhost:${config.port}/health/live`,
        observability: `http://localhost:${config.port}/api/v1/admin/observability`
      }
    });
  });
});
