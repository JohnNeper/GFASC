import { PrismaClient } from '@prisma/client';
import { config } from '../config/env.js';
import { logger, metricsCollector } from '../common/observability/logger.js';

declare global {
  // eslint-disable-next-line no-var
  var prisma: PrismaClient<{
    log: [
      { emit: 'event'; level: 'error' },
      { emit: 'event'; level: 'warn' },
      { emit: 'event'; level: 'query' }
    ];
  }> | undefined;
  // eslint-disable-next-line no-var
  var prismaListenersAttached: boolean | undefined;
}

const prismaClient =
  global.prisma ||
  new PrismaClient({
    log: [
      { emit: 'event', level: 'error' },
      { emit: 'event', level: 'warn' },
      { emit: 'event', level: 'query' }
    ]
  });

if (!global.prismaListenersAttached) {
  prismaClient.$on('error', e => {
    metricsCollector.recordDbError();
    logger.error('DB', e.message, { target: e.target });
  });

  prismaClient.$on('warn', e => {
    logger.warn('DB', e.message, { target: e.target });
  });

  prismaClient.$on('query', e => {
    const isSlow = e.duration >= 200;
    metricsCollector.recordDbQuery(e.duration, isSlow);

    const logSql = process.env.LOG_SQL === 'true' || config.logSql || process.env.LOG_LEVEL === 'debug' || config.logLevel === 'debug';
    if (isSlow) {
      logger.warn('DB', `Slow SQL query (${e.duration}ms): ${e.query.slice(0, 180)}`, {
        durationMs: e.duration,
        target: e.target
      });
    } else if (logSql) {
      logger.debug('DB', `SQL (${e.duration}ms): ${e.query.slice(0, 180)}`, {
        durationMs: e.duration,
        target: e.target
      });
    }
  });

  global.prismaListenersAttached = true;
}

export const prisma = prismaClient;

if (process.env.NODE_ENV !== 'production') {
  global.prisma = prismaClient;
}
