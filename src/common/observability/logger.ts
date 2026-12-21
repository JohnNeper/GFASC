import { config } from '../../config/env.js';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error' | 'silent';

export interface LogEntry {
  timestamp: string;
  level: Exclude<LogLevel, 'silent'>;
  category: string;
  message: string;
  meta?: Record<string, unknown>;
}

interface RouteMetric {
  count: number;
  errors: number;
  totalMs: number;
  maxMs: number;
}

const LEVEL_WEIGHT: Record<LogLevel, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
  silent: 100
};

const SENSITIVE_KEY_PATTERN = /password|accesskey|secret|token|authorization|cookie|jwt/i;

const ANSI = {
  reset: '\x1b[0m',
  dim: '\x1b[2m',
  cyan: '\x1b[36m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  red: '\x1b[31m',
  magenta: '\x1b[35m',
  bold: '\x1b[1m'
};

export function redactSensitiveData(value: unknown, depth = 0): unknown {
  if (value === null || value === undefined) return value;
  if (depth > 5) return '[MAX_DEPTH]';
  if (typeof value !== 'object') return value;
  if (value instanceof Date) return value.toISOString();
  if (Buffer.isBuffer(value)) return `<Buffer ${value.length} bytes>`;
  if (value instanceof Error) {
    return {
      name: value.name,
      message: value.message
    };
  }
  if (Array.isArray(value)) {
    return value.slice(0, 50).map(item => redactSensitiveData(item, depth + 1));
  }

  const out: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
    if (SENSITIVE_KEY_PATTERN.test(key)) {
      out[key] = '[REDACTED]';
    } else {
      out[key] = redactSensitiveData(val, depth + 1);
    }
  }
  return out;
}

function getEffectiveLevel(): LogLevel {
  const raw = (process.env.LOG_LEVEL || config.logLevel || 'info').toLowerCase();
  if (raw === 'debug' || raw === 'info' || raw === 'warn' || raw === 'error' || raw === 'silent') {
    return raw;
  }
  return 'info';
}

function getEffectiveFormat(): 'pretty' | 'json' {
  const raw = (process.env.LOG_FORMAT || config.logFormat || 'pretty').toLowerCase();
  return raw === 'json' ? 'json' : 'pretty';
}

const LOG_BUFFER_LIMIT = 200;
const ERROR_BUFFER_LIMIT = 50;
const recentLogs: LogEntry[] = [];
const recentErrors: LogEntry[] = [];

function pushToRingBuffers(entry: LogEntry): void {
  recentLogs.push(entry);
  if (recentLogs.length > LOG_BUFFER_LIMIT) {
    recentLogs.shift();
  }
  if (entry.level === 'error') {
    recentErrors.push(entry);
    if (recentErrors.length > ERROR_BUFFER_LIMIT) {
      recentErrors.shift();
    }
  }
}

function formatPrettyEntry(entry: LogEntry): string {
  const timeStr = entry.timestamp.replace('T', ' ').replace('Z', '');
  const levelColor =
    entry.level === 'error'
      ? ANSI.red
      : entry.level === 'warn'
        ? ANSI.yellow
        : entry.level === 'debug'
          ? ANSI.magenta
          : ANSI.green;

  const tag = `[${entry.level.toUpperCase()}]`;
  const cat = `[${entry.category}]`;

  let line = `${ANSI.dim}${timeStr}${ANSI.reset} ${levelColor}${ANSI.bold}${tag}${ANSI.reset} ${ANSI.cyan}${cat}${ANSI.reset} ${entry.message}`;
  if (entry.meta && Object.keys(entry.meta).length > 0) {
    line += ` ${ANSI.dim}${JSON.stringify(entry.meta)}${ANSI.reset}`;
  }
  return line;
}

function writeLog(
  level: Exclude<LogLevel, 'silent'>,
  category: string,
  message: string,
  meta?: Record<string, unknown>
): void {
  const redactedMeta =
    meta && Object.keys(meta).length > 0
      ? (redactSensitiveData(meta) as Record<string, unknown>)
      : undefined;

  const entry: LogEntry = {
    timestamp: new Date().toISOString(),
    level,
    category: category.toUpperCase(),
    message,
    ...(redactedMeta ? { meta: redactedMeta } : {})
  };

  pushToRingBuffers(entry);

  const minWeight = LEVEL_WEIGHT[getEffectiveLevel()];
  if (LEVEL_WEIGHT[level] < minWeight) {
    return;
  }

  const output = getEffectiveFormat() === 'json' ? JSON.stringify(entry) : formatPrettyEntry(entry);

  if (level === 'error') {
    console.error(output);
  } else if (level === 'warn') {
    console.warn(output);
  } else {
    console.log(output);
  }
}

export const logger = {
  debug: (category: string, message: string, meta?: Record<string, unknown>) =>
    writeLog('debug', category, message, meta),
  info: (category: string, message: string, meta?: Record<string, unknown>) =>
    writeLog('info', category, message, meta),
  warn: (category: string, message: string, meta?: Record<string, unknown>) =>
    writeLog('warn', category, message, meta),
  error: (category: string, message: string, meta?: Record<string, unknown>) =>
    writeLog('error', category, message, meta),
  getRecentLogs: (limit = 50): LogEntry[] => {
    const safeLimit = Math.max(1, Math.min(LOG_BUFFER_LIMIT, limit));
    return recentLogs.slice(-safeLimit).reverse();
  },
  getRecentErrors: (limit = 20): LogEntry[] => {
    const safeLimit = Math.max(1, Math.min(ERROR_BUFFER_LIMIT, limit));
    return recentErrors.slice(-safeLimit).reverse();
  },
  clearBuffers: (): void => {
    recentLogs.length = 0;
    recentErrors.length = 0;
  }
};

function computePercentile(sorted: number[], percentile: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((percentile / 100) * sorted.length) - 1));
  return Number(sorted[idx]!.toFixed(2));
}

class MetricsCollector {
  private startedAt = Date.now();
  private totalRequests = 0;
  private statusClasses = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0 };
  private slowRequestCount = 0;
  private durationsMs: number[] = [];
  private routeStats = new Map<string, RouteMetric>();
  private dbQueryCount = 0;
  private dbSlowQueryCount = 0;
  private dbErrorCount = 0;

  recordHttpRequest(routeKey: string, statusCode: number, durationMs: number, slowThresholdMs: number): void {
    this.totalRequests += 1;

    if (statusCode >= 500) this.statusClasses['5xx'] += 1;
    else if (statusCode >= 400) this.statusClasses['4xx'] += 1;
    else if (statusCode >= 300) this.statusClasses['3xx'] += 1;
    else if (statusCode >= 200) this.statusClasses['2xx'] += 1;

    if (durationMs >= slowThresholdMs) {
      this.slowRequestCount += 1;
    }

    this.durationsMs.push(durationMs);
    if (this.durationsMs.length > 1000) {
      this.durationsMs.shift();
    }

    const prev = this.routeStats.get(routeKey) || { count: 0, errors: 0, totalMs: 0, maxMs: 0 };
    prev.count += 1;
    if (statusCode >= 500) prev.errors += 1;
    prev.totalMs += durationMs;
    if (durationMs > prev.maxMs) prev.maxMs = durationMs;
    this.routeStats.set(routeKey, prev);
  }

  recordDbQuery(_durationMs: number, slow: boolean): void {
    this.dbQueryCount += 1;
    if (slow) {
      this.dbSlowQueryCount += 1;
    }
  }

  recordDbError(): void {
    this.dbErrorCount += 1;
  }

  getSnapshot() {
    const sorted = [...this.durationsMs].sort((a, b) => a - b);
    const sum = sorted.reduce((acc, v) => acc + v, 0);
    const avgMs = sorted.length > 0 ? Number((sum / sorted.length).toFixed(2)) : 0;

    const topRoutes = Array.from(this.routeStats.entries())
      .map(([route, s]) => ({
        route,
        count: s.count,
        errors: s.errors,
        avgMs: Number((s.totalMs / s.count).toFixed(2)),
        maxMs: Number(s.maxMs.toFixed(2))
      }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 15);

    return {
      startedAt: new Date(this.startedAt).toISOString(),
      uptimeSeconds: Math.floor((Date.now() - this.startedAt) / 1000),
      totalRequests: this.totalRequests,
      statusClasses: { ...this.statusClasses },
      slowRequestCount: this.slowRequestCount,
      latency: {
        samples: sorted.length,
        avgMs,
        p50Ms: computePercentile(sorted, 50),
        p95Ms: computePercentile(sorted, 95),
        p99Ms: computePercentile(sorted, 99)
      },
      database: {
        queryCount: this.dbQueryCount,
        slowQueryCount: this.dbSlowQueryCount,
        errorCount: this.dbErrorCount
      },
      topRoutes
    };
  }

  reset(): void {
    this.startedAt = Date.now();
    this.totalRequests = 0;
    this.statusClasses = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0 };
    this.slowRequestCount = 0;
    this.durationsMs = [];
    this.routeStats.clear();
    this.dbQueryCount = 0;
    this.dbSlowQueryCount = 0;
    this.dbErrorCount = 0;
  }
}

export const metricsCollector = new MetricsCollector();
