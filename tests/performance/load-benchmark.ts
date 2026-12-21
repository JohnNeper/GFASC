import fs from 'node:fs/promises';
import path from 'node:path';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import { createApp, resetRateLimitStore } from '../../src/app.js';
import { prisma } from '../../src/lib/prisma.js';
import { config } from '../../src/config/env.js';
import { signJwt } from '../../src/common/utils/jwt.js';
import { metricsCollector } from '../../src/common/observability/logger.js';

interface BenchmarkScenario {
  name: string;
  method: 'GET' | 'POST';
  path: string;
  totalRequests: number;
  concurrency: number;
  maxP95Ms: number;
  maxAvgMs: number;
  headers?: Record<string, string>;
  allowedStatuses: number[];
}

interface BenchmarkResult {
  name: string;
  path: string;
  totalRequests: number;
  concurrency: number;
  totalDurationMs: number;
  rps: number;
  minMs: number;
  avgMs: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  maxMs: number;
  statusCounts: Record<number, number>;
  serverErrors5xx: number;
  networkErrors: number;
  passed: boolean;
  failures: string[];
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx]!.toFixed(2));
}

async function runScenario(
  baseUrl: string,
  scenarioIdx: number,
  scenario: BenchmarkScenario
): Promise<BenchmarkResult> {
  const latencies: number[] = [];
  const statusCounts: Record<number, number> = {};
  let serverErrors5xx = 0;
  let networkErrors = 0;
  let nextIndex = 0;

  const benchStart = process.hrtime.bigint();

  const worker = async (workerId: number) => {
    const simulatedIp = `10.200.${scenarioIdx + 1}.${(workerId % 200) + 1}`;
    while (true) {
      const idx = nextIndex++;
      if (idx >= scenario.totalRequests) break;

      const t0 = process.hrtime.bigint();
      try {
        const res = await fetch(`${baseUrl}${scenario.path}`, {
          method: scenario.method,
          headers: {
            ...(scenario.headers || {}),
            'X-Forwarded-For': simulatedIp
          }
        });
        await res.arrayBuffer();
        const elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6;
        latencies.push(elapsedMs);
        statusCounts[res.status] = (statusCounts[res.status] || 0) + 1;
        if (res.status >= 500) {
          serverErrors5xx += 1;
        }
      } catch {
        const elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6;
        latencies.push(elapsedMs);
        networkErrors += 1;
      }
    }
  };

  await Promise.all(Array.from({ length: scenario.concurrency }, (_, i) => worker(i)));

  const totalDurationMs = Number((Number(process.hrtime.bigint() - benchStart) / 1e6).toFixed(2));
  const sorted = [...latencies].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const avgMs = sorted.length > 0 ? Number((sum / sorted.length).toFixed(2)) : 0;
  const minMs = sorted.length > 0 ? Number(sorted[0]!.toFixed(2)) : 0;
  const maxMs = sorted.length > 0 ? Number(sorted[sorted.length - 1]!.toFixed(2)) : 0;
  const p50Ms = percentile(sorted, 50);
  const p95Ms = percentile(sorted, 95);
  const p99Ms = percentile(sorted, 99);
  const rps = Number(((scenario.totalRequests / Math.max(1, totalDurationMs)) * 1000).toFixed(1));

  const failures: string[] = [];
  if (serverErrors5xx > 0) failures.push(`${serverErrors5xx} erreur(s) HTTP 5xx détectée(s)`);
  if (networkErrors > 0) failures.push(`${networkErrors} erreur(s) réseau`);
  for (const codeStr of Object.keys(statusCounts)) {
    const code = Number(codeStr);
    if (!scenario.allowedStatuses.includes(code)) {
      failures.push(`Statut HTTP inattendu ${code} (${statusCounts[code]}x)`);
    }
  }
  if (p95Ms > scenario.maxP95Ms) {
    failures.push(`Latence p95 ${p95Ms}ms > SLA ${scenario.maxP95Ms}ms`);
  }
  if (avgMs > scenario.maxAvgMs) {
    failures.push(`Latence moyenne ${avgMs}ms > SLA ${scenario.maxAvgMs}ms`);
  }

  return {
    name: scenario.name,
    path: scenario.path,
    totalRequests: scenario.totalRequests,
    concurrency: scenario.concurrency,
    totalDurationMs,
    rps,
    minMs,
    avgMs,
    p50Ms,
    p95Ms,
    p99Ms,
    maxMs,
    statusCounts,
    serverErrors5xx,
    networkErrors,
    passed: failures.length === 0,
    failures
  };
}

async function main() {
  resetRateLimitStore();

  const app = createApp();
  const server = http.createServer(app);

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });

  const addr = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    await prisma.$queryRaw`SELECT 1`;
    const adminUser = await prisma.user.findUnique({
      where: { email: config.adminEmail.toLowerCase().trim() },
      select: { id: true, email: true, role: true }
    });
    if (!adminUser) {
      throw new Error(`Compte admin ${config.adminEmail} introuvable en base pour le benchmark authentifié.`);
    }

    const adminToken = signJwt({
      userId: adminUser.id,
      email: adminUser.email,
      role: adminUser.role,
      scope: 'ADMIN_VAULT',
      sessionId: `perf-bench-${Date.now()}`
    });

    // Warmup concurrent JIT + sockets HTTP (avec consommation des flux) + pool PostgreSQL
    await Promise.all(
      Array.from({ length: 40 }, async (_, i) => {
        const h = { 'X-Forwarded-For': `10.199.0.${i + 1}` };
        const [r1, r2, r3] = await Promise.all([
          fetch(`${baseUrl}/health/live`, { headers: h }),
          fetch(`${baseUrl}/`, { headers: h }),
          fetch(`${baseUrl}/health`, { headers: h })
        ]);
        await Promise.all([r1.arrayBuffer(), r2.arrayBuffer(), r3.arrayBuffer()]);
      })
    );
    resetRateLimitStore();
    metricsCollector.reset();

    const scenarios: BenchmarkScenario[] = [
      {
        name: '1. Liveness Probe (CPU / Middleware Overhead)',
        method: 'GET',
        path: '/health/live',
        totalRequests: 500,
        concurrency: 35,
        maxP95Ms: 200,
        maxAvgMs: 100,
        allowedStatuses: [200]
      },
      {
        name: '2. API Catalogue Root',
        method: 'GET',
        path: '/',
        totalRequests: 400,
        concurrency: 35,
        maxP95Ms: 200,
        maxAvgMs: 100,
        allowedStatuses: [200]
      },
      {
        name: '3. Healthcheck PostgreSQL + Stockage Disque',
        method: 'GET',
        path: '/health',
        totalRequests: 200,
        concurrency: 25,
        maxP95Ms: 250,
        maxAvgMs: 120,
        allowedStatuses: [200]
      },
      {
        name: '4. Public RVD Verification Lookup (DB Query)',
        method: 'GET',
        path: '/api/v1/public/verify/AVF-PERF-CHECK',
        totalRequests: 150,
        concurrency: 20,
        maxP95Ms: 250,
        maxAvgMs: 120,
        allowedStatuses: [200, 404]
      },
      {
        name: '5. Admin Vault Observability Telemetry (3FA JWT + DB Ping + Metrics)',
        method: 'GET',
        path: '/api/v1/admin/observability?limit=25',
        totalRequests: 100,
        concurrency: 15,
        maxP95Ms: 350,
        maxAvgMs: 180,
        headers: { Authorization: `Bearer ${adminToken}` },
        allowedStatuses: [200]
      }
    ];

    console.log('\n========================================================================================');
    console.log(' GFASC BACKEND — BENCHMARK DE PERFORMANCE & CHARGE (Node.js + Express + PostgreSQL 17)');
    console.log('========================================================================================');

    const results: BenchmarkResult[] = [];
    for (let i = 0; i < scenarios.length; i++) {
      const r = await runScenario(baseUrl, i, scenarios[i]!);
      results.push(r);
      const badge = r.passed ? 'PASS' : 'FAIL';
      console.log(
        `[${badge}] ${r.name}\n` +
          `       Reqs=${r.totalRequests} | Concurrency=${r.concurrency} | RPS=${r.rps} req/s | ` +
          `avg=${r.avgMs}ms | p50=${r.p50Ms}ms | p95=${r.p95Ms}ms | p99=${r.p99Ms}ms | max=${r.maxMs}ms | 5xx=${r.serverErrors5xx}`
      );
      if (!r.passed) {
        console.error(`       Échecs SLA: ${r.failures.join('; ')}`);
      }
    }

    const reportDir = path.resolve(process.cwd(), 'reports');
    await fs.mkdir(reportDir, { recursive: true });
    const reportPath = path.join(reportDir, 'performance-latest.json');
    const summary = {
      executedAt: new Date().toISOString(),
      nodeVersion: process.version,
      allPassed: results.every(r => r.passed),
      results
    };
    await fs.writeFile(reportPath, JSON.stringify(summary, null, 2), 'utf8');
    console.log(`\nRapport de performance enregistré : ${reportPath}`);

    if (!summary.allPassed) {
      process.exitCode = 1;
    }
  } finally {
    await new Promise<void>(resolve => server.close(() => resolve()));
    await prisma.$disconnect();
  }
}

main().catch(err => {
  console.error('Benchmark de performance échoué:', err);
  process.exit(1);
});
