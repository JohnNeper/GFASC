import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';

interface StageSpec {
  id: string;
  label: string;
  command: string;
  args: string[];
}

interface StageResult {
  id: string;
  label: string;
  passed: boolean;
  exitCode: number | null;
  durationMs: number;
}

const stages: StageSpec[] = [
  { id: 'typecheck', label: '1. Analyse Statique TypeScript (src + tests)', command: 'npm', args: ['run', 'typecheck'] },
  { id: 'build', label: '2. Compilation Production (tsc -> dist/)', command: 'npm', args: ['run', 'build'] },
  { id: 'unit', label: '3. Tests Unitaires (Sécurité, Crypto, Zod, Logger, Mapper)', command: 'npm', args: ['run', 'test:unit'] },
  { id: 'integration', label: '4. Tests Intégration HTTP & Observabilité', command: 'npm', args: ['run', 'test:integration'] },
  { id: 'functional', label: '5. Tests Fonctionnels E2E (Candidat & Banque)', command: 'npm', args: ['run', 'test:functional'] },
  { id: 'security', label: '6. Tests Sécurité & Intrusion Console Admin', command: 'npm', args: ['run', 'test:security'] },
  { id: 'performance', label: '7. Tests Performance & Montée en Charge', command: 'npm', args: ['run', 'test:performance'] }
];

function runCommandStage(spec: StageSpec): Promise<StageResult> {
  return new Promise(resolve => {
    const start = process.hrtime.bigint();
    console.log(`\n------------------------------------------------------------------------`);
    console.log(`▶ ${spec.label}`);
    console.log(`------------------------------------------------------------------------`);

    const child = spawn(spec.command, spec.args, {
      stdio: 'inherit',
      env: process.env
    });

    child.on('close', code => {
      const durationMs = Number((Number(process.hrtime.bigint() - start) / 1e6).toFixed(1));
      resolve({
        id: spec.id,
        label: spec.label,
        passed: code === 0,
        exitCode: code,
        durationMs
      });
    });

    child.on('error', err => {
      console.error(err);
      const durationMs = Number((Number(process.hrtime.bigint() - start) / 1e6).toFixed(1));
      resolve({
        id: spec.id,
        label: spec.label,
        passed: false,
        exitCode: 1,
        durationMs
      });
    });
  });
}

async function main() {
  const pipelineStart = process.hrtime.bigint();
  const results: StageResult[] = [];

  console.log('========================================================================');
  console.log(' GFASC BACKEND — PIPELINE DE QUALITÉ LOGICIELLE COMPLET (SDLC)');
  console.log('========================================================================');

  for (const spec of stages) {
    const res = await runCommandStage(spec);
    results.push(res);
  }

  const totalDurationMs = Number((Number(process.hrtime.bigint() - pipelineStart) / 1e6).toFixed(1));
  const allPassed = results.every(r => r.passed);

  console.log('\n========================================================================');
  console.log(' SYNTHÈSE DU CYCLE DE VIE LOGICIEL (SDLC)');
  console.log('========================================================================');
  for (const r of results) {
    const status = r.passed ? 'PASS' : 'FAIL';
    console.log(` [${status}] ${r.label.padEnd(56, ' ')} ${(r.durationMs / 1000).toFixed(2)}s`);
  }
  console.log(`------------------------------------------------------------------------`);
  console.log(` Résultat global : ${allPassed ? 'ALL STAGES PASSED' : 'PIPELINE FAILED'} (${(totalDurationMs / 1000).toFixed(2)}s total)`);
  console.log('========================================================================\n');

  const reportDir = path.resolve(process.cwd(), 'reports');
  await fs.mkdir(reportDir, { recursive: true });
  const sdlcReportPath = path.join(reportDir, 'sdlc-latest.json');
  await fs.writeFile(
    sdlcReportPath,
    JSON.stringify({ executedAt: new Date().toISOString(), allPassed, totalDurationMs, results }, null, 2),
    'utf8'
  );

  if (!allPassed) {
    process.exit(1);
  }
}

main().catch(err => {
  console.error('Erreur orchestrateur SDLC:', err);
  process.exit(1);
});
