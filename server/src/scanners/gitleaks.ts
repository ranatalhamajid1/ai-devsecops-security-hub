import { runTool } from './process.js'; import type { Scanner } from './types.js';
export const gitleaks: Scanner = { name: 'gitleaks', async run({ sourceDir, log }) {
  const raw = await runTool('gitleaks', ['detect', '--source', sourceDir, '--report-format', 'json', '--report-path', '-'], sourceDir);
  if (raw === null) { await log('Gitleaks is not installed; skipped.', 'warn'); return []; }
  let rows: any[] = []; try { rows = JSON.parse(raw || '[]'); } catch { return []; }
  return rows.map(item => ({ scanner: 'gitleaks', title: `Exposed ${item.RuleID ?? 'secret'}`, severity: 'CRITICAL' as const, filePath: item.File, lineNumber: item.StartLine, description: `A potential secret matched the ${item.RuleID ?? 'secret'} detector.`, recommendation: 'Revoke the credential, rotate it, and move secrets into a managed secret store.', fingerprint: item.Fingerprint }));
} };
