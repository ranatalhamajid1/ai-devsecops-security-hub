import { runTool } from './process.js';
import type { Scanner, Finding } from './types.js';

export const semgrep: Scanner = {
  name: 'semgrep',
  async run({ sourceDir, log }) {
    const raw = await runTool('semgrep', ['scan', '--config', 'auto', '--json', '--quiet', sourceDir], sourceDir);
    if (raw === null) {
      await log('Semgrep is not installed; skipped.', 'warn');
      return [];
    }

    let data: any = {};
    try {
      data = JSON.parse(raw);
    } catch {
      await log('Failed to parse Semgrep JSON output.', 'warn');
      return [];
    }

    return (data.results ?? []).map((item: any): Finding => ({
      scanner: 'semgrep',
      title: item.check_id ?? 'Semgrep finding',
      severity: ({ ERROR: 'HIGH', WARNING: 'MEDIUM', INFO: 'LOW' } as any)[item.extra?.severity] ?? 'MEDIUM',
      filePath: item.path,
      lineNumber: item.start?.line,
      description: item.extra?.message,
      recommendation: item.extra?.fix,
      fingerprint: item.fingerprint
    }));
  }
};
