import { runTool } from './process.js';
import type { Scanner, Finding } from './types.js';

export const osv: Scanner = {
  name: 'osv',
  async run({ sourceDir, log }) {
    const raw = await runTool('osv-scanner', ['scan', 'source', '-r', sourceDir, '--format', 'json'], sourceDir);
    if (raw === null) {
      await log('OSV Scanner is not installed; skipped.', 'warn');
      return [];
    }

    let data: any = {};
    try {
      data = JSON.parse(raw);
    } catch {
      await log('Failed to parse OSV-Scanner JSON output.', 'warn');
      return [];
    }

    return (data.results ?? []).flatMap((result: any) =>
      (result.packages ?? []).flatMap((pkg: any) =>
        (pkg.vulnerabilities ?? []).map((v: any): Finding => ({
          scanner: 'osv',
          title: v.summary ?? v.id,
          severity: 'HIGH',
          cveId: v.id,
          filePath: result.source?.path,
          description: v.details,
          recommendation: v.affected?.[0]?.ranges?.[0]?.events?.[0]?.fixed
            ? `Upgrade to ${v.affected[0].ranges[0].events[0].fixed}.`
            : 'Upgrade to a patched package version.',
          fingerprint: `${pkg.package?.name}:${v.id}`
        }))
      )
    );
  }
};
