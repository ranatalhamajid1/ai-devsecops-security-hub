import { runTool } from './process.js';
import type { Scanner, Finding } from './types.js';

export const trivy: Scanner = {
  name: 'trivy',
  async run({ sourceDir, log }) {
    const raw = await runTool('trivy', ['fs', '--format', 'json', '--quiet', sourceDir], sourceDir);
    if (raw === null) {
      await log('Trivy is not installed; skipped.', 'warn');
      return [];
    }

    let data: any = {};
    try {
      data = JSON.parse(raw);
    } catch {
      await log('Failed to parse Trivy JSON output.', 'warn');
      return [];
    }

    return (data.Results ?? []).flatMap((result: any) =>
      (result.Vulnerabilities ?? []).map((v: any): Finding => ({
        scanner: 'trivy',
        title: `${v.PkgName}: ${v.Title ?? v.VulnerabilityID}`,
        severity: v.Severity === 'CRITICAL' ? 'CRITICAL' : v.Severity === 'HIGH' ? 'HIGH' : v.Severity === 'MEDIUM' ? 'MEDIUM' : 'LOW',
        cveId: v.VulnerabilityID,
        filePath: result.Target,
        description: v.Description,
        recommendation: v.FixedVersion ? `Upgrade to ${v.FixedVersion} or later.` : 'Upgrade to the latest supported version.',
        fingerprint: `${v.PkgName}:${v.VulnerabilityID}`
      }))
    );
  }
};
