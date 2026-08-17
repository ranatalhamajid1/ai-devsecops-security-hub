import { mkdtemp, rm } from 'node:fs/promises'; import { tmpdir } from 'node:os'; import { join } from 'node:path'; import { execFile } from 'node:child_process'; import { promisify } from 'node:util';
import { semgrep } from './semgrep.js'; import { gitleaks } from './gitleaks.js'; import { trivy } from './trivy.js'; import { osv } from './osv.js'; import type { Finding } from './types.js';
const exec = promisify(execFile);
export function isSupportedRepositoryUrl(url: string) {
  return /^https:\/\/(github\.com|gitlab\.com)\/[\w.-]+\/[\w.-]+(?:\.git)?$/.test(url);
}

export function isSafeBranchName(branch: string) {
  return /^[a-zA-Z0-9][a-zA-Z0-9._\/-]*$/.test(branch) && !branch.includes('..') && !branch.endsWith('.lock');
}

export async function scanRepository(
  url: string,
  branch: string,
  scanners: string[],
  log: (message: string, level?: string) => Promise<void>,
  progress: (value: number) => Promise<void>
) {
  if (!isSupportedRepositoryUrl(url)) {
    throw new Error('Only public GitHub and GitLab HTTPS repositories are supported in this release.');
  }
  if (!isSafeBranchName(branch)) {
    throw new Error('Invalid branch name. Must be alphanumeric and not start with special characters or flags.');
  }
  const workspace = await mkdtemp(join(tmpdir(), 'security-hub-'));
  try {
    await log(`Cloning ${url} (${branch})`);
    await exec('git', ['clone', '--depth', '1', '--branch', branch, '--', url, workspace], {
      timeout: 120000,
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_ASKPASS: '' }
    });
    const selected = [semgrep, gitleaks, trivy, osv].filter(scanner => scanners.includes(scanner.name));

    const all: Finding[] = [];
    for (let i = 0; i < selected.length; i++) {
      await log(`Running ${selected[i].name}`);
      all.push(...await selected[i].run({ sourceDir: workspace, log }));
      await progress(Math.round(((i + 1) / selected.length) * 90));
    }
    return all;
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
}

