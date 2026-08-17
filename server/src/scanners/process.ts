import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
const exec = promisify(execFile);
export async function runTool(command: string, args: string[], cwd: string) {
  const timeout = Number(process.env.SCANNER_TIMEOUT_MS ?? 120000);
  try {
    const { stdout } = await exec(command, args, { cwd, timeout, maxBuffer: 25 * 1024 * 1024 });
    return stdout;
  } catch (error: any) {
    if (error.code === 'ENOENT') return null;
    if (typeof error.stdout === 'string' && error.stdout.trim().length > 0) {
      return error.stdout;
    }
    throw new Error(error.stderr || error.message);
  }
}

