import { isMainThread, parentPort, Worker, workerData } from "node:worker_threads";
import { Problem } from "../problem.ts";
import type { Pointed } from "./fetch.ts";
import { scanRepo, type Step } from "./index.ts";
import type { Report } from "./types.ts";

type Said = { step: Step; bytes?: number } | { report: Report } | { problem: string; status: number };
const MINUTES = 4;

/** Scans in a thread of its own, so a huge or hostile repo can't freeze the site or use up its memory. */
export function scanApart(repo: Pointed, onStep: (step: Step, bytes?: number) => void) {
  return new Promise<Report>((resolve, reject) => {
    const worker = new Worker(new URL(import.meta.url), { workerData: repo, resourceLimits: { maxOldGenerationSizeMb: 320 } });
    const end = (finish: () => void) => {
      clearTimeout(timer);
      void worker.terminate();
      finish();
    };
    const timer = setTimeout(() => end(() => reject(new Problem(504, `That repo took more than ${MINUTES} minutes, so the scan was stopped.`))), MINUTES * 60_000);
    worker.on("message", (said: Said) => {
      if ("step" in said) onStep(said.step, said.bytes);
      else if ("report" in said) end(() => resolve(said.report));
      else end(() => reject(new Problem(said.status, said.problem)));
    });
    worker.on("error", (error: Error & { code?: string }) => end(() => reject(error.code === "ERR_WORKER_OUT_OF_MEMORY" ? new Problem(413, "That repo needs more memory than this server has. Try it on your own computer. The README says how.") : error)));
  });
}

if (!isMainThread && parentPort) {
  const say = (said: Said) => parentPort!.postMessage(said);
  let told = 0;
  try {
    const report = await scanRepo(workerData as Pointed, (step, bytes) => {
      if (bytes && Date.now() - told < 200) return;
      told = Date.now();
      say({ step, bytes });
    });
    say({ report });
  } catch (error) {
    if (!(error instanceof Problem)) throw error;
    say({ problem: error.message, status: error.status });
  }
}
