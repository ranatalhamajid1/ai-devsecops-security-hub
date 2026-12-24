import { createHash } from "node:crypto";
import { findCode } from "./code.ts";
import { fetchRepo, worthReading, type Pointed } from "./fetch.ts";
import { askOsv, findPackages, type Lookup } from "./packages.ts";
import { findPipeline } from "./pipeline.ts";
import { findSecrets } from "./secrets.ts";
import { count, LANES, SEVERITIES, type Check, type Draft, type Finding, type Lane, type RepoFile, type Report, type Verdict } from "./types.ts";

export type Step = "fetch" | Lane;

const MOST = 400;
const PRACTICE = /(^|\/)(tests?|__tests__|__mocks__|specs?|fixtures?|examples?|samples?|demos?|docs?|e2e|cypress)\/|\.(test|spec)\.\w+$|(^|\/)test_[^/]+\.py$|\.(md|mdx|rst)$/i;
const rank = ({ severity }: Pick<Finding, "severity">) => SEVERITIES.indexOf(severity);

function finish(draft: Draft): Finding {
  const { key, ...rest } = draft;
  const id = createHash("sha256").update([draft.lane, draft.rule, draft.file, key ?? draft.snippet ?? ""].join("\n")).digest("base64url").slice(0, 16);
  const finding: Finding = { snippet: null, cwe: null, links: [], note: null, ...rest, id };
  if (draft.lane !== "package" && draft.lane !== "pipeline" && PRACTICE.test(draft.file)) finding.note = "It's in a test, example or document, so it counts one step lower.";
  if (finding.note) finding.severity = SEVERITIES[Math.min(rank(finding) + 1, SEVERITIES.length - 1)];
  return finding;
}

/** Never "clear" when a check couldn't run, because nothing found isn't the same as nothing there. */
export function verdictOf(findings: Finding[], checks: Report["checks"]): Verdict {
  const worst = Math.min(...findings.map(rank));
  if (worst <= 1) return "stop";
  if (findings.length) return "look";
  const states = LANES.map((lane) => checks[lane].state);
  const missed = LANES.some((lane) => checks[lane].state === "failed" || (checks[lane].state === "part" && !checks[lane].read));
  return missed || states.every((state) => state === "none") ? "unread" : "clear";
}

/** Reads files that are already in memory. Used for repos, for a folder on your computer, and in tests. */
export async function inspect(files: RepoFile[], { onStep = () => {}, lookup = askOsv }: { onStep?: (step: Step) => void; lookup?: Lookup } = {}): Promise<Report> {
  onStep("secret");
  const secret = findSecrets(files);
  onStep("package");
  const packages = await findPackages(files, lookup);
  onStep("code");
  const code = findCode(files);
  onStep("pipeline");
  const pipeline = findPipeline(files);

  const lanes = { secret, package: packages, code, pipeline };
  const texts = new Map(files.map(({ path, text }) => [path, text]));
  const unique = new Map<string, Finding>();
  let excused = 0;
  for (const draft of LANES.flatMap((lane) => lanes[lane].findings)) {
    // "security-hub-ok: why" on the line, or on the one above it, says the author has looked.
    if (draft.line && /security-hub-ok:\s*\S/.test(texts.get(draft.file)?.split("\n").slice(Math.max(0, draft.line - 2), draft.line).join("\n") ?? "")) {
      excused++;
      continue;
    }
    const finding = finish(draft);
    // The same line twice in one file is two findings, and keeps its number while nothing above it changes.
    for (let n = 2; unique.has(finding.id); n++) finding.id = `${finding.id.split(".")[0]}.${n}`;
    unique.set(finding.id, finding);
  }
  const all = [...unique.values()].sort((a, b) => rank(a) - rank(b) || LANES.indexOf(a.lane) - LANES.indexOf(b.lane));
  const checks = Object.fromEntries(LANES.map((lane) => [lane, lanes[lane].check])) as Record<Lane, Check>;
  const notes: string[] = [];
  if (all.length > MOST) notes.push(`${count(all.length, "thing")} were found. The ${MOST} most serious are listed.`);
  if (excused) notes.push(`${count(excused, "finding")} left out, because the code says security-hub-ok there.`);
  const read = files.filter(({ text }) => text !== null).length;
  const large = files.filter(({ path, text, size }) => text === null && size > 1024 * 1024 && worthReading(path) && !/\.(png|jpe?g|gif|webp|avif|ico|pdf|mp4|mov|webm|mp3|wav|zip|gz|jar|exe|dll|so|woff2?|ttf|otf|eot|psd|ai|bin|onnx|pt|parquet)$/i.test(path)).length;
  if (large) notes.push(`${count(large, "file")} of more than 1 MB ${large === 1 ? "wasn't" : "weren't"} read.`);

  const findings = all.slice(0, MOST);
  return {
    verdict: verdictOf(findings, checks),
    findings,
    checks,
    files: files.map(({ path, size }): [string, number] => [path, size]).sort((a, b) => b[1] - a[1]).slice(0, 900),
    total: { files: files.length, bytes: files.reduce((sum, { size }) => sum + size, 0), read },
    notes,
  };
}

export async function scanRepo(repo: Pointed, onStep: (step: Step, bytes?: number) => void = () => {}): Promise<Report> {
  onStep("fetch");
  return inspect(await fetchRepo(repo, (bytes) => onStep("fetch", bytes)), { onStep });
}
