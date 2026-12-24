import { newId, type User } from "./accounts.ts";
import { all, one, run } from "./db.ts";
import { Problem } from "./problem.ts";
import { findCommit, readAddress, type Pointed } from "./scan/fetch.ts";
import { verdictOf, type Step } from "./scan/index.ts";
import { scanApart } from "./scan/apart.ts";
import { SEVERITIES, type Finding, type Report, type Severity } from "./scan/types.ts";

type RepoRow = { id: string; host: Pointed["host"]; owner: string; name: string; branch: string };
type ScanRow = { id: string; repo_id: string; commit_hash: string; state: "waiting" | "running" | "done" | "failed"; problem: string | null; report: string | null; started_at: number; ended_at: number | null };

/** What reaches other computers. Tests put their own in its place. */
export const outside = { findCommit, scan: scanApart };

// One needs up to 400 MB for a big repo, so a small server does them one after another.
const AT_ONCE = Number(process.env.SCANS_AT_ONCE) || 1;
const MOST_WAITING = 20;
const waiting: { id: string; repo: Pointed }[] = [];
const running = new Map<string, { step: Step; bytes: number }>();

const settle = (id: string, state: "done" | "failed", { report = null, problem = null }: { report?: string | null; problem?: string | null }) =>
  run("UPDATE scans SET state = ?, report = ?, problem = ?, ended_at = ? WHERE id = ?", state, report, problem, Date.now(), id);

function startNext() {
  while (running.size < AT_ONCE && waiting.length) {
    const { id, repo } = waiting.shift()!;
    running.set(id, { step: "fetch", bytes: 0 });
    run("UPDATE scans SET state = 'running' WHERE id = ?", id);
    outside.scan(repo, (step, bytes = 0) => running.set(id, { step, bytes }))
      .then((report) => settle(id, "done", { report: JSON.stringify(report) }))
      .catch((error) => {
        if (!(error instanceof Problem)) console.error(error);
        settle(id, "failed", { problem: error instanceof Problem ? error.message : "Something went wrong while scanning. Try again." });
      })
      .finally(() => {
        running.delete(id);
        startNext();
      });
  }
}

/** Scans live in memory while they run, so any that a restart cut off are marked as stopped. */
export const stopUnfinished = () => run("UPDATE scans SET state = 'failed', problem = 'The server restarted during this scan. Scan again.', ended_at = ? WHERE state IN ('waiting', 'running')", Date.now());

export const lookUp = (body: Record<string, unknown> | undefined) => outside.findCommit(readAddress(body?.address, body?.branch));

export function start(user: User, { host, owner, name, branch, commit }: Pointed) {
  if (waiting.length >= MOST_WAITING) throw new Problem(503, "Too many scans are waiting right now. Try again in a few minutes.");
  run("INSERT INTO repos (id, user_id, host, owner, name, branch) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING", newId(), user.id, host, owner, name, branch);
  const repo = one<RepoRow>("SELECT * FROM repos WHERE user_id = ? AND host = ? AND owner = ? AND name = ? AND branch = ?", user.id, host, owner, name, branch)!;
  const busy = one<{ id: string }>("SELECT id FROM scans WHERE repo_id = ? AND state IN ('waiting', 'running')", repo.id);
  if (busy) return busy.id;
  const id = newId();
  run("INSERT INTO scans (id, repo_id, commit_hash, started_at) VALUES (?, ?, ?, ?)", id, repo.id, commit, Date.now());
  waiting.push({ id, repo: { host, owner, name, branch, commit } });
  startNext();
  return id;
}

const reportOf = (row: Pick<ScanRow, "report">): Report => JSON.parse(row.report!);
const acceptedIn = (repoId: string) => new Map(all<{ finding_id: string; reason: string }>("SELECT finding_id, reason FROM accepted WHERE repo_id = ?", repoId).map(({ finding_id, reason }) => [finding_id, reason]));
const tally = (findings: Finding[]) => Object.fromEntries(SEVERITIES.map((severity) => [severity, findings.filter((finding) => finding.severity === severity).length])) as Record<Severity, number>;

function sum(report: Report, accepted: Map<string, string>) {
  const open = report.findings.filter(({ id }) => !accepted.has(id));
  return { verdict: verdictOf(open, report.checks), open: tally(open) };
}

function mine(user: User | null | undefined, id: string) {
  const scan = user && one<ScanRow>("SELECT scans.* FROM scans JOIN repos ON repos.id = repo_id WHERE scans.id = ? AND user_id = ?", id, user.id);
  if (!scan) throw new Problem(404, "There's no scan here, or it isn't yours. Guests' scans are kept until their browser forgets them.");
  return { scan, repo: one<RepoRow>("SELECT * FROM repos WHERE id = ?", scan.repo_id)! };
}

export function read(user: User | null | undefined, id: string) {
  const { scan, repo } = mine(user, id);
  const about = { id, state: scan.state, problem: scan.problem, commit: scan.commit_hash, startedAt: scan.started_at, endedAt: scan.ended_at, repo: { id: repo.id, host: repo.host, owner: repo.owner, name: repo.name, branch: repo.branch } };
  if (scan.state === "waiting") return { ...about, ahead: waiting.findIndex((each) => each.id === id) };
  if (scan.state !== "done") return { ...about, progress: running.get(id) ?? null };
  const report = reportOf(scan);
  const accepted = acceptedIn(repo.id);
  const before = one<ScanRow>("SELECT * FROM scans WHERE repo_id = ? AND state = 'done' AND started_at < ? ORDER BY started_at DESC LIMIT 1", repo.id, scan.started_at);
  const now = new Set(report.findings.map((finding) => finding.id));
  const then = before && reportOf(before).findings;
  const old = new Set(then?.map((finding) => finding.id));
  return {
    ...about,
    report: { ...report, ...sum(report, accepted), findings: report.findings.map((finding) => ({ ...finding, accepted: accepted.get(finding.id) ?? null, isNew: Boolean(then) && !old.has(finding.id) })) },
    before: then ? { id: before.id, at: before.started_at, gone: then.filter((finding) => !now.has(finding.id)).map(({ id, title, file, severity }) => ({ id, title, file, severity })) } : null,
  };
}

export function readForExport(user: User | null | undefined, id: string) {
  const { scan, repo } = mine(user, id);
  if (scan.state !== "done") throw new Problem(409, "This scan isn't finished.");
  const accepted = acceptedIn(repo.id);
  const report = reportOf(scan);
  return { about: { name: `${repo.owner}/${repo.name}`, branch: repo.branch, commit: scan.commit_hash }, report: { ...report, findings: report.findings.filter((finding) => !accepted.has(finding.id)) } };
}

export function readFinding(user: User | null | undefined, id: string, findingId: string) {
  const { scan, repo } = mine(user, id);
  const finding = scan.state === "done" && reportOf(scan).findings.find((each) => each.id === findingId);
  if (!finding) throw new Problem(404, "That finding isn't in this scan.");
  return { finding, repo };
}

export function accept(user: User | null | undefined, id: string, findingId: string, reason: unknown) {
  const { finding, repo } = readFinding(user, id, findingId);
  const text = typeof reason === "string" ? reason.replace(/\s+/g, " ").trim() : "";
  if (!text || text.length > 200) throw new Problem(400, "Say why it's all right to leave, in up to 200 characters.");
  run("INSERT INTO accepted (repo_id, finding_id, reason, at) VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET reason = excluded.reason, at = excluded.at", repo.id, finding.id, text, Date.now());
}
export function unaccept(user: User | null | undefined, id: string, findingId: string) {
  const { repo } = mine(user, id);
  run("DELETE FROM accepted WHERE repo_id = ? AND finding_id = ?", repo.id, findingId);
}

export function list(user: User | null | undefined) {
  if (!user) return [];
  return all<RepoRow>("SELECT * FROM repos WHERE user_id = ?", user.id)
    .map(({ id, host, owner, name, branch }) => {
      const accepted = acceptedIn(id);
      const scans = all<ScanRow>("SELECT * FROM scans WHERE repo_id = ? ORDER BY started_at DESC, rowid DESC LIMIT 10", id).map((scan) => ({ id: scan.id, state: scan.state, at: scan.started_at, commit: scan.commit_hash, ...(scan.state === "done" && sum(reportOf(scan), accepted)) }));
      return { id, host, owner, name, branch, scans };
    })
    .filter(({ scans }) => scans.length)
    .sort((a, b) => b.scans[0].at - a.scans[0].at);
}

export function forget(user: User | null | undefined, repoId: string) {
  if (!user || !run("DELETE FROM repos WHERE id = ? AND user_id = ?", repoId, user.id).changes) throw new Problem(404, "That repo isn't in your list.");
}
