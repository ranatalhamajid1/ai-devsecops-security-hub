import type { Report } from "../../server/scan/types.ts";
import type { Finding, Severity } from "../../server/scan/types.ts";

export type SeenFinding = Finding & { accepted: string | null; isNew: boolean };
export type SeenReport = Omit<Report, "findings"> & { findings: SeenFinding[]; open: Record<Severity, number> };
export type Repo = { id: string; host: string; owner: string; name: string; branch: string };
export type Scan = {
  id: string;
  state: "waiting" | "running" | "done" | "failed";
  problem: string | null;
  commit: string;
  startedAt: number;
  endedAt: number | null;
  repo: Repo;
  ahead?: number;
  progress?: { step: "fetch" | "secret" | "package" | "code" | "pipeline"; bytes: number } | null;
  report?: SeenReport;
  before?: { id: string; at: number; gone: Pick<Finding, "id" | "title" | "file" | "severity">[] } | null;
};
export type ListedScan = { id: string; state: Scan["state"]; at: number; commit: string; verdict?: Report["verdict"]; open?: Record<Severity, number> };
export type ListedRepo = Repo & { scans: ListedScan[] };
export type User = { email: string | null; guest: boolean } | null;

export class Refused extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function api<T = void>(method: string, path: string, body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api${path}`, { method, headers: { "Content-Type": "application/json" }, body: method === "GET" ? undefined : JSON.stringify(body ?? {}) });
  } catch {
    throw new Refused(0, "Can't reach the server. Check your connection and try again.");
  }
  const answer = await response.json().catch(() => null);
  if (!response.ok) throw new Refused(response.status, answer?.error ?? "The server isn't answering properly. Try again in a minute.");
  return answer;
}

export const count = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;

export function ago(at: number) {
  const minutes = Math.round((Date.now() - at) / 60_000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${count(minutes, "minute")} ago`;
  if (minutes < 60 * 24) return `${count(Math.round(minutes / 60), "hour")} ago`;
  return new Date(at).toLocaleDateString("en", { day: "numeric", month: "short", year: "numeric" });
}
