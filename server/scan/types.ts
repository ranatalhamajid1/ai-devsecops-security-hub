export const SEVERITIES = ["critical", "high", "medium", "low"] as const;
export type Severity = (typeof SEVERITIES)[number];
export const LANES = ["secret", "package", "code", "pipeline"] as const;
export type Lane = (typeof LANES)[number];

export type RepoFile = {
  path: string;
  size: number;
  /** Empty when the file is too big, not text, or part of a folder nobody writes by hand. */
  text: string | null;
};

export type Finding = {
  /** Stays the same between scans of the same repo, so a later scan can tell what is new. */
  id: string;
  lane: Lane;
  rule: string;
  title: string;
  severity: Severity;
  file: string;
  line: number | null;
  /** The line it was found on. Secrets are masked before they get here. */
  snippet: string | null;
  why: string;
  fix: string;
  cwe: string | null;
  links: string[];
  /** Why the severity is lower than usual, such as being in a test. */
  note: string | null;
};

export type Draft = Omit<Finding, "id" | "note" | "links" | "cwe" | "snippet"> & Partial<Pick<Finding, "note" | "links" | "cwe" | "snippet">> & {
  /** What makes this finding itself, when the line of code isn't enough. */
  key?: string;
};

/** done: everything was read. part: some was. none: there was nothing of this kind. failed: it couldn't run. */
export type Check = { state: "done" | "part" | "none" | "failed"; read: number; notes: string[] };
export type LaneResult = { findings: Draft[]; check: Check };

export const newCheck = (): Check => ({ state: "none", read: 0, notes: [] });
export const count = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;

export function lineOf(text: string, index: number) {
  let line = 1;
  for (let i = text.indexOf("\n"); i !== -1 && i < index; i = text.indexOf("\n", i + 1)) line++;
  return line;
}

export function lineText(text: string, line: number) {
  const found = text.split("\n", line)[line - 1]?.trim() ?? "";
  return found.length > 180 ? `${found.slice(0, 180)}…` : found;
}

/** clear: nothing found. look: something to improve. stop: something high or critical. */
export type Verdict = "clear" | "look" | "stop" | "unread";
export type Report = {
  verdict: Verdict;
  findings: Finding[];
  checks: Record<Lane, Check>;
  /** The biggest files, as [path, size], for the picture. */
  files: [string, number][];
  total: { files: number; bytes: number; read: number };
  notes: string[];
};
