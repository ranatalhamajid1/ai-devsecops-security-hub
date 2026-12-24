import { parse } from "yaml";
import { count, newCheck, SEVERITIES, type Draft, type LaneResult, type RepoFile, type Severity } from "./types.ts";

export type Package = { name: string; version: string; ecosystem: string; file: string; dev: boolean };
type Reader = { file: RegExp; ecosystem: string; read: (text: string) => { name: string; version: string; dev?: boolean }[] };

const blocks = (text: string) => [...text.matchAll(/\[\[package\]\]\s*\nname = "([^"]+)"\s*\nversion = "([^"]+)"/g)].map(([, name, version]) => ({ name, version }));

type Old = Record<string, { version?: string; dev?: boolean; dependencies?: Old }>;
const older = (list: Old = {}): { name: string; version: string; dev?: boolean }[] =>
  Object.entries(list).flatMap(([name, { version = "", dev, dependencies }]) => [{ name, version, dev }, ...older(dependencies)]);

const READERS: Reader[] = [
  {
    file: /(^|\/)(package-lock|npm-shrinkwrap)\.json$/,
    ecosystem: "npm",
    read(text) {
      const lock = JSON.parse(text);
      if (!lock.packages) return older(lock.dependencies);
      return Object.entries<{ name?: string; version?: string; dev?: boolean; devOptional?: boolean; link?: boolean }>(lock.packages)
        .filter(([path, entry]) => path.includes("node_modules/") && !entry.link)
        .map(([path, entry]) => ({ name: entry.name ?? path.split("node_modules/").pop()!, version: entry.version ?? "", dev: entry.dev || entry.devOptional }));
    },
  },
  {
    file: /(^|\/)yarn\.lock$/,
    ecosystem: "npm",
    read: (text) => [...text.matchAll(/^"?((?:@[^/\s"]+\/)?[^@\s"]+)@[^\n]*:\n\s+version:?\s+"?([^"\s]+)/gm)].map(([, name, version]) => ({ name, version })),
  },
  {
    file: /(^|\/)pnpm-lock\.yaml$/,
    ecosystem: "npm",
    read: (text) =>
      Object.entries<{ dev?: boolean }>(parse(text)?.packages ?? {}).flatMap(([key, entry]) => {
        const match = /^\/?((?:@[^/]+\/)?[^@/]+)[@/]([^(_]+)/.exec(key);
        return match ? [{ name: match[1], version: match[2], dev: entry?.dev }] : [];
      }),
  },
  { file: /(^|\/)requirements[\w.-]*\.txt$/, ecosystem: "PyPI", read: (text) => [...text.matchAll(/^[ \t]*([\w.-]+)(?:\[[^\]\n]*\])?[ \t]*==[ \t]*([\w.!+-]+)/gm)].map(([, name, version]) => ({ name, version })) },
  { file: /(^|\/)(poetry|uv)\.lock$/, ecosystem: "PyPI", read: blocks },
  { file: /(^|\/)Pipfile\.lock$/, ecosystem: "PyPI", read: (text) => { const lock = JSON.parse(text); return (["default", "develop"] as const).flatMap((part) => Object.entries<{ version?: string }>(lock[part] ?? {}).map(([name, { version = "" }]) => ({ name, version: version.replace("==", ""), dev: part === "develop" }))); } },
  { file: /(^|\/)Cargo\.lock$/, ecosystem: "crates.io", read: blocks },
  { file: /(^|\/)go\.mod$/, ecosystem: "Go", read: (text) => [...text.matchAll(/^[ \t]*(?:require[ \t]+)?([^\s/]+\/\S+)[ \t]+v([^\s/]+)/gm)].map(([, name, version]) => ({ name, version })) },
  { file: /(^|\/)composer\.lock$/, ecosystem: "Packagist", read: (text) => { const lock = JSON.parse(text); return ([["packages", false], ["packages-dev", true]] as const).flatMap(([part, dev]) => (lock[part] ?? []).map((entry: { name: string; version: string }) => ({ name: entry.name, version: entry.version.replace(/^v/, ""), dev }))); } },
  { file: /(^|\/)Gemfile\.lock$/, ecosystem: "RubyGems", read: (text) => [...text.matchAll(/^ {4}([\w.-]+) \(([\w.]+)[^)]*\)$/gm)].map(([, name, version]) => ({ name, version })) },
];

const WITHOUT_LOCK: [RegExp, string, RegExp][] = [
  [/(^|\/)package\.json$/, "package.json", /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$/],
  [/(^|\/)pyproject\.toml$/, "pyproject.toml", /(^|\/)(poetry\.lock|uv\.lock|Pipfile\.lock|requirements[\w.-]*\.txt)$/],
  [/(^|\/)(pom\.xml|build\.gradle(\.kts)?)$/, "Java build files", /$^/],
  [/\.csproj$/, ".NET project files", /$^/],
];

const LOOSE = /^[ \t]*[\w.-]+(?:\[[^\]\n]*\])?[ \t]*(?:[<>~!]=?|$|#)/gm;

export function readPackages(files: RepoFile[]) {
  const found = new Map<string, Package>();
  const check = newCheck();
  for (const { path, text } of files) {
    const reader = READERS.find(({ file }) => file.test(path));
    if (!reader) continue;
    try {
      if (text === null) throw new Error("not read");
      for (const { name, version, dev = false } of reader.read(text)) {
        if (!name || !/^\d/.test(version)) continue;
        const key = `${reader.ecosystem}/${name}@${version}`;
        const seen = found.get(key);
        if (!seen) found.set(key, { name, version, ecosystem: reader.ecosystem, file: path, dev });
        else seen.dev &&= dev;
      }
      const loose = /requirements[\w.-]*\.txt$/.test(path) ? (text.match(LOOSE) ?? []).length : 0;
      if (loose) check.notes.push(`${path} doesn't give an exact version for ${count(loose, "package")}, so ${loose === 1 ? "it wasn't" : "they weren't"} checked. pip freeze writes exact versions.`);
      check.state = check.state === "part" || loose ? "part" : "done";
    } catch {
      check.state = "part";
      check.notes.push(`${path} couldn't be read.`);
    }
  }
  for (const [kind, name, lock] of WITHOUT_LOCK) {
    if (files.some(({ path }) => kind.test(path)) && !files.some(({ path }) => lock.test(path))) {
      check.notes.push(`${name} ${/s$/.test(name) ? "don't" : "doesn't"} say exactly which versions are installed, and there's no lock file, so those packages weren't checked.`);
      if (check.state === "done") check.state = "part";
    }
  }
  check.read = found.size;
  return { packages: [...found.values()], check };
}

type Range = { type: string; events: { introduced?: string; fixed?: string; last_affected?: string }[] };
export type Advisory = {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  withdrawn?: string;
  database_specific?: { severity?: string; cwe_ids?: string[] };
  severity?: { type: string; score: string }[];
  affected?: { package?: { name: string; ecosystem: string }; ranges?: Range[] }[];
};

const API = "https://api.osv.dev/v1";
const known = new Map<string, Advisory>();

async function ask<T>(path: string, body?: unknown): Promise<T> {
  const response = await fetch(`${API}${path}`, { method: body ? "POST" : "GET", body: body ? JSON.stringify(body) : undefined, headers: { "Content-Type": "application/json" }, signal: AbortSignal.timeout(20_000) });
  if (!response.ok) throw new Error(`OSV answered ${response.status}`);
  return response.json() as Promise<T>;
}

export type Lookup = (packages: Package[]) => Promise<{ matches: Map<Package, Advisory[]>; missed: number }>;

/** Asks OSV.dev, the open database of known holes, about each exact version. */
export const askOsv: Lookup = async (packages) => {
  const ids = new Map<Package, string[]>();
  for (let i = 0; i < packages.length; i += 1000) {
    const part = packages.slice(i, i + 1000);
    const { results } = await ask<{ results: { vulns?: { id: string }[] }[] }>("/querybatch", { queries: part.map(({ name, version, ecosystem }) => ({ package: { name, ecosystem }, version })) });
    results.forEach(({ vulns }, n) => vulns && ids.set(part[n], vulns.map(({ id }) => id)));
  }
  const wanted = [...new Set([...ids.values()].flat())].filter((id) => !known.has(id));
  let missed = Math.max(0, wanted.length - 500);
  const queue = wanted.slice(0, 500);
  await Promise.all(
    Array.from({ length: 16 }, async () => {
      for (let id = queue.pop(); id; id = queue.pop()) {
        try {
          if (known.size > 3000) known.clear();
          known.set(id, await ask<Advisory>(`/vulns/${encodeURIComponent(id)}`));
        } catch {
          missed++;
        }
      }
    }),
  );
  return { matches: new Map([...ids].map(([entry, list]) => [entry, list.flatMap((id) => known.get(id) ?? [])])), missed };
};

const numbers = (version: string) => version.split(/[-+]/)[0].split(".").map((part) => parseInt(part, 10) || 0);
export function compare(a: string, b: string) {
  const [left, right] = [numbers(a), numbers(b)];
  for (let i = 0; i < Math.max(left.length, right.length); i++) if ((left[i] ?? 0) !== (right[i] ?? 0)) return (left[i] ?? 0) - (right[i] ?? 0);
  return Number(b.includes("-")) - Number(a.includes("-"));
}

/** The CVSS 3 score, for advisories that give only the measurements behind it. */
export function cvss3(vector: string) {
  const v = Object.fromEntries(vector.split("/").map((part) => part.split(":")));
  const changed = v.S === "C";
  const impacts = [v.C, v.I, v.A].map((level) => ({ H: 0.56, L: 0.22 })[level as string] ?? 0);
  const base = 1 - impacts.reduce((left, impact) => left * (1 - impact), 1);
  const impact = changed ? 7.52 * (base - 0.029) - 3.25 * (base - 0.02) ** 15 : 6.42 * base;
  const access = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[v.AV as string] ?? 0;
  const effort = { L: 0.77, H: 0.44 }[v.AC as string] ?? 0;
  const rights = v.PR === "N" ? 0.85 : v.PR === "L" ? (changed ? 0.68 : 0.62) : changed ? 0.5 : 0.27;
  const ease = 8.22 * access * effort * rights * (v.UI === "N" ? 0.85 : 0.62);
  return impact <= 0 ? 0 : Math.ceil(Math.min(changed ? 1.08 * (impact + ease) : impact + ease, 10) * 10 - 1e-6) / 10;
}

function severityOf(advisory: Advisory): Severity {
  if (advisory.id.startsWith("MAL-")) return "critical";
  const said = { CRITICAL: "critical", HIGH: "high", MODERATE: "medium", MEDIUM: "medium", LOW: "low" }[advisory.database_specific?.severity?.toUpperCase() ?? ""];
  if (said) return said as Severity;
  const vector = advisory.severity?.find(({ type }) => type === "CVSS_V3")?.score;
  if (!vector) return "medium";
  const score = cvss3(vector);
  return score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 ? "medium" : "low";
}

/** The first safe version after this one, if there is one. */
function fixedIn(advisory: Advisory, entry: Package) {
  return (advisory.affected ?? [])
    .filter((item) => item.package?.name.toLowerCase() === entry.name.toLowerCase())
    .flatMap((item) => (item.ranges ?? []).filter(({ type }) => type !== "GIT").flatMap(({ events }) => events.flatMap(({ fixed }) => fixed ?? [])))
    .filter((version) => compare(version, entry.version) > 0)
    .sort(compare)[0];
}

export async function findPackages(files: RepoFile[], lookup: Lookup = askOsv): Promise<LaneResult> {
  const { packages, check } = readPackages(files);
  if (!packages.length) return { findings: [], check };
  let answer: Awaited<ReturnType<Lookup>>;
  try {
    answer = await lookup(packages);
  } catch {
    check.state = "failed";
    check.notes.push("The database of known holes (OSV.dev) didn't answer, so packages weren't checked. Scan again later.");
    return { findings: [], check };
  }
  if (answer.missed) {
    check.state = "part";
    check.notes.push(`Details of ${count(answer.missed, "known hole")} couldn't be fetched.`);
  }
  const findings = [...answer.matches].flatMap(([entry, all]): Draft[] => {
    // The same hole is often listed by several databases under different numbers.
    const seen = new Set<string>();
    const advisories = all
      .filter((advisory) => !advisory.withdrawn)
      .sort((a, b) => Number(b.id.startsWith("GHSA")) - Number(a.id.startsWith("GHSA")))
      .filter(({ id, aliases = [] }) => {
        const names = [id, ...aliases];
        const repeat = names.some((name) => seen.has(name));
        names.forEach((name) => seen.add(name));
        return !repeat;
      })
      .sort((a, b) => SEVERITIES.indexOf(severityOf(a)) - SEVERITIES.indexOf(severityOf(b)));
    if (!advisories.length) return [];
    const [worst] = advisories;
    const fixes = advisories.map((advisory) => fixedIn(advisory, entry));
    const best = fixes.filter((fix) => typeof fix === "string").sort(compare).pop();
    const summary = (advisory: Advisory) => (advisory.summary ?? advisory.details ?? advisory.id).split("\n")[0].replaceAll("`", "").slice(0, 200).replace(/\.$/, "");
    const malicious = worst.id.startsWith("MAL-");
    return [
      {
        lane: "package",
        rule: worst.id,
        title: malicious ? `${entry.name} ${entry.version} is a malicious package` : `${entry.name} ${entry.version} has ${count(advisories.length, "known hole")}`,
        severity: severityOf(worst),
        file: entry.file,
        line: null,
        why: `${advisories.slice(0, 3).map(summary).join(". ")}.${advisories.length > 3 ? ` And ${advisories.length - 3} more.` : ""}`,
        fix: malicious
          ? "Remove it now, and change every password and key on any computer that installed it."
          : best
            ? `Update to ${best} or newer.${fixes.some((fix) => !fix) ? " Some of these holes have no fixed version yet." : ""}`
            : "No version fixes this yet. See if you can do without the package.",
        cwe: worst.database_specific?.cwe_ids?.[0] ?? null,
        links: advisories.slice(0, 6).map(({ id }) => `https://osv.dev/vulnerability/${id}`),
        note: entry.dev ? "Used only while developing, so it counts one step lower." : null,
        key: `${entry.name}@${entry.version}`,
      },
    ];
  });
  return { findings, check };
}
