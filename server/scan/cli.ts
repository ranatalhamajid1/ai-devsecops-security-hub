import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { LANE_NAMES, toSarif } from "./export.ts";
import { asText, LIMITS, worthReading } from "./fetch.ts";
import { inspect } from "./index.ts";
import { count, LANES, SEVERITIES, type RepoFile, type Severity } from "./types.ts";

const { positionals, values } = parseArgs({ allowPositionals: true, options: { "fail-on": { type: "string", default: "high" }, sarif: { type: "string" } } });
const root = path.resolve(positionals[0] ?? ".");
const limit = SEVERITIES.indexOf(values["fail-on"] as Severity);
if (limit === -1 && values["fail-on"] !== "never") {
  console.error(`--fail-on takes ${SEVERITIES.join(", ")} or never.`);
  process.exit(2);
}

/** Git's own list leaves out everything in .gitignore. A folder without Git is read as it is. */
function list() {
  try {
    return execFileSync("git", ["-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] }).split("\0").filter(Boolean);
  } catch {
    return fs.readdirSync(root, { recursive: true, encoding: "utf8" }).map((file) => file.split(path.sep).join("/")).filter((file) => !/(^|\/)(node_modules|\.git)(\/|$)/.test(file));
  }
}

const files = list().flatMap((file): RepoFile[] => {
  const stat = fs.lstatSync(path.join(root, file), { throwIfNoEntry: false });
  if (!stat?.isFile()) return [];
  return [{ path: file, size: stat.size, text: stat.size <= LIMITS.file && worthReading(file) ? asText(fs.readFileSync(path.join(root, file))) : null }];
});
const { findings, checks, notes } = await inspect(files);

for (const lane of LANES) {
  const { state, read, notes } = checks[lane];
  const mine = findings.filter((finding) => finding.lane === lane);
  console.log(`\n${LANE_NAMES[lane]}: ${state === "failed" ? "couldn't be checked" : state === "none" ? "nothing of this kind here" : !read ? "nothing here could be read" : `${mine.length ? `${mine.length} found` : "nothing found"} in ${count(read, lane === "package" ? "package" : "file")}`}`);
  for (const { severity, title, file, line, fix } of mine) console.log(`  ${severity.padEnd(8)} ${title}\n           ${file}${line ? `:${line}` : ""}\n           ${fix}`);
  for (const note of notes) console.log(`  Note: ${note}`);
}
for (const note of notes) console.log(note);
if (values.sarif) fs.writeFileSync(values.sarif, JSON.stringify(toSarif({ findings })));

const failed = LANES.filter((lane) => checks[lane].state === "failed");
const serious = findings.filter(({ severity }) => SEVERITIES.indexOf(severity) <= limit).length;
if (serious) console.log(`\n${count(serious, "finding")} at ${values["fail-on"]} or above.`);
// A check that couldn't run is not a pass.
process.exitCode = limit === -1 ? 0 : serious ? 1 : failed.length ? 2 : 0;
