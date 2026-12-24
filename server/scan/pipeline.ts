import { parse } from "yaml";
import { lineText, newCheck, type Draft, type LaneResult, type RepoFile } from "./types.ts";

type Step = { uses?: string; run?: string; with?: Record<string, unknown> };
type Workflow = { on?: unknown; permissions?: unknown; jobs?: Record<string, { uses?: string; permissions?: unknown; steps?: Step[] }> };

// Text that a stranger chooses, such as the title of their pull request.
const FROM_STRANGERS = /\$\{\{[^}]{0,200}(?:github\.event\.(?:issue|pull_request|comment|review|discussion|head_commit)[\w.]{0,60}\.(?:title|body|message|ref|label|name|email)|github\.head_ref)[^}]{0,200}\}\}/;

function workflow(path: string, text: string): Draft[] {
  const found: Draft[] = [];
  const flow = (parse(text) ?? {}) as Workflow;
  const lines = text.split("\n");
  const at = (words: string, from = 0) => Math.max(0, lines.findIndex((line, i) => i >= from && line.includes(words))) + 1;
  const add = (line: number, draft: Omit<Draft, "lane" | "file" | "line">) => found.push({ lane: "pipeline", file: path, line, snippet: lineText(text, line), ...draft });
  const jobs = Object.values(flow.jobs ?? {});
  const steps = jobs.flatMap((job) => job.steps ?? []);

  for (const uses of new Set([...steps, ...jobs].flatMap(({ uses }) => uses ?? []))) {
    const [action, ref = ""] = uses.split("@");
    if (/^(\.|docker:)/.test(uses) || /^(actions|github)\//.test(action) || /^[0-9a-f]{40}$/.test(ref)) continue;
    const moving = /^(main|master|develop|latest|HEAD)$/i.test(ref) || !ref;
    add(at(uses), { rule: "unpinned-action", title: `${action} can change without you knowing`, severity: moving ? "medium" : "low", why: `“${ref || "no version"}” can be pointed at different code at any time. If that project is ever taken over, its code runs in your pipeline with your secrets.`, fix: "Pin it to a full commit number, and write the version next to it in a comment.", cwe: "CWE-829" });
  }
  for (const [i, line] of lines.entries()) {
    const strangers = FROM_STRANGERS.exec(line);
    if (strangers && steps.some(({ run }) => run?.includes(strangers[0]))) add(i + 1, { rule: "script-injection", title: "A stranger's text goes into a command", severity: "high", why: "Someone can open a pull request with a command as its title or branch name, and your pipeline will run it.", fix: "Put the value in env: first, then use it in the script as a quoted variable, like \"$TITLE\".", cwe: "CWE-94" });
  }
  const triggers = JSON.stringify(flow.on ?? {});
  if (triggers.includes("pull_request_target") && steps.some((step) => step.uses?.startsWith("actions/checkout") && /head/.test(JSON.stringify(step.with ?? {})))) {
    add(at("pull_request_target"), { rule: "untrusted-checkout", title: "Runs strangers' code with your secrets", severity: "critical", why: "pull_request_target gives access to the repo's secrets, and this workflow then checks out the code of whoever opened the pull request.", fix: "Use pull_request instead, or don't check out their code here.", cwe: "CWE-829" });
  }
  if (flow.permissions === "write-all" || jobs.some((job) => job.permissions === "write-all")) add(at("write-all"), { rule: "write-all", title: "The pipeline may change everything", severity: "medium", why: "Any action in it could rewrite your code or releases.", fix: "List only what it needs, such as contents: read.", cwe: "CWE-250" });
  else if (jobs.length && flow.permissions === undefined && !jobs.every((job) => job.permissions !== undefined)) add(1, { rule: "no-permissions", title: "The pipeline doesn't say what it may change", severity: "low", why: "Older repos then give every action the right to write to the code.", fix: "Add permissions: contents: read at the top.", cwe: "CWE-250" });
  return found;
}

function dockerfile(path: string, text: string): Draft[] {
  const found: Draft[] = [];
  const add = (line: number, draft: Omit<Draft, "lane" | "file" | "line">) => found.push({ lane: "pipeline", file: path, line, snippet: lineText(text, line), ...draft });
  const lines = text.replaceAll("\\\r\n", "\\\n").split("\n");
  const stages = new Set<string>();
  let user = "";
  let last = 1;
  for (const [i, raw] of lines.entries()) {
    const [, word = "", rest = ""] = /^\s*([A-Za-z]+)\s+(.*)$/.exec(raw) ?? [];
    switch (word.toUpperCase()) {
      case "FROM": {
        const [, image = "", stage] = /^(?:--\S+\s+)?(\S+)(?:\s+as\s+(\S+))?/i.exec(rest) ?? [];
        [user, last] = ["", i + 1];
        if (!stages.has(image) && image !== "scratch" && !image.includes("$") && !image.includes("@") && (!/:[^/]+$/.test(image) || image.endsWith(":latest"))) add(i + 1, { rule: "moving-image", title: "The base image can change on its own", severity: "low", why: `“${image}” is whatever was published last, so the same Dockerfile can build something different tomorrow.`, fix: "Name a version, such as node:24-slim.", cwe: "CWE-1357" });
        if (/distroless|nonroot|unprivileged/.test(image)) user = "nonroot";
        if (stage) stages.add(stage);
        break;
      }
      case "USER":
        user = rest.trim();
        break;
      case "ENV":
      case "ARG":
        if (/\b\w*(PASSWORD|SECRET|TOKEN|API_?KEY)\w*[= ]\s*["']?(?!\$|["'\s]|changeme)[^\s"']{4,}/i.test(rest)) add(i + 1, { rule: "secret-in-image", title: "A secret is baked into the image", severity: "high", why: "Anyone who can download the image can read it, even if a later step deletes it.", fix: "Pass it when the container starts, or use a build secret (RUN --mount=type=secret).", cwe: "CWE-798", snippet: lineText(raw.replace(/([= ]\s*["']?)[^\s"'=]{4,}/g, "$1••••••••"), 1) });
        break;
    }
    if (/\b(curl|wget)\b[^|]{0,300}\|\s*(sudo\s+)?(ba|z)?sh\b/.test(raw)) add(i + 1, { rule: "pipe-to-shell", title: "Runs a script straight from the internet", severity: "medium", why: "If that address is ever taken over, its new script runs in your build.", fix: "Download a fixed version, compare its checksum, then run it.", cwe: "CWE-494" });
  }
  if (stages.size + 1 && lines.some((line) => /^\s*FROM\s/i.test(line)) && /^(|root|0)(:|$)/.test(user)) add(last, { rule: "runs-as-root", title: "The container runs as root", severity: "medium", why: "If someone breaks into the app, they control the whole container and have an easier way out of it.", fix: "Add a USER line for an ordinary user, such as USER node, before the app starts.", cwe: "CWE-250" });
  return found;
}

function compose(path: string, text: string): Draft[] {
  const found: Draft[] = [];
  for (const [i, line] of text.split("\n").entries()) {
    const add = (draft: Omit<Draft, "lane" | "file" | "line">) => found.push({ lane: "pipeline", file: path, line: i + 1, snippet: line.trim().slice(0, 180), ...draft });
    if (/^\s*privileged:\s*true/.test(line)) add({ rule: "privileged", title: "A container has full control of its host", severity: "high", why: "privileged: true removes the wall between the container and the computer it runs on.", fix: "Remove it, and add only the single capability it needs with cap_add.", cwe: "CWE-250" });
    if (/docker\.sock/.test(line)) add({ rule: "docker-socket", title: "A container can control Docker", severity: "medium", why: "Whoever breaks into it can start any other container, which is the same as having root on the host.", fix: "Remove the docker.sock line, or put a proxy in front that allows only what's needed.", cwe: "CWE-250" });
  }
  return found;
}

export function findPipeline(files: RepoFile[]): LaneResult {
  const findings: Draft[] = [];
  const check = newCheck();
  for (const { path, text } of files) {
    const read = /^\.github\/workflows\/[^/]+\.ya?ml$/.test(path) ? workflow : /(^|\/)(Dockerfile|Containerfile)(\.[\w-]+)?$|\.dockerfile$/i.test(path) ? dockerfile : /(^|\/)(docker-)?compose[\w.-]*\.ya?ml$/.test(path) ? compose : null;
    if (!read || text === null) continue;
    try {
      if (text.length > 200_000) throw new Error("Nobody writes one this long.");
      findings.push(...read(path, text));
      check.read++;
      if (check.state === "none") check.state = "done";
    } catch {
      check.state = "part";
      check.notes.push(`${path} couldn't be understood.`);
    }
  }
  if (files.some(({ path }) => /^\.gitlab-ci\.yml$|(^|\/)Jenkinsfile$|^\.circleci\//.test(path))) {
    if (check.state === "done") check.state = "part";
    check.notes.push("Only GitHub Actions, Dockerfiles and Compose files are read. This repo also has another kind of pipeline.");
  }
  return { findings, check };
}
