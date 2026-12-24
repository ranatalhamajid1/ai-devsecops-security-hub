import { count, lineOf, lineText, newCheck, type Draft, type LaneResult, type RepoFile, type Severity } from "./types.ts";

type Rule = { rule: string; name: string; find: RegExp; severity: Severity; fix: string };

const REVOKE = "Treat it as stolen: cancel it where it was issued and make a new one. Keep the new one in an environment variable or a secret store. Deleting the line isn't enough, because Git keeps the old version.";

// Shapes that the companies issuing these keys publish. Matching one is rarely a coincidence.
const RULES: Rule[] = [
  { rule: "private-key", name: "A private key", find: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----[\w+/=\\\s]{40}/g, severity: "critical", fix: REVOKE },
  { rule: "aws-key", name: "An AWS access key", find: /\b(?:AKIA|ASIA)[A-Z2-7]{16}\b/g, severity: "critical", fix: REVOKE },
  { rule: "github-token", name: "A GitHub token", find: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/g, severity: "critical", fix: REVOKE },
  { rule: "gitlab-token", name: "A GitLab token", find: /\bglpat-[\w-]{20,}\b/g, severity: "critical", fix: REVOKE },
  { rule: "stripe-key", name: "A live Stripe key", find: /\b[sr]k_live_[A-Za-z0-9]{20,}\b/g, severity: "critical", fix: REVOKE },
  { rule: "anthropic-key", name: "An Anthropic API key", find: /\bsk-ant-[\w-]{40,}\b/g, severity: "critical", fix: REVOKE },
  { rule: "openai-key", name: "An OpenAI API key", find: /\bsk-(?:proj-|svcacct-)?(?!ant-)[A-Za-z0-9_-]{0,120}T3BlbkFJ[A-Za-z0-9_-]{16,}\b/g, severity: "critical", fix: REVOKE },
  { rule: "slack-token", name: "A Slack token", find: /\bxox[abprs]-[A-Za-z0-9-]{20,}\b/g, severity: "critical", fix: REVOKE },
  { rule: "slack-webhook", name: "A Slack webhook address", find: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{20,}/g, severity: "high", fix: REVOKE },
  { rule: "sendgrid-key", name: "A SendGrid key", find: /\bSG\.[\w-]{20,24}\.[\w-]{40,46}\b/g, severity: "critical", fix: REVOKE },
  { rule: "npm-token", name: "An npm token", find: /\bnpm_[A-Za-z0-9]{36}\b/g, severity: "critical", fix: REVOKE },
  { rule: "google-key", name: "A Google API key", find: /\bAIza[\w-]{35}\b/g, severity: "medium", fix: "Some Google keys, such as Firebase's, are meant to be public. Check which one this is. Limit it to your own sites in Google Cloud, or cancel it if it was meant to be secret." },
  { rule: "database-address", name: "A database address with its password", find: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?):\/\/[^\s:@/"'`]*:([^\s@/"'`]{3,})@(?!localhost|127\.|0\.0\.0\.0|host\.docker|(?:db|postgres|mysql|mongo|redis|database)[:/])[^\s"'`]+/g, severity: "critical", fix: "Change the database password, then read the address from an environment variable." },
];

const ASSIGNED = /\b([\w-]{0,40}(?:password|passwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|private[_-]?key)[\w-]{0,40})["']?\s*[:=]\s*(["'`])([^"'`\s]{12,200})\2/gi;
const MADE_UP = /example|sample|change[-_]?me|your[-_]|placeholder|dummy|replace|insert|todo|xxxx|\*\*\*|\.\.\.|<[^>]*>|\$\{|\{\{|%\(|^(.)\1+$|test|fake|mock|demo|localhost|pass|pwd|secret|undefined|not[-_]?set|123456|abcdef/i;
const LOCK = /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|[\w.-]+\.lock|go\.sum|composer\.lock)$/;

/** How random a text looks, in bits per letter. English is near 3 and random keys are above 3.5. */
export function randomness(text: string) {
  const seen = new Map<string, number>();
  for (const letter of text) seen.set(letter, (seen.get(letter) ?? 0) + 1);
  return -[...seen.values()].reduce((sum, n) => sum + (n / text.length) * Math.log2(n / text.length), 0);
}

/** Shows enough to recognise a key and not enough to use it. */
export const mask = (secret: string) => `${secret.slice(0, Math.min(4, Math.floor(secret.length / 4)))}${"•".repeat(8)}`;

const show = (text: string, line: number, secret: string) => lineText(text.split("\n", line)[line - 1].replaceAll(secret, mask(secret)), 1);

/** Enough for anyone to act on, and a file made to waste time can't. */
const MOST_IN_A_FILE = 25;
function* first<T>(items: Iterable<T>, most: number) {
  let n = 0;
  for (const item of items) {
    if (n++ >= most) return;
    yield item;
  }
}

export function findSecrets(files: RepoFile[]): LaneResult {
  const findings: Draft[] = [];
  const check = newCheck();
  for (const { path, text } of files) {
    if (text === null || LOCK.test(path)) continue;
    check.read++;
    const taken: [number, number][] = [];
    for (const { rule, name, find, severity, fix } of RULES) {
      for (const match of first(text.matchAll(find), MOST_IN_A_FILE)) {
        const secret = match[1] ?? match[0];
        if (MADE_UP.test(secret.replace(/^-----BEGIN[^\n]*/, "")) && rule !== "private-key") continue;
        taken.push([match.index, match.index + match[0].length]);
        const line = lineOf(text, match.index);
        findings.push({ lane: "secret", rule, title: `${name} is in the code`, severity, file: path, line, snippet: rule === "private-key" ? secret.split("\n")[0].slice(0, 60) : show(text, line, secret), why: "Anyone who can see this repo can copy it and use it. Bots search new commits for keys within minutes.", fix, cwe: "CWE-798", key: mask(secret) });
      }
    }
    // Documents are full of made-up passwords, so there only the exact shapes above count.
    if (/\.(md|mdx|rst)$/i.test(path)) continue;
    for (const match of first(text.matchAll(ASSIGNED), 400)) {
      const [, label, , secret] = match;
      if (taken.some(([from, to]) => match.index < to && match.index + match[0].length > from)) continue;
      if (MADE_UP.test(secret) || randomness(secret) < 3.5 || /^(https?:|\/|\.|#|[a-z]+(?:[-_.][a-z]+)+$|[A-Z_]+$)/.test(secret) || !/\d/.test(secret)) continue;
      const line = lineOf(text, match.index);
      findings.push({ lane: "secret", rule: "written-in-secret", title: `“${label}” looks like a real secret`, severity: "high", file: path, line, snippet: show(text, line, secret), why: "The name says it is a secret and the value looks random, so it is probably real.", fix: REVOKE, cwe: "CWE-798", key: label });
    }
    if (/(^|\/)\.env(\.(local|production|prod|development|staging))?$/.test(path)) {
      const filled = [...text.matchAll(/^[ \t]*(?:export[ \t]+)?(\w+)[ \t]*=[ \t]*["']?([^\s"'#]+)/gm)].filter(([, , value]) => !MADE_UP.test(value));
      if (filled.length) findings.push({ lane: "secret", rule: "env-file", title: "A settings file with values is in the repo", severity: "high", file: path, line: 1, why: `${count(filled.length, "setting")} in it ${filled.length === 1 ? "has a value" : "have values"}: ${filled.slice(0, 4).map(([, name]) => name).join(", ")}${filled.length > 4 ? " and more" : ""}. Files like this usually hold passwords and keys.`, fix: `Add ${path.split("/").pop()} to .gitignore, remove it from Git with git rm --cached, and change every password and key in it.`, cwe: "CWE-538", snippet: null });
    }
  }
  if (check.read) check.state = "done";
  check.notes.push("Only the newest version of each file is read, so a key deleted in an earlier commit isn't found here.");
  return { findings, check };
}
