import { parse, type ParserPlugin } from "@babel/parser";
import { count, lineOf, lineText, newCheck, type Draft, type LaneResult, type RepoFile, type Severity } from "./types.ts";

// The syntax tree is walked as plain objects, because a rule only ever looks at a few fields.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Node = any;
type Advice = { title: string; severity: Severity; why: string; fix: string; cwe: string };

const ADVICE = {
  eval: { title: "Runs text as code", severity: "high", why: "If any part of that text comes from a visitor, they can run whatever they like here.", fix: "Use JSON.parse for data, or look the action up in an object of functions you wrote.", cwe: "CWE-95" },
  shell: { title: "Builds a shell command from changing text", severity: "high", why: "A value with a semicolon or backtick in it would start a second command of the attacker's choice.", fix: "Use execFile or spawn, and pass each argument separately in the list.", cwe: "CWE-78" },
  sql: { title: "Builds a database query from changing text", severity: "high", why: "A value with a quote in it can change what the query does, and read or delete other people's data.", fix: "Write placeholders in the query (? or $1) and pass the values separately.", cwe: "CWE-89" },
  sqlName: { title: "Puts a changing name into a database query", severity: "medium", why: "Placeholders can't hold table or column names, so this is only safe when the name comes from your own code and never from a visitor.", fix: "Look the name up in a fixed list of allowed names before using it.", cwe: "CWE-89" },
  html: { title: "Puts changing text into the page as HTML", severity: "medium", why: "If the text comes from a person, it can carry a script that runs for everyone who opens the page.", fix: "Set textContent instead, or clean the HTML first with a library such as DOMPurify.", cwe: "CWE-79" },
  tls: { title: "Turns off the certificate check", severity: "high", why: "Without it, anyone on the network can pretend to be the other server and read everything sent.", fix: "Remove this setting. For a private certificate, pass it in the ca option instead.", cwe: "CWE-295" },
  fallback: { title: "Falls back to a secret written in the code", severity: "high", why: "If the setting is ever missing, the app starts anyway with a secret everyone can read here, and anyone can forge sign-ins.", fix: "Stop the app at start-up when the setting is missing.", cwe: "CWE-798" },
  jwt: { title: "Accepts sign-in tokens without a signature", severity: "critical", why: "Allowing the “none” algorithm lets anyone write their own token and be any user.", fix: "List only the algorithm you sign with, such as HS256.", cwe: "CWE-347" },
  hash: { title: "Uses a broken hash", severity: "low", why: "MD5 and SHA-1 can be forged. That's fine for a cache key, but not for passwords, signatures or tokens.", fix: "Use SHA-256, or scrypt, argon2 or bcrypt for passwords.", cwe: "CWE-328" },
  random: { title: "Makes a secret with Math.random", severity: "medium", why: "Its next values can be worked out from earlier ones, so the secret can be guessed.", fix: "Use crypto.randomBytes or crypto.randomUUID.", cwe: "CWE-338" },
  cors: { title: "Lets any website act as the visitor", severity: "high", why: "Every origin is allowed and cookies are sent along, so another site can use a signed-in visitor's account.", fix: "List the exact addresses of your own site.", cwe: "CWE-942" },
  cookie: { title: "Lets scripts read a cookie", severity: "low", why: "If a bad script ever gets into the page, it can copy this cookie. That matters most for sign-in cookies.", fix: "Set httpOnly to true unless your own script must read it.", cwe: "CWE-1004" },
  storage: { title: "Keeps a sign-in token in localStorage", severity: "low", why: "Any script on the page can read localStorage, so one bad script can take the whole sign-in.", fix: "Keep the session in an httpOnly cookie set by the server.", cwe: "CWE-922" },
  trusted: { title: "Believes who the visitor says they are", severity: "high", why: "Anyone can send any header, so putting another person's number in it is enough to become them.", fix: "Work out who it is from a signed session or token, on the server.", cwe: "CWE-290" },
} satisfies Record<string, Advice>;
type Rule = keyof typeof ADVICE;

const SECRET_NAME = /secret|password|passwd|private.?key|jwt|token|api.?key/i;
const RANDOM_NAME = /token|secret|password|otp|passcode|session|nonce|csrf|reset/i;
const SAFE_HTML = /sanitize|purify|escape/i;

const nameOf = (node: Node): string => (node?.type === "Identifier" ? node.name : node?.type === "StringLiteral" ? node.value : node?.type === "PrivateName" ? node.id.name : "");
const property = (node: Node) => (node?.type === "MemberExpression" || node?.type === "OptionalMemberExpression" ? nameOf(node.property) : "");
const isFixed = (node: Node): boolean => {
  if (!node) return true;
  if (/^(String|Numeric|Boolean|Null|BigInt)Literal$/.test(node.type)) return true;
  if (node.type === "TemplateLiteral") return node.expressions.every(isFixed);
  if (node.type === "BinaryExpression") return isFixed(node.left) && isFixed(node.right);
  if (node.type === "ConditionalExpression") return isFixed(node.consequent) && isFixed(node.alternate);
  return false;
};
const isBuilt = (node: Node) => (node?.type === "TemplateLiteral" || (node?.type === "BinaryExpression" && node.operator === "+")) && !isFixed(node);
const firstWords = (node: Node): string => (node?.type === "TemplateLiteral" ? node.quasis[0].value.raw : node?.type === "BinaryExpression" ? firstWords(node.left) : node?.type === "StringLiteral" ? node.value : "");
const option = (node: Node, name: string) => node?.type === "ObjectExpression" && node.properties.find((entry: Node) => entry.type === "ObjectProperty" && nameOf(entry.key) === name)?.value;
const isTrue = (node: Node) => node?.type === "BooleanLiteral" && node.value;
const isFalse = (node: Node) => node?.type === "BooleanLiteral" && !node.value;

/** Where a chain such as DOMPurify.sanitize(x) or escapeHtml(x) starts. */
const calledName = (node: Node): string => (node?.type === "CallExpression" ? `${nameOf(node.callee)}${property(node.callee)}${nameOf(node.callee.object)}` : "");
/** The changing parts of a text, each with the text just before it. */
function pieces(node: Node): [string, Node][] {
  if (node.type === "TemplateLiteral") return node.expressions.map((each: Node, i: number) => [node.quasis[i].value.raw, each]);
  const parts: Node[] = [];
  for (let at = node; at; at = at.type === "BinaryExpression" ? at.left : null) parts.unshift(at.type === "BinaryExpression" ? at.right : at);
  return parts.flatMap((part, i): [string, Node][] => (isFixed(part) ? [] : part.type === "TemplateLiteral" ? pieces(part) : [[firstWords(parts[i - 1]), part]]));
}
/** A value goes after = or inside quotes or brackets. Anything else, such as after FROM, is a name. */
const AS_VALUE = /(?:[=<>'"%(,]|\b(?:like|in|limit|offset|and|or|between|values))\s*$/i;

/** Something like ${rows.map(() => "?").join(", ")} or an UPPER_CASE constant is written by the programmer. */
const byProgrammer = (part: Node) => isFixed(part) || /^[A-Z][A-Z0-9_]+$/.test(nameOf(part)) || /placeholders?|marks?|columns?|fields/i.test(nameOf(part)) || (property(part.callee) === "join" && JSON.stringify(part).includes('"value":"?"'));

function sqlRisk(node: Node): Rule | null {
  const risky = pieces(node).filter(([, part]) => !byProgrammer(part));
  if (risky.some(([before]) => AS_VALUE.test(before))) return "sql";
  // UPDATE … SET ${sets.join(", ")} is the usual way to update only some columns, with placeholders inside.
  return risky.some(([, part]) => property(part.callee) !== "join") ? "sqlName" : null;
}

export function readScript(path: string, text: string) {
  const plugins: ParserPlugin[] = /\.[cm]?tsx?$/.test(path) ? ["typescript", "decorators"] : ["flow", "decorators"];
  if (!/\.[cm]?ts$/.test(path)) plugins.push("jsx");
  const tree = parse(text, { sourceType: "unambiguous", errorRecovery: true, allowReturnOutsideFunction: true, plugins, tokens: false });
  const found: { rule: Rule; line: number }[] = [];
  const add = (rule: Rule, node: Node) => found.push({ rule, line: node.loc.start.line });
  const shell = new Set<string>();

  const look = (node: Node, parent: Node) => {
    switch (node.type) {
      case "ImportDeclaration":
        if (/^(node:)?child_process$/.test(node.source.value)) for (const each of node.specifiers) if (each.type !== "ImportSpecifier" || /^exec(Sync)?$/.test(nameOf(each.imported))) shell.add(each.local.name);
        break;
      case "VariableDeclarator":
        if (calledName(node.init) === "require" && /child_process$/.test(nameOf(node.init.arguments[0]))) for (const id of node.id.type === "ObjectPattern" ? node.id.properties : [node.id]) if (id.type === "Identifier" || /^exec(Sync)?$/.test(nameOf(id.key))) shell.add(nameOf(id.value ?? id));
        if (RANDOM_NAME.test(nameOf(node.id)) && usesMathRandom(node.init)) add("random", node);
        break;
      case "NewExpression":
        if (nameOf(node.callee) === "Function" && !isFixed(node.arguments.at(-1))) add("eval", node);
        break;
      case "OptionalCallExpression":
      case "CallExpression": {
        const [first, second] = node.arguments;
        const called = nameOf(node.callee) || property(node.callee);
        const owner = nameOf(node.callee.object);
        if (nameOf(node.callee) === "eval" && !isFixed(first)) add("eval", node);
        if ((shell.has(nameOf(node.callee)) || (shell.has(owner) && /^exec(Sync)?$/.test(called))) && isBuilt(first)) add("shell", node);
        if (/^(spawn|execFile)(Sync)?$/.test(called) && node.arguments.some((each: Node) => isTrue(option(each, "shell"))) && node.arguments.some((each: Node) => isBuilt(each))) add("shell", node);
        if (/^(query|execute|raw|all|get|run|exec|prepare|each|one|many|none|any|\$queryRawUnsafe|\$executeRawUnsafe)$/.test(called) && isBuilt(first) && /^\s*(select\s|insert\s+into|update\s|delete\s+from)/i.test(firstWords(first))) {
          const risk = sqlRisk(first);
          if (risk) add(risk, node);
        }
        if (called === "createHash" && /^(md5|sha-?1)$/i.test(nameOf(first))) add("hash", node);
        if (called === "write" && owner === "document" && !isFixed(first)) add("html", node);
        if (called === "insertAdjacentHTML" && !isFixed(second) && !SAFE_HTML.test(calledName(second))) add("html", node);
        if (called === "cors" && isTrue(option(first, "credentials")) && (isTrue(option(first, "origin")) || nameOf(option(first, "origin")) === "*")) add("cors", node);
        if (called === "setItem" && /^(localStorage)$/.test(owner || property(node.callee.object)) && /token|jwt/i.test(nameOf(first)) && !/csrf|push|device/i.test(nameOf(first))) add("storage", node);
        break;
      }
      case "AssignmentExpression":
        if (/^(inner|outer)HTML$/.test(property(node.left)) && !isFixed(node.right) && !SAFE_HTML.test(calledName(node.right))) add("html", node);
        if (property(node.left) === "NODE_TLS_REJECT_UNAUTHORIZED" && /^0$/.test(String(node.right.value))) add("tls", node);
        if (RANDOM_NAME.test(nameOf(node.left) || property(node.left)) && usesMathRandom(node.right)) add("random", node);
        break;
      case "ObjectProperty": {
        const key = nameOf(node.key);
        if (key === "rejectUnauthorized" && isFalse(node.value)) add("tls", node);
        if (key === "httpOnly" && isFalse(node.value)) add("cookie", node);
        if (key === "algorithms" && node.value.type === "ArrayExpression" && node.value.elements.some((each: Node) => nameOf(each).toLowerCase() === "none")) add("jwt", node);
        if (key === "__html" && !isFixed(node.value) && !SAFE_HTML.test(calledName(node.value)) && !/^JSON|stringify/.test(calledName(node.value))) add("html", node);
        if (RANDOM_NAME.test(key) && usesMathRandom(node.value)) add("random", node);
        break;
      }
      case "LogicalExpression":
        if (/^(\|\||\?\?)$/.test(node.operator) && property(node.left?.object) === "env" && SECRET_NAME.test(property(node.left)) && !/expir|ttl|_age|issuer|url|header|name$/i.test(property(node.left)) && node.right.type === "StringLiteral" && node.right.value.length > 3) add("fallback", node);
        break;
      case "MemberExpression":
        if (property(node.object) === "headers" && /^x-(user|account|admin|role|auth)(-?(id|name|email|role))?$/i.test(nameOf(node.property)) && !(parent.type === "AssignmentExpression" && parent.left === node)) add("trusted", node);
        break;
    }
  };

  // An explicit stack, because code nested thousands deep would overflow a recursive walk.
  const waiting: [Node, Node][] = [[tree.program, null]];
  for (let next = waiting.pop(); next; next = waiting.pop()) {
    const [node, parent] = next;
    look(node, parent);
    const inside: [Node, Node][] = [];
    for (const key in node) {
      if (key === "loc" || key.endsWith("omments") || key === "extra") continue;
      const value = node[key];
      if (Array.isArray(value)) for (const each of value) each?.type && inside.push([each, node]);
      else if (value?.type) inside.push([value, node]);
    }
    // Last in is first out, so this keeps the order of the file: imports before the calls that use them.
    waiting.push(...inside.reverse());
  }
  return found;
}

function usesMathRandom(node: Node): boolean {
  if (!node || typeof node !== "object") return false;
  if (node.type === "CallExpression" && property(node.callee) === "random" && nameOf(node.callee.object) === "Math") return true;
  if (/Function/.test(node.type)) return false;
  return ["callee", "object", "left", "right", "arguments", "expressions", "argument"].some((key) => (Array.isArray(node[key]) ? node[key].some(usesMathRandom) : usesMathRandom(node[key])));
}

// Python and PHP are read line by line, so only shapes that are clear on their own are listed.
const LINES: [RegExp, [Rule | Advice & { rule: string }, RegExp][]][] = [
  [
    /\.py$/,
    [
      ["eval", /(?<![\w.])(?:eval|exec)\(\s*(?!["'][^"']*["']\s*\))[^)]/],
      ["shell", /\b(?:os\.system|os\.popen)\(\s*(?:f["']|[^)"']*[+%]|["'][^"']*["']\s*[%+.])|subprocess\.\w+\(\s*(?:f["']|["'][^"']*["']\s*[%+.]).{0,200}shell\s*=\s*True/],
      ["sql", /\.execute\(\s*(?:f["']{1,3}\s*(?:select|insert|update|delete)\b.{0,300}[=<>'"(,%]\s*\{|["']{1,3}\s*(?:select|insert|update|delete)\b[^"']{0,300}["']\s*(?:%|\+|\.format))/i],
      ["sqlName", /\.execute\(\s*f["']{1,3}\s*(?:select|insert|update|delete)\b(?!.{0,300}[=<>'"(,%]\s*\{).{0,300}\{/i],
      ["tls", /\bverify\s*=\s*False\b/],
      ["hash", /\bhashlib\.(?:md5|sha1)\(/],
      [{ rule: "pickle", title: "Opens data that can run code", severity: "medium", why: "Loading a pickle or unsafe YAML file runs whatever its author put in it.", fix: "Use JSON, or yaml.safe_load for YAML.", cwe: "CWE-502" }, /\bpickle\.loads?\(|\byaml\.load\((?!.{0,200}(?:SafeLoader|CSafeLoader))/],
      [{ rule: "debug", title: "Starts the app in debug mode", severity: "medium", why: "Flask's debug page lets a visitor run Python on the server when it's reachable from outside.", fix: "Turn debug on from an environment variable, on your own computer only.", cwe: "CWE-489" }, /\.run\(.{0,200}debug\s*=\s*True/],
    ],
  ],
  [
    /\.php$/,
    [
      ["eval", /(?<![\w>:])(?:eval|assert)\(\s*.{0,200}\$/],
      ["shell", /(?<![\w>:])(?:shell_exec|exec|system|passthru|popen)\(.{0,200}\$_(?:GET|POST|REQUEST|COOKIE)/],
      ["sql", /["']\s*(?:select\s|insert\s+into|update\s|delete\s+from).{0,300}(?:["']\s*\.\s*\$|\$_(?:GET|POST|REQUEST|COOKIE))/i],
      ["html", /\b(?:echo|print)\b(?!.{0,200}(?:htmlspecialchars|htmlentities|intval|json_encode)).{0,200}\$_(?:GET|POST|REQUEST|COOKIE)/],
      ["hash", /(?<![\w>:])(?:md5|sha1)\(\s*\$\w*pass/i],
    ],
  ],
];

const NOT_COVERED: Record<string, string> = { java: "Java", kt: "Kotlin", go: "Go", rb: "Ruby", cs: "C#", rs: "Rust", c: "C", cpp: "C++", swift: "Swift", dart: "Dart", scala: "Scala", sh: "shell script" };

export function findCode(files: RepoFile[]): LaneResult {
  const findings: Draft[] = [];
  const check = newCheck();
  const unread: string[] = [];
  const other = new Map<string, number>();
  for (const { path, text } of files) {
    if (text === null) continue;
    const add = (rule: string, advice: Advice, line: number) => findings.push({ lane: "code", rule, ...advice, file: path, line, snippet: lineText(text, line) });
    const language = NOT_COVERED[path.split(".").pop()!];
    if (/\.([cm]?[jt]sx?)$/.test(path) && !/\.d\.[cm]?ts$/.test(path)) {
      try {
        const seen = new Set<string>();
        for (const { rule, line } of readScript(path, text).sort((a, b) => a.line - b.line)) {
          if (seen.has(`${rule}:${line}`) || seen.size >= 40) continue;
          seen.add(`${rule}:${line}`);
          add(rule, ADVICE[rule], line);
        }
        check.read++;
      } catch {
        unread.push(path);
      }
      continue;
    }
    const rules = LINES.find(([kind]) => kind.test(path))?.[1];
    if (rules) {
      check.read++;
      for (const [i, line] of text.split("\n").entries()) {
        if (/^\s*(#|\/\/|\*)/.test(line) || line.length > 2000) continue;
        for (const [advice, shape] of rules) if (shape.test(line)) typeof advice === "string" ? add(advice, ADVICE[advice], i + 1) : add(advice.rule, advice, i + 1);
      }
    } else if (language) other.set(language, (other.get(language) ?? 0) + 1);
    if (/\.vue$|\.svelte$/.test(path) && /v-html=|\{@html\s/.test(text)) add("html", ADVICE.html, lineOf(text, text.search(/v-html=|\{@html\s/)));
  }
  if (check.read) check.state = "done";
  if (unread.length) {
    check.state = "part";
    check.notes.push(`${count(unread.length, "file")} couldn't be understood: ${unread.slice(0, 3).join(", ")}${unread.length > 3 ? " and more" : ""}.`);
  }
  if (other.size) {
    check.state = "part";
    check.notes.push(`Only JavaScript, TypeScript, Python and PHP are read for unsafe code. Not read: ${[...other].sort((a, b) => b[1] - a[1]).map(([name, n]) => count(n, `${name} file`)).join(", ")}.`);
  }
  return { findings, check };
}
