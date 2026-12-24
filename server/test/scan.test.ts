import assert from "node:assert/strict";
import { test } from "node:test";
import { findCode } from "../scan/code.ts";
import { inspect } from "../scan/index.ts";
import { compare, cvss3, findPackages, readPackages, type Advisory, type Lookup } from "../scan/packages.ts";
import { findPipeline } from "../scan/pipeline.ts";
import { findSecrets, mask } from "../scan/secrets.ts";
import type { LaneResult, RepoFile } from "../scan/types.ts";

const file = (path: string, text: string): RepoFile => ({ path, size: text.length, text });
const rules = ({ findings }: LaneResult) => findings.map(({ rule }) => rule).sort();
const code = (text: string, path = "a.js") => rules(findCode([file(path, text)]));
// Put together here, so that this file itself holds nothing that looks like a key.
const key = ["AKIA", "Q7RT2MNBVCX3ZLKP"].join("");
const random = ["q8Zr2LmXv7Tn", "4WcKp9Hd"].join("");
const token = ["ghp", "9fKq2LmZx7RtYb4NwPc8VsHd3JgQa6TeUo1i"].join("_");

test("finds real-looking keys and never repeats them", () => {
  const result = findSecrets([file("src/a.js", `const x = "${key}";\n\nfetch(url, { token: "${token}" })`)]);
  assert.deepEqual(rules(result), ["aws-key", "github-token"]);
  assert.deepEqual(result.findings.map(({ line }) => line), [1, 3]);
  assert.ok(!JSON.stringify(result).includes(key) && !JSON.stringify(result).includes(token));
  assert.equal(mask("abcd1234efgh"), "abc••••••••");
});

test("tells a real secret from a made-up one", () => {
  const found = (text: string, path = "config.js") => findSecrets([file(path, text)]).findings.length;
  assert.equal(found(`const apiKey = "${random}"`), 1);
  assert.equal(found(`const apiKey = "your-api-key-goes-here"`), 0);
  assert.equal(found("const apiKey = process.env.API_KEY"), 0);
  assert.equal(found(`{ password: "AnotherPass123" }`), 0);
  assert.equal(found(`url = "postgres://app:${random}@db.host.com/x"`), 1);
  assert.equal(found(`url = "postgres://app:${random}@localhost/x"`), 0);
  assert.equal(found(`"password": "${random}"`, "docs/api.md"), 0);
});

test("reports a settings file with values, without the values", () => {
  const [finding, ...rest] = findSecrets([file(".env", "PORT=\nMAIL_KEY=q8Zr2LmXv7Tn\n"), file(".env.example", "MAIL_KEY=q8Zr2LmXv7Tn\n")]).findings;
  assert.equal(rest.length, 0);
  assert.equal(finding.rule, "env-file");
  assert.match(finding.why, /MAIL_KEY/);
  assert.doesNotMatch(JSON.stringify(finding), /q8Zr/);
});

test("knows a query with placeholders from one glued together", () => {
  assert.deepEqual(code("db.query(`SELECT * FROM users WHERE id = ${id}`)"), ["sql"]);
  assert.deepEqual(code(`db.query("SELECT * FROM users WHERE name = '" + name + "'")`), ["sql"]);
  assert.deepEqual(code("db.query(`SELECT * FROM ${table}`)"), ["sqlName"]);
  assert.deepEqual(code("db.query('SELECT * FROM users WHERE id = ?', [id])"), []);
  assert.deepEqual(code("db.query(`UPDATE users SET ${sets.join(', ')} WHERE id = ?`, values)"), []);
  assert.deepEqual(code("db.query(`SELECT * FROM t WHERE id IN (${ids.map(() => '?').join(', ')})`, ids)"), []);
  assert.deepEqual(code("log.info(`Please select ${name} from the list`)"), []);
});

test("finds unsafe JavaScript and leaves the safe version alone", () => {
  const pairs: [string, string, string][] = [
    ["eval", "eval(input)", "eval('1 + 1')"],
    ["shell", "import { exec } from 'node:child_process'; exec(`ping ${host}`)", "import { execFile } from 'node:child_process'; execFile('ping', [host])"],
    ["shell", "import cp from 'child_process'; cp.execSync('ping ' + host)", "import { execFile } from 'child_process'; console.log(`ping ${host}`)"],
    ["shell", "const { exec } = require('child_process'); exec('ping ' + host)", "/x/.exec(`a${b}`)"],
    ["html", "el.innerHTML = name", "el.innerHTML = DOMPurify.sanitize(name)"],
    ["html", "const a = <p dangerouslySetInnerHTML={{ __html: text }} />", "const a = <p>{text}</p>"],
    ["tls", "https.request({ rejectUnauthorized: false })", "https.request({ ca })"],
    ["fallback", "const s = process.env.JWT_SECRET || 'letmein'", "const s = process.env.JWT_SECRET"],
    ["jwt", "jwt.verify(t, k, { algorithms: ['none'] })", "jwt.verify(t, k, { algorithms: ['HS256'] })"],
    ["hash", "createHash('md5')", "createHash('sha256')"],
    ["random", "const token = Math.random().toString(36)", "const x = Math.random() * width"],
    ["cors", "cors({ origin: true, credentials: true })", "cors({ origin: 'https://a.com', credentials: true })"],
    ["cookie", "res.cookie('s', v, { httpOnly: false })", "res.cookie('s', v, { httpOnly: true })"],
    ["storage", "localStorage.setItem('token', t)", "localStorage.setItem('theme', t)"],
    ["trusted", "const id = req.headers['x-user-id']", "const id = req.headers['x-request-id']"],
  ];
  for (const [rule, bad, good] of pairs) {
    assert.deepEqual(code(bad, "a.jsx"), [rule], bad);
    assert.deepEqual(code(good, "a.jsx"), [], good);
  }
});

test("reads TypeScript, Python and PHP, and says which languages it can't", () => {
  assert.deepEqual(code("const a = <string>eval(b as any);", "a.ts"), ["eval"]);
  assert.deepEqual(code('cur.execute(f"SELECT * FROM t WHERE id = {id}")\nrequests.get(u, verify=False)', "a.py"), ["sql", "tls"]);
  assert.deepEqual(code('cur.execute("SELECT * FROM t WHERE id = %s", (id,))', "a.py"), []);
  assert.deepEqual(code('$r = mysqli_query($c, "SELECT * FROM u WHERE n = \'" . $n . "\'");\necho $_GET["q"];', "a.php"), ["html", "sql"]);
  const { check } = findCode([file("a.js", "1"), file("main.go", "package main")]);
  assert.equal(check.state, "part");
  assert.match(check.notes[0], /1 Go file/);
  assert.equal(findCode([file("main.go", "package main")]).check.state, "part");
  const broken = findCode([file("a.js", "const = = ;")]);
  assert.equal(broken.check.state, "part");
});

test("reads exact versions out of every kind of lock file", () => {
  const read = (path: string, text: string) => readPackages([file(path, text)]).packages.map(({ ecosystem, name, version }) => `${ecosystem} ${name} ${version}`);
  assert.deepEqual(read("package-lock.json", JSON.stringify({ packages: { "": {}, "node_modules/a": { version: "1.0.0" }, "node_modules/b/node_modules/@c/d": { version: "2.0.0" }, "node_modules/w": { link: true } } })), ["npm a 1.0.0", "npm @c/d 2.0.0"]);
  assert.deepEqual(read("yarn.lock", `"@a/b@^1.0.0", "@a/b@^1.1.0":\n  version "1.2.0"\n\nleft@npm:^2:\n  version: 2.0.1\n`), ["npm @a/b 1.2.0", "npm left 2.0.1"]);
  assert.deepEqual(read("pnpm-lock.yaml", "packages:\n  '@a/b@1.2.0':\n    dev: true\n  /left@2.0.1(x@1):\n    dev: false\n"), ["npm @a/b 1.2.0", "npm left 2.0.1"]);
  assert.deepEqual(read("requirements.txt", "flask==3.0.0\nuvicorn[standard]==0.30.1 # web\n"), ["PyPI flask 3.0.0", "PyPI uvicorn 0.30.1"]);
  assert.deepEqual(read("Cargo.lock", '[[package]]\nname = "serde"\nversion = "1.0.0"\n'), ["crates.io serde 1.0.0"]);
  assert.deepEqual(read("go.mod", "require (\n\tgithub.com/a/b v1.2.3\n)\n"), ["Go github.com/a/b 1.2.3"]);
  assert.deepEqual(read("Gemfile.lock", "GEM\n  specs:\n    rack (2.0.0)\n      x (>= 1)\n"), ["RubyGems rack 2.0.0"]);
});

test("says so when versions aren't exact or a lock file can't be read", () => {
  const loose = readPackages([file("requirements.txt", "flask>=3\nrequests\nnumpy==1.0.0\n")]).check;
  assert.equal(loose.state, "part");
  assert.match(loose.notes[0], /for 2 packages/);
  assert.equal(readPackages([file("package-lock.json", "{")]).check.state, "part");
  assert.match(readPackages([file("package.json", "{}")]).check.notes[0], /no lock file/);
});

const hole = (id: string, extra: Partial<Advisory> = {}): Advisory => ({ id, summary: "Something bad.", database_specific: { severity: "HIGH" }, affected: [{ package: { name: "a", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.2.0" }] }] }], ...extra });
const answers = (...advisories: Advisory[]): Lookup => async (packages) => ({ matches: new Map([[packages[0], advisories]]), missed: 0 });
const lock = (entry: object) => [file("package-lock.json", JSON.stringify({ packages: { "node_modules/a": { version: "1.0.0", ...entry } } }))];

test("counts one hole once and names the version that fixes all of them", async () => {
  const later = hole("GHSA-2", { affected: [{ package: { name: "a", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ fixed: "0.9.0" }, { fixed: "1.10.0" }] }] }] });
  const { findings } = await findPackages(lock({}), answers(hole("GHSA-1", { aliases: ["CVE-1"] }), hole("CVE-1"), later, hole("GHSA-3", { withdrawn: "2026-01-01" })));
  assert.equal(findings.length, 1);
  assert.equal(findings[0].title, "a 1.0.0 has 2 known holes");
  assert.match(findings[0].fix, /1\.10\.0/);
  const malicious = await findPackages(lock({}), answers(hole("MAL-1", { database_specific: {} })));
  assert.equal(malicious.findings[0].severity, "critical");
  assert.match(malicious.findings[0].title, /malicious/);
});

test("a package used only while developing counts one step lower", async () => {
  const { findings } = await inspect(lock({ dev: true }), { lookup: answers(hole("GHSA-1")) });
  assert.equal(findings[0].severity, "medium");
  assert.ok(findings[0].note);
});

test("works out CVSS scores and compares versions", () => {
  assert.equal(cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8);
  assert.equal(cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1);
  assert.equal(cvss3("CVSS:3.0/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N"), 4.7);
  assert.ok(compare("1.10.0", "1.9.9") > 0);
  assert.ok(compare("2.0.0-beta", "2.0.0") < 0);
});

test("finds risky workflows and containers", () => {
  const flow = (text: string) => rules(findPipeline([file(".github/workflows/ci.yml", text)]));
  assert.deepEqual(flow("on: push\njobs:\n  a:\n    steps:\n      - uses: x/y@main\n      - uses: actions/checkout@v4\n      - run: echo \"${{ github.event.issue.title }}\"\n"), ["no-permissions", "script-injection", "unpinned-action"]);
  assert.deepEqual(flow("on: pull_request_target\npermissions:\n  contents: read\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"), ["untrusted-checkout"]);
  assert.deepEqual(flow(`on: push\npermissions:\n  contents: read\njobs:\n  a:\n    steps:\n      - uses: x/y@${"a".repeat(40)}\n      - env:\n          TITLE: \${{ github.event.issue.title }}\n        run: echo "$TITLE"\n`), []);
  const image = (text: string) => rules(findPipeline([file("Dockerfile", text)]));
  assert.deepEqual(image("FROM node\nENV API_TOKEN=q8Zr2LmXv7Tn\nRUN curl -s https://x.sh | sh\n"), ["moving-image", "pipe-to-shell", "runs-as-root", "secret-in-image"]);
  assert.deepEqual(image("FROM node:24-slim AS build\nRUN npm ci\nFROM node:24-slim\nCOPY --from=build /a /a\nUSER node\n"), []);
  assert.doesNotMatch(JSON.stringify(findPipeline([file("Dockerfile", "FROM node:24\nENV API_TOKEN=q8Zr2LmXv7Tn\n")])), /q8Zr/);
});

test("only says clear when everything there was could be checked", async () => {
  const down: Lookup = async () => Promise.reject(new Error("offline"));
  assert.equal((await inspect([file("a.js", "1")])).verdict, "clear");
  assert.equal((await inspect([file("a.js", "1"), ...lock({})], { lookup: down })).verdict, "unread");
  assert.equal((await inspect([file("a.js", "1"), file("requirements.txt", "flask>=3\n")])).verdict, "unread");
  assert.equal((await inspect([])).verdict, "unread");
  assert.equal((await inspect([file("main.go", "package main")])).verdict, "unread");
  assert.equal((await inspect([file("a.js", "eval(x)")])).verdict, "stop");
  assert.equal((await inspect([file("a.js", "createHash('md5')")])).verdict, "look");
});

test("a finding keeps its number when lines move, and an author can mark one as fine", async () => {
  const id = async (text: string) => (await inspect([file("a.js", text)])).findings.map((finding) => finding.id);
  assert.deepEqual(await id("eval(x)"), await id("\n\n// moved\neval(x)"));
  assert.equal(new Set(await id("eval(x)\neval(x)")).size, 2);
  const marked = await inspect([file("a.js", "// security-hub-ok: x is one of our own two formulas\neval(x)")]);
  assert.equal(marked.findings.length, 0);
  assert.match(marked.notes[0], /1 finding left out/);
});

test("what's in a test counts one step lower", async () => {
  assert.equal((await inspect([file("test/a.js", "eval(x)")])).findings[0].severity, "medium");
});

test("a file made to waste time can't", () => {
  const big = 90_000;
  const fill = (part: string) => part.repeat(Math.ceil(big / part.length)).slice(0, big);
  const nasty = [fill("a"), fill("password"), fill('password="'), fill("secret_"), fill("sk-"), fill("postgres://a:"), fill("SG.aaaaaaaaaaaaaaaaaaaaaa."), fill("-----BEGIN PRIVATE KEY-----"), fill("["), fill("a.b("), fill('"select '), fill(".execute(f'select "), fill("curl | "), fill(" "), fill("\n"), fill('[[package]]\nname = "'), fill("${{ github.event.issue"), fill("\ta/"), fill("password='aB3")];
  for (const [i, text] of nasty.entries()) {
    for (const path of ["a.js", "a.py", "a.php", ".env", "yarn.lock", "Cargo.lock", "requirements.txt", "go.mod", "Gemfile.lock", "Dockerfile", "compose.yml", ".github/workflows/a.yml"]) {
      const files = [file(path, text)];
      const start = performance.now();
      findSecrets(files), findCode(files), readPackages(files), findPipeline(files);
      const took = performance.now() - start;
      assert.ok(took < 2500, `${path} number ${i} took ${Math.round(took)} ms`);
    }
  }
});
