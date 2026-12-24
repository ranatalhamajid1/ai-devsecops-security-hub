import assert from "node:assert/strict";
import { after, test } from "node:test";
import { browser, fill, one, outside, repo, run, scan, site, stop, stopUnfinished } from "./start.ts";
import { Problem } from "../problem.ts";
after(stop);

// Never in a list of stolen passwords, because it's new every time.
const password = `river ${crypto.randomUUID()}`;

test("anyone can scan a repo, and only they can open the result", async () => {
  fill({ "a.js": "eval(x)", "b.js": "1" });
  const call = browser();
  const result = await scan(call);
  assert.equal(result.report.verdict, "stop");
  assert.deepEqual(result.report.open, { critical: 0, high: 1, medium: 0, low: 0 });
  assert.equal(result.repo.owner, "owner");
  const stranger = browser();
  for (const [method, route] of [["GET", ""], ["GET", "/report.json"], ["PUT", "/accepted/x"], ["DELETE", "/accepted/x"], ["POST", "/explain/x"]]) assert.equal((await stranger(method, `/scans/${result.id}${route}`, { reason: "x" })).status, 404, method + route);
  await scan(stranger, "other/thing");
  assert.equal((await stranger("GET", `/scans/${result.id}`)).status, 404);
  assert.equal((await stranger("DELETE", `/repos/${result.repo.id}`)).status, 404);
  assert.equal((await call("GET", "/repos")).body.repos.length, 1);
});

test("a later scan says what is new and what is gone", async () => {
  const call = browser();
  fill({ "a.js": "eval(x)" });
  await scan(call);
  fill({ "b.js": "eval(y)" });
  const second = await scan(call);
  assert.deepEqual(second.report.findings.map((finding: { file: string; isNew: boolean }) => [finding.file, finding.isNew]), [["b.js", true]]);
  assert.deepEqual(second.before.gone.map(({ file }: { file: string }) => file), ["a.js"]);
  const [listed] = (await call("GET", "/repos")).body.repos;
  assert.equal(listed.scans.length, 2);
});

test("something set aside stays aside, with its reason, until it's counted again", async () => {
  const call = browser();
  fill({ "a.js": "eval(x)" });
  const { id, report } = await scan(call);
  const [finding] = report.findings;
  assert.equal((await call("PUT", `/scans/${id}/accepted/${finding.id}`, { reason: "  " })).status, 400);
  assert.equal((await call("PUT", `/scans/${id}/accepted/nothing`, { reason: "x" })).status, 404);
  assert.equal((await call("PUT", `/scans/${id}/accepted/${finding.id}`, { reason: "Only runs our own formulas" })).status, 204);
  const next = await scan(call);
  assert.equal(next.report.verdict, "clear");
  assert.equal(next.report.findings[0].accepted, "Only runs our own formulas");
  assert.equal((await call("GET", `/scans/${id}/report.json`)).body.findings.length, 0);
  await call("DELETE", `/scans/${id}/accepted/${finding.id}`);
  assert.equal((await call("GET", `/scans/${id}`)).body.report.verdict, "stop");
});

test("reports download as text, JSON and SARIF", async () => {
  const call = browser();
  fill({ "src/a b.js": "\neval(x)" });
  const { id } = await scan(call);
  const text = await call("GET", `/scans/${id}/report.md`);
  assert.match(text.text, /# owner\/name/);
  assert.match(text.headers.get("content-disposition")!, /attachment; filename="?owner-name.md"?/);
  const [run] = (await call("GET", `/scans/${id}/report.sarif`)).body.runs;
  assert.equal(run.results[0].locations[0].physicalLocation.artifactLocation.uri, "src/a%20b.js");
  assert.equal(run.results[0].locations[0].physicalLocation.region.startLine, 2);
  assert.equal((await call("GET", `/scans/${id}/report.exe`)).status, 404);
});

test("a scan that fails says why, and never shows inner details", async () => {
  const { scan: before } = outside;
  const call = browser();
  outside.scan = async () => Promise.reject(new Problem(413, "That repo is too big."));
  assert.equal((await scan(call)).problem, "That repo is too big.");
  const { error } = console;
  console.error = () => {};
  outside.scan = async () => Promise.reject(new Error("C:/secret/path"));
  const failed = await scan(call);
  console.error = error;
  outside.scan = before;
  assert.equal(failed.state, "failed");
  assert.doesNotMatch(JSON.stringify(failed), /secret/);
});

test("scanning the same repo twice at once is one scan, and a restart ends it", async () => {
  const { scan: before } = outside;
  const call = browser();
  let finish = () => {};
  outside.scan = () => new Promise((_, reject) => (finish = () => reject(new Problem(502, "Cut off."))));
  const first = await call("POST", "/scans", { address: "owner/slow" });
  const second = await call("POST", "/scans", { address: "owner/slow" });
  assert.equal(first.body.id, second.body.id);
  assert.equal((await call("GET", `/scans/${first.body.id}`)).body.state, "running");
  stopUnfinished();
  assert.match((await call("GET", `/scans/${first.body.id}`)).body.problem, /restarted/);
  outside.scan = before;
  const next = (await call("POST", "/scans", { address: "owner/next" })).body.id;
  assert.equal((await call("GET", `/scans/${next}`)).body.state, "waiting");
  finish();
  assert.equal((await scan(call, "owner/next")).state, "done");
});

test("a guest who makes an account keeps their scans, on any computer", async () => {
  const call = browser();
  fill({ "a.js": "1" });
  await scan(call);
  const made = await call("POST", "/accounts", { email: "Sana@Example.com", password });
  assert.equal(made.status, 201);
  const elsewhere = browser();
  assert.equal((await elsewhere("POST", "/session", { email: "sana@example.com", password: "wrong password" })).status, 401);
  assert.equal((await elsewhere("POST", "/session", { email: "sana@example.com", password })).status, 200);
  assert.equal((await elsewhere("GET", "/repos")).body.repos.length, 1);
  assert.equal((await browser()("POST", "/accounts", { email: "sana@example.com", password })).status, 409);
  await elsewhere("DELETE", "/session");
  assert.equal((await elsewhere("GET", "/repos")).body.repos.length, 0);
});

test("a stolen password is refused, and only 5 letters of its hash leave the server", async (t) => {
  const real = globalThis.fetch;
  let asked = "";
  t.mock.method(globalThis, "fetch", (input: string, options: RequestInit) => {
    if (!input.startsWith("https://api.pwnedpasswords.com/")) return real(input, options);
    asked = input;
    return Promise.resolve(new Response("003D68EB55068C33ACE09247EE4C639306B:3\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:99\r\n"));
  });
  const { status, body } = await browser()("POST", "/accounts", { email: "omar@example.com", password: "correct horse battery" });
  const { createHash } = await import("node:crypto");
  // security-hub-ok: the format Have I Been Pwned asks for
  const hash = createHash("sha1").update("correct horse battery").digest("hex").toUpperCase();
  assert.equal(asked, `https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`);
  assert.equal(status, 201, body?.error);
  t.mock.method(globalThis, "fetch", (input: string, options: RequestInit) => (input.startsWith("https://api.pwned") ? Promise.resolve(new Response(`${hash.slice(5)}:12\r\n`)) : real(input, options)));
  const refused = await browser()("POST", "/accounts", { email: "zara@example.com", password: "correct horse battery" });
  assert.equal(refused.status, 400);
  assert.match(refused.body.error, /seen 12 times/);
});

test("passwords and sessions are stored only as hashes, and signing in changes the cookie", async () => {
  const call = browser();
  fill({ "a.js": "1" });
  const guest = (await call("POST", "/scans", { address: "a/b" })).set!;
  const made = (await call("POST", "/accounts", { email: "hash@example.com", password })).set!;
  assert.match(made, /HttpOnly/);
  assert.match(made, /SameSite=Lax/);
  assert.notEqual(guest.split(";")[0], made.split(";")[0]);
  const old = await fetch(`${site}/api/repos`, { headers: { cookie: guest.split(";")[0] } });
  assert.equal(((await old.json()) as { repos: unknown[] }).repos.length, 0);
  const token = made.split(";")[0].split("=")[1];
  assert.equal(one("SELECT 1 AS found FROM sessions WHERE hash = ?", token), undefined);
  assert.ok(!one<{ password: string }>("SELECT password FROM users WHERE email = 'hash@example.com'")!.password.includes(password));
});

test("other sites can't act for a visitor", async () => {
  const call = browser();
  assert.equal((await call("POST", "/scans", { address: "a/b" }, { "Sec-Fetch-Site": "cross-site" })).status, 403);
  assert.equal((await call("POST", "/scans", "address=a/b", { "Content-Type": "application/x-www-form-urlencoded" })).status, 403);
  assert.equal((await call("POST", "/scans", "address=a/b", { "Content-Type": "text/plain" })).status, 403);
});

test("bad requests get a plain answer", async () => {
  const call = browser();
  assert.equal((await call("POST", "/scans", { address: "http://169.254.169.254/a/b" })).status, 400);
  assert.equal((await call("POST", "/scans", { address: { $gt: "" } })).status, 400);
  assert.equal((await call("POST", "/scans", "{")).status, 400);
  assert.equal((await call("POST", "/scans", { address: "x".repeat(20_000) })).status, 413);
  assert.equal((await call("GET", "/nothing")).status, 404);
  assert.equal((await call("POST", "/session", { email: ["a"], password: {} })).status, 401);
  const { headers } = await call("GET", "/health");
  assert.match(headers.get("content-security-policy")!, /default-src 'none'/);
  assert.equal(headers.get("x-powered-by"), null);
});

test("explanations are off without a key, and use only the one finding", async (t) => {
  const call = browser();
  fill({ "a.js": "eval(x)", "private.js": "const plan = 1" });
  const { id, report } = await scan(call);
  const route = `/scans/${id}/explain/${report.findings[0].id}`;
  assert.equal((await call("POST", route)).status, 404);
  process.env.OPENAI_API_KEY = "for-this-test";
  const real = globalThis.fetch;
  let sent = "";
  t.mock.method(globalThis, "fetch", (input: string, options: RequestInit) => {
    if (!input.includes("/chat/completions")) return real(input, options);
    sent = String(options.body);
    return Promise.resolve(Response.json({ choices: [{ message: { content: " Someone could run code. " } }] }));
  });
  assert.equal((await call("POST", route)).body.text, "Someone could run code.");
  assert.match(sent, /eval\(x\)/);
  assert.doesNotMatch(sent, /plan/);
  delete process.env.OPENAI_API_KEY;
});

test("old scans are thinned out, and guests who can't come back are forgotten", async () => {
  const { tidy } = await import("../accounts.ts");
  const call = browser();
  fill({ "a.js": "1" });
  repo.commit = "b".repeat(40);
  for (let i = 0; i < 12; i++) await scan(call, "owner/often");
  const count = () => one<{ n: number }>("SELECT count(*) AS n FROM scans JOIN repos ON repos.id = repo_id WHERE name = 'often'")!.n;
  assert.equal(count(), 12);
  tidy();
  assert.equal(count(), 10);
  run("DELETE FROM sessions");
  tidy(Date.now() + 2 * 24 * 60 * 60 * 1000);
  assert.equal(count(), 0);
});
