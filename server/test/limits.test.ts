import assert from "node:assert/strict";
import { after, test } from "node:test";
process.env.RATE_LIMITS = "on";
const { browser, fill, stop } = await import("./start.ts");
after(stop);

test("password guessing is stopped, even from many addresses", async () => {
  const call = browser();
  const tries: number[] = [];
  for (let i = 0; i < 12; i++) tries.push((await call("POST", "/session", { email: "sana@example.com", password: "guess" }, { "x-forwarded-for": `10.0.0.${i}` })).status);
  assert.deepEqual(tries, [...Array(10).fill(401), 429, 429]);
  assert.equal((await call("POST", "/session", { email: "omar@example.com", password: "guess" }, { "x-forwarded-for": "10.0.0.1" })).status, 401);
});

test("one visitor can start 20 scans an hour", async () => {
  fill({ "a.js": "1" });
  const call = browser();
  const tries: number[] = [];
  for (let i = 0; i < 21; i++) tries.push((await call("POST", "/scans", { address: `owner/repo${i}` }, { "x-forwarded-for": "10.1.1.1" })).status);
  assert.deepEqual([...new Set(tries.slice(0, 20))], [202]);
  assert.equal(tries[20], 429);
});
