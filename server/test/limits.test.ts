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

test("on Render each visitor has their own limit", async (t) => {
  process.env.RENDER = "true";
  t.after(() => delete process.env.RENDER);
  const call = browser();
  const left = async (address: string, inside: string) =>
    Number((await call("GET", "/health", undefined, { "cf-connecting-ip": address, "x-forwarded-for": inside })).headers.get("ratelimit-remaining"));
  const first = await left("203.0.113.1", "10.2.0.1");
  assert.equal(await left("203.0.113.1", "10.2.0.2"), first - 1);
  assert.equal(await left("203.0.113.2", "10.2.0.1"), first);
  // The same home, using another of its IPv6 addresses.
  await left("2001:db8:1:2::1", "10.2.0.1");
  assert.equal(await left("2001:db8:1:2::ffff", "10.2.0.1"), first - 1);
});

test("elsewhere a visitor can't choose their address", async () => {
  const call = browser();
  const left = async (address: string) =>
    Number((await call("GET", "/health", undefined, { "cf-connecting-ip": address, "x-forwarded-for": "10.3.0.1" })).headers.get("ratelimit-remaining"));
  const first = await left("203.0.113.8");
  assert.equal(await left("203.0.113.9"), first - 1);
});
