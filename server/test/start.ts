import assert from "node:assert/strict";
import fs from "node:fs";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import type { Pointed } from "../scan/fetch.ts";
import type { RepoFile } from "../scan/types.ts";

// Each test file runs in its own process, with its own empty database.
const folder = fs.mkdtempSync(path.join(os.tmpdir(), "hub-test-"));
process.env.DATABASE_PATH = path.join(folder, "hub.db");
process.env.RATE_LIMITS ??= "off";
export const { db, one, run } = await import("../db.ts");
const { createApp } = await import("../app.ts");
export const { outside, stopUnfinished } = await import("../scans.ts");
const { inspect } = await import("../scan/index.ts");

/** What the next scan will find in the repo, in place of a download. */
export const repo = { files: [] as RepoFile[], commit: "a".repeat(40) };
export const fill = (files: Record<string, string>) => (repo.files = Object.entries(files).map(([path, text]) => ({ path, size: text.length, text })));
outside.findCommit = async (wanted) => ({ ...wanted, branch: wanted.branch ?? "main", commit: repo.commit }) as Pointed;
outside.scan = (_, onStep) => inspect(repo.files, { onStep, lookup: async () => ({ matches: new Map(), missed: 0 }) });

const server = createApp().listen(0, "127.0.0.1");
await new Promise((resolve) => server.once("listening", resolve));
export const site = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
export function stop() {
  server.closeAllConnections();
  server.close();
  db.close();
  fs.rmSync(folder, { recursive: true, force: true });
}

/** A person with their own cookie. */
export function browser() {
  let cookie = "";
  return async function call(method: string, route: string, body?: unknown, headers: Record<string, string> = {}) {
    const response = await fetch(`${site}/api${route}`, { method, headers: { "Content-Type": "application/json", cookie, ...headers }, body: method === "GET" ? undefined : typeof body === "string" ? body : JSON.stringify(body ?? {}) });
    const set = response.headers.get("set-cookie");
    if (set) cookie = set.split(";")[0];
    const text = await response.text();
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    let json: any = null;
    try {
      json = JSON.parse(text);
    } catch {}
    return { status: response.status, set, headers: response.headers, text, body: json };
  };
}

export async function scan(call: ReturnType<typeof browser>, address = "owner/name") {
  const { body } = await call("POST", "/scans", { address });
  assert.ok(body.id, body.error);
  for (let tries = 0; tries < 500; tries++) {
    const { body: seen } = await call("GET", `/scans/${body.id}`);
    if (seen.state === "done" || seen.state === "failed") return seen;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error("That scan never ended.");
}
