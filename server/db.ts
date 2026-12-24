import fs from "node:fs";
import path from "node:path";
import { DatabaseSync, type SQLInputValue, type StatementSync } from "node:sqlite";

const file = process.env.DATABASE_PATH || path.join(import.meta.dirname, "data", "hub.db");
fs.mkdirSync(path.dirname(file), { recursive: true });

export const db = new DatabaseSync(file);
db.exec(`
  PRAGMA journal_mode = WAL;

  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE,          -- empty for guests
    password TEXT,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS sessions (
    hash TEXT PRIMARY KEY,      -- of the cookie, so a copy of this table signs nobody in
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS repos (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    host TEXT NOT NULL,
    owner TEXT NOT NULL,
    name TEXT NOT NULL,
    branch TEXT NOT NULL,
    UNIQUE (user_id, host, owner, name, branch)
  );

  CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    commit_hash TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'running', 'done', 'failed')),
    problem TEXT,
    report TEXT,
    started_at INTEGER NOT NULL,
    ended_at INTEGER
  );
  CREATE INDEX IF NOT EXISTS scans_by_repo ON scans(repo_id, started_at);

  -- Findings the person has looked at and decided to live with. They stay set aside in later scans.
  CREATE TABLE IF NOT EXISTS accepted (
    repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (repo_id, finding_id)
  );
`);

const prepared = new Map<string, StatementSync>();
function statement(sql: string) {
  let ready = prepared.get(sql);
  if (!ready) prepared.set(sql, (ready = db.prepare(sql)));
  return ready;
}
export const one = <T>(sql: string, ...values: SQLInputValue[]) => statement(sql).get(...values) as T | undefined;
export const all = <T>(sql: string, ...values: SQLInputValue[]) => statement(sql).all(...values) as T[];
export const run = (sql: string, ...values: SQLInputValue[]) => statement(sql).run(...values);
