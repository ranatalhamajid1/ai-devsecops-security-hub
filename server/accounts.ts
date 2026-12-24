import { createHash, randomBytes, scrypt, timingSafeEqual, type ScryptOptions } from "node:crypto";
import { promisify } from "node:util";
import type { NextFunction, Request, Response } from "express";
import { all, one, run } from "./db.ts";
import { Problem } from "./problem.ts";

export type User = { id: string; email: string | null; password: string | null };
export type Asked = Request & { user?: User | null };

const DAY = 24 * 60 * 60 * 1000;
const SESSION_DAYS = 30;
const production = process.env.NODE_ENV === "production" || Boolean(process.env.RENDER);
const COOKIE = production ? "__Host-hub" : "hub";
const cookie = { httpOnly: true, secure: production, sameSite: "lax", path: "/" } as const;

const derive = promisify<string, Buffer, number, ScryptOptions, Buffer>(scrypt);
const COST = { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const sha256 = (text: string) => createHash("sha256").update(text).digest("hex");
export const newId = (bytes = 12) => randomBytes(bytes).toString("base64url");

async function hashPassword(password: string) {
  const salt = randomBytes(16);
  return `${salt.toString("hex")}:${(await derive(password, salt, 32, COST)).toString("hex")}`;
}
async function matches(password: string, stored: string) {
  const [salt, key] = stored.split(":");
  return timingSafeEqual(await derive(password, Buffer.from(salt, "hex"), 32, COST), Buffer.from(key, "hex"));
}
// Checked when the email is unknown, so both answers take the same time.
const nobody = hashPassword(newId());

/**
 * Asks Have I Been Pwned how often a password has appeared in stolen lists.
 * Only the first 5 letters of its SHA-1 are sent, so the site can't tell which password it was.
 */
export async function timesStolen(password: string) {
  // security-hub-ok: this is the format the site asks for, and it is never stored
  const hash = createHash("sha1").update(password).digest("hex").toUpperCase();
  try {
    const response = await fetch(`https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`, { headers: { "Add-Padding": "true", "User-Agent": "security-hub" }, signal: AbortSignal.timeout(4000) });
    if (!response.ok) return 0;
    const line = (await response.text()).split(/\r?\n/).find((each) => each.startsWith(`${hash.slice(5)}:`));
    return Number(line?.split(":")[1] ?? 0);
  } catch {
    return 0; // Nobody should be locked out because another site is down.
  }
}

function cleanEmail(value: unknown) {
  const email = typeof value === "string" ? value.trim().toLowerCase() : "";
  if (email.length > 200 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Problem(400, "Enter an email address, like name@example.com.");
  return email;
}

export const describe = (user: User) => ({ email: user.email, guest: !user.email });

export function addGuest() {
  const id = newId();
  run("INSERT INTO users (id, created_at) VALUES (?, ?)", id, Date.now());
  return one<User>("SELECT * FROM users WHERE id = ?", id)!;
}

/** Makes an account. A guest keeps their scans, because the same person gets the email and password. */
export async function register(guest: User | null | undefined, body: Record<string, unknown> | undefined) {
  const email = cleanEmail(body?.email);
  const password = body?.password;
  if (typeof password !== "string" || password.length < 10 || password.length > 200) throw new Problem(400, "Use a password of 10 characters or more.");
  const stolen = await timesStolen(password);
  if (stolen) throw new Problem(400, `That password is in lists of stolen passwords (seen ${stolen.toLocaleString("en")} ${stolen === 1 ? "time" : "times"}), so it would be guessed quickly. Use a different one.`);
  const hash = await hashPassword(password);
  if (one("SELECT id FROM users WHERE email = ?", email)) throw new Problem(409, "That email already has an account. Sign in instead.");
  const id = guest?.id ?? addGuest().id;
  run("UPDATE users SET email = ?, password = ? WHERE id = ?", email, hash, id);
  return one<User>("SELECT * FROM users WHERE id = ?", id)!;
}

export async function checkPassword(body: Record<string, unknown> | undefined) {
  const email = typeof body?.email === "string" ? body.email.trim().toLowerCase() : "";
  const password = typeof body?.password === "string" ? body.password.slice(0, 200) : "";
  const user = one<User>("SELECT * FROM users WHERE email = ?", email);
  const right = await matches(password, user?.password ?? (await nobody));
  if (!user || !right) throw new Problem(401, "That email and password don't match.");
  return user;
}

const cookieIn = (req: Request) => req.headers.cookie?.split("; ").find((part) => part.startsWith(`${COOKIE}=`))?.slice(COOKIE.length + 1);

export function endSession(req: Request) {
  const token = cookieIn(req);
  if (token) run("DELETE FROM sessions WHERE hash = ?", sha256(token));
}
export function signIn(req: Request, res: Response, user: User) {
  endSession(req);
  const token = newId(32);
  run("INSERT INTO sessions (hash, user_id, expires_at) VALUES (?, ?, ?)", sha256(token), user.id, Date.now() + SESSION_DAYS * DAY);
  res.cookie(COOKIE, token, { ...cookie, maxAge: SESSION_DAYS * DAY });
}
export function signOut(req: Request, res: Response) {
  endSession(req);
  res.clearCookie(COOKIE, cookie);
}

/** Puts whoever is asking on req.user, or null. */
export function findUser(req: Asked, _: Response, next: NextFunction) {
  const token = cookieIn(req);
  req.user = (token && one<User>("SELECT users.* FROM sessions JOIN users ON users.id = user_id WHERE hash = ? AND expires_at > ?", sha256(token), Date.now())) || null;
  next();
}

/** Forgets old sessions, and guests who can no longer come back. */
export function tidy(now = Date.now()) {
  run("DELETE FROM sessions WHERE expires_at <= ?", now);
  run("DELETE FROM users WHERE email IS NULL AND created_at < ? AND NOT EXISTS (SELECT 1 FROM sessions WHERE user_id = users.id)", now - DAY);
  // The ten newest scans of each repo are enough to see where it is going.
  for (const { id } of all<{ id: string }>("SELECT id FROM (SELECT id, row_number() OVER (PARTITION BY repo_id ORDER BY started_at DESC, rowid DESC) AS n FROM scans) WHERE n > 10")) run("DELETE FROM scans WHERE id = ?", id);
}
