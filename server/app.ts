import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import express, { type NextFunction, type Request, type Response } from "express";
import { ipKeyGenerator, rateLimit } from "express-rate-limit";
import helmet from "helmet";
import { addGuest, checkPassword, describe, findUser, register, signIn, signOut, type Asked } from "./accounts.ts";
import { one } from "./db.ts";
import { canExplain, explain } from "./explain.ts";
import { Problem } from "./problem.ts";
import { toMarkdown, toSarif } from "./scan/export.ts";
import { accept, forget, list, lookUp, read, readFinding, readForExport, start, unaccept } from "./scans.ts";

const SITE = path.join(import.meta.dirname, "..", "client", "dist");

/**
 * Whose limit a request counts against. On Render `req.ip` is one of Render's own addresses and
 * changes between requests. Cloudflare sits in front of every Render service and sets
 * CF-Connecting-IP itself, so a visitor can't choose it. Anywhere else that header is ignored.
 */
function visitor(req: Request) {
  const found = process.env.RENDER ? req.get("cf-connecting-ip") : undefined;
  return ipKeyGenerator(found && net.isIP(found) ? found : (req.ip ?? ""), 64);
}

const limit = (minutes: number, most: number, message: string, key?: (req: Asked) => string) =>
  rateLimit({
    windowMs: minutes * 60_000,
    limit: most,
    standardHeaders: true,
    legacyHeaders: false,
    skip: () => process.env.RATE_LIMITS === "off",
    keyGenerator: (req) => (key ? key(req as Asked) : visitor(req)),
    handler: () => {
      throw new Problem(429, message);
    },
  });

/** Only this site's own pages may change anything, whatever cookies the browser sends along. */
function sameSite(req: Asked, _: Response, next: NextFunction) {
  const from = req.headers["sec-fetch-site"];
  if (!["GET", "HEAD"].includes(req.method) && ((from && from !== "same-origin" && from !== "none") || !req.is("application/json"))) throw new Problem(403, "That request didn't come from this site.");
  next();
}

export function createApp() {
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", 1);
  app.use(
    helmet({
      contentSecurityPolicy: { useDefaults: false, directives: { defaultSrc: ["'none'"], scriptSrc: ["'self'"], styleSrc: ["'self'"], styleSrcAttr: ["'unsafe-inline'"], fontSrc: ["'self'"], imgSrc: ["'self'", "data:"], connectSrc: ["'self'"], manifestSrc: ["'self'"], formAction: ["'self'"], baseUri: ["'none'"], frameAncestors: ["'none'"] } },
      referrerPolicy: { policy: "same-origin" },
    }),
  );

  const api = express.Router();
  api.use((_, res, next) => {
    res.set("Cache-Control", "no-store");
    next();
  });
  api.use(limit(1, 240, "That's a lot of requests. Wait a minute and try again."), sameSite, express.json({ limit: "10kb" }), findUser);

  api.get("/health", (_, res) => void res.json({ ok: Boolean(one("SELECT 1 AS ok")) }));

  api.get("/me", (req: Asked, res) => void res.json({ user: req.user ? describe(req.user) : null, canExplain: canExplain() }));
  const guesses = limit(15, 10, "Too many tries for that email. Wait 15 minutes and try again.", (req) => `email:${String(req.body?.email).trim().toLowerCase().slice(0, 200)}`);
  api.post("/accounts", limit(60, 10, "Too many new accounts from here. Try again in an hour."), async (req: Asked, res) => {
    if (req.user?.email) throw new Problem(400, "You're already signed in.");
    const user = await register(req.user, req.body);
    signIn(req, res, user);
    res.status(201).json({ user: describe(user) });
  });
  api.post("/session", guesses, async (req: Asked, res) => {
    const user = await checkPassword(req.body);
    signIn(req, res, user);
    res.json({ user: describe(user) });
  });
  api.delete("/session", (req, res) => {
    signOut(req, res);
    res.status(204).end();
  });

  api.get("/repos", (req: Asked, res) => void res.json({ repos: list(req.user) }));
  api.delete("/repos/:id", (req: Asked, res) => {
    forget(req.user, String(req.params.id));
    res.status(204).end();
  });

  api.post("/scans", limit(60, 20, "That's 20 scans in an hour. Wait a while, or run it on your own computer. The README says how."), async (req: Asked, res) => {
    const repo = await lookUp(req.body);
    const user = req.user ?? addGuest();
    if (!req.user) signIn(req, res, user);
    res.status(202).json({ id: start(user, repo) });
  });
  api.get("/scans/:id", (req: Asked, res) => void res.json(read(req.user, String(req.params.id))));
  api.get("/scans/:id/report.:kind", (req: Asked, res) => {
    const { about, report } = readForExport(req.user, String(req.params.id));
    const kind = String(req.params.kind);
    const body = kind === "md" ? toMarkdown(about, report) : kind === "json" ? JSON.stringify({ ...about, ...report, files: undefined }, null, 2) : kind === "sarif" ? JSON.stringify(toSarif(report), null, 2) : null;
    if (!body) throw new Problem(404, "Reports come as md, json or sarif.");
    res.attachment(`${about.name.replace("/", "-")}.${kind}`).type(kind === "md" ? "text/markdown" : "application/json").send(body);
  });
  api.put("/scans/:id/accepted/:finding", (req: Asked, res) => {
    accept(req.user, String(req.params.id), String(req.params.finding), req.body?.reason);
    res.status(204).end();
  });
  api.delete("/scans/:id/accepted/:finding", (req: Asked, res) => {
    unaccept(req.user, String(req.params.id), String(req.params.finding));
    res.status(204).end();
  });
  api.post("/scans/:id/explain/:finding", limit(60, 30, "That's 30 explanations in an hour. Wait a while and try again."), async (req: Asked, res) => {
    res.json({ text: await explain(readFinding(req.user, String(req.params.id), String(req.params.finding)).finding) });
  });
  api.use(() => {
    throw new Problem(404, "There's nothing at that address.");
  });
  app.use("/api", api);

  if (fs.existsSync(SITE)) {
    app.use("/assets", express.static(path.join(SITE, "assets"), { immutable: true, maxAge: "1y", fallthrough: false }));
    app.use(express.static(SITE, { index: false }));
    app.get("/{*page}", (_, res) => res.set("Cache-Control", "no-cache").sendFile(path.join(SITE, "index.html")));
  }

  app.use((error: Error & { status?: number; type?: string }, _req: Asked, res: Response, next: NextFunction) => {
    if (res.headersSent) return next(error);
    if (error instanceof Problem) return void res.status(error.status).json({ error: error.message });
    if (error.status && error.status < 500) return void res.status(error.status).json({ error: error.type === "entity.too.large" ? "That's too much text." : "That request couldn't be read." });
    console.error(error);
    res.status(500).json({ error: "Something went wrong on our side. Try again." });
  });
  return app;
}
