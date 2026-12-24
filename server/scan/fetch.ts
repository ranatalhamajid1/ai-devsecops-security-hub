import type { IncomingMessage } from "node:http";
import { get } from "node:https";
import { Transform, type Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { createGunzip } from "node:zlib";
import { extract } from "tar-stream";
import { Problem } from "../problem.ts";
import type { RepoFile } from "./types.ts";

const MB = 1024 * 1024;
export const LIMITS = { download: 40 * MB, unpacked: 250 * MB, files: 30_000, file: 1 * MB, text: 32 * MB };

export type Repo = { host: "github.com" | "gitlab.com"; owner: string; name: string; branch: string | null };

/** Understands "owner/name" and the address of a repo or of a branch in it. Nothing else can be fetched. */
export function readAddress(input: unknown, branch?: unknown): Repo {
  const help = new Problem(400, "Enter a public GitHub or GitLab repo, like github.com/owner/name.");
  if (typeof input !== "string" || input.length > 300) throw help;
  let text = input.trim().replace(/^(https?:\/\/)?(www\.)?/i, "");
  if (/^[\w.-]+\/[\w.-]+$/.test(text) && !/^(github|gitlab)\.com\//i.test(text)) text = `github.com/${text}`;
  const match = /^(github\.com|gitlab\.com)\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/(?:-\/)?tree\/([^?#]+?))?\/?(?:[?#].*)?$/i.exec(text);
  if (!match || [match[2], match[3]].some((part) => /^\.+$/.test(part))) throw help;
  const wanted = typeof branch === "string" && branch.trim() ? branch.trim() : match[4] ? decodeURIComponent(match[4]) : null;
  if (wanted && (!/^[\w][\w./-]{0,199}$/.test(wanted) || wanted.includes(".."))) throw new Problem(400, "That isn't a branch name.");
  return { host: match[1].toLowerCase() as Repo["host"], owner: match[2], name: match[3], branch: wanted };
}

export type Pointed = Repo & { branch: string; commit: string };

const noAnswer = (host: string) => new Problem(502, `${host} didn't answer. Try again in a minute.`);
/** fetch() would introduce itself as a browser page (Sec-Fetch-Mode: cors), and GitLab doesn't send archives to those. */
const ask = (host: string, path: string, seconds: number) =>
  new Promise<IncomingMessage>((resolve, reject) => {
    get({ host, path, headers: { "User-Agent": "security-hub" }, signal: AbortSignal.timeout(seconds * 1000) }, resolve).on("error", () => reject(noAnswer(host)));
  });

/** Asks Git itself which commit a branch is at. It needs no key and has no hourly limit. */
export async function findCommit(repo: Repo): Promise<Pointed> {
  const { host, owner, name } = repo;
  const response = await ask(host, `/${owner}/${name}.git/info/refs?service=git-upload-pack`, 15);
  const status = response.statusCode ?? 500;
  if (status !== 200) response.resume();
  if (status >= 300 && status < 500 && status !== 429) throw new Problem(404, "There's no public repo at that address. Private repos can't be scanned here.");
  if (status !== 200) throw noAnswer(host);
  let refs = "";
  for await (const part of response.setEncoding("utf8")) {
    refs += part;
    if (refs.length > 8 * MB) break;
  }
  const branch = repo.branch ?? /symref=HEAD:refs\/heads\/(\S+)/.exec(refs)?.[1];
  if (!branch) throw new Problem(400, "That repo is empty.");
  const at = refs.split("\n").find((line) => line.endsWith(` refs/heads/${branch}`) || line.endsWith(` refs/tags/${branch}`));
  const commit = at ? at.slice(4, 44) : /^[0-9a-f]{40}$/.test(branch) ? branch : null;
  if (!commit) throw new Problem(404, `That repo has no branch called “${branch}”.`);
  return { ...repo, branch, commit };
}

const archive = ({ host, owner, name, commit }: Pointed): [string, string] =>
  host === "github.com" ? ["codeload.github.com", `/${owner}/${name}/tar.gz/${commit}`] : ["gitlab.com", `/${owner}/${name}/-/archive/${commit}/${name}.tar.gz`];

const NOT_WRITTEN_BY_HAND = /(^|\/)(node_modules|vendor|bower_components|third_party|dist|build|out|coverage|\.next|\.git|\.yarn|Pods)\//;
const NOT_READ = /\.(min\.(js|css)|map|snap|svg)$/i;

export const worthReading = (path: string) => !NOT_WRITTEN_BY_HAND.test(path) && !NOT_READ.test(path);

export function asText(bytes: Buffer) {
  return bytes.subarray(0, 8000).includes(0) ? null : bytes.toString("utf8").replaceAll("\r\n", "\n");
}

/** Streams a repo's files into memory. Nothing is written to disk and nothing from the repo is ever run. */
export async function unpack(source: Readable, limits = LIMITS, onBytes: (n: number) => void = () => {}) {
  const files: RepoFile[] = [];
  let down = 0;
  let up = 0;
  let kept = 0;
  const tooBig = () => new Problem(413, `That repo is too big for this server. The most is ${limits.download / MB} MB zipped.`);
  const measure = (add: (n: number) => boolean) =>
    new Transform({
      transform(chunk, _, done) {
        done(add(chunk.length) ? null : tooBig(), chunk);
      },
    });
  const tar = extract();
  const reading = (async () => {
    for await (const entry of tar) {
      const { name, type, size = 0 } = entry.header;
      const path = name.split("/").slice(1).join("/");
      if (type !== "file" || !path || files.length >= limits.files) {
        entry.resume();
        continue;
      }
      let text: string | null = null;
      if (size <= limits.file && kept + size <= limits.text && worthReading(path)) {
        const parts: Buffer[] = [];
        for await (const part of entry) parts.push(part as Buffer);
        text = asText(Buffer.concat(parts));
        if (text !== null) kept += size;
      } else entry.resume();
      files.push({ path, size, text });
    }
  })();
  await Promise.all([
    pipeline(source, measure((n) => (onBytes((down += n)), down <= limits.download)), createGunzip(), measure((n) => (up += n) <= limits.unpacked), tar),
    reading,
  ]);
  return files;
}

export async function fetchRepo(repo: Pointed, onBytes?: (n: number) => void) {
  const response = await ask(...archive(repo), 120);
  if (response.statusCode !== 200) {
    response.resume();
    throw new Problem(502, `${repo.host} wouldn't send that repo (${response.statusCode}). Try again in a minute.`);
  }
  try {
    return await unpack(response, LIMITS, onBytes);
  } catch (error) {
    if (error instanceof Problem) throw error;
    throw new Problem(502, "The download stopped halfway. Try again.");
  }
}
