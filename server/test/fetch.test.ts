import assert from "node:assert/strict";
import { Readable } from "node:stream";
import { test } from "node:test";
import { createGzip, gzipSync } from "node:zlib";
import { pack } from "tar-stream";
import { LIMITS, readAddress, unpack } from "../scan/fetch.ts";

test("reads the addresses people paste", () => {
  const read = (...input: [string, string?]) => Object.values(readAddress(...input)).join(" ");
  assert.equal(read("owner/name"), "github.com owner name ");
  assert.equal(read(" https://github.com/owner/name.git "), "github.com owner name ");
  assert.equal(read("https://www.github.com/owner/na.me/?tab=readme"), "github.com owner na.me ");
  assert.equal(read("github.com/owner/name/tree/feat/new-thing"), "github.com owner name feat/new-thing");
  assert.equal(read("https://gitlab.com/owner/name/-/tree/dev"), "gitlab.com owner name dev");
  assert.equal(read("owner/name", "main"), "github.com owner name main");
});

test("refuses every other address", () => {
  for (const bad of ["", "name", "http://localhost/a/b", "https://169.254.169.254/latest/meta-data", "https://github.com.evil.com/a/b", "https://evil.com/github.com/a/b", "https://a@evil.com/a/b", "github.com/../../etc", "github.com/a/..", "file:///etc/passwd", "a/b\r\nHost: x", 5, null, undefined, "x".repeat(400)]) assert.throws(() => readAddress(bad), { status: 400 }, String(bad));
  for (const branch of ["../x", "-x", "a b", "a\nb", "x".repeat(300)]) assert.throws(() => readAddress("a/b", branch), { status: 400 }, branch);
});

type Entry = [string, string | Buffer, object?];
function archive(...entries: Entry[]) {
  const tar = pack();
  for (const [name, content, header] of entries) header ? tar.entry({ name, ...header }) : tar.entry({ name }, content as Buffer);
  tar.finalize();
  return tar.pipe(createGzip());
}

test("keeps text, and counts the rest without reading it", async () => {
  const files = await unpack(archive(["r-1/a.js", "1\r\n2"], ["r-1/logo.png", Buffer.from([1, 0, 2])], ["r-1/node_modules/x/i.js", "x"], ["r-1/dist/a.js", "x"], ["r-1/link", "", { type: "symlink", linkname: "/etc/passwd" }], ["r-1/big.txt", "x".repeat(LIMITS.file + 1)]));
  assert.deepEqual(files.map(({ path, text }) => [path, text]), [["a.js", "1\n2"], ["logo.png", null], ["node_modules/x/i.js", null], ["dist/a.js", null], ["big.txt", null]]);
});

test("stops a repo that is too big, before or after unpacking", async () => {
  const small = { ...LIMITS, download: 2000, unpacked: 100_000 };
  await assert.rejects(unpack(archive(["r/a", Buffer.alloc(200_000)]), small), { status: 413 });
  await assert.rejects(unpack(Readable.from([Buffer.alloc(5000)]), small), { status: 413 });
});

test("a broken download is an error, not an empty repo", async () => {
  const whole = gzipSync(Buffer.alloc(5000, 1));
  await assert.rejects(unpack(Readable.from([whole.subarray(0, 12)])));
  await assert.rejects(unpack(Readable.from(["not a zip"])));
});
