# AI DevSecOps Security Hub

Put a public GitHub or GitLab repo through security. The app reads every file, draws the repo as a suitcase in an airport X-ray, and puts a red frame round each thing that shouldn't be there.

![A finished scan of this app's own first version](docs/scan.jpg)

## What it looks for

| Check | Where it looks |
| --- | --- |
| Keys and passwords | Keys in the shapes AWS, GitHub, GitLab, Stripe, OpenAI, Anthropic, Slack, SendGrid, npm and Google use, private keys, database addresses with a password, random-looking values with a name like `apiKey`, and filled-in `.env` files |
| Packages | Exact versions in npm, Yarn, pnpm, pip, Poetry, uv, Pipenv, Cargo, Go, Composer and Bundler files, looked up in [OSV.dev](https://osv.dev) |
| Unsafe code | JavaScript and TypeScript through their syntax tree, Python and PHP line by line |
| Pipeline | GitHub Actions, Dockerfiles and Compose files |

Every finding says where it is, why it matters and how to fix it. You can set one aside with a reason, and it stays aside in later scans. A new scan of the same repo shows what is new and what is gone.

## What it can't do

- It reads the newest version of each file. A key that was deleted in an earlier commit isn't found.
- It doesn't know what your app is meant to allow, so it can't find a missing permission check.
- Go, Java and other languages are checked for keys, packages and pipelines, but not for unsafe code.

A check that couldn't run is shown as such, and the result is then "Not checked", never "Clear".

## Run it

You need Node.js 22.18 or newer. There is nothing else to install or set up.

```sh
npm install
npm run build
npm start
```

Then open http://localhost:4000. While changing the site, run `npm run dev` and `npm run dev:site` side by side.

With Docker:

```sh
docker build -t security-hub .
docker run -p 4000:4000 -v security-hub:/app/server/data security-hub
```

## Scan a folder

```sh
npm run scan -- ../my-project --fail-on high --sarif result.sarif
```

It ends with 1 when it finds something at that level or above, and with 2 when a check couldn't run. If a finding is fine as it is, say why on that line or the one above it:

```js
// security-hub-ok: the formula comes from our own list
```

## In your pipeline

This shows the findings in the Security tab of a public GitHub repo:

```yaml
name: Security
on: [push]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          path: project
      - uses: actions/checkout@v4
        with:
          repository: ranatalhamajid1/ai-devsecops-security-hub
          path: hub
      - uses: actions/setup-node@v4
        with:
          node-version: 24
      - run: npm ci --prefix hub
      - run: npm run scan --prefix hub -- ../project --sarif ../result.sarif
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: result.sarif
```

## How it stays safe itself

- Repos are downloaded only from github.com and gitlab.com, and other addresses are refused. The download is unpacked in memory with limits on its size. Nothing is written to disk and nothing from a repo is ever run.
- Each scan runs in a thread of its own with a memory limit and a time limit, so a hostile repo can't freeze the site.
- Keys are masked before a result is saved.
- Sessions are random cookies that scripts can't read, and only their hash is stored. Passwords go through scrypt. New ones are checked against Have I Been Pwned by sending the first 5 letters of a hash.
- Every scan belongs to one person. Anyone else gets the same answer as for a scan that doesn't exist.
- Sign-in tries, new accounts and scans are limited.
- The app scans itself on every push.

## The AI part

With an `OPENAI_API_KEY`, each finding gets an "Explain it another way" button. The model sees that one finding, with keys already masked, and nothing else from the repo. It never decides what is found or how serious it is. Without a key the button isn't there.

## How it's built

React, Framer Motion and canvas on the front. Express 5 and Node's own SQLite on the back, in TypeScript that Node runs directly.

```
client/src/bag.ts        packs a repo's files into the suitcase and draws it
client/src/Belt.tsx      the moving belt on the front page
server/scan/             the scanner, which also runs on its own from the command line
server/scans.ts          the queue, results, and what was set aside
server/test/             npm test
```
