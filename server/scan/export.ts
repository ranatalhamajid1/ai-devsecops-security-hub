import { count, LANES, type Finding, type Lane, type Report } from "./types.ts";

export const LANE_NAMES: Record<Lane, string> = { secret: "Keys and passwords", package: "Packages", code: "Unsafe code", pipeline: "Pipeline" };
type About = { name: string; branch: string; commit: string };

const plain = (text: string) => text.replace(/[\\`*_[\]<>|]/g, "\\$&");

export function toMarkdown({ name, branch, commit }: About, { findings, checks, notes }: Report) {
  const lines = [`# ${name}`, "", `Branch ${branch} at ${commit.slice(0, 7)}. ${count(findings.length, "thing")} found.`];
  for (const lane of LANES) {
    const mine = findings.filter((finding) => finding.lane === lane);
    lines.push("", `## ${LANE_NAMES[lane]}`, "");
    if (!mine.length) lines.push({ done: "Nothing found.", part: "Nothing found, but not all of it could be read.", none: "There was nothing of this kind to read.", failed: "This check couldn't run." }[checks[lane].state]);
    for (const { title, severity, file, line, why, fix, links } of mine) lines.push(`- **${plain(title)}** (${severity}), ${plain(file)}${line ? `:${line}` : ""}`, `  ${plain(why)}`, `  Fix: ${plain(fix)}`, ...links.map((link) => `  ${link}`));
    for (const note of checks[lane].notes) lines.push("", plain(note));
  }
  return `${[...lines, "", ...notes].join("\n").trim()}\n`;
}

/** The format GitHub's own Security tab reads. */
export function toSarif({ findings }: Pick<Report, "findings">) {
  const rules = new Map(findings.map((finding: Finding) => [finding.rule, finding]));
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "Security Hub", informationUri: "https://github.com/ranatalhamajid1/ai-devsecops-security-hub", rules: [...rules].map(([id, { title, fix, links }]) => ({ id, shortDescription: { text: title }, help: { text: fix }, ...(links[0] && { helpUri: links[0] }) })) } },
        results: findings.map(({ id, rule, title, why, severity, file, line }) => ({
          ruleId: rule,
          level: severity === "low" ? "note" : severity === "medium" ? "warning" : "error",
          message: { text: `${title}. ${why}` },
          partialFingerprints: { securityHub: id },
          locations: [{ physicalLocation: { artifactLocation: { uri: file.split("/").map(encodeURIComponent).join("/") }, region: { startLine: line ?? 1 } } }],
        })),
      },
    ],
  };
}
