import { useEffect } from "react";
import { Link } from "react-router-dom";
import type { Report } from "../../../server/scan/types.ts";
import type { Severity } from "../../../server/scan/types.ts";
import type { Scan, SeenReport } from "../api.ts";
import { ReportView } from "../ReportView.tsx";
import sample from "../sample.json";

const { commit, scannedAt, ...report } = sample as unknown as Report & { commit: string; scannedAt: number };
const open = { critical: 0, high: 0, medium: 0, low: 0 } as Record<Severity, number>;
for (const { severity } of report.findings) open[severity]++;

const scan: Scan = {
  id: "example",
  state: "done",
  problem: null,
  commit,
  startedAt: scannedAt,
  endedAt: scannedAt,
  repo: { id: "example", host: "github.com", owner: "ranatalhamajid1", name: "ai-devsecops-security-hub", branch: "main" },
  report: { ...report, open, findings: report.findings.map((finding) => ({ ...finding, accepted: null, isNew: false })) } as SeenReport,
};

export function Sample() {
  useEffect(() => void (document.title = "A finished scan | Security Hub"), []);
  return (
    <ReportView
      scan={scan}
      arrive
      actions={
        <Link className="button" to="/">
          Scan your own repo
        </Link>
      }
    />
  );
}
