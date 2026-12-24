import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api, Refused, type Scan } from "../api.ts";
import type { Me } from "../App.tsx";
import { ReportView } from "../ReportView.tsx";
import { Screen } from "../Screen.tsx";
import { LANE_WORDS, LANES } from "../words.ts";

const STEPS = ["fetch", ...LANES] as const;

export function ScanPage({ me }: { me: Me }) {
  const { id } = useParams();
  const [scan, setScan] = useState<Scan | null>(null);
  const [problem, setProblem] = useState<Refused | null>(null);
  const [again, setAgain] = useState("");
  const watched = useRef(false);
  const go = useNavigate();

  const load = useCallback(async () => {
    try {
      const next = await api<Scan>("GET", `/scans/${id}`);
      setProblem(null);
      setScan(next);
      return next;
    } catch (error) {
      setProblem(error as Refused);
      return null;
    }
  }, [id]);

  useEffect(() => {
    let timer = 0;
    let gone = false;
    watched.current = false;
    setScan(null);
    const look = async () => {
      const next = await load();
      if (gone) return;
      if (next && (next.state === "waiting" || next.state === "running")) (watched.current = true), (timer = window.setTimeout(look, 600));
      else if (!next) timer = window.setTimeout(look, 4000);
    };
    void look();
    return () => {
      gone = true;
      clearTimeout(timer);
    };
  }, [load]);

  const name = scan ? scan.repo.name : "";
  useEffect(() => void (document.title = name ? `${name} | Security Hub` : "Security Hub"), [name]);

  async function rescan() {
    if (again === "busy") return;
    setAgain("busy");
    try {
      const { repo } = scan!;
      const started = await api<{ id: string }>("POST", "/scans", { address: `${repo.host}/${repo.owner}/${repo.name}`, branch: repo.branch });
      setAgain("");
      go(`/scans/${started.id}`);
    } catch (error) {
      setAgain((error as Error).message);
    }
  }

  if (problem && (!scan || problem.status === 404)) {
    return (
      <main className="page narrow">
        <h1>This scan can't be opened</h1>
        <p>{problem.message}</p>
        <Link className="button" to="/">
          Scan a repo
        </Link>
      </main>
    );
  }
  if (!scan) return <main className="page narrow" aria-busy="true" />;

  const rescanButton = (
    <button type="button" className="button" aria-disabled={again === "busy"} onClick={rescan}>
      {again === "busy" ? "Finding it…" : "Scan again"}
    </button>
  );
  const trouble = again && again !== "busy" && (
    <p role="status" className="problem">
      {again}
    </p>
  );

  if (scan.state === "done") {
    return (
      <ReportView
        key={scan.id}
        scan={scan}
        arrive={watched.current}
        canExplain={me.canExplain}
        onChange={async () => void (await load())}
        actions={
          <>
            {rescanButton}
            <span className="downloads">
              Download as{" "}
              {(["md", "json", "sarif"] as const).map((kind) => (
                <a key={kind} href={`/api/scans/${scan.id}/report.${kind}`} download>
                  {{ md: "text", json: "JSON", sarif: "SARIF" }[kind]}
                </a>
              ))}
            </span>
            {trouble}
            {me.user?.guest && (
              <p className="note">
                Only this browser can open this scan. <Link to="/account">Make an account</Link> to keep it.
              </p>
            )}
          </>
        }
      />
    );
  }

  if (scan.state === "failed") {
    return (
      <main className="page narrow">
        <h1>
          <span>{scan.repo.owner}/</span>
          <b>{name}</b> wasn't scanned
        </h1>
        <p>{scan.problem}</p>
        {rescanButton}
        {trouble}
      </main>
    );
  }

  const step = scan.progress ? STEPS.indexOf(scan.progress.step) : -1;
  const megabytes = (scan.progress?.bytes ?? 0) / 1024 / 1024;
  return (
    <main className="page running">
      <div>
        <h1>
          <span>{scan.repo.owner}/</span>
          <b>{name}</b>
        </h1>
        <ol>
          {STEPS.map((each, i) => (
            <li key={each} className={i < step ? "is-done" : i === step ? "is-now" : ""} aria-current={i === step ? "step" : undefined}>
              {each === "fetch" ? "Fetching the files" : LANE_WORDS[each].reads}
              {each === "fetch" && megabytes >= 0.1 && <span> {megabytes.toFixed(1)} MB</span>}
            </li>
          ))}
        </ol>
        <p role="status">{scan.state === "waiting" ? (scan.ahead ? `${scan.ahead} in front of you.` : "You're next.") : problem ? "Lost touch with the server. Still trying." : ""}</p>
      </div>
      <Screen name={name} bag={null} />
    </main>
  );
}
