import { useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { Link, useNavigate } from "react-router-dom";
import { ago, api, count, type ListedRepo, type ListedScan } from "../api.ts";
import type { Me } from "../App.tsx";
import { colourOf } from "../bag.ts";
import { sayVerdict } from "../words.ts";

function Case({ name }: { name: string }) {
  return (
    <svg viewBox="0 0 64 52" aria-hidden="true" className="case">
      <path d="M24 9V3h16v6" fill="none" stroke="var(--ink)" strokeWidth="3.500" />
      <rect x="2" y="9" width="60" height="38" rx="6" fill={colourOf(name)} />
      <path d="M14 9v38M26 9v38M38 9v38M50 9v38" stroke="#000" strokeOpacity=".18" strokeWidth="2" />
      <path d="M2 28h60" stroke="#000" strokeOpacity=".35" strokeWidth="2" />
      <path d="M10 47h7v4h-7zM47 47h7v4h-7z" fill="var(--ink)" />
    </svg>
  );
}

const sum = (open: ListedScan["open"]) => Object.values(open ?? {}).reduce((a, b) => a + b, 0);

export function Repos({ me }: { me: Me }) {
  const [repos, setRepos] = useState<ListedRepo[] | null>(null);
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState("");
  const [asking, setAsking] = useState("");
  const go = useNavigate();
  const load = () => api<{ repos: ListedRepo[] }>("GET", "/repos").then(({ repos }) => setRepos(repos), (error) => setProblem(error.message));
  useEffect(() => {
    document.title = "My repos | Security Hub";
    void load();
  }, [me.user?.email]);

  async function attempt(id: string, work: () => Promise<unknown>) {
    if (busy) return;
    setBusy(id);
    setProblem("");
    try {
      await work();
    } catch (error) {
      setProblem((error as Error).message);
    }
    setBusy("");
  }

  return (
    <main className="page">
      <h1>My repos</h1>
      <p role="status" className="problem">
        {problem}
      </p>
      {repos?.length === 0 && (
        <div className="empty">
          <p>The belt is empty. Repos you scan are listed here, with how each one is doing over time.</p>
          <Link className="button" to="/">
            Scan a repo
          </Link>
        </div>
      )}
      <ul className="repos">
        <AnimatePresence>
          {repos?.map((repo) => {
            const [latest] = repo.scans;
            const last = repo.scans.find((scan) => scan.verdict);
            const words = last && sayVerdict(last.verdict!, last.open!);
            const most = Math.max(1, ...repo.scans.map((scan) => sum(scan.open)));
            return (
              <motion.li key={repo.id} layout exit={{ x: "60%", opacity: 0 }} transition={{ type: "spring", stiffness: 260, damping: 30 }}>
                <Case name={repo.name} />
                <div className="repo-words">
                  <h2>
                    <Link to={`/scans/${latest.id}`}>
                      <span>{repo.owner}/</span>
                      {repo.name}
                    </Link>
                  </h2>
                  <p>
                    Branch {repo.branch}, scanned {ago(latest.at)}
                    {latest.state === "failed" && ", but that scan didn't finish"}
                  </p>
                </div>
                {last && words ? (
                  <p className={`mini ${last.verdict}`}>
                    <strong>{words.sign}</strong>
                    <span>{sum(last.open) ? `${count(sum(last.open), "thing")} open` : "Nothing open"}</span>
                  </p>
                ) : (
                  <p className="mini unread">{latest.state === "failed" ? "No finished scan yet" : "Scanning now"}</p>
                )}
                <ol className="trend" aria-label="Things found in each scan, oldest first">
                  {[...repo.scans].reverse().map((scan) => {
                    const { critical = 0, high = 0, medium = 0, low = 0 } = scan.open ?? {};
                    return (
                      <li key={scan.id}>
                        <Link to={`/scans/${scan.id}`} aria-label={scan.open ? `${ago(scan.at)}: ${critical + high} serious, ${medium + low} smaller` : `${ago(scan.at)}: not finished`}>
                          <i className="serious" style={{ height: `${((critical + high) / most) * 100}%` }} />
                          <i className="smaller" style={{ height: `${((medium + low) / most) * 100}%` }} />
                        </Link>
                      </li>
                    );
                  })}
                </ol>
                <div className="actions">
                  {asking === repo.id ? (
                    <>
                      <span>Remove it and all its scans?</span>
                      <button type="button" className="quiet danger" autoFocus onClick={() => attempt(repo.id, async () => (await api("DELETE", `/repos/${repo.id}`), setAsking(""), await load()))}>
                        Remove
                      </button>
                      <button type="button" className="quiet" onClick={() => setAsking("")}>
                        Keep
                      </button>
                    </>
                  ) : (
                    <>
                      <button type="button" className="quiet" aria-disabled={busy === repo.id} onClick={() => attempt(repo.id, async () => go(`/scans/${(await api<{ id: string }>("POST", "/scans", { address: `${repo.host}/${repo.owner}/${repo.name}`, branch: repo.branch })).id}`))}>
                        {busy === repo.id ? "Finding it…" : "Scan again"}
                      </button>
                      <button type="button" className="quiet" aria-label={`Remove ${repo.owner}/${repo.name}`} onClick={() => setAsking(repo.id)}>
                        Remove
                      </button>
                    </>
                  )}
                </div>
              </motion.li>
            );
          })}
        </AnimatePresence>
      </ul>
      {me.user?.guest && Boolean(repos?.length) && (
        <p className="note">
          Only this browser can see this list. <Link to="/account">Make an account</Link> to keep it.
        </p>
      )}
    </main>
  );
}
