import { useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { AnimatePresence, motion } from "framer-motion";
import type { Lane } from "../../server/scan/types.ts";
import { ago, api, count, type Scan, type SeenFinding } from "./api.ts";
import { drawKind, pack, type Kind } from "./bag.ts";
import { Screen } from "./Screen.tsx";
import { KIND_WORDS, LANE_WORDS, LANES, sayCheck, sayVerdict, SEVERITY_WORDS } from "./words.ts";

function Small({ kind }: { kind: Kind }) {
  return (
    <canvas
      width={88}
      height={88}
      aria-hidden="true"
      ref={(canvas) => {
        const c = canvas?.getContext("2d");
        if (c) c.clearRect(0, 0, 88, 88), drawKind(c, kind, 44, 44, 36);
      }}
    />
  );
}

function codeAddress({ repo, commit }: Scan, { file, line }: SeenFinding) {
  const path = file.split("/").map(encodeURIComponent).join("/");
  return `https://${repo.host}/${repo.owner}/${repo.name}/${repo.host === "gitlab.com" ? "-/" : ""}blob/${commit}/${path}${line ? `#L${line}` : ""}`;
}

function Details({ scan, finding, canExplain, onChange }: { scan: Scan; finding: SeenFinding; canExplain: boolean; onChange?: () => Promise<void> }) {
  const [reason, setReason] = useState("");
  const [asking, setAsking] = useState(false);
  const [problem, setProblem] = useState("");
  const [words, setWords] = useState("");
  const [busy, setBusy] = useState("");
  const path = `/scans/${scan.id}`;

  async function attempt(what: string, work: () => Promise<void>) {
    if (busy) return;
    setBusy(what);
    setProblem("");
    try {
      await work();
    } catch (error) {
      setProblem((error as Error).message);
    }
    setBusy("");
  }
  const accept = (event: FormEvent) => {
    event.preventDefault();
    void attempt("accept", async () => {
      await api("PUT", `${path}/accepted/${finding.id}`, { reason });
      setAsking(false);
      await onChange?.();
    });
  };

  return (
    <div className="details">
      <p className="where">
        <a href={codeAddress(scan, finding)} target="_blank" rel="noreferrer">
          {finding.file}
          {finding.line && `, line ${finding.line}`}
        </a>
      </p>
      {finding.snippet && (
        <pre tabIndex={0} aria-label="The line it was found on">
          <code>{finding.snippet}</code>
        </pre>
      )}
      <h4>Why it matters</h4>
      <p>{finding.why}</p>
      <h4>How to fix it</h4>
      <p>{finding.fix}</p>
      {finding.note && <p className="note">{finding.note}</p>}
      {(finding.links.length > 0 || finding.cwe) && (
        <p className="links">
          {finding.links.map((link) => (
            <a key={link} href={link} target="_blank" rel="noreferrer">
              {link.split("/").pop()}
            </a>
          ))}
          {finding.cwe && (
            <a href={`https://cwe.mitre.org/data/definitions/${finding.cwe.slice(4)}.html`} target="_blank" rel="noreferrer">
              {finding.cwe}
            </a>
          )}
        </p>
      )}
      {words && (
        <div className="explained">
          <h4>In other words</h4>
          <p>{words}</p>
          <p className="note">Written by a language model from this one finding. Check it before you rely on it.</p>
        </div>
      )}
      {onChange && (
        <div className="actions">
          {finding.accepted ? (
            <>
              <p className="note">You set this aside: “{finding.accepted}”</p>
              <button type="button" className="quiet" onClick={() => attempt("accept", async () => void (await api("DELETE", `${path}/accepted/${finding.id}`), await onChange()))}>
                Count it again
              </button>
            </>
          ) : asking ? (
            <form onSubmit={accept}>
              <label htmlFor={`why-${finding.id}`}>Why is it all right to leave this?</label>
              <div className="tag-row">
                <input id={`why-${finding.id}`} value={reason} maxLength={200} autoFocus onChange={(event) => setReason(event.target.value)} />
                <button className="button" type="submit">
                  Set aside
                </button>
                <button className="quiet" type="button" onClick={() => setAsking(false)}>
                  Cancel
                </button>
              </div>
            </form>
          ) : (
            <button type="button" className="quiet" onClick={() => setAsking(true)}>
              Set aside
            </button>
          )}
          {canExplain && !words && (
            <button type="button" className="quiet" aria-disabled={busy === "explain"} onClick={() => attempt("explain", async () => setWords((await api<{ text: string }>("POST", `${path}/explain/${finding.id}`)).text))}>
              {busy === "explain" ? "Asking…" : "Explain it another way"}
            </button>
          )}
        </div>
      )}
      <p role="status" className="problem">
        {problem}
      </p>
    </div>
  );
}

type Props = { scan: Scan; arrive?: boolean; canExplain?: boolean; onChange?: () => Promise<void>; actions?: ReactNode };

export function ReportView({ scan, arrive = false, canExplain = false, onChange, actions }: Props) {
  const { repo, before } = scan;
  const report = scan.report!;
  const name = `${repo.owner}/${repo.name}`;
  const [lane, setLane] = useState<Lane | null>(null);
  const [chosen, setChosen] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const list = useRef<HTMLElement>(null);

  const live = report.findings.filter((finding) => !finding.accepted);
  const aside = report.findings.filter((finding) => finding.accepted);
  // Packed once for the whole scan, so setting something aside takes it out without moving the rest.
  const packed = useMemo(() => pack(report.files, report.findings, name), [scan.id, name]); // eslint-disable-line react-hooks/exhaustive-deps
  const marks = live.map(({ id }) => id).join();
  const bag = useMemo(() => {
    const left = new Set(marks.split(","));
    return { ...packed, threats: packed.threats.map((each) => ({ ...each, ids: each.ids.filter((id) => left.has(id)) })).filter(({ ids }) => ids.length) };
  }, [packed, marks]);
  const words = sayVerdict(report.verdict, report.open);
  const threat = bag.threats.find(({ key }) => key === chosen);
  const shown = live.filter((finding) => (!lane || finding.lane === lane) && (!threat || threat.ids.includes(finding.id)));
  const newer = live.filter(({ isNew }) => isNew).length;
  const has = (each: Lane) => live.filter((finding) => finding.lane === each).length;
  const notes = [...report.notes.map((note) => ({ note, lane: null as Lane | null })), ...LANES.flatMap((each) => report.checks[each].notes.map((note) => ({ note, lane: each })))];

  function choose(key: string) {
    setChosen(chosen === key ? null : key);
    setLane(null);
    if (innerWidth < 960 && chosen !== key) requestAnimationFrame(() => list.current?.scrollIntoView({ block: "start", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" }));
  }

  const row = (finding: SeenFinding) => (
    <motion.li key={finding.id} layout="position" exit={{ opacity: 0, transition: { duration: 0.12 } }} transition={{ type: "spring", stiffness: 460, damping: 40 }} className={`finding ${finding.severity}`}>
      <h3>
        <button type="button" aria-expanded={open === finding.id} onClick={() => setOpen(open === finding.id ? null : finding.id)}>
          <span className="level">{SEVERITY_WORDS[finding.severity]}</span>
          <span className="title">
            {finding.title}
            {finding.isNew && <em>New</em>}
          </span>
          <svg viewBox="0 0 16 16" aria-hidden="true">
            <path d="m3 5.500 5 5 5-5" fill="none" stroke="currentColor" strokeWidth="2.2" />
          </svg>
        </button>
      </h3>
      <AnimatePresence initial={false}>
        {open === finding.id && (
          <motion.div className="fold" initial={{ height: 0 }} animate={{ height: "auto" }} exit={{ height: 0 }} transition={{ duration: 0.28, ease: [0.3, 0, 0.1, 1] }}>
            <Details scan={scan} finding={finding} canExplain={canExplain} onChange={onChange} />
          </motion.div>
        )}
      </AnimatePresence>
    </motion.li>
  );

  return (
    <main>
      <div className="board">
        <motion.div className={`verdict ${report.verdict}`} initial={arrive ? { y: "-100%" } : false} animate={{ y: 0 }} transition={{ type: "spring", stiffness: 190, damping: 24, delay: 1.7 }}>
        <div className="page">
          <strong>{words.sign}</strong>
          <p>{words.text}</p>
        </div>
      </motion.div>
      </div>
      <div className="page report">
        <div className="side">
          <h1>
            <span>{repo.owner}/</span>
            <b>{repo.name}</b>
          </h1>
          <p className="about">
            Branch {repo.branch} at{" "}
            <a href={`https://${repo.host}/${name}/${repo.host === "gitlab.com" ? "-/" : ""}tree/${scan.commit}`} target="_blank" rel="noreferrer">
              {scan.commit.slice(0, 7)}
            </a>
            , scanned {ago(scan.endedAt ?? scan.startedAt)}. {count(report.total.read, "file")} read of {report.total.files.toLocaleString("en")}.
          </p>
          <Screen
            name={repo.name}
            bag={bag}
            arrive={arrive}
            chosen={chosen}
            onChoose={choose}
            dim={(key) => Boolean((lane && !key.startsWith(`${lane}:`)) || (threat && threat.key !== key))}
            labelOf={(key) => {
              const mine = bag.threats.find((each) => each.key === key)!;
              return `${count(mine.ids.length, ...LANE_WORDS[mine.lane].found)} in ${mine.file}`;
            }}
          />
          <ul className="legend" aria-label="What each object stands for">
            {[...bag.kinds].sort((a, b) => b[1] - a[1]).map(([kind, n]) => (
              <li key={kind}>
                <Small kind={kind} />
                <span>
                  {KIND_WORDS[kind][0]} <b>{n.toLocaleString("en")}</b>
                </span>
              </li>
            ))}
          </ul>
          {actions && <div className="actions">{actions}</div>}
        </div>

        <section className="list" ref={list} aria-label="Findings">
          <div className="lanes" role="group" aria-label="Show only">
            {LANES.map((each) => (
              <button key={each} type="button" aria-pressed={lane === each} disabled={!has(each)} className={`state-${report.checks[each].state}`} onClick={() => (setLane(lane === each ? null : each), setChosen(null))}>
                <b>{LANE_WORDS[each].name}</b>
                <span>{sayCheck(each, report.checks[each], has(each))}</span>
              </button>
            ))}
          </div>
          {(lane || threat) && (
            <p className="filter">
              Showing {threat ? `what's in ${threat.file}` : LANE_WORDS[lane!].name.toLowerCase()}.{" "}
              <button type="button" className="quiet" onClick={() => (setLane(null), setChosen(null))}>
                Show everything
              </button>
            </p>
          )}
          {before && (newer > 0 || before.gone.length > 0) && (
            <p className="since">
              Since the scan {ago(before.at)}: {newer ? `${newer} new` : "nothing new"}, {before.gone.length ? `${before.gone.length} gone` : "nothing gone"}.
            </p>
          )}
          <h2 id="found" className="hidden">
            What was found
          </h2>
          {live.length ? (
            <ul className="findings" aria-labelledby="found">
              <AnimatePresence initial={false}>{shown.map(row)}</AnimatePresence>
            </ul>
          ) : (
            <p className="empty">{report.verdict === "clear" ? "Nothing to fix here. Scan again after your next change." : "Nothing was found in the part that was read."}</p>
          )}
          {aside.length > 0 && (
            <>
              <h2>Set aside</h2>
              <ul className="findings aside">{aside.map(row)}</ul>
            </>
          )}
          {before && before.gone.length > 0 && (
            <>
              <h2>Gone since last time</h2>
              <ul className="gone">
                {before.gone.slice(0, 30).map(({ id, title, file }) => (
                  <li key={id}>
                    {title} <span>{file}</span>
                  </li>
                ))}
              </ul>
            </>
          )}
          {notes.length > 0 && (
            <>
              <h2>What wasn't read</h2>
              <ul className="skipped">
                {notes.map(({ note, lane: each }) => (
                  <li key={note}>
                    {each && <b>{LANE_WORDS[each].name}. </b>}
                    {note}
                  </li>
                ))}
              </ul>
            </>
          )}
        </section>
      </div>
    </main>
  );
}
