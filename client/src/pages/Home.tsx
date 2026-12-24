import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api.ts";
import { Belt } from "../Belt.tsx";
import { Threat } from "../Screen.tsx";
import type { Lane } from "../../../server/scan/types.ts";

const LOOKS: { lane: Lane; name: string; text: string }[] = [
  { lane: "secret", name: "Keys and passwords", text: "AWS, GitHub, Stripe, OpenAI and other keys, private keys, database addresses with the password in them, and .env files. What it finds is masked before it's saved." },
  { lane: "package", name: "Packages with known holes", text: "Every exact version in your lock files is looked up in OSV.dev, the open database of known holes. You get the first version that's safe." },
  { lane: "code", name: "Unsafe code", text: "SQL and shell commands glued together from text, forged sign-ins, switched-off certificate checks and more, in JavaScript, TypeScript, Python and PHP." },
  { lane: "pipeline", name: "Risky pipelines", text: "GitHub Actions that can change without you knowing, workflows that run strangers' code, and containers that run as root." },
];

export function Home({ onScan }: { onScan: () => void }) {
  const [address, setAddress] = useState("");
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);
  const go = useNavigate();
  useEffect(() => void (document.title = "Security Hub"), []);

  async function scan(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setProblem("");
    try {
      const { id } = await api<{ id: string }>("POST", "/scans", { address });
      onScan();
      go(`/scans/${id}`);
    } catch (error) {
      setProblem((error as Error).message);
      setBusy(false);
    }
  }

  return (
    <main>
      <section className="hero">
        <div className="hero-words">
          <h1>Put your repo through security</h1>
          <form onSubmit={scan} className="tag">
            <label htmlFor="address">Address of a public GitHub or GitLab repo</label>
            <div className="tag-row">
              <input id="address" value={address} onChange={(event) => setAddress(event.target.value)} placeholder="github.com/owner/name" autoComplete="off" autoCapitalize="none" spellCheck={false} aria-invalid={Boolean(problem)} aria-describedby="address-note" />
              <button type="submit" className="button" aria-disabled={busy}>
                {busy ? "Finding it…" : "Scan it"}
              </button>
            </div>
            <p id="address-note" role="status" className={problem ? "problem" : ""}>
              {problem || "No account needed. The code is read in memory, never run and never kept."}
            </p>
          </form>
        </div>
        <Belt />
      </section>

      <section className="page looks">
        <div className="looks-head">
          <h2>What sets off the alarm</h2>
          <p>
            The four things it looks for, as they show up on the screen. <Link to="/example">See a finished scan</Link> of this app's own first version, which didn't get through.
          </p>
        </div>
        <ul>
          {LOOKS.map(({ lane, name, text }) => (
            <li key={lane}>
              <Threat lane={lane} />
              <h3>{name}</h3>
              <p>{text}</p>
            </li>
          ))}
        </ul>
      </section>

      <section className="honest">
        <div className="page">
          <h2>What it can't see</h2>
          <div className="honest-words">
            <p>A clear scan means nothing was found in what was read. It isn't proof that a repo is safe.</p>
            <p>It reads the newest version of each file, so a key that was deleted last year is still in your Git history and won't show here. It doesn't know what your app is meant to allow, so it can't tell when one person can open another's page.</p>
            <p>Every scan lists what was read, what was skipped and why. If a check couldn't run, the result says “Not checked”, never “Clear”.</p>
          </div>
        </div>
      </section>

      <section className="page own">
        <h2>Run it on every push</h2>
        <div>
          <p>The same checks run from the command line, on a folder on your own computer or in your pipeline. It stops the build when it finds something high or critical.</p>
          <pre tabIndex={0}>
            <code>{"npm run scan -- ../my-project --fail-on high"}</code>
          </pre>
          <p>
            <a href="https://github.com/ranatalhamajid1/ai-devsecops-security-hub#in-your-pipeline">Set it up in GitHub Actions</a>
          </p>
        </div>
      </section>
      <footer>
        <p className="page">
          Built by <a href="https://github.com/ranatalhamajid1">Rana Muhammad Talha Majid</a>. The code is <a href="https://github.com/ranatalhamajid1/ai-devsecops-security-hub">on GitHub</a>.
        </p>
      </footer>
    </main>
  );
}
