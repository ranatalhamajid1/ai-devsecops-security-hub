import { useEffect, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api.ts";
import type { Me } from "../App.tsx";

export function Account({ me, onChange }: { me: Me; onChange: () => Promise<void> }) {
  const [making, setMaking] = useState(Boolean(me.user?.guest));
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);
  const go = useNavigate();
  useEffect(() => void (document.title = "Account | Security Hub"), []);
  useEffect(() => void (me.user?.guest && setMaking(true)), [me.user?.guest]);

  async function attempt(work: () => Promise<unknown>, next: string) {
    if (busy) return;
    setBusy(true);
    setProblem("");
    try {
      await work();
      await onChange();
      go(next);
    } catch (error) {
      setProblem((error as Error).message);
    }
    setBusy(false);
  }

  if (me.user && !me.user.guest) {
    return (
      <main className="page narrow">
        <h1>Account</h1>
        <p>You're signed in as {me.user.email}.</p>
        <button type="button" className="button" onClick={() => attempt(() => api("DELETE", "/session"), "/")}>
          Sign out
        </button>
      </main>
    );
  }

  const send = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const { email, password } = Object.fromEntries(new FormData(event.currentTarget));
    void attempt(() => api("POST", making ? "/accounts" : "/session", { email, password }), "/repos");
  };
  return (
    <main className="page narrow">
      <h1>{making ? "Make an account" : "Sign in"}</h1>
      <p>{making ? "Your scans so far move into it." : "Your repos and scans are waiting."}</p>
      <form className="account" onSubmit={send}>
        <label htmlFor="email">Email</label>
        <input id="email" name="email" type="email" autoComplete="email" required />
        <label htmlFor="password">Password</label>
        <input id="password" name="password" type="password" autoComplete={making ? "new-password" : "current-password"} required minLength={making ? 10 : undefined} aria-describedby={making ? "password-note" : undefined} />
        {making && (
          <p id="password-note" className="note">
            10 characters or more. It's checked against lists of stolen passwords, without the password leaving this server.
          </p>
        )}
        <p role="status" className="problem">
          {problem}
        </p>
        <button className="button" type="submit" aria-disabled={busy}>
          {busy ? "One moment…" : making ? "Make account" : "Sign in"}
        </button>
      </form>
      <button type="button" className="quiet" onClick={() => (setMaking(!making), setProblem(""))}>
        {making ? "I already have an account" : "I don't have an account yet"}
      </button>
    </main>
  );
}
