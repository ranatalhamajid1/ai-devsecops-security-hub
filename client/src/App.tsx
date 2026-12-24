import { useCallback, useEffect, useRef, useState } from "react";
import { MotionConfig } from "framer-motion";
import { Link, NavLink, Route, Routes, useLocation } from "react-router-dom";
import { api, type User } from "./api.ts";
import { Account } from "./pages/Account.tsx";
import { Home } from "./pages/Home.tsx";
import { Repos } from "./pages/Repos.tsx";
import { Sample } from "./pages/Sample.tsx";
import { ScanPage } from "./pages/Scan.tsx";

export type Me = { user: User; canExplain: boolean };

function Mark() {
  return (
    <svg viewBox="0 0 34 30" aria-hidden="true">
      <path d="M12 6V2h10v4" fill="none" stroke="currentColor" strokeWidth="2.8" />
      <rect x="1" y="6" width="32" height="23" rx="4" fill="currentColor" />
      <g fill="none" stroke="var(--sign)" strokeWidth="2.6">
        <circle cx="11" cy="17.5" r="4" />
        <path d="M15 17.500h12M23.500 17.500v5" />
      </g>
    </svg>
  );
}

function Lost() {
  return (
    <main className="page narrow">
      <h1>There's no page here</h1>
      <p>The address may be wrong, or the scan may have been removed.</p>
      <Link className="button" to="/">
        Scan a repo
      </Link>
    </main>
  );
}

export function App() {
  const [me, setMe] = useState<Me>({ user: null, canExplain: false });
  const { pathname } = useLocation();
  const first = useRef(true);
  const refresh = useCallback(() => api<Me>("GET", "/me").then(setMe, () => {}), []);

  useEffect(() => void refresh(), [refresh]);
  useEffect(() => {
    if (first.current) return void (first.current = false);
    window.scrollTo(0, 0);
    // Screen readers start reading at the new page's heading.
    const heading = document.querySelector<HTMLElement>("main h1");
    if (heading) (heading.tabIndex = -1), heading.focus({ preventScroll: true });
  }, [pathname]);

  return (
    <MotionConfig reducedMotion="user">
      <a className="skip" href="#content">
        Skip to the page
      </a>
      <header className="sign">
        <Link to="/" className="brand">
          <Mark />
          Security Hub
        </Link>
        <nav aria-label="Main">
          <NavLink to="/repos">My repos</NavLink>
          <NavLink to="/account">{me.user && !me.user.guest ? "Account" : "Sign in"}</NavLink>
        </nav>
      </header>
      <div id="content">
        <Routes>
          <Route path="/" element={<Home onScan={refresh} />} />
          <Route path="/example" element={<Sample />} />
          <Route path="/scans/:id" element={<ScanPage me={me} />} />
          <Route path="/repos" element={<Repos me={me} />} />
          <Route path="/account" element={<Account me={me} onChange={refresh} />} />
          <Route path="*" element={<Lost />} />
        </Routes>
      </div>
    </MotionConfig>
  );
}
