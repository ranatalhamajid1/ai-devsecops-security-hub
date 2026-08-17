import { StrictMode, useEffect, useMemo, useState } from 'react';
import { createRoot } from 'react-dom/client';
import {
  Activity,
  ArrowUpRight,
  Bell,
  Box,
  CheckCheck,
  CircleGauge,
  Clock,
  Download,
  FileCode,
  FileText,
  GitBranch,
  Info,
  LogOut,
  Plus,
  RefreshCw,
  ScanLine,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  TriangleAlert,
  X
} from 'lucide-react';
import './styles.css';
import './extra.css';
import './report.css';

const API = import.meta.env.VITE_API_URL ?? 'http://localhost:4000/api';

type User = {
  id: string;
  name: string;
  email: string;
  role: 'USER' | 'ADMIN';
};

type Repo = {
  id: string;
  name: string;
  url: string;
  branch: string;
  updatedAt: string;
};

type Vulnerability = {
  id: string;
  title: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  scanner: string;
  cveId?: string;
  filePath?: string;
  lineNumber?: number;
  description?: string;
  recommendation?: string;
  status: string;
};

type AiReport = {
  id: string;
  explanation: string;
  impact?: string;
  recommendation?: string;
  secureExample?: string;
  estimatedFixTime?: string;
};

type ScanLog = {
  id: string;
  message: string;
  level: string;
  createdAt: string;
};

type AppNotification = {
  id: string;
  title: string;
  message: string;
  read: boolean;
  createdAt: string;
};

type Scan = {
  id: string;
  status: 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'FAILED';
  progress: number;
  securityScore?: number;
  scanners: string[];
  createdAt: string;
  repository: Repo;
  vulnerabilities: Vulnerability[];
  aiReports?: AiReport[];
  logs?: ScanLog[];
};

type Dashboard = {
  metrics: {
    projects: number;
    scans: number;
    highCritical: number;
    securityScore: number;
  };
  recentScans: Scan[];
};

type View = 'overview' | 'projects' | 'scans' | 'vulnerabilities' | 'analytics';

async function request<T>(path: string, token: string, options: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string> ?? {})
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  const response = await fetch(`${API}${path}`, { ...options, headers });
  const body = response.status === 204 ? null : await response.json().catch(() => null);
  if (!response.ok) {
    throw new Error(body?.error ?? `Request failed with status ${response.status}`);
  }
  return body as T;
}

function getInitials(name: string): string {
  if (!name) return 'SH';
  const parts = name.trim().split(/\s+/);
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
}

function getGreeting(name: string): string {
  const hour = new Date().getHours();
  const firstName = name.trim().split(/\s+/)[0] || 'Engineer';
  if (hour < 12) return `Good morning, ${firstName}`;
  if (hour < 18) return `Good afternoon, ${firstName}`;
  return `Good evening, ${firstName}`;
}

function Auth({ onLogin }: { onLogin: (token: string, user: User) => void }) {
  const [register, setRegister] = useState(false);
  const [form, setForm] = useState({ name: '', email: '', password: '' });
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const data = await request<{ token: string; user: User }>(
        `/auth/${register ? 'register' : 'login'}`,
        '',
        { method: 'POST', body: JSON.stringify(form) }
      );
      localStorage.setItem('securityHubToken', data.token);
      onLogin(data.token, data.user);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="auth-page">
      <div className="auth-visual">
        <div className="brand">
          <ShieldCheck size={22} /> SECURITY HUB
        </div>
        <div>
          <p className="eyebrow">AI-powered application security</p>
          <h1>
            Ship with<br />
            <em>confidence.</em>
          </h1>
          <p className="muted large">
            Unified multi-engine security scanning with Semgrep, Gitleaks, Trivy, OSV, and AI remediation.
          </p>
        </div>
        <div className="auth-foot">
          <span>Secure by design</span>
          <span>v1.0 Production</span>
        </div>
      </div>
      <section className="auth-card">
        <div className="mobile-brand brand">
          <ShieldCheck size={22} /> SECURITY HUB
        </div>
        <p className="eyebrow">Welcome to the hub</p>
        <h2>{register ? 'Create your account' : 'Sign in to your workspace'}</h2>
        <p className="muted">
          {register ? 'Start securing your repositories in minutes.' : 'Pick up where you left off.'}
        </p>
        <form onSubmit={submit}>
          {register && (
            <label>
              Full name
              <input
                required
                placeholder="Alex Mercer"
                value={form.name}
                onChange={e => setForm({ ...form, name: e.target.value })}
              />
            </label>
          )}
          <label>
            Work email
            <input
              required
              type="email"
              placeholder="alex@company.com"
              value={form.email}
              onChange={e => setForm({ ...form, email: e.target.value })}
            />
          </label>
          <label>
            Password
            <input
              required
              type="password"
              minLength={8}
              placeholder="••••••••••••"
              value={form.password}
              onChange={e => setForm({ ...form, password: e.target.value })}
            />
          </label>
          {error && <div className="error">{error}</div>}
          <button className="primary full" disabled={submitting}>
            {submitting ? 'Please wait…' : register ? 'Create account' : 'Continue'} <ArrowUpRight size={17} />
          </button>
        </form>
        <p className="switch">
          {register ? 'Already have an account?' : 'New to Security Hub?'}{' '}
          <button type="button" onClick={() => { setRegister(!register); setError(''); }}>
            {register ? 'Sign in' : 'Create an account'}
          </button>
        </p>
      </section>
    </main>
  );
}

function Modal({
  title,
  close,
  children,
  large = false
}: {
  title: string;
  close: () => void;
  children: React.ReactNode;
  large?: boolean;
}) {
  return (
    <div className="modal-backdrop" onClick={e => { if (e.target === e.currentTarget) close(); }}>
      <div className={`modal ${large ? 'modal-large' : ''}`}>
        <div className="modal-head">
          <h3>{title}</h3>
          <button className="icon-button" onClick={close} type="button">
            <X size={18} />
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}

function Empty({
  icon: Icon,
  title,
  copy,
  action
}: {
  icon: typeof Box;
  title: string;
  copy: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="empty">
      <Icon size={28} />
      <strong>{title}</strong>
      <span>{copy}</span>
      {action}
    </div>
  );
}

function Projects({
  token,
  repos,
  reload,
  notify
}: {
  token: string;
  repos: Repo[];
  reload: () => void;
  notify: (m: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ name: '', url: '', branch: 'main' });
  const [busy, setBusy] = useState(false);

  async function add(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await request('/repositories', token, {
        method: 'POST',
        body: JSON.stringify(form)
      });
      setOpen(false);
      setForm({ name: '', url: '', branch: 'main' });
      reload();
      notify('Project connected successfully.');
    } catch (e) {
      notify((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function remove(id: string, name: string) {
    if (!confirm(`Delete project "${name}" and its entire scan history?`)) return;
    try {
      await request(`/repositories/${id}`, token, { method: 'DELETE' });
      reload();
      notify(`Project "${name}" removed.`);
    } catch (e) {
      notify((e as Error).message);
    }
  }

  return (
    <>
      <div className="view-head">
        <div>
          <p className="eyebrow">Codebases</p>
          <h2>Projects</h2>
          <p className="muted">Connect public GitHub or GitLab repositories to orchestrate automated scans.</p>
        </div>
        <button className="primary" onClick={() => setOpen(true)} type="button">
          <Plus size={17} /> Add project
        </button>
      </div>
      <div className="project-grid">
        {repos.map(repo => (
          <div className="project-card" key={repo.id}>
            <div className="repo-mark">
              <GitBranch size={17} />
            </div>
            <div className="project-card-body">
              <h3>{repo.name}</h3>
              <p title={repo.url}>{repo.url}</p>
              <span>
                <GitBranch size={13} /> {repo.branch}
              </span>
            </div>
            <button
              className="icon-button danger"
              title="Delete project"
              onClick={() => remove(repo.id, repo.name)}
              type="button"
            >
              <Trash2 size={16} />
            </button>
          </div>
        ))}
      </div>
      {!repos.length && (
        <Empty
          icon={GitBranch}
          title="No projects connected"
          copy="Connect a public GitHub or GitLab repository to start automated security testing."
          action={
            <button className="secondary" onClick={() => setOpen(true)} type="button">
              Connect first project
            </button>
          }
        />
      )}
      {open && (
        <Modal title="Connect repository" close={() => setOpen(false)}>
          <form className="modal-form" onSubmit={add}>
            <label>
              Project name
              <input
                required
                placeholder="e.g. Core Auth Service"
                value={form.name}
                onChange={e => setForm({ ...form, name: e.target.value })}
              />
            </label>
            <label>
              HTTPS repository URL
              <input
                required
                type="url"
                placeholder="https://github.com/owner/repository"
                value={form.url}
                onChange={e => setForm({ ...form, url: e.target.value })}
              />
            </label>
            <label>
              Default branch
              <input
                required
                placeholder="main"
                value={form.branch}
                onChange={e => setForm({ ...form, branch: e.target.value })}
              />
            </label>
            <button className="primary full" disabled={busy} type="submit">
              {busy ? 'Connecting…' : 'Connect repository'}
            </button>
          </form>
        </Modal>
      )}
    </>
  );
}

function ReportModal({
  token,
  scanId,
  close
}: {
  token: string;
  scanId: string;
  close: () => void;
}) {
  const [report, setReport] = useState<Scan | null>(null);
  const [tab, setTab] = useState<'findings' | 'logs'>('findings');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    request<Scan>(`/reports/${scanId}`, token)
      .then(data => {
        setReport(data);
        setLoading(false);
      })
      .catch(() => setLoading(false));
  }, [token, scanId]);

  function exportMarkdown() {
    if (!report) return;
    const engines = Array.isArray(report.scanners)
      ? report.scanners.join(', ')
      : typeof report.scanners === 'string'
      ? report.scanners
      : 'semgrep, gitleaks, trivy, osv';


    const lines = [
      `# Security Audit Report: ${report.repository?.name ?? 'Repository'}`,
      `**Scan ID**: ${report.id}`,
      `**Date**: ${new Date(report.createdAt).toLocaleString()}`,
      `**Security Score**: ${report.securityScore ?? 'N/A'}/100`,
      `**Status**: ${report.status}`,
      `**Engines**: ${engines}`,
      '',
      `## Vulnerability Findings (${report.vulnerabilities.length})`,
      ''
    ];


    report.vulnerabilities.forEach((v, i) => {
      const ai = report.aiReports?.[i];
      lines.push(`### [${v.severity}] ${v.title}`);
      lines.push(`- **Scanner**: ${v.scanner}`);
      lines.push(`- **Location**: ${v.filePath ?? 'Root'}${v.lineNumber ? `:${v.lineNumber}` : ''}`);
      if (v.cveId) lines.push(`- **CVE**: ${v.cveId}`);
      lines.push('');
      lines.push(`**Explanation**: ${ai?.explanation ?? v.description ?? 'N/A'}`);
      lines.push('');
      lines.push(`**Remediation**: ${ai?.recommendation ?? v.recommendation ?? 'N/A'}`);
      if (ai?.estimatedFixTime) lines.push(`**Estimated Fix Time**: ${ai.estimatedFixTime}`);
      if (ai?.secureExample) {
        lines.push('');
        lines.push('```');
        lines.push(ai.secureExample);
        lines.push('```');
      }
      lines.push('');
      lines.push('---');
      lines.push('');
    });

    const blob = new Blob([lines.join('\n')], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `security-report-${report.repository?.name || 'scan'}-${report.id.slice(0, 8)}.md`;
    a.click();
    URL.revokeObjectURL(url);
  }

  function exportJson() {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `security-report-${report.id.slice(0, 8)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <Modal title="Scan Report & Diagnostics" close={close} large>
      {loading || !report ? (
        <div className="report-loading">
          <Activity className="pulse" /> Loading report details…
        </div>
      ) : (
        <div className="report">
          <div className="report-score">
            <div>
              <span>Security Score</span>
              <div>
                <strong>{report.securityScore !== null && report.securityScore !== undefined ? report.securityScore : '—'}</strong>
                <small>/ 100</small>
              </div>
            </div>
            <div style={{ textAlign: 'right' }}>
              <span className={`status ${report.status.toLowerCase()}`}>{report.status}</span>
              <p style={{ margin: '6px 0 0', color: '#94a3b8', fontSize: '11px' }}>
                {report.repository?.name} · {report.repository?.branch}
              </p>
            </div>
          </div>

          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div className="report-tabs">
              <button
                className={`report-tab-btn ${tab === 'findings' ? 'active' : ''}`}
                onClick={() => setTab('findings')}
                type="button"
              >
                <ShieldAlert size={14} style={{ display: 'inline', marginRight: 4 }} />
                Findings & Remediation ({report.vulnerabilities.length})
              </button>
              <button
                className={`report-tab-btn ${tab === 'logs' ? 'active' : ''}`}
                onClick={() => setTab('logs')}
                type="button"
              >
                <Terminal size={14} style={{ display: 'inline', marginRight: 4 }} />
                Execution Logs ({report.logs?.length ?? 0})
              </button>
            </div>

            <div className="report-actions">
              <button
                className="text-button"
                onClick={exportMarkdown}
                title="Download report as Markdown document"
                type="button"
              >
                <FileText size={14} style={{ display: 'inline', marginRight: 4 }} /> Export MD
              </button>
              <button
                className="text-button"
                onClick={exportJson}
                title="Download raw report as JSON"
                type="button"
              >
                <Download size={14} style={{ display: 'inline', marginRight: 4 }} /> Export JSON
              </button>
            </div>
          </div>

          {tab === 'findings' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              {report.vulnerabilities.length > 0 ? (
                report.vulnerabilities.map((v, i) => {
                  const ai = report.aiReports?.[i];
                  return (
                    <div className="report-finding" key={v.id}>
                      <div className="report-finding-head">
                        <div className="report-finding-title">
                          <span className={`severity ${v.severity.toLowerCase()}`}>{v.severity}</span>
                          <span className="scanner-tag">{v.scanner}</span>
                          <strong>{v.title}</strong>
                        </div>
                      </div>
                      <small>
                        {v.filePath ?? 'Repository Root'}{v.lineNumber ? ` : Line ${v.lineNumber}` : ''}
                        {v.cveId ? ` · ${v.cveId}` : ''}
                      </small>
                      <p>{ai?.explanation ?? v.description ?? 'Vulnerability identified by security scanner.'}</p>
                      
                      <div className="remediation-box">
                        <b>Remediation Guidance</b>
                        <span>{ai?.recommendation ?? v.recommendation ?? 'Review source code and apply recommended safe framework primitives.'}</span>
                        {ai?.estimatedFixTime && (
                          <div className="fix-estimate">
                            <Clock size={12} /> Estimated fix duration: <strong>{ai.estimatedFixTime}</strong>
                          </div>
                        )}
                        {ai?.secureExample && (
                          <div className="code-example">
                            {ai.secureExample}
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })
              ) : (
                <Empty
                  icon={ShieldCheck}
                  title="No vulnerabilities detected"
                  copy="All automated security scanners completed without flagging security issues."
                />
              )}
            </div>
          )}

          {tab === 'logs' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {report.logs && report.logs.length > 0 ? (
                report.logs.map(log => (
                  <div className={`scan-log-item ${log.level}`} key={log.id}>
                    <span className="scan-log-time">{new Date(log.createdAt).toLocaleTimeString()}</span>
                    <span>{log.message}</span>
                  </div>
                ))
              ) : (
                <Empty icon={Terminal} title="No execution logs" copy="Log output will appear here as the scan executes." />
              )}
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}

function Scans({
  token,
  scans,
  repos,
  reload,
  notify
}: {
  token: string;
  scans: Scan[];
  repos: Repo[];
  reload: () => void;
  notify: (m: string) => void;
}) {
  const [selectedRepo, setSelectedRepo] = useState('');
  const [selectedScanners, setSelectedScanners] = useState<string[]>(['semgrep', 'gitleaks', 'trivy', 'osv']);
  const [reportId, setReportId] = useState('');
  const [busy, setBusy] = useState(false);

  const availableScanners = [
    { id: 'semgrep', label: 'Semgrep (SAST)' },
    { id: 'gitleaks', label: 'Gitleaks (Secrets)' },
    { id: 'trivy', label: 'Trivy (Vulns)' },
    { id: 'osv', label: 'OSV-Scanner (SCA)' }
  ];

  function toggleScanner(id: string) {
    if (selectedScanners.includes(id)) {
      if (selectedScanners.length > 1) {
        setSelectedScanners(selectedScanners.filter(s => s !== id));
      } else {
        notify('At least one scanner must be active.');
      }
    } else {
      setSelectedScanners([...selectedScanners, id]);
    }
  }

  async function run() {
    if (!selectedRepo) return notify('Please select a project first.');
    setBusy(true);
    try {
      await request('/scans', token, {
        method: 'POST',
        body: JSON.stringify({
          repositoryId: selectedRepo,
          scanners: selectedScanners
        })
      });
      notify('Security scan queued successfully.');
      reload();
    } catch (e) {
      notify((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function removeScan(id: string) {
    if (!confirm('Remove this scan from history?')) return;
    try {
      await request(`/scans/${id}`, token, { method: 'DELETE' });
      reload();
      notify('Scan record deleted.');
    } catch (e) {
      notify((e as Error).message);
    }
  }

  return (
    <>
      <div className="view-head">
        <div>
          <p className="eyebrow">Continuous Assurance</p>
          <h2>Scan History</h2>
          <p className="muted">Run multi-engine security audits and track execution progress.</p>
        </div>
      </div>

      <div className="scan-launch-box">
        <div className="scan-launch-row">
          <select value={selectedRepo} onChange={e => setSelectedRepo(e.target.value)}>
            <option value="">Select target project…</option>
            {repos.map(r => (
              <option value={r.id} key={r.id}>
                {r.name} ({r.branch})
              </option>
            ))}
          </select>
          <button className="primary" onClick={run} disabled={busy || !selectedRepo} type="button">
            <ScanLine size={17} /> {busy ? 'Queueing…' : 'Run Security Scan'}
          </button>
        </div>
        <div>
          <span style={{ fontSize: '11px', color: '#94a3b8', display: 'block', marginBottom: '6px' }}>
            Engines to execute:
          </span>
          <div className="scanner-pills">
            {availableScanners.map(s => (
              <span
                key={s.id}
                className={`scanner-pill ${selectedScanners.includes(s.id) ? 'checked' : ''}`}
                onClick={() => toggleScanner(s.id)}
              >
                {selectedScanners.includes(s.id) ? '✓ ' : '+ '} {s.label}
              </span>
            ))}
          </div>
        </div>
      </div>

      <div className="panel table-panel">
        {scans.length ? (
          <div className="table">
            {scans.map(scan => (
              <div className="scan-row" key={scan.id}>
                <div className="repo-mark">
                  <GitBranch size={16} />
                </div>
                <div className="scan-name">
                  <strong>{scan.repository?.name ?? 'Unknown Repository'}</strong>
                  <small>
                    {new Date(scan.createdAt).toLocaleString()} · {scan.vulnerabilities?.length ?? 0} findings · [
                    {(scan.scanners || []).join(', ')}]
                  </small>
                </div>
                <div className="progress-wrap">
                  <div className="progress">
                    <i style={{ width: `${scan.progress}%` }} />
                  </div>
                  <small>{scan.progress}%</small>
                </div>
                <span className={`status ${scan.status.toLowerCase()}`}>{scan.status}</span>
                <div className="scan-actions">
                  <button className="text-button" onClick={() => setReportId(scan.id)} type="button">
                    Open report
                  </button>
                  <button
                    className="icon-button danger"
                    title="Delete scan"
                    onClick={() => removeScan(scan.id)}
                    type="button"
                  >
                    <Trash2 size={15} />
                  </button>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <Empty
            icon={ScanLine}
            title="No scans yet"
            copy="Select a connected project above to run your first security scan."
          />
        )}
      </div>

      {reportId && <ReportModal token={token} scanId={reportId} close={() => setReportId('')} />}
    </>
  );
}

function Vulnerabilities({ scans }: { scans: Scan[] }) {
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [scannerFilter, setScannerFilter] = useState('ALL');
  const [search, setSearch] = useState('');

  const allFindings = useMemo(() => {
    return scans.flatMap(s =>
      (s.vulnerabilities || []).map(v => ({
        ...v,
        repoName: s.repository?.name ?? 'Unknown',
        scanDate: s.createdAt
      }))
    );
  }, [scans]);

  const filtered = useMemo(() => {
    return allFindings.filter(v => {
      if (severityFilter !== 'ALL' && v.severity !== severityFilter) return false;
      if (scannerFilter !== 'ALL' && v.scanner.toLowerCase() !== scannerFilter.toLowerCase()) return false;
      if (search.trim()) {
        const query = search.toLowerCase();
        return (
          v.title.toLowerCase().includes(query) ||
          (v.filePath && v.filePath.toLowerCase().includes(query)) ||
          v.repoName.toLowerCase().includes(query) ||
          (v.cveId && v.cveId.toLowerCase().includes(query))
        );
      }
      return true;
    });
  }, [allFindings, severityFilter, scannerFilter, search]);

  return (
    <>
      <div className="view-head">
        <div>
          <p className="eyebrow">Risk Register</p>
          <h2>Vulnerabilities</h2>
          <p className="muted">Search and filter findings aggregated across all your repositories.</p>
        </div>
        <div className="finding-summary">
          <b>{filtered.length}</b> filtered ({allFindings.length} total)
        </div>
      </div>

      <div className="filter-bar">
        <input
          className="search-input"
          placeholder="Search by vulnerability, file path, repository, or CVE…"
          value={search}
          onChange={e => setSearch(e.target.value)}
        />
        <select
          className="filter-select"
          value={severityFilter}
          onChange={e => setSeverityFilter(e.target.value)}
        >
          <option value="ALL">All Severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>
        <select
          className="filter-select"
          value={scannerFilter}
          onChange={e => setScannerFilter(e.target.value)}
        >
          <option value="ALL">All Scanners</option>
          <option value="semgrep">Semgrep</option>
          <option value="gitleaks">Gitleaks</option>
          <option value="trivy">Trivy</option>
          <option value="osv">OSV Scanner</option>
        </select>
      </div>

      <div className="panel table-panel">
        {filtered.length ? (
          <div className="table">
            <div className="table-labels">
              <span>Finding & Repository</span>
              <span>Severity</span>
              <span>Scanner</span>
              <span>Location</span>
            </div>
            {filtered.map(v => (
              <div className="finding-row" key={v.id}>
                <div>
                  <strong>{v.title}</strong>
                  <small>
                    {v.repoName} {v.cveId ? `· ${v.cveId}` : ''}
                  </small>
                </div>
                <span className={`severity ${v.severity.toLowerCase()}`}>{v.severity}</span>
                <span className="scanner-tag">{v.scanner}</span>
                <small title={v.filePath ?? 'Root'}>
                  {v.filePath ?? 'Repository root'}
                  {v.lineNumber ? `:${v.lineNumber}` : ''}
                </small>
              </div>
            ))}
          </div>
        ) : (
          <Empty
            icon={TriangleAlert}
            title="No matching vulnerabilities"
            copy="Try changing your search keywords or adjusting your severity/scanner filters."
          />
        )}
      </div>
    </>
  );
}

function Analytics({ token }: { token: string }) {
  const [data, setData] = useState<{
    trend: { date: string; score: number; findings: number }[];
    severity: Record<string, number>;
  } | null>(null);

  useEffect(() => {
    request<typeof data>('/reports/analytics/summary', token)
      .then(setData)
      .catch(() => undefined);
  }, [token]);

  const max = Math.max(1, ...(data?.trend?.map(x => x.findings) ?? [1]));

  return (
    <>
      <div className="view-head">
        <div>
          <p className="eyebrow">Signal Over Time</p>
          <h2>Analytics & Metrics</h2>
          <p className="muted">Track historical vulnerability volume and posture evolution.</p>
        </div>
      </div>
      <div className="analytics-grid">
        <div className="panel chart-panel">
          <h3>Vulnerability Findings Trend</h3>
          <div className="bars">
            {(data?.trend ?? []).map((x, idx) => (
              <div className="bar-col" key={`${x.date}-${idx}`}>
                <div
                  className="bar"
                  style={{ height: `${Math.max(8, (x.findings / max) * 150)}px` }}
                  title={`${x.date}: ${x.findings} findings (Score: ${x.score}/100)`}
                />
                <small>{x.date.slice(5)}</small>
              </div>
            ))}
          </div>
          {!data?.trend?.length && (
            <Empty icon={Activity} title="Not enough data" copy="Run a security scan to begin collecting trends." />
          )}
        </div>
        <div className="panel breakdown">
          <h3>Severity Breakdown</h3>
          {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(key => (
            <div className="breakdown-row" key={key}>
              <span className={`severity-dot ${key.toLowerCase()}`} />
              <span>{key}</span>
              <strong>{data?.severity?.[key] ?? 0}</strong>
            </div>
          ))}
        </div>
      </div>
    </>
  );
}

function Overview({
  data,
  user,
  onView
}: {
  data: Dashboard;
  user: User;
  onView: (view: View) => void;
}) {
  const cards = [
    { label: 'Projects', value: data.metrics.projects, icon: Box, tone: 'blue' },
    { label: 'Total scans', value: data.metrics.scans, icon: ScanLine, tone: 'purple' },
    { label: 'High / Critical', value: data.metrics.highCritical, icon: TriangleAlert, tone: 'red' },
    { label: 'Security Score', value: `${data.metrics.securityScore}%`, icon: CircleGauge, tone: 'green' }
  ];

  const greeting = getGreeting(user.name);

  return (
    <>
      <div className="view-head">
        <div>
          <p className="eyebrow">
            {new Date().toLocaleDateString('en-US', { weekday: 'long', month: 'long', day: 'numeric', year: 'numeric' })}
          </p>
          <h2>
            {greeting} <span className="spark">✦</span>
          </h2>
          <p className="muted">Here is the latest security posture across your connected codebases.</p>
        </div>
        <button className="primary" onClick={() => onView('projects')} type="button">
          <Plus size={17} /> Add project
        </button>
      </div>

      <section className="metric-grid">
        {cards.map(c => (
          <div className="metric" key={c.label}>
            <div className={`metric-icon ${c.tone}`}>
              <c.icon size={18} />
            </div>
            <p>{c.label}</p>
            <strong>{c.value}</strong>
            <small>{c.label === 'Security Score' ? 'Current Posture' : 'All Time'}</small>
          </div>
        ))}
      </section>

      <section className="content-grid">
        <div className="panel">
          <div className="panel-head">
            <div>
              <h3>Recent Scan Activity</h3>
              <p className="muted">Latest automated vulnerability checks</p>
            </div>
            <button className="text-button" onClick={() => onView('scans')} type="button">
              View all <ArrowUpRight size={15} />
            </button>
          </div>
          {data.recentScans.length ? (
            data.recentScans.map(scan => (
              <div className="scan-row" key={scan.id}>
                <div className="repo-mark">
                  <GitBranch size={16} />
                </div>
                <div className="scan-name">
                  <strong>{scan.repository?.name ?? 'Repository'}</strong>
                  <small>
                    {new Date(scan.createdAt).toLocaleDateString()} · {scan.vulnerabilities?.length ?? 0} findings
                  </small>
                </div>
                <span className={`status ${scan.status.toLowerCase()}`}>{scan.status}</span>
              </div>
            ))
          ) : (
            <Empty
              icon={ScanLine}
              title="No scans yet"
              copy="Connect a project and run your first multi-scanner security check."
            />
          )}
        </div>

        <div className="panel posture">
          <div className="panel-head">
            <div>
              <h3>Overall Posture</h3>
              <p className="muted">Calculated across all repositories</p>
            </div>
          </div>
          <div className="score-ring">
            <strong>{data.metrics.securityScore}</strong>
            <span>/ 100</span>
          </div>
          <div className="posture-line">
            <span className={`dot ${data.metrics.highCritical === 0 ? 'green-dot' : 'red-dot'}`} />
            {data.metrics.highCritical === 0
              ? 'No critical exposures active'
              : `${data.metrics.highCritical} high/critical findings require attention`}
          </div>
          <button className="secondary full" onClick={() => onView('vulnerabilities')} type="button">
            View risk register <ArrowUpRight size={15} />
          </button>
        </div>
      </section>
    </>
  );
}

function App({
  token,
  user,
  onLogout
}: {
  token: string;
  user: User;
  onLogout: () => void;
}) {
  const [view, setView] = useState<View>('overview');
  const [data, setData] = useState<Dashboard | null>(null);
  const [repos, setRepos] = useState<Repo[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [notifications, setNotifications] = useState<AppNotification[]>([]);
  const [showNotifs, setShowNotifs] = useState(false);
  const [toast, setToast] = useState('');
  const [loading, setLoading] = useState(true);

  const notify = (message: string) => {
    setToast(message);
    setTimeout(() => setToast(''), 4000);
  };

  const reload = async () => {
    try {
      const [dashboard, repositories, history, notifs] = await Promise.all([
        request<Dashboard>('/dashboard', token),
        request<Repo[]>('/repositories', token),
        request<Scan[]>('/scans', token),
        request<AppNotification[]>('/notifications', token).catch(() => [])
      ]);
      setData(dashboard);
      setRepos(repositories);
      setScans(history);
      setNotifications(notifs || []);
    } catch (e: any) {
      if (e.message.includes('token') || e.message.includes('401')) {
        onLogout();
      }
    }
  };

  async function markAllRead() {
    try {
      await request('/notifications/mark-all-read', token, { method: 'PATCH' });
      setNotifications(notifications.map(n => ({ ...n, read: true })));
    } catch {
      // ignore
    }
  }

  useEffect(() => {
    reload()
      .catch(() => undefined)
      .finally(() => setLoading(false));
    const timer = setInterval(() => {
      reload().catch(() => undefined);
    }, 10000);
    return () => clearInterval(timer);
  }, [token]);

  if (loading || !data) {
    return (
      <div className="loading">
        <Activity className="pulse" /> Synchronizing security posture...
      </div>
    );
  }

  const unreadCount = notifications.filter(n => !n.read).length;

  const nav = [
    { id: 'overview' as View, label: 'Overview', icon: CircleGauge },
    { id: 'projects' as View, label: 'Projects', icon: GitBranch },
    { id: 'scans' as View, label: 'Scan History', icon: ScanLine },
    { id: 'vulnerabilities' as View, label: 'Vulnerabilities', icon: TriangleAlert },
    { id: 'analytics' as View, label: 'Analytics', icon: Activity }
  ];

  return (
    <div className="app-shell">
      <aside>
        <div className="brand">
          <ShieldCheck size={21} /> SECURITY HUB
        </div>
        <nav>
          {nav.map(item => (
            <button
              className={view === item.id ? 'active' : ''}
              onClick={() => setView(item.id)}
              key={item.id}
              type="button"
            >
              <item.icon size={17} /> {item.label}
            </button>
          ))}
        </nav>
        <div className="side-bottom">
          <div className="avatar">{getInitials(user.name)}</div>
          <div style={{ minWidth: 0, flex: 1 }}>
            <strong style={{ display: 'block', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {user.name}
            </strong>
            <small style={{ display: 'block', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {user.email}
            </small>
          </div>
          <button className="icon-button" onClick={onLogout} title="Sign out" type="button">
            <LogOut size={16} />
          </button>
        </div>
      </aside>

      <main className="dashboard">
        <header>
          <div className="header-brand brand">
            <ShieldCheck size={18} /> SECURITY HUB
          </div>
          <div className="header-actions">
            <div className="notif-wrap">
              <button
                className="icon-button"
                onClick={() => setShowNotifs(!showNotifs)}
                title="Notifications"
                type="button"
              >
                <Bell size={17} />
                {unreadCount > 0 && <span className="notif-badge">{unreadCount}</span>}
              </button>
              {showNotifs && (
                <div className="notif-dropdown">
                  <div className="notif-head">
                    <span>Notifications ({notifications.length})</span>
                    {unreadCount > 0 && (
                      <button className="text-button" onClick={markAllRead} type="button">
                        <CheckCheck size={13} style={{ display: 'inline', marginRight: 3 }} /> Mark read
                      </button>
                    )}
                  </div>
                  {notifications.length ? (
                    notifications.map(n => (
                      <div className={`notif-item ${n.read ? 'read' : ''}`} key={n.id}>
                        <strong>{n.title}</strong>
                        <p>{n.message}</p>
                        <small>{new Date(n.createdAt).toLocaleTimeString()}</small>
                      </div>
                    ))
                  ) : (
                    <div style={{ padding: '16px', textAlign: 'center', color: '#64748b', fontSize: '11px' }}>
                      No notifications yet
                    </div>
                  )}
                </div>
              )}
            </div>
            <button className="icon-button refresh" onClick={() => reload()} title="Refresh workspace" type="button">
              <RefreshCw size={16} />
            </button>
          </div>
        </header>

        {view === 'overview' && <Overview data={data} user={user} onView={setView} />}
        {view === 'projects' && <Projects token={token} repos={repos} reload={reload} notify={notify} />}
        {view === 'scans' && <Scans token={token} scans={scans} repos={repos} reload={reload} notify={notify} />}
        {view === 'vulnerabilities' && <Vulnerabilities scans={scans} />}
        {view === 'analytics' && <Analytics token={token} />}
      </main>

      {toast && (
        <div className="toast">
          <Info size={16} /> {toast}
        </div>
      )}
    </div>
  );
}

function Root() {
  const [token, setToken] = useState<string | null>(localStorage.getItem('securityHubToken'));
  const [user, setUser] = useState<User | null>(null);
  const [checking, setChecking] = useState<boolean>(!!token);

  useEffect(() => {
    if (token) {
      request<{ user: User }>('/auth/me', token)
        .then(res => {
          setUser(res.user);
          setChecking(false);
        })
        .catch(() => {
          localStorage.removeItem('securityHubToken');
          setToken(null);
          setUser(null);
          setChecking(false);
        });
    } else {
      setChecking(false);
    }
  }, [token]);

  if (checking) {
    return (
      <div className="loading">
        <Activity className="pulse" /> Initializing session…
      </div>
    );
  }

  if (!token || !user) {
    return (
      <Auth
        onLogin={(newToken, newUser) => {
          setToken(newToken);
          setUser(newUser);
        }}
      />
    );
  }

  return (
    <App
      token={token}
      user={user}
      onLogout={() => {
        localStorage.removeItem('securityHubToken');
        setToken(null);
        setUser(null);
      }}
    />
  );
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Root />
  </StrictMode>
);
