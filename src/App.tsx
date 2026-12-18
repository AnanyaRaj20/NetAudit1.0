import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Download,
  Play,
  RotateCcw,
  Search,
  Shield,
  X,
} from 'lucide-react';
import type { DashboardState, Finding, RiskLevel } from './types';

const RISKS: RiskLevel[] = ['High', 'Medium', 'Low'];

const RISK_SURFACE_STYLE: Record<RiskLevel, string> = {
  High: 'bg-[#ff6b6b] text-[#0b0f14]',
  Medium: 'bg-[#ffb454] text-[#0b0f14]',
  Low: 'bg-[#3fb950] text-[#0b0f14]',
};

const RISK_BAR_STYLE: Record<RiskLevel, string> = {
  High: 'bg-[#ff6b6b]',
  Medium: 'bg-[#ffb454]',
  Low: 'bg-[#3fb950]',
};

async function apiRequest<T>(path: string, method: 'GET' | 'POST' = 'GET', body?: unknown): Promise<T> {
  const init: RequestInit = { method, headers: {} };
  if (body !== undefined) {
    init.headers = { 'Content-Type': 'application/json' };
    init.body = JSON.stringify(body);
  }
  let res: Response;
  try {
    res = await fetch(path, init);
  } catch {
    throw new Error('Cannot reach the NetAudit server.');
  }
  let data: unknown = {};
  try {
    data = await res.json();
  } catch {
    // non-JSON response
  }
  if (!res.ok) {
    const errMsg =
      typeof data === 'object' && data !== null && 'error' in data && typeof (data as { error: unknown }).error === 'string'
        ? (data as { error: string }).error
        : `Request failed (${res.status})`;
    throw new Error(errMsg);
  }
  return data as T;
}

export default function App() {
  const [data, setData] = useState<DashboardState | null>(null);
  const [alertMsg, setAlertMsg] = useState<string>('');
  const [target, setTarget] = useState<string>('127.0.0.1');
  const [ports, setPorts] = useState<string>('1-10000');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [riskFilter, setRiskFilter] = useState<'' | RiskLevel>('');
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [isBusyAction, setIsBusyAction] = useState<boolean>(false);

  const closeBtnRef = useRef<HTMLButtonElement | null>(null);

  const refresh = useCallback(async () => {
    try {
      const next = await apiRequest<DashboardState>('/api/state');
      setData(next);
      if (next.error) {
        setAlertMsg(next.error);
      }
    } catch (err) {
      setAlertMsg(err instanceof Error ? err.message : 'Failed to load state.');
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    if (data?.status !== 'running') return;
    const id = window.setInterval(() => {
      void refresh();
    }, 500);
    return () => window.clearInterval(id);
  }, [data?.status, refresh]);

  useEffect(() => {
    if (selectedFinding) {
      closeBtnRef.current?.focus();
    }
  }, [selectedFinding]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && selectedFinding) {
        setSelectedFinding(null);
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [selectedFinding]);

  const status = data?.status ?? 'idle';
  const labRunning = data?.lab.running ?? false;
  const summary = data?.report?.summary ?? { total: 0, High: 0, Medium: 0, Low: 0 };

  const filteredFindings = useMemo(() => {
    const rows = data?.report?.findings ?? [];
    const q = searchQuery.trim().toLowerCase();
    return rows.filter((f) => {
      if (riskFilter && f.risk !== riskFilter) return false;
      if (!q) return true;
      return [f.host, String(f.port), f.service, f.banner, f.risk]
        .join(' ')
        .toLowerCase()
        .includes(q);
    });
  }, [data?.report?.findings, riskFilter, searchQuery]);

  const labEntries = useMemo(() => Object.entries(data?.lab.ports ?? {}), [data?.lab.ports]);
  const skippedCount = Object.keys(data?.lab.skipped ?? {}).length;

  async function runAction(fn: () => Promise<void>) {
    setAlertMsg('');
    setIsBusyAction(true);
    try {
      await fn();
    } catch (err) {
      setAlertMsg(err instanceof Error ? err.message : 'Operation failed.');
    } finally {
      setIsBusyAction(false);
      await refresh();
    }
  }

  const handleStartLab = () =>
    runAction(async () => {
      await apiRequest('/api/lab/start', 'POST', {});
    });

  const handleReset = () =>
    runAction(async () => {
      setSelectedFinding(null);
      await apiRequest('/api/reset', 'POST', {});
    });

  const handleRunScan = (e?: React.FormEvent) => {
    e?.preventDefault();
    void runAction(async () => {
      setSelectedFinding(null);
      await apiRequest('/api/scan', 'POST', { target, ports });
    });
  };

  const handleStartLabAndScan = () =>
    runAction(async () => {
      setSelectedFinding(null);
      if (!labRunning) {
        await apiRequest('/api/lab/start', 'POST', {});
      }
      await apiRequest('/api/scan', 'POST', { target, ports });
    });

  const triggerDownload = (url: string) => {
    if (!data?.report) {
      setAlertMsg('No report yet — run a scan first.');
      return;
    }
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = '';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  };

  const statusLabel = {
    idle: 'Idle',
    running: 'Scanning...',
    done: 'Scan complete',
    error: 'Error',
  }[status];

  const statusTextColor = {
    idle: 'text-[#9aa7b4]',
    running: 'text-[#4cc2ff]',
    done: 'text-[#3fb950]',
    error: 'text-[#ff6b6b]',
  }[status];

  return (
    <div className="min-h-screen flex flex-col bg-[#0b0f14] text-[#e6edf3]">
      {/* Top Bar: 3-zone contract */}
      <header className="border-b border-[#263241] bg-[#121821]">
        <div className="max-w-[1200px] mx-auto px-6 py-4 flex items-center justify-between gap-8">
          <div className="flex items-center gap-2.5 whitespace-nowrap shrink-0">
            <Shield className="w-5 h-5 text-[#4cc2ff]" aria-hidden="true" />
            <span className="text-lg font-bold tracking-tight text-[#e6edf3]">NetAudit</span>
          </div>

          <nav className="hidden md:flex items-center gap-6 text-sm text-[#9aa7b4]">
            <a href="#scan-section" className="hover:text-[#e6edf3] transition-colors whitespace-nowrap shrink-0">
              Scanner
            </a>
            <a href="#summary-section" className="hover:text-[#e6edf3] transition-colors whitespace-nowrap shrink-0">
              Summary
            </a>
            <a href="#results-section" className="hover:text-[#e6edf3] transition-colors whitespace-nowrap shrink-0">
              Results
            </a>
          </nav>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => void handleStartLab()}
              disabled={labRunning || isBusyAction}
              className="px-3.5 py-2 text-sm font-medium rounded-lg border border-[#263241] bg-[#18212c] text-[#e6edf3] hover:border-[#4cc2ff] disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {labRunning ? 'Demo lab running' : 'Start demo lab'}
            </button>
            <button
              type="button"
              onClick={() => void handleReset()}
              disabled={status === 'running' || isBusyAction}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-sm font-medium rounded-lg border border-[#263241] bg-[#18212c] text-[#e6edf3] hover:border-[#ff6b6b] disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
              Reset demo
            </button>
          </div>
        </div>
      </header>

      <main className="flex-1 w-full max-w-[1200px] mx-auto px-6 py-6 space-y-5">
        {alertMsg && (
          <div
            role="alert"
            className="flex items-center justify-between gap-3 rounded-lg border border-[#ff6b6b] bg-[#3a1517] px-4 py-3 text-sm text-[#ffd7d7]"
          >
            <div className="flex items-center gap-2.5">
              <AlertTriangle className="w-4 h-4 shrink-0 text-[#ff6b6b]" aria-hidden="true" />
              <span>{alertMsg}</span>
            </div>
            <button
              type="button"
              onClick={() => setAlertMsg('')}
              aria-label="Dismiss error"
              className="text-[#ffd7d7] hover:text-white cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        )}

        {/* Scan Form Panel */}
        <section
          id="scan-section"
          aria-labelledby="scan-title"
          className="rounded-[10px] border border-[#263241] bg-[#121821] p-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-4 mb-4">
            <div>
              <h1 id="scan-title" className="text-base font-semibold text-[#e6edf3]">
                Network Security Audit
              </h1>
              <p className="text-sm text-[#9aa7b4] mt-0.5">
                Port scan, banner grab, and risk assessment for localhost and private RFC 1918 networks.
              </p>
            </div>
            <span aria-live="polite" className={`text-sm font-medium ${statusTextColor}`}>
              {statusLabel}
            </span>
          </div>

          <form onSubmit={handleRunScan} className="flex flex-wrap items-end gap-3">
            <label className="grid gap-1.5 text-xs font-medium text-[#9aa7b4] min-w-[210px] flex-1 sm:flex-initial">
              Target IP or CIDR
              <input
                type="text"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                spellCheck={false}
                autoComplete="off"
                maxLength={60}
                placeholder="127.0.0.1 or 192.168.1.0/24"
                className="rounded-lg border border-[#263241] bg-[#0d131b] px-3 py-2 text-sm font-mono text-[#e6edf3] placeholder-[#5e6d7e] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#4cc2ff]"
              />
            </label>

            <label className="grid gap-1.5 text-xs font-medium text-[#9aa7b4] min-w-[210px] flex-1 sm:flex-initial">
              Ports
              <input
                type="text"
                value={ports}
                onChange={(e) => setPorts(e.target.value)}
                spellCheck={false}
                autoComplete="off"
                maxLength={60}
                placeholder="1-10000 or 22,80,443"
                className="rounded-lg border border-[#263241] bg-[#0d131b] px-3 py-2 text-sm font-mono text-[#e6edf3] placeholder-[#5e6d7e] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#4cc2ff]"
              />
            </label>

            <button
              type="submit"
              disabled={status === 'running' || isBusyAction}
              className="inline-flex items-center gap-2 rounded-lg border border-[#1b8ccf] bg-[#0f6ea8] px-4 py-2 text-sm font-semibold text-white hover:bg-[#1380c3] disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              Run scan
            </button>
          </form>

          <p className="mt-3 text-xs text-[#9aa7b4] font-mono">
            {labRunning ? (
              <>
                Demo lab on 127.0.0.1 ·{' '}
                {labEntries.map(([name, port], i) => (
                  <span key={name}>
                    {i > 0 ? '  ' : ''}
                    {name}:{port}
                  </span>
                ))}
                {skippedCount > 0 ? '  (some ports busy and skipped)' : ''}
              </>
            ) : (
              'Demo lab is stopped. Start it to scan safe, simulated services on 127.0.0.1.'
            )}
          </p>
        </section>

        {/* Summary KPI Strip */}
        <section
          id="summary-section"
          aria-label="Summary"
          className="grid grid-cols-2 md:grid-cols-4 gap-4"
        >
          <div className="rounded-[10px] border border-[#263241] bg-[#121821] px-5 py-4">
            <div className="text-xs font-medium text-[#9aa7b4]">Open ports</div>
            <div className="mt-1 text-3xl font-bold font-mono tabular-nums text-[#e6edf3]">
              {summary.total}
            </div>
          </div>
          <div className="rounded-[10px] border border-[#263241] bg-[#121821] px-5 py-4">
            <div className="text-xs font-medium text-[#ff6b6b]">High risk</div>
            <div className="mt-1 text-3xl font-bold font-mono tabular-nums text-[#e6edf3]">
              {summary.High}
            </div>
          </div>
          <div className="rounded-[10px] border border-[#263241] bg-[#121821] px-5 py-4">
            <div className="text-xs font-medium text-[#ffb454]">Medium risk</div>
            <div className="mt-1 text-3xl font-bold font-mono tabular-nums text-[#e6edf3]">
              {summary.Medium}
            </div>
          </div>
          <div className="rounded-[10px] border border-[#263241] bg-[#121821] px-5 py-4">
            <div className="text-xs font-medium text-[#3fb950]">Low risk</div>
            <div className="mt-1 text-3xl font-bold font-mono tabular-nums text-[#e6edf3]">
              {summary.Low}
            </div>
          </div>
        </section>

        {/* Severity Breakdown Bar */}
        <section
          aria-labelledby="break-title"
          className="rounded-[10px] border border-[#263241] bg-[#121821] p-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <h2 id="break-title" className="text-sm font-semibold text-[#e6edf3]">
              Severity breakdown
            </h2>
            <span className="text-xs font-mono tabular-nums text-[#9aa7b4]">
              {summary.total > 0
                ? `High ${summary.High} · Medium ${summary.Medium} · Low ${summary.Low}${
                    data?.report ? ` · ${data.report.duration_seconds}s` : ''
                  }`
                : 'No scan data yet.'}
            </span>
          </div>
          <div
            role="img"
            aria-label="Severity breakdown bar"
            className="flex h-4 w-full overflow-hidden rounded-full border border-[#263241] bg-[#0d131b]"
          >
            {summary.total > 0 &&
              RISKS.map((r) =>
                summary[r] > 0 ? (
                  <span
                    key={r}
                    title={`${r}: ${summary[r]}`}
                    className={`block h-full transition-all duration-300 ${RISK_BAR_STYLE[r]}`}
                    style={{ width: `${(summary[r] / summary.total) * 100}%` }}
                  />
                ) : null,
              )}
          </div>
        </section>

        {/* Results Table Panel */}
        <section
          id="results-section"
          aria-labelledby="res-title"
          className="rounded-[10px] border border-[#263241] bg-[#121821] p-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
            <h2 id="res-title" className="text-sm font-semibold text-[#e6edf3]">
              Findings
            </h2>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search
                  className="w-3.5 h-3.5 text-[#9aa7b4] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search port, service, banner"
                  aria-label="Search results"
                  className="w-60 rounded-lg border border-[#263241] bg-[#0d131b] pl-8 pr-3 py-1.5 text-sm font-mono text-[#e6edf3] placeholder-[#5e6d7e] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#4cc2ff]"
                />
              </div>

              <div className="flex items-center gap-1 rounded-lg border border-[#263241] bg-[#0d131b] p-0.5">
                {(['', 'High', 'Medium', 'Low'] as const).map((level) => {
                  const active = riskFilter === level;
                  return (
                    <button
                      key={level || 'all'}
                      type="button"
                      onClick={() => setRiskFilter(level)}
                      className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        active
                          ? 'bg-[#18212c] text-[#e6edf3]'
                          : 'text-[#9aa7b4] hover:text-[#e6edf3]'
                      }`}
                    >
                      {level || 'All'}
                    </button>
                  );
                })}
              </div>

              {(searchQuery || riskFilter) && (
                <button
                  type="button"
                  onClick={() => {
                    setSearchQuery('');
                    setRiskFilter('');
                  }}
                  className="px-2.5 py-1.5 text-xs font-medium rounded-lg border border-[#263241] bg-[#18212c] text-[#e6edf3] hover:border-[#4cc2ff] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Clear
                </button>
              )}

              <button
                type="button"
                onClick={() => triggerDownload('/api/export.json')}
                disabled={!data?.report}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-lg border border-[#263241] bg-[#18212c] text-[#e6edf3] hover:border-[#4cc2ff] disabled:opacity-45 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                Export JSON
              </button>

              <button
                type="button"
                onClick={() => triggerDownload('/api/export.txt')}
                disabled={!data?.report}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-lg border border-[#263241] bg-[#18212c] text-[#e6edf3] hover:border-[#4cc2ff] disabled:opacity-45 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                Export TXT
              </button>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b border-[#263241] text-xs font-semibold text-[#9aa7b4]">
                  <th className="py-2.5 px-3">Risk</th>
                  <th className="py-2.5 px-3">Host</th>
                  <th className="py-2.5 px-3">Port</th>
                  <th className="py-2.5 px-3">Service</th>
                  <th className="py-2.5 px-3">Rated by</th>
                  <th className="py-2.5 px-3">Banner</th>
                </tr>
              </thead>
              <tbody>
                {status !== 'running' &&
                  filteredFindings.map((f) => {
                    const isSelected =
                      selectedFinding?.host === f.host && selectedFinding?.port === f.port;
                    return (
                      <tr
                        key={`${f.host}:${f.port}`}
                        tabIndex={0}
                        aria-label={`${f.risk} risk, port ${f.port} ${f.service}`}
                        onClick={() => setSelectedFinding(f)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            setSelectedFinding(f);
                          }
                        }}
                        className={`border-b border-[#263241] cursor-pointer transition-colors focus:outline-none focus-visible:bg-[#18212c] ${
                          isSelected ? 'bg-[#172a3a]' : 'hover:bg-[#18212c]'
                        }`}
                      >
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <span
                            className={`inline-block min-w-[4.5rem] text-center px-2 py-0.5 rounded-md text-xs font-bold ${RISK_SURFACE_STYLE[f.risk]}`}
                          >
                            {f.risk}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 font-mono text-sm whitespace-nowrap">{f.host}</td>
                        <td className="py-2.5 px-3 font-mono text-sm tabular-nums whitespace-nowrap">
                          {f.port}
                        </td>
                        <td className="py-2.5 px-3 text-sm whitespace-nowrap">{f.service}</td>
                        <td className="py-2.5 px-3 text-sm text-[#9aa7b4] whitespace-nowrap">
                          {f.risk_source}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-xs text-[#e6edf3] max-w-[360px] truncate">
                          {f.banner.replace(/\s+/g, ' ').trim() || '(no banner)'}
                        </td>
                      </tr>
                    );
                  })}
              </tbody>
            </table>
          </div>

          {/* Loading & Empty States */}
          {status === 'running' && (
            <div className="py-8 text-center text-sm text-[#9aa7b4]">
              <span
                aria-hidden="true"
                className="netaudit-spinner inline-block w-4 h-4 border-2 border-[#263241] border-t-[#4cc2ff] rounded-full align-[-2px] mr-2"
              />
              Scanning ports and analyzing service banners...
            </div>
          )}

          {status !== 'running' && data?.report === null && (
            <div className="py-8 text-center space-y-3">
              <p className="text-sm text-[#9aa7b4]">
                No results yet. Start the simulated demo lab and run a scan to inspect open services.
              </p>
              <button
                type="button"
                onClick={() => void handleStartLabAndScan()}
                disabled={isBusyAction}
                className="inline-flex items-center gap-2 rounded-lg border border-[#1b8ccf] bg-[#0f6ea8] px-4 py-2 text-sm font-semibold text-white hover:bg-[#1380c3] disabled:opacity-50 transition-colors cursor-pointer"
              >
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
                Start demo lab &amp; run scan
              </button>
            </div>
          )}

          {status !== 'running' && data?.report && data.report.summary.total === 0 && (
            <p className="py-8 text-center text-sm text-[#9aa7b4]">
              Scan finished: no open ports found in that range.
            </p>
          )}

          {status !== 'running' &&
            data?.report &&
            data.report.summary.total > 0 &&
            filteredFindings.length === 0 && (
              <p className="py-8 text-center text-sm text-[#9aa7b4]">
                No results match your current search or risk filter.
              </p>
            )}
        </section>
      </main>

      {/* Slide-over Port Details Drawer */}
      {selectedFinding && (
        <div
          className="fixed inset-0 z-20 bg-black/45"
          onClick={() => setSelectedFinding(null)}
          aria-hidden="true"
        />
      )}
      <aside
        aria-hidden={!selectedFinding}
        aria-labelledby="drawer-title"
        className={`fixed top-0 right-0 z-30 h-full w-full max-w-[460px] border-l border-[#263241] bg-[#121821] p-6 overflow-y-auto shadow-2xl transition-transform duration-200 ${
          selectedFinding ? 'translate-x-0' : 'translate-x-full'
        }`}
      >
        <div className="flex items-center justify-between gap-4 pb-4 border-b border-[#263241]">
          <h2 id="drawer-title" className="text-base font-semibold text-[#e6edf3]">
            Port details
          </h2>
          <button
            ref={closeBtnRef}
            type="button"
            onClick={() => setSelectedFinding(null)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-lg border border-[#263241] bg-[#18212c] text-[#e6edf3] hover:border-[#4cc2ff] cursor-pointer"
          >
            <X className="w-3.5 h-3.5" aria-hidden="true" />
            Close
          </button>
        </div>

        {selectedFinding && (
          <div className="mt-5 space-y-5 text-sm">
            <div>
              <span
                className={`inline-block min-w-[4.5rem] text-center px-2.5 py-1 rounded-md text-xs font-bold ${RISK_SURFACE_STYLE[selectedFinding.risk]}`}
              >
                {selectedFinding.risk} risk
              </span>
            </div>

            <dl className="space-y-4">
              <div>
                <dt className="text-xs font-medium text-[#9aa7b4]">Target</dt>
                <dd className="mt-1 font-mono tabular-nums text-[#e6edf3]">
                  {selectedFinding.host}:{selectedFinding.port}
                </dd>
              </div>
              <div>
                <dt className="text-xs font-medium text-[#9aa7b4]">Service</dt>
                <dd className="mt-1 text-[#e6edf3]">{selectedFinding.service}</dd>
              </div>
              <div>
                <dt className="text-xs font-medium text-[#9aa7b4]">Rated by</dt>
                <dd className="mt-1 text-[#e6edf3]">
                  {selectedFinding.risk_source === 'banner'
                    ? 'Banner (overrides the port-number guess)'
                    : selectedFinding.risk_source === 'port'
                      ? 'Well-known port list'
                      : 'Default for unknown services'}
                </dd>
              </div>
              <div>
                <dt className="text-xs font-medium text-[#9aa7b4]">Why it matters</dt>
                <dd className="mt-1 text-[#e6edf3] leading-relaxed">{selectedFinding.reason}</dd>
              </div>
              <div>
                <dt className="text-xs font-medium text-[#9aa7b4]">How to fix</dt>
                <dd className="mt-1 leading-relaxed rounded-lg border border-[#263241] bg-[#0d131b] p-3 text-[#e6edf3]">
                  {selectedFinding.advice}
                </dd>
              </div>
              <div>
                <dt className="text-xs font-medium text-[#9aa7b4]">
                  Banner (untrusted text from the service)
                </dt>
                <dd className="mt-1.5">
                  <pre className="rounded-lg border border-[#263241] bg-[#0d131b] p-3 font-mono text-xs text-[#e6edf3] whitespace-pre-wrap break-all max-h-56 overflow-auto">
                    {selectedFinding.banner || '(no banner returned)'}
                  </pre>
                </dd>
              </div>
            </dl>
          </div>
        )}
      </aside>

      <footer className="border-t border-[#263241] py-4 px-6 text-center text-xs text-[#9aa7b4]">
        Educational / defensive use only. Only 127.0.0.1 and RFC 1918 private networks are accepted.
      </footer>
    </div>
  );
}
