import { summarize } from './risk.ts';
import type { AuditReport, Finding } from './types.ts';

export const DISCLAIMER =
  'Defensive use only. Scan only systems you own or are explicitly authorised to test.';

function shortBanner(banner: string, width = 38): string {
  const oneLine = banner.trim().replace(/\s+/g, ' ');
  return oneLine.length <= width ? oneLine : `${oneLine.slice(0, width - 1)}…`;
}

export function buildReport(
  findings: Finding[],
  targets: string[],
  portsSpec: string,
  durationSeconds: number,
): AuditReport {
  return {
    tool: 'netaudit',
    version: '1.1.0',
    generated_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    targets,
    ports: portsSpec,
    duration_seconds: Math.round(durationSeconds * 100) / 100,
    summary: summarize(findings),
    findings,
    disclaimer: DISCLAIMER,
  };
}

export function renderTable(findings: Finding[]): string {
  if (findings.length === 0) {
    return 'No open ports found in the scanned range.';
  }
  const headers = ['HOST', 'PORT', 'SERVICE', 'RISK', 'BY', 'BANNER'];
  const rows = findings.map((f) => [
    f.host,
    String(f.port),
    f.service,
    f.risk,
    f.risk_source,
    shortBanner(f.banner),
  ]);
  const widths = headers.map((h, i) =>
    Math.max(h.length, ...rows.map((row) => row[i].length)),
  );
  const formatLine = (cells: string[]) =>
    cells
      .map((cell, i) => cell.padEnd(widths[i], ' '))
      .join('  ')
      .trimEnd();
  const sep = widths.map((w) => '-'.repeat(w)).join('  ');
  return [formatLine(headers), sep, ...rows.map(formatLine)].join('\n');
}

export function renderText(report: AuditReport): string {
  const s = report.summary;
  const parts = [
    'NETAUDIT - Network Security Audit Report',
    `Generated : ${report.generated_at}`,
    `Targets   : ${report.targets.join(', ')}`,
    `Ports     : ${report.ports}`,
    `Duration  : ${report.duration_seconds}s`,
    `Summary   : ${s.total} open | High ${s.High} | Medium ${s.Medium} | Low ${s.Low}`,
    '',
    renderTable(report.findings),
    '',
  ];
  if (report.findings.length > 0) {
    parts.push('WHAT TO FIX');
    for (const f of report.findings) {
      parts.push(`[${f.risk.toUpperCase()}] ${f.host}:${f.port} ${f.service}`);
      parts.push(`  Why: ${f.reason}`);
      parts.push(`  Fix: ${f.advice}`);
    }
    parts.push('');
  }
  parts.push(report.disclaimer);
  return `${parts.join('\n')}\n`;
}

export function renderJson(report: AuditReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}
