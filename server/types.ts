export type RiskLevel = 'High' | 'Medium' | 'Low';
export type RiskSource = 'banner' | 'port' | 'default';
export type ScanStatus = 'idle' | 'running' | 'done' | 'error';

export interface Finding {
  host: string;
  port: number;
  service: string;
  risk: RiskLevel;
  risk_source: RiskSource;
  banner: string;
  reason: string;
  advice: string;
}

export interface ReportSummary {
  total: number;
  High: number;
  Medium: number;
  Low: number;
}

export interface AuditReport {
  tool: string;
  version: string;
  generated_at: string;
  targets: string[];
  ports: string;
  duration_seconds: number;
  summary: ReportSummary;
  findings: Finding[];
  disclaimer: string;
}

export interface LabInfo {
  running: boolean;
  ports: Record<string, number>;
  skipped: Record<string, number>;
}

export interface DashboardState {
  status: ScanStatus;
  error: string | null;
  lab: LabInfo;
  report: AuditReport | null;
}
