import { DemoLab } from './lab.ts';
import { buildReport } from './report.ts';
import { scan } from './scanner.ts';
import type { AuditReport, DashboardState, LabInfo, ScanStatus } from './types.ts';
import { checkScanSize, parsePorts, parseTargets } from './validators.ts';

export class BusyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BusyError';
  }
}

export class AppState {
  private lab: DemoLab | null = null;
  private status: ScanStatus = 'idle';
  private error: string | null = null;
  private report: AuditReport | null = null;
  private maxHosts = 256;

  async startLab(): Promise<LabInfo> {
    if (!this.lab) {
      const lab = new DemoLab();
      await lab.start();
      this.lab = lab;
    }
    return this.labInfo();
  }

  private labInfo(): LabInfo {
    if (!this.lab) {
      return { running: false, ports: {}, skipped: {} };
    }
    return {
      running: true,
      ports: { ...this.lab.ports },
      skipped: { ...this.lab.skipped },
    };
  }

  async reset(): Promise<void> {
    if (this.status === 'running') {
      throw new BusyError('A scan is running; wait for it to finish');
    }
    if (this.lab) {
      await this.lab.stop();
      this.lab = null;
    }
    this.status = 'idle';
    this.error = null;
    this.report = null;
  }

  async shutdown(): Promise<void> {
    if (this.lab) {
      await this.lab.stop();
      this.lab = null;
    }
  }

  startScan(target: string, portsSpec: string): void {
    const hosts = parseTargets(target, this.maxHosts);
    const ports = parsePorts(portsSpec);
    checkScanSize(hosts, ports);

    if (this.status === 'running') {
      throw new BusyError('A scan is already running');
    }
    this.status = 'running';
    this.error = null;

    void this.runScan(hosts, ports, portsSpec);
  }

  private async runScan(hosts: string[], ports: number[], portsSpec: string): Promise<void> {
    const started = performance.now();
    try {
      const findings = await scan(hosts, ports);
      const durationSeconds = (performance.now() - started) / 1000;
      this.report = buildReport(findings, hosts, portsSpec, durationSeconds);
      this.status = 'done';
    } catch {
      this.status = 'error';
      this.error = 'The scan failed unexpectedly.';
    }
  }

  snapshot(): DashboardState {
    return {
      status: this.status,
      error: this.error,
      lab: this.labInfo(),
      report: this.report,
    };
  }

  currentReport(): AuditReport | null {
    return this.report;
  }
}
