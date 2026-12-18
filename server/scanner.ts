import net from 'node:net';
import { assess, sortFindings } from './risk.ts';
import type { Finding } from './types.ts';

const PROBE_PAYLOAD = 'HEAD / HTTP/1.0\r\n\r\n';
const DEFAULT_CONNECT_TIMEOUT_MS = 450;
const DEFAULT_BANNER_BYTES = 1024;
const DEFAULT_WORKERS = 100;

export function sanitizeBanner(raw: Buffer): string {
  if (!raw || raw.length === 0) return '';
  const prefix = raw[0] === 0xff ? '<TELNET-IAC> ' : '';
  const decoded = raw.toString('latin1').replace(/\r/g, '');
  let clean = '';
  for (let i = 0; i < decoded.length; i += 1) {
    const code = decoded.charCodeAt(i);
    if (decoded[i] === '\n' || (code >= 32 && code < 127)) {
      clean += decoded[i];
    } else {
      clean += '.';
    }
  }
  return (prefix + clean).trim();
}

export function probe(
  host: string,
  port: number,
  timeoutMs = DEFAULT_CONNECT_TIMEOUT_MS,
  bannerBytes = DEFAULT_BANNER_BYTES,
): Promise<Buffer | null> {
  return new Promise((resolve) => {
    const sock = new net.Socket();
    let connected = false;
    let settled = false;
    let sentProbe = false;
    let probeTimer: ReturnType<typeof setTimeout> | null = null;
    let closeTimer: ReturnType<typeof setTimeout> | null = null;
    const chunks: Buffer[] = [];
    let totalLen = 0;

    const finish = (result: Buffer | null) => {
      if (settled) return;
      settled = true;
      if (probeTimer) clearTimeout(probeTimer);
      if (closeTimer) clearTimeout(closeTimer);
      sock.destroy();
      resolve(result);
    };

    sock.setTimeout(timeoutMs);

    sock.on('connect', () => {
      connected = true;
      // Wait briefly for services that send a greeting immediately; otherwise send an HTTP HEAD probe.
      probeTimer = setTimeout(() => {
        if (!settled && totalLen === 0 && !sentProbe) {
          sentProbe = true;
          try {
            sock.write(PROBE_PAYLOAD);
          } catch {
            finish(Buffer.alloc(0));
            return;
          }
          closeTimer = setTimeout(() => {
            finish(totalLen > 0 ? Buffer.concat(chunks, totalLen) : Buffer.alloc(0));
          }, Math.min(timeoutMs, 250));
        }
      }, Math.min(timeoutMs, 150));
    });

    sock.on('data', (chunk: Buffer) => {
      if (settled) return;
      const remaining = bannerBytes - totalLen;
      if (remaining > 0) {
        const sliced = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
        chunks.push(sliced);
        totalLen += sliced.length;
      }
      if (totalLen >= bannerBytes) {
        finish(Buffer.concat(chunks, totalLen));
        return;
      }
      // Give a tiny window for multi-packet greetings, then finalize.
      if (closeTimer) clearTimeout(closeTimer);
      closeTimer = setTimeout(() => {
        finish(Buffer.concat(chunks, totalLen));
      }, 40);
    });

    sock.on('end', () => {
      if (!connected) {
        finish(null);
      } else {
        finish(totalLen > 0 ? Buffer.concat(chunks, totalLen) : Buffer.alloc(0));
      }
    });

    sock.on('timeout', () => {
      if (!connected) {
        finish(null);
      } else {
        finish(totalLen > 0 ? Buffer.concat(chunks, totalLen) : Buffer.alloc(0));
      }
    });

    sock.on('error', () => {
      if (!connected) {
        finish(null);
      } else {
        finish(totalLen > 0 ? Buffer.concat(chunks, totalLen) : Buffer.alloc(0));
      }
    });

    sock.connect(port, host);
  });
}

export async function scan(
  hosts: string[],
  ports: number[],
  options?: { timeoutMs?: number; workers?: number; bannerBytes?: number },
): Promise<Finding[]> {
  const timeoutMs = options?.timeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
  const workers = Math.max(1, Math.min(500, options?.workers ?? DEFAULT_WORKERS));
  const bannerBytes = options?.bannerBytes ?? DEFAULT_BANNER_BYTES;

  const pairs: Array<[string, number]> = [];
  for (const h of hosts) {
    for (const p of ports) {
      pairs.push([h, p]);
    }
  }

  const findings: Finding[] = [];
  let cursor = 0;

  async function worker(): Promise<void> {
    while (cursor < pairs.length) {
      const idx = cursor;
      cursor += 1;
      const [host, port] = pairs[idx];
      const raw = await probe(host, port, timeoutMs, bannerBytes);
      if (raw !== null) {
        findings.push(assess(host, port, sanitizeBanner(raw)));
      }
    }
  }

  const poolSize = Math.min(workers, Math.max(1, pairs.length));
  await Promise.all(Array.from({ length: poolSize }, () => worker()));
  return sortFindings(findings);
}
