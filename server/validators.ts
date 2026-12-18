const MAX_INPUT_LEN = 200;
const MAX_PROBES = 1_000_000;
const PORT_TOKEN_RE = /^([0-9]{1,5})(?:-([0-9]{1,5}))?$/;

interface CidrRange {
  base: number;
  mask: number;
  prefix: number;
}

export class ValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ValidationError';
  }
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    value = ((value << 8) | octet) >>> 0;
  }
  return value;
}

function intToIpv4(num: number): string {
  return [
    (num >>> 24) & 0xff,
    (num >>> 16) & 0xff,
    (num >>> 8) & 0xff,
    num & 0xff,
  ].join('.');
}

function parseCidr(text: string): CidrRange | null {
  const parts = text.split('/');
  if (parts.length !== 2) return null;
  const ipInt = ipv4ToInt(parts[0]);
  if (ipInt === null) return null;
  if (!/^(0|[1-9][0-9]?)$/.test(parts[1])) return null;
  const prefix = Number(parts[1]);
  if (prefix < 0 || prefix > 32) return null;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const base = (ipInt & mask) >>> 0;
  return { base, mask, prefix };
}

const ALLOWED_RANGES: CidrRange[] = [
  parseCidr('127.0.0.0/8')!,
  parseCidr('10.0.0.0/8')!,
  parseCidr('172.16.0.0/12')!,
  parseCidr('192.168.0.0/16')!,
];

function isIpAllowed(ipInt: number): boolean {
  return ALLOWED_RANGES.some((range) => ((ipInt & range.mask) >>> 0) === range.base);
}

function isSubnetAllowed(cidr: CidrRange): boolean {
  return ALLOWED_RANGES.some(
    (allowed) => cidr.prefix >= allowed.prefix && ((cidr.base & allowed.mask) >>> 0) === allowed.base,
  );
}

export function parseTargets(rawText: string, maxHosts = 256): string[] {
  if (typeof rawText !== 'string' || !rawText.trim()) {
    throw new ValidationError('target is empty');
  }
  let text = rawText.trim();
  if (text.length > MAX_INPUT_LEN) {
    throw new ValidationError('target is too long');
  }
  if (text.toLowerCase() === 'localhost') {
    text = '127.0.0.1';
  }

  if (text.includes('/')) {
    if (text.includes(':')) {
      throw new ValidationError('only IPv4 targets are supported');
    }
    const cidr = parseCidr(text);
    if (!cidr) {
      throw new ValidationError('target is not a valid IP address or network');
    }
    if (!isSubnetAllowed(cidr)) {
      throw new ValidationError(
        'network is not private/loopback; only systems you own may be scanned',
      );
    }
    const numAddresses = 2 ** (32 - cidr.prefix);
    if (numAddresses > maxHosts + 2) {
      throw new ValidationError(`network is too large (maximum ${maxHosts} hosts)`);
    }
    if (cidr.prefix === 32) {
      return [intToIpv4(cidr.base)];
    }
    if (cidr.prefix === 31) {
      return [intToIpv4(cidr.base), intToIpv4((cidr.base + 1) >>> 0)];
    }
    const hosts: string[] = [];
    for (let offset = 1; offset < numAddresses - 1; offset += 1) {
      hosts.push(intToIpv4((cidr.base + offset) >>> 0));
    }
    return hosts;
  }

  if (text.includes(':')) {
    throw new ValidationError('only IPv4 targets are supported');
  }
  const ipInt = ipv4ToInt(text);
  if (ipInt === null) {
    throw new ValidationError('target must be an IPv4 address (hostnames are not accepted)');
  }
  if (!isIpAllowed(ipInt)) {
    throw new ValidationError(
      'address is not private/loopback; only systems you own may be scanned',
    );
  }
  return [intToIpv4(ipInt)];
}

export function parsePorts(rawText: string): number[] {
  if (typeof rawText !== 'string' || !rawText.trim()) {
    throw new ValidationError('port range is empty');
  }
  if (rawText.length > MAX_INPUT_LEN) {
    throw new ValidationError('port range is too long');
  }
  const ports = new Set<number>();
  for (const token of rawText.split(',')) {
    const trimmed = token.trim();
    const match = PORT_TOKEN_RE.exec(trimmed);
    if (!match) {
      throw new ValidationError(`invalid port token: '${trimmed.slice(0, 20)}'`);
    }
    const start = Number(match[1]);
    const end = match[2] ? Number(match[2]) : start;
    if (start < 1 || start > 65535 || end < 1 || end > 65535) {
      throw new ValidationError('ports must be between 1 and 65535');
    }
    if (end < start) {
      throw new ValidationError('port range start is greater than its end');
    }
    for (let p = start; p <= end; p += 1) {
      ports.add(p);
    }
  }
  return Array.from(ports).sort((a, b) => a - b);
}

export function checkScanSize(hosts: string[], ports: number[]): void {
  if (hosts.length * ports.length > MAX_PROBES) {
    throw new ValidationError('scan is too large; reduce the hosts or the port range');
  }
}
