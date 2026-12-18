import type { Finding, ReportSummary, RiskLevel, RiskSource } from './types.ts';

const RISK_ORDER: Record<RiskLevel, number> = { Low: 1, Medium: 2, High: 3 };

const PORT_TABLE: Record<number, [string, RiskLevel]> = {
  21: ['FTP', 'High'],
  22: ['SSH', 'Low'],
  23: ['Telnet', 'High'],
  25: ['SMTP', 'Medium'],
  53: ['DNS', 'Low'],
  80: ['HTTP', 'Medium'],
  110: ['POP3', 'Medium'],
  111: ['RPC', 'Medium'],
  135: ['MSRPC', 'High'],
  139: ['NetBIOS', 'High'],
  143: ['IMAP', 'Medium'],
  161: ['SNMP', 'Medium'],
  443: ['HTTPS', 'Low'],
  445: ['SMB', 'High'],
  512: ['Rexec', 'High'],
  513: ['Rlogin', 'High'],
  514: ['Rsh', 'High'],
  3306: ['MySQL', 'Medium'],
  3389: ['RDP', 'High'],
  5432: ['PostgreSQL', 'Medium'],
  5900: ['VNC', 'High'],
  6379: ['Redis', 'High'],
  8080: ['HTTP-Alt', 'Medium'],
  27017: ['MongoDB', 'High'],
};

interface Signature {
  pattern: RegExp;
  service: string;
  risk: RiskLevel;
  reason: string;
}

const SIGNATURES: Signature[] = [
  {
    pattern: /TELNET-IAC|login:/i,
    service: 'Telnet',
    risk: 'High',
    reason: 'Banner shows a Telnet login prompt; Telnet sends passwords in clear text.',
  },
  {
    pattern: /^SSH-1\.(?!99)/im,
    service: 'SSH (protocol 1)',
    risk: 'High',
    reason: 'SSH protocol 1 is obsolete and cryptographically broken.',
  },
  {
    pattern: /^SSH-2\.0-OpenSSH_[1-6]\./im,
    service: 'SSH (outdated OpenSSH)',
    risk: 'Medium',
    reason: 'Old OpenSSH release with known vulnerabilities.',
  },
  {
    pattern: /^SSH-/im,
    service: 'SSH',
    risk: 'Low',
    reason: 'Encrypted remote login; acceptable when patched and key-based.',
  },
  {
    pattern: /^220[ -].*smtp/ims,
    service: 'SMTP',
    risk: 'Medium',
    reason: 'Mail server exposed; can leak user names or be abused as an open relay.',
  },
  {
    pattern: /^220[ -].*ftp/ims,
    service: 'FTP',
    risk: 'High',
    reason: 'FTP sends user names, passwords and files without encryption.',
  },
  {
    pattern: /^HTTP\/1\.[01][\s\S]*?^Server:\s*(Apache\/2\.[0-2]\.|nginx\/1\.[0-9]\.|Microsoft-IIS\/[1-7]\.)/im,
    service: 'HTTP (end-of-life server)',
    risk: 'High',
    reason: 'Web server version is end-of-life and no longer receives security fixes.',
  },
  {
    pattern: /^HTTP\/1\.[01] /im,
    service: 'HTTP',
    risk: 'Medium',
    reason: 'Plain HTTP without TLS; traffic can be read or altered on the network.',
  },
  {
    pattern: /mysql_native_password|caching_sha2_password/i,
    service: 'MySQL',
    risk: 'Medium',
    reason: 'Database port reachable; databases should only listen on localhost or a private subnet.',
  },
  {
    pattern: /redis_version|^-NOAUTH|^-DENIED|^\+PONG/im,
    service: 'Redis',
    risk: 'High',
    reason: 'Redis is often unauthenticated by default and allows remote data theft or takeover.',
  },
];

const ADVICE: Record<string, string> = {
  telnet: 'Disable Telnet and use SSH with key-based login instead.',
  ftp: 'Replace FTP with SFTP or FTPS, or stop the service if it is not needed.',
  ssh: 'Keep OpenSSH updated, disable password login and root login, use keys.',
  smtp: 'Restrict to trusted hosts, disable open relay and require TLS/authentication.',
  http: 'Redirect to HTTPS, update the web server and hide version details.',
  https: 'Keep TLS certificates valid and disable old TLS versions.',
  mysql: 'Bind the database to 127.0.0.1 or a private subnet and use a firewall.',
  postgresql: 'Bind to localhost or a private subnet and restrict pg_hba.conf.',
  redis: 'Bind to 127.0.0.1, set a strong password and block the port in the firewall.',
  mongodb: 'Enable authentication and bind to localhost or a private subnet.',
  smb: 'Block SMB at the firewall, disable SMBv1 and apply Windows updates.',
  netbios: 'Disable NetBIOS over TCP/IP and block ports 135-139 at the firewall.',
  msrpc: 'Block at the firewall; do not expose RPC to untrusted networks.',
  rdp: 'Use a VPN, enable Network Level Authentication and a strong password.',
  vnc: 'Tunnel VNC through SSH or a VPN and set a strong password.',
  rexec: 'Disable the r-services; they have no encryption. Use SSH.',
  rlogin: 'Disable the r-services; they have no encryption. Use SSH.',
  rsh: 'Disable the r-services; they have no encryption. Use SSH.',
  pop3: 'Use POP3S (995) or IMAPS (993) so mail credentials are encrypted.',
  imap: 'Use IMAPS (993) so mail credentials are encrypted.',
  snmp: 'Use SNMPv3, change default community strings and restrict by IP.',
  rpc: 'Block at the firewall unless required for NFS or a known service.',
  dns: 'Restrict recursion to internal clients only.',
};

const DEFAULT_ADVICE =
  'Confirm you need this service. If not, stop it; otherwise restrict access with a firewall and keep it updated.';

export function family(service: string): string {
  return service.trim().split(/[ -]/, 1)[0].toLowerCase();
}

function matchBanner(banner: string): Signature | null {
  for (const sig of SIGNATURES) {
    if (sig.pattern.test(banner)) {
      return sig;
    }
  }
  return null;
}

export function assess(host: string, port: number, banner: string): Finding {
  const expected = PORT_TABLE[port];
  const matched = banner ? matchBanner(banner) : null;

  let service: string;
  let risk: RiskLevel;
  let source: RiskSource;
  let reason: string;

  if (matched) {
    service = matched.service;
    risk = matched.risk;
    source = 'banner';
    reason = matched.reason;
    if (!expected) {
      reason += ` Found on non-standard port ${port}.`;
    } else if (family(expected[0]) !== family(service)) {
      reason += ` Port ${port} normally hosts ${expected[0]}, so the banner overrides the port-number guess.`;
    }
  } else if (expected) {
    [service, risk] = expected;
    source = 'port';
    reason =
      `Port ${port} is normally ${service}.` +
      (banner ? ' The banner was not recognised.' : ' No banner was returned.');
  } else {
    service = 'Unknown';
    risk = 'Medium';
    source = 'default';
    reason = `Unrecognised service on port ${port}; unexpected open ports widen the attack surface.`;
  }

  return {
    host,
    port,
    service,
    risk,
    risk_source: source,
    banner,
    reason,
    advice: ADVICE[family(service)] ?? DEFAULT_ADVICE,
  };
}

export function summarize(findings: Finding[]): ReportSummary {
  const out: ReportSummary = { total: findings.length, High: 0, Medium: 0, Low: 0 };
  for (const f of findings) {
    out[f.risk] += 1;
  }
  return out;
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const riskDiff = RISK_ORDER[b.risk] - RISK_ORDER[a.risk];
    if (riskDiff !== 0) return riskDiff;
    if (a.host !== b.host) return a.host.localeCompare(b.host);
    return a.port - b.port;
  });
}
