"""Risk engine: port list gives the first guess, the banner can correct it.

Why banner wins: attackers (and admins) move services to unusual ports. A Telnet
login on port 8080 is still Telnet, so the banner overrides the port-number guess.
"""

from __future__ import annotations

import re

from .models import Finding

RISK_ORDER = {"Low": 1, "Medium": 2, "High": 3}

# port -> (service, risk). Deliberately small and explainable.
PORT_TABLE: dict[int, tuple[str, str]] = {
    21: ("FTP", "High"), 22: ("SSH", "Low"), 23: ("Telnet", "High"),
    25: ("SMTP", "Medium"), 53: ("DNS", "Low"), 80: ("HTTP", "Medium"),
    110: ("POP3", "Medium"), 111: ("RPC", "Medium"), 135: ("MSRPC", "High"),
    139: ("NetBIOS", "High"), 143: ("IMAP", "Medium"), 161: ("SNMP", "Medium"),
    443: ("HTTPS", "Low"), 445: ("SMB", "High"), 512: ("Rexec", "High"),
    513: ("Rlogin", "High"), 514: ("Rsh", "High"), 3306: ("MySQL", "Medium"),
    3389: ("RDP", "High"), 5432: ("PostgreSQL", "Medium"), 5900: ("VNC", "High"),
    6379: ("Redis", "High"), 8080: ("HTTP-Alt", "Medium"), 27017: ("MongoDB", "High"),
}

_FLAGS = re.IGNORECASE | re.MULTILINE | re.DOTALL

# (pattern, service, risk, reason) - first match wins, so specific rules come first.
SIGNATURES: list[tuple[re.Pattern, str, str, str]] = [
    (re.compile(r"TELNET-IAC|login:", _FLAGS), "Telnet", "High",
     "Banner shows a Telnet login prompt; Telnet sends passwords in clear text."),
    (re.compile(r"^SSH-1\.(?!99)", _FLAGS), "SSH (protocol 1)", "High",
     "SSH protocol 1 is obsolete and cryptographically broken."),
    (re.compile(r"^SSH-2\.0-OpenSSH_[1-6]\.", _FLAGS), "SSH (outdated OpenSSH)", "Medium",
     "Old OpenSSH release with known vulnerabilities."),
    (re.compile(r"^SSH-", _FLAGS), "SSH", "Low",
     "Encrypted remote login; acceptable when patched and key-based."),
    (re.compile(r"^220[ -].*smtp", _FLAGS), "SMTP", "Medium",
     "Mail server exposed; can leak user names or be abused as an open relay."),
    (re.compile(r"^220[ -].*ftp", _FLAGS), "FTP", "High",
     "FTP sends user names, passwords and files without encryption."),
    (re.compile(
        r"^HTTP/1\.[01].*?^Server:\s*(Apache/2\.[0-2]\.|nginx/1\.[0-9]\.|Microsoft-IIS/[1-7]\.)",
        _FLAGS), "HTTP (end-of-life server)", "High",
     "Web server version is end-of-life and no longer receives security fixes."),
    (re.compile(r"^HTTP/1\.[01] ", _FLAGS), "HTTP", "Medium",
     "Plain HTTP without TLS; traffic can be read or altered on the network."),
    (re.compile(r"mysql_native_password|caching_sha2_password", _FLAGS), "MySQL", "Medium",
     "Database port reachable; databases should only listen on localhost or a private subnet."),
    (re.compile(r"redis_version|^-NOAUTH|^-DENIED|^\+PONG", _FLAGS), "Redis", "High",
     "Redis is often unauthenticated by default and allows remote data theft or takeover."),
]

ADVICE: dict[str, str] = {
    "telnet": "Disable Telnet and use SSH with key-based login instead.",
    "ftp": "Replace FTP with SFTP or FTPS, or stop the service if it is not needed.",
    "ssh": "Keep OpenSSH updated, disable password login and root login, use keys.",
    "smtp": "Restrict to trusted hosts, disable open relay and require TLS/authentication.",
    "http": "Redirect to HTTPS, update the web server and hide version details.",
    "https": "Keep TLS certificates valid and disable old TLS versions.",
    "mysql": "Bind the database to 127.0.0.1 or a private subnet and use a firewall.",
    "postgresql": "Bind to localhost or a private subnet and restrict pg_hba.conf.",
    "redis": "Bind to 127.0.0.1, set a strong password and block the port in the firewall.",
    "mongodb": "Enable authentication and bind to localhost or a private subnet.",
    "smb": "Block SMB at the firewall, disable SMBv1 and apply Windows updates.",
    "netbios": "Disable NetBIOS over TCP/IP and block ports 135-139 at the firewall.",
    "msrpc": "Block at the firewall; do not expose RPC to untrusted networks.",
    "rdp": "Use a VPN, enable Network Level Authentication and a strong password.",
    "vnc": "Tunnel VNC through SSH or a VPN and set a strong password.",
    "rexec": "Disable the r-services; they have no encryption. Use SSH.",
    "rlogin": "Disable the r-services; they have no encryption. Use SSH.",
    "rsh": "Disable the r-services; they have no encryption. Use SSH.",
    "pop3": "Use POP3S (995) or IMAPS (993) so mail credentials are encrypted.",
    "imap": "Use IMAPS (993) so mail credentials are encrypted.",
    "snmp": "Use SNMPv3, change default community strings and restrict by IP.",
    "rpc": "Block at the firewall unless required for NFS or a known service.",
    "dns": "Restrict recursion to internal clients only.",
}
DEFAULT_ADVICE = (
    "Confirm you need this service. If not, stop it; otherwise restrict access "
    "with a firewall and keep it updated."
)


def family(service: str) -> str:
    """'HTTP (end-of-life server)' -> 'http'; 'HTTP-Alt' -> 'http'."""
    return re.split(r"[ \-]", service.strip(), maxsplit=1)[0].lower()


def _match(banner: str):
    for pattern, service, risk, reason in SIGNATURES:
        if pattern.search(banner):
            return service, risk, reason
    return None


def assess(host: str, port: int, banner: str) -> Finding:
    expected = PORT_TABLE.get(port)
    matched = _match(banner) if banner else None

    if matched:
        service, risk, reason = matched
        source = "banner"
        if expected is None:
            reason += f" Found on non-standard port {port}."
        elif family(expected[0]) != family(service):
            reason += (
                f" Port {port} normally hosts {expected[0]}, so the banner "
                "overrides the port-number guess."
            )
    elif expected:
        service, risk = expected
        source = "port"
        reason = (
            f"Port {port} is normally {service}."
            + (" The banner was not recognised." if banner else " No banner was returned.")
        )
    else:
        service, risk, source = "Unknown", "Medium", "default"
        reason = (
            f"Unrecognised service on port {port}; unexpected open ports widen "
            "the attack surface."
        )

    return Finding(
        host=host, port=port, service=service, risk=risk, risk_source=source,
        banner=banner, reason=reason, advice=ADVICE.get(family(service), DEFAULT_ADVICE),
    )


def summarize(findings: list[Finding]) -> dict[str, int]:
    out = {"High": 0, "Medium": 0, "Low": 0, "total": len(findings)}
    for f in findings:
        out[f.risk] += 1
    return out


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-RISK_ORDER[f.risk], f.host, f.port))
