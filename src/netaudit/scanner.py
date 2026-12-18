"""TCP connect scanner with banner grabbing (stdlib socket only).

Only completes a normal TCP handshake and reads what the service volunteers.
If a service stays silent, one harmless HTTP HEAD line is sent to wake up web servers.
"""

from __future__ import annotations

import logging
import socket
from concurrent.futures import ThreadPoolExecutor

from .config import Config
from .models import Finding
from .risk import assess, sort_findings

log = logging.getLogger(__name__)
_PROBE = b"HEAD / HTTP/1.0\r\n\r\n"


def sanitize_banner(raw: bytes) -> str:
    """Make untrusted network bytes safe to print, store and put in reports.

    Control characters (including terminal escape sequences) become '.', so a hostile
    service cannot inject escape codes into the analyst's terminal or report files.
    """
    if not raw:
        return ""
    prefix = "<TELNET-IAC> " if raw[0] == 0xFF else ""
    text = "".join(
        ch if ch == "\n" or 32 <= ord(ch) < 127 else "." for ch in raw.decode("latin-1").replace("\r", "")
    )
    return (prefix + text).strip()


def _recv(sock: socket.socket, limit: int) -> bytes:
    try:
        return sock.recv(limit)
    except OSError:  # timeout or reset: treat as "no data"
        return b""


def probe(host: str, port: int, timeout: float, banner_bytes: int = 1024) -> bytes | None:
    """Return None if the port is closed, else the raw banner bytes (maybe empty)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((host, port)) != 0:
                return None
            data = _recv(sock, banner_bytes)
            if not data:
                try:
                    sock.sendall(_PROBE)
                except OSError:
                    return b""
                data = _recv(sock, banner_bytes)
            return data
    except OSError:
        return None


def scan(hosts: list[str], ports: list[int], cfg: Config) -> list[Finding]:
    """Scan every host/port pair concurrently and return risk-sorted findings."""
    pairs = [(h, p) for h in hosts for p in ports]
    log.info("scan started: %d hosts, %d ports", len(hosts), len(ports))

    def work(pair: tuple[str, int]) -> Finding | None:
        host, port = pair
        raw = probe(host, port, cfg.timeout, cfg.banner_bytes)
        if raw is None:
            return None
        return assess(host, port, sanitize_banner(raw))

    with ThreadPoolExecutor(max_workers=cfg.workers) as pool:
        results = [r for r in pool.map(work, pairs) if r is not None]
    log.info("scan finished: %d open ports", len(results))
    return sort_findings(results)
