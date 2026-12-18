"""Local dashboard server (stdlib http.server) + JSON API.

Security design (all enforced server-side, never trusting the browser):
- Binds to 127.0.0.1 by default; Host header must be localhost/127.0.0.1
  (defeats DNS-rebinding), POST Origin must match (defeats cross-site requests).
- Scan targets go through the same private-only validators as the CLI.
- Static files are served from a fixed allow-list, so path traversal is impossible.
- Strict CSP, no inline scripts, request bodies capped at 4 KB, generic error messages.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .config import Config, load_config
from .lab import DEFAULT_SERVICES, Lab
from .report import build_report, render_json, render_text
from .scanner import scan
from .validators import ValidationError, check_scan_size, parse_ports, parse_targets

log = logging.getLogger(__name__)
WEB_DIR = Path(__file__).resolve().parents[2] / "web"
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
}
LOCAL_HOSTS = {"127.0.0.1", "localhost"}
MAX_BODY = 4096
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class Busy(Exception):
    pass


class AppState:
    """Thread-safe state shared by all requests: lab, running scan, last report."""

    def __init__(self, cfg: Config | None = None, lab_specs=DEFAULT_SERVICES) -> None:
        self.cfg = cfg or load_config()
        self._lab_specs = lab_specs
        self._lock = threading.Lock()
        self._lab: Lab | None = None
        self.status = "idle"  # idle | running | done | error
        self.error: str | None = None
        self.report: dict | None = None

    # -- lab ---------------------------------------------------------------
    def start_lab(self) -> dict:
        with self._lock:
            if self._lab is None:
                self._lab = Lab(self._lab_specs).start()
            return self._lab_info()

    def _lab_info(self) -> dict:
        if self._lab is None:
            return {"running": False, "ports": {}, "skipped": {}}
        return {"running": True, "ports": dict(self._lab.ports),
                "skipped": dict(self._lab.skipped)}

    def reset(self) -> None:
        """Stop the lab and clear results (the 'reset demo' button)."""
        with self._lock:
            if self.status == "running":
                raise Busy
            if self._lab is not None:
                self._lab.stop()
                self._lab = None
            self.status, self.error, self.report = "idle", None, None

    def shutdown(self) -> None:
        with self._lock:
            if self._lab is not None:
                self._lab.stop()
                self._lab = None

    # -- scan --------------------------------------------------------------
    def start_scan(self, target: str, ports_spec: str) -> None:
        hosts = parse_targets(target, self.cfg.max_hosts)  # raises ValidationError
        ports = parse_ports(ports_spec)
        check_scan_size(hosts, ports)
        with self._lock:
            if self.status == "running":
                raise Busy
            self.status, self.error = "running", None
        threading.Thread(target=self._run, args=(hosts, ports, ports_spec),
                         daemon=True).start()

    def _run(self, hosts: list[str], ports: list[int], ports_spec: str) -> None:
        started = time.monotonic()
        try:
            findings = scan(hosts, ports, self.cfg)
            report = build_report(findings, hosts, ports_spec, time.monotonic() - started)
            with self._lock:
                self.report, self.status = report, "done"
        except Exception:
            log.exception("scan failed")
            with self._lock:
                self.status, self.error = "error", "The scan failed unexpectedly."

    def snapshot(self) -> dict:
        with self._lock:
            return {"status": self.status, "error": self.error,
                    "lab": self._lab_info(), "report": self.report}

    def current_report(self) -> dict | None:
        with self._lock:
            return self.report


def make_handler(state: AppState):
    class Handler(BaseHTTPRequestHandler):
        server_version = "NetAuditUI"
        sys_version = ""

        def log_message(self, fmt, *args):  # route access logs to structured logging
            log.debug("%s " + fmt, self.address_string(), *args)

        # -- helpers -------------------------------------------------------
        def _headers(self, code: int, ctype: str, length: int, extra: dict | None = None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(length))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()

        def _json(self, code: int, obj: dict) -> None:
            body = json.dumps(obj).encode()
            self._headers(code, "application/json", len(body))
            self.wfile.write(body)

        def _error(self, code: int, message: str) -> None:
            self._json(code, {"error": message})

        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
            return host in LOCAL_HOSTS

        def _origin_ok(self) -> bool:
            origin = self.headers.get("Origin")
            if origin is None:
                return True  # non-browser clients (curl, tests) send no Origin
            return (urlsplit(origin).hostname or "").lower() in LOCAL_HOSTS

        def _read_json(self) -> dict | None:
            if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
                self._error(415, "Content-Type must be application/json")
                return None
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY:
                self._error(413, "Request body too large")
                return None
            try:
                data = json.loads(self.rfile.read(length) or b"{}")
            except (ValueError, UnicodeDecodeError):
                self._error(400, "Invalid JSON")
                return None
            if not isinstance(data, dict):
                self._error(400, "JSON body must be an object")
                return None
            return data

        # -- routes --------------------------------------------------------
        def do_GET(self) -> None:
            if not self._host_ok():
                return self._error(403, "Forbidden host")
            path = urlsplit(self.path).path
            if path in STATIC:
                name, ctype = STATIC[path]
                try:
                    body = (WEB_DIR / name).read_bytes()
                except OSError:
                    return self._error(404, "Not found")
                self._headers(200, ctype, len(body))
                self.wfile.write(body)
                return
            if path == "/api/state":
                return self._json(200, state.snapshot())
            if path in ("/api/export.json", "/api/export.txt"):
                report = state.current_report()
                if report is None:
                    return self._error(404, "No report yet - run a scan first")
                is_json = path.endswith(".json")
                body = (render_json(report) if is_json else render_text(report)).encode()
                ctype = "application/json" if is_json else "text/plain; charset=utf-8"
                name = "netaudit-report." + ("json" if is_json else "txt")
                self._headers(200, ctype, len(body),
                              {"Content-Disposition": f'attachment; filename="{name}"'})
                self.wfile.write(body)
                return
            self._error(404, "Not found")

        def do_POST(self) -> None:
            if not self._host_ok():
                return self._error(403, "Forbidden host")
            if not self._origin_ok():
                return self._error(403, "Forbidden origin")
            path = urlsplit(self.path).path
            if path == "/api/scan":
                data = self._read_json()
                if data is None:
                    return
                target, ports = data.get("target", ""), data.get("ports", "")
                if not isinstance(target, str) or not isinstance(ports, str):
                    return self._error(400, "target and ports must be strings")
                try:
                    state.start_scan(target, ports)
                except ValidationError as exc:
                    return self._error(400, str(exc))
                except Busy:
                    return self._error(409, "A scan is already running")
                return self._json(202, {"status": "running"})
            if path == "/api/lab/start":
                return self._json(200, state.start_lab())
            if path == "/api/reset":
                try:
                    state.reset()
                except Busy:
                    return self._error(409, "A scan is running; wait for it to finish")
                return self._json(200, {"status": "idle"})
            self._error(404, "Not found")

    return Handler


def create_server(host: str = "127.0.0.1", port: int = 8000,
                  state: AppState | None = None) -> tuple[ThreadingHTTPServer, AppState]:
    state = state or AppState()
    server = ThreadingHTTPServer((host, port), make_handler(state))
    server.daemon_threads = True
    return server, state


def serve(host: str, port: int) -> None:
    server, state = create_server(host, port)
    print(f"NetAudit dashboard: http://127.0.0.1:{server.server_address[1]}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nDashboard stopped.")
    finally:
        state.shutdown()
        server.server_close()


__all__ = ["AppState", "create_server", "serve"]
