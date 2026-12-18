"""Safe demo lab: fake services bound to 127.0.0.1 ONLY.

Nothing here is vulnerable or functional - each service sends a banner and closes.
Binding is hard-coded to loopback so the lab can never be reached from other machines.
"""

from __future__ import annotations

import logging
import socketserver
import threading
from dataclasses import dataclass, replace

log = logging.getLogger(__name__)
LAB_HOST = "127.0.0.1"


@dataclass(frozen=True)
class ServiceSpec:
    name: str
    port: int
    greeting: bytes = b""  # sent immediately on connect
    reply: bytes = b""  # sent after the client sends data (web-style services)


DEFAULT_SERVICES: tuple[ServiceSpec, ...] = (
    ServiceSpec("ftp", 2121, greeting=b"220 FTP server (vsFTPd 2.3.4) ready.\r\n"),
    ServiceSpec("ssh", 2222, greeting=b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n"),
    ServiceSpec("telnet", 2323, greeting=b"\xff\xfd\x18\xff\xfd\x20Legacy Router\r\nlogin: "),
    ServiceSpec("smtp", 2525, greeting=b"220 mail.lab.local ESMTP Postfix\r\n"),
    ServiceSpec("mysql", 3307, greeting=(
        b"J\x00\x00\x00\x0a5.7.42-log\x00\x01\x00\x00\x00mysql_native_password\x00")),
    # Hidden FTP on a "web" port: port list says Medium, banner corrects it to High.
    ServiceSpec("hidden-ftp", 8080, greeting=b"220 ProFTPD 1.3.5 Server (Debian) ready.\r\n"),
    ServiceSpec("http", 8081, reply=b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n"),
    ServiceSpec("ssh-alt", 9022, greeting=b"SSH-2.0-OpenSSH_9.6\r\n"),
)


def with_ephemeral_ports(specs=DEFAULT_SERVICES) -> tuple[ServiceSpec, ...]:
    """Same services but OS-chosen ports (used by tests to avoid port clashes)."""
    return tuple(replace(s, port=0) for s in specs)


def _handler_for(spec: ServiceSpec):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            try:
                self.request.settimeout(2.0)
                if spec.greeting:
                    self.request.sendall(spec.greeting)
                if spec.reply:
                    self.request.recv(1024)
                    self.request.sendall(spec.reply)
            except OSError:
                pass

    return Handler


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Lab:
    """Context manager that starts and stops the fake services."""

    def __init__(self, specs=DEFAULT_SERVICES) -> None:
        self._specs = specs
        self._servers: list[_Server] = []
        self.ports: dict[str, int] = {}
        self.skipped: dict[str, int] = {}

    def start(self) -> Lab:
        for spec in self._specs:
            try:
                server = _Server((LAB_HOST, spec.port), _handler_for(spec))
            except OSError as exc:
                log.warning("lab service %s skipped: %s", spec.name, exc)
                self.skipped[spec.name] = spec.port
                continue
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self._servers.append(server)
            self.ports[spec.name] = server.server_address[1]
        return self

    def stop(self) -> None:
        for server in self._servers:
            server.shutdown()
            server.server_close()
        self._servers.clear()

    def __enter__(self) -> Lab:
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()
