"""Command-line interface: scan, lab, demo."""

from __future__ import annotations

import argparse
import logging
import os
import sys
import time
from dataclasses import replace

from . import __version__
from .config import clamp_timeout, clamp_workers, load_config
from .lab import Lab
from .logutil import setup_logging
from .report import DISCLAIMER, build_report, render_json, render_table, save_report
from .scanner import scan
from .validators import ValidationError, check_scan_size, parse_ports, parse_targets

log = logging.getLogger(__name__)


def _add_scan_options(p: argparse.ArgumentParser, default_target: str, default_ports: str) -> None:
    p.add_argument("--target", default=default_target,
                   help="127.0.0.1, a private IP or a private CIDR (default: %(default)s)")
    p.add_argument("--ports", default=default_ports,
                   help="e.g. 22, 1-1024, 21,22,80-90 (default: %(default)s)")
    p.add_argument("--save", choices=["txt", "json", "both"], help="save a report file")
    p.add_argument("--json", action="store_true", help="print JSON instead of a table")
    p.add_argument("--timeout", type=float, help="seconds per connection (0.05-10)")
    p.add_argument("--workers", type=int, help="parallel probes (1-500)")
    p.add_argument("--no-color", action="store_true", help="disable coloured output")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netaudit",
        description="Scan your OWN systems for open ports, read banners and rate the risk.",
        epilog=DISCLAIMER,
    )
    parser.add_argument("--version", action="version", version=f"netaudit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    _add_scan_options(sub.add_parser("scan", help="scan a target"), "127.0.0.1", "1-1024")
    sub.add_parser("lab", help="start the fake demo services (Ctrl+C to stop)")
    web = sub.add_parser("serve", help="start the local web dashboard")
    web.add_argument("--host", default="127.0.0.1",
                     help="bind address (default %(default)s; keep it on loopback)")
    web.add_argument("--port", type=int, default=8000, help="port (default %(default)s)")
    _add_scan_options(sub.add_parser("demo", help="start the lab, scan it, then stop"),
                      "127.0.0.1", "1-10000")
    return parser


def _run_scan(args: argparse.Namespace) -> int:
    cfg = load_config()
    if args.timeout is not None:
        cfg = replace(cfg, timeout=clamp_timeout(args.timeout))
    if args.workers is not None:
        cfg = replace(cfg, workers=clamp_workers(args.workers))

    hosts = parse_targets(args.target, cfg.max_hosts)
    ports = parse_ports(args.ports)
    check_scan_size(hosts, ports)

    start = time.monotonic()
    findings = scan(hosts, ports, cfg)
    report = build_report(findings, hosts, args.ports, time.monotonic() - start)

    if args.json:
        sys.stdout.write(render_json(report))
    else:
        color = sys.stdout.isatty() and not args.no_color and "NO_COLOR" not in os.environ
        s = report["summary"]
        print(render_table(findings, color=color))
        print(f"\n{s['total']} open | High {s['High']} | Medium {s['Medium']} | Low {s['Low']}"
              f"  ({report['duration_seconds']}s)")
    if args.save:
        for path in save_report(report, args.save, cfg.report_dir):
            print(f"Saved: {path}", file=sys.stderr if args.json else sys.stdout)
    return 0


def _run_lab() -> int:
    with Lab() as lab:
        print("Demo lab running on 127.0.0.1 (Ctrl+C to stop):")
        for name, port in lab.ports.items():
            print(f"  {name:<11} port {port}")
        for name, port in lab.skipped.items():
            print(f"  {name:<11} port {port}  SKIPPED (already in use)")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\nLab stopped.")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = load_config()
    setup_logging(cfg.log_level)
    try:
        if args.command == "scan":
            return _run_scan(args)
        if args.command == "lab":
            return _run_lab()
        if args.command == "serve":
            from .server import serve

            if not 1 <= args.port <= 65535:
                raise ValidationError("port must be between 1 and 65535")
            serve(args.host, args.port)
            return 0
        with Lab() as lab:  # demo
            if lab.skipped:
                print(f"note: {len(lab.skipped)} lab port(s) busy and skipped", file=sys.stderr)
            return _run_scan(args)
    except ValidationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    except Exception:  # never leak tracebacks to the user; details go to the log
        log.exception("unexpected failure")
        print("error: the scan failed unexpectedly (see log output)", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
