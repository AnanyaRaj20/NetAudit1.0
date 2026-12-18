"""Rendering (table / text / JSON) and safe saving of reports."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .models import Finding
from .risk import summarize

DISCLAIMER = (
    "Defensive use only. Scan only systems you own or are explicitly authorised to test."
)
_COLORS = {"High": "\033[31m", "Medium": "\033[33m", "Low": "\033[32m"}
_RESET = "\033[0m"


def build_report(findings: list[Finding], targets: list[str], ports_spec: str,
                 duration: float) -> dict:
    return {
        "tool": "netaudit",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "targets": targets,
        "ports": ports_spec,
        "duration_seconds": round(duration, 2),
        "summary": summarize(findings),
        "findings": [f.to_dict() for f in findings],
        "disclaimer": DISCLAIMER,
    }


def _short(banner: str, width: int = 38) -> str:
    one = " ".join(banner.split())
    return one if len(one) <= width else one[: width - 1] + "…"


def render_table(findings: list[Finding], color: bool = False) -> str:
    if not findings:
        return "No open ports found in the scanned range."
    headers = ("HOST", "PORT", "SERVICE", "RISK", "BY", "BANNER")
    rows = [(f.host, str(f.port), f.service, f.risk, f.risk_source, _short(f.banner))
            for f in findings]
    widths = [max(len(r[i]) for r in [headers, *rows]) for i in range(len(headers))]

    def line(cells, colorize=False) -> str:
        out = []
        for i, cell in enumerate(cells):
            padded = cell.ljust(widths[i])
            if colorize and color and i == 3:
                padded = f"{_COLORS[cell]}{padded}{_RESET}"
            out.append(padded)
        return "  ".join(out).rstrip()

    sep = "  ".join("-" * w for w in widths)
    return "\n".join([line(headers), sep, *[line(r, True) for r in rows]])


def render_text(report: dict) -> str:
    s = report["summary"]
    findings = [Finding(**f) for f in report["findings"]]
    parts = [
        "NETAUDIT - Network Security Audit Report",
        f"Generated : {report['generated_at']}",
        f"Targets   : {', '.join(report['targets'])}",
        f"Ports     : {report['ports']}",
        f"Duration  : {report['duration_seconds']}s",
        f"Summary   : {s['total']} open | High {s['High']} | Medium {s['Medium']} | Low {s['Low']}",
        "",
        render_table(findings),
        "",
    ]
    if findings:
        parts.append("WHAT TO FIX")
        for f in findings:
            parts.append(f"[{f.risk.upper()}] {f.host}:{f.port} {f.service}")
            parts.append(f"  Why: {f.reason}")
            parts.append(f"  Fix: {f.advice}")
        parts.append("")
    parts.append(report["disclaimer"])
    return "\n".join(parts) + "\n"


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2) + "\n"


def save_report(report: dict, fmt: str, report_dir: str) -> list[Path]:
    """Write txt/json/both into report_dir. File names are generated, never user-supplied."""
    directory = Path(report_dir)
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    written: list[Path] = []
    if fmt in ("txt", "both"):
        path = directory / f"netaudit-{stamp}.txt"
        path.write_text(render_text(report), encoding="utf-8")
        written.append(path)
    if fmt in ("json", "both"):
        path = directory / f"netaudit-{stamp}.json"
        path.write_text(render_json(report), encoding="utf-8")
        written.append(path)
    return written
