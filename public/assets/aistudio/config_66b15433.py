"""Configuration from environment variables with safe, clamped defaults.

Why clamp: a typo such as NETAUDIT_WORKERS=100000 must not turn a defensive
audit into a self-inflicted denial of service. No secrets are used anywhere.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass

log = logging.getLogger(__name__)


def _num(name: str, default: float, lo: float, hi: float, cast=float):
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = cast(raw)
    except ValueError:
        log.warning("invalid %s=%r, using default %s", name, raw, default)
        return default
    return min(max(value, lo), hi)


@dataclass(frozen=True)
class Config:
    timeout: float = 0.5  # seconds per connect/recv
    workers: int = 100  # concurrent probes
    max_hosts: int = 256  # largest private network allowed per scan
    banner_bytes: int = 1024
    report_dir: str = "reports"
    log_level: str = "WARNING"


def clamp_timeout(value: float) -> float:
    return min(max(float(value), 0.05), 10.0)


def clamp_workers(value: int) -> int:
    return min(max(int(value), 1), 500)


def load_config() -> Config:
    return Config(
        timeout=_num("NETAUDIT_TIMEOUT", 0.5, 0.05, 10.0),
        workers=_num("NETAUDIT_WORKERS", 100, 1, 500, cast=int),
        max_hosts=_num("NETAUDIT_MAX_HOSTS", 256, 1, 1024, cast=int),
        report_dir=os.environ.get("NETAUDIT_REPORT_DIR", "reports") or "reports",
        log_level=os.environ.get("NETAUDIT_LOG_LEVEL", "WARNING") or "WARNING",
    )
