"""Plain data model shared by the scanner, risk engine and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Finding:
    """One open port with its assessed risk."""

    host: str
    port: int
    service: str
    risk: str  # "Low" | "Medium" | "High"
    risk_source: str  # "banner" | "port" | "default" - what produced the rating
    banner: str  # sanitized, printable text only
    reason: str
    advice: str

    def to_dict(self) -> dict:
        return asdict(self)
