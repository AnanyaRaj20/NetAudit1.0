"""Safe-use checks. Everything user-supplied is validated here before any socket opens.

Policy: only loopback (127.0.0.0/8) and RFC 1918 private IPv4 ranges may be scanned.
Hostnames are rejected (except the literal 'localhost') so DNS can never redirect a
scan to a public machine.
"""

from __future__ import annotations

import ipaddress
import re

ALLOWED_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
MAX_INPUT_LEN = 200
MAX_PROBES = 1_000_000
_PORT_TOKEN = re.compile(r"^([0-9]{1,5})(?:-([0-9]{1,5}))?$")


class ValidationError(ValueError):
    """Raised for any rejected input. Messages are safe to show to the user."""


def parse_targets(text: str, max_hosts: int = 256) -> list[str]:
    """Return a list of allowed IPv4 address strings for a single IP or CIDR."""
    if not isinstance(text, str) or not text.strip():
        raise ValidationError("target is empty")
    text = text.strip()
    if len(text) > MAX_INPUT_LEN:
        raise ValidationError("target is too long")
    if text.lower() == "localhost":
        text = "127.0.0.1"

    if "/" in text:
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise ValidationError("target is not a valid IP address or network") from None
        if net.version != 4:
            raise ValidationError("only IPv4 targets are supported")
        if not any(net.subnet_of(allowed) for allowed in ALLOWED_NETWORKS):
            raise ValidationError(
                "network is not private/loopback; only systems you own may be scanned"
            )
        if net.num_addresses > max_hosts + 2:
            raise ValidationError(f"network is too large (maximum {max_hosts} hosts)")
        if net.prefixlen == 32:
            return [str(net.network_address)]
        return [str(h) for h in net.hosts()]

    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        raise ValidationError(
            "target must be an IPv4 address (hostnames are not accepted)"
        ) from None
    if addr.version != 4:
        raise ValidationError("only IPv4 targets are supported")
    if not any(addr in net for net in ALLOWED_NETWORKS):
        raise ValidationError(
            "address is not private/loopback; only systems you own may be scanned"
        )
    return [str(addr)]


def parse_ports(text: str) -> list[int]:
    """Parse '22', '1-1024' or '21,22,80-90' into a sorted, de-duplicated port list."""
    if not isinstance(text, str) or not text.strip():
        raise ValidationError("port range is empty")
    if len(text) > MAX_INPUT_LEN:
        raise ValidationError("port range is too long")
    ports: set[int] = set()
    for token in text.split(","):
        m = _PORT_TOKEN.match(token.strip())
        if not m:
            raise ValidationError(f"invalid port token: {token.strip()[:20]!r}")
        start = int(m.group(1))
        end = int(m.group(2)) if m.group(2) else start
        if not (1 <= start <= 65535 and 1 <= end <= 65535):
            raise ValidationError("ports must be between 1 and 65535")
        if end < start:
            raise ValidationError("port range start is greater than its end")
        ports.update(range(start, end + 1))
    return sorted(ports)


def check_scan_size(hosts: list[str], ports: list[int]) -> None:
    if len(hosts) * len(ports) > MAX_PROBES:
        raise ValidationError("scan is too large; reduce the hosts or the port range")
