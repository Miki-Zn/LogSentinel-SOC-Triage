"""Apply source filters after attribution and before any detector sees a record."""

import re
from bisect import bisect_right
from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from pathlib import Path

from .models import LogEvent, normalize_ip
from .parsers.timestamps import to_utc

LEVELS = {"MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
Network = IPv4Network | IPv6Network


def boundary(text, tz):
    if text is None:
        return None
    if not re.fullmatch(
        r"\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d(?::\d\d(?:\.\d{1,6})?)?(?:Z|[+-](?:[01]\d|2[0-3]):?[0-5]\d)?)?",
        text,
    ):
        raise ValueError("Invalid timestamp")
    return to_utc(datetime.fromisoformat(text), tz)


def network(text: str) -> Network:
    if "%" in text:
        raise ValueError("Unexpected scope")
    net = ip_network(text, strict=True)
    if isinstance(net, IPv6Network) and net.prefixlen >= 96 and net.network_address.ipv4_mapped:
        return IPv4Network((net.network_address.ipv4_mapped, net.prefixlen - 96))
    return net


def exclusions(values):
    nets: set[Network] = set()
    for value in values:
        try:
            nets.add(network(value))
        except ValueError:
            path = Path(value.removeprefix("@"))
            if not path.is_file() or path.stat().st_size > 1048576:
                raise ValueError("Use a small allowlist file") from None
            for line in path.read_text("utf-8-sig").splitlines():
                text = line.partition("#")[0].strip()
                if text:
                    nets.add(network(text))
    return tuple(nets)


@dataclass(frozen=True)
class Selection:
    clients: frozenset[str] = frozenset()
    allowlist: tuple[Network, ...] = ()
    since: datetime | None = None
    until: datetime | None = None

    _ranges: dict[int, list[tuple[int, int]]] = field(init=False, compare=False, repr=False)

    def __post_init__(self):
        # Merge overlapping ranges once and keep each event lookup logarithmic.
        ranges: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
        for net in sorted(self.allowlist, key=lambda n: int(n.network_address)):
            start, end = int(net.network_address), int(net.broadcast_address)
            group = ranges[net.version]
            if group and group[-1][1] + 1 >= start:
                group[-1] = (group[-1][0], max(group[-1][1], end))
            else:
                group.append((start, end))
        object.__setattr__(self, "_ranges", ranges)

    @classmethod
    def from_args(cls, args, tz):
        start, stop = boundary(args.since, tz), boundary(args.until, tz)
        if start is not None and stop is not None and start >= stop:
            raise ValueError("Empty window")
        return cls(
            frozenset(normalize_ip(ip) for ip in args.ip), exclusions(args.allowlist), start, stop
        )

    def rejected(self, event: LogEvent) -> str | None:
        if (self.since and event.time < self.since) or (self.until and event.time >= self.until):
            return "outside_window"
        if self.clients and event.client_ip not in self.clients:
            return "other_ip"
        if self.allowlist:
            addr = ip_address(event.client_ip)
            group = self._ranges[addr.version]
            pos = bisect_right(group, (int(addr), 1 << 128)) - 1
            if pos >= 0 and int(addr) <= group[pos][1]:
                return "allowlisted"
        return None

    def summary(self):
        return dict(
            ip_count=len(self.clients),
            allowlist_count=len(self.allowlist),
            since=self.since.isoformat() if self.since else None,
            until=self.until.isoformat() if self.until else None,
        )
