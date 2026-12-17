"""Parse OpenSSH records in traditional syslog and ISO-dated exports."""

import re
from datetime import UTC, datetime, timedelta

from ..models import LogEvent, normalize_ip

HEADER = re.compile(
    r"^(?P<stamp>[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+)\s+(?:\S+\s+)?sshd(?:-session)?(?:\[\d+\])?:\s+(?P<body>.*)"
)
LOGIN = re.compile(
    r"(Failed password|Accepted password|Accepted publickey|Invalid user)(?: for)? (?:invalid user )?(\S+) from (\S+)(?: port (\d+))?(?:\s|$)"
)
CLOSE = re.compile(r"(Connection closed) by authenticating user (\S+) (\S+) port (\d+)(?:\s|$)")
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def stamp(value: str, year: int):
    if value[0].isdigit():
        dt = datetime.fromisoformat(value)
        return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)
    month, day, clock = value.split()
    h, m, s = map(int, clock.split(":"))
    return datetime(year, MONTHS.index(month) + 1, int(day), h, m, s, tzinfo=UTC)


class AuthParser:
    def __init__(self, year):
        self.year = year
        self.last = None

    def parse(self, line: str) -> LogEvent | None:
        match = HEADER.match(line)
        if not match:
            return None
        body = match["body"]
        action = LOGIN.match(body) or CLOSE.match(body)
        if not action:
            return None
        kind, user, addr, port = action.groups()
        if (not port and kind != "Invalid user") or (port and not 0 < int(port) <= 65535):
            return None
        ip = normalize_ip(addr)
        raw = match["stamp"]
        dt = stamp(raw, self.year)
        if not raw[0].isdigit():
            if self.last and self.last - dt > timedelta(days=180):
                dt = dt.replace(year=self.year + 1)
                self.year += 1
            self.last = dt
        return LogEvent(dt, ip, kind, user, int(port) if port else None)
