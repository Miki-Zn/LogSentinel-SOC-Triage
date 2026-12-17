"""Parse OpenSSH records in traditional syslog and ISO-dated exports."""

import re
from datetime import UTC

from ..models import LogEvent, normalize_ip
from .timestamps import Clock

HEADER = re.compile(
    r"^(?P<stamp>[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+)\s+(?:\S+\s+)?sshd(?:-session)?(?:\[\d+\])?:\s+(?P<body>.*)"
)
LOGIN = re.compile(
    r"(Failed password|Failed publickey|Accepted password|Accepted publickey|Invalid user)(?: for)? (?:invalid user )?(\S+) from (\S+)(?: port (\d+))?(?:\s|$)"
)
CLOSE = re.compile(r"(Connection closed) by authenticating user (\S+) (\S+) port (\d+)(?:\s|$)")


def stamp(value, year, default_tz=UTC):
    return Clock(year, default_tz).parse(value)


class AuthParser:
    def __init__(self, year, default_tz=UTC):
        self.clock = Clock(year, default_tz)

    def parse(self, line: str) -> LogEvent | None:
        match = HEADER.match(line)
        if not match:
            return None
        return self.message(match["body"], match["stamp"])

    def message(self, body, when):
        action = LOGIN.match(body) or CLOSE.match(body)
        if not action:
            return None
        kind, user, addr, port = action.groups()
        if (not port and kind != "Invalid user") or (port and not 0 < int(port) <= 65535):
            return None
        ip = normalize_ip(addr)
        return LogEvent(self.clock.parse(when), ip, kind, user, int(port) if port else None)
