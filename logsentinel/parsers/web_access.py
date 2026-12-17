"""Apache and Nginx combined log records."""

import re
from datetime import UTC, datetime

from ..models import LogEvent, normalize_ip
from .linux_auth import MONTHS

LINE = re.compile(
    r'^(\S+) \S+ \S+ \[(\d\d)/([A-Za-z]{3})/(\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\] "([A-Z-]+) (\S+) HTTP/[\d.]+" ([1-5]\d\d) (\d+|-) "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)"\s*$'
)


def parse(line: str) -> LogEvent | None:
    match = LINE.fullmatch(line)
    if not match:
        return None
    ip, day, month, rest, method, uri, code, size, agent = match.groups()
    stamp = datetime.strptime(f"{day}/{MONTHS.index(month) + 1:02d}/{rest}", "%d/%m/%Y:%H:%M:%S %z")
    return LogEvent(
        stamp.astimezone(UTC),
        normalize_ip(ip),
        "HTTP",
        method=method,
        uri=uri,
        status=int(code),
        size=None if size == "-" else int(size),
        agent=agent,
    )
