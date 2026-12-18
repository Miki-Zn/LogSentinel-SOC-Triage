"""Per-file local calendar, explicit offsets and UTC normalization."""

import re
from datetime import UTC, datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
OFFSET = re.compile(r"([+-])([0-9]{2}):?([0-9]{2})")
SYSLOG = re.compile(r"([A-Z][a-z]{2})\s+(\d{1,2}) (\d\d):(\d\d):(\d\d)")
COMBINED = re.compile(r"(\d{1,2})/([A-Za-z]{3})/(\d{4}:\d\d:\d\d:\d\d [+-]\d{4})")


def zone(value):
    if value.upper() in {"UTC", "Z"}:
        return UTC
    if m := OFFSET.fullmatch(value):
        hours, minutes = int(m[2]), int(m[3])
        if hours > 23 or minutes > 59:
            raise ValueError("Invalid time zone offset")
        return timezone(timedelta(minutes=(hours * 60 + minutes) * (-1 if m[1] == "-" else 1)))
    if not re.fullmatch(r"[a-zA-Z0-9_+-]+(?:/[a-zA-Z0-9_+-]+)+", value):
        raise ValueError("Invalid zone")
    try:
        return ZoneInfo(value)
    except ZoneInfoNotFoundError:
        raise ValueError("Unavailable time zone") from None


def to_utc(local, tz):
    if local.tzinfo is not None:
        return local.astimezone(UTC)
    first = local.replace(tzinfo=tz)
    if first.utcoffset() != first.replace(fold=1).utcoffset():
        # Both repeated and nonexistent wall times need an explicit numeric offset.
        raise ValueError("Ambiguous or missing local time")
    return first.astimezone(UTC)


def combined(value):
    m = COMBINED.fullmatch(value)
    if not m:
        raise ValueError("Invalid Combined timestamp")
    stamp = datetime.strptime(f"{m[1]}/{MONTHS.index(m[2]) + 1:02d}/{m[3]}", "%d/%m/%Y:%H:%M:%S %z")
    return stamp.astimezone(UTC)


class Clock:
    def __init__(self, year, tz=UTC):
        self.year = year
        self.tz = zone(tz) if isinstance(tz, str) else tz
        self.last = None

    def parse(self, value):
        if type(value) in (int, float):
            # Unix seconds or milliseconds. Use calendar arithmetic on every OS.
            seconds = value / 1000 if abs(value) >= 100_000_000_000 else value
            return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(seconds=seconds)
        if not isinstance(value, str):
            raise ValueError("Missing timestamp")
        if m := SYSLOG.fullmatch(value):
            parts = (MONTHS.index(m[1]) + 1, int(m[2]), int(m[3]), int(m[4]), int(m[5]))
            # Compare wall dates before conversion, including a leap day after year end.
            probe = datetime(2000, *parts)
            rollover = self.last is not None and self.last - probe > timedelta(days=180)
            year = self.year + int(rollover)
            result = to_utc(datetime(year, *parts), self.tz)
            self.last, self.year = probe, year
            return result
        if COMBINED.fullmatch(value):
            return combined(value)
        if not re.match(r"^\d{4}-\d\d-\d\d[T ]\d\d:\d\d", value):
            raise ValueError("Invalid timestamp")
        return to_utc(datetime.fromisoformat(value), self.tz)
