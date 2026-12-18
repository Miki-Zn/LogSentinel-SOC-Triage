"""Compare saved reports without retaining raw evidence or loading entire arrays."""

import json
import re
from datetime import UTC, datetime

from .engine import alerts
from .models import normalize_ip
from .parsers.exports import DECODER
from .selection import LEVELS

MAX_ITEM = 4 * 1024 * 1024


class SummaryReader:
    """Read the three v1 sections in any order. Bound individual JSON values."""

    def __init__(self, stream):
        self.stream = stream
        self.buf = ""
        self.pos = 0

    def more(self):
        chunk = self.stream.read(65536)
        self.buf = self.buf[self.pos :] + chunk
        self.pos = 0
        return bool(chunk)

    def peek(self):
        while True:
            while self.pos < len(self.buf) and self.buf[self.pos] in "\r\n \t":
                self.pos += 1
            if self.pos < len(self.buf):
                return self.buf[self.pos]
            if not self.more():
                return ""

    def expect(self, token):
        if self.peek() != token:
            raise ValueError("Malformed summary")
        self.pos += 1

    def value(self, token):
        if self.peek() != token:
            raise ValueError("Unexpected value in summary")
        while True:
            try:
                value, end = DECODER.raw_decode(self.buf, self.pos)
            except json.JSONDecodeError:
                if len(self.buf) - self.pos > MAX_ITEM or not self.more():
                    raise ValueError("Incomplete or oversized summary value") from None
            else:
                if end - self.pos > MAX_ITEM:
                    raise ValueError("Oversized summary value")
                self.pos = end
                return value

    def rows(self):
        required = {"metadata", "alerts", "suspicious_ips"}
        self.expect("{")
        for i in range(3):
            if i:
                self.expect(",")
            name = self.value('"')
            if name not in required:
                raise ValueError("Invalid report sections")
            required.remove(name)
            self.expect(":")
            if name == "metadata":
                yield name, self.value("{")
                continue
            self.expect("[")
            if self.peek() != "]":
                while True:
                    yield name, self.value("{")
                    if self.peek() != ",":
                        break
                    self.expect(",")
            self.expect("]")
        self.expect("}")
        if self.peek():
            raise ValueError("Trailing report content")


def address(value):
    if not isinstance(value, str):
        raise ValueError("Invalid IP in report")
    return normalize_ip(value)


def add_alert(db, side, row):
    ip = address(row.get("ip"))
    rule = row.get("rule")
    stamp = row.get("time")
    level = row.get("severity")
    if (
        not isinstance(rule, str)
        or not re.fullmatch(r"[A-Z]{2,12}-[0-9]{2,4}", rule)
        or not isinstance(level, str)
        or level not in LEVELS
        or not isinstance(stamp, str)
    ):
        raise ValueError("Invalid finding")
    instant = datetime.fromisoformat(stamp)
    if instant.tzinfo is None:
        raise ValueError("Finding without zone")
    if level == "CRITICAL":
        db.execute(
            """INSERT INTO critical VALUES(?,?,?,?,1)
            ON CONFLICT(side,rule,ip,stamp) DO UPDATE SET hits=hits+1""",
            (side, rule, ip, instant.astimezone(UTC).isoformat()),
        )
    return level


def load_summary(db, side, path):
    meta = {}
    counts = dict.fromkeys(LEVELS, 0)
    count = 0
    with path.open(encoding="utf-8-sig") as src:
        for name, row in SummaryReader(src).rows():
            if name == "metadata":
                meta = row
            elif name == "alerts":
                counts[add_alert(db, side, row)] += 1
                context = row.get("context", {})
                if not isinstance(context, dict):
                    raise ValueError("Invalid finding context")
                clients = context.get("clients", [row["ip"]])
                if not isinstance(clients, list):
                    raise ValueError("Invalid client list")
                linked = {address(client) for client in clients}
                if address(row["ip"]) not in linked:
                    raise ValueError("Missing client for finding")
                db.executemany(
                    "INSERT OR IGNORE INTO expected VALUES(?,?)", [(side, ip) for ip in linked]
                )
            else:
                db.execute("INSERT INTO flagged VALUES(?,?)", (side, address(row.get("ip"))))
                count += 1
    if (
        db.execute("SELECT COUNT(*) FROM expected WHERE side=?", (side,)).fetchone()[0] != count
        or db.execute(
            "SELECT ip FROM flagged WHERE side=? EXCEPT SELECT ip FROM expected WHERE side=? LIMIT 1",
            (side, side),
        ).fetchone()
        or meta.get("severity") != counts
        or meta.get("suspicious_ips") != count
        or type(meta["suspicious_ips"]) is not int
        or any(type(v) is not int for v in meta["severity"].values())
    ):
        raise ValueError("Inconsistent report totals")


def compare(db, previous, current=None):
    db.executescript("""
    CREATE TABLE expected(side INTEGER,ip TEXT,PRIMARY KEY(side,ip)) WITHOUT ROWID;
    CREATE TABLE flagged(side INTEGER,ip TEXT,PRIMARY KEY(side,ip)) WITHOUT ROWID;
    CREATE TABLE critical(side INTEGER,rule TEXT,ip TEXT,stamp TEXT,hits INTEGER,
        PRIMARY KEY(side,rule,ip,stamp)) WITHOUT ROWID;
    CREATE VIEW new_addresses AS SELECT ip FROM flagged WHERE side=1
        EXCEPT SELECT ip FROM flagged WHERE side=0;
    CREATE VIEW new_findings AS
        SELECT n.rule,n.ip,n.stamp,n.hits-coalesce(p.hits,0) AS occurrences
        FROM critical n LEFT JOIN critical p
        ON p.side=0 AND p.rule=n.rule AND p.ip=n.ip AND p.stamp=n.stamp
        WHERE n.side=1 AND n.hits>coalesce(p.hits,0);
    """)
    load_summary(db, 0, previous)
    if current is None:
        db.execute("INSERT INTO flagged SELECT 1,ip FROM suspects")
        for alert in alerts(db):
            add_alert(db, 1, alert)
    else:
        load_summary(db, 1, current)
    ips = db.execute("SELECT count(*) FROM new_addresses").fetchone()[0]
    critical = db.execute("SELECT coalesce(sum(occurrences),0) FROM new_findings").fetchone()[0]
    return dict(new_suspicious_ips=ips, new_critical=critical)


def addresses(db):
    for (ip,) in db.execute("SELECT ip FROM new_addresses ORDER BY ip"):
        yield ip


def findings(db):
    for rule, ip, stamp, occurrences in db.execute(
        "SELECT * FROM new_findings ORDER BY stamp,ip,rule"
    ):
        yield dict(rule=rule, ip=ip, time=stamp, severity="CRITICAL", occurrences=occurrences)


def write(out, db, report):
    out.write('{\n  "counts": ')
    json.dump(report.comparison, out)
    for name, rows in [("new_suspicious_ips", addresses(db)), ("new_critical", findings(db))]:
        out.write(f',\n  "{name}": [')
        for index, row in enumerate(rows):
            out.write(",\n    " if index else "\n    ")
            json.dump(row, out)
        out.write("\n  ]")
    out.write("\n}\n")
