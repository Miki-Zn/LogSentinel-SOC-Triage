"""Stream input into a temporary on-disk index and correlate one client at a time."""

import json
from dataclasses import asdict
from datetime import datetime
from itertools import groupby

from .enrichment.service import local_scope
from .models import LogEvent
from .parsers import web_access
from .parsers.linux_auth import AuthParser
from .rules.ssh_rules import SSHRules
from .rules.web_rules import WebRules

DEFAULTS = dict(
    ssh_failures=10, ssh_users=5, ssh_window=300, success_window=900, web_errors=10, web_window=60
)
MAX_LINE = 65536


def initialize(db):
    db.executescript("""
    PRAGMA temp_store=FILE;
    PRAGMA cache_size=-4096;
    CREATE TABLE events(ip TEXT,stamp TEXT,seq INTEGER PRIMARY KEY,body TEXT);
    CREATE TABLE alerts(stamp TEXT,seq INTEGER PRIMARY KEY,body TEXT);
    CREATE TABLE suspects(ip TEXT PRIMARY KEY,events INTEGER,hits INTEGER,rules TEXT,reputation TEXT DEFAULT '{}');
    """)


def lines(stream):
    while chunk := stream.readline(MAX_LINE + 1):
        if len(chunk) > MAX_LINE:
            while chunk and not chunk.endswith(b"\n"):
                chunk = stream.readline(MAX_LINE + 1)
            yield None
        else:
            yield chunk


def ingest(db, report, kind, path):
    source = f"{kind}-{len(report.sources) + 1}"
    stats = dict(id=source, parsed=0, unparsed=0, excluded=0)
    report.sources.append(stats)
    parse = AuthParser(report.syslog_year).parse if kind == "auth" else web_access.parse
    with path.open("rb") as stream:
        for i, chunk in enumerate(lines(stream), 1):
            try:
                if not chunk or b"\x00" in chunk:
                    raise ValueError("Invalid line")
                line = chunk.decode("utf-8-sig").rstrip("\r\n")
                event = parse(line)
                if event is None:
                    raise ValueError("Unsupported line")
            except (ValueError, OverflowError):
                stats["unparsed"] += 1
                continue
            stats["parsed"] += 1
            stamp = event.time.isoformat(timespec="microseconds")
            report.first = min(report.first or stamp, stamp)
            report.last = max(report.last or stamp, stamp)
            if not local_scope(event.client_ip):
                stats["excluded"] += 1
                continue
            event.source = source
            event.line = i
            event.evidence = (
                line
                if report.evidence_mode == "raw"
                else f"{event.kind} from {event.client_ip}"
                + (f" [{event.status}]" if event.status else "")
            )
            body = [
                event.kind,
                event.user,
                event.method,
                event.uri,
                event.status,
                event.agent,
                source,
                i,
                event.evidence,
            ]
            db.execute(
                "INSERT INTO events(ip,stamp,body) VALUES(?,?,?)",
                (event.client_ip, stamp, json.dumps(body)),
            )
    report.parsed_lines += stats["parsed"]
    report.unparsed_lines += stats["unparsed"]
    report.excluded_lines += stats["excluded"]
    db.commit()


def correlate(db, report):
    db.execute("CREATE INDEX timeline ON events(ip,stamp,seq)")

    rows = db.execute("SELECT ip,stamp,body FROM events ORDER BY ip,stamp,seq")
    for ip, events in groupby(rows, lambda row: row[0]):
        ssh = SSHRules(report.thresholds)
        web = WebRules(report.thresholds)
        hits = 0
        rules = set()
        count = 0
        for _, stamp, body in events:
            count += 1
            kind, user, method, uri, status, agent, source, i, evidence = json.loads(body)
            event = LogEvent(
                datetime.fromisoformat(stamp),
                ip,
                kind,
                user=user,
                method=method,
                uri=uri,
                status=status,
                agent=agent,
                source=source,
                line=i,
                evidence=evidence,
            )
            detector = web if kind == "HTTP" else ssh
            for alert in detector.check(event):
                report.severity[alert.severity] += 1
                report.rules[alert.rule] += 1
                hits += 1
                rules.add(alert.rule)
                db.execute(
                    "INSERT INTO alerts(stamp,body) VALUES(?,?)", (stamp, json.dumps(asdict(alert)))
                )
        if hits:
            db.execute(
                "INSERT INTO suspects(ip,events,hits,rules) VALUES(?,?,?,?)",
                (ip, count, hits, json.dumps(sorted(rules))),
            )
            report.suspicious_ips += 1
    db.commit()


def suspects(db, limit=-1):
    for ip, events, hits, rules, rep in db.execute(
        "SELECT * FROM suspects ORDER BY events DESC,ip LIMIT ?", (limit,)
    ):
        yield dict(
            ip=ip, events=events, alerts=hits, rules=json.loads(rules), reputation=json.loads(rep)
        )


def alerts(db):
    for (body,) in db.execute("SELECT body FROM alerts ORDER BY stamp,seq"):
        yield json.loads(body)
