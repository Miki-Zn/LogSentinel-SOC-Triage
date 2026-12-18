"""Temporary SQLite timelines for one offline investigation."""

import hashlib
import json
import os
from dataclasses import asdict
from datetime import datetime
from itertools import groupby
from typing import Any

from .enrichment.service import local_scope
from .models import LogEvent
from .parsers import structured, web_access
from .parsers.exports import object_record, open_export, records
from .parsers.linux_auth import AuthParser
from .rules.context import AccountFailures, CrossSource, LoginContext
from .rules.ssh_rules import SSHRules
from .rules.web_rules import WebRules
from .selection import LEVELS, Selection

DEFAULTS = dict(
    ssh_failures=10,
    ssh_users=5,
    ssh_window=300,
    success_window=900,
    web_errors=10,
    web_window=60,
    ssh_account_failures=5,
    baseline_logins=3,
    cross_window=900,
)


def initialize(db):
    salt = os.urandom(16)

    def account_id(user):
        return hashlib.blake2b(user.encode(), key=salt, digest_size=16).digest() if user else None

    db.create_function("account_id", 1, account_id)
    db.executescript("""
    PRAGMA temp_store=FILE;
    PRAGMA cache_size=-4096;
    CREATE TABLE events(ip TEXT, stamp TEXT, seq INTEGER PRIMARY KEY, account BLOB, kind TEXT, body TEXT);
    CREATE TABLE alerts(stamp TEXT,trigger_seq INTEGER,seq INTEGER PRIMARY KEY,body TEXT);
    CREATE TABLE neighbors(source TEXT, pos INTEGER, line INTEGER, note TEXT,
                          PRIMARY KEY(source,pos)) WITHOUT ROWID;
    CREATE TABLE affected(ip TEXT,rule TEXT);
    CREATE TABLE suspects(ip TEXT PRIMARY KEY,events INTEGER,hits INTEGER,rules TEXT,reputation TEXT DEFAULT '{}');
    """)


def ingest(db, report, kind, path, proxies=(), selection=None):
    if selection is None:
        selection = Selection()
    source = f"{kind}-{len(report.sources) + 1}"
    stats: dict[str, Any] = dict(
        id=source,
        outside_window=0,
        other_ip=0,
        allowlisted=0,
        out_of_scope=0,
        parsed=0,
        unparsed=0,
        excluded=0,
        structured=0,
        forwarded=0,
        ignored_xff=0,
    )
    report.sources.append(stats)

    def remember(line, index, text):
        if report.context_lines:
            db.execute("INSERT INTO neighbors VALUES(?,?,?,?)", (source, index or line, line, text))

    parser = AuthParser(report.syslog_year, report.default_tz)
    with open_export(path, report.max_input_mib * 1024 * 1024) as (stream, compressed):
        stats["gzip"] = compressed
        hint = (path.with_suffix("") if path.suffix.lower() == ".gz" else path).suffix.lower()
        first_record = True
        for line, index, raw, item in records(stream, hint):
            if first_record and report.context_lines and not index:
                # The format sniffer skips leading blank lines. Keep their physical positions.
                for blank in range(max(1, line - report.context_lines), line):
                    remember(blank, 0, "[blank line]")
            first_record = False
            try:
                if not raw or "\x00" in raw:
                    raise ValueError("Invalid line")
                is_json = bool(index) or raw.lstrip().startswith("{")
                if is_json:
                    row = object_record(raw, item)
                    event = (
                        structured.auth(row, parser)
                        if kind == "auth"
                        else structured.web(row, parser.clock, proxies)
                    )
                else:
                    event = parser.parse(raw) if kind == "auth" else web_access.parse(raw, proxies)
                if event is None:
                    raise ValueError("Unsupported record")
            except (ValueError, OverflowError, RecursionError):
                stats["unparsed"] += 1
                remember(line, index, "[unparsed record]")
                continue
            stats["parsed"] += 1
            stats["structured"] += int(is_json)
            stats["forwarded"] += int(event.forwarding == "used")
            stats["ignored_xff"] += int(event.forwarding == "ignored")
            reason = selection.rejected(event)
            if reason is None and not local_scope(event.client_ip):
                reason = "out_of_scope"
            if reason:
                stats["excluded"] += 1
                stats[reason] += 1
                remember(line, index, "[excluded record]")
                continue
            stamp = event.time.isoformat(timespec="microseconds")
            report.first = min(report.first or stamp, stamp)
            report.last = max(report.last or stamp, stamp)
            evidence = (
                raw
                if report.evidence_mode == "raw"
                else f"{event.kind} from {event.client_ip}"
                + (f" [{event.status}]" if event.status else "")
            )
            remember(
                line, index, evidence if report.evidence_mode == "raw" else f"{stamp} {evidence}"
            )
            body = [
                event.method,
                event.uri,
                event.status,
                event.agent,
                source,
                line,
                evidence,
                event.forwarding,
                index,
            ]
            db.execute(
                "INSERT INTO events(ip,stamp,account,kind,body) VALUES(?,?,account_id(?),?,?)",
                (event.client_ip, stamp, event.user, event.kind, json.dumps(body)),
            )
    report.parsed_lines += stats["parsed"]
    report.unparsed_lines += stats["unparsed"]
    report.excluded_lines += stats["excluded"]
    db.commit()


def restore(ip, stamp, account, kind, body):
    method, uri, status, agent, source, line, evidence, forwarding, index = json.loads(body)
    return LogEvent(
        datetime.fromisoformat(stamp),
        ip,
        kind,
        user=account.hex() if account else "",
        method=method,
        uri=uri,
        status=status,
        agent=agent,
        source=source,
        line=line,
        evidence=evidence,
        forwarding=forwarding,
        record=index,
        account_ref="acct-" + account.hex()[:16] if account else "",
    )


def save(db, report, alert, trigger_seq):
    if LEVELS[alert.severity] < LEVELS[report.min_severity]:
        report.skipped_by_severity += 1
        return
    report.severity[alert.severity] += 1
    report.rules[alert.rule] += 1
    for signal in alert.signals:
        report.signals[signal] = report.signals.get(signal, 0) + 1
    db.execute(
        "INSERT INTO alerts(stamp,trigger_seq,body) VALUES(?,?,?)",
        (
            datetime.fromisoformat(alert.time).isoformat(timespec="microseconds"),
            trigger_seq,
            json.dumps(asdict(alert)),
        ),
    )
    db.executemany(
        "INSERT INTO affected VALUES(?,?)",
        [(ip, alert.rule) for ip in alert.context.get("clients", [alert.ip])],
    )


def correlate(db, report):
    db.execute("CREATE INDEX timeline ON events(ip,stamp,seq)")
    db.execute("CREATE INDEX accounts ON events(account,stamp,seq) WHERE account IS NOT NULL")
    rows = db.execute("""SELECT ip,stamp,account,kind,body,seq FROM events WHERE account IS NOT NULL
                      ORDER BY account,stamp,seq""")
    for _, events in groupby(rows, lambda row: row[2]):
        detector = AccountFailures(report.thresholds)
        for row in events:
            for alert in detector.check(restore(*row[:5])):
                save(db, report, alert, row[5])

    # Count successful logins strictly before each timestamp, across all files.
    # A peer in the same second cannot manufacture prior history.
    rows = db.execute("""
        WITH prior AS (
            SELECT seq,
            count(*) OVER (PARTITION BY account ORDER BY stamp GROUPS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING),
            count(*) OVER (PARTITION BY account,ip ORDER BY stamp GROUPS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING),
            count(*) OVER (PARTITION BY account,substr(stamp,12,2) ORDER BY stamp GROUPS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING)
            FROM events WHERE kind LIKE 'Accepted %'
        )
        SELECT e.ip,e.stamp,e.account,e.kind,e.body,e.seq,p.* FROM events e
        LEFT JOIN prior p ON p.seq=e.seq ORDER BY e.ip,e.stamp,e.seq
    """)
    for _, events in groupby(rows, lambda row: row[0]):
        ssh = SSHRules(report.thresholds)
        login = LoginContext(report.thresholds)
        cross = CrossSource(report.thresholds)
        web = WebRules(report.thresholds, report.quiet_static)
        for row in events:
            event = restore(*row[:5])
            web_hits = []
            if event.kind == "HTTP":
                web_hits = list(web.check(event))
                for alert in web_hits:
                    save(db, report, alert, row[5])
            else:
                classic = list(ssh.check(event))
                for alert in classic:
                    save(db, report, alert, row[5])
                for alert in login.check(event, row[7:], bool(classic)):
                    save(db, report, alert, row[5])
            for alert in cross.check(event, web_hits):
                save(db, report, alert, row[5])
        report.static_suppressed += web.suppressed
    for ip, hits, rules in db.execute(
        "SELECT ip,count(*),group_concat(DISTINCT rule) FROM affected GROUP BY ip"
    ):
        db.execute(
            """INSERT INTO suspects(ip,events,hits,rules)
                      VALUES(?,(SELECT count(*) FROM events WHERE ip=?),?,?)""",
            (ip, ip, hits, json.dumps(sorted(rules.split(",")))),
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
    for (body,) in db.execute("SELECT body FROM alerts ORDER BY stamp,trigger_seq,seq"):
        yield json.loads(body)
