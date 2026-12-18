"""Minimal machine-readable outputs. Never export raw evidence or account names."""

import csv
import json

from .. import __version__
from ..engine import alerts

FIELDS = ("time", "severity", "rule", "ip", "signals", "clients", "references")


def project(row):
    refs = [{k: p[k] for k in ("source", "line", "record") if k in p} for p in row["evidence"]]
    return dict(
        time=row["time"],
        severity=row["severity"],
        rule=row["rule"],
        ip=row["ip"],
        signals=row["signals"],
        clients=row["context"].get("clients", [row["ip"]]),
        references=refs,
    )


def csv_rows(out, db, report):
    writer = csv.DictWriter(out, fieldnames=FIELDS, lineterminator="\n")
    writer.writeheader()
    for row in alerts(db):
        entry = project(row)
        writer.writerow(
            {
                k: json.dumps(v, separators=(",", ":")) if isinstance(v, list) else v
                for k, v in entry.items()
            }
        )


def jsonl(out, db, report):
    for row in alerts(db):
        out.write(json.dumps(project(row), separators=(",", ":")) + "\n")


def sarif(out, db, report):
    driver = dict(
        name="LogSentinel SOC Triage",
        version=__version__,
        rules=[dict(id=k) for k, n in report.rules.items() if n],
    )
    out.write('{"version":"2.1.0","runs":[{"tool":')
    json.dump({"driver": driver}, out)
    out.write(',"results":[')
    for i, alert in enumerate(alerts(db)):
        entry = project(alert)
        result = dict(
            ruleId=entry["rule"],
            level="warning" if entry["severity"] == "MEDIUM" else "error",
            message=dict(text=alert["description"]),
            properties=entry,
        )
        refs = entry["references"]
        if refs:
            # One primary location. The export has source aliases, never local filesystem paths.
            ref = refs[-1]
            result["locations"] = [
                dict(
                    physicalLocation=dict(
                        artifactLocation=dict(uri=ref["source"]), region=dict(startLine=ref["line"])
                    )
                )
            ]
        if i:
            out.write(",")
        json.dump(result, out)
    out.write("]}]}\n")


WRITERS = {"csv": csv_rows, "jsonl": jsonl, "sarif": sarif}
