import json
from dataclasses import asdict

from ..engine import alerts, suspects


def write(out, db, report):
    out.write('{\n  "metadata": ')
    json.dump(asdict(report), out, indent=2)
    for key, rows in [("alerts", alerts(db)), ("suspicious_ips", suspects(db))]:
        out.write(f',\n  "{key}": [')
        for i, row in enumerate(rows):
            out.write(",\n    " if i else "\n    ")
            json.dump(row, out)
        out.write("\n  ]")
    out.write("\n}\n")
