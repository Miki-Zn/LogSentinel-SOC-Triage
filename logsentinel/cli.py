import argparse
import shutil
import sqlite3
import sys
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from . import __version__
from .engine import DEFAULTS, correlate, ingest, initialize
from .enrichment.service import enrich
from .models import TriageReport
from .reporters import json_report, markdown_report


def settings(path):
    if not path:
        return DEFAULTS.copy()
    import yaml

    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError:
        raise ValueError("Invalid settings") from None
    if (
        not isinstance(data, dict)
        or set(data) - DEFAULTS.keys()
        or any(type(v) is not int or not 1 <= v <= 10000 for v in data.values())
    ):
        raise ValueError("Invalid thresholds")
    return DEFAULTS | data


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="logsentinel",
        description="Review exported logs locally. No network access by default.",
    )
    p.add_argument("--version", action="version", version=__version__)
    for name in ("auth", "web"):
        p.add_argument(
            "--" + name + "-log",
            type=Path,
            action="extend",
            nargs="+",
            default=[],
            help=f"One or more {name} exports",
        )
    p.add_argument(
        "--year",
        type=int,
        default=datetime.now(UTC).year,
        help="Initial year for each yearless syslog file",
    )
    p.add_argument(
        "--output-dir",
        type=Path,
        default=Path("reports"),
        help="Directory without existing report files",
    )
    p.add_argument("--config", type=Path, help="YAML threshold overrides")
    p.add_argument(
        "--raw-evidence",
        action="store_true",
        help="Include original lines in local reports. Use only approved inputs.",
    )
    p.add_argument(
        "--enrich",
        action="store_true",
        help="Allow external reputation checks for eligible IPs with configured keys",
    )
    p.add_argument("--max-enrich", type=int, default=20, help="Maximum unique addresses per run")
    p.add_argument(
        "--cache", type=Path, default=Path(".cache/reputation.db"), help="Local reputation database"
    )
    a = p.parse_args(argv)
    sources = [("auth", f) for f in a.auth_log] + [("web", f) for f in a.web_log]
    if not sources or a.max_enrich < 0 or not 1 <= a.year <= 9999:
        p.error("Supply at least one log, a valid year and a nonnegative enrichment limit.")
    out = a.output_dir
    targets = (out / "incident_report.md", out / "triage_summary.json")
    try:
        files = [f.resolve() for _, f in sources]
        if len(set(files)) != len(files) or not all(f.is_file() for f in files):
            p.error("Select distinct, readable log files.")
        if any(f.exists() or f.is_symlink() for f in targets):
            p.error("Existing reports are protected. Choose a new output directory.")
        if a.enrich and (
            a.cache.resolve() in files + [t.resolve() for t in targets] or a.cache.is_symlink()
        ):
            p.error("Use a separate cache file.")
        report = TriageReport(
            datetime.now(UTC).isoformat(),
            settings(a.config),
            "raw" if a.raw_evidence else "summary",
            enrichment_limit=a.max_enrich,
            syslog_year=a.year,
        )
        out.mkdir(parents=True, exist_ok=True)
        with (
            TemporaryDirectory(dir=out) as tmp,
            closing(sqlite3.connect(Path(tmp) / "run.db")) as db,
        ):
            initialize(db)
            for kind, path in sources:
                ingest(db, report, kind, path)
            correlate(db, report)
            enrich(db, report, a.enrich, a.cache)
            for target, writer in zip(targets, (markdown_report, json_report), strict=True):
                with (Path(tmp) / target.name).open("x", encoding="utf-8", newline="\n") as stream:
                    writer.write(stream, db, report)

            created = []
            try:
                for target in targets:
                    with (Path(tmp) / target.name).open("rb") as src, target.open("xb") as dst:
                        created.append(target)
                        shutil.copyfileobj(src, dst)
            except OSError:
                for target in created:
                    target.unlink(missing_ok=True)
                raise
        print(
            f"Parsed {report.parsed_lines} | Unparsed {report.unparsed_lines} | Alerts {sum(report.severity.values())} | Enrichment {report.enrichment}"
        )
        print("Saved incident_report.md and triage_summary.json")
        return 0
    except (OSError, ValueError, sqlite3.Error):
        print(
            "Analysis failed. Check input files, YAML settings, output permissions and disk space.",
            file=sys.stderr,
        )
        return 2
