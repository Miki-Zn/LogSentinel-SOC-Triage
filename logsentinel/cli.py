import argparse
import re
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
from .parsers.timestamps import zone
from .parsers.web_access import proxy_network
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
    p.add_argument(
        "--default-tz",
        default="UTC",
        metavar="ZONE",
        help="Zone for timestamps without an offset, e.g. UTC, +01:00 or Europe/Berlin",
    )
    p.add_argument(
        "--trusted-proxy",
        action="append",
        default=[],
        metavar="IP_OR_CIDR",
        help="Trust an explicit proxy IP or range when reading X-Forwarded-For. Repeat for each hop.",
    )
    p.add_argument(
        "--quiet-static",
        action="store_true",
        help="Exclude ordinary static 403/404 responses from burst counts",
    )
    p.add_argument(
        "--max-input-mib",
        type=int,
        default=512,
        help="Maximum expanded size of one input file in MiB (default 512)",
    )
    args = list(sys.argv[1:] if argv is None else argv)
    # argparse otherwise treats negative offsets with a colon as option names.
    for i in range(len(args) - 1):
        if args[i] == "--default-tz" and re.fullmatch(r"-[0-9]{2}:[0-9]{2}", str(args[i + 1])):
            args[i + 1] = str(args[i + 1]).replace(":", "")
    a = p.parse_args(args)
    try:
        zone(a.default_tz)
    except ValueError:
        p.error(
            "Invalid or unavailable --default-tz. Use UTC, an offset, or an installed IANA zone."
        )
    try:
        proxies = tuple(dict.fromkeys(proxy_network(v) for v in a.trusted_proxy))
    except ValueError:
        p.error("Invalid --trusted-proxy. Specify individual proxies or explicit network ranges.")
    if not 1 <= a.max_input_mib <= 65536:
        p.error("--max-input-mib must be between 1 and 65536.")
    sources = [("auth", f) for f in a.auth_log] + [("web", f) for f in a.web_log]
    if not sources or a.max_enrich < 0 or not 1 <= a.year <= 9999:
        p.error("Supply at least one log, a valid year and a nonnegative enrichment limit.")
    out = a.output_dir
    targets = (out / "incident_report.md", out / "triage_summary.json")
    try:
        expanded = []
        for kind, pattern in sources:
            if "*" in pattern.name or "?" in pattern.name:
                if "**" in pattern.name:
                    p.error("Recursive patterns are not supported.")
                found = sorted(pattern.parent.glob(pattern.name))
                if not found:
                    p.error("Use a matching, nonrecursive filename pattern.")
                expanded.extend((kind, path) for path in found)
            else:
                expanded.append((kind, pattern))
        sources = expanded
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
            default_tz=a.default_tz,
            trusted_proxy_count=len(proxies),
            quiet_static=a.quiet_static,
            max_input_mib=a.max_input_mib,
        )
        out.mkdir(parents=True, exist_ok=True)
        with (
            TemporaryDirectory(dir=out) as tmp,
            closing(sqlite3.connect(Path(tmp) / "run.db")) as db,
        ):
            initialize(db)
            for kind, path in sources:
                ingest(db, report, kind, path, proxies)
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
    except (OSError, ValueError, sqlite3.Error, OverflowError, RecursionError):
        print(
            "Analysis failed. Check files, gzip integrity, JSON arrays, input size limit, YAML settings and output permissions.",
            file=sys.stderr,
        )
        return 2
