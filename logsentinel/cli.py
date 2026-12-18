import argparse
import re
import shutil
import sqlite3
import sys
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from . import __version__, comparison
from .engine import DEFAULTS, correlate, ingest, initialize
from .enrichment.service import enrich
from .models import TriageReport
from .parsers.timestamps import zone
from .parsers.web_access import proxy_network
from .reporters import exchange, json_report, markdown_report
from .selection import LEVELS, Selection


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


def publish(out, tmp, writers, db, report):
    targets = [out / name for name in writers]
    for name, write in writers.items():
        with (tmp / name).open("x", encoding="utf-8", newline="\n") as stream:
            write(stream, db, report)
    created = []
    try:
        for target in targets:
            with (tmp / target.name).open("rb") as src, target.open("xb") as dst:
                created.append(target)
                shutil.copyfileobj(src, dst)
    except OSError:
        for target in created:
            target.unlink(missing_ok=True)
        raise


def diff_only(argv):
    p = argparse.ArgumentParser(
        prog="logsentinel diff", description="Compare two saved triage summaries offline."
    )
    p.add_argument("previous", type=Path)
    p.add_argument("current", type=Path)
    p.add_argument("--output-dir", type=Path, default=Path("reports"))
    a = p.parse_args(argv)
    try:
        if not a.previous.is_file() or not a.current.is_file():
            p.error("Supply two saved triage summaries.")
        out = a.output_dir
        out.mkdir(parents=True, exist_ok=True)
        with (
            TemporaryDirectory(dir=out) as tmp,
            closing(sqlite3.connect(Path(tmp) / "diff.db")) as db,
        ):
            report = TriageReport(datetime.now(UTC).isoformat(), {}, "summary")
            stats = comparison.compare(db, a.previous, a.current)
            report.comparison = stats
            publish(out, Path(tmp), {"triage_diff.json": comparison.write}, db, report)
        print(
            f"New suspicious IPs {stats['new_suspicious_ips']} | New CRITICAL {stats['new_critical']} | Saved triage_diff.json"
        )
        return 0
    except (OSError, ValueError, sqlite3.Error, OverflowError, RecursionError):
        print(
            "Comparison failed. Check summary format, totals and output location. Existing files are protected.",
            file=sys.stderr,
        )
        return 2


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["diff"]:
        return diff_only(args[1:])
    p = argparse.ArgumentParser(
        prog="logsentinel",
        description="Review exported logs locally. No network access by default.",
        epilog="Compare saved reports with logsentinel diff PREVIOUS CURRENT --output-dir NEW_DIR.",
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
        help="Include original matches and selected neighboring records. Use only approved inputs.",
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
    p.add_argument(
        "--min-severity",
        type=str.upper,
        choices=tuple(LEVELS),
        default="MEDIUM",
        help="Only report findings at this severity or higher",
    )
    p.add_argument(
        "--ip",
        action="append",
        default=[],
        metavar="CLIENT",
        help="Include this exact client IP after trusted forwarding. Repeat for more clients.",
    )
    p.add_argument(
        "--allowlist",
        action="append",
        default=[],
        metavar="IP_OR_CIDR_OR_FILE",
        help="Exclude an IP, network or UTF-8 file of addresses before correlation. Repeatable.",
    )
    p.add_argument(
        "--since", metavar="ISO", help="Include events from this instant or date (inclusive)"
    )
    p.add_argument("--until", metavar="ISO", help="Stop before this instant or date (exclusive)")
    p.add_argument(
        "--context",
        "--context-lines",
        dest="context",
        type=int,
        default=0,
        metavar="N",
        help="Show up to N neighboring records on each side in Markdown (0-50). Summaries by default.",
    )
    p.add_argument(
        "--diff", type=Path, metavar="PREVIOUS", help="Compare with a saved triage_summary.json"
    )
    p.add_argument(
        "--export",
        action="extend",
        nargs="+",
        default=[],
        choices=tuple(exchange.WRITERS),
        help="Additional local finding formats. Repeatable.",
    )
    # argparse otherwise treats negative offsets with a colon as option names.
    for i in range(len(args) - 1):
        if args[i] == "--default-tz" and re.fullmatch(r"-[0-9]{2}:[0-9]{2}", str(args[i + 1])):
            args[i + 1] = str(args[i + 1]).replace(":", "")
    a = p.parse_args(args)
    try:
        tz = zone(a.default_tz)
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
    if not 0 <= a.context <= 50:
        p.error("--context must be between 0 and 50.")
    try:
        selection = Selection.from_args(a, tz)
    except (ValueError, OverflowError, OSError):
        p.error("Check --ip, --allowlist and ISO --since/--until. The start must precede the end.")
    sources = [("auth", f) for f in a.auth_log] + [("web", f) for f in a.web_log]
    if not sources or a.max_enrich < 0 or not 1 <= a.year <= 9999:
        p.error("Supply at least one log, a valid year and a nonnegative enrichment limit.")
    out = a.output_dir
    writers = {
        "incident_report.md": markdown_report.write,
        "triage_summary.json": json_report.write,
    }
    for fmt in a.export:
        writers["findings." + fmt] = exchange.WRITERS[fmt]
    if a.diff:
        writers["triage_diff.json"] = comparison.write
    targets = [out / name for name in writers]
    try:
        expanded: list[tuple[str, Path]] = []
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
        if a.diff:
            if not a.diff.is_file() or a.diff.resolve() in files:
                p.error("Use a separate, readable previous summary.")
            files.append(a.diff.resolve())
        if a.config:
            files.append(a.config.resolve())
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
            filters=selection.summary(),
            min_severity=a.min_severity,
            context_lines=a.context,
        )
        out.mkdir(parents=True, exist_ok=True)
        with (
            TemporaryDirectory(dir=out) as tmp,
            closing(sqlite3.connect(Path(tmp) / "run.db")) as db,
        ):
            initialize(db)
            for kind, path in sources:
                ingest(db, report, kind, path, proxies, selection)
            correlate(db, report)
            if a.diff:
                report.comparison = comparison.compare(db, a.diff)
            enrich(db, report, a.enrich, a.cache)
            publish(out, Path(tmp), writers, db, report)
        print(
            f"Parsed {report.parsed_lines} | Unparsed {report.unparsed_lines} | Alerts {sum(report.severity.values())} | Enrichment {report.enrichment}"
        )
        print("Saved " + ", ".join(writers))
        return 0
    except (OSError, ValueError, sqlite3.Error, OverflowError, RecursionError):
        print(
            "Analysis failed. Check files, gzip integrity, JSON arrays, previous summary, input size limit, YAML settings and output permissions.",
            file=sys.stderr,
        )
        return 2
