"""Measure an offline end-to-end web log analysis in a fresh interpreter."""

import argparse
import json
import math
import sys
import tempfile
import time
from contextlib import redirect_stdout
from pathlib import Path

from . import __version__, cli
from .generate import write_web


def peak_mib() -> float:
    if sys.platform == "win32":
        import psutil

        return psutil.Process().memory_info().peak_wset / (1024 * 1024)
    import resource

    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return rss / (1024 * 1024 if sys.platform == "darwin" else 1024)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--rows", type=int, default=100000)
    p.add_argument("--max-seconds", type=float, default=120.0)
    p.add_argument("--max-mib", type=float, default=192.0)
    p.add_argument("--json", type=Path, help="New file for the measured metrics")
    a = p.parse_args(argv)
    if not 11 <= a.rows <= 500000 or not all(
        math.isfinite(x) and x > 0 for x in (a.max_seconds, a.max_mib)
    ):
        p.error("Use 11 to 500000 rows and positive finite limits.")
    try:
        peak_mib()
    except ImportError:
        p.error("Install the dev extras for peak memory measurement on this platform.")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "web.ndjson"
        out = Path(tmp) / "results"
        write_web(path, a.rows)
        start = time.perf_counter()
        with redirect_stdout(sys.stderr):
            code = cli.main(["--web-log", str(path), "--output-dir", str(out)])
        elapsed = time.perf_counter() - start
        peak = peak_mib()
        if code:
            return code
        summary = json.loads((out / "triage_summary.json").read_text("utf-8"))
        meta = summary["metadata"]
        correct = (
            meta["parsed_lines"] == a.rows
            and meta["unparsed_lines"] == meta["excluded_lines"] == 0
            and meta["enrichment"] == "Disabled"
            and meta["signals"] == {"status_burst": 1}
            and len(summary["alerts"]) == 1
            and summary["alerts"][0]["rule"] == "WEB-01"
        )
        passed = correct and elapsed <= a.max_seconds and peak <= a.max_mib
        result = dict(
            version=__version__,
            platform=sys.platform,
            rows=a.rows,
            bytes=path.stat().st_size,
            elapsed_seconds=round(elapsed, 4),
            peak_rss_mib=round(peak, 3),
            max_seconds=a.max_seconds,
            max_mib=a.max_mib,
            result_verified=correct,
            passed=passed,
        )
    payload = json.dumps(result, indent=2)
    if a.json:
        try:
            with a.json.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(payload + "\n")
        except OSError:
            p.error("Choose a new, writable JSON file.")
    print(payload)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
