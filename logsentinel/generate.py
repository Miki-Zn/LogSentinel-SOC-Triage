"""Write deterministic demonstration exports using documentation-only addresses."""

import argparse
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

START = datetime(2026, 1, 1, tzinfo=UTC)
DEMO_IP = "203.0.113.8"


def timestamp(second: int) -> str:
    return (START + timedelta(seconds=second)).isoformat().replace("+00:00", "Z")


def write_web(path: Path, rows: int) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as out:
        for i in range(rows):
            event = dict(
                timestamp=timestamp(i),
                remote_addr=DEMO_IP if i < 11 else f"192.0.2.{1 + i % 200}",
                method="GET",
                uri=f"/demo/{i % 19}",
                status=404 if i < 11 else 200,
            )
            out.write(json.dumps(event, separators=(",", ":")) + "\n")


def write_auth(path: Path) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as out:
        for i in range(12):
            event = dict(
                timestamp=timestamp(15 + i),
                src_ip=DEMO_IP,
                username="demo-account",
                action="failed_password" if i < 11 else "accepted_publickey",
            )
            out.write(json.dumps(event, separators=(",", ":")) + "\n")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--rows", type=int, default=50, help="Web records (11-500000), plus 12 SSH records"
    )
    p.add_argument("--output-dir", type=Path, default=Path("demo-logs"))
    args = p.parse_args(argv)
    if not 11 <= args.rows <= 500000:
        p.error("Use 11 to 500000 web records.")
    web = args.output_dir / "web.ndjson"
    auth = args.output_dir / "auth.ndjson"
    try:
        args.output_dir.mkdir(parents=True, exist_ok=True)
        if any(f.exists() or f.is_symlink() for f in (web, auth)):
            p.error("Existing files are protected. Choose a new directory.")
        write_web(web, args.rows)
        write_auth(auth)
    except OSError:
        p.error("Could not write demonstration logs.")
    print(f"Generated {args.rows} synthetic web records and 12 synthetic SSH records.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
