import csv
import json
import os
import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from logsentinel import benchmark, cli, generate
from logsentinel.engine import initialize
from logsentinel.enrichment import service
from logsentinel.enrichment.cache import Cache, check_owner, prepare
from logsentinel.models import TriageReport

ROOT = Path(__file__).resolve().parents[1]


def test_demo_is_deterministic_and_exclusive(tmp_path):
    for name in ("first", "other"):
        assert generate.main(["--output-dir", str(tmp_path / name)]) == 0
    for name, n in [("web.ndjson", 50), ("auth.ndjson", 12)]:
        data = (tmp_path / "first" / name).read_bytes()
        assert len(data.splitlines()) == n
        assert data == (tmp_path / "other" / name).read_bytes()
    with pytest.raises(SystemExit):
        generate.main(["--output-dir", str(tmp_path / "first")])
    assert (tmp_path / "first/auth.ndjson").read_bytes() == data


@pytest.mark.parametrize("rows", ["10", "500001"])
def test_demo_size_limits(tmp_path, rows):
    with pytest.raises(SystemExit):
        generate.main(["--rows", rows, "--output-dir", str(tmp_path)])
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("empty", [False, True])
def test_export_projections_and_privacy(tmp_path, empty):
    path = tmp_path / "auth.ndjson"
    generate.write_auth(path)
    argv = [
        "--auth-log",
        str(path),
        "--raw-evidence",
        "--context",
        "2",
        "--output-dir",
        str(tmp_path),
        "--export",
        "jsonl",
        "csv",
        "--export",
        "sarif",
    ]
    if empty:
        argv += ["--allowlist", generate.DEMO_IP]
    assert cli.main(argv) == 0
    summary = json.loads((tmp_path / "triage_summary.json").read_text("utf-8"))
    rows = summary["alerts"]
    assert len(rows) == (0 if empty else 3)
    if not empty:
        assert "demo-account" in json.dumps(rows)
    for fmt in ("csv", "jsonl", "sarif"):
        content = (tmp_path / f"findings.{fmt}").read_text("utf-8")
        assert "demo-account" not in content and "auth.ndjson" not in content
        assert "acct-" not in content and "failed_password" not in content
    with (tmp_path / "findings.csv").open(newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        assert "references" in reader.fieldnames
        table = list(reader)
    entries = [json.loads(line) for line in (tmp_path / "findings.jsonl").read_text().splitlines()]
    sarif = json.loads((tmp_path / "findings.sarif").read_text())
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == {r["rule"] for r in rows}
    for row, fields, entry, result in zip(rows, table, entries, run["results"], strict=True):
        assert entry["rule"] == row["rule"] == result["ruleId"] == fields["rule"]
        assert entry["severity"] == row["severity"] == fields["severity"]
        assert entry["references"] == json.loads(fields["references"])
        assert entry["clients"] == json.loads(fields["clients"]) == [generate.DEMO_IP]
        assert result["properties"] == entry
        loc = result["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "auth-1"
        assert loc["region"]["startLine"] == row["evidence"][-1]["line"]
        assert result["level"] == ("warning" if row["severity"] == "MEDIUM" else "error")


def test_report_collision_preserves_all_files(tmp_path):
    path = tmp_path / "auth.ndjson"
    generate.write_auth(path)
    csv_path = tmp_path / "findings.csv"
    csv_path.write_bytes(b"keep")
    with pytest.raises(SystemExit):
        cli.main(
            ["--auth-log", str(path), "--output-dir", str(tmp_path), "--export", "jsonl", "csv"]
        )
    assert csv_path.read_bytes() == b"keep" and set(tmp_path.iterdir()) == {csv_path, path}


@pytest.mark.parametrize(
    ("mode", "owner", "links", "directory"),
    [
        (stat.S_IFREG | 0o644, 42, 1, False),
        (stat.S_IFREG | 0o620, 42, 1, False),
        (stat.S_IFREG | 0o600, 50, 1, False),
        (stat.S_IFLNK | 0o600, 42, 1, False),
        (stat.S_IFREG | 0o600, 42, 2, False),
        (stat.S_IFDIR | 0o770, 42, 1, True),
        (stat.S_IFDIR | 0o700, 50, 1, True),
        (stat.S_IFREG | 0o600, 42, 1, True),
    ],
)
def test_unsafe_posix_metadata(mode, owner, links, directory):
    with pytest.raises(PermissionError):
        check_owner(
            SimpleNamespace(st_mode=mode, st_uid=owner, st_nlink=links), 42, directory=directory
        )


def test_private_cache_metadata():
    check_owner(SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=42, st_nlink=1), 42)
    check_owner(SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=42), 42, directory=True)


@pytest.mark.skipif(os.name != "posix", reason="Native POSIX permissions required")
def test_private_cache_native(tmp_path):
    path = tmp_path / "private/cache.db"
    with closing(Cache(path)) as cache:
        cache.put("synthetic", generate.DEMO_IP, {"value": 1})
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    with closing(Cache(path)) as cache:
        assert cache.get("synthetic", generate.DEMO_IP) == {"value": 1}
    path.chmod(0o644)
    with pytest.raises(PermissionError):
        prepare(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o644


@pytest.mark.skipif(os.name != "posix", reason="Native POSIX permissions required")
@pytest.mark.parametrize("case", ["directory", "link", "hardlink", "-shm", "-wal", "-journal"])
def test_refuse_unsafe_native_path(tmp_path, case):
    path = tmp_path / "data/cache.db"
    path.parent.mkdir(mode=0o700)
    if case == "directory":
        path.parent.chmod(0o777)
    elif case == "link":
        path.symlink_to(tmp_path / "missing")
    elif case == "hardlink":
        other = tmp_path / "other"
        other.touch(mode=0o600)
        os.link(other, path)
    else:
        side = path.with_name(path.name + case)
        side.touch()
        side.chmod(0o644)
    with pytest.raises(PermissionError):
        prepare(path)


def test_posix_creation_policy_without_native_chmod(monkeypatch):
    from unittest.mock import Mock

    from logsentinel.enrichment import cache

    system = SimpleNamespace(
        name="posix",
        geteuid=lambda: 42,
        O_CREAT=1,
        O_EXCL=2,
        O_RDWR=4,
        open=Mock(return_value=9),
        close=Mock(),
    )
    monkeypatch.setattr(cache, "os", system)
    path = Mock(name="db")
    path.name = "cache.db"
    path.is_symlink.return_value = False
    path.parent.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=42)
    companion = path.with_name.return_value
    companion.is_symlink.return_value = companion.exists.return_value = False
    prepare(path)
    system.open.assert_called_once_with(path, 7, 0o600)
    system.close.assert_called_once_with(9)
    path.parent.mkdir.assert_called_once_with(mode=0o700, parents=True, exist_ok=True)
    companion.exists.return_value = True
    companion.lstat.return_value = SimpleNamespace(
        st_mode=stat.S_IFREG | 0o644, st_uid=42, st_nlink=1
    )
    with pytest.raises(PermissionError):
        prepare(path)
    system.open.assert_called_once()


def test_cache_refusal_skips_provider(tmp_path, monkeypatch):
    def deny(*args):
        raise PermissionError("test")

    def lookup(*args):
        pytest.fail("No lookup on cache refusal")

    monkeypatch.setattr(service, "Cache", deny)
    monkeypatch.setattr(service, "external", lambda ip: True)
    monkeypatch.setattr(service.abuseipdb, "lookup", lookup)
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-only")
    with closing(sqlite3.connect(":memory:")) as db:
        initialize(db)
        db.execute("INSERT INTO suspects(ip,events) VALUES(?,1)", (generate.DEMO_IP,))
        report = TriageReport("test", {}, "summary")
        service.enrich(db, report, True, tmp_path / "cache.db")
        assert report.enrichment == report.providers["AbuseIPDB"] == "Unavailable"
    assert report.cache_issue == "permissions"


@pytest.mark.parametrize(("peak", "rc"), [(20, 0), (300, 1)])
def test_benchmark_gate(tmp_path, monkeypatch, peak, rc):
    monkeypatch.setattr(benchmark, "peak_mib", lambda: peak)
    path = tmp_path / "metrics.json"
    assert benchmark.main(["--rows", "120", "--json", str(path)]) == rc
    result = json.loads(path.read_text())
    assert result["result_verified"] and result["passed"] == (rc == 0)
    assert result["rows"] == 120 and result["elapsed_seconds"] > 0
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("args", [["--max-mib", "nan"], ["--max-seconds", "0"], ["--rows", "0"]])
def test_benchmark_bounds(args):
    with pytest.raises(SystemExit):
        benchmark.main(args)


def test_ci_runs_quality_and_large_file_checks():
    flow = yaml.load((ROOT / ".github/workflows/ci.yml").read_text("utf-8"), Loader=yaml.BaseLoader)
    assert flow["permissions"] == {"contents": "read"}
    commands = "\n".join(s.get("run", "") for s in flow["jobs"]["checks"]["steps"])
    for part in (
        "ruff check",
        "ruff format --check",
        "-m pytest",
        "-m mypy",
        "benchmark --rows 100000",
    ):
        assert part in commands
