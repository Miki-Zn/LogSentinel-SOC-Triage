import gzip
import json

import pytest

from logsentinel import cli, generate
from logsentinel.selection import Selection, exclusions


@pytest.fixture
def logs(tmp_path):
    generate.main(["--output-dir", str(tmp_path), "--rows", "15"])
    return tmp_path


def run(folder, *options, auth=True, web=True):
    argv = ["--output-dir", str(folder / "review")]
    if auth:
        argv.extend(["--auth-log", str(folder / "auth.ndjson")])
    if web:
        argv.extend(["--web-log", str(folder / "web.ndjson")])
    assert cli.main([*argv, *options]) == 0
    return json.loads((folder / "review/triage_summary.json").read_text("utf-8"))


def markdown(folder):
    return (folder / "review/incident_report.md").read_text("utf-8")


@pytest.mark.parametrize(
    ("level", "n", "hidden"), [("MEDIUM", 6, 0), ("high", 4, 2), ("CRITICAL", 1, 5)]
)
def test_threshold_does_not_remove_correlations(logs, level, n, hidden):
    data = run(logs, "--min-severity", level)
    m = data["metadata"]
    assert m["min_severity"] == level.upper()
    assert len(data["alerts"]) == sum(m["severity"].values()) == sum(m["rules"].values()) == n
    assert m["skipped_by_severity"] == hidden
    assert m["rules"]["SSH-02"] == m["severity"]["CRITICAL"] == 1
    assert data["suspicious_ips"][0]["alerts"] == n
    assert data["suspicious_ips"][0]["events"] == 23
    if n == 4:
        assert m["rules"]["CORR-01"] == 2 and not m["rules"]["WEB-01"]
    if n == 1:
        assert "### MEDIUM · WEB-01" not in markdown(logs) and not m["signals"]


def test_window_boundaries_and_offset(logs):
    data = run(
        logs,
        "--since",
        "2026-01-01T01:00:15",
        "--default-tz",
        "+01:00",
        "--until",
        "2026-01-01T00:00:26Z",
    )
    m = data["metadata"]
    assert m["parsed_lines"] == 27 and m["excluded_lines"] == 16
    assert m["sources"][0]["outside_window"] == 1
    assert m["first"].endswith("15.000000+00:00") and m["last"].endswith("25.000000+00:00")
    assert not m["rules"]["SSH-02"] and m["rules"]["SSH-01"] == 1


def test_date_only_and_normalized_ip(logs):
    data = run(
        logs,
        "--ip",
        "::ffff:203.0.113.8",
        "--ip",
        "203.0.113.8",
        "--ip",
        "192.0.2.12",
        "--since",
        "2026-01-01",
        "--until",
        "2026-01-02",
    )
    m = data["metadata"]
    assert m["filters"]["ip_count"] == 2
    assert m["sources"][1]["other_ip"] == 3 and m["excluded_lines"] == 3
    assert len(data["alerts"]) == 6


def test_allowlist_precedes_detection(logs):
    path = logs / "known.txt"
    path.write_text("# test networks\n203.0.113.0/25 # known\n\n192.0.2.12\n", encoding="utf-8-sig")
    data = run(
        logs, "--ip", generate.DEMO_IP, "--allowlist", "@" + str(path), "--allowlist", "203.0.113.8"
    )
    m = data["metadata"]
    assert not data["alerts"] and not data["suspicious_ips"]
    assert m["first"] is None and m["last"] is None
    assert m["sources"][0]["allowlisted"] == 12 and m["sources"][1]["allowlisted"] == 11
    assert m["excluded_lines"] == 27 and m["filters"]["allowlist_count"] == 3
    assert str(path) not in json.dumps(m) and generate.DEMO_IP not in markdown(logs)


def test_allowlisted_contributors_cannot_trigger_shared_account(logs):
    path = logs / "auth.ndjson"
    rows = [json.loads(line) for line in path.read_text().splitlines()[:6]]
    rows[0]["src_ip"] = "198.51.100.1"
    path.write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
    data = run(logs, "--allowlist", "198.51.100.1", web=False)
    assert not data["alerts"]
    assert data["metadata"]["excluded_lines"] == 1


def test_trusted_client_filtered_after_forwarding(logs):
    path = logs / "web.ndjson"
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    for row in rows:
        row["xff"] = row["remote_addr"]
        row["remote_addr"] = "192.0.2.250"
    path.write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
    data = run(logs, "--trusted-proxy", "192.0.2.250", "--ip", generate.DEMO_IP, auth=False)
    assert data["alerts"][0]["ip"] == generate.DEMO_IP
    assert data["metadata"]["sources"][0]["forwarded"] == 15


@pytest.mark.parametrize(
    ("ip", "excluded"),
    [
        ("2001:db8::1", True),
        ("2001:db8:0:1::", False),
        ("192.0.2.127", True),
        ("192.0.2.128", True),
        ("192.0.2.129", False),
        ("203.0.113.8", True),
        ("::1", False),
    ],
)
def test_disjoint_and_nested_networks(ip, excluded):
    from logsentinel.models import LogEvent

    rules = exclusions(
        ["2001:db8::/64", "192.0.2.0/25", "192.0.2.64/26", "192.0.2.128", "::ffff:203.0.113.8"]
    )
    selected = Selection(allowlist=rules)
    assert (selected.rejected(LogEvent(generate.START, ip, "HTTP")) == "allowlisted") == excluded


@pytest.mark.parametrize(
    "opts",
    [
        ["--ip", "not-an-ip"],
        ["--ip", "203.0.113.0/24"],
        ["--allowlist", "192.0.2.1/24"],
        ["--min-severity", "LOW"],
        ["--context", "-1"],
        ["--context", "51"],
        ["--since", "2026-02-29"],
        ["--until", "2026-01-01T01:00+01:60"],
        ["--since", "2026-01-02", "--until", "2026-01-02"],
        ["--since", "later"],
        ["--export", "xml"],
    ],
)
def test_bad_flags_create_no_reports(logs, opts):
    with pytest.raises(SystemExit) as exc:
        run(logs, *opts)
    assert exc.value.code == 2 and not (logs / "review").exists()


def test_bad_allowlist_stops_run(logs):
    path = logs / "known.txt"
    path.write_text("192.0.2.1\nbad address\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        run(logs, "--allowlist", str(path))
    assert not (logs / "review").exists()


def test_summarized_context_same_file_and_physical_order(logs):
    run(logs, "--context-lines", "1", "--min-severity", "CRITICAL")
    md = markdown(logs)
    assert "demo-account" not in md and "/demo/" not in md and "HTTP" not in md
    assert "> line 11 | " in md and "  line 10 | " in md and "> line 12 | " in md
    assert "line 9 |" not in md and "line 13 |" not in md
    assert md.index("line 10 |") < md.index("> line 11 |") < md.index("line 12 |")


def test_gzip_raw_context_respects_exclusions(tmp_path):
    path = tmp_path / "web.ndjson"
    generate.write_web(path, 12)
    text = path.read_text().replace("/demo/11", "/excluded-sentinel")
    target = tmp_path / "export.ndjson.gz"
    target.write_bytes(gzip.compress((text + "unparsed-sentinel\n").encode()))
    folder = tmp_path / "review"
    assert (
        cli.main(
            [
                "--web-log",
                str(target),
                "--context",
                "2",
                "--raw-evidence",
                "--ip",
                generate.DEMO_IP,
                "--output-dir",
                str(folder),
            ]
        )
        == 0
    )
    md = markdown(tmp_path)
    assert "/demo/10" in md and "sentinel" not in md
    assert "line 12 | [excluded record]" in md and "line 13 | [unparsed record]" in md


def test_context_keeps_leading_blank_lines(tmp_path):
    path = tmp_path / "web.ndjson"
    generate.write_web(path, 11)
    path.write_text("\n\n" + path.read_text(), encoding="utf-8")
    run(tmp_path, "--context", "1", auth=False)
    md = markdown(tmp_path)
    assert "line 2 | [blank line]" in md and "> line 3 | " in md
    assert "line 1 | [blank line]" not in md


def test_array_context_uses_item_numbers(tmp_path):
    path = tmp_path / "web.ndjson"
    generate.write_web(path, 13)
    target = tmp_path / "web.json"
    target.write_text("[" + ",".join(path.read_text().splitlines()) + "]", encoding="utf-8")
    assert (
        cli.main(
            ["--web-log", str(target), "--context", "1", "--output-dir", str(tmp_path / "review")]
        )
        == 0
    )
    md = markdown(tmp_path)
    assert "> line 1 · item 11 |" in md and "line 1 · item 12 |" in md
    assert "item 13 |" not in md
