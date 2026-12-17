"""Verify the shipped demo and selected privacy and time boundaries."""

import json
from pathlib import Path

import pytest

from logsentinel.cli import main

FIX = Path(__file__).parent / "fixtures"


def report(tmp_path, args):
    assert main([*args, "--output-dir", str(tmp_path)]) == 0
    data = json.loads((tmp_path / "triage_summary.json").read_text("utf8"))
    return data, (tmp_path / "incident_report.md").read_text("utf8")


def test_demo(tmp_path):
    data, md = report(
        tmp_path,
        [
            "--trusted-proxy",
            "192.0.2.250",
            "--default-tz",
            "UTC",
            "--year",
            "2026",
            "--quiet-static",
            "--auth-log",
            *[str(FIX / f) for f in ("auth.log", "auth.log.1.gz", "auth.ndjson")],
            "--web-log",
            *[str(FIX / f) for f in ("nginx_access.log", "access.log.1.gz", "web.json")],
        ],
    )
    m = data["metadata"]
    assert m["rules"] == {
        "SSH-01": 1,
        "SSH-02": 1,
        "SSH-03": 2,
        "SSH-04": 1,
        "WEB-01": 4,
        "WEB-02": 1,
        "CORR-01": 2,
    }
    assert (m["parsed_lines"], m["unparsed_lines"], m["static_suppressed"]) == (40, 1, 1)
    assert m["enrichment"] == "Disabled" and m["evidence_mode"] == "summary"
    assert m["severity"] == dict(CRITICAL=1, HIGH=9, MEDIUM=2)
    assert len(data["suspicious_ips"]) == 9
    assert "simulated" not in str(data) + md and "acct-" in md
    assert str(tmp_path) not in str(data) + md and str(FIX) not in str(data) + md
    corr = [r for r in data["alerts"] if r["rule"] == "CORR-01"]
    assert corr[0]["evidence"][0]["forwarding"] == "used"
    assert corr[0]["evidence"][1]["account_ref"] == corr[1]["evidence"][1]["account_ref"]
    assert corr[1]["context"]["ssh_success"]


@pytest.mark.parametrize(("offset", "count"), [("+01:00", 1), ("UTC", 0)])
def test_clock_aligns_sources(tmp_path, offset, count):
    p = tmp_path / "ssh"
    p.write_text(
        "Dec 14 09:04:10 lab sshd: Failed publickey for synthetic from 203.0.113.61 port 2200 ssh2"
    )
    data, _ = report(
        tmp_path,
        [
            "--default-tz",
            offset,
            "--year",
            "2026",
            "--auth-log",
            str(p),
            "--web-log",
            str(FIX / "access.log.1.gz"),
            "--trusted-proxy",
            "192.0.2.250",
        ],
    )
    assert data["metadata"]["rules"]["CORR-01"] == count
    if count:
        assert data["alerts"][-1]["context"]["gap_seconds"] == 15


def test_separate_run_account_references(tmp_path):
    labels = []
    for n in range(2):
        data, _ = report(tmp_path / str(n), ["--auth-log", str(FIX / "auth.log"), "--year", "2026"])
        a, b, c = data["alerts"]
        labels.append(a["evidence"][0]["account_ref"])
        assert b["evidence"][1]["account_ref"] == labels[-1]
        assert c["evidence"][1]["account_ref"] != labels[-1]
    assert labels[0] != labels[1]


def test_broken_first_ndjson_line(tmp_path):
    path = tmp_path / "auth.ndjson"
    path.write_bytes(b"{\n" + (FIX / "auth.ndjson").read_bytes())
    data, _ = report(tmp_path, ["--auth-log", str(path)])
    m = data["metadata"]
    assert m["parsed_lines"] == 7 and m["unparsed_lines"] == 1


def test_json_object_spanning_lines(tmp_path):
    path = tmp_path / "single.json"
    path.write_text(
        '{"event": "failed_publickey",\n"timestamp":"Dec 14 08:04:00", "ip":"192.0.2.12", "user":"sample"}'
    )
    data, _ = report(tmp_path, ["--auth-log", str(path)])
    assert data["metadata"]["parsed_lines"] == 1


def test_ssh_aliases_and_partial_history(tmp_path):
    rows = [
        {
            "@timestamp": f"2026-03-01T04:00:0{i}Z",
            "source": {"ip": "203.0.113.47"},
            "event": {"outcome": kind},
            "user": {"name": "casefixture"},
        }
        for i, kind in enumerate(("failure", "success"))
    ]
    path = tmp_path / "auth.json"
    path.write_text(json.dumps(rows, indent=2))
    data, md = report(tmp_path, ["--auth-log", str(path)])
    (hit,) = data["alerts"]
    assert hit["rule"] == "SSH-04" and hit["context"]["limited_history"]
    assert [r["record"] for r in hit["evidence"]] == [1, 2]
    assert "item 2" in md and "casefixture" not in md + str(data)
