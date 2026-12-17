import json
from pathlib import Path

import pytest
import requests

from logsentinel.cli import main
from logsentinel.enrichment import service

FIX = Path(__file__).parent / "fixtures"
ARGS = [
    "--auth-log",
    str(FIX / "auth.log"),
    "--web-log",
    str(FIX / "nginx_access.log"),
    "--year",
    "2026",
]


def run(tmp, args):
    out = tmp / "reports"
    assert main([*args, "--output-dir", str(out)]) == 0
    assert {p.name for p in out.iterdir()} == {"triage_summary.json", "incident_report.md"}
    return json.loads((out / "triage_summary.json").read_text("utf8")), (
        out / "incident_report.md"
    ).read_text("utf8")


def test_combined(tmp_path):
    data, text = run(tmp_path, [*ARGS, "--raw-evidence"])
    meta = data["metadata"]
    assert meta["rules"] == {
        "SSH-01": 1,
        "SSH-02": 1,
        "SSH-03": 1,
        "SSH-04": 0,
        "WEB-01": 2,
        "WEB-02": 1,
        "CORR-01": 0,
    }
    assert meta["severity"] == {"CRITICAL": 1, "HIGH": 3, "MEDIUM": 2}
    assert meta["parsed_lines"] == 27 and meta["unparsed_lines"] == 1
    assert meta["first"].startswith("2026-12-14T08:00:00") and meta["last"].startswith(
        "2026-12-14T08:03:02"
    )
    assert len(data["alerts"]) == 6 and len(data["suspicious_ips"]) == 2
    assert [s["events"] for s in data["suspicious_ips"]] == [12, 12]
    assert "Accepted publickey for sample" in text and "HIGH · WEB-01" in text
    assert meta["enrichment"] == "Disabled" and "Recommended Containment Actions" in text
    assert str(tmp_path) not in text and str(tmp_path) not in str(data)


def test_masked(tmp_path):
    data, text = run(tmp_path, ARGS)
    assert "for sample" not in text + str(data) and "/.env" not in text + str(data)
    assert "auth-1" in text and "line 12" in text


def test_out_of_order(tmp_path):
    raw = (FIX / "auth.log").read_text().splitlines()
    a, b = tmp_path / "a", tmp_path / "b"
    a.write_text(raw[11])
    b.write_text("\n".join(raw[:11][::-1]))
    data, _ = run(tmp_path, ["--auth-log", str(a), "--auth-log", str(b)])
    assert data["alerts"][-1]["rule"] == "SSH-02"


def test_no_cross_client(tmp_path):
    p = tmp_path / "sample"
    p.write_text(
        (FIX / "auth.log").read_text().replace("sample from 203.0.113.8", "sample from 203.0.113.9")
    )
    data, _ = run(tmp_path, ["--auth-log", str(p)])
    assert data["metadata"]["rules"]["SSH-02"] == 0


def test_excluded(tmp_path):
    p = tmp_path / "sample"
    p.write_text((FIX / "auth.log").read_text().replace("203.0.113.8", "127.0.0.1"))
    data, text = run(tmp_path, ["--auth-log", str(p), "--raw-evidence"])
    assert (
        data["metadata"]["excluded_lines"] == 12 and not data["alerts"] and "127.0.0.1" not in text
    )


def test_corrupt(tmp_path):
    p = tmp_path / "input"
    p.write_bytes(
        b"\xff\n"
        + b"x" * 100000
        + b"\n"
        + b"bad\x00data\n"
        + (FIX / "nginx_access.log").read_bytes()
    )
    data, _ = run(tmp_path, ["--web-log", str(p)])
    assert data["metadata"]["parsed_lines"] == 13 and data["metadata"]["unparsed_lines"] == 3


def test_empty(tmp_path):
    p = tmp_path / "input"
    p.touch()
    data, text = run(tmp_path, ["--web-log", str(p)])
    assert not data["alerts"] and data["metadata"]["first"] is None
    assert "Unknown" in text


def test_yaml(tmp_path):
    conf = tmp_path / "config"
    conf.write_text("ssh_failures: 30\n")
    data, _ = run(tmp_path, [*ARGS, "--config", str(conf)])
    assert not data["metadata"]["rules"]["SSH-01"] and not data["metadata"]["rules"]["SSH-02"]


@pytest.mark.parametrize(
    "invalid", ["ssh_users: 0", "ssh_users: true", "ssh_users: -1", "ssh_users: [", "unknown: 1"]
)
def test_config_errors(tmp_path, invalid):
    conf = tmp_path / "config"
    conf.write_text(invalid)
    assert main([*ARGS, "--config", str(conf), "--output-dir", str(tmp_path)]) == 2
    assert not (tmp_path / "incident_report.md").exists()


@pytest.mark.parametrize("extra", [[], ["--enrich"], ["--max-enrich", "0", "--enrich"]])
def test_no_api(tmp_path, extra):
    data, _ = run(tmp_path, [*ARGS, *extra])
    assert data["metadata"]["enrichment"] == "Disabled"


def test_mock_failure_preserves_outputs(tmp_path, monkeypatch):
    def fail(*args, **kwargs):
        raise requests.Timeout("fixture-only")

    monkeypatch.setattr(requests.Session, "get", fail)
    monkeypatch.setattr(service, "external", lambda addr: True)
    monkeypatch.setenv("VT_API_KEY", "fixture-only")
    data, text = run(tmp_path, [*ARGS, "--enrich", "--cache", str(tmp_path / "data.db")])
    assert data["metadata"]["enrichment"] == "Unavailable" and "Unavailable" in text
    assert "fixture-only" not in str(data) + text and len(data["alerts"]) == 6


def test_refuse_overwrite(tmp_path):
    target = tmp_path / "incident_report.md"
    target.write_text("preserve")
    with pytest.raises(SystemExit) as exc:
        main([*ARGS, "--output-dir", str(tmp_path)])
    assert exc.value.code == 2 and target.read_text() == "preserve"
    assert not (tmp_path / "triage_summary.json").exists()


@pytest.mark.parametrize(
    "extra",
    [
        [],
        ["--auth-log", "missing.log"],
        [*ARGS, "--max-enrich", "-1"],
        [*ARGS, "--auth-log", ARGS[1]],
    ],
)
def test_args(extra, tmp_path):
    with pytest.raises(SystemExit) as exc:
        main([*extra, "--output-dir", str(tmp_path)])
    assert exc.value.code == 2
