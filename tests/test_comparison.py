import json

import pytest

from logsentinel import cli, generate


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def dump(path, obj):
    path.write_text(json.dumps(obj), encoding="utf-8")


@pytest.fixture
def pair(tmp_path):
    path = tmp_path / "auth.ndjson"
    generate.write_auth(path)
    old = tmp_path / "old"
    new = tmp_path / "new"
    common = ["--auth-log", str(path)]
    assert cli.main([*common, "--until", "2026-01-01", "--output-dir", str(old)]) == 0
    before = old / "triage_summary.json"
    assert cli.main([*common, "--diff", str(before), "--output-dir", str(new)]) == 0
    return before, new / "triage_summary.json"


def compare(before, after, folder):
    return cli.main(["diff", str(before), str(after), "--output-dir", str(folder)])


def test_same_result_inline_and_offline(pair, tmp_path):
    old, new = pair
    prior = old.read_bytes(), new.read_bytes()
    result = read(new.with_name("triage_diff.json"))
    assert result["counts"] == {"new_suspicious_ips": 1, "new_critical": 1}
    assert result["counts"] == read(new)["metadata"]["comparison"]
    assert result["new_suspicious_ips"] == [generate.DEMO_IP]
    assert result["new_critical"] == [
        dict(
            rule="SSH-02",
            severity="CRITICAL",
            ip=generate.DEMO_IP,
            time="2026-01-01T00:00:26+00:00",
            occurrences=1,
        )
    ]
    md = new.with_name("incident_report.md").read_text("utf-8")
    assert "**New suspicious IPs** 1" in md and "**New CRITICAL findings** 1" in md
    assert compare(old, new, tmp_path) == 0
    assert read(tmp_path / "triage_diff.json") == result
    assert prior == (old.read_bytes(), new.read_bytes())


def test_offset_and_evidence_changes_are_not_new(pair, tmp_path):
    before, after = pair
    data = read(after)
    row = next(a for a in data["alerts"] if a["severity"] == "CRITICAL")
    row["time"] = "2026-01-01T01:00:26+01:00"
    row["evidence"] = [{"text": "x" * 150000}]
    row["ip"] = "::ffff:203.0.113.8"
    data["metadata"].pop("comparison")
    dump(before, dict(reversed(list(data.items()))))
    assert compare(before, after, tmp_path) == 0
    result = read(tmp_path / "triage_diff.json")
    assert not result["new_critical"] and not result["new_suspicious_ips"]


@pytest.mark.parametrize("changed_time", [False, True])
def test_extra_critical_for_existing_address(pair, tmp_path, changed_time):
    before, after = pair
    data = read(after)
    row = next(a for a in data["alerts"] if a["severity"] == "CRITICAL")
    if changed_time:
        row["time"] = "2026-01-01T00:00:27Z"
    else:
        data["alerts"].append(row)
        data["metadata"]["severity"]["CRITICAL"] += 1
        data["metadata"]["rules"]["SSH-02"] += 1
        data["suspicious_ips"][0]["alerts"] += 1
    dump(before, data)
    assert compare(after, before, tmp_path) == 0
    result = read(tmp_path / "triage_diff.json")
    assert not result["new_suspicious_ips"] and result["counts"]["new_critical"] == 1
    assert result["new_critical"][0]["occurrences"] == 1


@pytest.mark.parametrize(
    "error",
    [
        "truncated",
        "missing",
        "ip",
        "total",
        "bad_time",
        "extra",
        "duplicate",
        "trailing",
        "level",
        "wrong_set",
    ],
)
def test_corrupt_summary_rejected(pair, tmp_path, error):
    before, after = pair
    data = read(after)
    if error == "missing":
        del data["metadata"]
    if error == "ip":
        data["suspicious_ips"][0]["ip"] = "invalid"
    if error == "wrong_set":
        data["suspicious_ips"][0]["ip"] = "203.0.113.80"
    if error == "total":
        data["metadata"]["severity"]["CRITICAL"] = False
    if error == "bad_time":
        data["alerts"][0]["time"] = "2026-01-01"
    if error == "extra":
        data["unexpected"] = []
    if error == "level":
        data["alerts"][0]["severity"] = "OTHER"
    text = json.dumps(data)
    if error == "truncated":
        text = text[:-2]
    if error == "duplicate":
        text = text.replace('"alerts": [', '"metadata": [', 1)
    if error == "trailing":
        text += " []"
    before.write_text(text, encoding="utf-8")
    assert compare(before, after, tmp_path) == 2
    assert not (tmp_path / "triage_diff.json").exists()


def test_inline_rejects_bad_baseline_without_partial_outputs(tmp_path):
    old = tmp_path / "previous.json"
    old.write_text("{}", encoding="utf-8")
    auth = tmp_path / "auth.ndjson"
    generate.write_auth(auth)
    folder = tmp_path / "results"
    assert cli.main(["--auth-log", str(auth), "--diff", str(old), "--output-dir", str(folder)]) == 2
    assert not list(folder.iterdir())


def test_protected_diff(pair, tmp_path):
    path = tmp_path / "triage_diff.json"
    path.write_bytes(b"keep")
    assert compare(*pair, tmp_path) == 2
    assert path.read_bytes() == b"keep"
