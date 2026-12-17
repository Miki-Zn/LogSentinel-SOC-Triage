"""Independent outcomes for synthetic login histories and cross-source cases."""

import json
from datetime import UTC, datetime, timedelta

import pytest

from logsentinel.cli import main

A = "203.0.113.8"
B = "198.51.100.87"
C = "192.0.2.1"
BASE = datetime(2026, 1, 1, 9, tzinfo=UTC)
ACCOUNT = "private_fixture_label"


def stamp(n):
    return (BASE + timedelta(seconds=n)).isoformat()


def login(n, ip=A, user=ACCOUNT, kind="failed"):
    return dict(timestamp=stamp(n), src_ip=ip, user=user, action=kind)


def success(n, ip=A, user=ACCOUNT):
    return login(n, ip, user, "accepted_publickey")


def visit(n, ip=A, uri="/.env", status=200, agent="Synthetic"):
    return dict(time=stamp(n), ip=ip, path=uri, status=status, user_agent=agent, method="GET")


def run(folder, auth=(), web=(), more=(), flags=(), config=None):
    command = ["--output-dir", str(folder), *flags]
    for i, (kind, items) in enumerate([("auth", auth), ("auth", more), ("web", web)]):
        if items:
            p = folder / f"synthetic-{i}.ndjson"
            p.write_text("\n".join(json.dumps(item) for item in items), encoding="utf8")
            command += [f"--{kind}-log", str(p)]
    if config:
        p = folder / "test.yaml"
        p.write_text(config)
        command += ["--config", str(p)]
    assert main(command) == 0
    data = json.loads((folder / "triage_summary.json").read_text("utf8"))
    report = (folder / "incident_report.md").read_text("utf8")
    assert ACCOUNT not in report + str(data) and "private_query" not in report + str(data)
    assert data["metadata"]["enrichment"] == "Disabled"
    assert sum(data["metadata"]["rules"].values()) == len(data["alerts"])
    for row in data["alerts"]:
        assert row["rule"] in report and row["description"] in report
    return data


def matches(data, rule):
    return [x for x in data["alerts"] if x["rule"] == rule]


def test_distributed_split_across_files(tmp_path):
    d = run(tmp_path, [login(i, A) for i in [3, 0, 300]], more=[login(i, B) for i in [10, 1, 2]])
    assert len(d["alerts"]) == 1
    (r,) = matches(d, "SSH-03")
    assert set(r["context"]["clients"]) == {A, B}
    assert r["context"]["records"] == 6 and r["time"] == stamp(300)
    assert {p["source"] for p in r["evidence"]} == {"auth-1", "auth-2"}
    assert {p["ip"] for p in d["suspicious_ips"]} == {A, B}


def test_account_window_reset_and_noise(tmp_path):
    d = run(tmp_path, [login(i) for i in range(9)] + [login(i) for i in range(500, 509)])
    assert [r["time"] for r in matches(d, "SSH-03")] == [stamp(5), stamp(505)]


@pytest.mark.parametrize(
    "final",
    [
        login(301),
        login(5, user="other"),
        login(5, ip="10.0.0.5"),
        login(5, kind="connection_closed"),
    ],
)
def test_account_boundaries(tmp_path, final):
    d = run(tmp_path, [login(i) for i in range(5)] + [final])
    assert not d["alerts"]


def test_invalid_and_accepted_messages(tmp_path):
    def item(suffix):
        return {"@timestamp": stamp(14), "message": "sshd[2]: " + suffix}

    failed = item(f"Invalid user {ACCOUNT} from {A}")
    ok = item(f"Accepted password for {ACCOUNT} from {A} port 3022 ssh2")
    ok["@timestamp"] = stamp(15)
    d = run(tmp_path, [ok, failed])
    (hit,) = matches(d, "SSH-04")
    assert hit["severity"] == "MEDIUM" and hit["context"]["limited_history"]
    assert hit["context"]["same_account_failure"]


@pytest.mark.parametrize(
    ("prior", "ip", "when", "signals"),
    [
        ([A, A, A], B, 500, ["new_login_ip"]),
        ([A, A, B], B, 500, ["rare_login_ip"]),
        ([A, A, A], A, 3700, ["unusual_login_hour"]),
        ([A, A, A], C, 3700, ["new_login_ip", "unusual_login_hour"]),
        ([A, A, A], A, 500, []),
        ([A, A, B], C, 500, ["new_login_ip"]),
        ([A, A], A, 3700, []),
    ],
)
def test_history_uses_past_only(tmp_path, prior, ip, when, signals):
    before = [success(i, addr) for i, addr in enumerate(prior)]
    d = run(tmp_path, [success(when + 50, ip), success(when, ip), login(when - 1, ip)], more=before)
    hits = matches(d, "SSH-04")
    if signals:
        (hit,) = hits
        assert hit["signals"] == signals and hit["context"]["prior_successes"] == len(prior)
        assert hit["severity"] == "HIGH"
    else:
        assert not hits


@pytest.mark.parametrize(
    ("seq", "count"),
    [
        ([login(0), success(900)], 1),
        ([login(0), success(901)], 0),
        ([login(0, B), success(3)], 0),
        ([success(3)], 0),
        ([login(0), success(1), success(2)], 1),
        ([login(0), success(1, user="other")], 1),
    ],
)
def test_unusual_requires_prior_failure(tmp_path, seq, count):
    d = run(tmp_path, seq)
    assert len(matches(d, "SSH-04")) == count


def test_baseline_by_account_and_custom_thresholds(tmp_path):
    seq = [
        success(0, user="other"),
        success(1),
        success(2),
        login(3),
        login(4),
        login(5),
        success(6),
    ]
    d = run(tmp_path, seq, config="ssh_account_failures: 2\nbaseline_logins: 2")
    assert len(matches(d, "SSH-03")) == 1
    assert not matches(d, "SSH-04")


def test_no_double_success(tmp_path):
    d = run(tmp_path, [login(i) for i in range(11)] + [success(13)])
    assert len(matches(d, "SSH-02")) == 1
    assert not matches(d, "SSH-04")


def test_detail_and_filter(tmp_path):
    visits = [visit(i, uri="/img/pixel.PNG?rev=1", status=404) for i in range(14)]
    visits.extend(
        [
            visit(15, uri="/../.env?private_query=union+select&q=%3Cscript%3E", status=403),
            visit(16, uri="/a.css?x=%3Cscript%3E", status=404),
            visit(17, uri="/image.ico", agent="nikto/fixture", status=404),
        ]
    )
    d = run(tmp_path, web=visits, flags=["--quiet-static"])
    assert d["metadata"]["static_suppressed"] == 14
    assert d["metadata"]["signals"] == dict(
        sensitive_path=1, path_traversal=1, query_sqli=1, query_xss=2, scanner_agent=1
    )
    assert len(d["alerts"]) == 3
    assert len(matches(d, "WEB-01")[0]["signals"]) == 4
    assert "/../" not in str(d)


@pytest.mark.parametrize("suffix", [".css", ".JS", ".ico", ".PnG"])
def test_quiet_is_opt_in(tmp_path, suffix):
    d = run(tmp_path, web=[visit(i, uri="/style" + suffix, status=403) for i in range(11)])
    (hit,) = matches(d, "WEB-01")
    assert hit["signals"] == ["status_burst"] and hit["context"]["records"] == 11


@pytest.mark.parametrize(
    ("web_time", "ssh_time", "name"),
    [
        (1, 901, "web_then_ssh"),
        (1, 902, None),
        (80, 40, "ssh_then_web"),
        (40, 40, "same_timestamp"),
    ],
)
def test_cross_direction(tmp_path, web_time, ssh_time, name):
    d = run(tmp_path, [login(ssh_time)], web=[visit(web_time)])
    if not name:
        assert not matches(d, "CORR-01")
        return
    (hit,) = matches(d, "CORR-01")
    assert hit["signals"] == [name]
    assert {x["source"] for x in hit["evidence"]} == {"auth-1", "web-2"}
    assert hit["context"]["gap_seconds"] == abs(web_time - ssh_time)


def test_same_ip_does_not_imply_incident(tmp_path):
    d = run(
        tmp_path,
        [login(4, A), login(5, B, kind="connection_closed")],
        web=[visit(1, B), visit(2, A, "/home")],
    )
    assert not matches(d, "CORR-01")


def test_cross_dedupe_escalation(tmp_path):
    d = run(
        tmp_path,
        [login(1), login(2), success(4), login(5)],
        web=[visit(0, agent="nikto/test"), visit(3)],
    )
    hits = matches(d, "CORR-01")
    assert [x["context"]["ssh_success"] for x in hits] == [False, True]
    assert hits[0]["context"]["web_signals"] == ["scanner_agent", "sensitive_path"]


@pytest.mark.parametrize("trusted", [True, False])
def test_cross_uses_attribution(tmp_path, trusted):
    row = dict(visit(12, C), http_x_forwarded_for=A)
    d = run(tmp_path, [login(14, A)], web=[row], flags=["--trusted-proxy", C] if trusted else [])
    assert len(matches(d, "CORR-01")) == int(trusted)
    info = d["metadata"]["sources"][1]
    assert (info["forwarded"], info["ignored_xff"]) == (int(trusted), int(not trusted))
