from datetime import UTC, datetime, timedelta

import pytest

from logsentinel.engine import DEFAULTS
from logsentinel.models import LogEvent
from logsentinel.rules.ssh_rules import SSHRules
from logsentinel.rules.web_rules import WebRules


def check(det, t, kind="Failed password", user="sample", **kwargs):
    e = LogEvent(
        datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=t), "203.0.113.1", kind, user, **kwargs
    )
    return list(det.check(e))


@pytest.mark.parametrize("gap,expected", [(0, 1), (899, 1), (900, 1), (901, 0)])
def test_after_failure(gap, expected):
    d = SSHRules(DEFAULTS)
    for i in range(10):
        assert not check(d, i)
    assert check(d, 300)[0].severity == "MEDIUM"
    hits = check(d, 300 + gap, "Accepted password", "other")
    assert len(hits) == expected
    if hits:
        assert (
            hits[0].severity == "CRITICAL"
            and hits[0].rule == "SSH-02"
            and len(hits[0].evidence) == 2
        )
    assert not check(d, 1300, "Accepted publickey")


def test_expiry():
    d = SSHRules(DEFAULTS)
    for i in range(10):
        assert not check(d, i)
    assert not check(d, 301)
    assert not check(d, 302, "Accepted publickey")


def test_names_and_closed():
    d = SSHRules(DEFAULTS)
    for i in range(5):
        assert not check(d, i, "Invalid user", str(i))
    assert not check(d, 5, "Connection closed", "other")
    assert check(d, 6, "Invalid user", "other")[0].severity == "HIGH"


def test_escalation():
    d = SSHRules(DEFAULTS)
    assert [a.severity for i in range(100) for a in check(d, i)] == ["MEDIUM", "HIGH"]
    assert check(d, 501) == []


@pytest.mark.parametrize(
    "path",
    [
        "/.env",
        "/.git/config",
        "/wp-login.php",
        "/phpmyadmin/",
        "/../file",
        "/?q=union+select",
        "/?q=%3Cscript%3E",
    ],
)
def test_web_indicators(path):
    hits = check(WebRules(DEFAULTS), 0, "HTTP", uri=path, status=200)
    assert hits[0].rule == "WEB-01" and hits[0].severity == "HIGH"


@pytest.mark.parametrize("name", ["SQLmap", "Nikto", "dirbuster", "gobuster", "masscan", "nuclei"])
def test_agents(name):
    hits = check(WebRules(DEFAULTS), 0, "HTTP", agent=name + "/demo", uri="/", status=200)
    assert hits[0].rule == "WEB-02" and hits[0].severity == "HIGH"


def test_http_window():
    d = WebRules(DEFAULTS)
    for i in range(10):
        assert not check(d, i, "HTTP", uri="/ok", status=403 if i % 2 else 404)
    assert not check(d, 11, "HTTP", status=200, uri="/.environment")
    assert check(d, 60, "HTTP", status=404)[0].severity == "MEDIUM"
    assert not check(d, 61, "HTTP", status=404)
    assert not check(d, 122, "HTTP", status=404)

    assert [a.rule for _ in range(10) for a in check(d, 123, "HTTP", status=403)] == ["WEB-01"]
