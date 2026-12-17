from datetime import UTC, datetime

import pytest

from logsentinel.parsers.linux_auth import AuthParser
from logsentinel.parsers.web_access import parse


@pytest.mark.parametrize(
    "body,kind",
    [
        ("Failed password for demo from", "Failed password"),
        ("Failed password for invalid user demo from", "Failed password"),
        ("Invalid user demo from", "Invalid user"),
        ("Accepted publickey for demo from", "Accepted publickey"),
        ("Accepted password for demo from", "Accepted password"),
        ("Connection closed by authenticating user demo", "Connection closed"),
    ],
)
def test_auth(body, kind):
    e = AuthParser(2026).parse(f"Mar  3 00:01:02 node sshd[7]: {body} 192.0.2.1 port 43123 ssh2")
    assert (e.kind, e.user, e.port, e.client_ip) == (kind, "demo", 43123, "192.0.2.1")
    assert e.time == datetime(2026, 3, 3, 0, 1, 2, tzinfo=UTC)


def test_iso():
    e = AuthParser(2020).parse(
        "2026-03-03T02:01:02+02:00 lab sshd-session[21]: Invalid user guest from 2001:db8::1"
    )
    assert e.time.hour == 0 and e.time.year == 2026 and e.port is None


def test_rollover():
    parser = AuthParser(2025)
    tail = " 12:00:00 node sshd: Invalid user guest from 192.0.2.4"
    assert parser.parse("Dec 31" + tail).time.year == 2025
    assert parser.parse("Jan  1" + tail).time.year == 2026


def test_combined():
    e = parse(
        '::ffff:192.0.2.2 - - [01/Feb/2026:00:30:01 +0100] "GET /home?a=b HTTP/1.1" 200 300 "-" "Demo Agent"'
    )
    assert e.time == datetime(2026, 1, 31, 23, 30, 1, tzinfo=UTC)
    assert (e.method, e.uri, e.status, e.size, e.agent, e.client_ip) == (
        "GET",
        "/home?a=b",
        200,
        300,
        "Demo Agent",
        "192.0.2.2",
    )


@pytest.mark.parametrize(
    "line",
    [
        "",
        "unknown",
        "- -",
        "Dec 14 08:02:00 lab sshd: Failed password for demo from 192.0.2.1 port 90000",
    ],
)
def test_bad(line):
    assert AuthParser(2026).parse(line) is None and parse(line) is None
