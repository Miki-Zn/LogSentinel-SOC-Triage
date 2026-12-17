"""Synthetic exports. No system inputs, listeners or live URLs."""

import gzip
import json
from datetime import UTC, datetime

import pytest

from logsentinel.cli import main
from logsentinel.parsers.linux_auth import AuthParser
from logsentinel.parsers.timestamps import Clock, zone
from logsentinel.parsers.web_access import parse, proxy_network

IP = "203.0.113.17"
PROXY = "192.0.2.90"
ROW = dict(timestamp="2026-03-03T03:02:01Z", remote_addr=IP, method="GET", uri="/news", status=200)
BASE = f'{PROXY} - - [03/Mar/2026:04:02:01 +0100] "GET /news HTTP/2.0" 200 300 "-" "Fixture"'
PEERS = (proxy_network("192.0.2.0/24"),)


def run(folder, option, content, *flags, name="input"):
    path = folder / name
    path.write_bytes(content.encode() if isinstance(content, str) else content)
    assert main([option, str(path), "--output-dir", str(folder), *flags]) == 0
    return json.loads((folder / "triage_summary.json").read_text("utf8"))


@pytest.mark.parametrize(
    "suffix",
    [
        '"203.0.113.17"',
        "X-Forwarded-For: 203.0.113.17",
        '"198.51.100.1, 203.0.113.17, 192.0.2.99"',
        'xff="::ffff:203.0.113.17"',
    ],
)
def test_combined_proxy(suffix):
    direct = parse(BASE + " " + suffix)
    trusted = parse(BASE + " " + suffix, PEERS)
    assert (direct.client_ip, direct.forwarding) == (PROXY, "ignored")
    assert (trusted.client_ip, trusted.forwarding) == (IP, "used")
    assert trusted.time == datetime(2026, 3, 3, 3, 2, 1, tzinfo=UTC)


@pytest.mark.parametrize(
    "suffix", ["", ' "-"', ' "192.0.2.1"', ' "203.0.113.17, "', ' "999.0.0.1"']
)
def test_missing_or_unreliable_proxy_client(tmp_path, suffix):
    data = run(tmp_path, "--web-log", BASE + suffix, "--trusted-proxy", "192.0.2.0/24")
    assert data["metadata"]["unparsed_lines"] == 1 and not data["alerts"]


@pytest.mark.parametrize("value", ["0.0.0.0/0", "::/0", "not-a-proxy", "192.0.2.9/24"])
def test_proxy_bad(value):
    with pytest.raises(ValueError):
        proxy_network(value)


def test_ipv6_proxy_and_local_scope(tmp_path):
    a = dict(
        ROW,
        remote_addr="2001:db8:20::11",
        xff=["203.0.113.2", "2001:db8:30::22", "192.0.2.12"],
        uri="/.env",
    )
    b = dict(ROW, remote_addr="192.0.2.12", headers={"X-Forwarded-For": "10.0.0.8"}, uri="/.env")
    data = run(
        tmp_path,
        "--web-log",
        json.dumps([a, b]),
        "--trusted-proxy",
        "2001:db8:20::/64",
        "--trusted-proxy",
        "192.0.2.12",
    )
    assert data["metadata"]["excluded_lines"] == 1
    assert data["metadata"]["sources"][0]["forwarded"] == 2
    assert data["alerts"][0]["ip"] == "2001:db8:30::22"
    assert data["alerts"][0]["evidence"][0]["forwarding"] == "used"


def test_ndjson_bad_record_recovery(tmp_path):
    invalid = [
        {},
        True,
        dict(ROW, status=True),
        dict(ROW, method=None),
        dict(ROW, uri=3),
        dict(ROW, ip=[], remote_addr=None),
        dict(ROW, uri="\x00"),
        dict(ROW, agent="\ud800"),
    ]
    content = "\n".join(
        [json.dumps(i) for i in invalid] + ['{"a":1,"a":2}', "broken", "{broken", json.dumps(ROW)]
    )
    meta = run(tmp_path, "--web-log", content)["metadata"]
    assert meta["parsed_lines"] == 1 and meta["unparsed_lines"] == len(invalid) + 3


@pytest.mark.parametrize(
    "record",
    [
        dict(
            time_iso8601="2026-03-03T03:02:01Z",
            remote_addr=IP,
            request="GET /.env HTTP/1.1",
            status="403",
            body_bytes_sent="0",
            http_user_agent="Fixture",
        ),
        {
            "@timestamp": "2026-03-03T04:02:01+01:00",
            "source": {"ip": IP},
            "http": {"request": {"method": "GET"}, "response": {"status_code": 403}},
            "url": {"path": "/.env"},
        },
        dict(
            time_local="03/Mar/2026:04:02:01 +0100",
            src_ip=IP,
            request_method="GET",
            request_uri="/.env",
            status_code=403,
        ),
        dict(ts=1772506921, ip=IP, method="get", path="/.env", status=403),
        dict(ts=1772506921000, ip=IP, method="get", path="/.env", status=403),
    ],
)
def test_pretty_object(tmp_path, record):
    data = run(tmp_path, "--web-log", json.dumps(record, indent=2), "--default-tz", "+11:00")
    assert data["metadata"]["first"] == "2026-03-03T03:02:01.000000+00:00"
    assert data["alerts"][0]["signals"] == ["sensitive_path"]


def test_gzip_ndjson_members_and_glob(tmp_path):
    p = tmp_path / "access.log.1.gz"
    p.write_bytes(
        gzip.compress((json.dumps(ROW) + "\n").encode())
        + gzip.compress(b"x" * 90000 + b"\n" + BASE.encode())
    )
    (tmp_path / "access.log.2.gz").write_bytes(gzip.compress((json.dumps(ROW) + "\n").encode()))
    assert (
        main(["--web-log", str(tmp_path / "access.log.*.gz"), "--output-dir", str(tmp_path)]) == 0
    )
    m = json.loads((tmp_path / "triage_summary.json").read_text("utf8"))["metadata"]
    assert (m["parsed_lines"], m["unparsed_lines"]) == (3, 1)
    assert all(x["gzip"] and x["structured"] == 1 for x in m["sources"])


@pytest.mark.parametrize(
    "payload",
    [
        gzip.compress(b"dummy")[:-3],
        b"bad",
        gzip.compress(b" " * (1024 * 1024 + 1)),
        gzip.compress(b"[{},]"),
        gzip.compress(b'[{"x":1}'),
        gzip.compress(b"[] extra"),
    ],
)
def test_failed_import_is_atomic(tmp_path, payload):
    p = tmp_path / "auth.log.1.gz"
    p.write_bytes(payload)
    out = tmp_path / "out"
    assert main(["--auth-log", str(p), "--output-dir", str(out), "--max-input-mib", "1"]) == 2
    assert not list(out.iterdir())


def test_large_array_gzip(tmp_path):
    rows = [dict(ROW, agent="Synthetic \u2603" * 125) for _ in range(120)]
    rows.extend([None, dict(ROW, uri="/.env")])
    body = "\ufeff\n" + json.dumps(rows, ensure_ascii=False, indent=2)
    data = run(tmp_path, "--web-log", gzip.compress(body.encode()), name="sample.json.gz")
    info = data["metadata"]["sources"][0]
    assert info["parsed"] == 121 and info["unparsed"] == 1 and info["structured"] == 121
    proof = data["alerts"][0]["evidence"][0]
    assert proof["record"] == 122 and body.splitlines()[proof["line"] - 1].strip() == "{"


@pytest.mark.parametrize(
    ("offset", "expect"), [("-05:30", "05:40:00"), ("UTC", "00:10:00"), ("+0100", "23:10:00")]
)
def test_default_zone(tmp_path, offset, expect):
    msg = f"Jan  1 00:10:00 lab sshd: Invalid user demo from {IP}"
    d = run(
        tmp_path,
        "--auth-log",
        gzip.compress(msg.encode()),
        "--default-tz",
        offset,
        "--year",
        "2026",
        name="auth.log.1.gz",
    )
    date = "2025-12-31" if offset == "+0100" else "2026-01-01"
    assert d["metadata"]["first"] == date + "T" + expect + ".000000+00:00"


def test_local_year():
    c = Clock(2023, "+02:00")
    assert c.parse("Dec 31 23:00:00").year == 2023
    assert c.parse("Feb 29 00:20:00") == datetime(2024, 2, 28, 22, 20, tzinfo=UTC)
    parser = AuthParser(2026, "-07:00")
    e = parser.parse(f"2026-01-02T03:00:00+02:00 lab sshd: Invalid user demo from {IP}")
    assert e.time.hour == 1


def test_iana():
    try:
        tz = zone("Europe/Berlin")
    except ValueError:
        pytest.skip("Optional IANA data unavailable")
    c = Clock(2026, tz)
    assert c.parse("Jul  3 12:00:00").hour == 10
    assert c.parse("Jan  3 12:00:00").hour == 11
    for value in ("2026-10-25T02:15:00", "2026-03-29T02:15:00"):
        with pytest.raises(ValueError):
            c.parse(value)


@pytest.mark.parametrize("bad", ["Bad/Zone", "24:00", "+24:00", "+00:60", "../../bad", "-25:00"])
def test_bad_zone(bad):
    with pytest.raises(ValueError):
        zone(bad)
