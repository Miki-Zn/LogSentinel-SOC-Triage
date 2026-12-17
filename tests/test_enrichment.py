import json
import sqlite3
from unittest.mock import Mock

import pytest
import requests

from logsentinel.engine import initialize, suspects
from logsentinel.enrichment import service
from logsentinel.enrichment.cache import Cache
from logsentinel.models import TriageReport


@pytest.fixture
def db():
    conn = sqlite3.connect(":memory:")
    initialize(conn)
    for n in range(1, 4):
        conn.execute(
            "INSERT INTO suspects(ip,events,hits,rules) VALUES(?,?,1,'[]')", (f"203.0.113.{n}", n)
        )
    yield conn
    conn.close()


@pytest.fixture
def rep():
    return TriageReport("example", {}, "summary", enrichment_limit=2)


@pytest.fixture
def mock(monkeypatch):
    get = Mock()
    monkeypatch.setattr(requests.Session, "get", get)
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-only")
    return get


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.0.1",
        "169.254.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:10.0.0.1",
        "224.0.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "192.0.2.1",
        "2001:db8::1",
        "100.64.0.1",
    ],
)
def test_no_export(ip):
    assert not service.external(ip)


def test_docs_blocked(db, rep, mock, tmp_path):
    service.enrich(db, rep, True, tmp_path / "cache.db")
    assert rep.enrichment == "No eligible addresses" and not mock.called


def test_no_keys(db, rep, tmp_path):
    service.enrich(db, rep, True, tmp_path / "cache.db")
    assert rep.enrichment == "Disabled" and not list(tmp_path.iterdir())


def test_mocked_providers_and_cache(monkeypatch, tmp_path, db, rep, mock):
    monkeypatch.setenv("VT_API_KEY", "fixture")
    monkeypatch.setattr(service, "external", lambda ip: True)
    abuse = Mock(status_code=200)
    abuse.json.return_value = {
        "data": {"abuseConfidenceScore": 0, "isp": "Lab", "countryCode": "XX"}
    }
    vt = Mock(status_code=200)
    vt.json.return_value = {
        "data": {"attributes": {"asn": 64496, "last_analysis_stats": {"malicious": 4}}}
    }
    mock.side_effect = [abuse, vt, abuse, vt]
    path = tmp_path / "test.db"
    service.enrich(db, rep, True, path)
    assert rep.enriched_ips == 2 and rep.enrichment == "Available"
    assert (
        mock.call_count == 4
        and mock.call_args_list[0].kwargs["params"]["ipAddress"] == "203.0.113.3"
    )
    assert mock.call_args_list[1].kwargs["headers"]["x-apikey"] == "fixture"
    assert all(c.kwargs["timeout"] and not c.kwargs["allow_redirects"] for c in mock.call_args_list)
    results = list(suspects(db))
    assert not results[-1]["reputation"]
    first = results[0]["reputation"]
    assert (
        first["VirusTotal"]["fields"]["malicious"] == 4
        and first["AbuseIPDB"]["fields"]["abuse_score"] == 0
    )
    assert "test-only" not in json.dumps(results)
    rep = TriageReport("again", {}, "summary", enrichment_limit=2)
    service.enrich(db, rep, True, path)
    assert mock.call_count == 4 and next(suspects(db))["reputation"]["VirusTotal"]["cached"]


@pytest.mark.parametrize("error", [429, 500, 401, requests.Timeout(), requests.ConnectionError()])
def test_failure(monkeypatch, db, rep, mock, tmp_path, error):
    monkeypatch.setattr(service, "external", lambda ip: True)
    if type(error) is int:
        mock.return_value = Mock(status_code=error)
    else:
        mock.side_effect = error
    service.enrich(db, rep, True, tmp_path / "test.db")
    assert mock.call_count == 1 and rep.enrichment == "Unavailable"
    assert next(suspects(db))["reputation"]["AbuseIPDB"]["fields"] == {}


def test_partial(monkeypatch, db, rep, mock, tmp_path):
    monkeypatch.setattr(service, "external", lambda ip: True)
    monkeypatch.setenv("VT_API_KEY", "fixture")
    mock.return_value = Mock(status_code=200)
    mock.return_value.json.return_value = {"data": {"abuseConfidenceScore": 2}}
    service.enrich(db, rep, True, tmp_path / "test.db")
    assert rep.enrichment == "Partial" and rep.providers["VirusTotal"] == "Unavailable"


def test_ttl(tmp_path):
    now = 20
    cache = Cache(tmp_path / "data.db", lambda: now)
    try:
        cache.put("x", "ip", {"example": 0})
        now += 86399
        assert cache.get("x", "ip") == {"example": 0}
        now += 1
        assert cache.get("x", "ip") is None
    finally:
        cache.close()
