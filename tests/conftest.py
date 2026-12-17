import socket

import pytest


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def deny(*a, **kw):
        raise AssertionError("Network disabled in tests")

    for key in ("VT_API_KEY", "ABUSEIPDB_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    for name in ("getaddrinfo", "create_connection", "socket"):
        monkeypatch.setattr(socket, name, deny)
