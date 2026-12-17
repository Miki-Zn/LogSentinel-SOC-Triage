"""Small explicit field maps for exported SSH and HTTP objects."""

import re

from ..models import LogEvent, normalize_ip
from .web_access import REQUEST, address


def get(obj, *keys, default=None):
    for key in keys:
        if key in obj:
            value = obj[key]
        else:
            value = obj
            for part in key.split("."):
                if not isinstance(value, dict):
                    value = None
                    break
                value = value.get(part)
        if value is not None:
            return value
    return default


def text(value):
    if not isinstance(value, str) or not value.strip() or any(ord(c) < 32 for c in value):
        raise ValueError("Invalid text field")
    return value


def number(raw, low, high):
    if type(raw) is str and raw.isascii() and raw.isdigit():
        raw = int(raw)
    if type(raw) is not int or not low <= raw <= high:
        raise ValueError("Invalid number")
    return raw


def when(row):
    return get(
        row,
        "@timestamp",
        "timestamp",
        "time",
        "ts",
        "time_iso8601",
        "time_local",
        "datetime",
        "date",
    )


def client(row):
    return text(
        get(
            row,
            "remote_addr",
            "remote_ip",
            "source.ip",
            "src_ip",
            "srcip",
            "source_ip",
            "client.ip",
            "client_ip",
            "ip",
            "remote_host",
        )
    )


AUTH = {
    "failed password": "Failed password",
    "failed": "Failed login",
    "failed publickey": "Failed publickey",
    "failed login": "Failed login",
    "failure": "Failed login",
    "invalid user": "Invalid user",
    "accepted password": "Accepted password",
    "accepted publickey": "Accepted publickey",
    "accepted public key": "Accepted publickey",
    "accepted login": "Accepted login",
    "connection closed": "Connection closed",
}


def auth(row, parser):
    message = get(row, "message", "MESSAGE", "msg")
    action = get(
        row,
        "event.action",
        "action",
        "event.outcome",
        "outcome",
        "result",
        "kind",
        "event_type",
        "status",
        "event",
        "type",
    )
    if message:
        body = text(message)
        if parsed := parser.parse(body):
            return parsed
        if parsed := parser.message(
            re.sub(r"^(?:\S+\s+)?sshd(?:-session)?(?:\[\d+\])?:\s+", "", body), when(row)
        ):
            return parsed
    value = text(action).lower().replace("_", " ").replace("-", " ")
    value = value.removeprefix("ssh ").removeprefix("login ")
    if value in ("accepted", "success", "succeeded"):
        method = get(row, "auth_method", "method", "authentication_method")
        value = "accepted " + text(method).lower() if method else "accepted"
    if value in ("failed", "failure") and get(row, "auth_method", "method") in (
        "password",
        "publickey",
    ):
        value = "failed " + get(row, "auth_method", "method")
    if value == "accepted":
        kind = "Accepted login"
    elif value in AUTH:
        kind = AUTH[value]
    else:
        raise ValueError("Unknown SSH action")
    user = text(get(row, "user.name", "username", "user", "account"))
    if any(c.isspace() for c in user):
        raise ValueError("Invalid account")
    ip = normalize_ip(client(row))
    port = get(row, "source.port", "src_port", "port")
    if port is not None:
        port = number(port, 1, 65535)
    return LogEvent(parser.clock.parse(when(row)), ip, kind, user=user, port=port)


def web(row, clock, proxies):
    chain = get(
        row,
        "http_x_forwarded_for",
        "x_forwarded_for",
        "X-Forwarded-For",
        "x-forwarded-for",
        "xff",
        "headers.X-Forwarded-For",
        "headers.x-forwarded-for",
    )
    ip, forwarding = address(client(row), chain, proxies)
    verb = get(row, "method", "request_method", "http.request.method")
    uri = get(
        row, "request_uri", "uri", "request_target", "url.original", "url.path", "path", "url"
    )
    request = get(row, "request", "request_line")
    if request and (not verb or not uri):
        parsed = REQUEST.fullmatch(text(request))
        if not parsed:
            raise ValueError("Invalid request")
        verb, uri = parsed.groups()
    verb = text(verb).upper()
    uri = text(uri)
    if not re.fullmatch(r"[A-Z-]+", verb) or any(c.isspace() for c in uri):
        raise ValueError("Invalid request fields")
    query = get(row, "query_string", "args", "url.query", "query")
    if query and query != "-" and "?" not in uri:
        uri += "?" + text(query).lstrip("?")
    status = number(
        get(row, "status", "status_code", "http.response.status_code", "response_status"), 100, 599
    )
    size = get(row, "body_bytes_sent", "bytes_sent", "size", "bytes", "http.response.body.bytes")
    size = None if size in (None, "-") else number(size, 0, 2**63 - 1)
    agent = get(
        row, "http_user_agent", "user_agent.original", "user_agent", "agent", "ua", default=""
    )
    if agent != "":
        text(agent)
    return LogEvent(
        clock.parse(when(row)),
        ip,
        "HTTP",
        method=verb,
        uri=uri,
        status=status,
        size=size,
        agent=agent,
        forwarding=forwarding,
    )
