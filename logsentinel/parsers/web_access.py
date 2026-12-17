"""Apache/Nginx Combined, optionally followed by an X-Forwarded-For field."""

import re
from ipaddress import ip_address, ip_network

from ..models import LogEvent, normalize_ip
from .timestamps import combined

REQUEST = re.compile(r"([A-Z-]+) (\S+) HTTP/[\d.]+")
LINE = re.compile(
    r'^(\S+) \S+ \S+ \[([^\]]+)\] "([^"]+)" ([1-5]\d\d) (\d+|-) "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)"(?:\s+(.+?))?\s*$'
)


def proxy_network(value):
    network = ip_network(value)
    if not network.prefixlen or "%" in value:
        raise ValueError("An explicit proxy range is required")
    return network


def address(peer, chain, proxies=()):
    peer = normalize_ip(peer)

    def trusted(ip):
        return any(ip_address(ip) in subnet for subnet in proxies)

    if not trusted(peer):
        return peer, "ignored" if chain not in (None, "", "-") else "absent"
    if isinstance(chain, list) and all(isinstance(part, str) for part in chain):
        chain = ",".join(chain)
    if not isinstance(chain, str) or not chain.strip() or chain.count(",") >= 32:
        raise ValueError("No reliable client behind proxy")
    # Stop at the first untrusted hop. Entries to its left are not evidence.
    for hop in reversed(chain.split(",")):
        ip = normalize_ip(hop.strip())
        if not trusted(ip):
            return ip, "used"
    raise ValueError("Missing client in forwarding chain")


def parse(line: str, proxies=()) -> LogEvent | None:
    match = LINE.fullmatch(line)
    if not match:
        return None
    peer, when, request, code, size, agent, chain = match.groups()
    verb = REQUEST.fullmatch(request)
    if not verb:
        return None
    if chain:
        if chain.startswith('"') and chain.endswith('"'):
            chain = chain[1:-1]
        chain = re.sub(r"^(?:x-forwarded-for|xff)\s*[:=]\s*", "", chain, flags=re.I)
        if chain.startswith('"') and chain.endswith('"'):
            chain = chain[1:-1]
        if not re.fullmatch(r"[a-fA-F0-9.,:\s-]*", chain):
            return None
    ip, forwarding = address(peer, chain, proxies)
    return LogEvent(
        combined(when),
        ip,
        "HTTP",
        method=verb[1],
        uri=verb[2],
        status=int(code),
        size=None if size == "-" else int(size),
        agent=agent,
        forwarding=forwarding,
    )
