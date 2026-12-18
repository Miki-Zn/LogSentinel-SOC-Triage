import json
import os
import sqlite3
from dataclasses import asdict
from ipaddress import ip_address, ip_network

from ..models import IPReputation
from . import abuseipdb, virustotal
from .cache import Cache

DOCS = tuple(
    map(ip_network, ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))
)
PROVIDERS = {
    "AbuseIPDB": ("ABUSEIPDB_API_KEY", abuseipdb),
    "VirusTotal": ("VT_API_KEY", virustotal),
}


def external(ip):
    a = ip_address(ip)
    a = getattr(a, "ipv4_mapped", None) or a
    return a.is_global and not (
        a.is_multicast
        or a.is_reserved
        or a.is_loopback
        or a.is_link_local
        or any(a in net for net in DOCS)
    )


def local_scope(ip):
    return external(ip) or any(ip_address(ip) in net for net in DOCS)


def enrich(db, report, enabled, path):
    report.providers = {n: "Disabled" for n in PROVIDERS}
    if not enabled or not report.enrichment_limit:
        return
    active = {n: (os.getenv(env), mod) for n, (env, mod) in PROVIDERS.items() if os.getenv(env)}
    if not active:
        return
    import requests

    report.enrichment = "No eligible addresses"
    for name in active:
        report.providers[name] = "No eligible addresses"
    attempted = 0
    cache = None
    stopped = set()
    ok: set[str] = set()
    failed: set[str] = set()
    with requests.Session() as session:
        session.trust_env = False
        try:
            rows = db.execute("SELECT ip FROM suspects ORDER BY events DESC,ip")
            for (ip,) in rows:
                if not external(ip):
                    continue
                if cache is None:
                    try:
                        cache = Cache(path)
                    except (OSError, sqlite3.Error) as exc:
                        report.cache_issue = (
                            "permissions" if isinstance(exc, PermissionError) else "unavailable"
                        )
                        report.enrichment = "Unavailable"
                        for name in active:
                            report.providers[name] = "Unavailable"
                        return
                result = {}
                for name, (key, mod) in active.items():
                    rep = IPReputation("Unavailable")
                    try:
                        fields = cache.get(name, ip)
                        if isinstance(fields, dict) and fields:
                            rep = IPReputation("Available", fields, True)
                        elif name not in stopped:
                            res = mod.lookup(session, ip, key)
                            if res.status_code == 200:
                                fields = mod.parse(res.json())
                                if not all(
                                    v is None or type(v) in (str, int) for v in fields.values()
                                ):
                                    raise ValueError("Unexpected field")
                                cache.put(name, ip, fields)
                                rep = IPReputation("Available", fields)
                            elif res.status_code in (401, 403, 429) or res.status_code >= 500:
                                stopped.add(name)
                    except requests.RequestException:
                        stopped.add(name)
                    except (ValueError, TypeError, KeyError, AttributeError, sqlite3.Error):
                        pass
                    (ok if rep.status == "Available" else failed).add(name)
                    result[name] = asdict(rep)
                db.execute("UPDATE suspects SET reputation=? WHERE ip=?", (json.dumps(result), ip))
                report.enriched_ips += int(any(r["status"] == "Available" for r in result.values()))
                attempted += 1
                if attempted >= report.enrichment_limit:
                    break
        finally:
            if cache:
                cache.close()
    if ok or failed:

        def state(success, error):
            return ("Partial" if error else "Available") if success else "Unavailable"

        report.enrichment = state(ok, failed)
        for name in active:
            report.providers[name] = state(name in ok, name in failed)
