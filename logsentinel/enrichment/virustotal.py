def lookup(session, ip, key):
    return session.get(
        f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
        headers={"x-apikey": key, "Accept": "application/json"},
        timeout=(3, 5),
        allow_redirects=False,
    )


def parse(payload):
    item = payload["data"]["attributes"]
    malicious = item["last_analysis_stats"]["malicious"]
    if type(malicious) is not int or malicious < 0:
        raise ValueError("Invalid result")
    return dict(
        malicious=malicious,
        country=item.get("country"),
        asn=item.get("asn"),
        owner=item.get("as_owner"),
    )
