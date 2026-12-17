def lookup(session, ip, key):
    return session.get(
        "https://api.abuseipdb.com/api/v2/check",
        params={"ipAddress": ip, "maxAgeInDays": 90},
        headers={"Key": key, "Accept": "application/json"},
        timeout=(3, 5),
        allow_redirects=False,
    )


def parse(payload):
    item = payload["data"]
    score = item["abuseConfidenceScore"]
    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("Invalid score")
    return dict(abuse_score=score, country=item.get("countryCode"), isp=item.get("isp"))
