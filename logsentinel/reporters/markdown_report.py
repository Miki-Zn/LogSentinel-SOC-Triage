from html import escape

from ..engine import alerts, suspects


def cell(value):
    if value is None or value == "":
        return "—"
    text = escape(str(value)).replace("|", "&#124;")
    return "".join(c if c.isalnum() or c in " .,:-;&+#" else f"&#{ord(c)};" for c in text[:120])


def write(out, db, report):
    def line(s=""):
        out.write(s + "\n")

    line("# Incident Triage Summary")
    line()
    line(f"**Period (UTC)** {report.first or 'Unknown'} to {report.last or 'Unknown'}  ")
    line(f"**Enrichment** {report.enrichment}  ")
    line(f"**Evidence mode** {report.evidence_mode}  ")
    line(
        f"**Lines** {report.parsed_lines} parsed, {report.unparsed_lines} unparsed, {report.excluded_lines} excluded from correlation  "
    )
    line(f"**Flagged addresses** {report.suspicious_ips}")
    line()
    line("| Critical | High | Medium | Total |")
    line("|---:|---:|---:|---:|")
    line(
        "| "
        + " | ".join(map(str, report.severity.values()))
        + f" | {sum(report.severity.values())} |"
    )
    line()
    line("## Top Suspicious IP Addresses")
    line()
    line(
        "| IP | Events | Alerts | Rules | Country | ASN | ISP / owner | Abuse score | VT malicious |"
    )
    line("|---|---:|---:|---|---|---|---|---:|---:|")
    for row in suspects(db, 20):
        data = row["reputation"]
        a = data.get("AbuseIPDB", {}).get("fields", {})
        v = data.get("VirusTotal", {}).get("fields", {})
        fields = [
            row["ip"],
            row["events"],
            row["alerts"],
            ", ".join(row["rules"]),
            a.get("country") or v.get("country"),
            v.get("asn"),
            a.get("isp") or v.get("owner"),
            a.get("abuse_score"),
            v.get("malicious"),
        ]
        line("| " + " | ".join(map(cell, fields)) + " |")
    line()
    line("Events include all parsed observations for each flagged address. A dash means no data.")
    line()
    line("## Critical & High Priority Findings")
    line()
    if not (report.severity["CRITICAL"] or report.severity["HIGH"]):
        line("No critical or high priority findings.")
    for alert in alerts(db):
        if alert["severity"] == "MEDIUM":
            continue
        line(f"### {alert['severity']} · {alert['rule']} · {alert['ip']}")
        line()
        line(alert["description"])
        line()
        for proof in alert["evidence"]:
            line(f"**Evidence** {proof['source']} · line {proof['line']} · {proof['time']}")
            line()
            line("    " + "".join(c if c.isprintable() else " " for c in proof["text"]))
            line()
    line("## Recommended Containment Actions")
    line()
    if report.rules["SSH-02"]:
        line(
            "- Verify the successful login with the account owner. Review sessions and revoke unauthorized access. Rotate affected credentials and SSH keys under the incident policy."
        )
    if report.rules["SSH-01"]:
        line(
            "- Check for shared client addresses and expected retries before considering a temporary perimeter block."
        )
    if report.rules["WEB-01"] or report.rules["WEB-02"]:
        line(
            "- Review the matching web responses and application logs. Confirm authorized automation before considering a temporary rate limit."
        )
    line(
        "- Preserve the original exports and record the review decision. Alerts alone do not establish compromise."
    )
