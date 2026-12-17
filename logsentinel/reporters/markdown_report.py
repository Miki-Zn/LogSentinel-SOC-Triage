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
        f"**Records** {report.parsed_lines} parsed, {report.unparsed_lines} unparsed, {report.excluded_lines} excluded from correlation  "
    )
    line(f"**Flagged addresses** {report.suspicious_ips}  ")
    line(
        f"**Default zone** {report.default_tz} · **Trusted proxy ranges** {report.trusted_proxy_count}  "
    )
    line(
        f"**Quiet static mode** {'on' if report.quiet_static else 'off'} · Responses omitted from burst counts — {report.static_suppressed}"
    )
    line()
    line("| Critical | High | Medium | Total |")
    line("|---:|---:|---:|---:|")
    line(
        "| "
        + " | ".join(map(str, report.severity.values()))
        + f" | {sum(report.severity.values())} |"
    )
    line()
    line("## Source coverage")
    line()
    line("| Source | Gzip | Parsed | JSON | Unparsed | Excluded | XFF used | XFF ignored |")
    line("|---|---|---:|---:|---:|---:|---:|---:|")
    for s in report.sources:
        line(
            f"| {s['id']} | {'yes' if s['gzip'] else 'no'} | {s['parsed']} | {s['structured']} | {s['unparsed']} | {s['excluded']} | {s['forwarded']} | {s['ignored_xff']} |"
        )
    line()
    line(
        "For JSON arrays the count refers to elements. Source numbers follow the input order, auth files first."
    )
    line()
    line("Account labels are temporary and can only be compared inside this report.")
    line()
    line("## Findings by rule")
    line()
    line("| Rule | Alerts |")
    line("|---|---:|")
    for rule, count in report.rules.items():
        line(f"| {rule} | {count} |")
    line()
    if report.signals:
        line("Signal counts can overlap within one alert.")
        line()
        for name, count in sorted(report.signals.items()):
            line(f"- {name.replace('_', ' ')} · {count}")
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
    line("A shared account alert is counted once overall and linked to each contributing address.")
    line()
    line("## Critical & High Priority Findings")
    line()
    if not (report.severity["CRITICAL"] or report.severity["HIGH"]):
        line("No critical or high priority findings.")

    def finding(alert):
        line(f"### {alert['severity']} · {alert['rule']} · {alert['ip']}")
        line()
        line(alert["description"])
        if alert["signals"]:
            line()
            line("**Signals** " + ", ".join(x.replace("_", " ") for x in alert["signals"]))
        for key, value in alert["context"].items():
            if isinstance(value, list):
                value = ", ".join(value)
            line(f"- {key.replace('_', ' ').capitalize()} · {value}")
        line()
        for proof in alert["evidence"]:
            ref = f"**Evidence** {proof['source']} · line {proof['line']}"
            if proof.get("account_ref"):
                ref += " · " + proof["account_ref"]
            if proof.get("record"):
                ref += f" · item {proof['record']}"
            if proof.get("forwarding"):
                ref += f" · XFF {proof['forwarding']}"
            line(f"{ref} · {proof['time']}")
            line()
            line("    " + "".join(c if c.isprintable() else " " for c in proof["text"]))
            line()

    for alert in alerts(db):
        if alert["severity"] != "MEDIUM":
            finding(alert)
    if report.severity["MEDIUM"]:
        line("## Medium Priority Findings")
        line()
        for alert in alerts(db):
            if alert["severity"] == "MEDIUM":
                finding(alert)
    line("## Recommended Containment Actions")
    line()
    if report.rules["CORR-01"]:
        line(
            "- Compare both sources in UTC. Verify proxy trust and shared client addresses before attributing activity."
        )
    if report.rules["SSH-03"]:
        line(
            "- Check the same account across all contributing clients and rule out automated retries."
        )
    if report.rules["SSH-04"]:
        line(
            "- Confirm client and hour against independent login history. Sparse exports provide limited context."
        )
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
