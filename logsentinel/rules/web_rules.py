"""Independent web signals, aggregated once per record under WEB-01."""

import re
from collections import deque
from urllib.parse import unquote, unquote_plus

from ..models import LogEvent, TriageAlert

TOOLS = re.compile(r"\b(sqlmap|nikto|dirbuster|gobuster|masscan|nuclei)\b", re.I)
SENSITIVE = re.compile(r"(?:^|/)(?:\.env|\.git/config|wp-login\.php|phpmyadmin)(?:/|$)", re.I)
TRAVERSAL = re.compile(r"(?:^|/)\.\.(?:/|$)")
SQL = re.compile(r"""\bunion\s+(?:all\s+)?select\b|['"]\s*(?:or|and)\s+\d+\s*=\s*\d+""", re.I)
SCRIPT = re.compile(r"<\s*script\b|\bon(?:error|load)\s*=", re.I)
STATIC = re.compile(r"\.(?:css|js|png|ico)$", re.I)
LABELS = {
    "sensitive_path": "Sensitive path",
    "path_traversal": "Traversal indicator",
    "query_sqli": "Possible SQL injection in query",
    "query_xss": "Possible cross-site scripting in query",
    "status_burst": "Burst of 403 or 404 responses",
}


class WebRules:
    def __init__(self, config, quiet_static=False):
        self.c = config
        self.quiet_static = quiet_static
        self.suppressed = 0
        self.active = False
        self.errors: deque[LogEvent] = deque(maxlen=config["web_errors"] + 1)

    def check(self, e):
        path, _, query = e.uri.partition("?")
        path = unquote(path).replace("\\", "/")
        query = unquote_plus(query)
        signals = []
        if SENSITIVE.search(path):
            signals.append("sensitive_path")
        if TRAVERSAL.search(path):
            signals.append("path_traversal")
        if SQL.search(query):
            signals.append("query_sqli")
        if SCRIPT.search(query):
            signals.append("query_xss")
        tool = TOOLS.search(e.agent)
        priority = "HIGH" if signals else "MEDIUM"
        proof = [e.proof()]
        context = {}
        if e.status in (403, 404):
            if self.quiet_static and STATIC.search(path) and not (signals or tool):
                self.suppressed += 1
                return
            while (
                self.errors
                and (e.time - self.errors[0].time).total_seconds() > self.c["web_window"]
            ):
                self.errors.popleft()
            if len(self.errors) < self.c["web_errors"]:
                self.active = False
            elif not self.active:
                self.active = True
                signals.append("status_burst")
                proof.insert(0, self.errors[0].proof())
                context = {"window_seconds": self.c["web_window"], "records": len(self.errors) + 1}
            self.errors.append(e)
        if signals:
            yield TriageAlert(
                "WEB-01",
                priority,
                e.client_ip,
                e.time.isoformat(),
                ". ".join(LABELS[s] for s in signals) + ".",
                proof,
                signals,
                context,
            )
        if tool:
            yield TriageAlert(
                "WEB-02",
                "HIGH",
                e.client_ip,
                e.time.isoformat(),
                f"User-Agent matches {tool[0].lower()}. Verify attribution.",
                [e.proof()],
                ["scanner_agent"],
            )
