import re
from collections import deque
from urllib.parse import unquote_plus

from ..models import TriageAlert

TOOLS = re.compile(r"\b(sqlmap|nikto|dirbuster|gobuster|masscan|nuclei)\b", re.I)
PATH = re.compile(r"(?:^|/)(?:\.env|\.git/config|wp-login\.php|phpmyadmin|\.\.)(?:/|$)", re.I)
QUERY = re.compile(
    r"<\s*script\b|\bon(?:error|load)\s*=|\bunion\s+(?:all\s+)?select\b|['\"]\s*(?:or|and)\s+\d+\s*=\s*\d+",
    re.I,
)


class WebRules:
    def __init__(self, config):
        self.c = config
        self.active = False
        self.errors = deque(maxlen=config["web_errors"] + 1)

    def check(self, e):
        path, _, query = e.uri.partition("?")
        reason = []
        if PATH.search(unquote_plus(path).replace("\\", "/")):
            reason.append("Sensitive path or traversal indicator")
        if QUERY.search(unquote_plus(query)):
            reason.append("Suspicious query pattern")
        priority = "HIGH" if reason else "MEDIUM"
        proof = [e.proof()]
        if e.status in (403, 404):
            while (
                self.errors
                and (e.time - self.errors[0].time).total_seconds() > self.c["web_window"]
            ):
                self.errors.popleft()
            if len(self.errors) < self.c["web_errors"]:
                self.active = False
            elif not self.active:
                self.active = True
                reason.append("Burst of 403 or 404 responses")
                proof.insert(0, self.errors[0].proof())
            self.errors.append(e)
        if reason:
            yield TriageAlert(
                "WEB-01", priority, e.client_ip, e.time.isoformat(), ". ".join(reason) + ".", proof
            )
        tool = TOOLS.search(e.agent)
        if tool:
            yield TriageAlert(
                "WEB-02",
                "HIGH",
                e.client_ip,
                e.time.isoformat(),
                f"User-Agent matches {tool[0].lower()}. Verify attribution.",
                [e.proof()],
            )
