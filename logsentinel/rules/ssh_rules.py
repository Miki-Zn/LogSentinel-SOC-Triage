from collections import deque

from ..models import LogEvent, TriageAlert

FAILURES = {"Failed password", "Failed publickey", "Failed login", "Invalid user"}


class SSHRules:
    """One chronological client stream. Keep only the most recent threshold witnesses."""

    def __init__(self, config):
        self.c = config
        self.failures: deque[LogEvent] = deque(maxlen=2 * config["ssh_failures"] + 1)
        self.users = {}
        self.series = None
        self.level = 0

    def severity(self):
        n = len(self.failures)
        if n > 2 * self.c["ssh_failures"] or len(self.users) > self.c["ssh_users"]:
            return 2
        return int(n > self.c["ssh_failures"])

    def check(self, e):
        if e.kind.startswith("Accepted"):
            before = self.series
            self.series = None
            self.failures.clear()
            self.users.clear()
            self.level = 0
            if before and 0 <= (e.time - before.time).total_seconds() <= self.c["success_window"]:
                yield TriageAlert(
                    "SSH-02",
                    "CRITICAL",
                    e.client_ip,
                    e.time.isoformat(),
                    f"{e.kind} after a qualifying failure series from the same IP. Verify the session and account.",
                    [before.proof(), e.proof()],
                )
            return
        if e.kind not in FAILURES:
            return
        window = self.c["ssh_window"]
        while self.failures and (e.time - self.failures[0].time).total_seconds() > window:
            self.failures.popleft()
        while self.users and (e.time - next(iter(self.users.values()))).total_seconds() > window:
            del self.users[next(iter(self.users))]
        self.failures.append(e)
        self.users.pop(e.user, None)
        self.users[e.user] = e.time
        if len(self.users) > self.c["ssh_users"] + 1:
            del self.users[next(iter(self.users))]
        level = self.severity()
        if level:
            self.series = e
        if level > self.level:
            reason = (
                "Multiple account names"
                if len(self.users) > self.c["ssh_users"]
                else "Repeated authentication failures"
            )
            yield TriageAlert(
                "SSH-01",
                "HIGH" if level == 2 else "MEDIUM",
                e.client_ip,
                e.time.isoformat(),
                f"{reason} within {window} seconds. Review the originating client.",
                [self.failures[0].proof(), e.proof()],
            )
        self.level = level
