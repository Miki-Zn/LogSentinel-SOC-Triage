"""Correlate only observations from the current input set."""

from collections import deque

from ..models import LogEvent, TriageAlert
from .ssh_rules import FAILURES


def gap(before, after):
    return (after.time - before.time).total_seconds()


class AccountFailures:
    """One chronological account timeline, potentially including many clients."""

    def __init__(self, config):
        self.window = config["ssh_window"]
        self.limit = config["ssh_account_failures"]
        self.recent: deque[LogEvent] = deque(maxlen=self.limit + 1)
        self.active = False

    def check(self, e):
        if e.kind.startswith("Accepted"):
            self.recent.clear()
            self.active = False
        if e.kind not in FAILURES:
            return
        while self.recent and gap(self.recent[0], e) > self.window:
            self.recent.popleft()
        if len(self.recent) < self.limit:
            self.active = False
        self.recent.append(e)
        if len(self.recent) > self.limit and not self.active:
            self.active = True
            clients = sorted({x.client_ip for x in self.recent})
            witnesses = [self.recent[0]]
            if len(clients) > 1 and witnesses[0].client_ip == e.client_ip:
                witnesses.append(next(x for x in self.recent if x.client_ip != e.client_ip))
            witnesses.append(e)
            yield TriageAlert(
                "SSH-03",
                "HIGH",
                e.client_ip,
                e.time.isoformat(),
                f"{len(self.recent)} failures for one account from {len(clients)} distinct client(s) within {self.window} seconds. Review the referenced records together.",
                [x.proof() for x in witnesses],
                ["account_failures"],
                dict(records=len(self.recent), clients=clients, window_seconds=self.window),
            )


class LoginContext:
    """Prior successes come from SQLite windows over the same account only."""

    def __init__(self, config):
        self.window = config["success_window"]
        self.minimum = config["baseline_logins"]
        self.failure = None

    def check(self, e, history, classic):
        if e.kind in FAILURES:
            self.failure = e
        if not e.kind.startswith("Accepted"):
            return
        before, self.failure = self.failure, None
        if classic or not before or not 0 <= gap(before, e) <= self.window:
            return
        total, at_ip, at_hour = history
        signals = []
        reasons = []
        if at_ip == 0:
            signals.append("new_login_ip")
            reasons.append(
                "no earlier successful login from this client for the account in this export"
            )
        elif total >= self.minimum and at_ip == 1 and total > 1:
            signals.append("rare_login_ip")
            reasons.append("only one earlier successful login from this client for the account")
        if total >= self.minimum and at_hour == 0:
            signals.append("unusual_login_hour")
            reasons.append("first successful login during this UTC hour for the account")
        if signals:
            yield TriageAlert(
                "SSH-04",
                "HIGH" if total >= self.minimum else "MEDIUM",
                e.client_ip,
                e.time.isoformat(),
                "Login after a failure from the same IP, with "
                + " and ".join(reasons)
                + ". Confirm with the account owner.",
                [before.proof(), e.proof()],
                signals,
                dict(
                    prior_successes=total,
                    prior_client_successes=at_ip,
                    prior_hour_successes=at_hour,
                    utc_hour=e.time.hour,
                    same_account_failure=before.user == e.user,
                    window_seconds=self.window,
                    limited_history=total < self.minimum,
                ),
            )


class CrossSource:
    """Join a flagged web record to SSH activity on the same client timeline."""

    def __init__(self, config):
        self.window = config["cross_window"]
        self.web = None
        self.ssh = None
        self.last_hit = None

    def check(self, e, web_alerts):
        if e.kind == "HTTP":
            if not web_alerts:
                return
            self.web = (e, sorted({s for a in web_alerts for s in a.signals}))
            other = self.ssh
            direction = "ssh_then_web"
        elif e.kind in FAILURES or e.kind.startswith("Accepted"):
            self.ssh = e
            other = self.web[0] if self.web else None
            direction = "web_then_ssh"
        else:
            return
        if not other or not self.ssh or not self.web or not 0 <= gap(other, e) <= self.window:
            return
        success = self.ssh.kind.startswith("Accepted")
        if self.last_hit:
            last, previous_success = self.last_hit
            if gap(last, e) <= self.window and (previous_success or not success):
                return
        self.last_hit = e, success
        if e.time == other.time:
            direction = "same_timestamp"
        meaning = {
            "web_then_ssh": "Web signal followed by SSH activity",
            "ssh_then_web": "SSH activity followed by a web signal",
            "same_timestamp": "Web and SSH observations at the same timestamp",
        }[direction]
        result = "successful login" if success else "failed login"
        yield TriageAlert(
            "CORR-01",
            "HIGH",
            e.client_ip,
            e.time.isoformat(),
            f"{meaning} from the same IP ({result}). Check shared networks and the original evidence.",
            [other.proof(), e.proof()],
            [direction],
            dict(
                web_signals=self.web[1],
                ssh_success=success,
                gap_seconds=gap(other, e),
                window_seconds=self.window,
            ),
        )
