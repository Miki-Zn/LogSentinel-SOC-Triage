from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import ip_address


def normalize_ip(text: str) -> str:
    if "%" in text or not any(c in text for c in ".:"):
        raise ValueError("Invalid address")
    addr = ip_address(text)
    return str(getattr(addr, "ipv4_mapped", None) or addr)


@dataclass(slots=True)
class LogEvent:
    time: datetime
    client_ip: str
    kind: str
    user: str = ""
    port: int | None = None
    method: str = ""
    uri: str = ""
    status: int | None = None
    size: int | None = None
    agent: str = ""
    source: str = ""
    line: int = 0
    evidence: str = ""
    forwarding: str = "absent"
    record: int = 0
    account_ref: str = ""

    def proof(self):
        result = dict(
            time=self.time.isoformat(), source=self.source, line=self.line, text=self.evidence
        )
        if self.account_ref:
            result["account_ref"] = self.account_ref
        if self.record:
            result["record"] = self.record
        if self.forwarding != "absent":
            result["forwarding"] = self.forwarding
        return result


@dataclass
class TriageAlert:
    rule: str
    severity: str
    ip: str
    time: str
    description: str
    evidence: list[dict]
    signals: list[str] = field(default_factory=list)
    context: dict = field(default_factory=dict)


@dataclass
class IPReputation:
    status: str
    fields: dict = field(default_factory=dict)
    cached: bool = False


@dataclass
class TriageReport:
    generated_utc: str
    thresholds: dict
    evidence_mode: str
    sources: list[dict] = field(default_factory=list)
    first: str | None = None
    last: str | None = None
    parsed_lines: int = 0
    unparsed_lines: int = 0
    excluded_lines: int = 0
    severity: dict = field(default_factory=lambda: dict(CRITICAL=0, HIGH=0, MEDIUM=0))
    rules: dict = field(
        default_factory=lambda: dict.fromkeys(
            ("SSH-01", "SSH-02", "SSH-03", "SSH-04", "WEB-01", "WEB-02", "CORR-01"), 0
        )
    )
    enrichment: str = "Disabled"
    enrichment_limit: int = 20
    providers: dict = field(default_factory=dict)
    enriched_ips: int = 0
    cache_issue: str | None = None
    suspicious_ips: int = 0
    syslog_year: int = 0
    default_tz: str = "UTC"
    trusted_proxy_count: int = 0
    quiet_static: bool = False
    static_suppressed: int = 0
    signals: dict = field(default_factory=dict)
    max_input_mib: int = 512
    min_severity: str = "MEDIUM"
    context_lines: int = 0
    filters: dict = field(default_factory=dict)
    skipped_by_severity: int = 0
    comparison: dict | None = None
