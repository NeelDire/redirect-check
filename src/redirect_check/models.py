"""Data the checker produces. Field names are the JSON contract."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass
class Settings:
    dns_mode: str = "doh"
    doh_provider: str = "cloudflare"
    doh_url: str | None = None
    timeout: float = 10.0
    max_hops: int = 10
    concurrency: int = 8
    include_www: bool = True
    expect: str | None = None
    strict: bool = False
    hsts: bool = True
    explain: bool = False
    model: str = "grok-4.7"
    compact: bool = False
    json_output: bool = False
    no_color: bool = False
    api_key: str | None = None
    api_base: str = "https://api.x.ai/v1"


@dataclass
class Options:
    """Run options recorded in JSON. Never includes API keys."""

    dns: str
    doh_provider: str | None
    doh_url: str | None
    expect: str | None
    max_hops: int
    timeout_seconds: float
    include_www: bool
    strict: bool
    hsts: bool


@dataclass
class TargetPlan:
    target: str
    registrable_domain: str | None
    hosts: list[str]
    urls: list[str]
    dns_hosts: list[str]
    tls_endpoints: list[tuple[str, int]]
    checked_apex_and_www: bool


@dataclass
class DnsRecord:
    host: str
    rtype: str
    values: list[str]
    ttl: int | None
    status: str
    error: str | None = None


@dataclass
class HstsPolicy:
    """Strict-Transport-Security on a final HTTPS response.

    ``raw`` is null when that response omitted the header. ``valid`` is true
    only when the header parsed and included a numeric max-age.
    """

    raw: str | None
    max_age: int | None
    include_subdomains: bool
    preload: bool
    valid: bool


@dataclass
class Hop:
    url: str
    status: int | None
    location: str | None
    elapsed_ms: int
    error: str | None = None
    tls_verify_failed: bool = False


@dataclass
class ProbeResult:
    url: str
    hops: list[Hop]
    final_url: str | None
    final_status: int | None
    elapsed_ms: int
    loop: bool = False
    too_many_hops: bool = False
    error: str | None = None
    verification_disabled: bool = False
    hsts: HstsPolicy | None = None


@dataclass
class TlsResult:
    host: str
    port: int
    trusted: bool | None
    hostname_match: bool | None
    issuer: str | None
    subject: str | None
    sans: list[str]
    not_before: str | None
    not_after: str | None
    days_remaining: int | None
    error: str | None = None
    trust_error: str | None = None


@dataclass
class Finding:
    severity: str
    code: str
    check: str
    subject: str
    message: str
    details: list[str] = field(default_factory=list)


@dataclass
class Check:
    name: str
    status: str


@dataclass
class Summary:
    status: str
    passed: int
    warnings: int
    failures: int


@dataclass
class TargetReport:
    target: str
    registrable_domain: str | None
    hosts: list[str]
    checked_apex_and_www: bool
    resolver: str
    elapsed_ms: int
    dns: list[DnsRecord]
    probes: list[ProbeResult]
    tls: list[TlsResult]
    findings: list[Finding]
    checks: list[Check]
    summary: Summary


@dataclass
class ExplainBlock:
    skipped: bool
    model: str | None
    text: str | None
    error: str | None
    reason: str | None


@dataclass
class RunReport:
    version: str
    elapsed_ms: int
    options: Options
    summary: Summary
    targets: list[TargetReport]
    explain: ExplainBlock | None = None

    def to_dict(self) -> dict:
        return asdict(self)
