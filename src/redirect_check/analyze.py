"""Turn probe data into findings and pass/warn/fail checks.

A check is one DNS name, one URL, one certificate endpoint, the cross-variant
comparison, or the --expect assertion. A check fails if any failure applies to
it, warns if it has warnings and no failures, and passes otherwise. Skipped
checks are not counted in the summary.
"""

from __future__ import annotations

from datetime import UTC, datetime
from urllib.parse import urlsplit

from redirect_check.certs import EXPIRING_WITHIN_DAYS, expiry_phrase
from redirect_check.follow import REDIRECT_STATUSES
from redirect_check.hsts import HSTS_MIN_MAX_AGE
from redirect_check.models import (
    Check,
    DnsRecord,
    Finding,
    ProbeResult,
    Summary,
    TlsResult,
)
from redirect_check.urls import canonical_url, host_of, landed

_ADDRESS_TYPES = {"A", "AAAA", "CNAME"}


def summarize(checks: list[Check]) -> Summary:
    passed = sum(1 for check in checks if check.status == "pass")
    warnings = sum(1 for check in checks if check.status == "warn")
    failures = sum(1 for check in checks if check.status == "fail")
    if failures:
        status = "fail"
    elif warnings:
        status = "warn"
    else:
        status = "pass"
    return Summary(status=status, passed=passed, warnings=warnings, failures=failures)


def analyze_target(
    *,
    hosts: list[str],
    dns_hosts: list[str],
    records: list[DnsRecord],
    probes: list[ProbeResult],
    tls_results: list[TlsResult],
    expect: str | None,
) -> tuple[list[Finding], list[Check]]:
    findings: list[Finding] = []
    findings.extend(_dns_findings(records, _connected_hosts(probes, tls_results)))
    for probe in probes:
        findings.extend(_probe_findings(probe))
    for result in tls_results:
        findings.extend(_tls_findings(result))

    landed_probes = [probe for probe in probes if landed(probe)]
    if len(landed_probes) < 2:
        consistency = "skip"
    elif len({canonical_url(probe.final_url or "") for probe in landed_probes}) > 1:
        consistency = "fail"
        findings.append(_mismatch(landed_probes))
    else:
        consistency = "pass"

    if expect is not None:
        missed = _expect_details(probes, expect)
        if missed:
            findings.append(
                Finding(
                    severity="fail",
                    code="expect_mismatch",
                    check="expect",
                    subject=expect,
                    message=f"expected every variant to land on {expect}",
                    details=missed,
                )
            )

    findings.sort(key=lambda finding: finding.severity != "fail")
    checks = _checks(
        hosts=hosts,
        dns_hosts=dns_hosts,
        probes=probes,
        tls_results=tls_results,
        findings=findings,
        expect=expect,
        consistency=consistency,
    )
    return findings, checks


def _checks(
    *,
    hosts: list[str],
    dns_hosts: list[str],
    probes: list[ProbeResult],
    tls_results: list[TlsResult],
    findings: list[Finding],
    expect: str | None,
    consistency: str,
) -> list[Check]:
    by_check: dict[str, list[Finding]] = {}
    for finding in findings:
        by_check.setdefault(finding.check, []).append(finding)
    checks: list[Check] = []
    if dns_hosts:
        for host in dns_hosts:
            checks.append(_check(f"dns:{host}", by_check))
    else:
        for host in hosts:
            checks.append(Check(name=f"dns:{host}", status="skip"))
    for probe in probes:
        checks.append(_check(f"url:{probe.url}", by_check))
    for result in tls_results:
        checks.append(_check(f"tls:{result.host}:{result.port}", by_check))
    checks.append(Check(name="consistency", status=consistency))
    if expect is not None:
        checks.append(_check("expect", by_check))
    return checks


def _check(name: str, by_check: dict[str, list[Finding]]) -> Check:
    items = by_check.get(name, [])
    if any(item.severity == "fail" for item in items):
        status = "fail"
    elif any(item.severity == "warn" for item in items):
        status = "warn"
    else:
        status = "pass"
    return Check(name=name, status=status)


def _dns_findings(records: list[DnsRecord], connected: set[str]) -> list[Finding]:
    by_host: dict[str, list[DnsRecord]] = {}
    for record in records:
        by_host.setdefault(record.host, []).append(record)
    findings: list[Finding] = []
    for host, host_records in by_host.items():
        address_records = [record for record in host_records if record.rtype in _ADDRESS_TYPES]
        values = [value for record in address_records for value in record.values]
        errors = [record for record in address_records if record.status == "ERROR" or record.error]
        check = f"dns:{host}"
        if values:
            if errors:
                detail = "; ".join(
                    f"{record.rtype}: {record.error or record.status}" for record in errors
                )
                findings.append(
                    Finding(
                        severity="warn",
                        code="dns_partial",
                        check=check,
                        subject=host,
                        message=f"DNS lookup for {host} was incomplete ({detail})",
                    )
                )
            continue
        if any(record.status == "NXDOMAIN" for record in address_records) and not errors:
            findings.append(
                Finding(
                    severity="fail",
                    code="dns_nxdomain",
                    check=check,
                    subject=host,
                    message=f"{host} is NXDOMAIN",
                )
            )
        elif errors:
            message = errors[0].error or errors[0].status
            findings.append(
                Finding(
                    severity="fail",
                    code="dns_error",
                    check=check,
                    subject=host,
                    message=f"DNS lookup for {host} failed: {message}",
                )
            )
        else:
            findings.append(
                Finding(
                    severity="fail",
                    code="dns_no_address",
                    check=check,
                    subject=host,
                    message=f"{host} has no A, AAAA, or CNAME record",
                )
            )
        if host in connected:
            findings.append(
                Finding(
                    severity="warn",
                    code="dns_connect_disagreement",
                    check=check,
                    subject=host,
                    message=(
                        f"{host} did not resolve via the selected resolver, but a connection "
                        "succeeded. Resolvers disagree."
                    ),
                )
            )
    return findings


def _probe_findings(probe: ProbeResult) -> list[Finding]:
    check = f"url:{probe.url}"
    if probe.loop:
        return [
            Finding(
                severity="fail",
                code="redirect_loop",
                check=check,
                subject=probe.url,
                message=probe.error or f"redirect loop starting at {probe.url}",
                details=[hop.url for hop in probe.hops],
            )
        ]
    if probe.too_many_hops:
        return [
            Finding(
                severity="fail",
                code="redirect_too_many_hops",
                check=check,
                subject=probe.url,
                message=probe.error or f"{probe.url} exceeded the redirect limit",
                details=[hop.url for hop in probe.hops],
            )
        ]
    if any(hop.status in REDIRECT_STATUSES and not hop.location for hop in probe.hops):
        return [
            Finding(
                severity="fail",
                code="redirect_missing_location",
                check=check,
                subject=probe.url,
                message=probe.error or f"{probe.url} redirected without a Location header",
            )
        ]
    if probe.error or not probe.hops or probe.hops[-1].status is None:
        return [
            Finding(
                severity="fail",
                code="redirect_error",
                check=check,
                subject=probe.url,
                message=probe.error or f"{probe.url} failed before a response",
            )
        ]

    findings: list[Finding] = []
    if probe.final_status is not None and probe.final_status >= 400:
        findings.append(
            Finding(
                severity="fail",
                code="http_error_status",
                check=check,
                subject=probe.url,
                message=f"{probe.url} landed on HTTP {probe.final_status} at {probe.final_url}",
            )
        )
    if probe.verification_disabled:
        findings.append(
            Finding(
                severity="warn",
                code="tls_verify_skipped",
                check=check,
                subject=probe.url,
                message=(
                    f"{probe.url} was fetched with certificate verification disabled "
                    "after the certificate was rejected"
                ),
            )
        )
    final_scheme = urlsplit(probe.final_url or "").scheme
    start_scheme = urlsplit(probe.url).scheme
    if start_scheme == "https" and final_scheme == "http":
        findings.append(
            Finding(
                severity="fail",
                code="https_downgrade",
                check=check,
                subject=probe.url,
                message=f"{probe.url} was downgraded to {probe.final_url}",
            )
        )
    elif (
        start_scheme == "http"
        and final_scheme == "http"
        and probe.final_status is not None
        and probe.final_status < 400
    ):
        findings.append(
            Finding(
                severity="warn",
                code="http_not_https",
                check=check,
                subject=probe.url,
                message=f"{probe.url} does not redirect to HTTPS",
            )
        )
    findings.extend(_hsts_findings(probe))
    return findings


def _hsts_findings(probe: ProbeResult) -> list[Finding]:
    policy = probe.hsts
    if policy is None:
        return []
    check = f"url:{probe.url}"
    where = _hsts_where(probe)
    if policy.raw is None:
        return [
            Finding(
                severity="warn",
                code="hsts_missing",
                check=check,
                subject=probe.url,
                message=f"{where} does not send a Strict-Transport-Security header",
            )
        ]
    if not policy.valid or policy.max_age is None:
        return [
            Finding(
                severity="warn",
                code="hsts_invalid",
                check=check,
                subject=probe.url,
                message=(
                    f"{where} has a Strict-Transport-Security header that is missing "
                    "max-age or could not be parsed"
                ),
                details=[policy.raw],
            )
        ]
    if policy.max_age < HSTS_MIN_MAX_AGE:
        note = ""
        if policy.max_age == 0:
            note = " (browsers drop a policy whose max-age is 0)"
        return [
            Finding(
                severity="warn",
                code="hsts_short_max_age",
                check=check,
                subject=probe.url,
                message=(
                    f"{where} Strict-Transport-Security max-age is {policy.max_age} seconds, "
                    f"below {HSTS_MIN_MAX_AGE}{note}"
                ),
                details=[policy.raw],
            )
        ]
    return []


def _hsts_where(probe: ProbeResult) -> str:
    final = probe.final_url or probe.url
    if final == probe.url:
        return probe.url
    return f"{probe.url} (final {final})"


def _tls_findings(result: TlsResult) -> list[Finding]:
    check = f"tls:{result.host}:{result.port}"
    where = result.host if result.port == 443 else f"{result.host}:{result.port}"
    if result.not_after is None:
        return [
            Finding(
                severity="fail",
                code="tls_error",
                check=check,
                subject=result.host,
                message=f"TLS handshake with {where} failed: {result.error or 'unknown error'}",
            )
        ]
    findings: list[Finding] = []
    hostname_bad = result.hostname_match is False
    expired = result.days_remaining is not None and result.days_remaining < 0
    not_yet = _not_yet_valid(result)
    if hostname_bad:
        names = ", ".join(result.sans) if result.sans else (result.subject or "no names")
        findings.append(
            Finding(
                severity="fail",
                code="tls_hostname_mismatch",
                check=check,
                subject=result.host,
                message=f"Certificate for {where} does not match the hostname (names: {names})",
            )
        )
    if expired and result.days_remaining is not None:
        findings.append(
            Finding(
                severity="fail",
                code="tls_expired",
                check=check,
                subject=result.host,
                message=(
                    f"Certificate for {where} {expiry_phrase(result.days_remaining)} "
                    f"(issuer: {result.issuer or 'unknown'})"
                ),
            )
        )
    elif not_yet:
        findings.append(
            Finding(
                severity="fail",
                code="tls_not_yet_valid",
                check=check,
                subject=result.host,
                message=f"Certificate for {where} is not valid until {result.not_before}",
            )
        )
    if result.trusted is False and not (hostname_bad or expired or not_yet):
        findings.append(
            Finding(
                severity="fail",
                code="tls_untrusted",
                check=check,
                subject=result.host,
                message=(
                    f"Certificate for {where} is not trusted: "
                    f"{result.trust_error or 'rejected by the platform trust store'}"
                ),
            )
        )
    if result.trusted is None and result.trust_error and result.not_after is not None:
        findings.append(
            Finding(
                severity="warn",
                code="tls_trust_unknown",
                check=check,
                subject=result.host,
                message=f"Could not confirm the trust chain for {where}: {result.trust_error}",
            )
        )
    expiring = (
        result.days_remaining is not None
        and 0 <= result.days_remaining <= EXPIRING_WITHIN_DAYS
        and not not_yet
    )
    if expiring and result.days_remaining is not None:
        findings.append(
            Finding(
                severity="warn",
                code="tls_expiring",
                check=check,
                subject=result.host,
                message=(
                    f"Certificate for {where} expires in {expiry_phrase(result.days_remaining)} "
                    f"(issuer: {result.issuer or 'unknown'})"
                ),
            )
        )
    return findings


def _mismatch(probes: list[ProbeResult]) -> Finding:
    return Finding(
        severity="fail",
        code="destination_mismatch",
        check="consistency",
        subject="variants",
        message="Variants do not land on the same URL",
        details=[f"{probe.url} → {probe.final_url}" for probe in probes],
    )


def _expect_details(probes: list[ProbeResult], expect: str) -> list[str]:
    want = canonical_url(expect)
    details: list[str] = []
    for probe in probes:
        if not landed(probe):
            reason = probe.error or "no final response"
            details.append(f"{probe.url} did not finish ({reason})")
        elif canonical_url(probe.final_url or "") != want:
            details.append(f"{probe.url} landed on {probe.final_url}")
    return details


def _connected_hosts(probes: list[ProbeResult], tls_results: list[TlsResult]) -> set[str]:
    hosts: set[str] = set()
    for probe in probes:
        if any(hop.status is not None for hop in probe.hops):
            host = host_of(probe.url)
            if host:
                hosts.add(host)
    for result in tls_results:
        if result.not_after is not None:
            hosts.add(result.host)
    return hosts


def _not_yet_valid(result: TlsResult) -> bool:
    if not result.not_before:
        return False
    try:
        starts = datetime.fromisoformat(result.not_before.replace("Z", "+00:00"))
    except ValueError:
        return False
    return starts > datetime.now(UTC)
