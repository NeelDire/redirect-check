from datetime import UTC, datetime, timedelta

from redirect_check.analyze import analyze_target, summarize
from redirect_check.certs import evaluate_certificate
from redirect_check.hsts import HSTS_MIN_MAX_AGE
from redirect_check.models import Check, DnsRecord, Hop, HstsPolicy, ProbeResult, TlsResult
from tests.conftest import make_certificate


def _probe(url, *, status=200, final=None, hops=None, **kwargs):
    final = final if final is not None else url
    if hops is None:
        hops = [Hop(url=final, status=status, location=None, elapsed_ms=10)]
    return ProbeResult(
        url=url,
        hops=hops,
        final_url=kwargs.pop("final_url", final),
        final_status=kwargs.pop("final_status", status),
        elapsed_ms=10,
        **kwargs,
    )


def _dns(host="example.com", **overrides):
    base = [
        DnsRecord(host, "NS", ["ns.example"], 60, "NOERROR"),
        DnsRecord(host, "A", ["192.0.2.1"], 60, "NOERROR"),
        DnsRecord(host, "AAAA", [], None, "NOERROR"),
        DnsRecord(host, "CNAME", [], None, "NOERROR"),
    ]
    if not overrides:
        return base
    return overrides["records"]


def _tls_ok(host="example.com"):
    return TlsResult(
        host=host,
        port=443,
        trusted=True,
        hostname_match=True,
        issuer="Example CA",
        subject=host,
        sans=[host],
        not_before="2020-01-01T00:00:00Z",
        not_after="2030-01-01T00:00:00Z",
        days_remaining=400,
    )


def _findings(**kwargs):
    params = {
        "hosts": ["example.com"],
        "dns_hosts": ["example.com"],
        "records": _dns(),
        "probes": [_probe("https://example.com/")],
        "tls_results": [_tls_ok()],
        "expect": None,
    }
    params.update(kwargs)
    findings, checks = analyze_target(**params)
    return findings, checks


def _codes(findings):
    return [finding.code for finding in findings]


def test_summary_counts_checks_and_ignores_skips():
    summary = summarize(
        [
            Check("a", "pass"),
            Check("b", "warn"),
            Check("c", "fail"),
            Check("d", "skip"),
        ]
    )
    assert summary.status == "fail"
    assert (summary.passed, summary.warnings, summary.failures) == (1, 1, 1)


def test_clean_site_passes_including_consistency():
    findings, checks = _findings(
        probes=[
            _probe("http://example.com/", final="https://example.com/", status=200),
            _probe("https://example.com/"),
        ]
    )
    assert findings == []
    assert {check.name: check.status for check in checks}["consistency"] == "pass"


def test_http_left_on_http_warns_and_mismatch_fails():
    findings, checks = _findings(
        probes=[
            _probe("http://example.com/", status=200),
            _probe("https://example.com/"),
        ]
    )
    assert "http_not_https" in _codes(findings)
    assert "destination_mismatch" in _codes(findings)
    statuses = {check.name: check.status for check in checks}
    assert statuses["url:http://example.com/"] == "warn"
    assert statuses["consistency"] == "fail"


def test_https_downgrade_and_error_status():
    findings, _checks = _findings(
        probes=[_probe("https://example.com/", final="http://example.com/", status=200)]
    )
    assert _codes(findings) == ["https_downgrade"]

    findings, _checks = _findings(
        probes=[_probe("https://example.com/", status=503, final="https://example.com/")]
    )
    assert _codes(findings) == ["http_error_status"]


def test_loop_hop_limit_and_missing_location():
    loop = _probe(
        "https://example.com/a",
        loop=True,
        final_url="https://example.com/a",
        final_status=None,
        error="redirect loop at https://example.com/a",
        hops=[Hop("https://example.com/a", 302, "/a", 5)],
    )
    findings, _checks = _findings(probes=[loop])
    assert _codes(findings) == ["redirect_loop"]

    limited = _probe(
        "https://example.com/",
        too_many_hops=True,
        final_url="https://example.com/?n=4",
        final_status=None,
        error="stopped after 3 hops",
    )
    findings, _checks = _findings(probes=[limited])
    assert _codes(findings) == ["redirect_too_many_hops"]

    missing = _probe(
        "https://example.com/",
        error="HTTP 301 without a Location header",
        final_status=None,
        hops=[
            Hop("https://example.com/", 301, None, 5, error="HTTP 301 without a Location header")
        ],
    )
    findings, _checks = _findings(probes=[missing])
    assert _codes(findings) == ["redirect_missing_location"]


def test_nxdomain_with_a_successful_connection_disagrees():
    records = [
        DnsRecord("example.com", "NS", [], None, "NXDOMAIN"),
        DnsRecord("example.com", "A", [], None, "NXDOMAIN"),
        DnsRecord("example.com", "AAAA", [], None, "NXDOMAIN"),
        DnsRecord("example.com", "CNAME", [], None, "NXDOMAIN"),
    ]
    findings, checks = _findings(records=records, probes=[_probe("https://example.com/")])
    assert "dns_nxdomain" in _codes(findings)
    assert "dns_connect_disagreement" in _codes(findings)
    assert {c.name: c.status for c in checks}["dns:example.com"] == "fail"


def test_aaaa_failure_with_an_address_is_only_partial():
    records = [
        DnsRecord("example.com", "NS", ["ns.example"], 1, "NOERROR"),
        DnsRecord("example.com", "A", ["192.0.2.1"], 1, "NOERROR"),
        DnsRecord("example.com", "AAAA", [], None, "ERROR", "timed out"),
        DnsRecord("example.com", "CNAME", [], None, "NOERROR"),
    ]
    findings, checks = _findings(records=records)
    assert _codes(findings) == ["dns_partial"]
    assert {c.name: c.status for c in checks}["dns:example.com"] == "warn"


def test_no_address_records():
    records = [
        DnsRecord("example.com", "NS", ["ns.example"], 1, "NOERROR"),
        DnsRecord("example.com", "A", [], None, "NOERROR"),
        DnsRecord("example.com", "AAAA", [], None, "NOERROR"),
        DnsRecord("example.com", "CNAME", [], None, "NOERROR"),
    ]
    findings, _checks = _findings(records=records, probes=[], tls_results=[])
    assert _codes(findings) == ["dns_no_address"]


def test_expect_match_and_mismatch():
    probe = _probe("https://example.com/")
    findings, checks = _findings(probes=[probe], expect="https://example.com")
    assert "expect_mismatch" not in _codes(findings)
    assert {c.name: c.status for c in checks}["expect"] == "pass"

    findings, checks = _findings(probes=[probe], expect="https://www.example.com/")
    assert _codes(findings) == ["expect_mismatch"]
    assert findings[0].details
    assert {c.name: c.status for c in checks}["expect"] == "fail"


def test_ip_skips_dns_check():
    _findings_out, checks = _findings(hosts=["192.0.2.1"], dns_hosts=[], records=[])
    assert checks[0].name == "dns:192.0.2.1"
    assert checks[0].status == "skip"


def test_certificate_problems(rsa_key):
    now = datetime(2026, 6, 1, tzinfo=UTC)
    expiring = evaluate_certificate(
        make_certificate(
            rsa_key,
            sans=["example.com"],
            not_before=now - timedelta(days=1),
            not_after=now + timedelta(days=12),
        ),
        "example.com",
        443,
        now=now,
        trusted=True,
        trust_error=None,
    )
    findings, checks = _findings(tls_results=[expiring])
    assert _codes(findings) == ["tls_expiring"]
    assert {c.name: c.status for c in checks}["tls:example.com:443"] == "warn"

    expired = evaluate_certificate(
        make_certificate(
            rsa_key,
            sans=["example.com"],
            not_before=now - timedelta(days=40),
            not_after=now - timedelta(days=1),
        ),
        "example.com",
        443,
        now=now,
        trusted=False,
        trust_error="certificate has expired",
    )
    findings, _checks = _findings(tls_results=[expired])
    assert _codes(findings) == ["tls_expired"]

    mismatch = evaluate_certificate(
        make_certificate(
            rsa_key, sans=["other.example"], not_before=now, not_after=now + timedelta(days=90)
        ),
        "example.com",
        443,
        now=now,
        trusted=False,
        trust_error="hostname mismatch",
    )
    findings, _checks = _findings(tls_results=[mismatch])
    assert _codes(findings) == ["tls_hostname_mismatch"]

    untrusted = evaluate_certificate(
        make_certificate(
            rsa_key, sans=["example.com"], not_before=now, not_after=now + timedelta(days=90)
        ),
        "example.com",
        443,
        now=now,
        trusted=False,
        trust_error="self-signed certificate",
    )
    findings, _checks = _findings(tls_results=[untrusted])
    assert _codes(findings) == ["tls_untrusted"]

    wall = datetime.now(UTC)
    future = evaluate_certificate(
        make_certificate(
            rsa_key,
            sans=["example.com"],
            not_before=wall + timedelta(days=2),
            not_after=wall + timedelta(days=90),
        ),
        "example.com",
        443,
        now=wall,
        trusted=False,
        trust_error="certificate is not yet valid",
    )
    findings, _checks = _findings(tls_results=[future])
    assert "tls_not_yet_valid" in _codes(findings)
    assert "tls_untrusted" not in _codes(findings)


def test_unreachable_tls_and_verification_skipped():
    down = TlsResult(
        host="example.com",
        port=443,
        trusted=None,
        hostname_match=None,
        issuer=None,
        subject=None,
        sans=[],
        not_before=None,
        not_after=None,
        days_remaining=None,
        error="connection refused",
    )
    findings, _checks = _findings(tls_results=[down], probes=[])
    assert _codes(findings) == ["tls_error"]

    probe = _probe("https://example.com/", verification_disabled=True)
    findings, checks = _findings(probes=[probe])
    assert "tls_verify_skipped" in _codes(findings)
    assert {c.name: c.status for c in checks}["url:https://example.com/"] == "warn"


def test_single_landing_skips_consistency():
    _findings_out, checks = _findings()
    assert {c.name: c.status for c in checks}["consistency"] == "skip"


def _hsts(**overrides) -> HstsPolicy:
    policy = HstsPolicy(
        raw="max-age=31536000; includeSubDomains",
        max_age=HSTS_MIN_MAX_AGE,
        include_subdomains=True,
        preload=False,
        valid=True,
    )
    for key, value in overrides.items():
        setattr(policy, key, value)
    return policy


def test_valid_hsts_is_not_a_finding():
    findings, checks = _findings(
        probes=[
            _probe("http://example.com/", final="https://example.com/", hsts=_hsts()),
            _probe("https://example.com/", hsts=_hsts(preload=True)),
        ]
    )
    assert findings == []
    assert {c.name: c.status for c in checks}["url:https://example.com/"] == "pass"


def test_hsts_missing_short_and_invalid_are_warnings():
    missing, checks = _findings(
        probes=[
            _probe(
                "http://example.com/",
                final="https://example.com/",
                hsts=_hsts(raw=None, max_age=None, include_subdomains=False, valid=False),
            )
        ]
    )
    assert _codes(missing) == ["hsts_missing"]
    assert "final https://example.com/" in missing[0].message
    assert {c.name: c.status for c in checks}["url:http://example.com/"] == "warn"
    summary = summarize(checks)
    assert summary.status == "warn"
    assert summary.failures == 0
    assert summary.warnings == 1

    short, _checks = _findings(
        probes=[_probe("https://example.com/", hsts=_hsts(raw="max-age=86400", max_age=86400))]
    )
    assert _codes(short) == ["hsts_short_max_age"]
    assert "86400" in short[0].message
    assert short[0].details == ["max-age=86400"]

    zero, _checks = _findings(
        probes=[_probe("https://example.com/", hsts=_hsts(raw="max-age=0", max_age=0))]
    )
    assert _codes(zero) == ["hsts_short_max_age"]
    assert "0 seconds" in zero[0].message

    exact, _checks = _findings(
        probes=[
            _probe(
                "https://example.com/",
                hsts=_hsts(raw="max-age=31536000", include_subdomains=False, preload=False),
            )
        ]
    )
    assert exact == []

    invalid, _checks = _findings(
        probes=[
            _probe(
                "https://example.com/",
                hsts=_hsts(
                    raw="includeSubDomains",
                    max_age=None,
                    include_subdomains=True,
                    valid=False,
                ),
            )
        ]
    )
    assert _codes(invalid) == ["hsts_invalid"]
    assert invalid[0].details == ["includeSubDomains"]


def test_http_error_and_missing_hsts_fail_the_url_check():
    findings, checks = _findings(
        probes=[
            _probe(
                "https://example.com/",
                status=404,
                hsts=_hsts(raw=None, max_age=None, include_subdomains=False, valid=False),
            )
        ]
    )
    assert _codes(findings) == ["http_error_status", "hsts_missing"]
    assert {c.name: c.status for c in checks}["url:https://example.com/"] == "fail"


def test_hsts_not_evaluated_does_not_warn():
    findings, _checks = _findings(probes=[_probe("https://example.com/")])
    assert findings == []
