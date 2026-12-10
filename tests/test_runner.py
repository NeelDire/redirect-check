import httpx

from redirect_check.certs import empty_tls
from redirect_check.models import Settings, TargetPlan, TlsResult
from redirect_check.runner import execute


def _plan() -> TargetPlan:
    return TargetPlan(
        target="example.com",
        registrable_domain="example.com",
        hosts=["example.com"],
        urls=["http://example.com/", "https://example.com/"],
        dns_hosts=["example.com"],
        tls_endpoints=[("example.com", 443)],
        checked_apex_and_www=False,
    )


def _settings(**overrides) -> Settings:
    settings = Settings(concurrency=1, timeout=5)
    for key, value in overrides.items():
        setattr(settings, key, value)
    return settings


def _tls_ok(host: str, port: int, timeout: float) -> TlsResult:
    return TlsResult(
        host=host,
        port=port,
        trusted=True,
        hostname_match=True,
        issuer="Example CA",
        subject=host,
        sans=[host],
        not_before="2020-01-01T00:00:00Z",
        not_after="2030-01-01T00:00:00Z",
        days_remaining=400,
    )


def test_runner_follows_redirects_and_counts_passing_checks():
    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == "cloudflare-dns.com":
            rtype = request.url.params["type"]
            answers = {
                "A": [{"type": 1, "TTL": 30, "data": "192.0.2.10"}],
                "NS": [{"type": 2, "TTL": 30, "data": "ns.example."}],
            }
            return httpx.Response(200, json={"Status": 0, "Answer": answers.get(rtype, [])})
        if str(request.url) == "http://example.com/":
            return httpx.Response(301, headers={"location": "https://example.com/"})
        if str(request.url) == "https://example.com/":
            return httpx.Response(
                200,
                headers={
                    "strict-transport-security": "max-age=31536000; includeSubDomains; preload"
                },
            )
        return httpx.Response(404)

    report = execute(
        [_plan()],
        _settings(),
        transport=httpx.MockTransport(handler),
        tls_fetch=_tls_ok,
    )
    target = report.targets[0]
    assert target.summary.status == "pass"
    assert target.summary.failures == 0
    https = next(probe for probe in target.probes if probe.url.startswith("https"))
    http = next(probe for probe in target.probes if probe.url.startswith("http://"))
    assert [hop.status for hop in http.hops] == [301, 200]
    assert https.final_status == 200
    assert https.hsts is not None and https.hsts.valid is True
    assert https.hsts.max_age == 31536000
    assert https.hsts.include_subdomains is True
    assert https.hsts.preload is True
    assert http.hsts is not None and http.hsts.raw == https.hsts.raw
    assert report.options.hsts is True
    assert not any(finding.code.startswith("hsts_") for finding in target.findings)
    assert report.summary.passed == target.summary.passed
    assert {record.rtype: record.values for record in target.dns}["A"] == ["192.0.2.10"]


def test_runner_retries_https_when_certificate_verification_fails():
    calls = {"https": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "cloudflare-dns.com":
            return httpx.Response(
                200, json={"Status": 0, "Answer": [{"type": 1, "TTL": 5, "data": "192.0.2.10"}]}
            )
        if request.url.scheme == "http":
            return httpx.Response(200)
        calls["https"] += 1
        if calls["https"] == 1:
            raise httpx.ConnectError("certificate verify failed: self-signed certificate")
        return httpx.Response(200)

    report = execute(
        [_plan()],
        _settings(),
        transport=httpx.MockTransport(handler),
        tls_fetch=lambda host, port, timeout: empty_tls(host, port, error="connection refused"),
    )
    https = next(probe for probe in report.targets[0].probes if probe.url.startswith("https"))
    http = next(probe for probe in report.targets[0].probes if probe.url.startswith("http://"))
    assert https.verification_disabled is True
    assert https.final_status == 200
    assert https.hsts is not None and https.hsts.raw is None
    assert http.hsts is None
    codes = {finding.code for finding in report.targets[0].findings}
    assert "tls_verify_skipped" in codes
    assert "tls_error" in codes
    assert "hsts_missing" in codes
    assert report.targets[0].summary.failures > 0


def test_explain_skip_is_attached_without_a_key():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.x.ai":
            raise AssertionError("explain should not be called")
        return httpx.Response(200, json={"Status": 0})

    report = execute(
        [_plan()],
        _settings(explain=True, api_key="", dns_mode="doh"),
        transport=httpx.MockTransport(handler),
        tls_fetch=_tls_ok,
    )
    assert report.explain is not None
    assert report.explain.skipped is True
    assert report.options.dns == "doh"
    assert "api_key" not in report.to_dict()["options"]


def _site(sts: str | None):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "cloudflare-dns.com":
            return httpx.Response(
                200, json={"Status": 0, "Answer": [{"type": 1, "TTL": 5, "data": "192.0.2.10"}]}
            )
        if request.url.scheme == "http":
            return httpx.Response(301, headers={"location": "https://example.com/"})
        headers = {} if sts is None else {"strict-transport-security": sts}
        return httpx.Response(200, headers=headers)

    return handler


def test_missing_or_short_hsts_warns_and_can_be_turned_off():
    missing = execute(
        [_plan()],
        _settings(),
        transport=httpx.MockTransport(_site(None)),
        tls_fetch=_tls_ok,
    )
    target = missing.targets[0]
    assert target.summary.failures == 0
    assert target.summary.status == "warn"
    assert missing.summary.failures == 0
    codes = [finding.code for finding in target.findings]
    assert codes.count("hsts_missing") == 2
    assert target.summary.warnings == 2

    short = execute(
        [_plan()],
        _settings(),
        transport=httpx.MockTransport(_site("max-age=3600")),
        tls_fetch=_tls_ok,
    )
    short_codes = [finding.code for finding in short.targets[0].findings]
    assert short_codes.count("hsts_short_max_age") == 2
    assert short.targets[0].summary.failures == 0
    assert short.targets[0].summary.status == "warn"

    skipped = execute(
        [_plan()],
        _settings(hsts=False),
        transport=httpx.MockTransport(_site(None)),
        tls_fetch=_tls_ok,
    )
    assert skipped.options.hsts is False
    assert skipped.targets[0].summary.status == "pass"
    assert all(probe.hsts is None for probe in skipped.targets[0].probes)
    assert skipped.targets[0].findings == []
