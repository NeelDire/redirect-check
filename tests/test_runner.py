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
            return httpx.Response(200)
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
    assert https.verification_disabled is True
    assert https.final_status == 200
    codes = {finding.code for finding in report.targets[0].findings}
    assert "tls_verify_skipped" in codes
    assert "tls_error" in codes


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
