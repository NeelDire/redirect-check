import json
from pathlib import Path

import httpx
from jsonschema import Draft202012Validator

from redirect_check.models import Settings, TargetPlan
from redirect_check.runner import execute
from tests.conftest import sample_report
from tests.test_runner import _tls_ok

SCHEMA = json.loads(Path("schema/output.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)


def test_schema_accepts_a_rendered_report_and_a_mocked_run():
    VALIDATOR.validate(sample_report().to_dict())

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "cloudflare-dns.com":
            return httpx.Response(
                200, json={"Status": 0, "Answer": [{"type": 1, "TTL": 5, "data": "192.0.2.1"}]}
            )
        return httpx.Response(200)

    plan = TargetPlan(
        target="example.com",
        registrable_domain="example.com",
        hosts=["example.com"],
        urls=["https://example.com/"],
        dns_hosts=["example.com"],
        tls_endpoints=[("example.com", 443)],
        checked_apex_and_www=False,
    )
    report = execute(
        [plan],
        Settings(concurrency=1, timeout=5, expect="https://example.com/"),
        transport=httpx.MockTransport(handler),
        tls_fetch=_tls_ok,
    )
    payload = report.to_dict()
    VALIDATOR.validate(payload)
    assert payload["explain"] is None
    assert payload["options"]["hsts"] is True
    probe = payload["targets"][0]["probes"][0]
    assert probe["hsts"] == {
        "raw": None,
        "max_age": None,
        "include_subdomains": False,
        "preload": False,
        "valid": False,
    }


def test_schema_accepts_a_parsed_hsts_header():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "cloudflare-dns.com":
            return httpx.Response(
                200, json={"Status": 0, "Answer": [{"type": 1, "TTL": 5, "data": "192.0.2.1"}]}
            )
        return httpx.Response(
            200,
            headers={"strict-transport-security": "max-age=31536000; includeSubDomains; preload"},
        )

    plan = TargetPlan(
        target="example.com",
        registrable_domain="example.com",
        hosts=["example.com"],
        urls=["https://example.com/"],
        dns_hosts=["example.com"],
        tls_endpoints=[("example.com", 443)],
        checked_apex_and_www=False,
    )
    report = execute(
        [plan],
        Settings(concurrency=1, timeout=5, hsts=True),
        transport=httpx.MockTransport(handler),
        tls_fetch=_tls_ok,
    )
    payload = report.to_dict()
    VALIDATOR.validate(payload)
    assert payload["targets"][0]["probes"][0]["hsts"] == {
        "raw": "max-age=31536000; includeSubDomains; preload",
        "max_age": 31536000,
        "include_subdomains": True,
        "preload": True,
        "valid": True,
    }
