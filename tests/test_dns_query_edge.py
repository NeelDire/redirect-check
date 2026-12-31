"""DNS-over-HTTPS and system-resolver error paths, all offline."""

from __future__ import annotations

import asyncio
from unittest.mock import patch

import dns.exception
import dns.resolver
import httpx
import pytest

from redirect_check.dns_query import (
    endpoint_for,
    parse_doh,
    query_doh,
    resolve_host,
    resolve_host_system,
    resolver_label,
    system_nameservers,
)


def test_endpoint_for_rejects_an_unknown_provider():
    with pytest.raises(ValueError, match="unknown DoH provider"):
        endpoint_for("quad9", None)


def test_resolver_label_for_doh_override_and_system(monkeypatch):
    assert resolver_label("doh", "cloudflare", None) == "Cloudflare DNS over HTTPS"
    assert resolver_label("doh", "google", None) == "Google DNS over HTTPS"
    assert (
        resolver_label("doh", "cloudflare", "https://dns.example/dns-query")
        == "DNS over HTTPS (https://dns.example/dns-query)"
    )
    monkeypatch.setattr(
        "redirect_check.dns_query.system_nameservers", lambda: ["192.0.2.53", "192.0.2.54"]
    )
    assert resolver_label("system", "cloudflare", None) == (
        "system resolver (192.0.2.53, 192.0.2.54)"
    )
    monkeypatch.setattr("redirect_check.dns_query.system_nameservers", lambda: [])
    assert resolver_label("system", "cloudflare", None) == "system resolver"


def test_system_nameservers_returns_empty_on_resolver_failure():
    with patch("dns.resolver.Resolver", side_effect=RuntimeError("no resolv.conf")):
        assert system_nameservers() == []


def test_parse_doh_rejects_missing_or_non_numeric_status():
    missing = parse_doh("example.com", "A", {})
    assert missing.status == "ERROR"
    assert missing.error == "DoH response has no Status"
    bad = parse_doh("example.com", "A", {"Status": "nope"})
    assert bad.status == "ERROR"
    assert bad.error == "DoH Status was not a number"
    unknown = parse_doh("example.com", "A", {"Status": 99})
    assert unknown.status == "ERROR"
    assert unknown.error == "RCODE_99"


def test_parse_doh_nodata_duplicates_and_invalid_ttl():
    empty = parse_doh("example.com", "AAAA", {"Status": 0})
    assert empty.status == "NOERROR"
    assert empty.values == []
    payload = {
        "Status": 0,
        "Answer": [
            "skip-me",
            {"name": "example.com.", "type": 2, "TTL": "bad", "data": "NS1.Example."},
            {"name": "example.com.", "type": 2, "TTL": 20, "data": "ns1.example."},
            {"name": "example.com.", "type": 2, "TTL": 10, "data": '"ns1.example."'},
            {"name": "other.example.", "type": 2, "TTL": 5, "data": "ns.other."},
        ],
    }
    record = parse_doh("example.com", "NS", payload)
    assert record.values == ["ns1.example"]
    assert record.ttl == 10
    assert record.status == "NOERROR"


def test_query_doh_http_error_non_json_and_transport_failure():
    def http_error(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="  upstream\nbusy  ")

    def not_json(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>nope</html>")

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timed out")

    async def run(handler):
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            return await query_doh(
                client,
                "example.com",
                "A",
                provider="cloudflare",
                doh_url=None,
                timeout=1,
            )

    failed = asyncio.run(run(http_error))
    assert failed.status == "ERROR"
    assert failed.error == "DoH HTTP 503: upstream busy"

    garbage = asyncio.run(run(not_json))
    assert garbage.status == "ERROR"
    assert garbage.error == "DoH response was not JSON"

    timed = asyncio.run(run(boom))
    assert timed.status == "ERROR"
    assert timed.error is not None
    assert "timed out" in timed.error.lower()


def test_query_doh_sends_punycode_for_idn_hosts():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["name"] = request.url.params["name"]
        return httpx.Response(200, json={"Status": 3})

    async def go():
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            return await query_doh(
                client,
                "münchen.de",
                "A",
                provider="google",
                doh_url=None,
                timeout=1,
            )

    record = asyncio.run(go())
    assert seen["name"] == "xn--mnchen-3ya.de"
    assert record.status == "NXDOMAIN"
    assert record.host == "münchen.de"


def test_resolve_host_doh_queries_every_record_type():
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        rtype = request.url.params["type"]
        seen.append(rtype)
        answers = {
            "A": [{"name": "example.com", "type": 1, "TTL": 30, "data": "192.0.2.10"}],
            "AAAA": [],
            "NS": [{"name": "example.com", "type": 2, "TTL": 30, "data": "ns.example."}],
            "CNAME": [],
        }
        return httpx.Response(200, json={"Status": 0, "Answer": answers[rtype]})

    async def go():
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            return await resolve_host(
                client,
                "example.com",
                mode="doh",
                provider="cloudflare",
                doh_url=None,
                timeout=1,
            )

    records = {item.rtype: item for item in asyncio.run(go())}
    assert set(seen) == {"NS", "A", "AAAA", "CNAME"}
    assert records["A"].values == ["192.0.2.10"]
    assert records["AAAA"].values == []
    assert records["AAAA"].status == "NOERROR"
    assert records["NS"].values == ["ns.example"]


def test_system_resolver_timeout_owner_mismatch_and_idn_query_name():
    seen: list[tuple[str, str]] = []

    def resolve(name, rtype):
        seen.append((name, rtype))
        if rtype == "A":
            return _Answer(["192.0.2.10"], owner="other.example.")
        if rtype == "AAAA":
            raise dns.exception.Timeout()
        if rtype == "CNAME":
            return _Answer(["target.example."], ttl=12)
        raise dns.resolver.NoAnswer()

    records = {
        item.rtype: item for item in resolve_host_system("München.de.", timeout=1, resolve=resolve)
    }
    assert {name for name, _rtype in seen} == {"xn--mnchen-3ya.de"}
    assert records["A"].values == []
    assert records["A"].status == "NOERROR"
    assert records["AAAA"].status == "ERROR"
    assert records["AAAA"].error == "timed out"
    assert records["CNAME"].values == ["target.example"]
    assert records["CNAME"].ttl == 12
    assert records["NS"].status == "NOERROR"
    assert records["NS"].values == []


def test_resolve_host_system_mode_uses_injected_resolver():
    def resolve(name, rtype):
        if rtype == "A":
            return _Answer(["192.0.2.8"])
        raise dns.resolver.NXDOMAIN()

    async def go():
        async with httpx.AsyncClient() as client:
            return await resolve_host(
                client,
                "example.com",
                mode="system",
                provider="cloudflare",
                doh_url=None,
                timeout=1,
                system_resolve=resolve,
            )

    records = {item.rtype: item for item in asyncio.run(go())}
    assert records["A"].values == ["192.0.2.8"]
    assert records["NS"].status == "NXDOMAIN"


def test_system_resolver_default_path_is_mocked(monkeypatch):
    class FakeResolver:
        def __init__(self):
            self.timeout = None
            self.lifetime = None
            self.nameservers = ["192.0.2.53"]

        def resolve(self, name, rdtype, lifetime=None):
            assert name == "example.com"
            if rdtype == "A":
                return _Answer(["192.0.2.10"])
            raise dns.resolver.NoAnswer()

    monkeypatch.setattr("dns.resolver.Resolver", FakeResolver)
    records = {item.rtype: item for item in resolve_host_system("example.com", timeout=2)}
    assert records["A"].values == ["192.0.2.10"]
    assert records["AAAA"].status == "NOERROR"


class _Answer:
    def __init__(self, values, ttl=30, owner=None):
        self._values = values
        ns = type("Name", (), {"__str__": lambda self: owner})() if owner else None
        self.rrset = type("RR", (), {"ttl": ttl, "name": ns})()

    def __iter__(self):
        return iter(_Rdata(value) for value in self._values)


class _Rdata:
    def __init__(self, text):
        self.text = text

    def to_text(self):
        return self.text
