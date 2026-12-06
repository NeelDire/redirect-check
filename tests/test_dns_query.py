import asyncio

import dns.resolver
import httpx

from redirect_check.dns_query import endpoint_for, parse_doh, query_doh, resolve_host_system


def test_endpoint_for_known_providers_and_override():
    assert endpoint_for("cloudflare", None) == "https://cloudflare-dns.com/dns-query"
    assert endpoint_for("google", None) == "https://dns.google/resolve"
    assert (
        endpoint_for("cloudflare", "https://dns.example/dns-query")
        == "https://dns.example/dns-query"
    )


def test_parse_doh_keeps_only_the_requested_type_and_strips_dots():
    payload = {
        "Status": 0,
        "Answer": [
            {"name": "www.example.com", "type": 5, "TTL": 300, "data": "example.com."},
            {"name": "example.com", "type": 1, "TTL": 60, "data": "93.184.216.34"},
            {"name": "www.example.com", "type": 1, "TTL": 15, "data": "192.0.2.9"},
        ],
    }
    # The apex address came back from a CNAME chase. It is not a record of www.
    chased = parse_doh("www.example.com", "A", payload)
    assert chased.values == ["192.0.2.9"]
    assert chased.ttl == 15
    alias = parse_doh("www.example.com", "CNAME", payload)
    assert alias.values == ["example.com"]
    apex = parse_doh("example.com", "A", payload)
    assert apex.values == ["93.184.216.34"]


def test_parse_doh_nxdomain_and_servfail():
    nx = parse_doh("missing.example", "A", {"Status": 3})
    assert nx.status == "NXDOMAIN"
    assert nx.values == []
    failed = parse_doh("example.com", "A", {"Status": 2})
    assert failed.status == "ERROR"
    assert failed.error == "SERVFAIL"


def test_query_doh_sends_json_accept_and_type():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["accept"] = request.headers["accept"]
        return httpx.Response(
            200, json={"Status": 0, "Answer": [{"type": 2, "TTL": 10, "data": "ns.example."}]}
        )

    async def go():
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            return await query_doh(
                client,
                "example.com",
                "NS",
                provider="cloudflare",
                doh_url=None,
                timeout=5,
            )

    record = asyncio.run(go())
    assert record.values == ["ns.example"]
    assert "name=example.com" in seen["url"]
    assert "type=NS" in seen["url"]
    assert seen["url"].startswith("https://cloudflare-dns.com/dns-query")
    assert seen["accept"] == "application/dns-json"


def test_system_resolver_maps_answers_and_nxdomain():
    def resolve(name, rtype):
        assert name == "example.com"
        if rtype == "A":
            return _Answer(["93.184.216.34"])
        if rtype == "AAAA":
            raise dns.resolver.NoAnswer()
        if rtype == "CNAME":
            raise dns.resolver.NXDOMAIN()
        if rtype == "NS":
            raise dns.resolver.NoNameservers()
        raise AssertionError(rtype)

    records = {
        item.rtype: item for item in resolve_host_system("example.com", timeout=1, resolve=resolve)
    }
    assert records["A"].values == ["93.184.216.34"]
    assert records["AAAA"].status == "NOERROR"
    assert records["CNAME"].status == "NXDOMAIN"
    assert records["NS"].status == "ERROR"


class _Answer:
    def __init__(self, values, ttl=30):
        self._values = values
        self.rrset = type("RR", (), {"ttl": ttl})()

    def __iter__(self):
        return iter(_Rdata(value) for value in self._values)


class _Rdata:
    def __init__(self, text):
        self.text = text

    def to_text(self):
        return self.text
