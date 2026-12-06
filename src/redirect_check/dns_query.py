"""DNS lookups over HTTPS (default) or the system resolver."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Callable
from typing import Any

import httpx

from redirect_check.models import DnsRecord
from redirect_check.urls import display_host, query_name

RECORD_TYPES = ("NS", "A", "AAAA", "CNAME")

DOH_ENDPOINTS = {
    "cloudflare": "https://cloudflare-dns.com/dns-query",
    "google": "https://dns.google/resolve",
}

RCODES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

TYPE_CODES = {"A": 1, "NS": 2, "CNAME": 5, "AAAA": 28}
CODE_TYPES = {code: name for name, code in TYPE_CODES.items()}

ResolveFn = Callable[[str, str], Any]


def resolver_label(mode: str, provider: str, doh_url: str | None) -> str:
    if mode == "system":
        servers = system_nameservers()
        if servers:
            return "system resolver (" + ", ".join(servers) + ")"
        return "system resolver"
    if doh_url:
        return f"DNS over HTTPS ({doh_url})"
    names = {"cloudflare": "Cloudflare", "google": "Google"}
    return f"{names.get(provider, provider)} DNS over HTTPS"


def system_nameservers() -> list[str]:
    import dns.resolver

    try:
        return [str(item) for item in dns.resolver.Resolver().nameservers]
    except Exception:
        return []


def endpoint_for(provider: str, doh_url: str | None) -> str:
    if doh_url:
        return doh_url
    try:
        return DOH_ENDPOINTS[provider]
    except KeyError as exc:
        known = ", ".join(sorted(DOH_ENDPOINTS))
        raise ValueError(f"unknown DoH provider {provider!r}; choose from {known}") from exc


async def resolve_host(
    client: httpx.AsyncClient,
    host: str,
    *,
    mode: str,
    provider: str,
    doh_url: str | None,
    timeout: float,
    system_resolve: ResolveFn | None = None,
) -> list[DnsRecord]:
    if mode == "system":
        return await asyncio.to_thread(
            resolve_host_system, host, timeout=timeout, resolve=system_resolve
        )
    records = await asyncio.gather(
        *[
            query_doh(client, host, rtype, provider=provider, doh_url=doh_url, timeout=timeout)
            for rtype in RECORD_TYPES
        ]
    )
    return list(records)


def resolve_host_system(
    host: str,
    *,
    timeout: float,
    resolve: ResolveFn | None = None,
) -> list[DnsRecord]:
    import dns.exception
    import dns.resolver

    resolve_fn = resolve
    if resolve_fn is None:
        resolver = dns.resolver.Resolver()
        resolver.timeout = timeout
        resolver.lifetime = timeout

        def resolve_fn(name: str, rdtype: str):
            return resolver.resolve(name, rdtype, lifetime=timeout)

    records: list[DnsRecord] = []
    qname = query_name(host)
    for rtype in RECORD_TYPES:
        try:
            answer = resolve_fn(qname, rtype)
        except dns.resolver.NXDOMAIN:
            records.append(DnsRecord(host, rtype, [], None, "NXDOMAIN"))
            continue
        except dns.resolver.NoAnswer:
            records.append(DnsRecord(host, rtype, [], None, "NOERROR"))
            continue
        except dns.exception.Timeout:
            records.append(DnsRecord(host, rtype, [], None, "ERROR", "timed out"))
            continue
        except Exception as exc:
            records.append(DnsRecord(host, rtype, [], None, "ERROR", _one_line(exc)))
            continue
        rrset = getattr(answer, "rrset", None)
        ttl = rrset.ttl if rrset is not None else None
        owner = getattr(rrset, "name", None)
        if owner is not None and display_host(str(owner)) != display_host(host):
            records.append(DnsRecord(host, rtype, [], ttl, "NOERROR"))
            continue
        values: list[str] = []
        for rdata in answer:
            cleaned = _clean_value(rtype, rdata.to_text())
            if cleaned and cleaned not in values:
                values.append(cleaned)
        records.append(DnsRecord(host, rtype, values, ttl, "NOERROR"))
    return records


async def query_doh(
    client: httpx.AsyncClient,
    host: str,
    rtype: str,
    *,
    provider: str,
    doh_url: str | None,
    timeout: float,
) -> DnsRecord:
    url = endpoint_for(provider, doh_url)
    params = {"name": query_name(host), "type": rtype}
    headers = {"accept": "application/dns-json"}
    try:
        response = await client.get(url, params=params, headers=headers, timeout=timeout)
    except Exception as exc:
        return DnsRecord(host, rtype, [], None, "ERROR", _one_line(exc))
    if response.status_code != 200:
        detail = " ".join(response.text.split())[:160]
        message = f"DoH HTTP {response.status_code}"
        if detail:
            message = f"{message}: {detail}"
        return DnsRecord(host, rtype, [], None, "ERROR", message)
    try:
        payload = response.json()
    except Exception:
        return DnsRecord(host, rtype, [], None, "ERROR", "DoH response was not JSON")
    return parse_doh(host, rtype, payload)


def parse_doh(host: str, rtype: str, payload: dict) -> DnsRecord:
    if "Status" not in payload:
        return DnsRecord(host, rtype, [], None, "ERROR", "DoH response has no Status")
    try:
        code = int(payload["Status"])
    except (TypeError, ValueError):
        return DnsRecord(host, rtype, [], None, "ERROR", "DoH Status was not a number")
    status = RCODES.get(code, f"RCODE_{code}")
    values: list[str] = []
    ttls: list[int] = []
    for answer in payload.get("Answer") or []:
        if not isinstance(answer, dict):
            continue
        if CODE_TYPES.get(answer.get("type")) != rtype:
            continue
        owner = answer.get("name")
        if owner and display_host(str(owner)) != display_host(host):
            # A CNAME chase can return the target's A or NS records. Those belong
            # to the target name, which is queried on its own when it is in scope.
            continue
        cleaned = _clean_value(rtype, str(answer.get("data", "")))
        if cleaned and cleaned not in values:
            values.append(cleaned)
        if "TTL" in answer:
            with contextlib.suppress(TypeError, ValueError):
                ttls.append(int(answer["TTL"]))
    ttl = min(ttls) if ttls else None
    if values:
        return DnsRecord(host, rtype, values, ttl, "NOERROR")
    if status == "NOERROR":
        return DnsRecord(host, rtype, [], ttl, "NOERROR")
    if status == "NXDOMAIN":
        return DnsRecord(host, rtype, [], ttl, "NXDOMAIN")
    return DnsRecord(host, rtype, [], ttl, "ERROR", status)


def _clean_value(rtype: str, value: str) -> str:
    text = value.strip().strip('"')
    if rtype in {"NS", "CNAME"}:
        return display_host(text)
    return text


def _one_line(exc: BaseException) -> str:
    return " ".join(str(exc).split())[:300] or exc.__class__.__name__
