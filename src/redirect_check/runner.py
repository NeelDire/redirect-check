"""Run DNS, redirect, HSTS, and TLS checks for one or more targets."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable

import httpx

from redirect_check import USER_AGENT, __version__
from redirect_check.analyze import analyze_target, summarize
from redirect_check.certs import empty_tls, fetch_tls
from redirect_check.dns_query import RECORD_TYPES, resolve_host, resolver_label
from redirect_check.explain import explain_report
from redirect_check.follow import elapsed_ms, follow_redirects
from redirect_check.models import (
    DnsRecord,
    ExplainBlock,
    Options,
    ProbeResult,
    RunReport,
    Settings,
    TargetPlan,
    TargetReport,
    TlsResult,
)
from redirect_check.targets import parse_targets

TlsFetch = Callable[[str, int, float], TlsResult]


def check_domains(
    targets: list[str],
    *,
    dns: str = "doh",
    doh: str = "cloudflare",
    doh_url: str | None = None,
    timeout: float = 10.0,
    max_hops: int = 10,
    concurrency: int = 8,
    include_www: bool = True,
    expect: str | None = None,
    strict: bool = False,
    hsts: bool = True,
) -> RunReport:
    """Check domains or URLs and return the report. This does not print or call the xAI API."""
    plans = parse_targets(targets, include_www=include_www)
    settings = Settings(
        dns_mode=dns,
        doh_provider=doh,
        doh_url=doh_url,
        timeout=timeout,
        max_hops=max_hops,
        concurrency=concurrency,
        include_www=include_www,
        expect=expect,
        strict=strict,
        hsts=hsts,
    )
    return execute(plans, settings)


def execute(
    plans: list[TargetPlan],
    settings: Settings,
    *,
    transport: httpx.BaseTransport | None = None,
    tls_fetch: TlsFetch | None = None,
    system_resolve=None,
    explain_client: httpx.Client | None = None,
) -> RunReport:
    """Check every plan. Network calls use ``transport`` when tests inject one."""
    started = time.perf_counter()
    fetch = tls_fetch or fetch_tls
    targets = asyncio.run(
        _run(
            plans,
            settings,
            transport=transport,
            tls_fetch=fetch,
            system_resolve=system_resolve,
        )
    )
    report = RunReport(
        version=__version__,
        elapsed_ms=elapsed_ms(started),
        options=_options(settings),
        summary=summarize([check for target in targets for check in target.checks]),
        targets=targets,
    )
    if settings.explain:
        report.explain = _explain(report, settings, explain_client)
    return report


async def _run(
    plans: list[TargetPlan],
    settings: Settings,
    *,
    transport: httpx.BaseTransport | None,
    tls_fetch: TlsFetch,
    system_resolve,
) -> list[TargetReport]:
    trust_env = transport is None
    semaphore = asyncio.Semaphore(max(1, settings.concurrency))
    async with _async_client(
        transport, verify=True, timeout=settings.timeout, trust_env=trust_env
    ) as doh:
        reports = await asyncio.gather(
            *[
                _check_plan(
                    plan,
                    settings,
                    doh=doh,
                    semaphore=semaphore,
                    transport=transport,
                    trust_env=trust_env,
                    tls_fetch=tls_fetch,
                    system_resolve=system_resolve,
                )
                for plan in plans
            ]
        )
    return list(reports)


async def _check_plan(
    plan: TargetPlan,
    settings: Settings,
    *,
    doh: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
    transport: httpx.BaseTransport | None,
    trust_env: bool,
    tls_fetch: TlsFetch,
    system_resolve,
) -> TargetReport:
    started = time.perf_counter()

    async def lookup(host: str) -> list[DnsRecord]:
        async with semaphore:
            try:
                return await resolve_host(
                    doh,
                    host,
                    mode=settings.dns_mode,
                    provider=settings.doh_provider,
                    doh_url=settings.doh_url,
                    timeout=settings.timeout,
                    system_resolve=system_resolve,
                )
            except Exception as exc:
                message = " ".join(str(exc).split())[:300]
                return [
                    DnsRecord(host, rtype, [], None, "ERROR", message) for rtype in RECORD_TYPES
                ]

    async def probe(url: str) -> ProbeResult:
        async with semaphore:
            try:
                return await _probe(
                    url,
                    settings,
                    transport=transport,
                    trust_env=trust_env,
                )
            except Exception as exc:
                return ProbeResult(
                    url=url,
                    hops=[],
                    final_url=None,
                    final_status=None,
                    elapsed_ms=0,
                    error=" ".join(str(exc).split())[:300],
                )

    async def certificate(host: str, port: int) -> TlsResult:
        async with semaphore:
            try:
                return await asyncio.to_thread(tls_fetch, host, port, settings.timeout)
            except Exception as exc:
                return empty_tls(host, port, error=" ".join(str(exc).split())[:300])

    dns_groups, probes, tls_results = await asyncio.gather(
        asyncio.gather(*[lookup(host) for host in plan.dns_hosts]),
        asyncio.gather(*[probe(url) for url in plan.urls]),
        asyncio.gather(*[certificate(host, port) for host, port in plan.tls_endpoints]),
    )
    records = [record for group in dns_groups for record in group]
    findings, checks = analyze_target(
        hosts=plan.hosts,
        dns_hosts=plan.dns_hosts,
        records=records,
        probes=list(probes),
        tls_results=list(tls_results),
        expect=settings.expect,
    )
    return TargetReport(
        target=plan.target,
        registrable_domain=plan.registrable_domain,
        hosts=plan.hosts,
        checked_apex_and_www=plan.checked_apex_and_www,
        resolver=resolver_label(settings.dns_mode, settings.doh_provider, settings.doh_url),
        elapsed_ms=elapsed_ms(started),
        dns=records,
        probes=list(probes),
        tls=list(tls_results),
        findings=findings,
        checks=checks,
        summary=summarize(checks),
    )


async def _probe(
    url: str,
    settings: Settings,
    *,
    transport: httpx.BaseTransport | None,
    trust_env: bool,
) -> ProbeResult:
    async with _async_client(
        transport, verify=True, timeout=settings.timeout, trust_env=trust_env
    ) as client:
        result = await follow_redirects(
            client,
            url,
            max_hops=settings.max_hops,
            timeout=settings.timeout,
            hsts=settings.hsts,
        )
    if not _should_retry_without_verify(result):
        return result
    async with _async_client(
        transport, verify=False, timeout=settings.timeout, trust_env=trust_env
    ) as insecure:
        retried = await follow_redirects(
            insecure,
            url,
            max_hops=settings.max_hops,
            timeout=settings.timeout,
            hsts=settings.hsts,
        )
    if any(hop.status is not None for hop in retried.hops):
        retried.verification_disabled = True
        return retried
    return result


def _should_retry_without_verify(result: ProbeResult) -> bool:
    return result.url.startswith("https://") and any(hop.tls_verify_failed for hop in result.hops)


def _async_client(
    transport: httpx.BaseTransport | None,
    *,
    verify: bool,
    timeout: float,
    trust_env: bool,
) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=transport,
        verify=verify,
        timeout=httpx.Timeout(timeout),
        follow_redirects=False,
        headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        trust_env=trust_env,
        limits=httpx.Limits(max_connections=10, max_keepalive_connections=5),
    )


def _options(settings: Settings) -> Options:
    return Options(
        dns=settings.dns_mode,
        doh_provider=settings.doh_provider if settings.dns_mode == "doh" else None,
        doh_url=settings.doh_url,
        expect=settings.expect,
        max_hops=settings.max_hops,
        timeout_seconds=settings.timeout,
        include_www=settings.include_www,
        strict=settings.strict,
        hsts=settings.hsts,
    )


def _explain(report: RunReport, settings: Settings, client: httpx.Client | None) -> ExplainBlock:
    payload = report.to_dict()
    payload["explain"] = None
    if client is not None:
        return explain_report(
            payload,
            api_key=settings.api_key or "",
            model=settings.model,
            base_url=settings.api_base,
            timeout=60,
            client=client,
        )
    with httpx.Client(timeout=httpx.Timeout(60), trust_env=True) as owned:
        return explain_report(
            payload,
            api_key=settings.api_key or "",
            model=settings.model,
            base_url=settings.api_base,
            timeout=60,
            client=owned,
        )
