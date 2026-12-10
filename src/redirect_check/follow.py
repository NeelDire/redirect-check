"""Follow HTTP redirects one hop at a time, without downloading response bodies."""

from __future__ import annotations

import ssl
import time
from urllib.parse import urljoin, urlsplit

import httpx

from redirect_check.hsts import parse_strict_transport_security
from redirect_check.models import Hop, HstsPolicy, ProbeResult
from redirect_check.urls import loop_key

REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def elapsed_ms(start: float) -> int:
    return int((time.perf_counter() - start) * 1000)


async def follow_redirects(
    client: httpx.AsyncClient,
    url: str,
    *,
    max_hops: int,
    timeout: float,
    hsts: bool = True,
) -> ProbeResult:
    if max_hops < 1:
        raise ValueError("max_hops must be at least 1")
    hops: list[Hop] = []
    seen: set[str] = set()
    current = url
    loop = False
    too_many = False
    error: str | None = None
    final_sts: str | None = None
    saw_final = False
    started = time.perf_counter()

    for _ in range(max_hops):
        key = loop_key(current)
        if key in seen:
            loop = True
            error = f"redirect loop at {current}"
            break
        seen.add(key)
        hop, nxt, sts = await _one_hop(client, current, timeout)
        hops.append(hop)
        if hop.error:
            error = hop.error
            break
        if nxt is None:
            final_sts = sts
            saw_final = True
            break
        scheme = urlsplit(nxt).scheme.lower()
        if scheme not in {"http", "https"}:
            error = f"redirect uses unsupported scheme {scheme or '(none)'}"
            hop.error = error
            current = nxt
            break
        current = nxt
    else:
        last = hops[-1] if hops else None
        if last and last.location and last.status in REDIRECT_STATUSES and not last.error:
            too_many = True
            error = f"stopped after {max_hops} hops"

    final_url, final_status = _final(hops, current, loop, too_many)
    return ProbeResult(
        url=url,
        hops=hops,
        final_url=final_url,
        final_status=final_status,
        elapsed_ms=elapsed_ms(started),
        loop=loop,
        too_many_hops=too_many,
        error=error,
        hsts=_hsts_policy(hsts, saw_final, final_url, final_status, final_sts),
    )


def _hsts_policy(
    enabled: bool,
    saw_final: bool,
    final_url: str | None,
    final_status: int | None,
    header: str | None,
) -> HstsPolicy | None:
    if not enabled or not saw_final or final_status is None:
        return None
    if urlsplit(final_url or "").scheme.lower() != "https":
        return None
    return parse_strict_transport_security(header)


async def _one_hop(
    client: httpx.AsyncClient, url: str, timeout: float
) -> tuple[Hop, str | None, str | None]:
    started = time.perf_counter()
    try:
        async with client.stream("GET", url, timeout=timeout) as response:
            location = response.headers.get("location")
            sts = _first_header(response, "strict-transport-security")
            hop = Hop(
                url=str(response.url),
                status=response.status_code,
                location=location.strip() if location else None,
                elapsed_ms=elapsed_ms(started),
            )
    except Exception as exc:
        hop = Hop(
            url=url,
            status=None,
            location=None,
            elapsed_ms=elapsed_ms(started),
            error=format_transport_error(exc),
            tls_verify_failed=is_cert_verify_error(exc),
        )
        return hop, None, None

    if hop.status in REDIRECT_STATUSES:
        if not hop.location:
            hop.error = f"HTTP {hop.status} without a Location header"
            return hop, None, None
        return hop, urljoin(hop.url, hop.location), sts
    return hop, None, sts


def _first_header(response: httpx.Response, name: str) -> str | None:
    values = response.headers.get_list(name)
    if not values:
        return None
    return values[0]


def _final(
    hops: list[Hop], current: str, loop: bool, too_many: bool
) -> tuple[str | None, int | None]:
    if loop:
        return current, None
    if not hops:
        return None, None
    last = hops[-1]
    if last.error and last.status in REDIRECT_STATUSES:
        # A redirect we refused to follow (bad scheme, or no Location).
        if urlsplit(current).scheme.lower() not in {"http", "https"}:
            return current, None
        return last.url, None
    if too_many and last.location:
        return urljoin(last.url, last.location), None
    if last.status is None:
        return None, None
    return last.url, last.status


def is_cert_verify_error(exc: BaseException) -> bool:
    current: BaseException | None = exc
    seen: set[int] = set()
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, ssl.SSLCertVerificationError):
            return True
        text = str(current).lower()
        if "certificate verify failed" in text or "certificate_verify_failed" in text:
            return True
        current = current.__cause__ or current.__context__
    return False


def format_transport_error(exc: Exception) -> str:
    if isinstance(exc, httpx.TimeoutException):
        return "timed out"
    if isinstance(exc, httpx.InvalidURL):
        return "redirect target is not an HTTP URL"
    text = str(exc.__cause__ or exc)
    if "certificate verify failed:" in text:
        text = text.split("certificate verify failed:", 1)[1]
        text = text.split("(_ssl")[0]
        return "certificate verify failed: " + " ".join(text.split())[:240]
    return " ".join(text.split())[:300] or exc.__class__.__name__
