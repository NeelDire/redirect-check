"""URL normalization for loop detection and destination comparison."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit, urlunsplit

from redirect_check.models import ProbeResult


def display_host(host: str) -> str:
    """Lowercase a host and decode punycode when it is a domain."""
    host = host.strip().rstrip(".").lower()
    if not host:
        return host
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        pass
    try:
        return host.encode("ascii").decode("idna")
    except UnicodeError:
        return host


def query_name(host: str) -> str:
    """Name to send to DNS: an IP, or the IDNA A-label form of a domain."""
    host = host.strip().rstrip(".").lower()
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        pass
    return host.encode("idna").decode("ascii")


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _split(url: str):
    parts = urlsplit(url.strip())
    host = parts.hostname.lower() if parts.hostname else ""
    if host:
        host = display_host(host)
    port = parts.port
    scheme = parts.scheme.lower()
    if port is not None and (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        port = None
    path = parts.path or "/"
    return scheme, host, port, path, parts.query


def _netloc(host: str, port: int | None) -> str:
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    return netloc


def loop_key(url: str) -> str:
    """Identity of a redirect hop.

    Scheme and host are case-insensitive, default ports and fragments are
    ignored, and an empty path is `/`. Other trailing slashes are preserved so
    a `/path` → `/path/` redirect is not reported as a loop.
    """
    scheme, host, port, path, query = _split(url)
    return urlunsplit((scheme, _netloc(host, port), path, query, ""))


def canonical_url(url: str) -> str:
    """Destination identity used for comparisons and --expect.

    Same rules as :func:`loop_key`, and a trailing slash on a non-root path is
    removed so ``/docs`` and ``/docs/`` count as the same landing page.
    """
    scheme, host, port, path, query = _split(url)
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    return urlunsplit((scheme, _netloc(host, port), path, query, ""))


def format_url(scheme: str, host: str, port: int | None, path: str, query: str) -> str:
    default = 80 if scheme == "http" else 443
    shown_port = port if port not in (None, default) else None
    path = path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return urlunsplit((scheme, _netloc(host, shown_port), path, query, ""))


def host_of(url: str) -> str | None:
    parts = urlsplit(url)
    if not parts.hostname:
        return None
    return display_host(parts.hostname)


def landed(probe: ProbeResult) -> bool:
    """True when the probe received a final HTTP status that is safe to compare."""
    return (
        probe.final_url is not None
        and probe.final_status is not None
        and not probe.loop
        and not probe.too_many_hops
        and not probe.error
    )
