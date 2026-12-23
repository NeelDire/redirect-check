"""Turn CLI arguments into the hosts and URLs that will be probed."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from publicsuffix2 import get_sld, get_tld

from redirect_check.models import TargetPlan
from redirect_check.urls import display_host, format_url, is_ip

_LABEL = re.compile(r"[a-z0-9-]+")


class TargetError(ValueError):
    """The user passed a target this tool will not check."""


def parse_targets(
    raws: list[str],
    *,
    include_www: bool,
    expects: list[str | None] | None = None,
) -> list[TargetPlan]:
    if expects is None:
        expects = [None] * len(raws)
    if len(expects) != len(raws):
        raise TargetError("each target must have a matching expected URL slot")
    plans: list[TargetPlan] = []
    errors: list[str] = []
    for raw, expect in zip(raws, expects, strict=True):
        try:
            plans.append(parse_target(raw, include_www=include_www, expect=expect))
        except TargetError as exc:
            errors.append(str(exc))
    if errors:
        raise TargetError("\n".join(errors))
    return plans


def parse_target(raw: str, *, include_www: bool, expect: str | None = None) -> TargetPlan:
    text = raw.strip()
    if not text:
        raise TargetError("empty target")
    if "://" in text:
        plan = _from_url(text, include_www=include_www)
    elif "/" in text or "\\" in text or any(c.isspace() for c in text):
        raise TargetError(
            f"{raw!r} is not a bare domain or an absolute URL. "
            "Use example.com or https://example.com/path."
        )
    else:
        host, port = _split_host_port(text)
        host = _validate_host(host, original=raw)
        plan = _plan_site(text, host, port, include_www=include_www)
    plan.expect = expect
    return plan


def _from_url(raw: str, *, include_www: bool) -> TargetPlan:
    parts = urlsplit(raw.strip())
    if parts.scheme.lower() not in {"http", "https"}:
        raise TargetError(f"{raw!r} uses scheme {parts.scheme!r}; only http and https are checked")
    if parts.username or parts.password:
        raise TargetError(f"{raw!r} contains a username or password, which is not supported")
    if not parts.hostname:
        raise TargetError(f"{raw!r} has no host")
    host = _validate_host(parts.hostname, original=raw)
    port = parts.port
    path = parts.path or "/"
    is_root = path in {"", "/"} and not parts.query
    if is_root:
        return _plan_site(raw.strip(), host, port, include_www=include_www)
    urls = [format_url(scheme, host, port, path, parts.query) for scheme in ("http", "https")]
    tls_port = port if port else 443
    return TargetPlan(
        target=raw.strip(),
        registrable_domain=_registrable(host),
        hosts=[host],
        urls=urls,
        dns_hosts=[] if is_ip(host) else [host],
        tls_endpoints=[(host, tls_port)],
        checked_apex_and_www=False,
    )


def _plan_site(original: str, host: str, port: int | None, *, include_www: bool) -> TargetPlan:
    tls_port = port if port else 443
    if is_ip(host) or host == "localhost":
        urls = [format_url(scheme, host, port, "/", "") for scheme in ("http", "https")]
        return TargetPlan(
            target=original,
            registrable_domain=None,
            hosts=[host],
            urls=urls,
            dns_hosts=[] if is_ip(host) else [host],
            tls_endpoints=[(host, tls_port)],
            checked_apex_and_www=False,
        )
    hosts, expanded = _hosts(host, include_www=include_www)
    urls: list[str] = []
    for name in hosts:
        for scheme in ("http", "https"):
            urls.append(format_url(scheme, name, port, "/", ""))
    return TargetPlan(
        target=original,
        registrable_domain=_registrable(host),
        hosts=hosts,
        urls=urls,
        dns_hosts=list(hosts),
        tls_endpoints=[(name, tls_port) for name in hosts],
        checked_apex_and_www=expanded,
    )


def _hosts(host: str, *, include_www: bool) -> tuple[list[str], bool]:
    registrable = _registrable(host)
    if registrable is None:
        raise TargetError(f"{host} is a public suffix, not a registrable domain")
    apex_pair = host == registrable or host == f"www.{registrable}"
    if include_www and apex_pair:
        return [registrable, f"www.{registrable}"], True
    return [host], False


def _registrable(host: str) -> str | None:
    """eTLD+1, or None for an IP or a public suffix such as ``co.uk``."""
    if is_ip(host) or host == "localhost":
        return None
    try:
        sld = get_sld(host)
        tld = get_tld(host)
    except Exception as exc:
        raise TargetError(f"{host} is not a domain name ({exc})") from exc
    if not sld or not tld or sld == tld:
        return None
    return display_host(sld)


def _validate_host(host: str, *, original: str) -> str:
    try:
        host = display_host(host)
    except UnicodeError as exc:
        raise TargetError(f"{original!r} has an invalid host") from exc
    if not host:
        raise TargetError(f"{original!r} has an empty host")
    if is_ip(host) or host == "localhost":
        return host
    if len(host) > 253:
        raise TargetError(f"{host} is longer than a DNS name allows")
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise TargetError(f"{original!r} has an invalid host") from exc
    for label in ascii_host.split("."):
        if not label or len(label) > 63 or label.startswith("-") or label.endswith("-"):
            raise TargetError(f"{host} is not a valid domain name")
        if not _LABEL.fullmatch(label):
            raise TargetError(f"{host} is not a valid domain name")
    return host


def _split_host_port(raw: str) -> tuple[str, int | None]:
    text = raw.strip()
    if text.startswith("["):
        host, sep, rest = text[1:].partition("]")
        if not sep:
            raise TargetError(f"{raw!r} has an unclosed IPv6 bracket")
        if not rest:
            return host, None
        if rest.startswith(":") and rest[1:].isdigit():
            return host, _port(int(rest[1:]), raw)
        raise TargetError(f"{raw!r} is not a host or host:port")
    if text.count(":") == 1:
        host, port_text = text.rsplit(":", 1)
        if port_text.isdigit():
            return host, _port(int(port_text), raw)
    if ":" in text:
        # Bare IPv6 without brackets. Require a URL or [addr] so the port is unambiguous.
        try:
            ipaddress.ip_address(text)
        except ValueError:
            raise TargetError(
                f"{raw!r} looks like an IPv6 address. Use [{text}] or an http(s) URL."
            ) from None
        return text, None
    return text, None


def _port(value: int, raw: str) -> int:
    if not 1 <= value <= 65535:
        raise TargetError(f"{raw!r} has a port outside 1-65535")
    return value
