"""TLS certificate inspection.

The unverified handshake exists so a broken certificate can still be described.
Trust is a separate handshake that uses the platform trust store.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
from datetime import UTC, datetime

from cryptography import x509
from cryptography.x509.oid import NameOID

from redirect_check.models import TlsResult
from redirect_check.urls import display_host, is_ip

EXPIRING_WITHIN_DAYS = 30


def fetch_tls(host: str, port: int, timeout: float, now: datetime | None = None) -> TlsResult:
    now = now or datetime.now(UTC)
    try:
        cert = _read_peer_certificate(host, port, timeout)
    except Exception as exc:
        return empty_tls(host, port, error=format_socket_error(exc))
    trusted, trust_error = _check_trust(host, port, timeout)
    return evaluate_certificate(cert, host, port, now=now, trusted=trusted, trust_error=trust_error)


def empty_tls(host: str, port: int, *, error: str) -> TlsResult:
    return TlsResult(
        host=host,
        port=port,
        trusted=None,
        hostname_match=None,
        issuer=None,
        subject=None,
        sans=[],
        not_before=None,
        not_after=None,
        days_remaining=None,
        error=error,
    )


def evaluate_certificate(
    cert: x509.Certificate,
    host: str,
    port: int,
    *,
    now: datetime,
    trusted: bool | None,
    trust_error: str | None,
) -> TlsResult:
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    sans = _sans(cert)
    subject = _common_name(cert.subject)
    days = _days_remaining(not_after, now)
    return TlsResult(
        host=display_host(host),
        port=port,
        trusted=trusted,
        hostname_match=hostname_matches(cert, host),
        issuer=_issuer(cert.issuer),
        subject=subject,
        sans=sans,
        not_before=_iso(not_before),
        not_after=_iso(not_after),
        days_remaining=days,
        trust_error=trust_error,
    )


def hostname_matches(cert: x509.Certificate, host: str) -> bool:
    """Match a certificate to a host using SANs, falling back to the CN."""
    host = display_host(host)
    dns_names, ip_names = _san_pairs(cert)
    if is_ip(host):
        return ipaddress.ip_address(host) in ip_names
    if dns_names:
        return any(_dns_matches(pattern, host) for pattern in dns_names)
    cn = _common_name(cert.subject)
    return bool(cn) and _dns_matches(cn, host)


def _san_pairs(cert: x509.Certificate):
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return [], []
    dns_names = list(san.get_values_for_type(x509.DNSName))
    ip_names = list(san.get_values_for_type(x509.IPAddress))
    return dns_names, ip_names


def _dns_matches(pattern: str, host: str) -> bool:
    try:
        pattern_idna = display_host(pattern).encode("idna").decode("ascii")
        host_idna = display_host(host).encode("idna").decode("ascii")
    except UnicodeError:
        return False
    if pattern_idna.startswith("*."):
        suffix = pattern_idna[1:]  # ".example.com"
        if not host_idna.endswith(suffix):
            return False
        left = host_idna[: -len(suffix)]
        return bool(left) and "." not in left
    return pattern_idna == host_idna


def _sans(cert: x509.Certificate) -> list[str]:
    dns_names, ip_names = _san_pairs(cert)
    values = [display_host(name) for name in dns_names]
    values.extend(str(ip) for ip in ip_names)
    return values


def _issuer(name: x509.Name) -> str:
    org = name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    if org:
        return str(org[0].value)
    cn = _common_name(name)
    return cn or name.rfc4514_string()


def _common_name(name: x509.Name) -> str | None:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not attrs:
        return None
    return str(attrs[0].value)


def _days_remaining(not_after: datetime, now: datetime) -> int:
    # Floor division so a certificate inside its last day reports 0,
    # and one expired by a second reports -1.
    return int((not_after - now).total_seconds() // 86400)


def expiry_phrase(days: int) -> str:
    if days < 0:
        count = abs(days)
        unit = "day" if count == 1 else "days"
        return f"expired {count} {unit} ago"
    if days == 0:
        return "less than 1 day"
    unit = "day" if days == 1 else "days"
    return f"{days} {unit}"


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_peer_certificate(host: str, port: int, timeout: float) -> x509.Certificate:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with (
        socket.create_connection((host, port), timeout=timeout) as sock,
        context.wrap_socket(sock, server_hostname=_sni(host)) as tls,
    ):
        der = tls.getpeercert(binary_form=True)
    if not der:
        raise ssl.SSLError("server did not present a certificate")
    return x509.load_der_x509_certificate(der)


def _check_trust(host: str, port: int, timeout: float) -> tuple[bool | None, str | None]:
    context = ssl.create_default_context()
    try:
        with (
            socket.create_connection((host, port), timeout=timeout) as sock,
            context.wrap_socket(sock, server_hostname=_sni(host)) as tls,
        ):
            tls.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return False, _clean_ssl(exc)
    except ssl.SSLError as exc:
        return False, _clean_ssl(exc)
    except OSError as exc:
        return None, format_socket_error(exc)
    return True, None


def _sni(host: str) -> str | None:
    if is_ip(host):
        return None
    return host


def _exception_text(exc: BaseException) -> str:
    """Prefer the human message. ssl.SSLError with one string arg stringifies as a tuple."""
    strerror = getattr(exc, "strerror", None)
    if isinstance(strerror, str) and strerror.strip():
        return strerror
    args = getattr(exc, "args", ())
    if len(args) == 1 and isinstance(args[0], str):
        return args[0]
    return str(exc)


def _clean_ssl(exc: BaseException) -> str:
    text = _exception_text(exc)
    if "certificate verify failed:" in text:
        text = text.split("certificate verify failed:", 1)[1]
        text = text.split("(_ssl")[0]
    return " ".join(text.split())[:300] or exc.__class__.__name__


def format_socket_error(exc: BaseException) -> str:
    if isinstance(exc, TimeoutError):
        return "timed out"
    if isinstance(exc, ConnectionRefusedError):
        return "connection refused"
    if isinstance(exc, socket.gaierror):
        return f"DNS lookup failed: {exc}"
    return " ".join(_exception_text(exc).split())[:300] or exc.__class__.__name__
