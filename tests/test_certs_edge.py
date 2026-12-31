"""Certificate evaluation, hostname matching, and mocked TLS handshakes."""

from __future__ import annotations

import socket
import ssl
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from redirect_check.certs import (
    _clean_ssl,
    _sni,
    empty_tls,
    evaluate_certificate,
    expiry_phrase,
    fetch_tls,
    format_socket_error,
    hostname_matches,
)
from tests.conftest import make_certificate

NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)


def _der(cert) -> bytes:
    return cert.public_bytes(Encoding.DER)


class _FakeSock:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeTLS:
    def __init__(self, der: bytes | None, peer: dict | None = None):
        self._der = der
        self._peer = peer if peer is not None else {"subject": ((("commonName", "example.com"),),)}

    def getpeercert(self, binary_form: bool = False):
        return self._der if binary_form else self._peer

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _RaisingTLS:
    def __init__(self, exc: BaseException):
        self._exc = exc

    def __enter__(self):
        raise self._exc

    def __exit__(self, *args):
        return False


def _fetch_with(
    read_tls,
    *,
    host: str = "example.com",
    trust_tls=None,
    connect_side_effect=None,
    now: datetime = NOW,
):
    trust_tls = trust_tls if trust_tls is not None else read_tls
    seen: dict = {"sni": []}

    def wrap_unverified(sock, server_hostname=None):
        seen["sni"].append(server_hostname)
        return read_tls

    with (
        patch(
            "redirect_check.certs.socket.create_connection",
            side_effect=connect_side_effect or (lambda *a, **k: _FakeSock()),
        ),
        patch("ssl.SSLContext.wrap_socket", side_effect=wrap_unverified),
        patch("ssl.create_default_context") as ctx_factory,
    ):
        ctx = MagicMock()

        def wrap_trusted(sock, server_hostname=None):
            seen["sni"].append(server_hostname)
            return trust_tls

        ctx.wrap_socket.side_effect = wrap_trusted
        ctx_factory.return_value = ctx
        result = fetch_tls(host, 443, 5, now=now)
    return result, seen


def test_fetch_tls_reports_a_trusted_matching_certificate(rsa_key):
    cert = make_certificate(
        rsa_key,
        sans=["example.com"],
        not_before=NOW - timedelta(days=1),
        not_after=NOW + timedelta(days=40),
    )
    result, seen = _fetch_with(_FakeTLS(_der(cert)))
    assert result.error is None
    assert result.trusted is True
    assert result.trust_error is None
    assert result.hostname_match is True
    assert result.days_remaining == 40
    assert result.host == "example.com"
    assert seen["sni"] == ["example.com", "example.com"]


def test_fetch_tls_missing_certificate_uses_a_plain_error_message(rsa_key):
    result, _seen = _fetch_with(_FakeTLS(None))
    assert result.error == "server did not present a certificate"
    assert result.trusted is None
    assert result.hostname_match is None
    assert result.not_after is None


def test_fetch_tls_timeout_and_refused_are_described(rsa_key):
    timed_out, _ = _fetch_with(_FakeTLS(b"unused"), connect_side_effect=TimeoutError())
    assert timed_out.error == "timed out"
    refused, _ = _fetch_with(_FakeTLS(b"unused"), connect_side_effect=ConnectionRefusedError())
    assert refused.error == "connection refused"


def test_fetch_tls_dns_failure_is_described():
    result, _ = _fetch_with(
        _FakeTLS(b"unused"),
        connect_side_effect=socket.gaierror(8, "nodename nor servname provided, or not known"),
    )
    assert result.error is not None
    assert result.error.startswith("DNS lookup failed:")
    assert "nodename nor servname provided" in result.error


def test_fetch_tls_hostname_mismatch_sets_trust_error(rsa_key):
    cert = make_certificate(
        rsa_key,
        sans=["other.example"],
        not_before=NOW - timedelta(days=1),
        not_after=NOW + timedelta(days=40),
    )
    trust = _RaisingTLS(
        ssl.SSLCertVerificationError(
            1,
            "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
            "Hostname mismatch (_ssl.c:1010)",
        )
    )
    result, _ = _fetch_with(_FakeTLS(_der(cert)), trust_tls=trust)
    assert result.error is None
    assert result.trusted is False
    assert result.trust_error == "Hostname mismatch"
    assert result.hostname_match is False


def test_fetch_tls_expired_certificate_trust_error(rsa_key):
    cert = make_certificate(
        rsa_key,
        sans=["example.com"],
        not_before=NOW - timedelta(days=40),
        not_after=NOW - timedelta(days=1),
    )
    trust = _RaisingTLS(
        ssl.SSLCertVerificationError(
            1,
            "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
            "certificate has expired (_ssl.c:1010)",
        )
    )
    result, _ = _fetch_with(_FakeTLS(_der(cert)), trust_tls=trust)
    assert result.trusted is False
    assert result.trust_error == "certificate has expired"
    assert result.days_remaining == -1
    assert result.hostname_match is True


def test_fetch_tls_generic_ssl_error_during_trust(rsa_key):
    cert = make_certificate(
        rsa_key,
        sans=["example.com"],
        not_before=NOW - timedelta(days=1),
        not_after=NOW + timedelta(days=10),
    )
    trust = _RaisingTLS(
        ssl.SSLError(1, "[SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1000)")
    )
    result, _ = _fetch_with(_FakeTLS(_der(cert)), trust_tls=trust)
    assert result.error is None
    assert result.trusted is False
    assert result.trust_error == "[SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1000)"
    assert result.hostname_match is True


def test_fetch_tls_trust_oserror_leaves_trusted_unknown(rsa_key):
    cert = make_certificate(
        rsa_key,
        sans=["example.com"],
        not_before=NOW - timedelta(days=1),
        not_after=NOW + timedelta(days=10),
    )
    result, _ = _fetch_with(_FakeTLS(_der(cert)), trust_tls=_RaisingTLS(OSError("network down")))
    assert result.error is None
    assert result.trusted is None
    assert result.trust_error == "network down"
    assert result.hostname_match is True


def test_fetch_tls_ip_host_skips_sni(rsa_key):
    cert = make_certificate(
        rsa_key,
        host="192.0.2.10",
        sans=[],
        ips=["192.0.2.10"],
        not_before=NOW - timedelta(days=1),
        not_after=NOW + timedelta(days=10),
    )
    result, seen = _fetch_with(_FakeTLS(_der(cert)), host="192.0.2.10")
    assert result.hostname_match is True
    assert seen["sni"] == [None, None]


def test_evaluate_certificate_accepts_naive_now_and_normalizes_host(rsa_key):
    cert = make_certificate(
        rsa_key,
        sans=["example.com"],
        not_before=NOW - timedelta(days=1),
        not_after=NOW + timedelta(days=10),
    )
    result = evaluate_certificate(
        cert,
        "Example.COM.",
        443,
        now=datetime(2026, 6, 1, 12, 0, 0),
        trusted=True,
        trust_error=None,
    )
    assert result.host == "example.com"
    assert result.hostname_match is True
    assert result.days_remaining == 10


@pytest.mark.parametrize(
    ("delta", "days"),
    [
        (timedelta(hours=12), 0),
        (timedelta(seconds=1), 0),
        (timedelta(0), 0),
        (timedelta(seconds=-1), -1),
        (timedelta(days=-1), -1),
        (timedelta(days=-1, seconds=-1), -2),
    ],
)
def test_days_remaining_floors_partial_days(rsa_key, delta, days):
    cert = make_certificate(
        rsa_key,
        sans=["example.com"],
        not_before=NOW - timedelta(days=10),
        not_after=NOW + delta,
    )
    result = evaluate_certificate(cert, "example.com", 443, now=NOW, trusted=True, trust_error=None)
    assert result.days_remaining == days


def test_issuer_falls_back_to_cn_then_rfc4514(rsa_key):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    builder_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CN Only CA")]))
        .public_key(rsa_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=5))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.com")]), critical=False)
        .sign(rsa_key, hashes.SHA256())
    )
    result = evaluate_certificate(
        builder_cert, "example.com", 443, now=NOW, trusted=True, trust_error=None
    )
    assert result.issuer == "CN Only CA"

    country_only = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "US")]))
        .public_key(rsa_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=5))
        .sign(rsa_key, hashes.SHA256())
    )
    result = evaluate_certificate(
        country_only, "example.com", 443, now=NOW, trusted=None, trust_error=None
    )
    assert result.issuer == "C=US"
    assert result.sans == []


def test_subject_without_common_name_is_none(rsa_key):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Org")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CA Org")]))
        .public_key(rsa_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=5))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.com")]), critical=False)
        .sign(rsa_key, hashes.SHA256())
    )
    result = evaluate_certificate(cert, "example.com", 443, now=NOW, trusted=True, trust_error=None)
    assert result.subject is None
    assert result.issuer == "CA Org"
    assert result.hostname_match is True


def test_hostname_match_idn_trailing_dot_and_san_precedence(rsa_key):
    idn = make_certificate(
        rsa_key,
        host="xn--mnchen-3ya.de",
        sans=["xn--mnchen-3ya.de"],
        not_before=NOW - timedelta(days=1),
        not_after=NOW + timedelta(days=10),
    )
    assert hostname_matches(idn, "münchen.de")
    assert hostname_matches(idn, "xn--mnchen-3ya.de")
    assert hostname_matches(idn, "München.de.")
    assert not hostname_matches(idn, "www.münchen.de")

    san_wins = make_certificate(
        rsa_key,
        host="example.com",
        sans=["other.example"],
        not_before=NOW - timedelta(days=1),
        not_after=NOW + timedelta(days=10),
    )
    assert hostname_matches(san_wins, "other.example")
    assert not hostname_matches(san_wins, "example.com")


def test_hostname_match_ipv6_and_cn_fallback_without_san(rsa_key):
    cert = make_certificate(
        rsa_key,
        host="2001:db8::1",
        sans=[],
        ips=["2001:db8::1"],
        not_before=NOW - timedelta(days=1),
        not_after=NOW + timedelta(days=10),
    )
    assert hostname_matches(cert, "2001:db8::1")
    assert hostname_matches(cert, "2001:0db8:0000:0000:0000:0000:0000:0001")
    assert hostname_matches(cert, "2001:db8::1.")
    assert not hostname_matches(cert, "2001:db8::2")

    cn_only = make_certificate(
        rsa_key,
        host="example.com",
        sans=None,
        not_before=NOW - timedelta(days=1),
        not_after=NOW + timedelta(days=10),
    )
    assert hostname_matches(cn_only, "example.com.")
    assert not hostname_matches(cn_only, "www.example.com")


def test_hostname_match_rejects_invalid_idna_labels(rsa_key):
    cert = make_certificate(
        rsa_key,
        sans=["example.com"],
        not_before=NOW - timedelta(days=1),
        not_after=NOW + timedelta(days=10),
    )
    too_long = "a" * 64 + ".example.com"
    assert not hostname_matches(cert, too_long)


def test_empty_tls_and_expiry_phrases():
    result = empty_tls("example.com", 443, error="timed out")
    assert result.error == "timed out"
    assert result.sans == []
    assert result.trusted is None
    assert expiry_phrase(-1) == "expired 1 day ago"
    assert expiry_phrase(1) == "1 day"


def test_sni_is_omitted_for_ip_addresses():
    assert _sni("192.0.2.10") is None
    assert _sni("2001:db8::1") is None
    assert _sni("example.com") == "example.com"


def test_format_socket_error_and_ssl_cleaning():
    assert format_socket_error(TimeoutError()) == "timed out"
    assert format_socket_error(ConnectionRefusedError()) == "connection refused"
    assert format_socket_error(OSError("  line\none  ")) == "line one"
    assert format_socket_error(OSError()) == "OSError"
    assert format_socket_error(ssl.SSLError("server did not present a certificate")) == (
        "server did not present a certificate"
    )
    mismatch = ssl.SSLCertVerificationError(
        1,
        "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
        "Hostname mismatch (_ssl.c:1010)",
    )
    assert _clean_ssl(mismatch) == "Hostname mismatch"
    assert _clean_ssl(ssl.SSLError(1, "handshake failure")) == "handshake failure"
    assert (
        _clean_ssl(
            ssl.SSLCertVerificationError("certificate verify failed: self signed certificate")
        )
        == "self signed certificate"
    )
