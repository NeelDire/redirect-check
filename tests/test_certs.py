from datetime import UTC, datetime, timedelta

from redirect_check.certs import evaluate_certificate, expiry_phrase, hostname_matches
from tests.conftest import make_certificate


def test_hostname_match_san_wildcard_and_cn_fallback(rsa_key):
    now = datetime(2026, 6, 1, tzinfo=UTC)
    wildcard = make_certificate(
        rsa_key,
        host="example.com",
        sans=["*.example.com"],
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=40),
    )
    assert hostname_matches(wildcard, "www.example.com")
    assert hostname_matches(wildcard, "WWW.Example.COM")
    assert not hostname_matches(wildcard, "example.com")
    assert not hostname_matches(wildcard, "a.b.example.com")

    cn_only = make_certificate(
        rsa_key,
        host="example.com",
        sans=None,
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=40),
    )
    assert hostname_matches(cn_only, "example.com")
    assert not hostname_matches(cn_only, "www.example.com")


def test_days_remaining_and_issuer(rsa_key):
    now = datetime(2026, 6, 1, tzinfo=UTC)
    cert = make_certificate(
        rsa_key,
        sans=["example.com"],
        not_before=now - timedelta(days=10),
        not_after=now + timedelta(days=10),
        issuer="Example CA",
    )
    result = evaluate_certificate(cert, "example.com", 443, now=now, trusted=True, trust_error=None)
    assert result.days_remaining == 10
    assert result.issuer == "Example CA"
    assert result.hostname_match is True
    assert result.trusted is True
    assert result.not_after == "2026-06-11T00:00:00Z"
    assert expiry_phrase(0) == "less than 1 day"
    assert expiry_phrase(-2) == "expired 2 days ago"


def test_ip_san(rsa_key):
    now = datetime(2026, 6, 1, tzinfo=UTC)
    cert = make_certificate(
        rsa_key,
        host="192.0.2.10",
        sans=[],
        ips=["192.0.2.10"],
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=10),
    )
    assert hostname_matches(cert, "192.0.2.10")
    assert not hostname_matches(cert, "192.0.2.11")
