"""Host and URL normalization edge cases."""

from __future__ import annotations

import pytest

from redirect_check.models import ProbeResult
from redirect_check.urls import (
    canonical_url,
    display_host,
    format_url,
    host_of,
    is_ip,
    landed,
    loop_key,
    query_name,
)


@pytest.mark.parametrize(
    ("raw", "shown", "queried"),
    [
        ("", "", ""),
        ("   ", "", ""),
        (".", "", ""),
        ("Example.COM.", "example.com", "example.com"),
        ("example.com.", "example.com", "example.com"),
        ("xn--mnchen-3ya.de", "münchen.de", "xn--mnchen-3ya.de"),
        ("München.de", "münchen.de", "xn--mnchen-3ya.de"),
        ("XN--MNCHEN-3YA.DE", "münchen.de", "xn--mnchen-3ya.de"),
        ("192.0.2.10", "192.0.2.10", "192.0.2.10"),
        ("192.0.2.10.", "192.0.2.10", "192.0.2.10"),
        ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1", "2001:db8::1"),
        ("xn--", "xn--", "xn--"),
    ],
)
def test_display_host_and_query_name_normalize_idn_ips_and_trailing_dots(raw, shown, queried):
    assert display_host(raw) == shown
    assert query_name(raw) == queried


def test_query_name_rejects_an_overlong_label():
    with pytest.raises(UnicodeError, match="label empty or too long"):
        query_name("a" * 64 + ".com")


def test_is_ip_accepts_compressed_addresses_and_rejects_trailing_dots():
    assert is_ip("192.0.2.10")
    assert is_ip("2001:db8::1")
    assert is_ip("::1")
    assert not is_ip("192.0.2.10.")
    assert not is_ip("example.com")
    assert not is_ip("[2001:db8::1]")
    assert is_ip(display_host("192.0.2.10."))


def test_canonical_and_loop_key_handle_ports_ipv6_idn_and_trailing_dots():
    assert canonical_url("https://example.com:8443/docs/") == "https://example.com:8443/docs"
    assert loop_key("https://example.com:8443/docs/") == "https://example.com:8443/docs/"
    assert canonical_url("http://example.com:80/docs/") == "http://example.com/docs"
    assert canonical_url("https://[2001:db8::1]/") == "https://[2001:db8::1]/"
    assert canonical_url("https://[2001:0db8::1]:8443/path/") == "https://[2001:db8::1]:8443/path"
    assert loop_key("https://[2001:db8::1]:8443/path/") == "https://[2001:db8::1]:8443/path/"
    assert canonical_url("https://xn--mnchen-3ya.de/Docs/") == "https://münchen.de/Docs"
    assert canonical_url("https://München.de./docs/") == "https://münchen.de/docs"
    assert loop_key("https://example.com./a") == loop_key("https://example.com/a")
    assert host_of("https://[2001:db8::1]:8443/path") == "2001:db8::1"
    assert host_of("https://xn--mnchen-3ya.de/") == "münchen.de"
    assert host_of("https://example.com./") == "example.com"
    assert host_of("not-a-url") is None
    assert host_of("/relative") is None
    assert host_of("https://") is None


def test_canonical_url_rejects_an_invalid_port():
    with pytest.raises(ValueError, match="Port out of range"):
        canonical_url("https://example.com:99999/")
    with pytest.raises(ValueError, match="Port could not be cast"):
        loop_key("http://example.com:abc/")


def test_format_url_brackets_ipv6_and_hides_default_ports():
    assert format_url("https", "example.com", None, "", "") == "https://example.com/"
    assert format_url("https", "example.com", 443, "docs", "a=1") == "https://example.com/docs?a=1"
    assert format_url("http", "example.com", 80, "/x", "") == "http://example.com/x"
    assert format_url("https", "example.com", 8443, "x", "") == "https://example.com:8443/x"
    assert format_url("https", "2001:db8::1", None, "/", "") == "https://[2001:db8::1]/"
    assert (
        format_url("https", "2001:db8::1", 8443, "path", "q=1")
        == "https://[2001:db8::1]:8443/path?q=1"
    )


def _probe(**overrides) -> ProbeResult:
    values = dict(
        url="https://example.com/",
        hops=[],
        final_url="https://example.com/",
        final_status=200,
        elapsed_ms=1,
    )
    values.update(overrides)
    return ProbeResult(**values)


def test_landed_requires_a_finished_successful_probe():
    assert landed(_probe())
    assert not landed(_probe(final_url=None))
    assert not landed(_probe(final_status=None))
    assert not landed(_probe(loop=True))
    assert not landed(_probe(too_many_hops=True))
    assert not landed(_probe(error="timed out"))
