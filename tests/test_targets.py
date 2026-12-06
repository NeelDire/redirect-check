import pytest

from redirect_check.targets import TargetError, parse_target, parse_targets


def test_bare_domain_checks_apex_and_www_on_both_schemes():
    plan = parse_target("Example.COM", include_www=True)
    assert plan.hosts == ["example.com", "www.example.com"]
    assert plan.urls == [
        "http://example.com/",
        "https://example.com/",
        "http://www.example.com/",
        "https://www.example.com/",
    ]
    assert plan.checked_apex_and_www is True
    assert plan.registrable_domain == "example.com"
    assert plan.tls_endpoints == [("example.com", 443), ("www.example.com", 443)]


def test_www_input_still_checks_the_apex():
    plan = parse_target("www.example.com", include_www=True)
    assert plan.hosts == ["example.com", "www.example.com"]


def test_multi_part_public_suffix():
    plan = parse_target("example.co.uk", include_www=True)
    assert plan.registrable_domain == "example.co.uk"
    assert plan.hosts == ["example.co.uk", "www.example.co.uk"]


def test_subdomain_is_not_paired_with_www():
    plan = parse_target("blog.example.com", include_www=True)
    assert plan.hosts == ["blog.example.com"]
    assert plan.checked_apex_and_www is False
    assert plan.urls == ["http://blog.example.com/", "https://blog.example.com/"]


def test_github_pages_registrable_domain():
    plan = parse_target("foo.github.io", include_www=True)
    assert plan.hosts == ["foo.github.io", "www.foo.github.io"]


def test_no_www_flag():
    plan = parse_target("example.com", include_www=False)
    assert plan.hosts == ["example.com"]
    assert plan.checked_apex_and_www is False


def test_root_url_expands_like_a_domain():
    plan = parse_target("https://example.com", include_www=True)
    assert plan.hosts == ["example.com", "www.example.com"]


def test_path_url_keeps_the_path_and_both_schemes():
    plan = parse_target("https://example.com:8443/health?x=1", include_www=True)
    assert plan.hosts == ["example.com"]
    assert plan.urls == [
        "http://example.com:8443/health?x=1",
        "https://example.com:8443/health?x=1",
    ]
    assert plan.tls_endpoints == [("example.com", 8443)]
    assert plan.checked_apex_and_www is False


def test_ip_skips_dns_and_www():
    plan = parse_target("192.0.2.1", include_www=True)
    assert plan.dns_hosts == []
    assert plan.hosts == ["192.0.2.1"]
    assert plan.tls_endpoints == [("192.0.2.1", 443)]


def test_public_suffix_is_rejected():
    with pytest.raises(TargetError, match="public suffix"):
        parse_target("co.uk", include_www=True)


@pytest.mark.parametrize(
    "raw",
    ["file:///etc/passwd", "https://user:pass@example.com/", "not a domain", "com", ""],
)
def test_rejects_bad_targets(raw):
    with pytest.raises(TargetError):
        parse_target(raw, include_www=True)


def test_parse_targets_reports_every_error():
    with pytest.raises(TargetError) as caught:
        parse_targets(["com", "file:///tmp/x"], include_www=True)
    assert "com" in str(caught.value)
    assert "file" in str(caught.value)
