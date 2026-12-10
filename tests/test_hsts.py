import pytest

from redirect_check.hsts import HSTS_MIN_MAX_AGE, parse_strict_transport_security


def test_absent_header_is_not_a_policy():
    policy = parse_strict_transport_security(None)
    assert policy.raw is None
    assert policy.max_age is None
    assert policy.include_subdomains is False
    assert policy.preload is False
    assert policy.valid is False


def test_one_year_with_subdomains_and_preload():
    raw = "max-age=31536000; includeSubDomains; preload"
    policy = parse_strict_transport_security(raw)
    assert policy.raw == raw
    assert policy.max_age == HSTS_MIN_MAX_AGE
    assert policy.include_subdomains is True
    assert policy.preload is True
    assert policy.valid is True


def test_names_are_case_insensitive_and_whitespace_is_ignored():
    policy = parse_strict_transport_security(
        '  Max-Age = "31536000" ; IncludeSubDomains ; Preload  '
    )
    assert policy.valid is True
    assert policy.max_age == 31536000
    assert policy.include_subdomains is True
    assert policy.preload is True


def test_quoted_escape_and_unknown_directive():
    policy = parse_strict_transport_security(
        r'max-age="31\536000"; foo="a;b"; extra=1; !!!; includeSubDomains'
    )
    assert policy.valid is True
    assert policy.max_age == 31536000
    assert policy.include_subdomains is True
    assert policy.preload is False


def test_first_duplicate_directive_wins():
    short_then_long = parse_strict_transport_security("max-age=10; max-age=31536000")
    assert short_then_long.valid is True
    assert short_then_long.max_age == 10

    long_then_broken = parse_strict_transport_security("max-age=31536000; max-age=nope")
    assert long_then_broken.valid is True
    assert long_then_broken.max_age == 31536000

    broken_then_long = parse_strict_transport_security(
        "max-age=abc; max-age=31536000; includeSubDomains"
    )
    assert broken_then_long.valid is False
    assert broken_then_long.max_age is None
    assert broken_then_long.include_subdomains is True


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        ";;;",
        "includeSubDomains",
        "includeSubDomains; preload",
        "max-age",
        "max-age=",
        'max-age=""',
        "max-age=abc",
        "max-age=-1",
        "max-age=1.5",
        "max-age=31536000 includeSubDomains",
        'max-age="31536000',
        "max-age=31536000; =nope",
    ],
)
def test_present_but_unusable_headers_are_invalid(raw: str):
    policy = parse_strict_transport_security(raw)
    assert policy.raw == raw
    assert policy.valid is False
    assert policy.max_age is None


def test_missing_max_age_still_records_recognized_flags():
    policy = parse_strict_transport_security("includeSubDomains; preload")
    assert policy.valid is False
    assert policy.max_age is None
    assert policy.include_subdomains is True
    assert policy.preload is True


def test_trailing_semicolon_is_valid():
    policy = parse_strict_transport_security("max-age=31536000;")
    assert policy.valid is True
    assert policy.max_age == 31536000
    assert policy.include_subdomains is False


def test_zero_and_boundary_max_age_parse():
    zero = parse_strict_transport_security("max-age=0")
    assert zero.valid is True
    assert zero.max_age == 0

    exact = parse_strict_transport_security("max-age=031536000")
    assert exact.valid is True
    assert exact.max_age == HSTS_MIN_MAX_AGE

    below = parse_strict_transport_security("max-age=31535999; preload")
    assert below.valid is True
    assert below.max_age == 31535999
    assert below.preload is True
    assert below.include_subdomains is False
