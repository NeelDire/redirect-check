from redirect_check.urls import canonical_url, loop_key


def test_canonical_ignores_case_default_port_fragment_and_trailing_slash():
    assert canonical_url("HTTPS://Example.COM:443/docs/#top") == "https://example.com/docs"
    assert canonical_url("https://example.com/docs") == "https://example.com/docs"
    assert canonical_url("http://example.com") == "http://example.com/"
    assert canonical_url("https://example.com/?b=1&a=2") == "https://example.com/?b=1&a=2"


def test_loop_key_keeps_non_root_trailing_slash():
    assert loop_key("https://example.com/docs") != loop_key("https://example.com/docs/")
    assert loop_key("https://EXAMPLE.com") == loop_key("https://example.com/")
