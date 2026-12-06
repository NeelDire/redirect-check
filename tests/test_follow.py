import asyncio

import httpx

from redirect_check.follow import follow_redirects, is_cert_verify_error


def _run(handler, url, max_hops=10):
    transport = httpx.MockTransport(handler)

    async def go():
        async with httpx.AsyncClient(transport=transport) as client:
            return await follow_redirects(client, url, max_hops=max_hops, timeout=5)

    return asyncio.run(go())


def test_follows_relative_redirect_without_reading_a_body():
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "http://example.com/old":
            return httpx.Response(301, headers={"location": "/new"})
        if str(request.url) == "http://example.com/new":
            return httpx.Response(200, content=b"ignored")
        return httpx.Response(500)

    result = _run(handler, "http://example.com/old")
    assert [hop.status for hop in result.hops] == [301, 200]
    assert result.hops[0].location == "/new"
    assert result.final_url == "http://example.com/new"
    assert result.final_status == 200
    assert result.error is None
    assert result.loop is False


def test_protocol_relative_location():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/start":
            return httpx.Response(302, headers={"location": "//cdn.example/a"})
        return httpx.Response(200)

    result = _run(handler, "https://example.com/start")
    assert result.final_url == "https://cdn.example/a"
    assert result.final_status == 200


def test_detects_a_loop():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/a":
            return httpx.Response(302, headers={"location": "/b"})
        return httpx.Response(302, headers={"location": "/a"})

    result = _run(handler, "https://example.com/a")
    assert result.loop is True
    assert result.final_status is None
    assert result.error


def test_trailing_slash_redirect_is_not_a_loop():
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://example.com/docs":
            return httpx.Response(301, headers={"location": "/docs/"})
        return httpx.Response(200)

    result = _run(handler, "https://example.com/docs")
    assert result.loop is False
    assert result.final_status == 200


def test_stops_at_max_hops():
    def handler(request: httpx.Request) -> httpx.Response:
        step = int(request.url.params.get("n", "0"))
        return httpx.Response(301, headers={"location": f"/?n={step + 1}"})

    result = _run(handler, "https://example.com/", max_hops=3)
    assert result.too_many_hops is True
    assert len(result.hops) == 3
    assert result.final_status is None


def test_missing_location_and_bad_scheme():
    def missing(request: httpx.Request) -> httpx.Response:
        return httpx.Response(301)

    result = _run(missing, "https://example.com/")
    assert result.error
    assert "Location" in result.error

    def mailto(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "mailto:person@example.com"})

    result = _run(mailto, "https://example.com/")
    assert result.error == "redirect target is not an HTTP URL"
    assert result.final_status is None

    def ftp(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "ftp://files.example/a"})

    result = _run(ftp, "https://example.com/")
    assert result.error is not None
    assert "ftp" in result.error
    assert result.final_status is None


def test_connection_error_and_certificate_failure_flag():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(
            "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: expired"
        )

    result = _run(handler, "https://example.com/")
    assert result.hops[0].status is None
    assert result.hops[0].tls_verify_failed is True
    assert result.final_status is None
    assert is_cert_verify_error(httpx.ConnectError("certificate verify failed: expired"))


def test_timeout_is_a_short_error():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timed out")

    result = _run(handler, "https://example.com/")
    assert result.error == "timed out"
    assert result.hops[0].tls_verify_failed is False
