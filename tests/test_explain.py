import json

import httpx

from redirect_check.explain import explain_report


def _client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_missing_key_does_not_call_the_network():
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("network was called")

    result = explain_report(
        {"ok": True},
        api_key="  ",
        model="grok-4.7",
        base_url="https://api.x.ai/v1",
        timeout=5,
        client=_client(handler),
    )
    assert result.skipped is True
    assert result.reason == "XAI_API_KEY is not set"
    assert result.text is None


def test_reads_the_chat_completion(monkeypatch):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers["authorization"]
        seen["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "model": "grok-4.7",
                "choices": [
                    {"message": {"role": "assistant", "content": " Apex should redirect to www."}}
                ],
            },
        )

    result = explain_report(
        {"summary": {"status": "warn"}},
        api_key="test-key",
        model="grok-4.7",
        base_url="https://api.x.ai/v1",
        timeout=5,
        client=_client(handler),
    )
    assert result.skipped is False
    assert result.text == "Apex should redirect to www."
    assert result.model == "grok-4.7"
    assert seen["url"] == "https://api.x.ai/v1/chat/completions"
    assert seen["auth"] == "Bearer test-key"
    assert seen["body"]["model"] == "grok-4.7"
    assert seen["body"]["messages"][0]["role"] == "system"


def test_api_error_is_reported_without_raising():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": {"message": "invalid key"}})

    result = explain_report(
        {},
        api_key="bad",
        model="grok-4.7",
        base_url="https://api.x.ai/v1/",
        timeout=5,
        client=_client(handler),
    )
    assert result.skipped is False
    assert result.text is None
    assert result.error is not None
    assert "401" in result.error
    assert "invalid key" in result.error


def test_transport_error():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    result = explain_report(
        {},
        api_key="test-key",
        model="grok-4.7",
        base_url="https://api.x.ai/v1",
        timeout=5,
        client=_client(handler),
    )
    assert result.error is not None
    assert "Could not reach" in result.error
