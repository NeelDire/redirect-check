"""Ask Grok for a plain-English diagnosis of a finished report.

The call uses the OpenAI-compatible chat completions API at https://api.x.ai/v1.
It is skipped, not failed, when XAI_API_KEY is unset.
"""

from __future__ import annotations

import json

import httpx

from redirect_check.models import ExplainBlock

DEFAULT_MODEL = "grok-4.7"
DEFAULT_API_BASE = "https://api.x.ai/v1"
_MAX_PROMPT_CHARS = 100_000

SYSTEM_PROMPT = """
You diagnose DNS, HTTP redirect, HSTS, and TLS findings for domain operators.
You receive JSON from redirect-check. Write a diagnosis they can act on.
Rules:
- Use only facts in the JSON. Do not invent status codes, records, or timings.
- For each failure or warning, say what happened, the likely cause, and the
  concrete change: DNS, registrar forwarding, a server redirect, a
  Strict-Transport-Security header, or certificate renewal.
- When apex/www or HTTP/HTTPS disagree, name the canonical URL the evidence
  supports and what to change so the other variants match it.
- When everything passed, say so and mention any warnings.
- Plain sentences. No preamble. Stay under 250 words.
""".strip()


def explain_report(
    report: dict,
    *,
    api_key: str,
    model: str,
    base_url: str,
    timeout: float,
    client: httpx.Client,
) -> ExplainBlock:
    if not api_key.strip():
        return ExplainBlock(
            skipped=True,
            model=None,
            text=None,
            error=None,
            reason="XAI_API_KEY is not set",
        )
    encoded = json.dumps(report, indent=2)
    if len(encoded) > _MAX_PROMPT_CHARS:
        encoded = encoded[:_MAX_PROMPT_CHARS] + "\n…(truncated)"
    url = base_url.rstrip("/") + "/chat/completions"
    try:
        response = client.post(
            url,
            json={
                "model": model,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": encoded},
                ],
            },
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=timeout,
        )
    except Exception as exc:
        return ExplainBlock(
            skipped=False,
            model=model,
            text=None,
            error=f"Could not reach the xAI API: {_one_line(exc)}",
            reason=None,
        )
    if response.status_code >= 400:
        return ExplainBlock(
            skipped=False,
            model=model,
            text=None,
            error=f"xAI API returned HTTP {response.status_code}: {_api_error(response)}",
            reason=None,
        )
    try:
        payload = response.json()
        message = payload["choices"][0]["message"]
        text = (message.get("content") or "").strip()
        used = str(payload.get("model") or model)
    except Exception:
        return ExplainBlock(
            skipped=False,
            model=model,
            text=None,
            error="xAI API returned an unexpected response",
            reason=None,
        )
    if not text:
        return ExplainBlock(
            skipped=False,
            model=used,
            text=None,
            error="xAI API returned an empty diagnosis",
            reason=None,
        )
    return ExplainBlock(skipped=False, model=used, text=text, error=None, reason=None)


def _api_error(response: httpx.Response) -> str:
    try:
        payload = response.json()
    except Exception:
        return _one_line(response.text) or "request rejected"
    error = payload.get("error") if isinstance(payload, dict) else None
    if isinstance(error, dict) and error.get("message"):
        return _one_line(str(error["message"]))
    if isinstance(error, str):
        return _one_line(error)
    return _one_line(response.text) or "request rejected"


def _one_line(value: object) -> str:
    return " ".join(str(value).split())[:300]
