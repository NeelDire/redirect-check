from io import StringIO

from rich.console import Console

from redirect_check.models import Check, Finding, Hop, HstsPolicy, ProbeResult
from redirect_check.render import render_explain, render_report
from tests.conftest import sample_report, skipped_explain


def test_report_shows_status_chain_and_finding():
    report = sample_report(
        status="fail",
        findings=[
            Finding(
                severity="fail",
                code="redirect_loop",
                check="url:http://example.com/",
                subject="http://example.com/",
                message="redirect loop at http://example.com/",
                details=["http://example.com/"],
            )
        ],
    )
    report.targets[0].probes = [
        ProbeResult(
            url="http://example.com/",
            hops=[
                Hop(
                    url="http://example.com/",
                    status=301,
                    location="https://example.com/",
                    elapsed_ms=40,
                )
            ],
            final_url="https://example.com/",
            final_status=200,
            elapsed_ms=90,
        )
    ]
    buffer = StringIO()
    console = Console(
        file=buffer, force_terminal=True, width=88, color_system="truecolor", highlight=False
    )
    render_report(report, console, compact=False)
    text = buffer.getvalue()
    assert "FAIL" in text
    assert "example.com" in text
    assert "redirect_loop" in text
    assert "→" in text
    assert "301" in text


def test_compact_report_shows_hsts_column():
    report = sample_report(status="warn")
    report.targets[0].probes = [
        ProbeResult(
            url="https://example.com/",
            hops=[Hop("https://example.com/", 200, None, 12)],
            final_url="https://example.com/",
            final_status=200,
            elapsed_ms=12,
            hsts=HstsPolicy(
                raw="max-age=31536000; includeSubDomains; preload",
                max_age=31536000,
                include_subdomains=True,
                preload=True,
                valid=True,
            ),
        ),
        ProbeResult(
            url="https://www.example.com/",
            hops=[Hop("https://www.example.com/", 200, None, 9)],
            final_url="https://www.example.com/",
            final_status=200,
            elapsed_ms=9,
            hsts=HstsPolicy(
                raw=None,
                max_age=None,
                include_subdomains=False,
                preload=False,
                valid=False,
            ),
        ),
        ProbeResult(
            url="https://short.example/",
            hops=[Hop("https://short.example/", 200, None, 8)],
            final_url="https://short.example/",
            final_status=200,
            elapsed_ms=8,
            hsts=HstsPolicy(
                raw="max-age=86400",
                max_age=86400,
                include_subdomains=False,
                preload=False,
                valid=True,
            ),
        ),
        ProbeResult(
            url="https://bad.example/",
            hops=[Hop("https://bad.example/", 200, None, 7)],
            final_url="https://bad.example/",
            final_status=200,
            elapsed_ms=7,
            hsts=HstsPolicy(
                raw="includeSubDomains",
                max_age=None,
                include_subdomains=True,
                preload=False,
                valid=False,
            ),
        ),
    ]
    report.targets[0].checks = [
        Check("url:https://example.com/", "pass"),
        Check("url:https://www.example.com/", "warn"),
        Check("url:https://short.example/", "warn"),
        Check("url:https://bad.example/", "warn"),
    ]
    report.targets[0].findings = [
        Finding(
            severity="warn",
            code="hsts_missing",
            check="url:https://www.example.com/",
            subject="https://www.example.com/",
            message="https://www.example.com/ does not send a Strict-Transport-Security header",
        )
    ]
    buffer = StringIO()
    console = Console(file=buffer, force_terminal=False, width=100, highlight=False, no_color=True)
    render_report(report, console, compact=True)
    text = buffer.getvalue()
    assert "HSTS" in text
    assert "1 year" in text
    assert "subdomains" in text
    assert "preload" in text
    assert "missing" in text
    assert "1 day" in text
    assert "invalid" in text
    assert "hsts_missing" in text
    assert "Chains" not in text


def test_explain_skip_and_success_are_visible():
    buffer = StringIO()
    console = Console(file=buffer, force_terminal=True, width=80, highlight=False)
    render_explain(skipped_explain(), console)
    render_explain(
        type(skipped_explain())(
            skipped=False, model="grok-4.7", text="Point www at the apex.", error=None, reason=None
        ),
        console,
    )
    text = buffer.getvalue()
    assert "XAI_API_KEY" in text
    assert "Point www at the apex." in text
    assert "grok-4.7" in text
