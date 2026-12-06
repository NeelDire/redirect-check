from io import StringIO

from rich.console import Console

from redirect_check.models import Finding, Hop, ProbeResult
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
