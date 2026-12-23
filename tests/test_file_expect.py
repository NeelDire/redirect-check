"""Per-target expected landing URLs in --file and --file -."""

from __future__ import annotations

import io
import json
from pathlib import Path

import httpx
import pytest
from jsonschema import Draft202012Validator

from redirect_check.cli import run
from redirect_check.models import Settings, TargetPlan
from redirect_check.runner import execute
from tests.conftest import sample_report
from tests.test_runner import _tls_ok

SCHEMA = json.loads(Path("schema/output.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)


def _write(tmp_path: Path, text: str) -> Path:
    listing = tmp_path / "domains.txt"
    listing.write_text(text, encoding="utf-8")
    return listing


def _capture_plans(monkeypatch) -> dict:
    seen: dict = {}

    def fake(plans, settings, **kwargs):
        seen["plans"] = plans
        seen["settings"] = settings
        return sample_report()

    monkeypatch.setattr("redirect_check.cli.execute", fake)
    return seen


def test_file_plain_targets_still_parse(monkeypatch, tmp_path):
    seen = _capture_plans(monkeypatch)
    listing = _write(tmp_path, "# comment\n\nexample.com\nexample.org\n")
    assert run(["--file", str(listing), "--no-www"]) == 0
    assert [plan.target for plan in seen["plans"]] == ["example.com", "example.org"]
    assert [plan.expect for plan in seen["plans"]] == [None, None]


@pytest.mark.parametrize(
    "line",
    [
        "example.org -> https://example.com/",
        "example.org->https://example.com/",
        "example.org  ->  https://example.com/",
        "  example.org -> https://example.com/  ",
    ],
)
def test_file_arrow_syntax_accepts_flexible_whitespace(monkeypatch, tmp_path, line):
    seen = _capture_plans(monkeypatch)
    listing = _write(tmp_path, f"{line}\n")
    assert run(["--file", str(listing), "--no-www"]) == 0
    assert seen["plans"][0].target == "example.org"
    assert seen["plans"][0].expect == "https://example.com/"


def test_file_stdin_parses_plain_and_arrow_lines(monkeypatch):
    seen = _capture_plans(monkeypatch)
    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO("# stdin\nexample.com\nexample.org -> https://example.com/\n"),
    )
    assert run(["--file", "-", "--no-www"]) == 0
    assert [plan.target for plan in seen["plans"]] == ["example.com", "example.org"]
    assert [plan.expect for plan in seen["plans"]] == [None, "https://example.com/"]


def test_plain_file_line_falls_back_to_global_expect(monkeypatch, tmp_path):
    seen = _capture_plans(monkeypatch)
    listing = _write(tmp_path, "example.org\n")
    assert (
        run(
            [
                "--file",
                str(listing),
                "--no-www",
                "--expect",
                "https://example.com/",
            ]
        )
        == 0
    )
    assert seen["plans"][0].expect is None
    assert seen["settings"].expect == "https://example.com/"


def test_per_target_expect_overrides_global_expect(monkeypatch, tmp_path):
    seen = _capture_plans(monkeypatch)
    listing = _write(tmp_path, "example.org -> https://example.org/\n")
    assert (
        run(
            [
                "--file",
                str(listing),
                "--no-www",
                "--expect",
                "https://example.com/",
            ]
        )
        == 0
    )
    assert seen["plans"][0].expect == "https://example.org/"
    assert seen["settings"].expect == "https://example.com/"


def test_mixed_file_entries_keep_plain_and_override_lines(monkeypatch, tmp_path):
    seen = _capture_plans(monkeypatch)
    listing = _write(
        tmp_path,
        "\n".join(
            [
                "# mixed list",
                "example.com",
                "example.org -> https://example.com/",
                "",
                "example.net -> https://example.net/",
                "example.edu",
            ]
        )
        + "\n",
    )
    assert (
        run(
            [
                "--file",
                str(listing),
                "--no-www",
                "--expect",
                "https://fallback.example/",
            ]
        )
        == 0
    )
    assert [plan.target for plan in seen["plans"]] == [
        "example.com",
        "example.org",
        "example.net",
        "example.edu",
    ]
    assert [plan.expect for plan in seen["plans"]] == [
        None,
        "https://example.com/",
        "https://example.net/",
        None,
    ]
    assert seen["settings"].expect == "https://fallback.example/"


@pytest.mark.parametrize(
    ("text", "needles"),
    [
        ("example.org ->\n", ("missing", "expected")),
        ("example.org ->   \n", ("missing", "expected")),
        ("example.org -> example.com\n", ("expected", "absolute", "http")),
        ("example.org -> ftp://example.com/\n", ("expected", "absolute", "http")),
        ("example.org -> https://\n", ("expected", "absolute", "http")),
        (
            "example.org -> https://example.com/ -> https://example.org/\n",
            ("multiple", "->"),
        ),
    ],
)
def test_malformed_file_lines_exit_2(tmp_path, capsys, text, needles):
    listing = _write(tmp_path, text)
    assert run(["--file", str(listing)]) == 2
    err = capsys.readouterr().err.lower()
    assert "error" in err
    for needle in needles:
        assert needle in err


def test_malformed_stdin_line_exits_2(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("example.org -> not-a-url\n"))
    assert run(["--file", "-"]) == 2
    err = capsys.readouterr().err.lower()
    assert "error" in err
    assert "expected" in err
    assert "absolute" in err
    assert "http" in err


def test_help_mentions_per_target_arrow_syntax(capsys):
    with pytest.raises(SystemExit) as caught:
        run(["--help"])
    assert caught.value.code == 0
    out = capsys.readouterr().out
    assert "->" in out
    assert "--file" in out


def _handler_for(landings: dict[str, str]):
    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == "cloudflare-dns.com":
            return httpx.Response(
                200, json={"Status": 0, "Answer": [{"type": 1, "TTL": 5, "data": "192.0.2.1"}]}
            )
        destination = landings.get(host or "")
        if destination is None:
            return httpx.Response(404)
        if str(request.url).rstrip("/") != destination.rstrip("/"):
            return httpx.Response(301, headers={"location": destination})
        return httpx.Response(200)

    return handler


def _plan(target: str, expect: str | None = None) -> TargetPlan:
    return TargetPlan(
        target=target,
        registrable_domain=target,
        hosts=[target],
        urls=[f"http://{target}/", f"https://{target}/"],
        dns_hosts=[target],
        tls_endpoints=[(target, 443)],
        checked_apex_and_www=False,
        expect=expect,
    )


def test_runner_uses_per_target_expect_and_falls_back_to_global():
    landings = {
        "example.org": "https://example.com/",
        "example.net": "https://example.net/",
        "example.com": "https://example.com/",
        "example.edu": "https://example.edu/",
    }
    report = execute(
        [
            _plan("example.org", "https://example.com/"),
            _plan("example.net"),
            _plan("example.edu", "https://example.com/"),
        ],
        Settings(concurrency=1, timeout=5, expect="https://example.net/"),
        transport=httpx.MockTransport(_handler_for(landings)),
        tls_fetch=_tls_ok,
    )
    by_target = {item.target: item for item in report.targets}
    assert by_target["example.org"].summary.failures == 0
    assert "expect_mismatch" not in {finding.code for finding in by_target["example.org"].findings}
    assert by_target["example.net"].summary.failures == 0
    assert "expect_mismatch" not in {finding.code for finding in by_target["example.net"].findings}
    assert "expect_mismatch" in {finding.code for finding in by_target["example.edu"].findings}
    VALIDATOR.validate(report.to_dict())
    assert report.to_dict()["explain"] is None


def test_json_schema_accepts_cli_run_with_per_target_expect(monkeypatch, tmp_path, capsys):
    listing = _write(
        tmp_path,
        "example.org -> https://example.com/\nexample.net\n",
    )

    def fake(plans, settings, **kwargs):
        report = sample_report()
        report.targets[0].expect = plans[0].expect
        return report

    monkeypatch.setattr("redirect_check.cli.execute", fake)
    assert run(["--file", str(listing), "--json", "--expect", "https://example.net/"]) == 0
    payload = json.loads(capsys.readouterr().out)
    VALIDATOR.validate(payload)
