import json

import pytest

from redirect_check.cli import run
from tests.conftest import sample_report


def test_help_and_version(capsys):
    with pytest.raises(SystemExit) as help_exit:
        run(["--help"])
    assert help_exit.value.code == 0
    assert "--no-hsts" in capsys.readouterr().out
    with pytest.raises(SystemExit) as version_exit:
        run(["--version"])
    assert version_exit.value.code == 0
    assert "0.2.0" in capsys.readouterr().out


def test_usage_errors(capsys):
    assert run([]) == 2
    assert run(["com"]) == 2
    assert run(["example.com", "--expect", "example.com"]) == 2
    err = capsys.readouterr().err
    assert "error" in err


def test_file_and_flags(monkeypatch, tmp_path, capsys):
    seen = {}

    def fake(plans, settings, **kwargs):
        seen["plans"] = plans
        seen["settings"] = settings
        return sample_report()

    monkeypatch.setattr("redirect_check.cli.execute", fake)
    listing = tmp_path / "domains.txt"
    listing.write_text("# comment\n\nexample.com\n", encoding="utf-8")
    code = run(
        [
            "--file",
            str(listing),
            "--no-www",
            "--dns",
            "system",
            "--expect",
            "https://example.com/",
            "--json",
            "--strict",
        ]
    )
    assert code == 0
    assert seen["plans"][0].hosts == ["example.com"]
    assert seen["settings"].dns_mode == "system"
    assert seen["settings"].expect == "https://example.com/"
    assert seen["settings"].strict is True
    assert seen["settings"].hsts is True
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["status"] == "pass"
    assert payload["explain"] is None


def test_failure_and_strict_exit_codes(monkeypatch):
    monkeypatch.setattr(
        "redirect_check.cli.execute", lambda *args, **kwargs: sample_report(status="fail")
    )
    assert run(["example.com", "--json"]) == 1
    monkeypatch.setattr(
        "redirect_check.cli.execute", lambda *args, **kwargs: sample_report(status="warn")
    )
    assert run(["example.com"]) == 0
    assert run(["example.com", "--strict"]) == 1


def test_no_hsts_is_stored_on_settings(monkeypatch):
    seen = {}

    def fake(plans, settings, **kwargs):
        seen["settings"] = settings
        return sample_report()

    monkeypatch.setattr("redirect_check.cli.execute", fake)
    assert run(["example.com", "--no-hsts", "--json"]) == 0
    assert seen["settings"].hsts is False


def test_missing_file():
    assert run(["--file", "does-not-exist.txt"]) == 2
