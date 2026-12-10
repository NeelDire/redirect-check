"""Command-line interface for redirect-check."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

from rich.console import Console
from rich.text import Text

from redirect_check import __version__
from redirect_check.explain import DEFAULT_API_BASE, DEFAULT_MODEL
from redirect_check.models import Settings
from redirect_check.render import render_explain, render_report
from redirect_check.runner import execute
from redirect_check.targets import TargetError, parse_targets

EPILOG = """\
examples:
  redirect-check example.com
  redirect-check example.com example.org
  redirect-check --file domains.txt
  redirect-check example.com --expect https://example.com/
  redirect-check example.com --json
  redirect-check example.com --explain
  redirect-check example.com --dns system
  redirect-check example.com --dns doh --doh google
  redirect-check example.com --no-hsts

A bare domain is checked on http and https, for both the apex and www.
A URL with a path is checked on both schemes for that host only.
DNS uses Cloudflare DNS-over-HTTPS unless you pass --dns system.

Exit status is 0 when no check failed, 1 when a check failed (or any warning
is present with --strict), and 2 when the arguments are invalid. --explain
does not change the exit status.
"""


def main(argv: list[str] | None = None) -> None:
    raise SystemExit(run(argv))


def run(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    no_color = bool(args.no_color or os.environ.get("NO_COLOR"))
    try:
        targets = _targets(args)
        expect = _expect(args.expect)
    except (TargetError, ValueError, OSError) as exc:
        _fail(str(exc), no_color=no_color)
        return 2
    if not targets:
        _fail("pass at least one domain or URL, or use --file", no_color=no_color)
        return 2
    try:
        plans = parse_targets(targets, include_www=not args.no_www)
    except TargetError as exc:
        _fail(str(exc), no_color=no_color)
        return 2

    settings = Settings(
        dns_mode=args.dns,
        doh_provider=args.doh,
        doh_url=args.doh_url,
        timeout=args.timeout,
        max_hops=args.max_hops,
        concurrency=args.concurrency,
        include_www=not args.no_www,
        expect=expect,
        strict=args.strict,
        hsts=not args.no_hsts,
        explain=args.explain,
        model=args.model or os.environ.get("XAI_MODEL") or DEFAULT_MODEL,
        compact=args.compact,
        json_output=args.json,
        no_color=no_color,
        api_key=os.environ.get("XAI_API_KEY", ""),
        api_base=os.environ.get("XAI_API_BASE", DEFAULT_API_BASE),
    )
    report = execute(plans, settings)
    if args.json:
        json.dump(report.to_dict(), sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        console = Console(highlight=False, no_color=no_color)
        render_report(report, console, compact=args.compact)
        if report.explain is not None:
            render_explain(report.explain, console)
    if report.summary.failures:
        return 1
    if args.strict and report.summary.warnings:
        return 1
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="redirect-check",
        description=(
            "Check whether domains resolve, redirect, send HSTS, and present a TLS "
            "certificate that matches — including differences between HTTP and HTTPS, "
            "and apex and www."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=EPILOG,
    )
    parser.add_argument("targets", nargs="*", help="domain or URL to check")
    parser.add_argument(
        "--file",
        "-f",
        metavar="PATH",
        help="read targets from PATH (or - for stdin); blank lines and # comments are ignored",
    )
    parser.add_argument(
        "--expect",
        metavar="URL",
        help="require every completed variant to land on this URL (exit 1 otherwise)",
    )
    parser.add_argument(
        "--dns",
        choices=("doh", "system"),
        default="doh",
        help="doh ignores the local resolver (default); system uses the OS resolver",
    )
    parser.add_argument(
        "--doh",
        choices=("cloudflare", "google"),
        default="cloudflare",
        help="DNS-over-HTTPS provider used with --dns doh (default: cloudflare)",
    )
    parser.add_argument(
        "--doh-url",
        metavar="URL",
        help="JSON DNS-over-HTTPS endpoint (application/dns-json) instead of --doh",
    )
    parser.add_argument(
        "--timeout",
        type=_positive_float,
        default=10.0,
        help="per-request timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "--max-hops",
        type=_positive_int,
        default=10,
        help="maximum redirects to follow (default: 10)",
    )
    parser.add_argument(
        "--concurrency", type=_positive_int, default=8, help="parallel lookups (default: 8)"
    )
    parser.add_argument(
        "--no-www", action="store_true", help="do not also check the apex/www counterpart"
    )
    parser.add_argument("--compact", action="store_true", help="hide hop-by-hop redirect chains")
    parser.add_argument("--json", action="store_true", help="write a JSON document to stdout")
    parser.add_argument("--strict", action="store_true", help="exit 1 when any warning is present")
    parser.add_argument(
        "--no-hsts",
        action="store_true",
        help="do not read Strict-Transport-Security or warn about it",
    )
    parser.add_argument(
        "--explain",
        action="store_true",
        help="ask Grok (https://api.x.ai/v1) for a diagnosis; skipped when XAI_API_KEY is unset",
    )
    parser.add_argument(
        "--model", help=f"model for --explain (default: {DEFAULT_MODEL}, or $XAI_MODEL)"
    )
    parser.add_argument(
        "--no-color", action="store_true", help="disable color (also honored: NO_COLOR)"
    )
    parser.add_argument("--version", action="version", version=f"redirect-check {__version__}")
    return parser


def _targets(args: argparse.Namespace) -> list[str]:
    items = list(args.targets)
    if args.file:
        items.extend(_read_list(args.file))
    return items


def _read_list(path: str) -> list[str]:
    if path == "-":
        text = sys.stdin.read()
    else:
        file = Path(path)
        if not file.is_file():
            raise TargetError(f"file not found: {path}")
        text = file.read_text(encoding="utf-8")
    found: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        found.append(stripped)
    return found


def _expect(value: str | None) -> str | None:
    if value is None:
        return None
    text = value.strip()
    parts = urlsplit(text)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("--expect must be an absolute http or https URL")
    return text


def _positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return number


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def _fail(message: str, *, no_color: bool) -> None:
    console = Console(stderr=True, highlight=False, no_color=no_color)
    for line in message.splitlines():
        console.print(Text("error  ", style="bold red") + Text(line))
