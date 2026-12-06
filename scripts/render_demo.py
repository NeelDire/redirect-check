#!/usr/bin/env python3
"""Regenerate the README terminal capture from a live check of github.com.

Requires network access. Writes docs/demo.svg and docs/demo.txt from the same run.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from rich.console import Console
from rich.terminal_theme import MONOKAI

from redirect_check.render import render_report
from redirect_check.runner import check_domains

ROOT = Path(__file__).resolve().parents[1]
WIDTH = 96


def _portable_svg(svg: str) -> str:
    """Drop remote font files so the figure renders offline and on GitHub."""
    svg = re.sub(r"@font-face\s*\{[^}]*\}", "", svg)
    return svg.replace(
        "Fira Code, monospace",
        '"DejaVu Sans Mono", "Noto Sans Mono", "Liberation Mono", ui-monospace, monospace',
    )


def main() -> None:
    report = check_domains(["github.com"], timeout=20)
    console = Console(
        record=True,
        width=WIDTH,
        force_terminal=True,
        color_system="truecolor",
        highlight=False,
    )
    render_report(report, console, compact=False)
    docs = ROOT / "docs"
    docs.mkdir(exist_ok=True)
    svg = _portable_svg(
        console.export_svg(title="redirect-check github.com", theme=MONOKAI, clear=False)
    )
    text = console.export_text(clear=False)
    (docs / "demo.svg").write_text(svg, encoding="utf-8")
    (docs / "demo.txt").write_text(text, encoding="utf-8")
    (docs / "demo.json").write_text(
        json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8"
    )
    print(text)
    print(
        f"summary {report.summary.status} "
        f"passed={report.summary.passed} "
        f"warnings={report.summary.warnings} "
        f"failures={report.summary.failures}"
    )


if __name__ == "__main__":
    main()
