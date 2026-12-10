"""Human-readable terminal report."""

from __future__ import annotations

from rich import box
from rich.console import Console, Group, RenderableType
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from redirect_check import __version__
from redirect_check.certs import EXPIRING_WITHIN_DAYS, expiry_phrase
from redirect_check.hsts import HSTS_MIN_MAX_AGE
from redirect_check.models import (
    Check,
    DnsRecord,
    ExplainBlock,
    ProbeResult,
    RunReport,
    Summary,
    TargetReport,
    TlsResult,
)

_STYLE = {"pass": "bold green", "warn": "bold yellow", "fail": "bold red", "skip": "dim"}
_BORDER = {"pass": "green", "warn": "yellow", "fail": "red"}


def render_report(report: RunReport, console: Console, *, compact: bool) -> None:
    for index, target in enumerate(report.targets):
        if index:
            console.print()
        _render_target(target, console, compact=compact)
    if len(report.targets) > 1:
        console.print()
        _render_summary_panel(
            report.summary,
            console,
            title="overall",
            subtitle=f"{len(report.targets)} targets",
            elapsed_ms=report.elapsed_ms,
            extra=None,
        )


def render_explain(block: ExplainBlock, console: Console) -> None:
    if block.skipped:
        console.print()
        console.print(
            Panel(
                Text("Set XAI_API_KEY to ask Grok for a plain-English diagnosis."),
                title="Diagnosis skipped",
                border_style="dim",
            )
        )
        return
    if block.error:
        console.print()
        console.print(Panel(Text(block.error), title="Diagnosis failed", border_style="red"))
        return
    console.print()
    console.print(
        Panel(
            Text(block.text or ""),
            title="Diagnosis",
            subtitle=block.model or "",
            border_style="cyan",
        )
    )


def _render_target(target: TargetReport, console: Console, *, compact: bool) -> None:
    extra = Text()
    extra.append("hosts  ", style="dim")
    extra.append(", ".join(target.hosts))
    extra.append("\n")
    extra.append(target.resolver, style="dim")
    _render_summary_panel(
        target.summary,
        console,
        title=target.target,
        subtitle=f"redirect-check {__version__}",
        elapsed_ms=target.elapsed_ms,
        extra=extra,
    )
    console.print()
    console.print(Rule("DNS", style="dim", align="left"))
    console.print(_dns_table(target.dns))
    console.print()
    console.print(Rule("Redirects", style="dim", align="left"))
    console.print(_redirect_table(target))
    if not compact:
        console.print()
        console.print(Rule("Chains", style="dim", align="left"))
        _render_chains(target.probes, console)
    console.print()
    console.print(Rule("TLS", style="dim", align="left"))
    console.print(_tls_table(target))
    console.print()
    console.print(Rule("Findings", style="dim", align="left"))
    _render_findings(target, console)


def _render_summary_panel(
    summary: Summary,
    console: Console,
    *,
    title: str,
    subtitle: str,
    elapsed_ms: int,
    extra: RenderableType | None,
) -> None:
    body: list[RenderableType] = [_summary_line(summary, elapsed_ms)]
    if extra is not None:
        body.append(extra)
    console.print(
        Panel(
            Group(*body),
            title=title,
            subtitle=subtitle,
            border_style=_BORDER[summary.status],
            expand=True,
        )
    )


def _summary_line(summary: Summary, elapsed_ms: int) -> Text:
    line = Text()
    line.append(summary.status.upper(), style=_STYLE[summary.status])
    line.append("   ")
    line.append(
        _counted(summary.failures, "failure", "failures"),
        style=_count_style(summary.failures, "red"),
    )
    line.append("  ·  ", style="dim")
    line.append(
        _counted(summary.warnings, "warning", "warnings"),
        style=_count_style(summary.warnings, "yellow"),
    )
    line.append("  ·  ", style="dim")
    line.append(f"{summary.passed} passed", style="green" if summary.passed else "dim")
    line.append(f"    {_format_ms(elapsed_ms)}", style="dim")
    return line


def _dns_table(records: list[DnsRecord]) -> Table:
    table = _table("Host", "Type", "Result", "TTL")
    if not records:
        table.add_row(
            Text("—", style="dim"),
            Text("—", style="dim"),
            Text("not queried", style="dim"),
            Text("—", style="dim"),
        )
        return table
    for host, rtype, result, ttl in _dns_rows(records):
        table.add_row(Text(host), Text(rtype), result, Text(ttl, style="dim"))
    return table


def _dns_rows(records: list[DnsRecord]) -> list[tuple[str, str, Text, str]]:
    by_host: dict[str, list[DnsRecord]] = {}
    for record in records:
        by_host.setdefault(record.host, []).append(record)
    rows: list[tuple[str, str, Text, str]] = []
    for host, host_records in by_host.items():
        address = [record for record in host_records if record.rtype in {"A", "AAAA", "CNAME"}]
        nxdomain = [record for record in address if record.status == "NXDOMAIN"]
        if (
            address
            and len(nxdomain) == len(address)
            and not any(record.values for record in address)
        ):
            for record in host_records:
                if record.rtype == "NS" and (record.values or record.error):
                    rows.append(_dns_row(record))
            rows.append((host, "A/AAAA/CNAME", Text("NXDOMAIN", style="bold red"), "—"))
            continue
        interesting = [
            record
            for record in host_records
            if record.values or record.error or record.status != "NOERROR"
        ]
        if not interesting:
            rows.append((host, "—", Text("no records", style="dim"), "—"))
            continue
        for record in interesting:
            rows.append(_dns_row(record))
    return rows


def _dns_row(record: DnsRecord) -> tuple[str, str, Text, str]:
    if record.values:
        result = Text(_join_values(record.values))
    elif record.error:
        result = Text(record.error, style="bold red")
    else:
        style = "bold red" if record.status != "NOERROR" else "dim"
        result = Text(record.status, style=style)
    ttl = str(record.ttl) if record.ttl is not None else "—"
    return record.host, record.rtype, result, ttl


def _redirect_table(target: TargetReport) -> Table:
    table = _table("URL", "Chain", "Final", "HSTS", "Time", "")
    statuses = {check.name: check.status for check in target.checks}
    finals = {probe.final_url for probe in target.probes if probe.final_url}
    disagree = len(finals) > 1
    for probe in target.probes:
        status = statuses.get(f"url:{probe.url}", "pass")
        final = probe.final_url or "—"
        final_style = "bold red" if disagree and probe.final_url else ""
        table.add_row(
            Text(probe.url),
            Text(_chain_label(probe)),
            Text(final, style=final_style),
            _hsts_cell(probe),
            Text(_format_ms(probe.elapsed_ms), style="dim"),
            Text(status.upper(), style=_STYLE.get(status, "")),
        )
    return table


def _render_chains(probes: list[ProbeResult], console: Console) -> None:
    for index, probe in enumerate(probes):
        if index:
            console.print()
        console.print(Text(probe.url, style="bold"))
        if not probe.hops:
            console.print(Text("  no response", style="red"))
            continue
        for number, hop in enumerate(probe.hops, start=1):
            line = Text("  ")
            line.append(f"{number}  ", style="dim")
            code = "ERR" if hop.status is None else str(hop.status)
            line.append(f"{code:<3} ", style=_http_style(hop.status))
            line.append(f"{hop.elapsed_ms:>5} ms  ", style="dim")
            line.append(hop.url)
            console.print(line)
            if hop.location:
                console.print(Text(f"       → {hop.location}", style="cyan"))
            if hop.error:
                console.print(Text(f"       {hop.error}", style="red"))
        if probe.loop:
            console.print(Text("       loop: next URL was already requested", style="red"))
        if probe.verification_disabled:
            console.print(
                Text("       certificate verification disabled for this chain", style="yellow")
            )


def _tls_table(target: TargetReport) -> Table:
    table = _table("Host", "Status", "Match", "Expires", "Issuer", "")
    statuses = {check.name: check.status for check in target.checks}
    if not target.tls:
        table.add_row(Text("—", style="dim"), Text("—"), Text("—"), Text("—"), Text("—"), Text("—"))
        return table
    for result in target.tls:
        status = statuses.get(f"tls:{result.host}:{result.port}", "pass")
        where = result.host if result.port == 443 else f"{result.host}:{result.port}"
        table.add_row(
            Text(where),
            Text(_tls_reason(result), style=_STYLE.get(status, "")),
            Text(_match_label(result)),
            Text(_expires_label(result)),
            Text(result.issuer or "—"),
            Text(status.upper(), style=_STYLE.get(status, "")),
        )
    return table


def _render_findings(target: TargetReport, console: Console) -> None:
    if not target.findings:
        console.print(Text("  No problems found.", style="green"))
        return
    for finding in target.findings:
        line = Text("  ")
        line.append(f"{finding.severity.upper():<4}", style=_STYLE[finding.severity])
        line.append("  ")
        line.append(finding.code, style="bold")
        console.print(line)
        console.print(Text(f"       {finding.message}"))
        for detail in finding.details:
            console.print(Text(f"         {detail}", style="dim"))


def _table(*headers: str) -> Table:
    table = Table(
        header_style="bold",
        box=box.SIMPLE_HEAD,
        pad_edge=False,
        expand=True,
        show_edge=False,
    )
    for header in headers:
        table.add_column(header, overflow="fold")
    return table


def _join_values(values: list[str], limit: int = 4) -> str:
    if len(values) <= limit:
        return ", ".join(values)
    head = ", ".join(values[:limit])
    return f"{head} +{len(values) - limit} more"


def _hsts_cell(probe: ProbeResult) -> Text:
    policy = probe.hsts
    if policy is None:
        return Text("—", style="dim")
    if policy.raw is None:
        return Text("missing", style="yellow")
    if not policy.valid or policy.max_age is None:
        return Text("invalid", style="yellow")
    label = _max_age_phrase(policy.max_age)
    if policy.include_subdomains:
        label += " · subdomains"
    if policy.preload:
        label += " · preload"
    style = "green" if policy.max_age >= HSTS_MIN_MAX_AGE else "yellow"
    return Text(label, style=style)


def _max_age_phrase(seconds: int) -> str:
    if seconds and seconds % HSTS_MIN_MAX_AGE == 0:
        years = seconds // HSTS_MIN_MAX_AGE
        unit = "year" if years == 1 else "years"
        return f"{years} {unit}"
    day = 86_400
    if seconds and seconds % day == 0:
        days = seconds // day
        unit = "day" if days == 1 else "days"
        return f"{days} {unit}"
    return f"{seconds}s"


def _chain_label(probe: ProbeResult) -> str:
    if probe.loop:
        return "loop"
    if probe.too_many_hops:
        return f"stopped at {len(probe.hops)}"
    codes = [str(hop.status) for hop in probe.hops if hop.status is not None]
    if not codes:
        return "error"
    return " → ".join(codes)


def _tls_reason(result: TlsResult) -> str:
    if result.not_after is None:
        return result.error or "unreachable"
    if result.hostname_match is False:
        return "hostname mismatch"
    if result.days_remaining is not None and result.days_remaining < 0:
        return expiry_phrase(result.days_remaining)
    if result.trusted is False:
        return "not trusted"
    if result.days_remaining is not None and result.days_remaining <= EXPIRING_WITHIN_DAYS:
        return f"expires in {expiry_phrase(result.days_remaining)}"
    if result.trusted:
        return "trusted"
    return "checked"


def _match_label(result: TlsResult) -> str:
    if result.hostname_match is True:
        return "yes"
    if result.hostname_match is False:
        return "no"
    return "—"


def _expires_label(result: TlsResult) -> str:
    if result.days_remaining is None:
        return "—"
    return expiry_phrase(result.days_remaining)


def _http_style(status: int | None) -> str:
    if status is None:
        return "bold red"
    if 200 <= status < 300:
        return "bold green"
    if 300 <= status < 400:
        return "bold cyan"
    return "bold red"


def _counted(count: int, singular: str, plural: str) -> str:
    word = singular if count == 1 else plural
    return f"{count} {word}"


def _count_style(count: int, color: str) -> str:
    return color if count else "dim"


def _format_ms(value: int) -> str:
    if value < 1000:
        return f"{value} ms"
    return f"{value / 1000:.1f} s"


def status_of(checks: list[Check], name: str) -> str:
    for check in checks:
        if check.name == name:
            return check.status
    return "skip"
