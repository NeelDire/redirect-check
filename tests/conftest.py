"""Shared fixtures."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from redirect_check import __version__
from redirect_check.models import (
    Check,
    ExplainBlock,
    Options,
    RunReport,
    Summary,
    TargetReport,
)


@pytest.fixture(scope="session")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_certificate(
    key,
    *,
    host: str = "example.com",
    sans: list[str] | None = None,
    ips: list[str] | None = None,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    issuer: str = "Example CA",
) -> x509.Certificate:
    import ipaddress

    now = datetime.now(UTC)
    not_before = not_before or (now - timedelta(days=1))
    not_after = not_after or (now + timedelta(days=90))
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    issuer_name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, issuer),
            x509.NameAttribute(NameOID.COMMON_NAME, issuer),
        ]
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )
    names: list[x509.GeneralName] = []
    if sans is not None:
        names.extend(x509.DNSName(item) for item in sans)
    if ips is not None:
        names.extend(x509.IPAddress(ipaddress.ip_address(item)) for item in ips)
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return builder.sign(key, hashes.SHA256())


def sample_report(*, status: str = "pass", findings=None, explain=None) -> RunReport:
    summary = Summary(
        status=status,
        passed=1 if status == "pass" else 0,
        warnings=1 if status == "warn" else 0,
        failures=1 if status == "fail" else 0,
    )
    target = TargetReport(
        target="example.com",
        registrable_domain="example.com",
        hosts=["example.com"],
        checked_apex_and_www=False,
        resolver="Cloudflare DNS over HTTPS",
        elapsed_ms=120,
        dns=[],
        probes=[],
        tls=[],
        findings=findings or [],
        checks=[Check(name="dns:example.com", status=status)],
        summary=summary,
    )
    return RunReport(
        version=__version__,
        elapsed_ms=120,
        options=Options(
            dns="doh",
            doh_provider="cloudflare",
            doh_url=None,
            expect=None,
            max_hops=10,
            timeout_seconds=10,
            include_www=True,
            strict=False,
            hsts=True,
        ),
        summary=summary,
        targets=[target],
        explain=explain,
    )


def skipped_explain() -> ExplainBlock:
    return ExplainBlock(
        skipped=True, model=None, text=None, error=None, reason="XAI_API_KEY is not set"
    )
