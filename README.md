# redirect-check

[![CI](https://github.com/NeelDire/redirect-check/actions/workflows/ci.yml/badge.svg)](https://github.com/NeelDire/redirect-check/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Check whether a domain actually resolves and lands where you think it does.

Registrars, DNS hosts, and forwarding rules fail in ways that are easy to miss: HTTP and HTTPS behave differently, `www` and the apex disagree, a certificate is about to expire, or a forwarder loops. `redirect-check` probes those variants on purpose and prints one pass / warn / fail report.

![redirect-check github.com: PASS, nine checks, redirect chains into https://github.com/, TLS trusted](docs/demo.png)

The figure is a real run of `redirect-check github.com` (Cloudflare DNS-over-HTTPS). The same run is saved as plain text in [`docs/demo.txt`](docs/demo.txt) and as JSON in [`docs/demo.json`](docs/demo.json). Addresses and TTLs change; this is one moment, not a fixture.

## Install

Python 3.11 or newer.

```bash
pipx install "git+https://github.com/NeelDire/redirect-check.git"
```

Or, from a checkout:

```bash
pip install .
redirect-check --help
```

A GitHub Release workflow builds a wheel and sdist when a `v*` tag is pushed. The package is not published to PyPI.

## Usage

```bash
redirect-check example.com
redirect-check example.com example.org
redirect-check --file domains.txt
redirect-check github.com --expect https://github.com/
redirect-check example.com --json
redirect-check example.com --explain
redirect-check example.com --dns system
redirect-check example.com --dns doh --doh google
redirect-check example.com --no-hsts
```

A bare domain, or a URL with no path, is checked on **http and https** for **both the apex and www**. A URL with a path is checked on both schemes for that host only. `--no-www` skips the apex/www pair. IP addresses are probed but not given DNS name lookups.

`domains.txt` ignores blank lines and lines that start with `#`. `--file -` reads stdin.

DNS defaults to Cloudflare's JSON DNS-over-HTTPS API, so the answer does not depend on the machine's resolver. `--dns system` uses the OS resolver (dnspython) and prints the nameservers it used. `--doh google` uses Google's JSON API. `--doh-url` points at any other `application/dns-json` endpoint.

## What a disagreement looks like

`example.com` answers on both schemes and does not redirect, so the variants do not land on one URL. This run used `--compact` (hop-by-hop detail hidden). Exit code 1.

```text
╭──────────────────────────────── example.com ─────────────────────────────────╮
│ FAIL   1 failure  ·  2 warnings  ·  6 passed    142 ms                       │
│ hosts  example.com, www.example.com                                          │
│ Cloudflare DNS over HTTPS                                                    │
╰──────────────────────────── redirect-check 0.1.0 ────────────────────────────╯

DNS ────────────────────────────────────────────────────────────────────────────
Host              Type   Result                                            TTL  
────────────────────────────────────────────────────────────────────────────────
example.com       NS     hera.ns.cloudflare.com,                           74637
                         elliott.ns.cloudflare.com                              
example.com       A      172.66.147.243, 104.20.23.154                     60   
example.com       AAAA   2606:4700:10::6814:179a,                          23   
                         2606:4700:10::ac42:93f3                                
www.example.com   A      104.20.23.154, 172.66.147.243                     49   
www.example.com   AAAA   2606:4700:10::6814:179a,                          300  
                         2606:4700:10::ac42:93f3                                

Redirects ──────────────────────────────────────────────────────────────────────
URL                           Chain    Final                        Time        
────────────────────────────────────────────────────────────────────────────────
http://example.com/           200      http://example.com/          71 ms   WARN
https://example.com/          200      https://example.com/         75 ms   PASS
http://www.example.com/       200      http://www.example.com/      48 ms   WARN
https://www.example.com/      200      https://www.example.com/     55 ms   PASS

TLS ────────────────────────────────────────────────────────────────────────────
Host                  Status      Match     Expires     Issuer                  
────────────────────────────────────────────────────────────────────────────────
example.com           trusted     yes       78 days     SSL Corporation     PASS
www.example.com       trusted     yes       78 days     SSL Corporation     PASS

Findings ───────────────────────────────────────────────────────────────────────
  FAIL  destination_mismatch
       Variants do not land on the same URL
         http://example.com/ → http://example.com/
         https://example.com/ → https://example.com/
         http://www.example.com/ → http://www.example.com/
         https://www.example.com/ → https://www.example.com/
  WARN  http_not_https
       http://example.com/ does not redirect to HTTPS
  WARN  http_not_https
       http://www.example.com/ does not redirect to HTTPS
```

That was `redirect-check example.com --compact` against Cloudflare DoH. Certificate expiry and TTLs will move. The transcript is from version 0.1.0 and does not show the HSTS column.

## Checks

For each target:

| Check | What is probed |
| --- | --- |
| DNS | NS, A, AAAA, and CNAME for each hostname. Records that belong to a CNAME target are not relabeled as the alias. |
| Redirects | GET each URL, following 301, 302, 303, 307, and 308 up to `--max-hops` (default 10). Response bodies are not downloaded. |
| HSTS | `Strict-Transport-Security` on each probe that finishes on HTTPS. Warns when the header is missing, not valid, or has `max-age` below 31536000 seconds (365 days). The report records `max-age`, `includeSubDomains`, and `preload`. A header meets the usual preload directives when `max-age` is at least 31536000 and both of those directives are present. `--no-hsts` skips this check. Warnings are attached to that probe's URL check. |
| TLS | Certificate chain on the HTTPS port: trust against the platform store, hostname match (SAN, then CN, one-label wildcards), issuer, and days left. |
| Consistency | Whether every finished probe landed on the same URL. |
| Expect | Present only with `--expect`. Every finished probe must land on that URL. |

A hostname that does not resolve is still connected, when possible, so a disagreement between DNS-over-HTTPS and the network you are on shows up as its own warning.

Comparison ignores fragments, default ports, scheme and host case, and a trailing slash on a non-root path. Query strings are significant. Loop detection keeps non-root trailing slashes, so `/docs` → `/docs/` is not a loop.

This tool does not follow HTML meta refreshes, consult the HSTS preload list, validate DNSSEC, or query WHOIS. The HSTS check only reads the `Strict-Transport-Security` header on each probe's final HTTPS response.

### Pass, warn, fail

The header counts **checks**, not lines of output. A check fails if any failure applies to it, warns if it only has warnings, and passes otherwise. Skipped checks (DNS for an IP, or consistency when fewer than two probes finish) are not counted.

| Code | Level | Meaning |
| --- | --- | --- |
| `dns_nxdomain` | fail | Name is NXDOMAIN |
| `dns_no_address` | fail | No A, AAAA, or CNAME |
| `dns_error` | fail | Lookup failed |
| `dns_partial` | warn | One record type failed; another succeeded |
| `dns_connect_disagreement` | warn | Resolver had no address, but a connection succeeded |
| `redirect_loop` | fail | A URL repeated |
| `redirect_too_many_hops` | fail | Still redirecting at the hop limit |
| `redirect_missing_location` | fail | Redirect with no Location |
| `redirect_error` | fail | Connection, timeout, or non-HTTP redirect |
| `http_error_status` | fail | Final status is 4xx or 5xx |
| `https_downgrade` | fail | An HTTPS URL ended on HTTP |
| `http_not_https` | warn | An HTTP URL never moved to HTTPS |
| `hsts_missing` | warn | Final HTTPS response has no Strict-Transport-Security header |
| `hsts_invalid` | warn | Header is present but not valid, or max-age is missing |
| `hsts_short_max_age` | warn | max-age is below 31536000 seconds |
| `destination_mismatch` | fail | Variants landed on different URLs |
| `expect_mismatch` | fail | A variant missed `--expect` |
| `tls_expired` | fail | Not valid anymore |
| `tls_not_yet_valid` | fail | Not valid yet |
| `tls_hostname_mismatch` | fail | Certificate names do not match the host |
| `tls_untrusted` | fail | Platform trust store rejected the chain |
| `tls_trust_unknown` | warn | The cert was read, but a second handshake could not confirm trust |
| `tls_expiring` | warn | 30 days or fewer remaining |
| `tls_error` | fail | No certificate (timeout, refused, DNS) |
| `tls_verify_skipped` | warn | The chain was fetched only after verification failed, so the hops could still be shown |

Exit status:

| Code | When |
| --- | --- |
| 0 | No failing checks |
| 1 | Any failing check, or any warning when `--strict` is set |
| 2 | Bad arguments |

`--explain` does not change the exit status.

## JSON

`--json` writes one document to stdout. The schema is [`schema/output.schema.json`](schema/output.schema.json).

Top of the github.com capture in [`docs/demo.json`](docs/demo.json):

```json
{
  "version": "0.1.0",
  "elapsed_ms": 173,
  "options": {
    "dns": "doh",
    "doh_provider": "cloudflare",
    "doh_url": null,
    "expect": null,
    "max_hops": 10,
    "timeout_seconds": 20,
    "include_www": true,
    "strict": false
  },
  "summary": {
    "status": "pass",
    "passed": 9,
    "warnings": 0,
    "failures": 0
  }
}
```

`elapsed_ms` on the document is the whole run. Each target has its own `elapsed_ms` (145 for that github.com target). A probe from the same file:

```json
{
  "url": "http://github.com/",
  "final_url": "https://github.com/",
  "final_status": 200,
  "elapsed_ms": 110,
  "loop": false,
  "too_many_hops": false,
  "hops": [
    {
      "url": "http://github.com/",
      "status": 301,
      "location": "https://github.com/",
      "elapsed_ms": 73
    },
    {
      "url": "https://github.com/",
      "status": 200,
      "location": null,
      "elapsed_ms": 35
    }
  ]
}
```

Probes in current reports also include `hsts`. It is `null` when the probe did not finish on an HTTPS response, or when `--no-hsts` was set. Otherwise the object has this shape (`raw` is the final response's header):

```json
{
  "raw": "max-age=31536000; includeSubDomains; preload",
  "max_age": 31536000,
  "include_subdomains": true,
  "preload": true,
  "valid": true
}
```

`valid` is true only when that header parsed and included a numeric max-age. A missing header has `"raw": null` and `"valid": false`. `options.hsts` is false when the check was skipped. The github.com capture above is from version 0.1.0 and does not include these fields.

Color and progress stay off stdout in JSON mode, so the document can be piped.

## CI

`github.com` currently redirects every variant to `https://github.com/`. This job fails if that stops being true:

```yaml
name: redirects
on: [push]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install "git+https://github.com/NeelDire/redirect-check.git"
      - run: redirect-check github.com --expect https://github.com/ --strict
```

Use your own canonical URL in `--expect`. Warnings such as "HTTP does not redirect to HTTPS" exit 0 unless you pass `--strict`.

## Ask Grok

`--explain` sends the finished JSON report to the xAI API and prints a short diagnosis: what is wrong, the likely cause, and what to change (DNS, registrar forwarding, a server redirect, or a certificate renewal). The call is OpenAI-compatible:

```bash
export XAI_API_KEY=...          # https://console.x.ai
redirect-check example.com --explain
```

| | |
| --- | --- |
| Endpoint | `POST https://api.x.ai/v1/chat/completions` |
| Model | `grok-4.7`, or `$XAI_MODEL`, or `--model` |
| Base URL override | `$XAI_API_BASE` |

If `XAI_API_KEY` is unset, the report is unchanged and a skip notice is printed. An API error is shown the same way and does not change the exit status. The key is sent only as a bearer token and is not included in the JSON report.

```python
from redirect_check.runner import check_domains

report = check_domains(["example.com"])
print(report.summary.status, report.to_dict())
```

`check_domains` does not print and does not call the xAI API.

## Development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
ruff check .
ruff format --check .
pytest
```

Tests mock DNS and HTTP. `scripts/render_demo.py` repeats the live github.com capture and writes `docs/demo.svg`, `docs/demo.txt`, and `docs/demo.json`.

## Built with Grok

Built by Neel Dire with Grok Build AI agents.

## License

[MIT](LICENSE)
