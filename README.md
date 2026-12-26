# http-security-auditor

Defensive, standard-library-only Python 3.11+ CLI and report generator for auditing HTTP security headers, cookie flags, HTTPS redirect chains, and TLS certificate posture. Results include a deterministic 0–100 score, an A–F grade, and CI-friendly exit codes. An offline `demo` mode renders fictional sample sites with zero network calls.

## Demo

![Animated demo of http-security-auditor running the offline hardened, legacy, and misconfigured profiles: A–F grades, header/cookie/redirect/TLS findings, HTML reports, SARIF output, and --fail-under CI exit gating](assets/demo.gif)

Recorded from the real `http-security-auditor` CLI using the offline demo profiles (`hardened`, `legacy`, and `misconfigured`). The GIF shows deterministic A–F grading, header/cookie/redirect/TLS findings, generated HTML/Markdown/SARIF reports, and `--fail-under` CI exit gating. No live scans.

For reduced-motion viewing, use the static poster: [assets/demo-poster.png](assets/demo-poster.png).

## Architecture

```
                 +---------------------------+
                 | CLI  audit / demo         |
                 +-------------+-------------+
                               |
           +-------------------+-------------------+
           |                                       |
           v                                       v
 +---------------------+               +-----------------------+
 | demo.py             |               | fetcher.py            |
 | hardened / legacy / |               | http.client + ssl     |
 | misconfigured       |               | SSRF checks, timeouts |
 | (no network)        |               | headers-only reads    |
 +----------+----------+               +-----------+-----------+
            |                                      |
            +------------------+-------------------+
                               v
                    +----------------------+
                    | audit.py + rules.py  |
                    | findings, score, A-F |
                    +----------+-----------+
                               v
                    +----------------------+
                    | reports.py           |
                    | text json markdown   |
                    | html sarif           |
                    +----------------------+
```

## Quickstart

```bash
python -m pip install -e ".[dev]"

# Offline sample reports (no network)
http-security-auditor demo --profile hardened
http-security-auditor demo --profile legacy --format markdown
http-security-auditor demo --profile misconfigured --format html --output report.html

# Live audit of a host you are authorized to test
http-security-auditor audit https://example.com --format text
http-security-auditor audit https://example.com --format json --fail-under B
```

`--fail-under` accepts a score (`80`) or a letter grade (`B`). Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Audit completed and met `--fail-under` (or no threshold was set) |
| `1` | Score or grade is below `--fail-under` |
| `2` | Invalid arguments, blocked target, or network error |

## Scoring and grading

The score starts at 100. Each finding subtracts a fixed amount by severity. Informational TLS notes do not change the score. The result never drops below 0.

| Severity | Deduction |
| --- | --- |
| critical | 25 |
| high | 15 |
| medium | 8 |
| low | 3 |
| info | 0 |

| Score | Grade |
| --- | --- |
| 90–100 | A |
| 80–89 | B |
| 70–79 | C |
| 60–69 | D |
| 0–59 | F |

Checks include HTTPS upgrade and redirect status, HSTS (`max-age` and `includeSubDomains`), CSP (`unsafe-inline`, `unsafe-eval`, wildcard sources), `X-Content-Type-Options`, clickjacking headers, `Referrer-Policy`, `Permissions-Policy`, version-leaking `Server` / `X-Powered-By`, cookie `Secure` / `HttpOnly` / `SameSite`, TLS protocol, and certificate expiry.

## Output formats

| Format | Use |
| --- | --- |
| `text` | Concise terminal summary |
| `json` | Structured machine-readable report |
| `markdown` | Pull request comments and client write-ups |
| `html` | Standalone HTML+CSS report; values are escaped with `html.escape` |
| `sarif` | SARIF 2.1.0 for GitHub Code Scanning |

## GitHub Actions CI gating

```yaml
- name: Audit production headers
  run: |
    pip install .
    http-security-auditor audit https://www.example.com \
      --format sarif \
      --output http-audit.sarif \
      --fail-under B
```

The repository CI workflow runs `ruff check .` and `pytest -v` on Python 3.11 and 3.12.

## Authorized use

Only audit systems you own or have explicit permission to test. The live `audit` command performs network requests. By default it blocks loopback, private, link-local, shared/CGNAT, and other non-global addresses, including on redirect hops. `--allow-private-ips` is reserved for authorized local testing.

Requests retain semicolon path parameters, including across redirects, and literal
IPv6 authorities use bracketed Host headers. Explicit ports must be 1–65535;
invalid ports are rejected before DNS lookup rather than silently using a default.

This tool reports configuration posture. It is not an exploit framework and does not replace a full application security review.
