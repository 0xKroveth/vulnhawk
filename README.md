# VulnHawk — by 0xKroveth

A modular web vulnerability scanner for **authorized** security testing, written
in Python. It crawls a target, runs a set of OWASP-aligned checks, and produces
a graded report in the terminal, an **interactive dashboard**, HTML, and JSON.

Built as a portfolio project to demonstrate practical AppSec knowledge:
crawling, authenticated scanning, passive/active testing, blind-injection
detection, finding triage, and reporting.

GitHub: https://github.com/0xKroveth

> **Legal notice.** VulnHawk sends HTTP requests to the host you point it at.
> Scanning systems you do not own or have **written permission** to test may be
> illegal. This tool is for authorized assessments, CTFs, and labs only. The
> author assumes no liability for misuse.

## Features

| Check | Type | What it finds |
|-------|------|---------------|
| `security-headers`    | passive | Missing/weak CSP, HSTS, X-Frame-Options, etc. |
| `cookie-flags`        | passive | Cookies lacking Secure / HttpOnly / SameSite |
| `info-disclosure`     | passive | Version banners, exposed `.git`, `.env`, backups |
| `csrf`                | passive | POST forms with no anti-CSRF token |
| `file-upload`         | passive | Upload endpoints needing server-side validation |
| `sql-injection`       | active  | Error-based SQLi in GET parameters |
| `blind-sql-injection` | active  | Boolean- and time-based blind SQLi |
| `reflected-xss`       | active  | Parameters reflected into HTML without encoding |
| `path-traversal`      | active  | Path traversal / local file inclusion |
| `open-redirect`       | active  | Parameters that redirect to an external host |
| `command-injection`   | active  | Time-based OS command injection |

### Interactive dashboard

After a scan, VulnHawk opens a full-screen terminal dashboard (built on `rich`,
no extra dependency) to browse findings: arrow keys to move, `Enter` to expand
details, `1`–`5` to filter by severity, `a` for all, `q` to quit. It is skipped
automatically when output is piped or not a TTY, and with `--no-dashboard`.

### Authenticated scanning

Point the scanner at pages behind a login with custom headers/cookies:

```bash
vulnhawk https://app.example --auth-bearer "$TOKEN"
vulnhawk https://app.example --header "X-API-Key: abc" --cookie "session=xyz"
```

Safety is built in, not bolted on:

- **Authorization gate** — nothing is sent until you confirm you are authorized
  (interactive prompt, or `--i-am-authorized` for CI).
- **Scope lock** — every request is checked against the target host; the scanner
  never follows a link off-site.
- **Rate limiting** — a configurable delay between requests (`--delay`).
- **Detection, not exploitation** — active checks confirm a vulnerability exists
  and stop there. They do not extract data or deliver working payloads.

## Install

```bash
git clone https://github.com/0xKroveth/vulnhawk.git
cd vulnhawk
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

## Usage

```bash
# Passive checks only (safe, read-only)
vulnhawk http://localhost:8080

# Add active checks (sends crafted input to parameters)
vulnhawk http://localhost:8080 --active

# Run a single check
vulnhawk http://localhost:8080 --only security-headers

# CI mode: assert authorization, fail the build on High+ findings
vulnhawk http://localhost:8080 --active --i-am-authorized --fail-on high --no-dashboard
```

Reports are written to `./vulnhawk-report/` as `report.html` and `report.json`.

### Useful flags

| Flag | Default | Purpose |
|------|---------|---------|
| `--active` | off | Enable SQLi/XSS checks |
| `--only CHECK` | — | Run only named check(s), repeatable |
| `--max-pages N` | 50 | Crawl page cap |
| `--max-depth N` | 3 | Crawl depth cap |
| `--delay S` | 0.3 | Seconds between requests |
| `--insecure` | off | Skip TLS verification |
| `--header "N: V"` | — | Extra request header, repeatable (auth) |
| `--cookie "n=v"` | — | Request cookie, repeatable (auth) |
| `--auth-bearer TOKEN` | — | Shortcut for a Bearer Authorization header |
| `--no-dashboard` | off | Skip the interactive dashboard |
| `--fail-on SEV` | — | Non-zero exit at/above severity (CI gate) |

## Architecture

```
vulnhawk/
├── core/       target + scope, HTTP client, crawler, scanner, finding model
├── checks/     one module per check, registered in registry.py
├── report/     JSON + HTML rendering + interactive terminal dashboard
└── cli.py      argument parsing and the authorization gate
```

Each check extends `checks.base.Check` and yields `Finding` objects — adding a
new check is a single file plus one line in the registry.

## Development

```bash
pip install -e ".[dev]"
pytest            # spins up a local vulnerable server and scans it end-to-end
```

The test suite runs a deliberately-vulnerable HTTP server on localhost, so every
check is validated against a real HTTP path without touching an external host.

## License

MIT — see [LICENSE](LICENSE).
