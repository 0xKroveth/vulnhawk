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
automatically when output is piped or not a TTY, or by setting `DASHBOARD = False`.

### Authenticated scanning

Scan pages behind a login by setting `HEADERS` / `COOKIES` in the CONFIG section:

```python
HEADERS = {"Authorization": "Bearer eyJ..."}
COOKIES = {"session": "abc123"}
```

Safety is built in, not bolted on:

- **Authorization gate** — nothing is sent until you set `I_AM_AUTHORIZED = True`,
  confirming you are authorized to test the target.
- **Scope lock** — every request is checked against the target host; the scanner
  never follows a link off-site.
- **Rate limiting** — a configurable delay between requests (`--delay`).
- **Detection, not exploitation** — active checks confirm a vulnerability exists
  and stop there. They do not extract data or deliver working payloads.

## Install

VulnHawk is a **single file**: `vulnhawk.py`. Just grab it and install the three
dependencies.

```bash
git clone https://github.com/0xKroveth/vulnhawk.git
cd vulnhawk
python3 -m venv .venv && source .venv/bin/activate
pip install requests beautifulsoup4 rich
```

## Usage

There are **no command-line arguments**. Just run it — the tool **asks for the
target** and for your authorization confirmation at runtime:

```bash
python vulnhawk.py
```

```
Target URL: https://localhost:8080
Confirm you are authorized to test https://localhost:8080. Type 'yes' to continue: yes
Run active checks (SQLi, XSS, traversal, ...)? [Y/n]: y
```

Reports are written to `./vulnhawk-report/` as `report.html` and `report.json`,
and (on a real terminal) an interactive dashboard opens to browse the findings.

Anything else (auth headers/cookies, crawl limits, pacing) is set in the
`CONFIG` block at the top of `vulnhawk.py`.

### Configuration options

| Setting | Default | Purpose |
|---------|---------|---------|
| `TARGET` | `""` | Optional default shown at the "Target URL" prompt |
| `I_AM_AUTHORIZED` | `False` | `True` skips the runtime authorization prompt (automation) |
| `ACTIVE` | `True` | Default answer to the "run active checks?" prompt |
| `HEADERS` / `COOKIES` | `{}` | Auth for scanning behind a login |
| `MAX_PAGES` / `MAX_DEPTH` | `50` / `3` | Crawl limits |
| `DELAY` / `TIMEOUT` | `0.3` / `10` | Request pacing and timeout |
| `VERIFY_TLS` | `True` | Verify TLS certificates |
| `OUT_DIR` | `vulnhawk-report` | Where reports are written |
| `DASHBOARD` | `True` | Open the interactive terminal dashboard |

## How it works

`vulnhawk.py` is organised in clear sections: the finding model, target/scope
enforcement, a rate-limited HTTP client, the crawler, one class per check, the
scan engine, the JSON/HTML reporters, and the interactive dashboard. Each check
is a small class that yields `Finding` objects, so adding one is a few lines.

## Development

```bash
pip install -e ".[dev]"
pytest            # loads vulnhawk.py and scans a local vulnerable server
```

The test suite runs a deliberately-vulnerable HTTP server on localhost, so every
check is validated against a real HTTP path without touching an external host.

## License

MIT — see [LICENSE](LICENSE).
