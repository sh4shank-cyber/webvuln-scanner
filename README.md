# Web App Vulnerability Scanner

A Python web application vulnerability scanner that crawls a target site and automatically tests it for **SQL injection**, **reflected XSS**, and **broken authentication** patterns. Built on `requests` + `BeautifulSoup` for crawling and testing, with an optional **OWASP ZAP** integration for a deeper active scan using ZAP's rule set.

## Features

- **Same-origin crawler** — discovers pages and HTML forms within the target domain, respects `robots.txt` by default, configurable page budget and request delay
- **SQL injection detection**:
  - Error-based (SQL error signatures reflected in responses)
  - Boolean-based blind (response differs between true/false condition payloads)
  - Time-based blind (opt-in — adds latency to the target)
- **Reflected XSS detection** — injects a unique per-run marker in common XSS vectors and confirms **unescaped** reflection (won't flag properly-encoded output)
- **Broken authentication heuristics**:
  - Session cookies missing `Secure`/`HttpOnly` flags
  - Login forms submitted over plaintext HTTP
  - State-changing forms missing a CSRF token field
  - Username enumeration via differing login error messages
- **OWASP ZAP integration** (optional) — hands the target to a running ZAP instance for spidering + active scan, merges ZAP's alerts into the same unified report
- **JSON + HTML reports**, severity-ranked
- **Explicit authorization gate** — the tool requires you to confirm you're authorized to scan the target before it sends a single test payload

## ⚠️ Legal & ethical use

This tool actively sends attack-pattern payloads (SQLi/XSS test strings) to the target and submits its forms. **Only scan applications you own or have explicit written authorization to test.** Unauthorized scanning may violate computer misuse laws in your jurisdiction and can trigger WAF blocks, alerts, or logging on systems you don't control. This project is intended for authorized penetration testing, bug bounty programs (within their scope rules), and security education on your own test environments.

## Requirements

- Python 3.8+
- `pip install -r requirements.txt`
- (Optional) [OWASP ZAP](https://www.zaproxy.org/) running with its API enabled, for the `--zap` integration

## Installation

```bash
git clone https://github.com/<your-username>/webvuln-scanner.git
cd webvuln-scanner
pip install -r requirements.txt
```

## Usage

Basic scan (interactive authorization prompt):

```bash
python3 vulnscan.py -u https://your-test-site.com
```

Skip the interactive prompt (you must still be authorized):

```bash
python3 vulnscan.py -u https://your-test-site.com --confirm
```

Custom output name, larger crawl, slower rate (be polite to the target):

```bash
python3 vulnscan.py -u https://your-test-site.com --confirm -o incident_scan --max-pages 100 --delay 1.0
```

Authenticated scan (pass a session cookie so the crawler can reach logged-in pages):

```bash
python3 vulnscan.py -u https://your-test-site.com --confirm --cookie "session=abc123"
```

Enable time-based blind SQLi tests (more intrusive — adds real latency to requests):

```bash
python3 vulnscan.py -u https://your-test-site.com --confirm --enable-time-based
```

Include an OWASP ZAP active scan (requires ZAP running locally with its API enabled):

```bash
python3 vulnscan.py -u https://your-test-site.com --confirm --zap --zap-api-key YOUR_ZAP_KEY
```

### CLI reference

```
-u, --url              Target base URL (required)
-o, --outfile           Output base filename (default: scan_<timestamp>)
--confirm               Skip the interactive authorization prompt
--max-pages             Max pages to crawl (default: 50)
--delay                 Delay between requests in seconds (default: 0.4)
--timeout               Per-request timeout in seconds (default: 10)
--ignore-robots         Don't respect robots.txt while crawling
--enable-time-based     Enable time-based blind SQLi tests (off by default)
--cookie NAME=VALUE     Send an authenticated session cookie (repeatable)
--header "Name: value"  Extra request header (repeatable)
--zap                   Also run an OWASP ZAP active scan
--zap-url               ZAP API base URL (default: http://127.0.0.1:8080)
--zap-api-key           ZAP API key
-v, --verbose           Verbose logging
```

### Output files

| File | Contents |
|---|---|
| `<base>.json` | Machine-readable findings, grouped by severity |
| `<base>.html` | Human-readable report with a sortable findings table |

## Architecture

```
scanner/
├── crawler.py          Same-origin crawler (requests + BeautifulSoup)
├── forms.py             HTML form parsing/submission helpers
├── payloads.py           SQLi/XSS payloads and error signatures
├── findings.py           Shared Finding data model + de-duplicating collector
├── sqli.py               SQL injection scanner (error/boolean/time-based)
├── xss.py                Reflected XSS scanner
├── auth.py               Broken authentication heuristics
├── zap_integration.py    Optional OWASP ZAP REST API client
└── report.py             JSON + HTML report generation
vulnscan.py              CLI entrypoint: authorization gate, crawl, scan, report
```

## Running tests

The test suite spins up a small, deliberately vulnerable Flask app in-process and scans it directly — no external network access needed:

```bash
pip install -r requirements-dev.txt
pytest tests/ -v
```

## Setting up OWASP ZAP for the `--zap` flag

```bash
# Start ZAP in daemon mode with its API enabled
zap.sh -daemon -port 8080 -config api.key=<your-api-key>

# Then run vulnscan.py with --zap
python3 vulnscan.py -u https://your-test-site.com --confirm --zap --zap-api-key <your-api-key>
```

If ZAP isn't reachable, the `--zap` flag is skipped gracefully and the scan continues with just the built-in checks.

## License

MIT — see [LICENSE](LICENSE).
