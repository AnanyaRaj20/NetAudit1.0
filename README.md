# NetAudit - Smart Network Security Audit and Risk Assessment Tool

![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![Dependencies](https://img.shields.io/badge/runtime%20deps-0-brightgreen) ![License](https://img.shields.io/badge/license-MIT-green) ![CI](https://img.shields.io/badge/CI-GitHub%20Actions-informational)

> Find the unsafe "doors" on your own computer or private network and learn how to close them.

## Problem
Every device has numbered ports. Some, like Telnet (23) and FTP (21), send data without encryption.
Attackers scan for open ports first, yet many students and small users never check their own.
NetAudit scans **systems you own**, reads each service banner, rates every open port **Low / Medium / High**,
prints a table and saves a TXT or JSON report with simple fixes.

## Features
- TCP port scan + banner grabbing with only Python's `socket`
- Risk rating from a small port list; **the banner corrects the guess** (e.g. FTP hiding on port 8080 becomes High)
- Table output, plus TXT/JSON reports with remediation advice
- Safe-use checks: only `127.0.0.1` and private networks, range validation, safe error messages
- **Web dashboard** (plain HTML/CSS/JS): summary cards, severity bar, filters, details panel with fixes, start-scan and reset-demo buttons
- Built-in demo lab of fake services, so no real servers are needed
- Zero runtime dependencies; 82 automated tests; Docker and CI included

## Architecture
```mermaid
flowchart LR
  U[User / CLI] --> V[Validators<br/>IP + port checks]
  V --> S[Scanner<br/>connect + banner]
  S --> R[Risk engine<br/>port list + banner rules]
  R --> P[Reports<br/>table / TXT / JSON]
  L[Demo lab<br/>127.0.0.1 fake services] -. open ports .-> S
  P --> W[Web dashboard<br/>127.0.0.1:8000]
```
More diagrams: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Threat model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Tech stack
| Part | Choice | Why |
|------|--------|-----|
| Language | Python 3.10+ | Easy to read, fast to set up |
| Network | `socket`, `concurrent.futures` | No installs, parallel scanning |
| Validation | `ipaddress`, `re` | Strict allow-list of private ranges |
| CLI / reports | `argparse`, `json` | Standard and predictable |
| Tests / CI | pytest, ruff, bandit, GitHub Actions | Quality and security checks |
| Web UI | Plain HTML/CSS/JS + `http.server` | No framework, starts instantly, little to break |
| Packaging | Docker (non-root) | Reproducible demo |

## Quickstart
```bash
git clone <your-repo-url> && cd netaudit-risk-tool
export PYTHONPATH=src            # Windows PowerShell: $env:PYTHONPATH="src"
python3 -m netaudit demo         # terminal: starts the lab, scans it, shows the table
python3 -m netaudit serve        # dashboard: open http://127.0.0.1:8000
```
Docker: `docker compose up --build` then open http://127.0.0.1:8000

## Web dashboard
Run `python3 -m netaudit serve`, open http://127.0.0.1:8000, then: **Start demo lab** -> **Run scan** ->
click any row for the details panel -> **Reset demo** to start clean.
- Summary cards and a red/amber/green severity bar update after every scan
- Filter by risk or search by port, service or banner; export the report as JSON or TXT
- The server accepts only localhost requests and the same private-only targets as the CLI

## Usage
```bash
# Terminal 1: start fake services
python3 scripts/demo_simulator.py
# Terminal 2: scan them
python3 -m netaudit scan --target 127.0.0.1 --ports 1-10000
python3 -m netaudit scan --ports 1-10000 --save both     # writes reports/netaudit-*.txt/.json
python3 -m netaudit scan --ports 1-10000 --json          # machine-readable
python3 -m netaudit scan --target 192.168.1.0/24 --ports 22,23,80,443   # your own LAN only
```
Example output (see [samples/sample_report.txt](samples/sample_report.txt)):
```
HOST       PORT  SERVICE  RISK    BY      BANNER
127.0.0.1  2121  FTP      High    banner  220 FTP server (vsFTPd 2.3.4) ready.
127.0.0.1  8080  FTP      High    banner  220 ProFTPD 1.3.5 Server (Debian) rea…
127.0.0.1  2525  SMTP     Medium  banner  220 mail.lab.local ESMTP Postfix
127.0.0.1  2222  SSH      Low     banner  SSH-2.0-OpenSSH_9.6p1 Ubuntu-3
```
Exit codes: `0` success, `2` rejected input, `1` unexpected error.

## Configuration
See [.env.example](.env.example): `NETAUDIT_TIMEOUT`, `NETAUDIT_WORKERS`, `NETAUDIT_MAX_HOSTS`, `NETAUDIT_REPORT_DIR`, `NETAUDIT_LOG_LEVEL`.

## Testing
```bash
pip install -r requirements-dev.txt
pytest -q          # expected: 82 passed
ruff check . && bandit -r src -ll
```

## Screenshots to capture (save in `docs/screenshots/`)
1. `00-dashboard.png` - full dashboard after a demo scan (cards, bar, table)
2. `00b-details-drawer.png` - details panel open on the hidden FTP on port 8080
3. `01-demo-table.png` - `python3 -m netaudit demo` coloured table
4. `02-rejected-public-ip.png` - `scan --target 8.8.8.8` showing the safe error
5. `03-json-report.png` - saved JSON report open in an editor
6. `04-pytest-pass.png` - `pytest -q` all green
7. `05-ci-green.png` - GitHub Actions passing

## Roadmap
- v1.2: UDP checks, TLS certificate details, CSV export
- v2.0: scan history, scheduled scans, CVE matching for banner versions

## Ethical use and legal disclaimer
For **educational, defensive and authorised lab use only**. Scan only systems you own or have written
permission to test. The tool refuses public addresses by design; do not modify it to bypass that.
The authors accept no liability for misuse.
