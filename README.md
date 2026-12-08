# API Security Scanner

A Python security scanner for REST APIs. It reads an OpenAPI specification, sends real
requests to a running API, and reports what it finds against the OWASP API Security
Top 10 (2023). Results are shown in a Streamlit console, stored in SQLite, scored with
CVSS v3.1, and exported as a PDF report or as SARIF for GitHub code scanning.

Everything is measured against a live target: the scanner sends the requests, reads the
responses, and reports what came back.

![Dashboard](screenshots/dashboard.jpeg)

## What it does

1. Loads an OpenAPI 3 specification (`openapi.json`) and resolves the target base URL.
2. Runs a set of test modules against that base URL, each focused on one weakness class.
3. Records every request it sends (method, path, status code, latency, credential used).
4. Turns confirmed behaviour into findings, with the raw response kept as evidence.
5. Scores each finding with a CVSS v3.1 base score and vector, and the whole scan with a
   0-100 risk score.
6. Saves the scan to SQLite so history, trends and before/after comparison work.

## OWASP API Security Top 10 coverage

| Category | Module | What the module tests |
| --- | --- | --- |
| API1:2023 Broken Object Level Authorization | `modules/bola.py` | Requests objects that belong to another user with a valid low-privilege token, and checks whether the API returns or accepts them. |
| API2:2023 Broken Authentication | `modules/auth.py` | Probes the authentication boundary: unauthenticated and malformed-token requests, and whether failed attempts are rate limited. |
| API3:2023 Broken Object Property Level Authorization | `modules/bopla.py` | Sends extra properties in an update body (role, balance) and checks whether they are written back. |
| API4:2023 Unrestricted Resource Consumption | `modules/resources.py` | Requests collection endpoints and measures response size, pagination and throttling behaviour. |
| API5:2023 Broken Function Level Authorization | `modules/roles.py` | Calls administrative routes with a non-admin token and with no token at all. |
| API8:2023 Security Misconfiguration | `modules/misconfig.py` | Checks for exposed debug routes, verbose errors and missing security headers. |

API6, API7, API9 and API10 are not implemented yet. The dashboard only ever shows the
six modules above, so the coverage shown on screen matches the code.

## Architecture

```
app.py                  Streamlit dashboard (presentation only)
vuln_app.py             deliberately vulnerable test API, port 5000
vuln_app_fixed.py       hardened counterpart used for the before/after demo, port 5001
openapi.json            OpenAPI spec of the vulnerable API
openapi_secure.json     OpenAPI spec of the fixed API
run_scan.py             headless scan runner (no dashboard)
tests_smoke.py          smoke tests

core/pipeline.py        orchestrates the scan, calls every module, reports progress
modules/                one module per OWASP category (bola, auth, bopla, roles,
                        resources, misconfig)
ai/masking.py           masks sensitive values before anything leaves the machine
ai/explain.py           turns a finding into an explanation and a remediation hint
db/database.py          SQLite storage: scans and findings
report/pdf.py           PDF report
report/fixes.py         per-finding remediation steps
report/cvss.py          CVSS v3.1 base score and vector
report/sarif.py         SARIF 2.1.0 export
start.bat               starts the test APIs and the dashboard on Windows
```

The dashboard never invents data: it renders what `core/pipeline.py` returned and what
`db/database.py` stored. The request log is captured by wrapping Python's `http.client`
transport for the duration of a scan, so each line is a request the scanner really sent.

## Requirements

- Windows 10 or 11 (Linux and macOS work too)
- Python 3.10 or newer (CI uses 3.11)
- No Docker, no database server: SQLite ships with Python

## Run it on Windows

```bat
cd security_scanner
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

Then either double-click `start.bat`, or start the pieces yourself:

```bat
python vuln_app.py                 :: vulnerable API on http://127.0.0.1:5000
python vuln_app_fixed.py           :: fixed API on http://127.0.0.1:5001
streamlit run app.py               :: dashboard on http://localhost:8501
```

Open <http://localhost:8501>, pick a target, and press **Run scan**.

The AI explanation step is optional. If it is enabled, set the provider key in the
environment before starting the dashboard; the scanner runs fine with it switched off.

## Dashboard

**Target panel.** Shows the base URL resolved from the OpenAPI spec the scan will use,
the IP the hostname resolves to, the port and protocol, and the result of a real TCP
connect. If the API is not running, it says so instead of guessing.

**Live scan.** The scan runs module by module with the result of each module appearing
as it finishes.

**HTTP request log.** Every request the scanner sends, streamed while the scan runs:
timestamp, method, path, status code, latency and the token used. The same log stays
available on the findings tab for the scan you just ran.

![HTTP request log](screenshots/request-log.jpeg)

**Findings.** Each finding carries its severity, the OWASP category, the endpoint, the
description, the raw response as evidence, a remediation guide and, when enabled, an AI
explanation.

![Finding with CVSS vector](screenshots/finding-cvss.jpeg)

**Risk trend.** The risk score of every stored scan, so a hardening change can be shown
as a drop in risk rather than a claim.

![Risk trend](screenshots/trend.jpeg)

**Compare scans.** Two scans side by side: score before and after, findings fixed, still
open and new.

**Exports.** A PDF report per scan, and a SARIF 2.1.0 file for GitHub.

## Scoring

The risk score is a weighted count, capped at 100:

| Severity | Weight |
| --- | --- |
| Critical | 25 |
| High | 10 |
| Medium | 4 |
| Low | 1 |

Bands: 70+ CRITICAL, 40+ HIGH RISK, 20+ MODERATE, below that LOW RISK. The bundled
vulnerable demo currently reports 10 findings and 79/100; the fixed variant reports 0
findings and 0/100.

Each finding also gets a CVSS v3.1 base score and full vector. The base metrics come from
how the weakness is reached in that category (for example BOLA needs a valid low-privilege
token, Broken Authentication needs none) and the impact set is chosen so the CVSS rating
matches the severity the module assigned. That keeps the two numbers consistent on screen
instead of contradicting each other. The table is self-checked:

```bat
python report/cvss.py
```

## Exports

**PDF.** One report per scan: cover, score, findings with evidence and remediation.

**SARIF 2.1.0.** `report/sarif.py` writes the same findings as SARIF, with one rule per
OWASP category, the endpoint as a logical location, the CVSS score and vector in the
result properties, and a stable fingerprint per finding. GitHub code scanning reads it
and lists the findings in the repository's Security tab.

The included workflow `.github/workflows/security-scan.yml` does this on every push and
pull request: it installs the dependencies, starts the vulnerable test API on port 5000,
runs a headless scan, and uploads the SARIF file. To upload a scan by hand instead, open
**Security > Code scanning > Upload SARIF** in the repository and pick the file the
dashboard exported.

## Test target

`vuln_app.py` is a small Flask API that is **deliberately vulnerable**: broken object
level authorization on `/users/<id>`, mass assignment on `PUT /users/<id>`, admin routes
without a role check, no rate limiting, and an exposed `/debug` route. It exists only to
give the scanner something to find, and it must never be deployed anywhere except
`127.0.0.1`. It ships with 12 demo accounts so that object-level tests hit real records.

`vuln_app_fixed.py` implements the same endpoints with the fixes applied, which is what
the before/after comparison is for.

## Limitations

- Six of the ten OWASP API categories are implemented; the table above is the whole list.
- The scanner tests the API described by the spec it is given. It does not crawl, and it
  does not authenticate on its own beyond the token you provide.
- The request log covers traffic that goes through Python's HTTP stack, which is how the
  modules send requests. A module that used raw sockets would not appear there.
- The dashboard is a local tool. There is no user management and no TLS.
- Findings are heuristic: a module confirms behaviour, not exploitability. The evidence
  panel is there so a human can judge each one.

## Tech stack

Python 3.11, Streamlit, Flask, requests, SQLite, ReportLab, SARIF 2.1.0, CVSS v3.1.

Built as a university Work Based course project.
