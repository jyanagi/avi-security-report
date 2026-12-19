# Avi Load Balancer Security and PQC Compliance Report

![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Avi](https://img.shields.io/badge/Avi%20Load%20Balancer-31.2.1%2B%20%7C%2032.1.x-0091da)
![Mode](https://img.shields.io/badge/API%20access-read--only-success)
![Sanitize](https://img.shields.io/badge/reports-sanitize%20for%20sharing-6f42c1)

> **Unofficial project.** This is an independent, community-built tool. It is not an official VMware or Broadcom product and is not supported, endorsed or certified by VMware or Broadcom. See [Disclaimer](#disclaimer).

A single Python script that generates a **Web Security** or **Application Security** report for virtual services on **VMware Avi Load Balancer**. It focuses on **post-quantum cryptography (PQC) readiness**, and checks each virtual service against 10 compliance frameworks:

| | | |
|---|---|---|
| CNSA 1.0 | CNSA 2.0 | FIPS 140-3 |
| FIPS 140-2 | GDPR | HIPAA |
| PCI-DSS 4.0 | NIST SP 800-207 | DoD Zero Trust RA 2.0 |
| NIST SP 800-53 | | |

It collects configuration and traffic analytics from the Avi REST API and writes the results as JSON, HTML, PDF, Markdown and CSV, laid out as a security assessment report: a cover and table of contents, an executive summary with a Security Posture Score and a PQC Readiness Score, recommended remediation projects, detailed findings and appendices that show how each score was calculated.

![Executive summary](docs/images/01-executive-summary.png)

## Contents

- [Features](#features)
- [Report gallery](#report-gallery)
- [Quick start](#quick-start)
- [Installation](#installation)
- [Usage](#usage)
- [Terminal UI](#terminal-ui)
- [Output files](#output-files)
- [How it works](#how-it-works)
- [Sanitizing reports for sharing](#sanitizing-reports-for-sharing)
- [Compliance frameworks](#compliance-frameworks)
- [Check catalog](#check-catalog)
- [Security considerations](#security-considerations)
- [Validating in your environment](#validating-in-your-environment)
- [Testing without a controller](#testing-without-a-controller)
- [Scheduling](#scheduling)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)
- [Repository layout](#repository-layout)
- [Disclaimer](#disclaimer)

## Features

**Cryptographic posture**
- TLS version inventory from configuration and from observed handshakes in the selected time window
- Cipher suite analysis: strong / legacy / weak / insecure, FIPS-approved, CNSA 1.0 and CNSA 2.0 suites
- PQC readiness: ML-KEM key exchange groups (pure and hybrid), ML-DSA certificates, observed PQC handshake rate
- Certificate inventory: key type and size, signature hash, expiry, self-signed, CNSA key strength

**Application security**
- WAF mode, paranoia level, CRS version and age, rule coverage, disabled attack groups, PSM and learning
- API discovery with Shadow / Orphan / Zombie / Active (SOZA) classification and authentication signals
- Bot management detectors, rate limiting, network security policies and DoS events
- HTTP hardening (HTTPS redirect, HSTS, cookie flags), logging, field masking and log streaming

**Reporting**
- Assessment-style layout: cover page, table of contents (with PDF bookmarks), executive summary, overview, recommended projects, project details, compliance mapping, remediation and appendices
- Two scores from 0 to 100 (Low, Medium, High), shown as color-coded gauges: the **Security Posture Score** for the environment and each virtual service, and the **PQC Readiness Score**
- Eight **Recommended Projects** (for example *Adopt Post-Quantum Cryptography* or *Enforce Web Application Firewall Protection*) group the findings into workstreams, each with key metrics, affected services and remediation steps with Avi UI and API paths. Metrics with problems are shown first, and every failing check gets a metric, so the "services affected" count is always explained on the card. Controller-wide settings such as FIPS mode are shown once as a controller metric and do not count as affected services.
- A separate executive summary report for leadership (HTML, PDF and Markdown) alongside the full technical report
- Optional `--brand-logo` and `--report-title` for your own cover and footer branding

**Running it**
- Live progress bar with a line per worker, so long runs never look hung; plain progress lines when output is redirected
- `--dry-run` resolves the selection and estimates API calls and run time without querying analytics or writing files
- Built for large controllers: configuration is loaded in bulk, idle virtual services skip empty log queries, and workers scale with the selection (see [Performance on large controllers](#performance-on-large-controllers))
- Interactive numbered menus (paginated past 10 items, multi-select, back navigation), an optional full-screen terminal UI (`--tui`) on Linux, macOS and Windows, or fully non-interactive flags
- Choose the report type, compliance frameworks and time window (7 days, month, quarter, year)
- Read-only: only GET requests plus `/login` and `/logout`
- `--sanitize` replaces identifiers with consistent placeholders, so a report can be shared without exposing hostnames, IPs or application names
- Hardened by default: reports are owner-only, redirects are refused, untrusted log data is escaped in every format, and dependencies are hash-pinned

## Report gallery

All screenshots come from the sample report in [`examples/`](examples/), generated with `--demo`.

### Executive summary report

Each run also writes a short leadership report as a separate file. It contains:
- a cover page
- the Security Posture and PQC Readiness scores, with a one-line verdict and key messages
- the recommended projects with their key metrics
- the top remediation priorities, a compliance scorecard and a risk table for each virtual service

![Executive summary report](docs/images/00-executive-summary-report.png)

### Full technical report

The cover carries the report name, a unique report ID, the period and who generated it. Add your own logo with `--brand-logo`.

![Report cover](docs/images/15-cover.png)

### Recommended projects

Findings are grouped into remediation projects. Each card explains why the project matters and shows its key metrics, with problem counts in red.

![Recommended projects](docs/images/13-recommended-projects.png)

### Overview of current security posture

Headline tiles, open findings by severity, the observed TLS version mix and the posture of every virtual service.

![Overview](docs/images/14-overview.png)

### Project details

Each project has its own section with metric tiles, the supporting data tables, its findings and the recommended actions. TLS version inventory, and cipher suite analysis per SSL/TLS profile with observed traffic percentages:

![TLS and cipher analysis](docs/images/02-tls-cipher-analysis.png)

PQC readiness per virtual service, from "Not Ready" up to "CNSA 2.0 Aligned" (ML-KEM-1024 plus ML-DSA-87).

![PQC readiness](docs/images/03-pqc-readiness.png)

Certificate inventory with expiry status and CNSA 1.0 / 2.0 key strength.

![Certificates](docs/images/04-certificates.png)

### Application security

WAF coverage and API discovery results.

![WAF and API discovery](docs/images/05-waf-api-discovery.png)

API endpoint inventory with SOZA classification and authentication signals, plus bot and DDoS protections.

![API endpoints and bot/DDoS](docs/images/06-api-endpoints-bot-ddos.png)

### Compliance mapping

Each framework gets an alignment score, a reference legend and a list of gaps with control references. This example is DoD ZT RA 2.0, mapped to pillars and capabilities.

![DoD ZT compliance mapping](docs/images/07-compliance-dod-zt.png)

### Risk ratings and remediation

Security posture for each virtual service, and remediation priorities ordered by severity and compliance impact.

![Risk and remediation](docs/images/08-risk-remediation.png)

### PDF output

The same report as a US Letter PDF, with a table of contents, PDF bookmarks, a running header and numbered footers.

![PDF report](docs/images/09-pdf-report.png)

## Quick start

```bash
git clone https://github.com/jyanagi/avi-security-report.git
cd avi-security-report
python3 -m venv .venv && source .venv/bin/activate
pip install --require-hashes -r requirements.txt

# Try it with built-in sample data (no controller needed)
python3 avi_security_report.py --demo

# Run against your controller
python3 avi_security_report.py --controller avi-ctrl.example.com --ca-bundle lab-root-ca.pem

# Same, producing a report that is safe to share outside your organization
python3 avi_security_report.py --controller avi-ctrl.example.com --ca-bundle lab-root-ca.pem --sanitize

# See what a run would do (selection, API calls, time estimate) without running it
python3 avi_security_report.py --controller avi-ctrl.example.com --ca-bundle lab-root-ca.pem --dry-run

# Optional full-screen terminal UI (needs requirements-tui.txt)
python3 avi_security_report.py --tui --demo
```

## Installation

Requires Python 3.11 or newer on Linux, macOS or Windows.

```bash
python3 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install --require-hashes -r requirements.txt
```

To include the optional full-screen terminal UI, install `requirements-tui.txt` instead. It is a superset of `requirements.txt` that adds Textual (pure Python, no system libraries):

```bash
pip install --require-hashes -r requirements-tui.txt
```

`requirements.txt` pins every package, including transitive dependencies, to an exact version and SHA-256 hash, so pip refuses any package that does not match. `requirements.in` and `requirements-tui.in` list the top-level packages. To update the pins:

```bash
pip install pip-tools
pip-compile --generate-hashes --strip-extras --allow-unsafe -o requirements.txt requirements.in
pip-compile --generate-hashes --strip-extras --allow-unsafe -o requirements-tui.txt requirements-tui.in
```

| Package | Required | Purpose |
|---|---|---|
| `requests`, `urllib3` | Yes | Avi REST API, retries with backoff on 429 and 5xx |
| `reportlab` | For PDF | PDF output (skipped with a warning if missing) |
| `rich` | Optional | Live progress display (plain progress lines without it) |
| `textual` | Optional | Full-screen terminal UI (`--tui`); only in `requirements-tui.txt` |
| `cryptography` | Optional | Parses certificate PEM when `key_params` is not returned |
| `PyYAML` | Optional | YAML OpenAPI specs (JSON specs need nothing extra) |

No system libraries are required. The reports use the Metropolis typeface, which is public domain (Unlicense) and bundled in `assets/fonts/`; it is embedded in the HTML and PDF output, so readers need nothing installed. If the folder is missing, PDFs fall back to Helvetica and HTML to the system sans-serif font.

### Avi account

Use a read-only account whose role can read:
- virtual services
- SSL, application, analytics, WAF and bot profiles and policies
- certificates
- pools
- analytics and logs
- system configuration

Give it access to every tenant you plan to report on.

| Method | Flags | Environment variables |
|---|---|---|
| Password | `--username`, `--password` (or prompt) | `AVI_USERNAME`, `AVI_PASSWORD` |
| API token (also for SAML accounts) | `--username`, `--token` (or prompt) | `AVI_USERNAME`, `AVI_TOKEN` |

### SAML single sign-on accounts

SAML sign-in is a browser flow: the controller redirects to your identity provider, which may prompt for MFA, and posts the assertion back to the browser. The REST API `/login` endpoint takes a username with a password or an API token, not a SAML assertion, so a script cannot sign in with SAML directly. This is how Avi works for every API client, not a limit of this script. Avi documents two routes for SAML users:

1. **API token (recommended).** Sign in to the Avi UI with SAML, open the user menu, choose **Generate Token**, set an expiry and copy the token. Then run the script with your Avi username and that token:
   ```bash
   export AVI_USERNAME=jane.doe@example.com AVI_TOKEN=xxxxxxxx
   python3 avi_security_report.py --controller avi-ctrl.example.com --ca-bundle lab-root-ca.pem
   ```
   In the terminal UI, choose **API token** on the login form. The script sends the token as Avi's token login, and if the controller refuses that, as the password, which is how Avi documents token use for SAML accounts. Tokens expire, and logging out does not revoke them, so give them a short life.
2. **A local or LDAP service account.** Controllers that use SAML for people usually keep local or LDAP accounts for automation. A read-only service account works with `--password` or `AVI_PASSWORD`.

The Avi Python SDK can also sign in through Okta or OneLogin by replaying their login forms with your identity provider password. This script does not do that: it would need your identity provider password, it supports only those two providers, and it fails when MFA is required.

The script verifies the controller certificate by default. If your controller uses an internal CA, pass the root CA with `--ca-bundle` (see [Troubleshooting](#troubleshooting)).

## Usage

### Interactive

```bash
python3 avi_security_report.py --controller us-east-avi.demo.lab
```

The script prompts for these, in order:
1. Credentials
2. Tenant
3. Cloud
4. Virtual service
5. Report type
6. Compliance frameworks
7. Duration

### Valid combinations only

The report type and framework menus only offer choices that produce checks:

| Report type | Frameworks offered |
|---|---|
| Web Security | All 10 |
| Both | All 10 |
| Application Security | GDPR, HIPAA, PCI-DSS 4.0, NIST SP 800-207, DoD ZT RA 2.0, NIST SP 800-53 |

CNSA 1.0, CNSA 2.0, FIPS 140-3 and FIPS 140-2 cover only cryptographic controls (TLS, ciphers, PQC, certificates). Those checks do not run in an Application Security report, so the menu leaves these four frameworks out and prints a note explaining why. Each framework in the menu shows how many checks it will run for the chosen report type. See [Report type scope](#report-type-scope) for exactly which checks each report type runs.

If you pass `--framework` without `--report-type`, the report type menu offers only the types that cover every framework you named. For example, `--framework cnsa2` offers Web Security and Both.

In the tenant, cloud, VS and framework menus:
- `0` or `A` selects all
- `1,3,5-7` selects several items
- `n` and `p` page through lists longer than 10

In every menu:
- `b` goes back to the previous menu. Earlier answers are kept, and every menu after the one you return to is asked again. The first menu has no back option.
- `q` quits

Going back skips any menu you fixed with a flag. For example, with `--tenant all --cloud all` the virtual service menu comes first, and going back from the report type menu returns to it. If the tenants and clouds you pick contain no virtual services, the script tells you so and returns to the cloud menu instead of exiting.

```text
Username: admin
Authenticate with [p]assword or API [t]oken? [p]: t
API token: ********
INFO    Authenticated to https://us-east-avi.demo.lab as admin

Which tenant?
------------------------------------------------------------
    0. All Tenants
    1. admin
    2. engineering
    3. finance
    4. healthcare
  [q] quit
Select (numbers, e.g. 1,3,5-7; 0 or A = all): A

Which cloud?
------------------------------------------------------------
    0. All Clouds
    1. Default-Cloud
    2. nsx-overlay
    3. vcenter-prod
  [b] back   [q] quit
Select (numbers, e.g. 1,3,5-7; 0 or A = all): 2,3
INFO    Listing virtual services...

Which virtual service?
------------------------------------------------------------
    0. All Virtual Services
    1. acme-scm-web  [tenant: engineering, cloud: vcenter-prod]
    2. k3s-ingress-gw  [tenant: engineering, cloud: nsx-overlay]
    3. payments-api  [tenant: finance, cloud: nsx-overlay]
    4. patient-portal  [tenant: healthcare, cloud: vcenter-prod]
  [b] back   [q] quit
Select (numbers, e.g. 1,3,5-7; 0 or A = all): A

Which type of report?
------------------------------------------------------------
  1. Application Security
  2. Web Security
  3. Both (Application + Web Security)
  [b] back   [q] quit
Select: 3

Which compliance framework(s)?
------------------------------------------------------------
    0. All Frameworks
    1. CNSA 1.0         NSA Commercial National Security Algorithm Suite 1.0       (6 checks)
    2. CNSA 2.0         NSA CNSA 2.0 (post-quantum: ML-KEM-1024, ML-DSA-87)        (9 checks)
    3. FIPS 140-3       FIPS 140-3 approved cryptography                           (9 checks)
    4. FIPS 140-2       FIPS 140-2 approved cryptography (legacy validations)      (8 checks)
    5. GDPR             EU General Data Protection Regulation                      (20 checks)
    6. HIPAA            HIPAA Security Rule (45 CFR 164.3xx)                       (23 checks)
    7. PCI-DSS 4.0      PCI-DSS v4.0.1                                             (29 checks)
    8. NIST SP 800-207  NIST SP 800-207 Zero Trust Architecture                    (24 checks)
    9. DoD ZT RA 2.0    DoD Zero Trust Reference Architecture v2.0 (7 pillars)     (34 checks)
   10. NIST SP 800-53   NIST SP 800-53 Rev. 5 controls                             (33 checks)
  [b] back   [q] quit
Select (numbers, e.g. 1,3,5-7; 0 or A = all): 2,7,9
INFO    Report: Full (Application + Web Security) | Frameworks: CNSA 2.0, PCI-DSS 4.0, DoD ZT RA 2.0 (38 checks in scope)

Duration?
------------------------------------------------------------
  1. Last 7 Days
  2. Last Month (30 days)
  3. Last Quarter (90 days)
  4. Last Year (365 days)
  [b] back   [q] quit
Select: 3
Avi security assessment: 4 virtual service(s) on https://us-east-avi.demo.lab
INFO    Analyzing 4 virtual service(s) with 4 worker(s)
⠇ Analyzing VS                     ━━━━━━━━━━━━━━━━╺━━━━━━━━━━━━━━━━ 2/4  50% 0:00:41 ETA 0:00:38
⠇   payments-api: analytics logs (ssl_cipher)
⠇   patient-portal: GET wafpolicy

======================================================================
 Application and Web Security report complete in 1m 22s
 Security posture 68/100 (Medium) | Critical: 2, High: 8, Medium: 18, Low: 21
 PQC readiness 56/100 (Medium) | 2/4 VS with ML-KEM, 2 at CNSA 2.0 KEM level
 Output: avi_reports/avi-full-report-20261211-143633
   - avi_full_security_report.json
   - avi_full_security_report_findings.csv
   - avi_full_security_report_vs_inventory.csv
   - avi_full_security_report_cipher_inventory.csv
   - avi_full_security_report_certificates.csv
   - avi_full_security_report_api_inventory.csv
   - avi_full_security_report_compliance_matrix.csv
   - avi_full_security_report.md
   - avi_full_security_report.html
   - avi_full_security_report.pdf
   - avi_full_security_report_executive_summary.md
   - avi_full_security_report_executive_summary.html
   - avi_full_security_report_executive_summary.pdf
 1 data gap(s) noted (see report appendix / run.log)
======================================================================
```

### Progress and dry run

While a run is working, the script shows a live progress bar with the elapsed time and an estimate of the time left, plus one line per worker showing the virtual service and the API call it is waiting on. The evaluation and report-writing stages follow with their own bars. A run against hundreds of virtual services or a long analytics window can take several minutes, and the worker lines make it clear the run is still moving.

When output is not a terminal (cron, CI, `> file`), or with `--no-progress`, the script prints a plain progress line at most every 10 seconds or 10% instead.

`--dry-run` connects, resolves the tenant, cloud, virtual service, report type and framework selection, measures controller latency and then stops. It prints the plan and does not query analytics or write any files:

```text
                Dry run: nothing has been queried for analysis and no files were written
| Controller       | https://us-east-avi.demo.lab (v32.1.4, FIPS mode off)               |
| Virtual services | 4 (4 with TLS) across engineering: 2, finance: 1, healthcare: 1      |
| Report           | Full (Application + Web Security), Last Quarter (90 days)            |
| Frameworks       | CNSA 2.0, PCI-DSS 4.0, DoD ZT RA 2.0 (38 checks)                     |
| API calls        | about 35 configuration + 43 analytics                                |
| Measured latency | 200 ms median per call (from discovery)                              |
| Estimated time   | 0:03 to 0:12 with 4 worker(s); long windows make analytics slower    |
| Sanitize         | no                                                                   |
| Would write      | 13 file(s) under /home/you/avi-security-report/avi_reports           |
```

Virtual services are analyzed in parallel. By default the script uses 4 workers below 20 virtual services, 8 below 200 and 12 above; `--workers N` (1 to 16) overrides it.

### Performance on large controllers

Most of the run time is analytics queries, so a few hundred virtual services can take many minutes. The script keeps the number of requests down:

| Optimization | Effect |
|---|---|
| Bulk configuration loading | Referenced objects (VIPs, pools, pool groups, certificates, SSL, application, analytics, WAF, bot and network security profiles, HTTP policy sets, WAF rule sets) are listed 200 per page instead of fetched one at a time. Per object type, it stops as soon as paging would cost more than the objects still missing. If the account cannot list the `*` tenant view, it falls back to per-object requests. `--no-prefetch` turns it off. |
| Idle virtual services | When a virtual service has no log entries in the window, its cipher, key-exchange, WAF-event and URI queries are skipped (10 analytics queries become 4). |
| Key-exchange log field | Learned once per run. Field names the controller rejects are never asked again. |
| Shared objects | Profiles and policies used by many virtual services are fetched once (cached by UUID). |
| Parallel workers | Scale with the selection, as above. |

Measured against the bundled mock controller with 300 virtual services, 20 ms per configuration request and 150 ms per analytics query:

| Configuration | Time | Requests |
|---|---|---|
| Optimizations off (per-object lookups, field probing per VS, 4 workers) | 78.7 s | 2,854 |
| Optimizations on, 4 workers | 66.6 s | 1,743 |
| Optimizations on, automatic (12 workers) | 23.4 s | 1,795 |

The report contents were identical in all three runs. Real controllers answer analytics queries more slowly, so absolute times will be longer, but the ratios hold.

Other ways to shorten a run:
- **Shorter windows.** Analytics queries over `--duration year` are much slower than over `7d`.
- **Configuration-only scans.** `--no-traffic` skips every log and metric query; a configuration-only run of hundreds of virtual services takes seconds.
- **Narrower scope.** Report on one tenant or cloud at a time with `--tenant` or `--cloud`, or split by report type.
- **Use `--dry-run` first** to see the request count and a time estimate for your selection.

Each worker adds concurrent analytics load on the controller. On a busy production controller, run large reports off-hours or lower `--workers`.

### Non-interactive

Every prompt has a matching flag. With `--non-interactive`, any selection you leave out defaults to all tenants, clouds and VSes, the Full report type, all frameworks that apply to the report type, and the last 7 days.

Flag combinations never fail. Cases where a framework has no checks in the chosen report type are adjusted, and a warning explains the change:

| Flags | Result |
|---|---|
| `--report-type app --framework cnsa2` | No requested framework applies, so the report type switches to Web Security |
| `--report-type app --framework cnsa2,pci` | Runs Application Security for PCI-DSS; CNSA 2.0 is left out with a warning |
| `--report-type app --framework all` | Runs the six frameworks that apply to Application Security |
| `--framework cnsa2` (no report type) | Uses the Full report type, or prompts with Web Security and Both when interactive |

```bash
export AVI_CONTROLLER=avi-ctrl.example.com AVI_USERNAME=svc-report AVI_TOKEN=xxxxxxxx

# PQC / CNSA 2.0 posture for every VS over the last quarter
python3 avi_security_report.py --non-interactive --report-type web \
  --framework cnsa2 --duration quarter

# PCI and HIPAA application security report for two tenants
python3 avi_security_report.py --non-interactive --tenant finance,healthcare \
  --report-type app --framework pci,hipaa --duration month

# Zero trust view of specific virtual services
python3 avi_security_report.py --non-interactive --vs payments-api,patient-portal \
  --framework 800-207,dod-zt --duration 7d
```

### Options

| Option | Default | Description |
|---|---|---|
| `--controller` | prompt | Controller FQDN, IP or URL (`AVI_CONTROLLER`) |
| `--username` / `--password` / `--token` | prompt | Credentials (`AVI_USERNAME`, `AVI_PASSWORD`, `AVI_TOKEN`) |
| `--ca-bundle FILE` | system default | CA bundle for controller certificate verification |
| `--insecure` | off | Skip certificate verification (lab use only) |
| `--tenant` / `--cloud` / `--vs` | prompt | Names, comma separated, or `all` |
| `--report-type` | prompt | `app`, `web` or `full` |
| `--framework` | prompt | `cnsa1`, `cnsa2`, `fips140-3`, `fips140-2`, `gdpr`, `hipaa`, `pci`, `800-207`, `dod-zt`, `800-53` or `all` |
| `--duration` | prompt | `7d`, `month`, `quarter`, `year` |
| `--non-interactive` | off | Never prompt |
| `--formats` | `json,md,html,csv,pdf` | Output formats |
| `--no-exec-summary` | off | Skip the separate executive summary report |
| `--output-dir` | `./avi_reports` | Parent folder for timestamped report folders |
| `--report-title` | `VMware Avi Security Assessment Report` | Title on the cover, in headers and in the PDF metadata (also editable in the terminal UI) |
| `--brand-logo FILE` | none | PNG or JPEG logo for the cover and page footers (use only assets you are permitted to use) |
| `--workers` | automatic | Virtual services analyzed in parallel, 1 to 16 (automatic: 4, 8 or 12 by selection size) |
| `--no-prefetch` | off | Fetch configuration objects one at a time instead of in bulk |
| `--dry-run` | off | Resolve the selection and estimate API calls and run time; no analytics queries, no files |
| `--no-progress` | off | Plain progress lines instead of the live display |
| `--tui` | off | Full-screen terminal UI (see [Terminal UI](#terminal-ui)) |
| `--menu-page-size` | 10 | Items per page in the numbered menus |
| `--max-api-paths` | 1000 | Maximum URI paths collected per VS for API discovery |
| `--timeout` | 60 | Seconds per API request |
| `--cert-warn-days` / `--cert-crit-days` | 30 / 7 | Certificate expiry thresholds |
| `--require-fips` | off | Raise FIPS findings to High |
| `--openapi-spec VS=FILE` | none | OpenAPI baseline for SOZA classification (repeatable) |
| `--api-discovery-endpoint TEMPLATE` | probe | Native Avi WAAP API discovery path containing `{vs_uuid}` |
| `--kex-log-field NAME` | probe | Log field holding the negotiated key-exchange group |
| `--no-traffic` | off | Configuration-only report (skip log and metric queries) |
| `--api-version` | `32.1.4` | `X-Avi-Version` header |
| `--sanitize` | off | Replace identifiers with consistent placeholders (see [Sanitizing reports](#sanitizing-reports-for-sharing)) |
| `--sanitize-keep-paths` | off | With `--sanitize`, keep API endpoint paths as observed |
| `--sanitize-key FILE` | none | With `--sanitize`, write the placeholder-to-real mapping to FILE (owner-only) |
| `--demo` | off | Use built-in sample data |
| `-v` | off | Debug logging on the console |

## Terminal UI

`--tui` replaces the numbered menus with a full-screen interface that runs in any modern terminal: Windows Terminal, PowerShell and cmd on Windows, Terminal and iTerm2 on macOS, any Linux terminal, and over SSH. It is built with [Textual](https://textual.textualize.io/), a pure-Python package installed by `requirements-tui.txt`; no other software is needed. If Textual is not installed, `--tui` prints a warning and falls back to the numbered menus.

```bash
pip install --require-hashes -r requirements-tui.txt
python3 avi_security_report.py --tui --controller avi-ctrl.example.com --ca-bundle lab-root-ca.pem
python3 avi_security_report.py --tui --demo      # try it with sample data
```

**Connect.** Enter the controller, username and password or API token. The secret field is masked, cleared after use and never logged. Flags and environment variables fill the form in advance; with complete credentials the form is skipped.

**Choose the scope and report.** Tenants, clouds and virtual services are checklists on one screen, so going back is just moving to another list. The virtual service list follows the tenants and clouds you select, and the filter box (`ctrl+f`) narrows long lists by name, tenant or cloud. The framework list only offers frameworks that apply to the selected report type. Options cover the executive summary, sanitizing, traffic analysis, the report title and output formats. Flags such as `--tenant`, `--framework` or `--sanitize` set the initial choices.

![Terminal UI selection](docs/images/16-tui-selection.png)

| Key | Action |
|---|---|
| Space / Enter | Toggle the highlighted item |
| Tab / Shift+Tab | Move between lists and buttons |
| `ctrl+a` / `ctrl+n` | Select all or none in the focused list |
| `ctrl+f` | Filter virtual services |
| `ctrl+d` | Dry run: show the plan, then run or go back |
| `ctrl+r` | Run the assessment |
| `esc` | Quit (on the run screen: cancel the run) |

The mouse works too, in terminals that support it.

**Watch the run.** A bar for each stage, a line per worker with the call it is waiting on, and the log. Cancel stops after the requests already in flight and writes nothing.

![Terminal UI progress](docs/images/17-tui-progress.png)

**Results.** Both scores, the output folder and every file written, with buttons to open the HTML report or the folder in your browser or file manager, or to start another report with the same connection. The summary is also printed to the terminal after the interface closes.

![Terminal UI complete](docs/images/18-tui-complete.png)

The interface only gathers choices and shows progress. Connection, analysis and report writing use the same code as the command line, so the reports are identical.

## Output files

Each run creates a timestamped folder such as `avi_reports/avi-full-report-20261211-143633/`. Sanitized runs add `-sanitized` to the folder name and `_sanitized` to every file name. The folder is created as `0700` and every file as `0600` (owner-only); on Windows, files inherit the parent folder's permissions.

| File | Content |
|---|---|
| `*_security_report.json` | Complete machine-readable report |
| `*_security_report.html` | Self-contained styled report |
| `*_security_report.pdf` | Printable US Letter report with table of contents and PDF bookmarks |
| `*_security_report.md` | Markdown report |
| `*_executive_summary.html` / `.pdf` / `.md` | Short leadership report (written for each of the `html`, `pdf` and `md` formats) |
| `*_findings.csv` | One row per failed check per VS with frameworks and remediation |
| `*_vs_inventory.csv` | VS, posture score and level, TLS versions, PQC readiness, WAF, bot, API count |
| `*_cipher_inventory.csv` | Every enabled cipher with strength, FIPS and CNSA flags (supports PCI-DSS 12.3.3) |
| `*_certificates.csv` | Key, signature, expiry, CNSA key status, VS usage |
| `*_api_inventory.csv` | API endpoints with SOZA class, hits, auth signal, sensitive data |
| `*_compliance_matrix.csv` | Framework alignment and each gap with its control reference |
| `run.log` | Debug log of the run |

The HTML and PDF reports are organized like a security assessment report:

| Section | Content |
|---|---|
| Cover and table of contents | Report name, report ID, period, controller and who generated it; linked contents (and PDF bookmarks) |
| 1. Executive Summary | Report details, the Security Posture Score with checks passing per project, the PQC Readiness Score with its components, a verdict, key messages and the Recommended Projects cards |
| 2. Overview of Current Security Posture | Headline tiles, findings by severity, observed TLS versions and a posture table for every virtual service |
| 3. Recommended Project Details | One section per project: metric tiles, supporting data (TLS and cipher inventory, PQC readiness, certificates, WAF, API discovery and endpoints, bot and DDoS, transport, logging), findings and recommended actions |
| 4. Compliance Mapping | Scorecard, then each framework with its reference legend and gaps |
| 5. Risk Ratings and Remediation | Prioritized remediation plan and every finding |
| Appendix A | Terminology |
| Appendix B | Security Posture Score breakdown: deductions for each virtual service and checks passing per project |
| Appendix C | PQC Readiness Score breakdown: levels and points for each TLS virtual service |
| Appendix D | Method and any data the controller could not provide |

The Markdown report keeps the earlier technical layout and includes both scores and the project summary.

### Executive summary

The executive summary is built from the same data as the full report, so it follows the selected report type, frameworks and `--sanitize`. It covers:

| Section | Content |
|---|---|
| Scores | Security Posture Score with checks passing per project, and PQC Readiness Score with its components |
| Verdict | One line: action required (critical findings), attention needed (high findings) or good standing |
| Key messages | Posture, PQC readiness (including TLS 1.3 and FIPS blockers), compliance, certificates and application exposure, shown only for checks in scope |
| Recommended projects | One card per project with key metrics and the number of affected services |
| Compliance scorecard | Status and alignment for each selected framework |
| Virtual service risk | Security posture, critical and high counts, PQC readiness and the most severe issue for each VS |
| Top priorities | The six highest remediation priorities, with timing and the recommended action |

It points readers to the full report for evidence and detailed remediation steps. The PDF version is formatted for US Letter: a cover and about four pages.

## How it works

### Data collected

| Data | Avi API |
|---|---|
| Version and FIPS mode | `/api/initial-data`, `/api/systemconfiguration` |
| Tenants, clouds, virtual services | `/api/tenant`, `/api/cloud`, `/api/virtualservice` (paginated; `X-Avi-Tenant: *` for all tenants) |
| Referenced objects | `sslprofile`, `sslkeyandcertificate`, `wafpolicy`, `wafcrs`, `botdetectionpolicy`, `applicationprofile`, `analyticsprofile`, `networksecuritypolicy`, `httppolicyset`, `pool`, `poolgroup`, `vsvip` (cached by UUID) |
| Observed TLS, ciphers, key exchange | `/api/analytics/logs?type=1&groupby=ssl_version` (also `ssl_cipher` and the key-exchange field) |
| WAF events | `/api/analytics/logs?groupby=waf_log.status` |
| API discovery | Native WAAP endpoint if available, otherwise `/api/analytics/logs?groupby=uri_path` plus 401/403 filters |
| DoS events | `/api/analytics/metrics/virtualservice/<uuid>?metric_id=dos.avg_attack_count` |

**Resilience:**
- **Pagination:** list requests follow the `next` link until the end. The link is rebuilt on your controller URL, so controllers behind a VIP or NAT work.
- **Sessions:** an expired session is re-authenticated once.
- **Failures:** a failed object lookup or analytics query is recorded in the data-gap appendix, and the run continues.

### PQC readiness

Avi 32.1 configures PQC key exchange in the SSL/TLS profile **EC Named Curve** field (`ec_named_curve`). ML-DSA is configured through the certificate algorithm and the profile **Signature Algorithm** field.

The script recognizes these EC Named Curve values:

| Type | Values |
|---|---|
| Pure | `mlkem512`, `mlkem768`, `mlkem1024` |
| Hybrid (non-HSM) | `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `p256_mlkem512`, `x25519_mlkem512`, `p384_mlkem768`, `x448_mlkem768`, `p521_mlkem1024` |
| Hybrid (HSM) | `x25519_mlkem768`, `p256_mlkem768`, `P384_mlkem1024` |

| Level | Meaning |
|---|---|
| 0 Not Ready | TLS 1.3 disabled (ML-KEM only negotiates over TLS 1.3) |
| 1 PQC-Capable | TLS 1.3 enabled, no ML-KEM group configured |
| 2 Hybrid/PQC | ML-KEM-512 or ML-KEM-768 configured |
| 3 CNSA 2.0 KEM | ML-KEM-1024 (pure or hybrid) configured |
| 4 CNSA 2.0 Aligned | ML-KEM-1024 plus an ML-DSA-87 certificate |

The script also flags:
- **FIPS mode enabled:** Avi 32.1 does not support PQC key exchange or ML-DSA in FIPS mode, so the configured PQC groups are never negotiated.
- **Controllers older than 31.2.1:** PQC is not available.
- **Unrecognized group strings:** these put the VS in a fault state.
- **Mixed HSM and non-HSM group names** in one profile.

PQC is also unsupported on Service Engines using Intel QAT. The API does not expose that, so it appears only in the remediation guidance.

### Cipher classification

| Attribute | Rule |
|---|---|
| Strength | insecure (NULL, RC4, DES, EXPORT, anon, MD5), weak (3DES, no forward secrecy), legacy (CBC), strong (ECDHE/DHE or TLS 1.3 with AEAD) |
| FIPS-approved | AES-GCM, AES-CCM or AES-CBC with ECDHE/DHE, or TLS 1.3 AES suites. ChaCha20-Poly1305 is not approved, and RSA key transport is treated as not approved after 2023 (SP 800-131A Rev. 2). |
| CNSA 1.0 suite | AES-256-GCM with SHA-384 and ECDHE/DHE or TLS 1.3 |
| CNSA 2.0 suite | TLS 1.3 with AES-256-GCM |

**How cipher strings are read:**
- OpenSSL cipher strings are expanded with the local OpenSSL library.
- Explicitly named ciphers are always kept, so a weak cipher is still reported even if your workstation's OpenSSL build lacks it.
- Broad aliases such as `ALL` or `MEDIUM` are flagged, because the resulting cipher set depends on the Service Engine build.

### API discovery (SOZA)

1. **Native:** the script probes for the Avi WAAP API discovery endpoint. If found, it uses that endpoint's classification, authentication and sensitive-data flags.
2. **Log-derived fallback:** API-style paths (`/api`, `/apis`, `/rest`, `/graphql`, `/vN`) are collected from the application logs, and numeric or UUID path segments are replaced with `{id}`.
   - **With `--openapi-spec VS=FILE`:**
     - Active: in the spec and seen in traffic
     - Zombie: marked deprecated in the spec but still seen in traffic
     - Shadow: seen in traffic but not in the spec
     - Orphan: in the spec but never seen
   - **Without a spec:** endpoints are listed as "Discovered". A lower API version seen next to a higher one (for example `/api/v1/orders` with `/api/v2/orders`) is marked "Zombie (suspected)".
   - **Auth signal:** "vs-level" if the VS has authentication configured (JWT, SSO, SAML, LDAP or mTLS). Otherwise "app-level" if 401/403 responses were seen for that endpoint, else "none detected". This is a heuristic, so verify flagged endpoints.

### Scoring

| Severity | Deduction per finding | Maximum deduction |
|---|---|---|
| Critical | 15 | 45 |
| High | 7 | 35 |
| Medium | 2 | 20 |
| Low | 0.5 | 5 |

**Security posture score:**
- Each VS starts at 100 and loses points per finding as shown above.
- Each score maps to a posture level, shown as a color-coded shield and gauge:

  ![Security posture levels](docs/images/12-security-posture-levels.png)


  | Level | Score | Color |
  |---|---|---|
  | Low | Below 50 | Red |
  | Medium | 50 to 80 | Yellow |
  | High | Above 80 | Green |

- Any Critical finding caps the score at 80, so a virtual service with an open critical issue can never show as High.
- The overall security posture is the average of the virtual service scores, with the same cap when any Critical finding exists.
- The "checks passing" bars under the score in the executive summary show how many checks pass in each project area. They explain where the deductions come from; they do not feed the score. Appendix B lists the deductions for every virtual service.

**PQC Readiness Score** is the average PQC readiness level of the TLS virtual services, scaled to 100. Avi does not support PQC in FIPS mode, so FIPS compatibility is not scored as a readiness component. It uses the same Low, Medium and High bands:

| Level | Points |
|---|---|
| Not Ready (TLS 1.3 disabled) | 0 |
| TLS 1.3 only | 25 |
| ML-KEM-512 or ML-KEM-768 | 50 |
| ML-KEM-1024 (CNSA 2.0 KEM) | 75 |
| ML-KEM-1024 plus ML-DSA-87 certificate (CNSA 2.0) | 100 |

When the controller runs in FIPS mode, configured ML-KEM groups are never negotiated, so those virtual services count at the TLS 1.3 level; Appendix C shows this row only on FIPS-mode controllers. Appendix C lists the level of every TLS virtual service. The score appears when PQC checks are in scope.

**Framework alignment** is passed checks divided by evaluated checks for that framework:
- Aligned: 90% or higher
- Partial: 60% or higher
- Gap: below 60%

**Remediation priorities:**

| Priority | Criteria |
|---|---|
| P1 (immediate) | Critical, or High mapped to PCI-DSS, HIPAA or CNSA 2.0 |
| P2 (30 days) | Other High |
| P3 (90 days) | Medium |
| P4 (planned) | Low |

## Sanitizing reports for sharing

`--sanitize` produces a report you can send to a partner, attach to a support case or use in a presentation without exposing customer details. Each identifier is replaced with a **consistent placeholder**: the same virtual service is `vs-03` in every table, finding, CSV and log line. Scores, findings, relationships and compliance results stay intact.

```bash
python3 avi_security_report.py --controller avi-ctrl.example.com --sanitize \
  --sanitize-key ~/private/avi-sanitize-key.json
```

![Sanitized executive summary](docs/images/10-sanitized-summary.png)

| Replaced | Example placeholder |
|---|---|
| Tenants and clouds (except the built-in `admin` and `Default-Cloud`) | `tenant-02`, `cloud-01` |
| Virtual service names and object UUIDs | `vs-03`, `uuid-07` |
| Controller address | `https://controller.example` |
| VIPs and any other IP address | `ip-private-04`, `ip-public-01` |
| Hostnames, certificate CNs, wildcards and log streaming targets | `host-02.example`, `*.domain-01.example` |
| Certificate names and issuers | `cert-05`, `issuer-01` |
| SSL profiles, WAF, bot, analytics, network security and HTTP policies, rules and pools | `sslprofile-01`, `wafpolicy-02`, `pool-04` |
| API path segments (`api`, `vN` and `{id}` are kept) | `/api/v2/res-03/{id}` |
| Email addresses | `user@example.invalid` |

| Kept for context |
|---|
| Avi built-in object names (`System-*`, `Default-*`), CRS versions and rule group names |
| TLS versions, ciphers, PQC groups, key types and sizes, signature algorithms |
| Dates, days to expiry, traffic percentages, hit counts, WAF event counts |
| Findings, severities, security posture scores, framework alignment and remediation guidance |
| API classification (Shadow, Orphan, Zombie, Active), authentication signals and sensitive data types such as `PAN` |

Because placeholders are consistent, relationships survive sanitization. In this example, `/api/v1/res-01` is still visibly the older version of `/api/v2/res-01`, which is why it is flagged as a Zombie API:

![Sanitized API endpoints](docs/images/11-sanitized-api-endpoints.png)

**Notes:**
- **run.log is scrubbed too.** It is rewritten with the same placeholders when the run finishes.
- **Keeping paths:** `--sanitize-keep-paths` leaves API paths as observed, for when the endpoint names themselves are needed.
- **The key reverses sanitization.** `--sanitize-key FILE` writes the placeholder-to-real mapping (owner-only) so you can translate findings back. Store it outside the output folder; the script warns if you don't. Never share it with the report.
- **Free-text scrubbing is a backstop.** Names are replaced from the controller objects the script reads, and any remaining IP addresses, emails, UUIDs and hostnames with common suffixes (`.com`, `.local`, `.lab`, `.internal` and others) are caught by pattern matching. Review a sanitized report before sending it outside your organization.

A complete sanitized sample is in [`examples/sanitized/`](examples/sanitized/).

## Compliance frameworks

Selecting frameworks narrows the report:
- **Checks:** only checks mapped to at least one selected framework run. Findings, security posture scores and the remediation plan reflect only those checks.
- **Mapping:** the compliance section, the compliance matrix and each finding's control references list only the selected frameworks.
- **Inventory:** the inventory sections are always shown in full for context.

| Framework | Flag | Coverage |
|---|---|---|
| CNSA 1.0 | `cnsa1` | AES-256, SHA-384, P-384 or RSA-3072 suites and certificates |
| CNSA 2.0 | `cnsa2` | TLS 1.3, ML-KEM-1024, ML-DSA-87, AES-256-GCM |
| FIPS 140-3 | `fips140-3` | Approved algorithms (SP 800-52r2, SP 800-131A), controller FIPS mode |
| FIPS 140-2 | `fips140-2` | Same algorithm checks. FIPS 140-2 validations moved to the CMVP Historical list on 21 Sep 2026. |
| GDPR | `gdpr` | Encryption in transit (Art. 32), data minimization in logs (Art. 5(1)(c)), logging |
| HIPAA | `hipaa` | Transmission security 164.312(e), audit controls 164.312(b), authentication 164.312(d) |
| PCI-DSS 4.0 | `pci` | 4.2.1 strong crypto, 6.4.2 WAF, 6.3.2 inventory, 10.2 / 10.5.1 logging, 12.3.3 cipher review |
| NIST SP 800-207 | `800-207` | Seven zero trust tenets, quoted from Section 2.1 |
| DoD ZT RA 2.0 | `dod-zt` | Pillars and Capability Execution Roadmap capabilities |
| NIST SP 800-53 | `800-53` | SC-5, SC-8, SC-12, SC-13, SC-17, SC-23, SI-4, SI-10, AU-2, AU-11, AU-12, CM-7, CM-8, AC-3, IA-2 |

### NIST SP 800-207 tenets

Findings cite the tenet number and its official wording.

| Tenet | Text |
|---|---|
| 1 | All data sources and computing services are considered resources |
| 2 | All communication is secured regardless of network location |
| 3 | Access to individual enterprise resources is granted on a per-session basis |
| 4 | Access to resources is determined by dynamic policy |
| 5 | The enterprise monitors and measures the integrity and security posture of all owned and associated assets |
| 6 | All resource authentication and authorization are dynamic and strictly enforced before access is allowed |
| 7 | The enterprise collects as much information as possible about the current state of assets, network infrastructure and communications and uses it to improve its security posture |

### DoD Zero Trust Reference Architecture v2.0

DoD zero trust is measured in **activities**, not controls, so the DoD ZT gap tables label that column "Activity". Each check maps to activities from the DoD Zero Trust Capability Execution Roadmap, with the activity's level:
- **Target:** required for Target Level ZT, which DoD Components must reach by the end of FY2027.
- **Advanced:** required for Advanced Level ZT (FY2032 goal).

| Activity | Level | Pillar | Checks |
|---|---|---|---|
| 1.2.1 Implement App Based Permissions per Enterprise | Target | User | API-01, AUT-01 |
| 1.8.1 Single Authentication | Target | User | AUT-01 |
| 1.9.1 Enterprise PKI/IDP Pt1 | Target | User | CRT-04 |
| 3.1.1 Application/Code Identification | Target | Application & Workload | API-02, API-03, API-04 |
| 3.3.2 Vulnerability Management Program Pt1 | Target | Application & Workload | WAF-01 to WAF-05 |
| 3.4.1 Resource Authorization Pt1 | Target | Application & Workload | WAF-01, WAF-02, WAF-06, API-01 |
| 3.4.7 REST API Micro-Segments | Advanced | Application & Workload | API-04 |
| 4.6.1 Implement Enforcement Points | Target | Data | GDP-01 |
| 5.4.4 Protect Data In Transit | Target | Network & Environment | CRY-01 to CRY-06, CRY-08, PQC-01 to PQC-03, CRT-01 to CRT-05, TRN-01, TRN-02, BKD-01, PLT-01 |
| 7.1.2 Log Parsing | Target | Visibility & Analytics | LOG-01 |
| 7.1.3 Log Analysis | Target | Visibility & Analytics | CRY-08 |
| 7.2.1 Threat Alerting Pt1 | Target | Visibility & Analytics | LOG-02 |
| 7.5.1 Cyber Threat Intelligence Program Pt1 | Target | Visibility & Analytics | BOT-01 |

To change these mappings, edit `DODZT_ACTIVITIES` and `DODZT_MAP` in the script. Load balancer controls contribute to these activities, but none completes an activity on its own. Other frameworks keep the "Control" label.

## Check catalog

| ID | Check | Default severity | Category |
|---|---|---|---|
| CRY-01 | Deprecated TLS/SSL enabled (SSLv3/TLS 1.0 Critical, TLS 1.1 High) | Critical | Crypto |
| CRY-02 | TLS 1.3 not enabled | Medium | Crypto |
| CRY-03 | Insecure ciphers or risky cipher aliases | Critical | Crypto |
| CRY-04 | Weak (3DES, no forward secrecy) or legacy CBC ciphers | High / Medium | Crypto |
| CRY-05 | Non-FIPS-approved ciphers | Medium | Crypto |
| CRY-06 | No CNSA 1.0 suite and P-384/RSA-3072 certificate | Low | Crypto |
| CRY-07 | TLS 1.3 0-RTT early data enabled | Low | Crypto |
| CRY-08 | Deprecated TLS observed in live traffic | High | Crypto |
| PQC-01 | No ML-KEM key exchange configured (Medium if EC Named Curve is `auto`) | High | PQC |
| PQC-02 | ML-KEM below CNSA 2.0 level (no ML-KEM-1024) | Medium | PQC |
| PQC-03 | No ML-DSA certificate | Low | PQC |
| PQC-04 | Under 50% of observed handshakes use ML-KEM | Info | PQC |
| CRT-01 | Certificate expired or within the critical / warning window | Critical / High / Medium | Certificate |
| CRT-02 | Weak key (RSA under 2048, EC under 256) | Critical | Certificate |
| CRT-03 | SHA-1 or MD5 signature | High | Certificate |
| CRT-04 | Self-signed certificate on VS | Medium | Certificate |
| CRT-05 | Key below CNSA 1.0 strength | Low | Certificate |
| WAF-01 | No WAF on HTTP VS | Critical | WAF |
| WAF-02 | WAF in detection-only mode | High | WAF |
| WAF-03 | Critical CRS groups disabled or coverage under 90% | High / Medium | WAF |
| WAF-04 | CRS older than 12 months | Medium | WAF |
| WAF-05 | Paranoia level LOW | Low | WAF |
| WAF-06 | No positive security model or learning | Low | WAF |
| BOT-01 | No bot policy or fewer than 2 detectors | Medium | Bot / DDoS |
| DOS-01 | No rate limiting or network security policy | Medium | Bot / DDoS |
| TRN-01 | Plain HTTP listener without HTTPS redirect | High | Transport |
| TRN-02 | HSTS disabled | Medium | Transport |
| TRN-03 | Secure / HttpOnly cookie flags off | Low | Transport |
| LOG-01 | Full client logging disabled | Medium | Logging |
| LOG-02 | No external log streaming (retention cannot be verified) | Medium | Logging |
| GDP-01 | Full or all-header logging without sensitive field masking | Medium | Logging |
| API-01 | API endpoints with no authentication signal (Critical if sensitive data) | High | API |
| API-02 | Shadow or Zombie APIs receiving traffic | High | API |
| API-03 | Orphaned APIs | Low | API |
| API-04 | API traffic without an OpenAPI baseline | Low | API |
| AUT-01 | No VS-level authentication | Low | Auth |
| BKD-01 | Unencrypted Service Engine to pool traffic | Medium | Backend |
| PLT-01 | Controller FIPS mode disabled | Low (High with `--require-fips`) | Platform |

### Report type scope

The report type decides which checks run. **Web Security** looks at how traffic to the service is protected in transit: TLS, ciphers, PQC and certificates. **Application Security** looks at how the application itself is protected: WAF depth, APIs, bots and authentication. **Both** runs all 38 checks.

| Area | Checks | Web Security | Application Security | Both |
|---|---|:---:|:---:|:---:|
| TLS versions and cipher suites | CRY-01 to CRY-08 | ☑ | ☐ | ☑ |
| PQC readiness (ML-KEM, ML-DSA) | PQC-01 to PQC-04 | ☑ | ☐ | ☑ |
| Certificates | CRT-01 to CRT-05 | ☑ | ☐ | ☑ |
| Backend encryption (Service Engine to pool) | BKD-01 | ☑ | ☐ | ☑ |
| Controller FIPS mode | PLT-01 | ☑ | ☐ | ☑ |
| WAF present and enforcing | WAF-01, WAF-02 | ☑ | ☑ | ☑ |
| WAF depth (rule groups, CRS age, paranoia, positive security model) | WAF-03 to WAF-06 | ☐ | ☑ | ☑ |
| API discovery and inventory (Shadow, Zombie, Orphan, unauthenticated endpoints) | API-01 to API-04 | ☐ | ☑ | ☑ |
| Bot management and rate limiting / DDoS | BOT-01, DOS-01 | ☐ | ☑ | ☑ |
| VS-level authentication | AUT-01 | ☐ | ☑ | ☑ |
| Transport hardening (HTTPS redirect, HSTS, cookie flags) | TRN-01 to TRN-03 | ☑ | ☑ | ☑ |
| Logging and privacy | LOG-01, LOG-02, GDP-01 | ☑ | ☑ | ☑ |

☑ = checks run, ☐ = checks not run.

What else changes with the report type:

- **Frameworks.** CNSA 1.0, CNSA 2.0, FIPS 140-3 and FIPS 140-2 cover only cryptography, so they are not offered for Application Security. PCI-DSS, HIPAA, GDPR, NIST SP 800-53, NIST SP 800-207 and DoD ZT RA 2.0 apply to all three report types.
- **PQC Readiness Score.** Shown only when PQC checks are in scope (Web Security or Both).
- **Security Posture Score and projects.** The score is based only on the checks in scope, so the same virtual service can score differently in a Web Security report and an Application Security report. Recommended Projects with no checks in scope are left out; for example, *Adopt Post-Quantum Cryptography* does not appear in an Application Security report.
- **Inventory is always complete.** TLS, certificate, WAF and API tables appear in every report type; only findings, scores and compliance results are narrowed.

Choosing a type: Web Security suits a cryptographic or PQC readiness review (CNSA 2.0, FIPS). Application Security suits a WAF and API protection review (OWASP, PCI-DSS 6.4.2). For a customer-facing assessment, run Both.

## Security considerations

The script reads from the controller and writes reports. It has no network listener and runs nothing it receives from the controller. The main risks are the credentials it handles and the sensitivity of its output.

**Credentials**
- **Avoid secrets on the command line.** `--password` and `--token` are visible in the process list and shell history, and the script warns when you use them. Prefer the hidden prompt or the `AVI_PASSWORD` / `AVI_TOKEN` environment variables loaded from a protected file or secrets manager.
- **Use a dedicated read-only account.** The script never sends configuration changes, but its session carries the account's full privileges. A read-only role limits the damage if a session or token is exposed.
- **Rotate API tokens.** Logging out ends the session but does not revoke the token.
- **Terminal UI.** The password or token field is masked and cleared as soon as the login starts, and credentials are never written to the log.

**Controller connection**
- **Verify the controller certificate.** Use `--ca-bundle` with your CA. `--insecure` sends credentials without verifying the controller's identity; the script prints a prominent warning and marks the report when it is used.
- **Redirects are refused.** Responses that redirect elsewhere are rejected, so credentials and session headers are never sent to another host. Pagination links are rebuilt on the controller address you supplied.

**Report contents**
- **Treat reports like a penetration test report.** They list unauthenticated API paths, expired certificates, disabled WAF rule groups and deprecated TLS for each virtual service.
- **Owner-only permissions.** Output folders are `0700` and files `0600` on Linux and macOS.
- **Share sanitized copies.** Use `--sanitize` for anything leaving your organization. Never commit real reports: `.gitignore` excludes `avi_reports/`, and `examples/` must only ever contain demo data.
- **Report metadata.** With `--sanitize`, the "Generated by" field is redacted and the controller address is replaced. The JSON records only the file name of a `--brand-logo`, never its local path.

**Untrusted data**
URI paths in the logs come from client traffic, so an attacker controls them.
- **HTML and Markdown:** all values are escaped, so script, HTML and link payloads render as text.
- **PDF:** values are escaped before ReportLab parses its paragraph markup.
- **CSV:** paths start with `/`, so they cannot trigger spreadsheet formulas.
- **OpenAPI specs:** YAML is loaded with `yaml.safe_load`.

**Dependencies and operations**
- **Hash-pinned dependencies.** `pip install --require-hashes -r requirements.txt` (or `requirements-tui.txt`) installs only the exact packages that were reviewed.
- **Parallel workers.** Each worker thread uses its own HTTP session that shares the login cookies; an expired session is re-authenticated once, by one thread.
- **Controller load.** Long windows (`--duration year`) across many virtual services run heavy analytics queries, so schedule them off-hours.
- **Mock controller.** `tests/avi_mock_controller.py` accepts any password and is for testing only; it listens on `127.0.0.1`.

## Validating in your environment

The following names could not be confirmed from public documentation, so they are configurable. Confirm them once against your controller:

| Item | How to confirm | Setting |
|---|---|---|
| Native API discovery object | Browse `https://<controller>/swagger/` | `--api-discovery-endpoint "/api/<object>?virtualservice_ref.uuid={vs_uuid}"` |
| Log field for the negotiated key-exchange group | Open a log entry for a PQC handshake in the VS Logs view | `--kex-log-field <name>` |
| `ec_named_curve` and `signature_algorithm` field names | `GET /api/sslprofile/<uuid>` | Constants in the script |

`run.log` records every probe that failed, and the data-gap appendix in the report lists anything that could not be collected.

## Testing without a controller

`--demo` runs the full pipeline against built-in sample data, which includes strong, mixed and weak virtual services.

To exercise the real HTTP client, run the bundled mock controller. It mimics Avi in these ways:
- session cookies and CSRF handling
- two-item pages with absolute `next` links on a different hostname
- analytics endpoints
- no native API discovery endpoint, which forces the probe and fallback path

```bash
python3 tests/avi_mock_controller.py --port 8899 --page-size 2 &
AVI_PASSWORD=demo python3 avi_security_report.py --controller http://127.0.0.1:8899 \
  --username admin --non-interactive --output-dir /tmp/avi-test
```

The terminal UI works against the mock controller and with `--demo` too:

```bash
python3 avi_security_report.py --tui --demo
```

To benchmark a large controller, `--scale N` clones the demo virtual services N times (each clone with its own VIP, pool, certificate and logs), and the latency options simulate a slow controller:

```bash
python3 tests/avi_mock_controller.py --port 8899 --page-size 200 --scale 50 \
  --latency-ms 20 --analytics-latency-ms 150 &      # 300 virtual services
```

To test SOZA classification against an OpenAPI baseline:

```bash
python3 avi_security_report.py --demo --vs acme-scm-web --report-type app \
  --openapi-spec acme-scm-web=tests/sample_openapi_acme_scm.yaml
```

## Scheduling

```cron
# Mondays 06:15: quarterly-window PQC and PCI report for all virtual services
15 6 * * 1  cd /opt/avi-security-report && . .venv/bin/activate && \
  AVI_CONTROLLER=avi-ctrl.example.com AVI_USERNAME=svc-report AVI_TOKEN=$(cat /etc/avi/token) \
  python3 avi_security_report.py --non-interactive --report-type web \
  --framework cnsa2,fips140-3,pci --duration quarter \
  --ca-bundle /etc/avi/lab-root-ca.pem --output-dir /var/reports/avi >> /var/log/avi-report.log 2>&1
```

Scheduled runs need no extra flags: when output is not a terminal, the live display is replaced by plain progress lines.

## Troubleshooting

**`CERTIFICATE_VERIFY_FAILED: self-signed certificate in certificate chain`**

The controller certificate is issued by an internal CA. Python `requests` uses its own bundled CA list rather than the operating system trust store.

To fix it, export your root CA as PEM and pass it with `--ca-bundle`, or set `REQUESTS_CA_BUNDLE`. Use `--insecure` only for a quick lab test.

To pull the chain the controller presents (check that the last certificate is your actual root CA before trusting it):

```bash
openssl s_client -connect avi-ctrl.example.com:443 -showcerts </dev/null 2>/dev/null \
  | awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/' > lab-chain.pem
```

To export the root CA from the Windows trust store:

```powershell
Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -like "*YourCA*" |
  Export-Certificate -FilePath root.cer -Type CERT
certutil -encode root.cer root.pem
```

**`Login returned a redirect (HTTP 302) ... refusing to follow`**

The controller URL answered with a redirect, for example from `http://` to `https://` or to a different hostname. Use the exact `https://` address of the controller.

**`Login failed (HTTP 401)`**

Check the username and password or token. A token must be passed together with the username it belongs to.

**`Terminal UI unavailable (No module named 'textual')`**

Install the optional interface with `pip install --require-hashes -r requirements-tui.txt`. The run continues with the numbered menus.

**The terminal UI looks garbled**

Use a terminal with 256-color or true-color support and at least 120 by 35 characters. On Windows, use Windows Terminal; the legacy console host has limited support.

**Empty traffic columns (`n/a`)**

These have two common causes:
- Application logs for the window are not retained on the controller, or the VS had no traffic.
- The run used `--no-traffic`.

Configuration checks still run either way.

## Limitations

- Configuration is a point-in-time snapshot. Traffic statistics depend on the controller's log retention for the selected window; a full year usually requires external log streaming.
- Compliance mappings reflect technical controls observable at the load balancer. They support an assessment but are not a certification. Confirm FIPS module validation status against the NIST CMVP listing.
- Child (SNI) virtual services are assessed on their own configuration; settings inherited from the parent are not merged.
- API authentication status derived from logs is a heuristic.

## Repository layout

```text
avi-security-report/
|-- avi_security_report.py        # Report generator (runs on its own)
|-- avi_report_tui.py             # Optional full-screen terminal UI (--tui)
|-- requirements.txt              # Hash-pinned lock (pip install --require-hashes)
|-- requirements.in               # Top-level dependencies
|-- requirements-tui.txt          # Hash-pinned lock including the terminal UI
|-- requirements-tui.in
|-- README.md
|-- .gitignore
|-- assets/
|   `-- fonts/                    # Metropolis typeface (public domain, Unlicense)
|-- docs/
|   `-- images/                   # Screenshots used in this README
|-- examples/                     # Sample output from --demo (JSON, HTML, PDF, MD, CSV, log)
|   `-- sanitized/                # The same report generated with --sanitize
`-- tests/
    |-- avi_mock_controller.py    # Offline mock Avi controller (HTTP)
    `-- sample_openapi_acme_scm.yaml
```

All names, addresses and data in `examples/` and `docs/images/` are fictional demo data. The report design and cover artwork are original to this project; the repository contains no third-party logos.

## Disclaimer

This project is an independent, community-built tool. It is **not an official VMware or Broadcom product**, and it is not supported, endorsed, certified or warranted by VMware, Broadcom or any of their affiliates. Do not open VMware or Broadcom support cases for issues with this tool; use this repository's issue tracker instead.

VMware, VMware Avi Load Balancer, NSX and related names are trademarks of Broadcom Inc. and/or its subsidiaries. They are used here only to identify the product this tool works with. All other trademarks belong to their respective owners.

The tool and its reports are provided "as is", without warranty of any kind. Findings, scores and compliance mappings support an assessment but are not an audit, a certification or a guarantee of compliance with CNSA, FIPS, PCI-DSS, HIPAA, GDPR, NIST, DoD Zero Trust or any other framework. Review the results with your security and compliance teams, and test against a non-production controller before running in production.
