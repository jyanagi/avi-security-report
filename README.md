# Avi Load Balancer Security and PQC Compliance Report

![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Avi](https://img.shields.io/badge/Avi%20Load%20Balancer-31.2.1%2B%20%7C%2032.1.x-0091da)
![Mode](https://img.shields.io/badge/API%20access-read--only-success)
![Sanitize](https://img.shields.io/badge/reports-sanitize%20for%20sharing-6f42c1)

> **Unofficial project.** This is an independent, community-built tool. It is not an official VMware or Broadcom product and is not supported, endorsed or certified by VMware or Broadcom. See [Disclaimer](#disclaimer).

A Python tool that generates security reports for **VMware Avi Load Balancer**: **Platform Security** for the Controller and Service Engines, and **Web Security** and **Application Security** for virtual services. The web report focuses on **post-quantum cryptography (PQC) readiness**, and checks each virtual service against 10 compliance frameworks. A deployment profile (Federal, DoD, Financial, Healthcare, Commercial or Custom) picks the ones that fit where Avi runs:

| | | |
|---|---|---|
| CNSA 1.0 | CNSA 2.0 | FIPS 140-3 |
| FIPS 140-2 | GDPR | HIPAA |
| PCI-DSS 4.0.1 | NIST SP 800-207 | DoD Zero Trust RA 2.0 |
| NIST SP 800-53 | | |

**Platform Security** compares the Controller and Service Engines with the **Avi Hardening Guide** or the **VMware STIG Readiness Guide**. It is always a separate report with its own executive summary (see [Platform Security](#platform-security)).

It collects configuration and traffic analytics from the Avi REST API and writes the results as JSON, HTML, PDF, Markdown and CSV, laid out as a security assessment report: a cover and table of contents, an executive summary with a Security Posture Score and a PQC Readiness Score, recommended remediation projects, detailed findings and appendices that show how each score was calculated. It can also record your own risk ratings and requirements that do not apply, and compare a run with earlier ones.

One run can write several reports. Here **All** with both platform guides and the DoD profile gives three, each with its own executive summary:

![Three separate executive summaries: Hardening Guide, STIG Readiness Guide, Web & Application Security](docs/images/24-separate-executive-summaries.png)

## Contents

- [Features](#features)
- [Report gallery](#report-gallery)
- [Quick start](#quick-start)
- [Installation](#installation)
- [Usage](#usage)
- [Terminal UI](#terminal-ui)
- [Output files](#output-files)
- [Platform Security](#platform-security)
- [Security advisories](#security-advisories)
- [How it works](#how-it-works)
- [Risk governance](#risk-governance)
- [Assessment history](#assessment-history)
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
- TLS version inventory from configuration and from logged requests in the selected time window
- Cipher suite analysis: strong / legacy / weak / insecure, FIPS-approved, CNSA 1.0 and CNSA 2.0 suites
- PQC readiness: ML-KEM key exchange groups (pure and hybrid), ML-DSA certificates, the share of requests over post-quantum connections
- Certificate inventory: key type and size, signature hash, expiry, self-signed, CNSA key strength

**Application security**
- WAF mode, paranoia level, CRS version and age, rule coverage, disabled attack groups, PSM and learning
- API discovery with Shadow / Orphan / Zombie / Active (SOZA) classification and authentication signals
- Bot management detectors, rate limiting, network security policies and DoS events
- HTTP hardening (HTTPS redirect, HSTS, cookie flags), logging, field masking and log streaming

**Platform security**
- Management access, administrator accounts, logging, SNMP, time, backups, software versions and Service Engine settings
- Two baselines: the Avi Hardening Guide, and the 29 rules of the VMware STIG Readiness Guide with CAT, CCI and SRG references
- Results that the configuration cannot settle are listed for a person to confirm, and never count as passed

**Reporting**
- Assessment-style layout: cover page, table of contents (with PDF bookmarks), executive summary, overview, recommended projects, project details, compliance mapping, remediation and appendices
- Two scores from 0 to 100 (Low, Medium, High), shown as color-coded gauges: the **Security Posture Score** for the environment and each virtual service, and the **PQC Readiness Score**
- Eight **Recommended Projects** (for example *Adopt Post-Quantum Cryptography* or *Enforce Web Application Firewall Protection*) group the findings into workstreams, each with key metrics, affected services and remediation steps with Avi UI and API paths. Metrics with problems are shown first, and every failing check gets a metric, so the "services affected" count is always explained on the card. Controller-wide settings such as FIPS mode are shown once as a controller metric and do not count as affected services.
- A separate executive summary report for leadership (HTML, PDF and Markdown) alongside the full technical report
- **Projects at a Glance** table with the most severe finding, estimated effort (High, Medium or Low) and quick fixes for each recommended project; each project card carries its effort as a color-coded pill
- **Deployment profiles** (`--profile`) select the frameworks and the PQC target for Federal, DoD, Financial, Healthcare, Commercial or Custom (see [Deployment profiles](#deployment-profiles))
- PQC client compatibility warnings, such as an ML-DSA-only signature algorithm that locks out other clients (reported, not scored)
- Logging warnings when non-significant logs are on but throttled or temporary, and WAF warnings when a policy fails open or some rules only log (reported, not scored)
- **Needs evidence** results for requirements the configuration cannot settle, with what to show an assessor
- Optional **Risk Governance** section (`--risk-policy`): mark checks as not applicable or set your own residual risk, with an optional reason, approver and review date (see [Risk governance](#risk-governance))
- **Changes Since Last Assessment**, added automatically when earlier reports exist: score trends, and new, resolved and reopened findings (see [Assessment history](#assessment-history))
- Optional `--brand-logo` and `--report-title` for your own cover and footer branding

**Running it**
- Live progress bar with a line per worker, so long runs never look hung; plain progress lines when output is redirected
- `--dry-run` resolves the selection and estimates API calls and run time without querying analytics or writing files
- Built for large controllers: configuration is loaded in bulk, idle virtual services skip empty log queries, and workers scale with the selection (see [Performance on large controllers](#performance-on-large-controllers))
- Interactive numbered menus (paginated past 10 items, multi-select, back navigation), an optional full-screen terminal UI (`--tui`) on Linux, macOS and Windows, or fully non-interactive flags
- Choose the report type, platform baseline, deployment profile, compliance frameworks and time window (7 days, month, quarter, year)
- Read-only: only GET requests plus `/login` and `/logout`
- `--sanitize` replaces identifiers with consistent placeholders, so a report can be shared without exposing hostnames, IPs or application names
- Hardened by default: reports are owner-only, redirects are refused, untrusted log data is escaped in every format, and dependencies are hash-pinned

## Report gallery

Most screenshots come from the sample report in [`examples/`](examples/), generated with `--demo` or `--demo --report-type platform`. The risk governance and history screenshots come from [`examples/risk-governance/`](examples/risk-governance/), which adds a sample risk policy and has two simulated earlier runs.

### Executive summary report

Each report also comes with a short leadership report as a separate file. For Web & Application Security it contains:
- a cover page
- the Security Posture and PQC Readiness scores, with a one-line verdict and key messages
- the recommended projects with their most severe finding, estimated effort and key metrics
- with `--risk-policy`, the risk decisions in effect; when earlier reports exist, what changed since the last assessment
- the top remediation priorities, a compliance scorecard and a risk table for each virtual service

![Executive summary report](docs/images/00-executive-summary-report.png)

### Full technical report

The cover carries the report name, a unique report ID, the period and who generated it. Add your own logo with `--brand-logo`.

![Report cover](docs/images/15-cover.png)

The executive summary shows the report type and profile, with both scores:

![Executive summary](docs/images/01-executive-summary.png)

### Recommended projects

Findings are grouped into remediation projects. **Projects at a Glance** shows the most severe finding, the estimated effort and the low-effort fixes to start with (see [Project effort](#project-effort)). Each card shows its effort in the top right corner, explains why the project matters and lists its key metrics, with problem counts in red.

![Recommended projects](docs/images/13-recommended-projects.png)

### Overview of current security posture

Headline tiles, open findings by severity, the TLS version mix of logged requests and the posture of every virtual service.

![Overview](docs/images/14-overview.png)

The Controller and Service Engine versions are compared with the list of security advisories (see [Security advisories](#security-advisories)):

![Software versions and security advisories](docs/images/28-software-advisories.png)

### Project details

Each project has its own section with metric tiles, the supporting data tables, its findings and the recommended actions. TLS version inventory, and cipher suite analysis per SSL/TLS profile with traffic percentages:

![TLS and cipher analysis](docs/images/02-tls-cipher-analysis.png)

PQC readiness per virtual service, from "Not Ready" up to "CNSA 2.0 Aligned" (ML-KEM-1024 plus ML-DSA-87), with client compatibility warnings and a dated table of which clients support ML-DSA certificates.

![PQC readiness](docs/images/03-pqc-readiness.png)

Certificate inventory with expiry status and CNSA 1.0 / 2.0 key strength.

![Certificates](docs/images/04-certificates.png)

### Application security

For each application, the WAF section shows how far it is from enforcement, what this run saw and the next step:

![Path to WAF enforcement](docs/images/05-waf-enforcement-path.png)

It then lists the rules that matched most, followed by the client IP addresses, their locations and the virtual patches:

![Top matched WAF rules](docs/images/29-waf-top-rules.png)

API discovery results and the endpoint inventory, with SOZA classification and authentication signals. Bot and DDoS protections have their own project.

![API discovery and endpoints](docs/images/06-api-endpoints.png)

### Compliance mapping

Each framework gets an alignment score, a reference legend and a list of gaps with control references. Requirements that need your own evidence are listed separately and count as neither passed nor failed:

![Needs your evidence](docs/images/22-needs-evidence.png)

This example is DoD ZT RA 2.0, mapped to pillars and capabilities.

![DoD ZT compliance mapping](docs/images/07-compliance-dod-zt.png)

### Platform Security report

A separate report for the Controller and Service Engines, here compared with the VMware STIG Readiness Guide (see [Platform Security](#platform-security)).

![STIG Readiness Guide executive summary](docs/images/23-platform-security.png)

Each rule shows what was found, what is expected and how to fix it:

![STIG Readiness Guide results](docs/images/26-platform-results.png)

The same Controller compared with the Avi Hardening Guide, in its own report:

![Avi Hardening Guide executive summary](docs/images/25-platform-hardening.png)

### Risk ratings and remediation

Security posture for each virtual service, and remediation priorities ordered by severity and compliance impact.

![Risk and remediation](docs/images/08-risk-remediation.png)

### Risk governance section

With `--risk-policy`, the report shows your own risk ratings next to the technical ones, and lists the checks you marked as not applicable (see [Risk governance](#risk-governance)).

![Risk governance](docs/images/19-risk-governance.png)

### Changes since last assessment

When the output folder holds earlier reports, the report adds score trends and lists new, reopened and resolved findings (see [Assessment history](#assessment-history)).

![Changes since last assessment](docs/images/20-changes-since-last-assessment.png)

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

# Choose the frameworks by where Avi is deployed
python3 avi_security_report.py --controller avi-ctrl.example.com --ca-bundle lab-root-ca.pem --profile financial

# Check the Controller itself against the Avi Hardening Guide
python3 avi_security_report.py --controller avi-ctrl.example.com --ca-bundle lab-root-ca.pem --report-type platform

# Mark checks as not applicable or set your own residual risk
python3 avi_security_report.py --controller avi-ctrl.example.com --ca-bundle lab-root-ca.pem \
  --risk-policy customer-policy.yaml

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
- for Platform Security: user accounts and account profiles, authentication profiles, controller properties, alert, syslog and backup configuration, schedulers and the Service Engine inventory

Settings the account cannot read are reported as "Needs review" and listed in the report appendix, never as passed.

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
python3 avi_security_report.py --controller avi-demo.lab
```

The script prompts for these, in order:
1. Credentials
2. Report type
3. Platform baseline (when the report type includes Platform Security)
4. Deployment profile
5. Compliance frameworks, with those of the profile already selected
6. Tenant
7. Cloud
8. Virtual service
9. Duration

![Menus: report type, platform guide, profile and frameworks](docs/images/27-menus.png)

Prompts that do not apply are skipped. A platform-only run has no profile, frameworks or duration, and with the Hardening Guide it also has no tenant, cloud or virtual service.

### Report types

| Report type | `--report-type` | Reports written |
|---|---|---|
| Platform Security | `platform` | One for each baseline |
| Application Security | `app` | One |
| Web Security | `web` | One |
| Web & Application Security | `full` | One |
| All | `all` | Platform Security, plus Web & Application Security |

Each report gets its own folder with its own full report and executive summary. On the command line, a comma list combines them: `--report-type platform,web`.

| Platform baseline | `--platform-baseline` |
|---|---|
| Avi Hardening Guide | `hardening` |
| VMware STIG Readiness Guide | `stig` |
| Both, as two reports | `both` |

Without the flag, the prompt asks. Non-interactive runs use `stig` with `--profile dod` and `hardening` otherwise.

### Deployment profiles

A profile answers "where is Avi deployed?" and selects the frameworks. It never changes a check or a severity.

| Profile | `--profile` | Frameworks | PQC target |
|---|---|---|---|
| Federal civilian | `federal` | FIPS 140-3, NIST SP 800-207, NIST SP 800-53 | Hybrid ML-KEM |
| DoD and national security | `dod` | CNSA 2.0, FIPS 140-3, NIST SP 800-207, DoD ZT RA 2.0, NIST SP 800-53 | CNSA 2.0 |
| Financial services | `financial` | PCI-DSS 4.0.1, GDPR | Hybrid ML-KEM |
| Healthcare | `healthcare` | HIPAA, GDPR | Hybrid ML-KEM |
| Commercial | `commercial` | PCI-DSS 4.0.1, GDPR, NIST SP 800-207 | Hybrid ML-KEM |
| Custom | `custom` | The ones you choose | CNSA 2.0 if you choose it, otherwise hybrid ML-KEM |

- **At the prompt:** the frameworks of the profile start selected. Press Enter to accept them, or type numbers to add or remove some.
- **On the command line:** `--profile` is used as it is, and `--framework` adds to a profile. `--profile financial --framework hipaa` assesses all three.
- **Removing frameworks:** removing one of the profile's own frameworks switches the profile to Custom. Custom starts with nothing selected.
- **ML-DSA-87 certificates** are checked only when CNSA 2.0 is selected. Public certificate authorities do not issue ML-DSA certificates yet, so other profiles do not count a missing one against you.
- **No profile:** the prompts ask for one. With `--non-interactive` or `--demo`, leaving out both `--profile` and `--framework` runs all 10 frameworks.

The profiles are starting points, not legal advice. Edit `PROFILES` in the script to match your organization.

### Valid combinations only

The report type and framework menus only offer choices that produce checks:

| Report type | Frameworks offered |
|---|---|
| Web Security | All 10 |
| Web & Application Security | All 10 |
| Application Security | GDPR, HIPAA, PCI-DSS 4.0.1, NIST SP 800-207, DoD ZT RA 2.0, NIST SP 800-53 |

CNSA 1.0, CNSA 2.0, FIPS 140-3 and FIPS 140-2 cover only cryptographic controls (TLS, ciphers, PQC, certificates). Those checks do not run in an Application Security report, so the menu leaves these four frameworks out and prints a note explaining why. Each framework in the menu shows how many checks map to it for the chosen report type. See [Report type scope](#report-type-scope) for exactly which checks each report type runs.

A profile works the same way: frameworks with no checks in the report type are left out with a warning.

If you pass `--framework` without `--profile` or `--report-type`, the report type menu offers only the types that cover every framework you named. For example, `--framework cnsa2` offers Web Security, Web & Application Security and All.

In the tenant, cloud and VS menus:
- `0` or `A` selects all
- `1,3,5-7` selects several items
- `n` and `p` page through lists longer than 10

In every menu:
- `b` goes back to the previous menu. Earlier answers are kept, and every menu after the one you return to is asked again. The first menu has no back option.
- `q` quits

Going back skips any menu you fixed with a flag. For example, with `--tenant all --cloud all`, going back from the virtual service menu returns to the frameworks. If the tenants and clouds you pick contain no virtual services, the script tells you so and returns to the cloud menu instead of exiting.

```text
Username: admin
Authenticate with [p]assword or API [t]oken? [p]: t
API token: ********
INFO    Authenticated to https://avi-demo.lab as admin

Which type of report?
------------------------------------------------------------
  1. Platform Security
  2. Application Security
  3. Web Security
  4. Web & Application Security
  5. All (Platform Security, Web & Application Security)
  [q] quit
Select: 5

Compare the platform with which guide?
------------------------------------------------------------
  1. Avi Hardening Guide
  2. VMware STIG Readiness Guide
  3. Both (one report for each)
  [b] back   [q] quit
Select: 3

Where is Avi deployed?
------------------------------------------------------------
  1. Federal civilian           FIPS 140-3, NIST SP 800-207, NIST SP 800-53
  2. DoD and national security  CNSA 2.0, FIPS 140-3, NIST SP 800-207, DoD ZT RA 2.0, NIST SP 800-53
  3. Financial services         PCI-DSS 4.0.1, GDPR
  4. Healthcare                 HIPAA, GDPR
  5. Commercial                 PCI-DSS 4.0.1, GDPR, NIST SP 800-207
  6. Custom                     Choose the frameworks yourself
  [b] back   [q] quit
Select: 2

Which compliance frameworks? [x] = selected
------------------------------------------------------------
  [ ]  1. CNSA 1.0         NSA Commercial National Security Algorithm Suite 1.0       (6 checks)
  [x]  2. CNSA 2.0         NSA CNSA 2.0 (post-quantum: ML-KEM-1024, ML-DSA-87)        (9 checks)
  [x]  3. FIPS 140-3       FIPS 140-3 approved cryptography                           (9 checks)
  [ ]  4. FIPS 140-2       FIPS 140-2 approved cryptography (legacy validations)      (8 checks)
  [ ]  5. GDPR             EU General Data Protection Regulation                      (20 checks)
  [ ]  6. HIPAA            HIPAA Security Rule (45 CFR 164.3xx)                       (23 checks)
  [ ]  7. PCI-DSS 4.0.1    PCI-DSS v4.0.1                                             (29 checks)
  [x]  8. NIST SP 800-207  NIST SP 800-207 Zero Trust Architecture                    (24 checks)
  [x]  9. DoD ZT RA 2.0    DoD Zero Trust Reference Architecture v2.0 (7 pillars)     (32 checks)
  [x] 10. NIST SP 800-53   NIST SP 800-53 Rev. 5 controls                             (32 checks)
  [b] back   [q] quit
Press Enter to continue, or type numbers to add or remove (e.g. 1,3; A = all): 6

Which compliance frameworks? [x] = selected
------------------------------------------------------------
  [ ]  1. CNSA 1.0         NSA Commercial National Security Algorithm Suite 1.0       (6 checks)
  [x]  2. CNSA 2.0         NSA CNSA 2.0 (post-quantum: ML-KEM-1024, ML-DSA-87)        (9 checks)
  [x]  3. FIPS 140-3       FIPS 140-3 approved cryptography                           (9 checks)
  [ ]  4. FIPS 140-2       FIPS 140-2 approved cryptography (legacy validations)      (8 checks)
  [ ]  5. GDPR             EU General Data Protection Regulation                      (20 checks)
  [x]  6. HIPAA            HIPAA Security Rule (45 CFR 164.3xx)                       (23 checks)
  [ ]  7. PCI-DSS 4.0.1    PCI-DSS v4.0.1                                             (29 checks)
  [x]  8. NIST SP 800-207  NIST SP 800-207 Zero Trust Architecture                    (24 checks)
  [x]  9. DoD ZT RA 2.0    DoD Zero Trust Reference Architecture v2.0 (7 pillars)     (32 checks)
  [x] 10. NIST SP 800-53   NIST SP 800-53 Rev. 5 controls                             (32 checks)
  [b] back   [q] quit
Press Enter to continue, or type numbers to add or remove (e.g. 1,3; A = all): 

Which tenant?
------------------------------------------------------------
    0. All Tenants
    1. admin
    2. engineering
    3. finance
    4. healthcare
  [b] back   [q] quit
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

Duration?
------------------------------------------------------------
  1. Last 7 Days
  2. Last Month (30 days)
  3. Last Quarter (90 days)
  4. Last Year (365 days)
  [b] back   [q] quit
Select: 3
INFO    Reports: Platform Security (Avi Hardening Guide, VMware STIG Readiness Guide) + Web & Application Security
INFO    Profile: DoD and national security | Frameworks: CNSA 2.0, FIPS 140-3, HIPAA, NIST SP 800-207, DoD ZT RA 2.0, NIST SP 800-53 (38 checks run)
Avi security assessment: 4 virtual service(s) on https://avi-demo.lab
INFO    Analyzing 4 virtual service(s) with 4 worker(s)
⠇ Analyzing VS                     ━━━━━━━━━━━━━━━━╺━━━━━━━━━━━━━━━━ 2/4  50% 0:00:41 ETA 0:00:38
⠇   payments-api: analytics logs (ssl_cipher)
⠇   patient-portal: GET wafpolicy

======================================================================
 Platform Security report complete in 0.2s (Avi Hardening Guide)
 Platform score 45/100 (Low) | Pass: 10, Fail: 12, Needs review: 6, Not applicable: 0
 Output: avi_reports/avi-platform-hardening-report-20261229-222000
   - ... 9 files
======================================================================

======================================================================
 Platform Security report complete in 0.3s (VMware STIG Readiness Guide)
 Platform score 41/100 (Low) | Not a finding: 23, Open: 20, Not reviewed: 4, Not applicable: 0
 Output: avi_reports/avi-platform-stig-report-20261229-222000
   - avi_platform_stig_report.json
   - avi_platform_stig_report_checks.csv
   - avi_platform_stig_report_findings.csv
   - avi_platform_stig_report.md
   - avi_platform_stig_report.html
   - avi_platform_stig_report.pdf
   - avi_platform_stig_report_executive_summary.md
   - avi_platform_stig_report_executive_summary.html
   - avi_platform_stig_report_executive_summary.pdf
======================================================================

======================================================================
 Web & Application Security report complete in 0.9s
 Security posture 71/100 (Medium) | Critical: 2, High: 8, Medium: 18, Low: 22
 PQC readiness 56/100 (Medium) | 2/4 VS with ML-KEM, 2 at CNSA 2.0 KEM level
 Output: avi_reports/avi-full-report-20261229-222000
   - avi_full_security_report.json
   - avi_full_security_report_findings.csv
   - avi_full_security_report_vs_inventory.csv
   - avi_full_security_report_cipher_inventory.csv
   - avi_full_security_report_certificates.csv
   - avi_full_security_report_api_inventory.csv
   - avi_full_security_report_waf_rule_matches.csv
   - avi_full_security_report_waf_sources.csv
   - avi_full_security_report_compliance_matrix.csv
   - avi_full_security_report.md
   - avi_full_security_report.html
   - avi_full_security_report.pdf
   - avi_full_security_report_executive_summary.md
   - avi_full_security_report_executive_summary.html
   - avi_full_security_report_executive_summary.pdf
======================================================================
```

### Progress and dry run

While a run is working, the script shows a live progress bar with the elapsed time and an estimate of the time left, plus one line per worker showing the virtual service and the API call it is waiting on. The evaluation and report-writing stages follow with their own bars. A run against hundreds of virtual services or a long analytics window can take several minutes, and the worker lines make it clear the run is still moving.

When output is not a terminal (cron, CI, `> file`), or with `--no-progress`, the script prints a plain progress line at most every 10 seconds or 10% instead.

`--dry-run` connects, resolves the tenant, cloud, virtual service, report type and framework selection, measures controller latency and then stops. It prints the plan and does not query analytics or write any files:

```text
Dry run: nothing has been queried for analysis and no files were written
┌──────────────────┬───────────────────────────────────────────────────────────────────────────────┐
│ Controller       │ https://avi-demo.lab (v32.1.4, FIPS mode off)                                 │
│ Virtual services │ 4 (4 with TLS) across engineering: 2, finance: 1, healthcare: 1               │
│ Report           │ Web & Application Security, Last Quarter (90 days)                            │
│ Profile          │ Custom                                                                        │
│ Frameworks       │ CNSA 2.0, PCI-DSS 4.0.1, DoD ZT RA 2.0 (38 checks mapped; the score uses all  │
│                  │ security checks)                                                              │
│ API calls        │ about 21 configuration (bulk loaded) + up to 44 analytics; services with no   │
│                  │ traffic in the window need fewer                                              │
│ Measured latency │ 200 ms median per call (from discovery)                                       │
│ Estimated time   │ 0:06 to 0:15 with 4 worker(s); long windows make analytics queries slower     │
│ Sanitize         │ no                                                                            │
│ Risk policy      │ none                                                                          │
│ History          │ 3 earlier report(s) in /home/you/avi-security-report/avi_reports; only        │
│                  │ comparable ones are used                                                      │
│ Would write      │ 17 file(s) in 1 folder(s) under /home/you/avi-security-report/avi_reports     │
└──────────────────┴───────────────────────────────────────────────────────────────────────────────┘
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

Other ways to shorten a run:
- **Shorter windows.** Analytics queries over `--duration year` are much slower than over `7d`.
- **Configuration-only scans.** `--no-traffic` skips every log and metric query; a configuration-only run of hundreds of virtual services takes seconds.
- **Narrower scope.** Report on one tenant or cloud at a time with `--tenant` or `--cloud`, or split by report type.
- **Use `--dry-run` first** to see the request count and a time estimate for your selection.

Each worker adds concurrent analytics load on the controller. On a busy production controller, run large reports off-hours or lower `--workers`.

### Non-interactive

Every prompt has a matching flag. With `--non-interactive`, any selection you leave out defaults to all tenants, clouds and VSes, the Web & Application Security report type, all frameworks that apply to the report type, and the last 7 days.

Flag combinations never fail. Cases where a framework has no checks in the chosen report type are adjusted, and a warning explains the change:

| Flags | Result |
|---|---|
| `--report-type app --framework cnsa2` | No requested framework applies, so the report type switches to Web Security |
| `--report-type app --framework cnsa2,pci` | Runs Application Security for PCI-DSS; CNSA 2.0 is left out with a warning |
| `--report-type app --framework all` | Runs the six frameworks that apply to Application Security |
| `--framework cnsa2` (no report type) | Uses Web & Application Security, or prompts with the types that cover it when interactive |

```bash
export AVI_CONTROLLER=avi-ctrl.example.com AVI_USERNAME=svc-report AVI_TOKEN=xxxxxxxx

# PQC / CNSA 2.0 posture for every VS over the last quarter
python3 avi_security_report.py --non-interactive --report-type web \
  --framework cnsa2 --duration quarter

# Everything a DoD deployment needs, for every VS
python3 avi_security_report.py --non-interactive --profile dod

# STIG Readiness Guide and DoD frameworks, as two reports
python3 avi_security_report.py --non-interactive --profile dod --report-type all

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
| `--report-type` | prompt | `platform`, `app`, `web`, `full` or `all`, or a comma list such as `platform,web` (see [Report types](#report-types)) |
| `--platform-baseline` | prompt | `hardening`, `stig` or `both` |
| `--profile` | prompt | `federal`, `dod`, `financial`, `healthcare`, `commercial` or `custom` (see [Deployment profiles](#deployment-profiles)) |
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
| `--require-fips` | off | Raise FIPS findings to High. This affects their priority, not the security score |
| `--risk-policy FILE` | none | YAML or JSON file with not applicable checks and your own residual risk (see [Risk governance](#risk-governance)) |
| `--advisories FILE` | `advisories.json` next to the script | Advisory list to use (see [Security advisories](#security-advisories)) |
| `--check-advisories` | off | Compare the list with Broadcom's site, print what to review and exit. Needs internet access, not a controller |
| `--history FOLDER` | the `--output-dir` folder | Folder with earlier JSON reports to compare with (see [Assessment history](#assessment-history)) |
| `--baseline REPORT.json` | none | Compare with this one saved report and ignore reports made in between. Not together with `--history` or `--no-history` |
| `--no-history` | off | Do not compare with earlier reports |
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

**Choose the scope and report.** Pick one of the five report types and, for Platform Security, the guide to compare with. Panels that do not apply are dimmed. Tenants, clouds and virtual services are checklists on one screen, so going back is just moving to another list. The virtual service list follows the tenants and clouds you select, and the filter box (`ctrl+f`) narrows long lists by name, tenant or cloud. The deployment profile selects the frameworks. Removing one of its frameworks switches the profile to Custom, and the list only offers frameworks that apply to the selected report type. Options cover the executive summary, sanitizing, traffic analysis, the report title and output formats. Flags such as `--tenant`, `--profile`, `--framework` or `--sanitize` set the initial choices.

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

**Results.** The scores and output folder of each report, with buttons to open the HTML reports or the folder in your browser or file manager, or to start another report with the same connection. The summary is also printed to the terminal after the interface closes.

![Terminal UI complete](docs/images/18-tui-complete.png)

History is automatic here too. `--risk-policy`, `--history`, `--baseline` and `--no-history` work with `--tui`; pass them on the command line.

The interface only gathers choices and shows progress. Connection, analysis and report writing use the same code as the command line, so the reports are identical.

## Output files

Each report gets a timestamped folder such as `avi_reports/avi-full-report-20261211-143633/` or `avi_reports/avi-platform-stig-report-20261211-143633/`. The files of Platform Security are listed in [Platform Security](#platform-security). Sanitized runs add `-sanitized` to the folder name and `_sanitized` to every file name. The folder is created as `0700` and every file as `0600` (owner-only); on Windows, files inherit the parent folder's permissions.

| File | Content |
|---|---|
| `*_security_report.json` | Complete machine-readable report |
| `*_security_report.html` | Self-contained styled report |
| `*_security_report.pdf` | Printable US Letter report with table of contents and PDF bookmarks |
| `*_security_report.md` | Markdown report |
| `*_executive_summary.html` / `.pdf` / `.md` | Short leadership report (written for each of the `html`, `pdf` and `md` formats) |
| `*_findings.csv` | One row per failed check per VS with frameworks, remediation, residual risk and control effectiveness |
| `*_vs_inventory.csv` | VS, posture score and level, TLS versions, PQC readiness, WAF, bot, API count |
| `*_cipher_inventory.csv` | Every enabled cipher with strength, FIPS and CNSA flags (supports PCI-DSS 12.3.3) |
| `*_certificates.csv` | Key, signature, expiry, CNSA key status, VS usage |
| `*_api_inventory.csv` | API endpoints with SOZA class, hits, auth signal, sensitive data |
| `*_waf_rule_matches.csv` | Every matched WAF rule per virtual service, with attack type, match count and whether it only logs |
| `*_waf_sources.csv` | Client IP addresses and locations of flagged and rejected requests, per virtual service |
| `*_compliance_matrix.csv` | Framework alignment, each gap with its control reference, and requirements that need evidence |
| `*_risk_register.csv` | With `--risk-policy`: every finding with its severity, residual risk, your decision, framework result, reason, approver and review date |
| `*_risk_policy_notes.csv` | With `--risk-policy`: review dates that have passed and rules that matched nothing |
| `*_review_dates.ics` | When the policy sets review dates: a calendar file with a reminder for each one |
| `*_history.csv` | When earlier reports exist: scores, severity counts and framework alignment for every comparable run |
| `*_changes.csv` | When earlier reports exist: every finding with its change, dates and days open, plus closed findings |
| `run.log` | Debug log of the run |

The HTML and PDF reports are organized like a security assessment report:

| Section | Content |
|---|---|
| Cover and table of contents | Report name, report ID, period, controller and who generated it; linked contents (and PDF bookmarks) |
| 1. Executive Summary | Report details, the Security Posture Score with checks passing per project, the PQC Readiness Score with its components, a verdict, key messages and the Recommended Projects cards |
| 2. Overview of Current Security Posture | Headline tiles, findings by severity, TLS versions of logged requests and a posture table for every virtual service |
| 3. Recommended Project Details | One section per project: metric tiles, supporting data (TLS and cipher inventory, PQC readiness, certificates, WAF, API discovery and endpoints, bot and DDoS, transport, logging), findings and recommended actions |
| 4. Compliance Mapping | Scorecard, then each framework with its reference legend and gaps |
| 5. Risk Ratings and Remediation | Prioritized remediation plan and every finding |
| 6. Risk Governance | With `--risk-policy`: residual risk you set, checks you marked not applicable, and notes on the policy file |
| 6 or 7. Changes Since Last Assessment | When earlier reports exist: score chart, finding changes, the findings open longest and framework alignment over time |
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
| Key messages | Posture, PQC readiness (including TLS 1.3 and FIPS blockers), compliance, certificates, application exposure and services that lock out clients without ML-DSA, shown only for checks in scope |
| Risk Governance | Residual risk you set and checks you marked not applicable (with `--risk-policy`) |
| Changes Since Last Assessment | Score trend, new and resolved findings, and the Critical and High ones open longest (when earlier reports exist) |
| Recommended projects | Projects at a Glance with the most severe finding and estimated effort, then one card per project with key metrics and the number of affected services |
| Compliance scorecard | Status and alignment for each selected framework |
| Virtual service risk | Security posture, critical and high counts, PQC readiness and the most severe issue for each VS |
| Top priorities | The six highest remediation priorities, with timing and the recommended action |

It points readers to the full report for evidence and detailed remediation steps. The PDF version is formatted for US Letter: a cover and about five pages, or about seven with a risk policy and history.

## Platform Security

Platform Security looks at Avi itself instead of the applications behind it. Choose what to compare with:

| | Avi Hardening Guide | VMware STIG Readiness Guide |
|---|---|---|
| Written for | Avi 32.1.x | Avi 31.x (V1R1, a draft from 10 October 2023) |
| Checks | 28 on the Controller | 21 on the Controller, 8 on Service Engines and virtual services |
| IDs and severities | This tool's own (`HG-*`), because the guide has none | The guide's (`NALB-*`), with CAT I to III, CCI and SRG |
| Results | Pass, Fail, Needs review, Not applicable | Not a finding, Open, Not reviewed, Not applicable |

```bash
python3 avi_security_report.py --demo --report-type platform --platform-baseline both
```

> The STIG Readiness Guide is a draft from VMware. It is not a DISA-published STIG, and this report is not an authorization decision.

- **Score:** the share of rules with a clear result that pass. A rule checked on several virtual services counts once, in proportion. An open Critical or High (CAT I) rule caps the score at 80. It is separate from the Security Posture Score, and the two are never combined.
- **Needs review:** some rules need a person, such as whether an identity provider enforces MFA. They do not count in the score, and the report says what to confirm.
- **Newer releases:** Avi 32.1 moved several account settings that the STIG Readiness Guide describes. The checks read both places.
- **Risk policy, history and `--sanitize`** work as in the other reports. One policy file can hold rules for all of them. Reports are compared only with earlier ones of the same baseline.
- **FIPS mode** is required by the STIG Readiness Guide. Avi 32.1 does not support post-quantum key exchange or ML-DSA in FIPS mode, so this rule and a PQC project cannot both be met.
- **Security advisories (HG-SYS-03)** compare the Controller and every Service Engine with the list in `advisories.json`. The finding takes the severity of the worst advisory that applies. The web and application reports show the same comparison in section 2, unscored. See [Security advisories](#security-advisories).

The sample reports are in [`examples/platform-hardening/`](examples/platform-hardening/) and [`examples/platform-stig/`](examples/platform-stig/).

| File | Content |
|---|---|
| `avi_platform_<baseline>_report.html` / `.pdf` / `.md` / `.json` | Full report |
| `*_executive_summary.html` / `.pdf` / `.md` | Its own executive summary |
| `*_checks.csv` | Every result with what was found and expected |
| `*_findings.csv` | Failed or open results with their priority and fix |

With a risk policy or earlier reports, the same extra files are written as for the other reports.

### Hardening Guide checks

| ID | Check | Expected | Severity |
|---|---|---|---|
| HG-ACC-01 | Trusted addresses for the UI and API | Only trusted networks | High |
| HG-ACC-02 | Trusted addresses for SSH and the CLI shell | Only trusted networks | High |
| HG-ACC-03 | Portal TLS versions | Only TLS 1.2 and 1.3 | High |
| HG-ACC-04 | Portal certificate | A certificate signed by your CA | Medium |
| HG-ACC-05 | Idle session timeout | 10 minutes or less | Medium |
| HG-ACC-06 | Login banner and message of the day | Both set | Low |
| HG-ACC-07 | SSH ciphers | Only ChaCha20-Poly1305, AES-GCM and AES-CTR | Medium |
| HG-ACC-08 | SSH message authentication | SHA-2 and UMAC only, without MD5 or SHA-1 | Medium |
| HG-ACC-09 | Clickjacking protection | On (the default) | Low |
| HG-USR-01 | Password complexity | 12 or more characters with 2 uppercase, 1 lowercase, 1 digit and 1 special | Medium |
| HG-USR-02 | Central sign-in | TACACS+, LDAP or SAML | High |
| HG-USR-03 | Redundant sign-in servers | More than one AAA server | Low |
| HG-USR-04 | Account lockout | After 3 failed sign-ins | Medium |
| HG-USR-05 | Lockout evaluation period | 600 seconds or more | Low |
| HG-USR-06 | Password expiry | 90 days or less | Medium |
| HG-USR-07 | Password history | The last 8 passwords or more | Low |
| HG-USR-08 | Super users | Only network administrators | High |
| HG-USR-09 | Daily and dormant accounts | Named accounts for daily work; dormant accounts removed | Medium |
| HG-USR-10 | Tenant mapping for remote users | Each remote user reaches only the tenants they need | Medium |
| HG-LOG-01 | SNMP access list | Only trusted networks | Medium |
| HG-LOG-02 | SNMP version | SNMPv3 | Medium |
| HG-LOG-03 | Remote syslog | At least two servers | High |
| HG-LOG-04 | Syslog encryption | TLS | Medium |
| HG-LOG-05 | Time synchronization | NTP configured | Medium |
| HG-SYS-01 | Remote backup | Scheduled backups copied to a remote server | High |
| HG-SYS-02 | Backup passphrase | A complex passphrase | Medium |
| HG-SYS-03 | Security advisories | No advisory in the list applies | Critical, or the advisory's own severity |
| HG-SYS-04 | Service Engine versions | The same release as the Controller | Medium |

The guide also makes recommendations that no API shows. The report lists them for you to confirm:

| Topic | What the guide recommends |
|---|---|
| Physical security | Appliances and hosts are in a locked rack at a secure location, with redundant power. |
| Management network | The management interface is not reachable from the internet, and administrators use a jump server. |
| Separate interfaces | Management and data interfaces use different physical network cards. |
| Third-party software | No packages were installed on the Controller or the Service Engines. |
| Default admin password | It was changed at first sign-in and is kept in a vault. |
| Integration accounts | vCenter, NSX and other integrations use their own service accounts. |
| vCenter access | Avi components are in dedicated folders, and only Avi administrators can open their consoles. |
| Hosts and firmware | The hypervisor and its hardware run current versions. |
| FIPS mode | It is enabled only where required, after reviewing the pre-checks. |

### STIG Readiness Guide rules

| Rule | Check | Expected | CAT |
|---|---|---|---|
| NALB-CO-000079 | Account lock timeout | 0 (locked until an administrator unlocks the account) | II |
| NALB-CO-000001 | Concurrent administrator sessions | 5 or fewer | II |
| NALB-CO-000094 | Portal certificate authority | Issued by an approved certificate authority | II |
| NALB-CO-000010 | User roles | Every user has only an authorized role and tenant | I |
| NALB-CO-000015 | Remote sign-in with multi-factor authentication | Remote authentication through an identity provider that enforces MFA | II |
| NALB-CO-000067 | Redundant time sources | Two or more authoritative NTP servers | II |
| NALB-CO-000040 | Password complexity | Password strength check on | II |
| NALB-CO-000013 | DoD notice and consent banner | Standard Mandatory DoD Notice and Consent Banner | II |
| NALB-CO-000035 | Local accounts | Only the local account admin | II |
| NALB-CO-000052 | Management session timeout | 10 minutes or less | I |
| NALB-CO-000039 | Password length | 15 characters or more | II |
| NALB-CO-000092 | Configuration backups | Scheduled backups with a copy on a remote server | II |
| NALB-CO-000034 | HTTP access to the portal | Off | I |
| NALB-CO-000012 | Invalid sign-in attempts | 3 or fewer | II |
| NALB-CO-000074 | NTP authentication | Every NTP server uses an authentication key | II |
| NALB-CO-000087 | Audit records sent to syslog | Syslog-Config and Syslog-System actions and events send to an approved syslog server | II |
| NALB-CO-000099 | Credential expiry | 90 days or less | II |
| NALB-CO-000088 | Basic authentication to the API | Off | II |
| NALB-CO-000078 | FIPS mode | On | I |
| NALB-CO-000097 | SSH ciphers | Only aes128-ctr and aes256-ctr | II |
| NALB-CO-000073 | SNMP authentication | SNMPv3 with an authentication type other than MD5 | II |
| NALB-SE-000004 | WAF signature updates | CRS auto-update on | II |
| NALB-SE-000018 | TLS versions | Only TLS 1.2 and 1.3 | I |
| NALB-SE-000035 | Unused virtual services | Virtual services that are not in use are disabled | II |
| NALB-SE-000042 | OCSP stapling on CA certificates | On for every root and intermediate CA | II |
| NALB-SE-000047 | Idle connections | TCP proxy idle duration of 600 seconds or less, or auto learn | II |
| NALB-SE-000072 | WAF injection signatures | CRS groups 920, 931, 932 and 942 enabled | II |
| NALB-SE-000073 | WAF enforcement | Enforcement mode | II |
| NALB-SE-000077 | WAF policy assigned | Every HTTP virtual service has a WAF policy | II |

## Security advisories

The tool compares the Avi versions with `advisories.json`, a list that is kept next to the scripts. It never reads Broadcom's site during a report, so reports also work without internet access.

**Update the list without a new version of the tool.** Replace `advisories.json`, or point to another copy with `--advisories FILE`. The file is checked when the tool starts. If it is missing or has a mistake, the tool names the problem and stops, so that a report never shows a pass based on a broken list.

**Look for newer advisories** on a computer with internet access. No controller is needed:

```bash
python3 avi_security_report.py --check-advisories
```

It lists Broadcom advisories that mention Avi and are not in the file, listed ones that Broadcom changed since the file's date, and VMware advisories whose product names are cut off in Broadcom's list. It never edits the file, because Broadcom's list does not contain the affected and fixed versions. It looks back one year before the file's date.

| Exit code | Meaning |
|---|---|
| 0 | Nothing to review |
| 1 | Something to review |
| 2 | The check could not be done. This does not mean that nothing is new |

After the review:

1. Open each advisory and copy its versions into a new entry. The command prints a starting point.
2. Put advisories that do not affect Avi in `reviewed`, for example `"reviewed": ["VMSA-2027-0001"]`, so that they are not shown again.
3. Set `updated` to the day of the check, even if nothing was new.
4. Look at the Avi release notes too. Some flaws are only described in a support article, such as CVE-2026-98432.

An entry looks like this:

```json
{
  "id": "VMSA-2026-0005",
  "severity": "Critical",
  "url": "https://support.broadcom.com/...",
  "summary": "seven vulnerabilities, including an authentication bypass",
  "affected": [
    {"from": "31.1.1", "to": "31.2.2", "fixed": "31.2.2-2p3"},
    {"from": "32.1.1", "to": "32.1.1", "fixed": "32.1.2"}
  ]
}
```

- `from` and `to` are releases, both included. `fixed` is a release or a patch. If a patch of the last affected release has the fix, use that patch.
- `severity` is `Critical`, `High`, `Medium` or `Low`. Use Broadcom's rating for Avi, and write Moderate as `Medium`.
- `"confirm": true` shows the entry as something to check instead of a finding. Use it when Broadcom gives no severity for Avi, or when a workaround cannot be seen through the API.

**When the list is more than 30 days old**, the reports say so in the summary and next to the software versions, and the tool logs a warning. The warning does not change a score.

## How it works

### Data collected

| Data | Avi API |
|---|---|
| Version and FIPS mode | `/api/initial-data`, `/api/systemconfiguration` |
| Tenants, clouds, virtual services | `/api/tenant`, `/api/cloud`, `/api/virtualservice` (paginated; `X-Avi-Tenant: *` for all tenants) |
| Platform settings (Platform Security only) | `controllerproperties`, `useraccountprofile`, `user`, `authprofile`, `alertsyslogconfig`, `actiongroupconfig`, `alertconfig`, `backupconfiguration`, `scheduler`, `networkprofile`, `serviceengine-inventory` |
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
| 4 CNSA 2.0 Aligned | ML-KEM-1024 plus an ML-DSA-87 certificate that the profile Signature Algorithm allows |

The script also flags:
- **FIPS mode enabled:** Avi 32.1 does not support PQC key exchange or ML-DSA in FIPS mode, so the configured PQC groups are never negotiated.
- **Controllers older than 31.2.1:** PQC is not available.
- **Unrecognized group strings:** these put the VS in a fault state.
- **Mixed HSM and non-HSM group names** in one profile.

PQC is also unsupported on Service Engines using Intel QAT. The API does not expose that, so it appears only in the remediation guidance.

**ML-DSA checks and warnings**

- **PQC-03 runs only when CNSA 2.0 is selected**, and requires ML-DSA-87. No other framework in the tool asks for an ML-DSA certificate. The profile Signature Algorithm has to allow the certificate.
- **Compatibility warnings are not scored.** They cover an ML-DSA-only Signature Algorithm with no working classical fallback, an ML-DSA certificate that `auto` may never use (Broadcom documents `auto` as `ECDSA+SHA256:RSA+SHA256`), certificates and algorithms that do not match, and clients that cannot trust ML-DSA certificates.
- **Client support changes quickly.** The table in the report is dated and lives in `CLIENT_SUPPORT` in the script. Update `CLIENT_SUPPORT_DATE` with it.

| Client (December 2026) | ML-DSA certificates |
|---|---|
| macOS, Safari | No: Keychain cannot install an ML-DSA root |
| iOS, iPadOS | A root can be installed; use in TLS is not confirmed |
| Windows 11 24H2 and later | Opt-in, with the July 2026 updates and your own root |
| Windows Server 2025 | Microsoft sources disagree |
| Android | No |
| Firefox | Private PKI only, since November 2026 |
| Chrome, Edge | No; Chrome is moving to Merkle Tree Certificates in 2027 |
| Public certificate authorities | No; Let's Encrypt targets Merkle Tree Certificates for early February 2027 |

Hybrid key exchange (`X25519MLKEM768`) protects the confidentiality of sessions with today's clients. It does not replace the certificate, and it stays below the CNSA 2.0 level, which requires ML-KEM-1024.

Sources: [Broadcom PQC guide](https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/security/ssl-tls-profile/ssl-profile-templates/post-quantum-cryptography.html), [Keytos](https://www.keytos.io/blog/pki/what-is-ml-dsa/), [PostQuantum.com on Windows](https://postquantum.com/security-pqc/windows-post-quantum-tls/), [Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/10/08/post-quantum-authentication-why-organizations-should-start-testing-certificate-ecosystems-now/), [TigerTrust on Merkle Tree Certificates](https://www.tigertrust.io/blog/merkle-tree-certificates-explained).

### Project effort

Each recommended project shows the highest effort among its open checks, the checks that set it and the low-effort ones to start with.

| Effort | Meaning |
|---|---|
| Low | A profile or policy setting |
| Medium | Needs testing, tuning or a reissued certificate |
| High | Changes the application, its clients or the PKI |

These are planning estimates and do not account for the number of services. Adjust them in `CHECK_EFFORT` in the script.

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

- Findings about an existing WAF (WAF-02 to WAF-06) cost at most 10 points together, and never more than having no WAF. Adding a WAF therefore never lowers a score. Appendix B shows the points given back in the **WAF limit** column.
- **The score does not depend on the selected frameworks.** It always covers every security check of the report type. Compliance is reported separately, per framework.
- Seven checks measure only a CNSA or FIPS requirement: CRY-05, CRY-06, CRT-05, PQC-02, PQC-03, PQC-04 and PLT-01. They run when a framework that lists them is selected, count in its compliance result and cost no points, because they are not a weakness elsewhere. Change the list in `COMPLIANCE_ONLY`.
- The report type still matters: Web Security and Application Security run different checks, so their scores differ. The PQC Readiness Score is separate, and its target depends on whether CNSA 2.0 is selected.
- Appendix B also explains why each check has its severity.
- Any Critical finding caps the score at 80, so a virtual service with an open critical issue can never show as High.
- The overall security posture is the average of the virtual service scores, with the same cap when any Critical finding exists.
- The "checks passing" bars under the score in the executive summary show how many checks pass in each project area. They explain where the deductions come from; they do not feed the score. Appendix B lists the deductions for every virtual service.

**PQC Readiness Score** is the average PQC readiness level of the TLS virtual services, on a scale of 0 to 100. The target follows the frameworks: CNSA 2.0 when it is selected, otherwise hybrid ML-KEM, which protects sessions with today's clients. Avi does not support PQC in FIPS mode, so FIPS compatibility is not scored as a readiness component. The score uses the same Low, Medium and High bands:

| Level | CNSA 2.0 target | Hybrid ML-KEM target |
|---|---|---|
| Not Ready (TLS 1.3 disabled) | 0 | 0 |
| TLS 1.3 only | 25 | 25 |
| ML-KEM-512 or ML-KEM-768 | 50 | 100 |
| ML-KEM-1024 (CNSA 2.0 KEM) | 75 | 100 |
| ML-KEM-1024 plus ML-DSA-87 certificate (CNSA 2.0) | 100 | 100 |

When the controller runs in FIPS mode, configured ML-KEM groups are never negotiated, so those virtual services count at the TLS 1.3 level; Appendix C shows this row only on FIPS-mode controllers. Appendix C lists the level of every TLS virtual service. The score appears in Web Security and Web & Application Security reports, even when no selected framework asks for PQC.

**Framework alignment** is passed checks divided by evaluated checks for that framework. Only checks the framework mandates or that support a requirement count; see [mapping levels](#mapping-levels):
- Aligned: 90% or higher
- Partial: 60% or higher
- Gap: below 60%

**Needs evidence** results are left out of the alignment, because the configuration cannot settle them. The finding itself keeps its severity and stays in the Security Posture Score:

| Check | Requirement | Why it depends on you |
|---|---|---|
| WAF-02 | PCI-DSS 6.4.2 | Detection mode is allowed when every alert is investigated immediately. Evaluation mode inspects only a sample, so it counts as a gap. |
| PQC-01 | PCI-DSS 12.3.3 | It asks for a cipher inventory and a plan for weakened cryptography, not for ML-KEM |

**Remediation priorities:**

| Priority | Criteria |
|---|---|
| P1 (immediate) | Critical, or High where PCI-DSS, HIPAA or CNSA 2.0 mandates the check |
| P2 (30 days) | Other High |
| P3 (90 days) | Medium |
| P4 (planned) | Low |

With a [risk policy](#risk-governance), the priorities follow your residual risk.

## Risk governance

`--risk-policy FILE` records your organization's own risk decisions in the report. There are two, and how you reach them is up to you:

| Section | Use it when | Effect |
|---|---|---|
| `not_applicable` | A check does not apply to you | It leaves the score and the framework results. The report lists it and shows the score with it included. |
| `residual_risk` | Your rating differs from the tool's, in either direction | It sets the order of the remediation plan. The technical severity, score and framework results stay the same, because the configuration has not changed. |

Only the check is required, plus `set` for a residual risk:

```yaml
not_applicable:
  - check: LOG-01

residual_risk:
  - check: WAF-02
    vs: patient-portal
    set: Low
    reason: Behind an upstream WAF
    approver: Dana Reyes
    review_by: 2027-03-31
```

```bash
python3 avi_security_report.py --demo --risk-policy examples/risk-policy.example.yaml
```

| Field | Required | Meaning |
|---|---|---|
| `check` | Yes | Check ID from the [check catalog](#check-catalog) or [Platform Security](#platform-security) |
| `set` | For `residual_risk` | Critical, High, Medium, Low or Info |
| `vs` | No | One virtual service. Without it, the rule covers all of them. A rule that names the service wins. |
| `reason` | No | Shown in the report |
| `approver` | No | A name, a role or a team |
| `review_by` | No | A reminder date. The report notes when it has passed, and the decision stays in effect. |

- **Any severity can be changed**, including Critical. There are no approval rules or time limits.
- **Optional fields appear only when you use them.** A blank reason or approver raises no warning.
- **Reminders:** when you set review dates, the run also writes `*_review_dates.ics` for Outlook or Google Calendar. Some calendars ignore alarms in imported files, so check yours.
- **Mistakes stop the run.** An unknown check ID or a misspelled field is reported before anything is written, so a typo cannot silently change a report.
- **JSON** works too, with the same field names.

**Policy files from earlier test builds:** the sections (`accepted_risks`, `exceptions`, `compensating_controls`, `remediation_plans`, `red_lines`), approval rules and `--renew` are no longer supported. The run names each one it finds and what to use instead.

## Assessment history

Every run looks for earlier JSON reports in its own output folder (`--output-dir`, by default `./avi_reports`) and compares itself with them. When it finds comparable ones, the report gets a **Changes Since Last Assessment** section. On a first run there is nothing to compare, so the section is left out.

There is no database: the reports are the history. Keep the `json` format enabled, keep the report folders and use the same output folder each time.

| To | Use |
|---|---|
| Compare with reports stored somewhere else | `--history FOLDER` (searched with its subfolders) |
| Compare with one chosen report, for example day 20 with day 1 | `--baseline REPORT.json` |
| Write a report without history, for example for a different audience | `--no-history` |

```bash
python3 avi_security_report.py --controller avi-ctrl.example.com                       # history from ./avi_reports
python3 avi_security_report.py --controller avi-ctrl.example.com --history /mnt/reports/customer-a
```

**Baseline:** without `--baseline`, New and Resolved mean "since the previous report". With it, the run is compared only with the report you name, and reports made in between are ignored. The section is then called **Changes Since the Baseline**. Both reports need the same controller and report type. A sanitized report cannot be a baseline.

Several controllers can share one output folder, because each report is compared only with reports from the same controller. JSON reports from earlier versions of this tool work too.

| Result | Meaning |
|---|---|
| New | The check passed last time and fails now |
| Reopened | It failed, passed later, and fails again |
| Still open | It failed the last time it was checked |
| First assessment | This check has no earlier result for this service |
| Resolved | It failed last time, ran again on the same service and passed |
| Rule changed | The result differs, but the check itself or its settings changed between the runs |
| Not assessed now | It was open, and the service or check is not part of this run |

- **Comparable reports** have the same controller and report type (or platform baseline). Their frameworks may differ, except for reports from before the score covered every check, which need the same frameworks. The report counts the ones it skipped and says why. Sanitized reports are skipped, because their placeholders differ between runs. Switching the profile changes the frameworks, so it starts a new comparison.
- **Services** are followed by UUID, so a rename keeps its history. A service that was deleted and created again with the same name and tenant keeps it too.
- **Different service selections** change the overall score. When they differ, the report also shows the score for the services in both runs.
- **Days open** counts from the first report in which the finding was open without a pass in between.
- **Limits:** the tool knows only what the saved reports contain. A finding can be older than the first report that shows it.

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
| Administrator names, syslog, NTP and backup servers, Service Engines (Platform Security) | `user-01`, `host-03.example` |
| Approvers in a risk policy | `person-02` |
| Reasons in a risk policy | `[redacted]` |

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

Selecting frameworks decides what the compliance results cover. It does not change the security score:
- **Checks:** every security check of the report type runs. A finding that no selected framework covers is listed with "None of the selected frameworks". The checks that only measure a CNSA or FIPS requirement run when such a framework is selected.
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
| PCI-DSS 4.0.1 | `pci` | 4.2.1 strong crypto, 6.4.2 WAF, 6.3.2 inventory, 10.2 / 10.5.1 logging, 12.3.3 cipher review |
| NIST SP 800-207 | `800-207` | Seven zero trust tenets, quoted from Section 2.1 |
| DoD ZT RA 2.0 | `dod-zt` | Pillars and Capability Execution Roadmap capabilities |
| NIST SP 800-53 | `800-53` | SC-5, SC-8, SC-12, SC-13, SC-17, SC-23, SI-4, SI-10, AU-2, AU-11, AU-12, CM-7, CM-8, AC-3, IA-2 |

### Mapping levels

Every check has a level for each framework it maps to:

| Level | Meaning | Counts in the alignment |
|---|---|---|
| Mandated | The framework's text asks for it | Yes |
| Supporting | It helps meet a requirement that does not name it | Yes |
| Recommended | Good practice the framework does not ask for | No, listed in its own table |

For example, PCI-DSS 6.4.2 mandates detecting and preventing web attacks on public applications (WAF-01, WAF-02). It does not ask for bot management, rate limiting or a higher paranoia level, so BOT-01, DOS-01 and WAF-05 are recommendations under PCI-DSS. HIPAA and GDPR set outcomes and name no product, so none of their mappings is mandated. A certificate that is close to expiry is a recommendation; an expired one is a gap.

The levels are this tool's reading of each framework. **Have them confirmed by a qualified assessor before you rely on them.** To change them, edit `MAPPING_LEVELS` and `LEVEL_DEFAULT` in the script. Alignment percentages from before 1.2.0-rc.2 counted recommendations too, so they are not comparable; the history section says so.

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

These are the checks of the web and application reports. Platform Security has its own (see [Platform Security](#platform-security)).

| ID | Check | Default severity | Category |
|---|---|---|---|
| CRY-01 | Deprecated TLS/SSL enabled (SSLv3/TLS 1.0 Critical, TLS 1.1 High) | Critical | Crypto |
| CRY-02 | TLS 1.3 not enabled | Medium | Crypto |
| CRY-03 | Insecure ciphers or risky cipher aliases | Critical | Crypto |
| CRY-04 | Weak (3DES, no forward secrecy) or legacy CBC ciphers | High / Medium | Crypto |
| CRY-05 | Non-FIPS-approved ciphers | Medium | Crypto |
| CRY-06 | No CNSA 1.0 suite and P-384/RSA-3072 certificate | Low | Crypto |
| CRY-07 | TLS 1.3 0-RTT early data enabled | Low | Crypto |
| CRY-08 | Clients still connect with TLS 1.1 or older | High | Crypto |
| PQC-01 | No ML-KEM key exchange configured (Medium if EC Named Curve is `auto`) | High | PQC |
| PQC-02 | ML-KEM below CNSA 2.0 level (no ML-KEM-1024) | Medium | PQC |
| PQC-03 | No usable ML-DSA-87 certificate (CNSA 2.0 only) | Low | PQC |
| PQC-04 | Fewer than half of requests use post-quantum key exchange | Info | PQC |
| CRT-01 | Certificate expired or within the critical / warning window | Critical / High / Medium | Certificate |
| CRT-02 | Weak key (RSA under 2048, EC under 256) | Critical | Certificate |
| CRT-03 | SHA-1 or MD5 signature | High | Certificate |
| CRT-04 | Self-signed certificate on VS | Medium | Certificate |
| CRT-05 | Key below CNSA 1.0 strength | Low | Certificate |
| WAF-01 | No WAF on HTTP VS | Critical | WAF |
| WAF-02 | WAF logs attacks but does not block them (detection or evaluation mode) | High | WAF |
| WAF-03 | Critical CRS groups disabled or coverage under 90% | High / Medium | WAF |
| WAF-04 | CRS older than 12 months | Medium | WAF |
| WAF-05 | Paranoia level LOW | Low | WAF |
| WAF-06 | No positive security model or learning | Low | WAF |
| BOT-01 | No bot policy or fewer than 2 detectors | Medium | Bot / DDoS |
| DOS-01 | No rate limiting (network allow and deny rules alone do not count) | Medium | Bot / DDoS |
| TRN-01 | Plaintext HTTP listener without HTTPS redirect | High | Transport |
| TRN-02 | HSTS disabled, or max-age under 365 days (Low) | Medium | Transport |
| TRN-03 | Secure / HttpOnly cookie flags off | Low | Transport |
| LOG-01 | Non-significant logs off, so only errors are logged | Medium | Logging |
| LOG-02 | No external log streaming (retention cannot be verified) | Medium | Logging |
| GDP-01 | Full or all-header logging without sensitive field masking | Medium | Logging |
| API-01 | API endpoints with no authentication signal (Critical if sensitive data) | High | API |
| API-02 | Shadow or Zombie APIs receiving traffic | High | API |
| API-03 | Orphaned APIs | Low | API |
| API-04 | API traffic without an OpenAPI baseline | Low | API |
| AUT-01 | No VS-level authentication | Low | Auth |
| BKD-01 | Service Engine to pool traffic not encrypted, or encrypted without checking the server certificate (Low) | Medium | Backend |
| PLT-01 | Controller FIPS mode disabled | Low (High with `--require-fips`) | Platform |

**About LOG-01:** Avi always records significant logs, which are mostly errors. The check passes when **Non-significant logs** is turned on for the virtual service, so normal traffic is recorded too. A service can pass and still miss requests, so the report adds an unscored warning in two cases:

| Setting (`analytics_policy.full_client_logs`) | Avi default | Warning when |
|---|---|---|
| `throttle` | 10 logs per second on each Service Engine | Not 0, because requests above the limit are not logged |
| `duration` | 30 minutes | Not 0, because logging goes back to errors only when the time is up |

The Service Engine group has a separate throttle, which the tool does not read. If you do not need full logging, mark LOG-01 as not applicable in a [risk policy](#risk-governance).

**About BKD-01:** the check reads every pool a virtual service uses directly, through pool groups and through HTTP policy rules. Pools that only a DataScript selects are not seen.

**WAF guidance:** the WAF project section has five tables besides the coverage:

| Table | What it shows |
|---|---|
| Path to WAF enforcement | The stage of each HTTP service (no WAF, evaluation, detection, enforcement), what the run saw and the next step. It suggests [WAF evaluation](https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/load-balancing-overview/virtual-services/virtual-service-policies/waf-evaluation.html) on Avi 31.2.1 and later, and detection mode before that. |
| Top 10 matched WAF rules | Counted across every service with a WAF, from the log field `waf_log.rule_logs.rule_id`. A request that matches several rules counts once for each. The full list is in `*_waf_rule_matches.csv`. |
| Top 10 client IP addresses and locations | Requests the WAF flagged or rejected, counted across every service with a WAF. If the controller does not limit the answer to WAF events, the table is left out and the data gaps say so. |
| Virtual patches and custom rules | The policy's own rule groups. The API has no label for a virtual patch, so the table goes by CVE numbers and the word "patch" in names. |

Custom rules are named from the WAF policy, or from one log entry when the policy no longer has the rule. A rule that neither names is shown as "Not found in the policy". Client IP addresses can be personal data: use `--sanitize` before sharing a report outside your organization. WAF-05 and WAF-06 do not apply in evaluation mode, because Avi does not allow those settings there.

**WAF warnings:** a policy in enforcement mode can still let attacks through, so the report adds unscored warnings in two cases:

| Setting | Warning when |
|---|---|
| `wafpolicy.failure_mode` | Open, which is Avi's default: a request the WAF cannot process passes uninspected |
| Rule mode, with `allow_mode_delegation` on | Rules in an enforcing policy are set to detection only |

### Report type scope

The report type decides which of these checks run. **Web Security** looks at how traffic to the service is protected in transit: TLS, ciphers, PQC and certificates. **Application Security** looks at how the application itself is protected: WAF depth, APIs, bots and authentication. **Web & Application Security** runs all 38 checks.

| Area | Checks | Web Security | Application Security | Web & Application |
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
- **PQC Readiness Score.** Shown in Web Security and Web & Application Security.
- **Security Posture Score and projects.** The score is based only on the checks in scope, so the same virtual service can score differently in a Web Security report and an Application Security report. Recommended Projects with no checks in scope are left out; for example, *Adopt Post-Quantum Cryptography* does not appear in an Application Security report.
- **Inventory is always complete.** TLS, certificate, WAF and API tables appear in every report type; only findings, scores and compliance results are narrowed.

Choosing a type: Web Security suits a cryptographic or PQC readiness review (CNSA 2.0, FIPS). Application Security suits a WAF and API protection review (OWASP, PCI-DSS 6.4.2). For a customer-facing assessment, run Web & Application Security, or All to add the platform.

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
- **Treat reports like a penetration test report.** They list unauthenticated API paths, expired certificates, disabled WAF rule groups and deprecated TLS for each virtual service. Platform Security reports also name administrators and weak Controller settings.
- **Owner-only permissions.** Output folders are `0700` and files `0600` on Linux and macOS.
- **Protect the risk policy.** It names people, tickets and open weaknesses. Keep it private and out of public repositories.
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

To test risk policies, profiles, history, ML-DSA, logging, the check rules, Platform Security and advisories:

```bash
python3 tests/advisories_test.py
python3 tests/risk_policy_test.py
python3 tests/history_test.py
python3 tests/pqc_test.py
python3 tests/logging_test.py
python3 tests/checks_test.py
python3 tests/platform_test.py
python3 tests/guidance_test.py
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

- Security advisories come from a list that people maintain (`advisories.json`). The tool does not know about newer advisories until the list is updated, and it warns when the list is more than 30 days old.
- `--check-advisories` uses the address behind Broadcom's own advisory page. Broadcom does not document it, so it can change, and the site sometimes refuses scripts. The check then says that it failed.
- The patch level and Broadcom's workarounds are not always visible in the API. Versions that depend on them are marked "Check", not "Affected".
- Percentages of traffic count Avi log entries (one per HTTP request), not TLS handshakes. When only errors are logged, they describe those entries.
- Documentation links follow the major version of the Controller: 32.x opens the 32.1 documentation, 31.x the 31.2, 30.x the 30.2 and 22.x the 22.1. The link text names the release. Where a release has no page on a topic, the link opens the closest section or guide of that release. New releases are added in `DOC_RELEASES` and `DOC_PAGES`.
- Configuration is a point-in-time snapshot. Traffic statistics depend on the controller's log retention for the selected window; a full year usually requires external log streaming.
- Compliance mappings reflect technical controls observable at the load balancer. They support an assessment but are not a certification. Confirm FIPS module validation status against the NIST CMVP listing.
- Child (SNI) virtual services are assessed on their own configuration; settings inherited from the parent are not merged.
- API authentication status derived from logs is a heuristic.
- A risk policy is self-reported. The tool shows what it says and does not verify it.
- Platform Security reads fields that vary by release. It was tested with demo data and the mock controller, not on a live Controller. Compare the first report with the Avi UI.
- WAF failure mode, rule modes, pool PKI profiles and HTTP policy pools were tested with demo data and the mock controller, not on every Avi release. Check them against your controller.

## Repository layout

```text
avi-security-report/
|-- avi_security_report.py        # Report generator
|-- avi_platform_report.py        # Platform Security checks and report (used by the script above)
|-- advisories.json               # Security advisories that affect Avi (update this file, not the code)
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
|   |-- sanitized/                # The same report generated with --sanitize
|   |-- platform-hardening/       # Platform Security compared with the Avi Hardening Guide
|   |-- platform-stig/            # Platform Security compared with the STIG Readiness Guide
|   |-- risk-governance/          # Sample with a risk policy and simulated earlier runs
|   `-- risk-policy.example.yaml  # Sample --risk-policy file for the demo data
`-- tests/
    |-- advisories_test.py        # Advisory list, age warning and the comparison with Broadcom's site
    |-- avi_mock_controller.py    # Offline mock Avi controller (HTTP)
    |-- checks_test.py            # Backend, DoS, HSTS and WAF rules, and results that need evidence
    |-- guidance_test.py          # WAF guidance, mapping levels, WAF scoring limit, advisories, baseline and links
    |-- history_test.py           # Comparison with earlier reports
    |-- logging_test.py           # Non-significant logs, throttle and time limit
    |-- platform_test.py          # Platform Security rules, menus and separate reports
    |-- pqc_test.py               # ML-DSA levels, compatibility warnings and project effort
    |-- risk_policy_test.py       # Risk policies and deployment profiles
    `-- sample_openapi_acme_scm.yaml
```

All names, addresses and data in `examples/` and `docs/images/` are fictional demo data. The report design and cover artwork are original to this project; the repository contains no third-party logos.

## Disclaimer

This project is an independent, community-built tool. It is **not an official VMware or Broadcom product**, and it is not supported, endorsed, certified or warranted by VMware, Broadcom or any of their affiliates. Do not open VMware or Broadcom support cases for issues with this tool; use this repository's issue tracker instead.

VMware, VMware Avi Load Balancer, NSX and related names are trademarks of Broadcom Inc. and/or its subsidiaries. They are used here only to identify the product this tool works with. All other trademarks belong to their respective owners.

The tool and its reports are provided "as is", without warranty of any kind. Findings, scores and compliance mappings support an assessment but are not an audit, a certification or a guarantee of compliance with CNSA, FIPS, PCI-DSS, HIPAA, GDPR, NIST, DoD Zero Trust or any other framework. Review the results with your security and compliance teams, and test against a non-production controller before running in production.
