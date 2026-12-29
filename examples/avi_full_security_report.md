# Web & Application Security Report: Avi Load Balancer

*Generated 2026-12-29 22:07 UTC by avi_security_report.py v1.2.0-rc.2*

| Controller | Version | Tenants | Clouds | Window | FIPS mode | Profile | Frameworks |
|---|---|---|---|---|---|---|---|
| https://avi-demo.lab | 32.1.4 | All Tenants | All Clouds | Last 7 Days | False | Custom | CNSA 1.0, CNSA 2.0, FIPS 140-3, FIPS 140-2, GDPR, HIPAA, PCI-DSS 4.0.1, NIST SP 800-207, DoD ZT RA 2.0, NIST SP 800-53 |

## 1. Executive Summary

- Assessed 6 virtual service(s) across 4 tenant(s) and 3 cloud(s); traffic window: Last 7 Days.
- Overall security posture: Medium (65/100) with 6 critical, 12 high, 28 medium and 28 low findings.
- PQC readiness: 2 of 5 TLS-terminating VS offer ML-KEM key exchange; 2 reach the CNSA 2.0 ML-KEM-1024 level.
- Largest compliance gaps: NIST SP 800-53 (57.4%), DoD ZT RA 2.0 (57.5%), NIST SP 800-207 (61.5%).

**Security posture: 65/100 (Medium)**

**PQC readiness: 45/100 (Low)**

| Critical | High | Medium | Low | Info |
|---|---|---|---|---|
| 6 | 12 | 28 | 28 | 1 |

### Recommended projects

| Project | Checks passing | Services affected | Most severe | Effort | Effort set by | Low-effort fixes |
|---|---|---|---|---|---|---|
| Adopt Post-Quantum Cryptography | 11/20 | 4 | Medium | High | PQC-03 | CRY-02 |
| Retire Legacy TLS and Weak Ciphers | 22/39 | 3 | Critical | Medium | CRY-01, CRY-04, CRY-06, CRY-08 | CRY-05, CRY-07 |
| Harden Certificates | 18/25 | 2 | Critical | Medium | CRT-02, CRT-03, CRT-04, CRT-05 | CRT-01 |
| Enforce Web Application Firewall Protection | 13/20 | 3 | Critical | High | WAF-01 | None |
| Secure API Endpoints | 7/21 | 5 | Critical | High | API-01, AUT-01 | API-03 |
| Strengthen Bot and DDoS Defenses | 4/10 | 4 | Medium | Medium | BOT-01, DOS-01 | None |
| Enforce Secure Transport | 11/20 | 3 | High | Medium | BKD-01 | TRN-01, TRN-02, TRN-03 |
| Improve Logging and Visibility | 7/13 | 3 | Medium | Medium | LOG-02 | GDP-01, LOG-01 |

*Effort is the highest effort among the open checks in a project. Low: a profile or policy setting. Medium: needs testing, tuning or a reissued certificate. High: changes the application, its clients or the PKI. These are planning estimates that do not account for the number of services.*

### Critical findings

| Check | VS | Finding | Evidence |
|---|---|---|---|
| API-01 | payments-api | API endpoints with no authentication signal | 1 endpoint(s): /api/v2/export/transactions |
| CRT-01 | legacy-intranet | Certificate expired or nearing expiration | legacy-intranet-rsa1024: -6 days (2026-12-24) |
| CRT-02 | legacy-intranet | Weak certificate key | legacy-intranet-rsa1024: RSA 1024 |
| CRY-01 | legacy-intranet | Outdated TLS or SSL versions enabled | Enabled: TLSv1.0, TLSv1.1, TLSv1.2 (profile Legacy-Compat) |
| WAF-01 | k3s-ingress-gw | No WAF policy on HTTP virtual service | WAF policy: none |
| WAF-01 | legacy-intranet | No WAF policy on HTTP virtual service | WAF policy: none |

### Compliance gaps

| Framework | Status | Alignment | Gaps |
|---|---|---|---|
| CNSA 1.0 | Partial | 70.0% | 5 |
| CNSA 2.0 | Partial | 64.9% | 6 |
| FIPS 140-3 | Partial | 64.4% | 8 |
| FIPS 140-2 | Partial | 62.5% | 7 |
| GDPR | Partial | 72.7% | 11 |
| HIPAA | Partial | 63.4% | 14 |
| PCI-DSS 4.0.1 | Partial | 67.9% | 17 |
| NIST SP 800-207 | Partial | 61.5% | 20 |
| DoD ZT RA 2.0 | Gap | 57.5% | 27 |
| NIST SP 800-53 | Gap | 57.4% | 24 |

### Software Versions and Security Advisories

| Component | Version | Status | Advisory | What to do |
|---|---|---|---|---|
| Controller | 32.1.4 | Check | CVE-2026-98432 (a Linux kernel flaw in the Controller and the Service Engines, reachable on their management interfaces) is fixed in 32.1.4-2p1. https://knowledge.broadcom.com/external/article/461453 | Confirm the installed patch, or that Broadcom's workaround is in place. The API does not show either one. |
| 1 Service Engine(s): avi-se-3 | 32.1.3 | Affected | VMSA-2026-0011 (Medium): up to eight vulnerabilities, rated Moderate or Low for Avi; most need an administrator account (CVE-2026-123919 to CVE-2026-123926). https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39626 | Upgrade to 32.1.4 or later. |
| 1 Service Engine(s): avi-se-3 | 32.1.3 | Check | CVE-2026-98432 (a Linux kernel flaw in the Controller and the Service Engines, reachable on their management interfaces) is fixed in 32.1.4-2p1. https://knowledge.broadcom.com/external/article/461453 | Confirm the installed patch, or that Broadcom's workaround is in place. The API does not show either one. |
| 2 Service Engine(s): avi-se-1, avi-se-2 | 32.1.4 | Check | CVE-2026-98432 (a Linux kernel flaw in the Controller and the Service Engines, reachable on their management interfaces) is fixed in 32.1.4-2p1. https://knowledge.broadcom.com/external/article/461453 | Confirm the installed patch, or that Broadcom's workaround is in place. The API does not show either one. |

*Compared with the list of Broadcom advisories last updated 2026-12-29. Check for newer ones. This table does not change a score.*

## 2. Cryptographic Posture

### TLS version inventory

| TLS version | VS count | Virtual services |
|---|---|---|
| TLSv1.0 | 1 | legacy-intranet |
| TLSv1.1 | 1 | legacy-intranet |
| TLSv1.2 | 4 | legacy-intranet, acme-scm-web, k3s-ingress-gw, patient-portal |
| TLSv1.3 | 4 | acme-scm-web, k3s-ingress-gw, payments-api, patient-portal |

### Cipher suite analysis

| VS | Profile | Strong | Legacy | Weak | Insecure | Non-FIPS | Requests over TLS 1.3 % |
|---|---|---|---|---|---|---|---|
| legacy-intranet | Legacy-Compat | 1 | 1 | 3 | 0 | 3 | 0.0 |
| acme-scm-web | PQC-Hybrid-Standard | 6 | 0 | 0 | 0 | 0 | 88.8 |
| k3s-ingress-gw | System-Standard | 9 | 2 | 0 | 0 | 3 | 97.0 |
| payments-api | CNSA2-Strict | 1 | 0 | 0 | 0 | 0 | 100.0 |
| patient-portal | System-Standard | 9 | 2 | 0 | 0 | 3 | 42.3 |

### PQC readiness

| VS | Readiness | ML-KEM groups | ML-DSA cert | Requests over PQC connections % | Notes |
|---|---|---|---|---|---|
| legacy-intranet | Not Ready (no TLS 1.3) | none | none | n/a | EC Named Curve is 'auto': ML-KEM groups are not explicitly pinned; confirm the effective group list on the Service Engine. |
| acme-scm-web | PQC Key Exchange at CNSA 2.0 level (ML-KEM-1024) | X25519MLKEM768, SecP384r1MLKEM1024 | none | 67.7 |  |
| k3s-ingress-gw | PQC-Capable (TLS 1.3, no ML-KEM configured) | none | none | n/a | EC Named Curve is 'auto': ML-KEM groups are not explicitly pinned; confirm the effective group list on the Service Engine. |
| payments-api | CNSA 2.0 Aligned (ML-KEM-1024 + ML-DSA-87) | mlkem1024, SecP384r1MLKEM1024 | 87 | 100.0 |  |
| patient-portal | PQC-Capable (TLS 1.3, no ML-KEM configured) | none | none | 0.0 | EC Named Curve is 'auto': ML-KEM groups are not explicitly pinned; confirm the effective group list on the Service Engine. |

### PQC client compatibility

| VS | Warning | Evidence | What to do |
|---|---|---|---|
| payments-api | Many clients cannot trust an ML-DSA certificate | ML-DSA certificate attached: ML-DSA-87 | Client support as of December 2026: macOS and Safari cannot trust ML-DSA certificates, Windows 11 needs current updates and your own root, and public CAs do not issue them. Until your clients support ML-DSA, keep an ECDSA or RSA certificate attached and protect traffic with hybrid key exchange (X25519MLKEM768). Hybrid key exchange protects confidentiality; it does not replace the certificate. |

ML-DSA certificate support by client, as of December 2026:

| Client | ML-DSA certificates | Detail |
|---|---|---|
| macOS, Safari | No | Keychain cannot install an ML-DSA root, so Safari cannot trust the certificate. |
| iOS, iPadOS | Unconfirmed | An ML-DSA root can be installed. Use in TLS is not confirmed; test it. |
| Windows 11 24H2 and later | Opt-in | Works in TLS 1.3 through Schannel with the July 2026 updates. The root has to be deployed by your organization. |
| Windows Server 2025 | Unconfirmed | Microsoft sources disagree on support. Test before relying on it. |
| Android | No | An ML-DSA root cannot be installed. |
| Firefox | Private PKI | Supported for organizations that run their own PKI, since November 2026. |
| Chrome, Edge | No | Chrome does not plan ML-DSA X.509 roots. It is moving to Merkle Tree Certificates in 2027. |
| Public certificate authorities | No | None issue ML-DSA certificates for websites. Let's Encrypt targets Merkle Tree Certificates for early February 2027. |

### FIPS compliance status

Controller FIPS mode: **False**. Checks evaluate approved-algorithm use (SP 800-52r2 / SP 800-131A) and controller FIPS mode. Module validation status must be confirmed against the NIST CMVP listing.

| VS | Non-FIPS ciphers |
|---|---|
| legacy-intranet | AES128-SHA, AES256-SHA, DES-CBC3-SHA |
| acme-scm-web | none |
| k3s-ingress-gw | ECDHE-ECDSA-CHACHA20-POLY1305, ECDHE-RSA-CHACHA20-POLY1305, TLS\_CHACHA20\_POLY1305\_SHA256 |
| payments-api | none |
| patient-portal | ECDHE-ECDSA-CHACHA20-POLY1305, ECDHE-RSA-CHACHA20-POLY1305, TLS\_CHACHA20\_POLY1305\_SHA256 |

### Certificates

| Certificate | Key | Signature | Expires | Days | Status | Used by |
|---|---|---|---|---|---|---|
| legacy-intranet-rsa1024 | RSA 1024 | sha1WithRSAEncryption | 2026-12-24 | -6 | expired | legacy-intranet |
| patient-portal-rsa2048 | RSA 2048 | sha256WithRSAEncryption | 2027-01-10 | 11 | warning | patient-portal |
| k3s-wildcard-rsa3072 | RSA 3072 | sha384WithRSAEncryption | 2027-02-12 | 44 | ok | k3s-ingress-gw |
| scm-web-ec384 | EC 384 | ecdsa-with-SHA384 | 2027-07-28 | 210 | ok | acme-scm-web |
| payments-mldsa87 | ML-DSA 87 | ML-DSA-87 | 2027-10-25 | 299 | ok | payments-api |
| payments-ec384-fallback | EC 384 | ecdsa-with-SHA384 | 2027-10-25 | 299 | ok | payments-api |

## 3. Application Security

### Path to WAF enforcement

| Virtual service | Stage | What this run saw | Next step |
|---|---|---|---|
| k3s-ingress-gw | No WAF | Requests reach the application without inspection. 3 API endpoint(s) seen, 3 without an authentication signal | Start WAF evaluation: it inspects a sample of the traffic, never blocks a request, and its report shows the attacks on this application and the capacity a WAF needs. |
| legacy-intranet | No WAF | Requests reach the application without inspection | Start WAF evaluation: it inspects a sample of the traffic, never blocks a request, and its report shows the attacks on this application and the capacity a WAF needs. |
| patient-portal | Detection | 23,402 request(s) flagged and let through, 0 blocked. Rule matches by type: Malformed or unusual request 15,200, Cross-site scripting 4,120, Remote command execution 2,204 | Review the matched rules below with the application owner, starting with 920170, which legitimate clients often match. Add exceptions where needed, then enforce. |
| acme-scm-web | Enforcement | 9,120 request(s) flagged and let through, 4,209 blocked. Rule matches by type: Malformed or unusual request 7,310, SQL injection 2,280, Virtual patch 1,604 | Move the 2 rule(s) still in detection to enforcement once tuned. |
| payments-api | Enforcement | 0 request(s) flagged and let through, 3,211 blocked. Rule matches by type: SQL injection 2,305, Java attack 611, Vulnerability scanner 295 | Keep the rule set current and review new exceptions. |

### Top 10 matched WAF rules, all applications

| Rule | Attack type | Name or group | Matches | Virtual services | Rule setting |
|---|---|---|---|---|---|
| 920170 | Malformed or unusual request | CRS\_920\_Protocol\_Enforcement | 22,510 | acme-scm-web, patient-portal | Logs only on patient-portal |
| 941100 | Cross-site scripting | CRS\_941\_Application\_Attack\_XSS | 4,120 | patient-portal | Logs only |
| 942100 | SQL injection | CRS\_942\_Application\_Attack\_SQLI | 3,682 | acme-scm-web, payments-api | Set to block |
| 932130 | Remote command execution | CRS\_932\_Application\_Attack\_RCE | 2,204 | patient-portal | Logs only |
| 4000001 | Virtual patch | Block Log4Shell lookups (CVE-2021-44228) | 1,604 | acme-scm-web | Set to block |
| 932100 | Remote command execution | CRS\_932\_Application\_Attack\_RCE | 1,490 | acme-scm-web | Logs only |
| 930100 | Local file inclusion | CRS\_930\_Application\_Attack\_LFI | 1,311 | patient-portal | Logs only |
| 942110 | SQL injection | CRS\_942\_Application\_Attack\_SQLI | 903 | payments-api | Set to block |
| 913100 | Vulnerability scanner | CRS\_913\_Scanner\_Detection | 862 | patient-portal, payments-api | Logs only on patient-portal |
| 944150 | Java attack | CRS\_944\_Application\_Attack\_Java | 611 | payments-api | Set to block |

*A request that matches several rules counts once for each. The rule setting is what the policy says now; the coverage table counts the requests that were really rejected. A match is not proof of an attack: rules for unusual requests (911 and 920) often match legitimate clients. "Not found in the policy" means that neither the policy nor the logs name the rule.*

### Top 10 client IP addresses in WAF events, all applications

| Client IP | Requests | Blocked | Let through | Virtual services |
|---|---|---|---|---|
| 203.0.113.77 | 16,528 | 4,504 | 12,024 | acme-scm-web, patient-portal, payments-api |
| 10.10.4.18 | 9,039 | 0 | 9,039 | acme-scm-web, patient-portal |
| 198.51.100.23 | 6,232 | 1,022 | 5,210 | acme-scm-web |
| 198.51.100.60 | 4,105 | 0 | 4,105 | patient-portal |
| 192.0.2.15 | 2,144 | 0 | 2,144 | patient-portal |
| 192.0.2.140 | 1,894 | 1,894 | 0 | acme-scm-web, payments-api |

*Requests that matched a WAF rule, counted once each. An address can belong to a proxy, a CDN or a shared connection, and an internal one can be a scanner or a test. Check before blocking it.*

### Top 10 client locations in WAF events, all applications

| Location | Requests | Blocked | Let through | Virtual services |
|---|---|---|---|---|
| NL | 16,528 | 4,504 | 12,024 | acme-scm-web, patient-portal, payments-api |
| Internal | 9,039 | 0 | 9,039 | acme-scm-web, patient-portal |
| US | 8,376 | 1,022 | 7,354 | acme-scm-web, patient-portal |
| DE | 4,105 | 0 | 4,105 | patient-portal |
| BR | 1,894 | 1,894 | 0 | acme-scm-web, payments-api |

*Locations as Avi recorded them for the client address. Internal means a private address.*

### Virtual patches and custom rules

| Virtual service | Rule group | Type | Vulnerabilities | Rules on | Matches | Rule setting |
|---|---|---|---|---|---|---|
| acme-scm-web | scm-virtual-patches | Virtual patch | CVE-2021-44228 | 2/2 | 1,604 | Set to block |

*A virtual patch blocks attempts to exploit a known vulnerability while the application waits for its own fix. Avi 32.1.3 and later can add signatures by CVE on the Virtual Patching tab of the WAF policy; they block only when the policy is in enforcement mode. The API does not mark a group as a virtual patch, so this table goes by CVE numbers and the word "patch" in names.*

### WAF signature coverage

| VS | Policy | Mode | Paranoia | CRS | Coverage | Disabled groups | PSM/Learning | Events (pass/flag/reject) |
|---|---|---|---|---|---|---|---|---|
| gslb-dns | n/a |  |  |  |  |  |  |  |
| legacy-intranet | none |  |  |  |  |  |  |  |
| acme-scm-web | scm-waf-policy | ENFORCEMENT | MEDIUM | CRS-2026-2 | 98.7% |  | True/True | 901221/9120/4209 |
| k3s-ingress-gw | none |  |  |  |  |  |  |  |
| payments-api | payments-waf-policy | ENFORCEMENT | HIGH | CRS-2026-2 | 100.0% |  | True/True | 399120/0/3211 |
| patient-portal | portal-waf-policy | DETECTION\_ONLY | LOW | CRS-2023-1 | 78.5% | CRS\_942\_Application\_Attack\_SQLI | False/False | 498000/23402/0 |

### WAF warnings (not scored)

| VS | Warning | Evidence | What to do |
|---|---|---|---|
| acme-scm-web | Rules only log in an enforcing policy | scm-waf-policy: 2 rule(s) in detection mode: 932100, 932110 | Requests that match these rules are logged but not blocked. Set them back to enforcement once they are tuned. |
| acme-scm-web | WAF fails open | scm-waf-policy: failure mode is Open, which is Avi's default | If the WAF cannot process a request, the request passes uninspected. Set the failure mode to Closed where blocking matters more than availability. |
| patient-portal | WAF fails open | portal-waf-policy: failure mode is Open, which is Avi's default | If the WAF cannot process a request, the request passes uninspected. Set the failure mode to Closed where blocking matters more than availability. |

### API discovery results

| VS | Source | Active | Shadow | Zombie | Orphan | Unclassified | No-auth |
|---|---|---|---|---|---|---|---|
| legacy-intranet | none | 0 | 0 | 0 | 0 | 0 | 0 |
| acme-scm-web | Application logs (derived) | 0 | 0 | 1 | 0 | 5 | 2 |
| k3s-ingress-gw | Application logs (derived) | 0 | 0 | 0 | 0 | 3 | 3 |
| payments-api | Avi WAAP API discovery (native) | 3 | 1 | 1 | 1 | 0 | 1 |
| patient-portal | Application logs (derived) | 0 | 0 | 0 | 0 | 2 | 1 |

### Endpoint security flags

| VS | Path | Method | Class | Hits | Auth | Sensitive |
|---|---|---|---|---|---|---|
| acme-scm-web | /api/v2/orders |  | Discovered (no spec baseline) | 211000 | app-level (401/403 observed) |  |
| acme-scm-web | /api/v2/inventory |  | Discovered (no spec baseline) | 98000 | app-level (401/403 observed) |  |
| acme-scm-web | /api/v2/orders/{id} |  | Discovered (no spec baseline) | 15400 | app-level (401/403 observed) |  |
| acme-scm-web | /api/v1/orders |  | Zombie (suspected) | 3100 | app-level (401/403 observed) |  |
| acme-scm-web | /api/v2/inventory/export |  | Discovered (no spec baseline) | 1450 | none detected |  |
| acme-scm-web | /api/internal/debug |  | Discovered (no spec baseline) | 37 | none detected |  |
| k3s-ingress-gw | /apis/healthz |  | Discovered (no spec baseline) | 30000 | none detected |  |
| k3s-ingress-gw | /api/v1/metrics |  | Discovered (no spec baseline) | 4000 | none detected |  |
| k3s-ingress-gw | /api/v1/config |  | Discovered (no spec baseline) | 120 | none detected |  |
| payments-api | /api/v1/payments | POST | Zombie | 1302 | authenticated |  |
| payments-api | /api/v2/export/transactions | GET | Shadow | 88 | none detected | PAN,EMAIL |
| payments-api | /api/v2/accounts/{id}/limits | PUT | Orphan | 0 | authenticated |  |
| patient-portal | /api/appointments |  | Discovered (no spec baseline) | 30500 | app-level (401/403 observed) |  |
| patient-portal | /api/patients/{id} |  | Discovered (no spec baseline) | 17000 | none detected |  |

### Bot and DDoS protections

| VS | Bot policy | Detectors | Rate limiters | NSP | DoS events |
|---|---|---|---|---|---|
| gslb-dns | none | 0 | none | none | n/a |
| legacy-intranet | none | 0 | none | none | 0.0 |
| acme-scm-web | scm-bot-policy | 3 | app-profile:client\_ip\_connections\_rate\_limit, app-profile:client\_ip\_requests\_rate\_limit | none | 0.0 |
| k3s-ingress-gw | none | 0 | app-profile:client\_ip\_connections\_rate\_limit, app-profile:client\_ip\_requests\_rate\_limit | none | 0.0 |
| payments-api | payments-bot-policy | 1 | app-profile:client\_ip\_connections\_rate\_limit, app-profile:client\_ip\_requests\_rate\_limit, httppolicy:payments-rate-limit/rl-api | payments-nsp | 1.0 |
| patient-portal | none | 0 | none | none | 3.0 |

### Logging warnings (not scored)

| VS | Warning | Evidence | What to do |
|---|---|---|---|
| acme-scm-web | Logging is temporary | Non-significant logs: on, no throttle, limited to 30 minutes | Avi goes back to logging only errors when the time is up, and LOG-01 will then fail. Set the duration to 0 to keep non-significant logs on. |
| patient-portal | Logging is throttled | Non-significant logs: on, throttled to 10 per second on each Service Engine, no time limit | Requests above the limit are not logged. Set the throttle to 0 if every request must be recorded. The Service Engine group has its own throttle, which this tool does not read. |

## 4. Compliance Mapping

*Mandated: the framework's text asks for it. Supporting: it helps meet a requirement that does not name it. Recommended: good practice the framework does not ask for; listed separately and not counted in the alignment. The levels are this tool's reading of each framework. Confirm them with your assessor.*

### CNSA 1.0: Partial (70.0% aligned, 21 pass / 9 fail)

| Check | Control | Level | Severity | Gap | Affected VS |
|---|---|---|---|---|---|
| CRY-01 | TLS 1.2+ | Mandated | Critical | Outdated TLS or SSL versions enabled | legacy-intranet |
| CRY-04 | TLS 1.2+ | Mandated | High | Weak or legacy cipher suites enabled (3DES, CBC, no forward secrecy) | k3s-ingress-gw, legacy-intranet, patient-portal |
| CRY-08 | TLS 1.2+ | Mandated | High | Clients still connect with TLS 1.1 or older | legacy-intranet |
| CRY-06 | AES-256, SHA-384, ECDH/ECDSA P-384, RSA 3072 | Mandated | Low | No CNSA 1.0 suite (AES-256-GCM/SHA-384 with P-384 or RSA-3072) | legacy-intranet, patient-portal |
| CRT-05 | RSA 3072+ or ECDSA P-384 | Mandated | Low | Certificate key below CNSA 1.0 strength (RSA &lt; 3072 / EC &lt; P-384) | legacy-intranet, patient-portal |

### CNSA 2.0: Partial (64.9% aligned, 24 pass / 13 fail)
*CNSA 2.0 targets ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384/512 over TLS 1.3.*

| Check | Control | Level | Severity | Gap | Affected VS |
|---|---|---|---|---|---|
| CRY-01 | TLS 1.3 | Mandated | Critical | Outdated TLS or SSL versions enabled | legacy-intranet |
| CRY-04 | TLS 1.3 | Mandated | High | Weak or legacy cipher suites enabled (3DES, CBC, no forward secrecy) | k3s-ingress-gw, legacy-intranet, patient-portal |
| CRY-08 | TLS 1.3 | Mandated | High | Clients still connect with TLS 1.1 or older | legacy-intranet |
| CRY-02 | TLS 1.3 required | Mandated | Medium | TLS 1.3 not enabled | legacy-intranet |
| PQC-01 | ML-KEM-1024 key establishment | Mandated | Medium | No post-quantum (ML-KEM) key exchange configured | k3s-ingress-gw, legacy-intranet, patient-portal |
| PQC-03 | ML-DSA-87 signatures | Mandated | Low | No usable ML-DSA-87 (CNSA 2.0) certificate | acme-scm-web, k3s-ingress-gw, legacy-intranet, patient-portal |

**Recommended, not required by this framework** (not counted in the alignment)

| Check | Related control | Severity | Recommendation | Affected VS |
|---|---|---|---|---|
| PQC-04 | Transition monitoring | Info | Fewer than half of requests use post-quantum key exchange | patient-portal |

### FIPS 140-3: Partial (64.4% aligned, 29 pass / 16 fail)
*Checks evaluate approved-algorithm use (SP 800-52r2 / SP 800-131A) and controller FIPS mode. Module validation status must be confirmed against the NIST CMVP listing.*

| Check | Control | Level | Severity | Gap | Affected VS |
|---|---|---|---|---|---|
| CRY-01 | SP 800-52r2 3.1 | Mandated | Critical | Outdated TLS or SSL versions enabled | legacy-intranet |
| CRT-02 | SP 800-131A (RSA &gt;= 2048, ECC &gt;= P-256) | Mandated | Critical | Weak certificate key | legacy-intranet |
| CRY-08 | SP 800-52r2 3.1 | Mandated | High | Clients still connect with TLS 1.1 or older | legacy-intranet |
| CRT-03 | SP 800-131A (SHA-1 signatures disallowed) | Mandated | High | Weak certificate signature hash (SHA-1/MD5) | legacy-intranet |
| CRY-02 | SP 800-52r2 3.1 (TLS 1.3 support) | Mandated | Medium | TLS 1.3 not enabled | legacy-intranet |
| CRY-05 | Approved algorithms (SP 800-140C, SP 800-131A) | Mandated | Medium | Non-FIPS-approved cipher suites enabled | k3s-ingress-gw, legacy-intranet, patient-portal |
| PLT-01 | FIPS-validated module operation | Mandated | Low | Controller FIPS mode disabled | acme-scm-web, k3s-ingress-gw, legacy-intranet, patient-portal, payments-api |
| CRY-04 | SP 800-52r2 3.1 | Supporting | High | Weak or legacy cipher suites enabled (3DES, CBC, no forward secrecy) | k3s-ingress-gw, legacy-intranet, patient-portal |

### FIPS 140-2: Partial (62.5% aligned, 25 pass / 15 fail)
*FIPS 140-2 validations moved to the CMVP Historical list on 21 Sep 2026; new procurements need FIPS 140-3 modules. Algorithm checks are shared with 140-3.*

| Check | Control | Level | Severity | Gap | Affected VS |
|---|---|---|---|---|---|
| CRY-01 | SP 800-52r2 3.1 | Mandated | Critical | Outdated TLS or SSL versions enabled | legacy-intranet |
| CRT-02 | SP 800-131A | Mandated | Critical | Weak certificate key | legacy-intranet |
| CRY-08 | SP 800-52r2 3.1 | Mandated | High | Clients still connect with TLS 1.1 or older | legacy-intranet |
| CRY-02 | SP 800-52r2 3.1 | Mandated | Medium | TLS 1.3 not enabled | legacy-intranet |
| CRY-05 | Annex A approved algorithms | Mandated | Medium | Non-FIPS-approved cipher suites enabled | k3s-ingress-gw, legacy-intranet, patient-portal |
| PLT-01 | FIPS-validated module operation | Mandated | Low | Controller FIPS mode disabled | acme-scm-web, k3s-ingress-gw, legacy-intranet, patient-portal, payments-api |
| CRY-04 | SP 800-52r2 3.1 | Supporting | High | Weak or legacy cipher suites enabled (3DES, CBC, no forward secrecy) | k3s-ingress-gw, legacy-intranet, patient-portal |

### GDPR: Partial (72.7% aligned, 40 pass / 15 fail)

| Check | Control | Level | Severity | Gap | Affected VS |
|---|---|---|---|---|---|
| CRY-01 | Art. 32(1)(a) | Supporting | Critical | Outdated TLS or SSL versions enabled | legacy-intranet |
| CRT-01 | Art. 32(1)(a) | Supporting | Critical | Certificate expired or nearing expiration | legacy-intranet |
| CRT-02 | Art. 32(1)(a) | Supporting | Critical | Weak certificate key | legacy-intranet |
| WAF-01 | Art. 32(1)(b) | Supporting | Critical | No WAF policy on HTTP virtual service | k3s-ingress-gw, legacy-intranet |
| CRY-04 | Art. 32(1)(a) | Supporting | High | Weak or legacy cipher suites enabled (3DES, CBC, no forward secrecy) | k3s-ingress-gw, legacy-intranet, patient-portal |
| CRY-08 | Art. 32(1)(a) | Supporting | High | Clients still connect with TLS 1.1 or older | legacy-intranet |
| CRT-03 | Art. 32(1)(a) | Supporting | High | Weak certificate signature hash (SHA-1/MD5) | legacy-intranet |
| TRN-01 | Art. 32(1)(a) | Supporting | High | Plaintext HTTP listener without HTTPS redirect | legacy-intranet, patient-portal |
| WAF-02 | Art. 32(1)(b) | Supporting | High | WAF logs attacks but does not block them | patient-portal |
| CRT-04 | Art. 32(1)(a) | Supporting | Medium | Self-signed certificate on virtual service | legacy-intranet |
| GDP-01 | Art. 5(1)(c) data minimisation, Art. 25 | Supporting | Medium | Logs may capture personal data without field masking | patient-portal |

**Recommended, not required by this framework** (not counted in the alignment)

| Check | Related control | Severity | Recommendation | Affected VS |
|---|---|---|---|---|
| API-01 | Art. 25, Art. 32 | High | API endpoints with no authentication signal | acme-scm-web, k3s-ingress-gw, patient-portal, payments-api |
| API-02 | Art. 25, Art. 32 | High | Shadow or Zombie APIs receiving traffic | acme-scm-web, payments-api |
| WAF-03 | Art. 32(1)(b) | High | Critical CRS rule groups disabled or low coverage | patient-portal |
| TRN-02 | Art. 32(1)(a) | Medium | HSTS not enabled or shorter than 365 days | legacy-intranet, patient-portal |
| LOG-01 | Art. 30 / Art. 32(1)(d) | Medium | Only errors are logged (non-significant logs are off) | k3s-ingress-gw, legacy-intranet |
| LOG-02 | Art. 30 / Art. 32(1)(d) | Medium | No external log streaming (retention cannot be verified) | k3s-ingress-gw, legacy-intranet, patient-portal |
| CRT-01 | Art. 32(1)(a) | Medium | Certificate expired or nearing expiration | patient-portal |
| WAF-04 | Art. 32(1)(b) | Medium | WAF rule set (CRS) older than 12 months | patient-portal |
| TRN-03 | Art. 32 | Low | Secure/HttpOnly cookie flags not enforced | legacy-intranet, patient-portal |

### HIPAA: Partial (63.4% aligned, 45 pass / 26 fail)

| Check | Control | Level | Severity | Gap | Affected VS |
|---|---|---|---|---|---|
| CRY-01 | 164.312(e)(1) | Supporting | Critical | Outdated TLS or SSL versions enabled | legacy-intranet |
| CRT-01 | 164.312(e)(1) | Supporting | Critical | Certificate expired or nearing expiration | legacy-intranet |
| CRT-02 | 164.312(e)(1) | Supporting | Critical | Weak certificate key | legacy-intranet |
| API-01 | 164.312(d) entity authentication | Supporting | Critical | API endpoints with no authentication signal | acme-scm-web, k3s-ingress-gw, patient-portal, payments-api |
| CRY-04 | 164.312(e)(1) | Supporting | High | Weak or legacy cipher suites enabled (3DES, CBC, no forward secrecy) | k3s-ingress-gw, legacy-intranet, patient-portal |
| CRY-08 | 164.312(e)(1) | Supporting | High | Clients still connect with TLS 1.1 or older | legacy-intranet |
| CRT-03 | 164.312(e)(1) | Supporting | High | Weak certificate signature hash (SHA-1/MD5) | legacy-intranet |
| TRN-01 | 164.312(e)(1) | Supporting | High | Plaintext HTTP listener without HTTPS redirect | legacy-intranet, patient-portal |
| CRY-05 | 164.312(e)(2)(ii) | Supporting | Medium | Non-FIPS-approved cipher suites enabled | k3s-ingress-gw, legacy-intranet, patient-portal |
| CRT-04 | 164.312(e)(1) | Supporting | Medium | Self-signed certificate on virtual service | legacy-intranet |
| LOG-01 | 164.312(b) audit controls | Supporting | Medium | Only errors are logged (non-significant logs are off) | k3s-ingress-gw, legacy-intranet |
| LOG-02 | 164.312(b) audit controls | Supporting | Medium | No external log streaming (retention cannot be verified) | k3s-ingress-gw, legacy-intranet, patient-portal |
| BKD-01 | 164.312(e)(1) (PHI in transit) | Supporting | Medium | Backend traffic is not encrypted, or the server is not verified | legacy-intranet, patient-portal |
| GDP-01 | 164.502(b) minimum necessary | Supporting | Medium | Logs may capture personal data without field masking | patient-portal |

**Recommended, not required by this framework** (not counted in the alignment)

| Check | Related control | Severity | Recommendation | Affected VS |
|---|---|---|---|---|
| WAF-01 | 164.308(a)(1)(ii)(B) | Critical | No WAF policy on HTTP virtual service | k3s-ingress-gw, legacy-intranet |
| API-02 | 164.312(d) entity authentication | High | Shadow or Zombie APIs receiving traffic | acme-scm-web, payments-api |
| WAF-02 | 164.308(a)(1)(ii)(B) | High | WAF logs attacks but does not block them | patient-portal |
| WAF-03 | 164.308(a)(1)(ii)(B) | High | Critical CRS rule groups disabled or low coverage | patient-portal |
| DOS-01 | 164.308(a)(7) (availability) | Medium | No rate limiting or DoS controls | legacy-intranet, patient-portal |
| TRN-02 | 164.312(e)(1) | Medium | HSTS not enabled or shorter than 365 days | legacy-intranet, patient-portal |
| CRT-01 | 164.312(e)(1) | Medium | Certificate expired or nearing expiration | patient-portal |
| WAF-04 | 164.308(a)(1)(ii)(B) | Medium | WAF rule set (CRS) older than 12 months | patient-portal |
| AUT-01 | 164.312(d) | Low | No authentication at the virtual service | acme-scm-web, k3s-ingress-gw, legacy-intranet, patient-portal |

### PCI-DSS 4.0.1: Partial (67.9% aligned, 57 pass / 27 fail)
*PCI-DSS v4.0.1 future-dated requirements (6.4.2, 12.3.3, 4.2.1.1) are mandatory since 31 Mar 2025.*

| Check | Control | Level | Severity | Gap | Affected VS |
|---|---|---|---|---|---|
| CRY-01 | 4.2.1 | Mandated | Critical | Outdated TLS or SSL versions enabled | legacy-intranet |
| CRT-01 | 4.2.1 (valid certificates), 4.2.1.1 | Mandated | Critical | Certificate expired or nearing expiration | legacy-intranet |
| CRT-02 | 4.2.1 (valid certificates), 4.2.1.1 | Mandated | Critical | Weak certificate key | legacy-intranet |
| WAF-01 | 6.4.2 (automated attack detection for public web apps) | Mandated | Critical | No WAF policy on HTTP virtual service | k3s-ingress-gw, legacy-intranet |
| CRY-08 | 4.2.1 | Mandated | High | Clients still connect with TLS 1.1 or older | legacy-intranet |
| CRT-03 | 4.2.1 (valid certificates), 4.2.1.1 | Mandated | High | Weak certificate signature hash (SHA-1/MD5) | legacy-intranet |
| TRN-01 | 4.2.1 | Mandated | High | Plaintext HTTP listener without HTTPS redirect | legacy-intranet, patient-portal |
| CRY-04 | 4.2.1 | Supporting | High | Weak or legacy cipher suites enabled (3DES, CBC, no forward secrecy) | k3s-ingress-gw, legacy-intranet, patient-portal |
| API-02 | 6.3.2 (software inventory), 6.4.2 | Supporting | High | Shadow or Zombie APIs receiving traffic | acme-scm-web, payments-api |
| WAF-03 | 6.4.2 (automated attack detection for public web apps) | Supporting | High | Critical CRS rule groups disabled or low coverage | patient-portal |
| CRT-04 | 4.2.1 (valid certificates), 4.2.1.1 | Supporting | Medium | Self-signed certificate on virtual service | legacy-intranet |
| LOG-01 | 10.2.1, 10.5.1 (12-month retention) | Supporting | Medium | Only errors are logged (non-significant logs are off) | k3s-ingress-gw, legacy-intranet |
| LOG-02 | 10.2.1, 10.5.1 (12-month retention) | Supporting | Medium | No external log streaming (retention cannot be verified) | k3s-ingress-gw, legacy-intranet, patient-portal |
| WAF-04 | 6.4.2 (automated attack detection for public web apps) | Supporting | Medium | WAF rule set (CRS) older than 12 months | patient-portal |
| GDP-01 | 3.3 / 3.5 (no SAD/PAN in logs) | Supporting | Medium | Logs may capture personal data without field masking | patient-portal |
| API-04 | 6.3.2 | Supporting | Low | API traffic without an OpenAPI specification to compare with | acme-scm-web, k3s-ingress-gw, patient-portal |
| API-03 | 6.3.2 | Supporting | Low | Orphaned APIs (documented, no traffic) | payments-api |

**Needs your evidence** (neither passed nor failed)

| Check | Control | Finding | What to show | Affected VS |
|---|---|---|---|---|
| PQC-01 | 12.3.3 (cipher suite inventory and review) | No post-quantum (ML-KEM) key exchange configured | 12.3.3 asks for a cipher inventory and a plan for weakened cryptography, not for ML-KEM itself. Show the documented review. | k3s-ingress-gw, legacy-intranet, patient-portal |
| WAF-02 | 6.4.2 (automated attack detection for public web apps) | WAF logs attacks but does not block them | 6.4.2 allows detection mode when every alert is investigated immediately. Show the alerting and investigation process, or switch the WAF to enforcement. | patient-portal |

**Recommended, not required by this framework** (not counted in the alignment)

| Check | Related control | Severity | Recommendation | Affected VS |
|---|---|---|---|---|
| API-01 | 6.3.2 (software inventory), 6.4.2 | High | API endpoints with no authentication signal | acme-scm-web, k3s-ingress-gw, patient-portal, payments-api |
| CRY-05 | 4.2.1 (strong cryptography) | Medium | Non-FIPS-approved cipher suites enabled | k3s-ingress-gw, legacy-intranet, patient-portal |
| BOT-01 | 6.4.2 | Medium | No bot management policy | k3s-ingress-gw, legacy-intranet, patient-portal, payments-api |
| DOS-01 | 6.4.2 | Medium | No rate limiting or DoS controls | legacy-intranet, patient-portal |
| TRN-02 | 4.2.1 | Medium | HSTS not enabled or shorter than 365 days | legacy-intranet, patient-portal |
| BKD-01 | 4.2.1 (where in scope) | Medium | Backend traffic is not encrypted, or the server is not verified | k3s-ingress-gw, legacy-intranet, patient-portal |
| CRT-01 | 4.2.1 (valid certificates), 4.2.1.1 | Medium | Certificate expired or nearing expiration | patient-portal |
| TRN-03 | 6.2.4 | Low | Secure/HttpOnly cookie flags not enforced | legacy-intranet, patient-portal |
| CRY-07 | 6.2.4 | Low | TLS 1.3 0-RTT early data enabled | k3s-ingress-gw, patient-portal |
| WAF-05 | 6.4.2 | Low | WAF paranoia level is Low | patient-portal |

### NIST SP 800-207: Partial (61.5% aligned, 59 pass / 37 fail)
*Tenets are quoted from NIST SP 800-207 Section 2.1. Each gap lists the tenet(s) the control supports.*

- **Tenet 1**: All data sources and computing services are considered resources
- **Tenet 2**: All communication is secured regardless of network location
- **Tenet 3**: Access to individual enterprise resources is granted on a per-session basis
- **Tenet 4**: Access to resources is determined by dynamic policy
- **Tenet 5**: The enterprise monitors and measures the integrity and security posture of all owned and associated assets
- **Tenet 6**: All resource authentication and authorization are dynamic and strictly enforced before access is allowed
- **Tenet 7**: The enterprise collects as much information as possible about the current state of assets, network infrastructure and communications and uses it to improve its security posture

| Check | Control | Level | Severity | Gap | Affected VS |
|---|---|---|---|---|---|
| CRY-01 | Tenet 2: All communication is secured regardless of network location | Supporting | Critical | Outdated TLS or SSL versions enabled | legacy-intranet |
| CRT-01 | Tenet 6: All resource authentication and authorization are dynamic and strictly enforced before access is allowed | Supporting | Critical | Certificate expired or nearing expiration | legacy-intranet |
| CRT-02 | Tenet 6: All resource authentication and authorization are dynamic and strictly enforced before access is allowed | Supporting | Critical | Weak certificate key | legacy-intranet |
| WAF-01 | Tenet 5: The enterprise monitors and measures the integrity and security posture of all owned and associated assets | Supporting | Critical | No WAF policy on HTTP virtual service | k3s-ingress-gw, legacy-intranet |
| API-01 | Tenet 1: All data sources and computing services are considered resources; Tenet 6: All resource authentication and authorization are dynamic and strictly enforced before access is allowed | Supporting | Critical | API endpoints with no authentication signal | acme-scm-web, k3s-ingress-gw, patient-portal, payments-api |
| CRY-04 | Tenet 2: All communication is secured regardless of network location | Supporting | High | Weak or legacy cipher suites enabled (3DES, CBC, no forward secrecy) | k3s-ingress-gw, legacy-intranet, patient-portal |
| CRY-08 | Tenet 2: All communication is secured regardless of network location | Supporting | High | Clients still connect with TLS 1.1 or older | legacy-intranet |
| CRT-03 | Tenet 6: All resource authentication and authorization are dynamic and strictly enforced before access is allowed | Supporting | High | Weak certificate signature hash (SHA-1/MD5) | legacy-intranet |
| TRN-01 | Tenet 2: All communication is secured regardless of network location | Supporting | High | Plaintext HTTP listener without HTTPS redirect | legacy-intranet, patient-portal |
| API-02 | Tenet 1: All data sources and computing services are considered resources; Tenet 6: All resource authentication and authorization are dynamic and strictly enforced before access is allowed | Supporting | High | Shadow or Zombie APIs receiving traffic | acme-scm-web, payments-api |
| WAF-02 | Tenet 5: The enterprise monitors and measures the integrity and security posture of all owned and associated assets | Supporting | High | WAF logs attacks but does not block them | patient-portal |
| WAF-03 | Tenet 5: The enterprise monitors and measures the integrity and security posture of all owned and associated assets | Supporting | High | Critical CRS rule groups disabled or low coverage | patient-portal |
| CRY-02 | Tenet 2: All communication is secured regardless of network location | Supporting | Medium | TLS 1.3 not enabled | legacy-intranet |
| CRT-04 | Tenet 6: All resource authentication and authorization are dynamic and strictly enforced before access is allowed | Supporting | Medium | Self-signed certificate on virtual service | legacy-intranet |
| TRN-02 | Tenet 2: All communication is secured regardless of network location | Supporting | Medium | HSTS not enabled or shorter than 365 days | legacy-intranet, patient-portal |
| LOG-01 | Tenet 7: The enterprise collects as much information as possible about the current state of assets, network infrastructure and communications and uses it to improve its security posture | Supporting | Medium | Only errors are logged (non-significant logs are off) | k3s-ingress-gw, legacy-intranet |
| LOG-02 | Tenet 7: The enterprise collects as much information as possible about the current state of assets, network infrastructure and communications and uses it to improve its security posture | Supporting | Medium | No external log streaming (retention cannot be verified) | k3s-ingress-gw, legacy-intranet, patient-portal |
| BKD-01 | Tenet 2: All communication is secured regardless of network location | Supporting | Medium | Backend traffic is not encrypted, or the server is not verified | k3s-ingress-gw, legacy-intranet, patient-portal |
| WAF-04 | Tenet 5: The enterprise monitors and measures the integrity and security posture of all owned and associated assets | Supporting | Medium | WAF rule set (CRS) older than 12 months | patient-portal |
| AUT-01 | Tenet 6: All resource authentication and authorization are dynamic and strictly enforced before access is allowed | Supporting | Low | No authentication at the virtual service | acme-scm-web, k3s-ingress-gw, legacy-intranet, patient-portal |

**Recommended, not required by this framework** (not counted in the alignment)

| Check | Related control | Severity | Recommendation | Affected VS |
|---|---|---|---|---|
| PQC-01 | Tenet 2: All communication is secured regardless of network location | Medium | No post-quantum (ML-KEM) key exchange configured | k3s-ingress-gw, legacy-intranet, patient-portal |
| BOT-01 | Tenet 7: The enterprise collects as much information as possible about the current state of assets, network infrastructure and communications and uses it to improve its security posture | Medium | No bot management policy | k3s-ingress-gw, legacy-intranet, patient-portal, payments-api |
| CRT-01 | Tenet 6: All resource authentication and authorization are dynamic and strictly enforced before access is allowed | Medium | Certificate expired or nearing expiration | patient-portal |
| WAF-06 | Tenet 4: Access to resources is determined by dynamic policy | Low | No positive security model or application learning | patient-portal |

### DoD ZT RA 2.0: Gap (57.5% aligned, 73 pass / 54 fail)
*Mapped to DoD ZT activities from the Capability Execution Roadmap, with each activity's Target or Advanced level. Load balancer controls contribute to these activities; none completes an activity on its own.*

- **Target**: Activities required to reach Target Level ZT (DoD deadline: end of FY2027)
- **Advanced**: Activities required to reach Advanced Level ZT (DoD goal: FY2032)
- **Pillar 1**: User
- **Pillar 2**: Device
- **Pillar 3**: Application & Workload
- **Pillar 4**: Data
- **Pillar 5**: Network & Environment
- **Pillar 6**: Automation & Orchestration
- **Pillar 7**: Visibility & Analytics

| Check | Activity | Level | Severity | Gap | Affected VS |
|---|---|---|---|---|---|
| CRY-01 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Supporting | Critical | Outdated TLS or SSL versions enabled | legacy-intranet |
| CRT-01 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Supporting | Critical | Certificate expired or nearing expiration | legacy-intranet |
| CRT-02 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Supporting | Critical | Weak certificate key | legacy-intranet |
| WAF-01 | 3.3.2 Vulnerability Management Program Pt1 (Target, Application &amp; Workload pillar); 3.4.1 Resource Authorization Pt1 (Target, Application &amp; Workload pillar) | Supporting | Critical | No WAF policy on HTTP virtual service | k3s-ingress-gw, legacy-intranet |
| API-01 | 1.2.1 Implement App Based Permissions per Enterprise (Target, User pillar); 3.4.1 Resource Authorization Pt1 (Target, Application &amp; Workload pillar) | Supporting | Critical | API endpoints with no authentication signal | acme-scm-web, k3s-ingress-gw, patient-portal, payments-api |
| CRY-04 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Supporting | High | Weak or legacy cipher suites enabled (3DES, CBC, no forward secrecy) | k3s-ingress-gw, legacy-intranet, patient-portal |
| CRY-08 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar); 7.1.3 Log Analysis (Target, Visibility &amp; Analytics pillar) | Supporting | High | Clients still connect with TLS 1.1 or older | legacy-intranet |
| CRT-03 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Supporting | High | Weak certificate signature hash (SHA-1/MD5) | legacy-intranet |
| TRN-01 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Supporting | High | Plaintext HTTP listener without HTTPS redirect | legacy-intranet, patient-portal |
| API-02 | 3.1.1 Application/Code Identification (Target, Application &amp; Workload pillar) | Supporting | High | Shadow or Zombie APIs receiving traffic | acme-scm-web, payments-api |
| WAF-02 | 3.3.2 Vulnerability Management Program Pt1 (Target, Application &amp; Workload pillar); 3.4.1 Resource Authorization Pt1 (Target, Application &amp; Workload pillar) | Supporting | High | WAF logs attacks but does not block them | patient-portal |
| WAF-03 | 3.3.2 Vulnerability Management Program Pt1 (Target, Application &amp; Workload pillar) | Supporting | High | Critical CRS rule groups disabled or low coverage | patient-portal |
| CRY-02 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Supporting | Medium | TLS 1.3 not enabled | legacy-intranet |
| CRY-05 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Supporting | Medium | Non-FIPS-approved cipher suites enabled | k3s-ingress-gw, legacy-intranet, patient-portal |
| CRT-04 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar); 1.9.1 Enterprise PKI/IDP Pt1 (Target, User pillar) | Supporting | Medium | Self-signed certificate on virtual service | legacy-intranet |
| TRN-02 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Supporting | Medium | HSTS not enabled or shorter than 365 days | legacy-intranet, patient-portal |
| LOG-01 | 7.1.2 Log Parsing (Target, Visibility &amp; Analytics pillar) | Supporting | Medium | Only errors are logged (non-significant logs are off) | k3s-ingress-gw, legacy-intranet |
| LOG-02 | 7.2.1 Threat Alerting Pt1 (Target, Visibility &amp; Analytics pillar) | Supporting | Medium | No external log streaming (retention cannot be verified) | k3s-ingress-gw, legacy-intranet, patient-portal |
| BKD-01 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Supporting | Medium | Backend traffic is not encrypted, or the server is not verified | k3s-ingress-gw, legacy-intranet, patient-portal |
| WAF-04 | 3.3.2 Vulnerability Management Program Pt1 (Target, Application &amp; Workload pillar) | Supporting | Medium | WAF rule set (CRS) older than 12 months | patient-portal |
| GDP-01 | 4.6.1 Implement Enforcement Points (Target, Data pillar) | Supporting | Medium | Logs may capture personal data without field masking | patient-portal |
| CRY-06 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Supporting | Low | No CNSA 1.0 suite (AES-256-GCM/SHA-384 with P-384 or RSA-3072) | legacy-intranet, patient-portal |
| CRT-05 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Supporting | Low | Certificate key below CNSA 1.0 strength (RSA &lt; 3072 / EC &lt; P-384) | legacy-intranet, patient-portal |
| AUT-01 | 1.2.1 Implement App Based Permissions per Enterprise (Target, User pillar); 1.8.1 Single Authentication (Target, User pillar) | Supporting | Low | No authentication at the virtual service | acme-scm-web, k3s-ingress-gw, legacy-intranet, patient-portal |
| PLT-01 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Supporting | Low | Controller FIPS mode disabled | acme-scm-web, k3s-ingress-gw, legacy-intranet, patient-portal, payments-api |
| API-04 | 3.1.1 Application/Code Identification (Target, Application &amp; Workload pillar); 3.4.7 REST API Micro-Segments (Advanced, Application &amp; Workload pillar) | Supporting | Low | API traffic without an OpenAPI specification to compare with | acme-scm-web, k3s-ingress-gw, patient-portal |
| API-03 | 3.1.1 Application/Code Identification (Target, Application &amp; Workload pillar) | Supporting | Low | Orphaned APIs (documented, no traffic) | payments-api |

**Recommended, not required by this framework** (not counted in the alignment)

| Check | Related activity | Severity | Recommendation | Affected VS |
|---|---|---|---|---|
| PQC-01 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Medium | No post-quantum (ML-KEM) key exchange configured | k3s-ingress-gw, legacy-intranet, patient-portal |
| BOT-01 | 7.5.1 Cyber Threat Intelligence Program Pt1 (Target, Visibility &amp; Analytics pillar) | Medium | No bot management policy | k3s-ingress-gw, legacy-intranet, patient-portal, payments-api |
| CRT-01 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Medium | Certificate expired or nearing expiration | patient-portal |
| WAF-05 | 3.3.2 Vulnerability Management Program Pt1 (Target, Application &amp; Workload pillar) | Low | WAF paranoia level is Low | patient-portal |
| WAF-06 | 3.4.1 Resource Authorization Pt1 (Target, Application &amp; Workload pillar) | Low | No positive security model or application learning | patient-portal |

### NIST SP 800-53: Gap (57.4% aligned, 66 pass / 49 fail)

| Check | Control | Level | Severity | Gap | Affected VS |
|---|---|---|---|---|---|
| CRY-01 | SC-8, SC-13 | Supporting | Critical | Outdated TLS or SSL versions enabled | legacy-intranet |
| CRT-01 | SC-17, SC-12 | Supporting | Critical | Certificate expired or nearing expiration | legacy-intranet |
| CRT-02 | SC-17, SC-12 | Supporting | Critical | Weak certificate key | legacy-intranet |
| WAF-01 | SI-10, SC-7, SI-4 | Supporting | Critical | No WAF policy on HTTP virtual service | k3s-ingress-gw, legacy-intranet |
| API-01 | CM-8, AC-3, IA-2 | Supporting | Critical | API endpoints with no authentication signal | acme-scm-web, k3s-ingress-gw, patient-portal, payments-api |
| CRY-04 | SC-8, SC-13 | Supporting | High | Weak or legacy cipher suites enabled (3DES, CBC, no forward secrecy) | k3s-ingress-gw, legacy-intranet, patient-portal |
| CRY-08 | SC-8, SC-13 | Supporting | High | Clients still connect with TLS 1.1 or older | legacy-intranet |
| CRT-03 | SC-17, SC-12 | Supporting | High | Weak certificate signature hash (SHA-1/MD5) | legacy-intranet |
| TRN-01 | SC-8 | Supporting | High | Plaintext HTTP listener without HTTPS redirect | legacy-intranet, patient-portal |
| API-02 | CM-8, AC-3, IA-2 | Supporting | High | Shadow or Zombie APIs receiving traffic | acme-scm-web, payments-api |
| WAF-02 | SI-10, SC-7, SI-4 | Supporting | High | WAF logs attacks but does not block them | patient-portal |
| WAF-03 | SI-10, SC-7, SI-4 | Supporting | High | Critical CRS rule groups disabled or low coverage | patient-portal |
| CRY-02 | SC-13 | Supporting | Medium | TLS 1.3 not enabled | legacy-intranet |
| CRY-05 | SC-13 | Supporting | Medium | Non-FIPS-approved cipher suites enabled | k3s-ingress-gw, legacy-intranet, patient-portal |
| CRT-04 | SC-17, SC-12 | Supporting | Medium | Self-signed certificate on virtual service | legacy-intranet |
| DOS-01 | SC-5 (denial-of-service protection) | Supporting | Medium | No rate limiting or DoS controls | legacy-intranet, patient-portal |
| TRN-02 | SC-8 | Supporting | Medium | HSTS not enabled or shorter than 365 days | legacy-intranet, patient-portal |
| LOG-01 | AU-2, AU-11, AU-12 | Supporting | Medium | Only errors are logged (non-significant logs are off) | k3s-ingress-gw, legacy-intranet |
| LOG-02 | AU-2, AU-11, AU-12 | Supporting | Medium | No external log streaming (retention cannot be verified) | k3s-ingress-gw, legacy-intranet, patient-portal |
| BKD-01 | SC-8 | Supporting | Medium | Backend traffic is not encrypted, or the server is not verified | k3s-ingress-gw, legacy-intranet, patient-portal |
| WAF-04 | SI-10, SC-7, SI-4 | Supporting | Medium | WAF rule set (CRS) older than 12 months | patient-portal |
| AUT-01 | IA-2, AC-3 | Supporting | Low | No authentication at the virtual service | acme-scm-web, k3s-ingress-gw, legacy-intranet, patient-portal |
| PLT-01 | SC-13 | Supporting | Low | Controller FIPS mode disabled | acme-scm-web, k3s-ingress-gw, legacy-intranet, patient-portal, payments-api |
| CRY-07 | SC-23 (session authenticity) | Supporting | Low | TLS 1.3 0-RTT early data enabled | k3s-ingress-gw, patient-portal |

**Recommended, not required by this framework** (not counted in the alignment)

| Check | Related control | Severity | Recommendation | Affected VS |
|---|---|---|---|---|
| PQC-01 | SC-13, SC-12 | Medium | No post-quantum (ML-KEM) key exchange configured | k3s-ingress-gw, legacy-intranet, patient-portal |
| BOT-01 | SI-4, SC-5 | Medium | No bot management policy | k3s-ingress-gw, legacy-intranet, patient-portal, payments-api |
| CRT-01 | SC-17, SC-12 | Medium | Certificate expired or nearing expiration | patient-portal |
| TRN-03 | SC-23 | Low | Secure/HttpOnly cookie flags not enforced | legacy-intranet, patient-portal |
| API-04 | CM-8 | Low | API traffic without an OpenAPI specification to compare with | acme-scm-web, k3s-ingress-gw, patient-portal |
| API-03 | CM-7, CM-8 | Low | Orphaned APIs (documented, no traffic) | payments-api |
| WAF-05 | SI-10 | Low | WAF paranoia level is Low | patient-portal |
| WAF-06 | SI-10, CM-7 | Low | No positive security model or application learning | patient-portal |

## 5. Risk Ratings and Remediation

### Severity scoring by virtual service

| VS | Security posture | Level | Critical | High | Medium | Low |
|---|---|---|---|---|---|---|
| legacy-intranet | 8/100 | Low | 4 | 4 | 9 | 2 |
| patient-portal | 56/100 | Medium | 0 | 4 | 10 | 6 |
| k3s-ingress-gw | 66/100 | Medium | 1 | 1 | 5 | 4 |
| payments-api | 76/100 | Medium | 1 | 1 | 1 | 1 |
| acme-scm-web | 85/100 | High | 0 | 2 | 0 | 2 |
| gslb-dns | 100/100 | High | 0 | 0 | 0 | 0 |

### Compliance-driven remediation priorities

| Priority | Severity | Issue | Affected | Frameworks | Recommended fix |
|---|---|---|---|---|---|
| P1 (immediate) | Critical | CRY-01 Outdated TLS or SSL versions enabled | legacy-intranet | CNSA 1.0, CNSA 2.0, DoD ZT RA 2.0, FIPS 140-2, FIPS 140-3, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Templates &gt; Security &gt; SSL/TLS Profile: disable SSLv3, TLS 1.0 and TLS 1.1 (API: sslprofile.accepted\_versions = \[SSL\_VERSION\_TLS1\_2, SSL\_VERSION\_TLS1\_3\]). Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/load-balancing-overview/overview-of-ssl-tls-termination.html |
| P1 (immediate) | Critical | CRT-02 Weak certificate key | legacy-intranet | DoD ZT RA 2.0, FIPS 140-2, FIPS 140-3, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Reissue with RSA 3072+ or ECDSA P-384 (CNSA 1.0) or ML-DSA-87 (CNSA 2.0). Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-administration-guide/access-settings/certificates/ssl-certificates.html |
| P1 (immediate) | Critical | API-01 API endpoints with no authentication signal | acme-scm-web, k3s-ingress-gw, patient-portal, payments-api | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Enforce authentication (JWT validation, SSO/OAuth, mTLS) at the VS or per path via API Protection policy; verify each flagged endpoint. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/client-authentication/json-web-tokens-jwt-validation.html |
| P1 (immediate) | Critical | CRT-01 Certificate expired or nearing expiration | legacy-intranet, patient-portal | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Renew and replace the certificate; enable automated renewal (ACME / Let's Encrypt or CA integration) under Templates &gt; SSL/TLS Certificate. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-administration-guide/access-settings/certificates/certificate-management-integration-for-csr-automation/automatic-certificate-renewal.html |
| P1 (immediate) | Critical | WAF-01 No WAF policy on HTTP virtual service | k3s-ingress-gw, legacy-intranet | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Attach a WAF policy with the current CRS. On Avi 31.2.1 and later, start with WAF evaluation (edit the virtual service and select Try out WAF): it inspects a sample of the traffic, never blocks a request and produces a report of the attacks it saw. On earlier releases, start in detection mode. Then tune and move to enforcement. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/load-balancing-overview/virtual-services/virtual-service-policies/waf-evaluation.html |
| P1 (immediate) | High | CRY-04 Weak or legacy cipher suites enabled (3DES, CBC, no forward secrecy) | k3s-ingress-gw, legacy-intranet, patient-portal | CNSA 1.0, CNSA 2.0, DoD ZT RA 2.0, FIPS 140-2, FIPS 140-3, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Remove 3DES and static-RSA key exchange ciphers; remove CBC-mode suites where clients allow. Keep ECDHE + AES-GCM for TLS 1.2. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/load-balancing-overview/overview-of-ssl-tls-termination.html |
| P1 (immediate) | High | CRY-08 Clients still connect with TLS 1.1 or older | legacy-intranet | CNSA 1.0, CNSA 2.0, DoD ZT RA 2.0, FIPS 140-2, FIPS 140-3, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Identify clients from logs (filter ssl\_version) and migrate them before disabling legacy TLS. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/monitoring-and-operability-guide/application-monitoring/vs-application-logs.html |
| P1 (immediate) | High | CRT-03 Weak certificate signature hash (SHA-1/MD5) | legacy-intranet | DoD ZT RA 2.0, FIPS 140-3, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Reissue the certificate with SHA-256 or stronger (SHA-384 for CNSA 1.0). Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-administration-guide/access-settings/certificates/ssl-certificates.html |
| P1 (immediate) | High | TRN-01 Plaintext HTTP listener without HTTPS redirect | legacy-intranet, patient-portal | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Enable 'HTTP to HTTPS redirect' in the HTTP application profile (http\_to\_https) or add a redirect rule, or remove the non-SSL service port. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/load-balancing-overview/application-profile.html |
| P2 (30 days) | High | API-02 Shadow or Zombie APIs receiving traffic | acme-scm-web, payments-api | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Import the OpenAPI spec into the Avi API Protection policy, document or block Shadow endpoints and retire Zombie (deprecated) versions. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/application-security-guide/security-overview-and-access.html |
| P2 (30 days) | High | WAF-02 WAF logs attacks but does not block them | patient-portal | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Review the matched rules listed in the WAF section with the application owner. Add an exception for each rule that matches legitimate requests, run a full business cycle without new false positives, then set the policy to enforcement (wafpolicy.mode = WAF\_MODE\_ENFORCEMENT). To go step by step, turn on mode delegation and leave only the untuned rules in detection. A policy in evaluation mode moves to detection first, with adaptive sampling turned off. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/application-security-guide/web-application-firewall/architecture/waf-policy/waf-mode.html |
| P2 (30 days) | High | WAF-03 Critical CRS rule groups disabled or low coverage | patient-portal | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Re-enable disabled attack groups (SQLi 942, XSS 941, RCE 932, LFI/RFI 930/931); tune with rule-level exceptions instead of disabling groups. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/application-security-guide/web-application-firewall/architecture/waf-policy/configuring-waf-policy.html |
| P3 (90 days) | Medium | CRY-05 Non-FIPS-approved cipher suites enabled | k3s-ingress-gw, legacy-intranet, patient-portal | DoD ZT RA 2.0, FIPS 140-2, FIPS 140-3, HIPAA, NIST SP 800-53, PCI-DSS 4.0.1 | Restrict ciphers to AES-GCM/AES-CBC with ECDHE/DHE (TLS 1.2) and TLS\_AES\_128/256\_GCM (TLS 1.3); remove ChaCha20-Poly1305 and RSA key transport when FIPS alignment is required. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/load-balancing-overview/overview-of-ssl-tls-termination.html |
| P3 (90 days) | Medium | LOG-02 No external log streaming (retention cannot be verified) | k3s-ingress-gw, legacy-intranet, patient-portal | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Configure client log streaming to a SIEM in the analytics profile (client\_log\_streaming\_config) and retain logs for at least 12 months (3 months immediately available) for PCI-DSS. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/monitoring-and-operability-guide/application-monitoring/streaming-avi-vantage-client-logs-to-an-external-server.html |
| P3 (90 days) | Medium | LOG-01 Only errors are logged (non-significant logs are off) | k3s-ingress-gw, legacy-intranet | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Turn on Non-significant logs on the Analytics tab of regulated virtual services (API: analytics\_policy.full\_client\_logs.enabled). Set its duration to 0 to keep it on and its throttle to 0 to log every request. Full logging uses more Service Engine and Controller storage, so plan retention first. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/monitoring-and-operability-guide/application-monitoring/vs-application-logs.html |
| P3 (90 days) | Medium | TRN-02 HSTS not enabled or shorter than 365 days | legacy-intranet, patient-portal | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Enable HSTS in the HTTP application profile (hsts\_enabled, max-age &gt;= 365 days, include subdomains). Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/load-balancing-overview/application-profile.html |
| P3 (90 days) | Medium | CRT-04 Self-signed certificate on virtual service | legacy-intranet | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Replace with a certificate issued by a trusted internal or public CA. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-administration-guide/access-settings/certificates/ssl-certificates.html |
| P3 (90 days) | Medium | CRY-02 TLS 1.3 not enabled | legacy-intranet | CNSA 2.0, DoD ZT RA 2.0, FIPS 140-2, FIPS 140-3, NIST SP 800-207, NIST SP 800-53 | Enable SSL\_VERSION\_TLS1\_3 in the SSL/TLS profile. TLS 1.3 is a prerequisite for ML-KEM key exchange. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/load-balancing-overview/overview-of-ssl-tls-termination.html |
| P3 (90 days) | Medium | WAF-04 WAF rule set (CRS) older than 12 months | patient-portal | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Update to the latest CRS (Templates &gt; WAF &gt; CRS), or turn on Enable CRS auto-update in the WAF policy (wafpolicy.auto\_update\_crs), which needs Cloud Services. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-waf-guide/architecture/configuration/signatures-crs-rules.html |
| P3 (90 days) | Medium | BKD-01 Backend traffic is not encrypted, or the server is not verified | k3s-ingress-gw, legacy-intranet, patient-portal | DoD ZT RA 2.0, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Attach an SSL profile to the pool (pool.ssl\_profile\_ref) so traffic is re-encrypted, and a PKI profile (pool.pki\_profile\_ref) so the Service Engine checks the server certificate. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/security/client-ssl-certificate-validation/pki-profile.html |
| P3 (90 days) | Medium | PQC-01 No post-quantum (ML-KEM) key exchange configured | k3s-ingress-gw, legacy-intranet, patient-portal | CNSA 2.0, DoD ZT RA 2.0, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Set EC Named Curve on the SSL/TLS profile to a hybrid list, e.g. 'X25519MLKEM768:SecP384r1MLKEM1024:x25519:P-384' (HSM deployments: x25519\_mlkem768 style). Requires TLS 1.3 and Avi 31.2.1+; not supported with FIPS mode or Intel QAT. A wrong string faults the VS: test on a cloned profile first. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/security/ssl-tls-profile/ssl-profile-templates/post-quantum-cryptography.html |
| P3 (90 days) | Medium | BOT-01 No bot management policy | k3s-ingress-gw, legacy-intranet, patient-portal, payments-api | DoD ZT RA 2.0, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Attach a Bot Detection policy with IP reputation, IP location and user-agent detectors enabled. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-waf-guide/bot-management.html |
| P3 (90 days) | Medium | GDP-01 Logs may capture personal data without field masking | patient-portal | DoD ZT RA 2.0, GDPR, HIPAA, PCI-DSS 4.0.1 | Add a sensitive log profile to the analytics profile to mask Authorization/Cookie headers, query parameters and WAF matched data. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/load-balancing-overview/analytics-profile.html |
| P3 (90 days) | Medium | DOS-01 No rate limiting or DoS controls | legacy-intranet, patient-portal | HIPAA, NIST SP 800-53, PCI-DSS 4.0.1 | Configure rate limits in the application profile DoS/RL settings or an HTTP security policy rate-limit rule, or a rate-limit rule in a network security policy. Allow and deny rules alone do not count. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/ddos-attack-mitigation/rate-limiters/static-rate-limiter.html |
| P4 (planned) | Low | PLT-01 Controller FIPS mode disabled | acme-scm-web, k3s-ingress-gw, legacy-intranet, patient-portal, payments-api | DoD ZT RA 2.0, FIPS 140-2, FIPS 140-3, NIST SP 800-53 | Enable FIPS mode only where FIPS operation is mandated. Note: Avi 32.1 does not support PQC KEM/ML-DSA in FIPS mode, so FIPS and CNSA 2.0 PQC goals currently conflict on the same deployment. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/security/ssl-tls-profile/ssl-profile-templates/post-quantum-cryptography.html |
| P4 (planned) | Low | AUT-01 No authentication at the virtual service | acme-scm-web, k3s-ingress-gw, legacy-intranet, patient-portal | DoD ZT RA 2.0, HIPAA, NIST SP 800-207, NIST SP 800-53 | Consider SSO/SAML/OAuth, JWT validation or mTLS at the VS for applications not handling their own auth. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/client-authentication/json-web-tokens-jwt-validation.html |
| P4 (planned) | Low | API-04 API traffic without an OpenAPI specification to compare with | acme-scm-web, k3s-ingress-gw, patient-portal | DoD ZT RA 2.0, NIST SP 800-53, PCI-DSS 4.0.1 | Provide the OpenAPI spec (--openapi-spec VS=FILE) or enable Avi WAAP API discovery for full classification. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/application-security-guide/security-overview-and-access.html |
| P4 (planned) | Low | TRN-03 Secure/HttpOnly cookie flags not enforced | legacy-intranet, patient-portal | GDPR, NIST SP 800-53, PCI-DSS 4.0.1 | Enable secure\_cookie\_enabled and httponly\_enabled in the HTTP application profile. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/load-balancing-overview/application-profile.html |
| P4 (planned) | Low | API-03 Orphaned APIs (documented, no traffic) | payments-api | DoD ZT RA 2.0, NIST SP 800-53, PCI-DSS 4.0.1 | Remove orphaned endpoints from the specification and backend, or confirm they are still required. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/application-security-guide/security-overview-and-access.html |
| P4 (planned) | Low | WAF-05 WAF paranoia level is Low | patient-portal | DoD ZT RA 2.0, NIST SP 800-53, PCI-DSS 4.0.1 | Raise paranoia\_level to MEDIUM or HIGH for sensitive applications and tune exceptions. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/application-security-guide/web-application-firewall/architecture/waf-policy/configuring-waf-policy.html |
| P4 (planned) | Low | WAF-06 No positive security model or application learning | patient-portal | DoD ZT RA 2.0, NIST SP 800-207, NIST SP 800-53 | Enable Application Learning and the Positive Security Model (PSM) groups for known-good request profiles. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/application-security-guide/web-application-firewall/architecture/positive-security-and-learning.html |
| P4 (planned) | Low | CRT-05 Certificate key below CNSA 1.0 strength (RSA &lt; 3072 / EC &lt; P-384) | legacy-intranet, patient-portal | CNSA 1.0, DoD ZT RA 2.0 | Reissue with ECDSA P-384 or RSA 3072+. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-administration-guide/access-settings/certificates/ssl-certificates.html |
| P4 (planned) | Low | CRY-06 No CNSA 1.0 suite (AES-256-GCM/SHA-384 with P-384 or RSA-3072) | legacy-intranet, patient-portal | CNSA 1.0, DoD ZT RA 2.0 | Offer ECDHE-ECDSA-AES256-GCM-SHA384 / TLS\_AES\_256\_GCM\_SHA384 with P-384 curve and a P-384 or RSA-3072 certificate. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/load-balancing-overview/overview-of-ssl-tls-termination.html |
| P4 (planned) | Low | CRY-07 TLS 1.3 0-RTT early data enabled | k3s-ingress-gw, patient-portal | NIST SP 800-53, PCI-DSS 4.0.1 | Disable enable\_early\_data in the SSL profile unless every 0-RTT request path is idempotent. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/load-balancing-overview/overview-of-ssl-tls-termination.html |
| P4 (planned) | Low | PQC-03 No usable ML-DSA-87 (CNSA 2.0) certificate | acme-scm-web, k3s-ingress-gw, legacy-intranet, patient-portal | CNSA 2.0 | Create an MLDSA certificate (Templates &gt; SSL/TLS Certificate, Algorithm MLDSA, Key Size MLDSA87), attach it alongside the ECDSA/RSA certificate, and list MLDSA87 before the classical algorithm in the profile Signature Algorithm (for example MLDSA87:ECDSA+SHA384). Client support as of December 2026: macOS and Safari cannot trust ML-DSA certificates, Windows 11 needs current updates and your own root, and public CAs do not issue them. Until your clients support ML-DSA, keep an ECDSA or RSA certificate attached and protect traffic with hybrid key exchange (X25519MLKEM768). Hybrid key exchange protects confidentiality; it does not replace the certificate. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/security/ssl-tls-profile/ssl-profile-templates/post-quantum-cryptography.html |
| P4 (planned) | Info | PQC-04 Fewer than half of requests use post-quantum key exchange | patient-portal | CNSA 2.0 | Use logs (filter by key exchange / cipher) to find clients without ML-KEM support and plan upgrades. Documentation: https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/32-1/vmware-avi-load-balancer-configuration-guide/security/ssl-tls-profile/ssl-profile-templates/post-quantum-cryptography.html |

### All findings

| Severity | Check | VS | Evidence |
|---|---|---|---|
| Critical | API-01 API endpoints with no authentication signal | payments-api | 1 endpoint(s): /api/v2/export/transactions |
| Critical | CRT-01 Certificate expired or nearing expiration | legacy-intranet | legacy-intranet-rsa1024: -6 days (2026-12-24) |
| Critical | CRT-02 Weak certificate key | legacy-intranet | legacy-intranet-rsa1024: RSA 1024 |
| Critical | CRY-01 Outdated TLS or SSL versions enabled | legacy-intranet | Enabled: TLSv1.0, TLSv1.1, TLSv1.2 (profile Legacy-Compat) |
| Critical | WAF-01 No WAF policy on HTTP virtual service | k3s-ingress-gw | WAF policy: none |
| Critical | WAF-01 No WAF policy on HTTP virtual service | legacy-intranet | WAF policy: none |
| High | API-01 API endpoints with no authentication signal | acme-scm-web | 2 endpoint(s): /api/v2/inventory/export, /api/internal/debug |
| High | API-01 API endpoints with no authentication signal | k3s-ingress-gw | 3 endpoint(s): /apis/healthz, /api/v1/metrics, /api/v1/config |
| High | API-01 API endpoints with no authentication signal | patient-portal | 1 endpoint(s): /api/patients/{id} |
| High | API-02 Shadow or Zombie APIs receiving traffic | acme-scm-web | Shadow: 0; Zombie: 1 (source: Application logs (derived)) |
| High | API-02 Shadow or Zombie APIs receiving traffic | payments-api | Shadow: 1; Zombie: 1 (source: Avi WAAP API discovery (native)) |
| High | CRT-03 Weak certificate signature hash (SHA-1/MD5) | legacy-intranet | legacy-intranet-rsa1024: sha1WithRSAEncryption |
| High | CRY-04 Weak or legacy cipher suites enabled (3DES, CBC, no forward secrecy) | legacy-intranet | Weak: AES128-SHA, AES256-SHA, DES-CBC3-SHA; legacy CBC: ECDHE-RSA-AES256-SHA |
| High | CRY-08 Clients still connect with TLS 1.1 or older | legacy-intranet | 8.1% of 44,810 logged requests in the window used TLS 1.1 or older |
| High | TRN-01 Plaintext HTTP listener without HTTPS redirect | legacy-intranet | Plaintext HTTP ports: \[80\]; redirect: False |
| High | TRN-01 Plaintext HTTP listener without HTTPS redirect | patient-portal | Plaintext HTTP ports: \[80\]; redirect: False |
| High | WAF-02 WAF logs attacks but does not block them | patient-portal | Mode: detection; 23,402 suspicious requests were logged and let through; most matched: Malformed or unusual request (920170), Cross-site scripting (941100), Remote command execution (932130) |
| High | WAF-03 Critical CRS rule groups disabled or low coverage | patient-portal | Coverage 78.5% (50 of 233 rules disabled); critical groups disabled: CRS\_942\_Application\_Attack\_SQLI |
| Medium | BKD-01 Backend traffic is not encrypted, or the server is not verified | legacy-intranet | Unencrypted pools: intranet-pool; encrypted without a server certificate check: none |
| Medium | BKD-01 Backend traffic is not encrypted, or the server is not verified | patient-portal | Unencrypted pools: portal-pool; encrypted without a server certificate check: none |
| Medium | BOT-01 No bot management policy | k3s-ingress-gw | Bot policy: none; detectors enabled: 0/3 |
| Medium | BOT-01 No bot management policy | legacy-intranet | Bot policy: none; detectors enabled: 0/3 |
| Medium | BOT-01 No bot management policy | patient-portal | Bot policy: none; detectors enabled: 0/3 |
| Medium | BOT-01 No bot management policy | payments-api | Bot policy: payments-bot-policy; detectors enabled: 1/3 |
| Medium | CRT-01 Certificate expired or nearing expiration | patient-portal | patient-portal-rsa2048: 11 days (2027-01-10) |
| Medium | CRT-04 Self-signed certificate on virtual service | legacy-intranet | Self-signed: legacy-intranet-rsa1024 |
| Medium | CRY-02 TLS 1.3 not enabled | legacy-intranet | TLS 1.3 not enabled on Legacy-Compat |
| Medium | CRY-04 Weak or legacy cipher suites enabled (3DES, CBC, no forward secrecy) | k3s-ingress-gw | Weak: none; legacy CBC: ECDHE-ECDSA-AES128-SHA256, ECDHE-RSA-AES128-SHA256 |
| Medium | CRY-04 Weak or legacy cipher suites enabled (3DES, CBC, no forward secrecy) | patient-portal | Weak: none; legacy CBC: ECDHE-ECDSA-AES128-SHA256, ECDHE-RSA-AES128-SHA256 |
| Medium | CRY-05 Non-FIPS-approved cipher suites enabled | k3s-ingress-gw | Non-approved: ECDHE-ECDSA-CHACHA20-POLY1305, ECDHE-RSA-CHACHA20-POLY1305, TLS\_CHACHA20\_POLY1305\_SHA256 |
| Medium | CRY-05 Non-FIPS-approved cipher suites enabled | legacy-intranet | Non-approved: AES128-SHA, AES256-SHA, DES-CBC3-SHA |
| Medium | CRY-05 Non-FIPS-approved cipher suites enabled | patient-portal | Non-approved: ECDHE-ECDSA-CHACHA20-POLY1305, ECDHE-RSA-CHACHA20-POLY1305, TLS\_CHACHA20\_POLY1305\_SHA256 |
| Medium | DOS-01 No rate limiting or DoS controls | legacy-intranet | Rate limiters: none; NSP: none |
| Medium | DOS-01 No rate limiting or DoS controls | patient-portal | Rate limiters: none; NSP: none |
| Medium | GDP-01 Logs may capture personal data without field masking | patient-portal | Masking rules: 0; all headers logged: True |
| Medium | LOG-01 Only errors are logged (non-significant logs are off) | k3s-ingress-gw | Non-significant logs: off |
| Medium | LOG-01 Only errors are logged (non-significant logs are off) | legacy-intranet | Non-significant logs: off |
| Medium | LOG-02 No external log streaming (retention cannot be verified) | k3s-ingress-gw | Streaming target: none |
| Medium | LOG-02 No external log streaming (retention cannot be verified) | legacy-intranet | Streaming target: none |
| Medium | LOG-02 No external log streaming (retention cannot be verified) | patient-portal | Streaming target: none |
| Medium | PQC-01 No post-quantum (ML-KEM) key exchange configured | k3s-ingress-gw | EC Named Curve: auto; PQC readiness: PQC-Capable (TLS 1.3, no ML-KEM configured) |
| Medium | PQC-01 No post-quantum (ML-KEM) key exchange configured | legacy-intranet | EC Named Curve: auto; PQC readiness: Not Ready (no TLS 1.3) |
| Medium | PQC-01 No post-quantum (ML-KEM) key exchange configured | patient-portal | EC Named Curve: auto; PQC readiness: PQC-Capable (TLS 1.3, no ML-KEM configured) |
| Medium | TRN-02 HSTS not enabled or shorter than 365 days | legacy-intranet | HSTS: off |
| Medium | TRN-02 HSTS not enabled or shorter than 365 days | patient-portal | HSTS: off |
| Medium | WAF-04 WAF rule set (CRS) older than 12 months | patient-portal | CRS-2023-1 (~1414 days old) |
| Low | API-03 Orphaned APIs (documented, no traffic) | payments-api | Orphan: 1 |
| Low | API-04 API traffic without an OpenAPI specification to compare with | acme-scm-web | 5 endpoint(s) without spec baseline |
| Low | API-04 API traffic without an OpenAPI specification to compare with | k3s-ingress-gw | 3 endpoint(s) without spec baseline |
| Low | API-04 API traffic without an OpenAPI specification to compare with | patient-portal | 2 endpoint(s) without spec baseline |
| Low | AUT-01 No authentication at the virtual service | acme-scm-web | Mechanisms: none |
| Low | AUT-01 No authentication at the virtual service | k3s-ingress-gw | Mechanisms: none |
| Low | AUT-01 No authentication at the virtual service | legacy-intranet | Mechanisms: none |
| Low | AUT-01 No authentication at the virtual service | patient-portal | Mechanisms: none |
| Low | BKD-01 Backend traffic is not encrypted, or the server is not verified | k3s-ingress-gw | Unencrypted pools: none; encrypted without a server certificate check: k3s-pool |
| Low | CRT-05 Certificate key below CNSA 1.0 strength (RSA &lt; 3072 / EC &lt; P-384) | legacy-intranet | Below CNSA 1.0: legacy-intranet-rsa1024 |
| Low | CRT-05 Certificate key below CNSA 1.0 strength (RSA &lt; 3072 / EC &lt; P-384) | patient-portal | Below CNSA 1.0: patient-portal-rsa2048 |
| Low | CRY-06 No CNSA 1.0 suite (AES-256-GCM/SHA-384 with P-384 or RSA-3072) | legacy-intranet | CNSA1 suites: none; P-384/RSA-3072 cert: False |
| Low | CRY-06 No CNSA 1.0 suite (AES-256-GCM/SHA-384 with P-384 or RSA-3072) | patient-portal | CNSA1 suites: ECDHE-ECDSA-AES256-GCM-SHA384, ECDHE-RSA-AES256-GCM-SHA384, TLS\_AES\_256\_GCM\_SHA384; P-384/RSA-3072 cert: False |
| Low | CRY-07 TLS 1.3 0-RTT early data enabled | k3s-ingress-gw | 0-RTT early data enabled |
| Low | CRY-07 TLS 1.3 0-RTT early data enabled | patient-portal | 0-RTT early data enabled |
| Low | PLT-01 Controller FIPS mode disabled | acme-scm-web | systemconfiguration.fips\_mode = False |
| Low | PLT-01 Controller FIPS mode disabled | k3s-ingress-gw | systemconfiguration.fips\_mode = False |
| Low | PLT-01 Controller FIPS mode disabled | legacy-intranet | systemconfiguration.fips\_mode = False |
| Low | PLT-01 Controller FIPS mode disabled | patient-portal | systemconfiguration.fips\_mode = False |
| Low | PLT-01 Controller FIPS mode disabled | payments-api | systemconfiguration.fips\_mode = False |
| Low | PQC-03 No usable ML-DSA-87 (CNSA 2.0) certificate | acme-scm-web | ML-DSA certificates: none |
| Low | PQC-03 No usable ML-DSA-87 (CNSA 2.0) certificate | k3s-ingress-gw | ML-DSA certificates: none |
| Low | PQC-03 No usable ML-DSA-87 (CNSA 2.0) certificate | legacy-intranet | ML-DSA certificates: none |
| Low | PQC-03 No usable ML-DSA-87 (CNSA 2.0) certificate | patient-portal | ML-DSA certificates: none |
| Low | TRN-03 Secure/HttpOnly cookie flags not enforced | legacy-intranet | Secure: False; HttpOnly: False |
| Low | TRN-03 Secure/HttpOnly cookie flags not enforced | patient-portal | Secure: False; HttpOnly: False |
| Low | WAF-05 WAF paranoia level is Low | patient-portal | Paranoia: LOW |
| Low | WAF-06 No positive security model or application learning | patient-portal | PSM: False; learning: False |
| Info | PQC-04 Fewer than half of requests use post-quantum key exchange | patient-portal | 0.0% of logged requests came over connections protected by ML-KEM (log field ssl\_key\_exchange) |

## Appendix: method

Configuration is point-in-time at report generation. Traffic statistics (TLS versions, ciphers, key exchange, WAF events, URI paths, DoS metrics) cover the selected window and are limited by the controller's log retention. API authentication status derived from logs is heuristic (VS-level auth config, or 401/403 responses observed per endpoint) and should be verified.
