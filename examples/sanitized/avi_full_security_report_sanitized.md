# Web & Application Security Report: Avi Load Balancer

*Generated 2026-12-23 20:55 UTC by avi_security_report.py v1.2.0-rc.1*

> **SANITIZED: tenant, cloud, virtual service, host, IP, certificate, policy and API path identifiers are replaced with consistent placeholders.**

| Controller | Version | Tenants | Clouds | Window | FIPS mode | Profile | Frameworks |
|---|---|---|---|---|---|---|---|
| https://controller.example | 32.1.4 | All Tenants | All Clouds | Last 7 Days | False | Custom | CNSA 1.0, CNSA 2.0, FIPS 140-3, FIPS 140-2, GDPR, HIPAA, PCI-DSS 4.0.1, NIST SP 800-207, DoD ZT RA 2.0, NIST SP 800-53 |

## 1. Executive Summary

- Assessed 6 virtual service(s) across 4 tenant(s) and 3 cloud(s); traffic window: Last 7 Days.
- Overall security posture: Medium (62/100) with 6 critical, 12 high, 28 medium and 28 low findings.
- PQC readiness: 2 of 5 TLS-terminating VS offer ML-KEM key exchange; 2 reach the CNSA 2.0 ML-KEM-1024 level.
- Largest compliance gaps: NIST SP 800-53 (55.2%), DoD ZT RA 2.0 (55.6%), NIST SP 800-207 (58.2%).

**Security posture: 62/100 (Medium)**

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
| API-01 | vs-05 | API endpoints with no authentication signal | 1 endpoint(s): /api/v2/res-03/res-11 |
| CRT-01 | vs-02 | Certificate expired or nearing expiration | cert-01: -6 days (2026-12-18) |
| CRT-02 | vs-02 | Weak certificate key | cert-01: RSA 1024 |
| CRY-01 | vs-02 | Deprecated TLS/SSL versions enabled | Enabled: TLSv1.0, TLSv1.1, TLSv1.2 (profile sslprofile-01) |
| WAF-01 | vs-04 | No WAF policy on HTTP virtual service | WAF policy: none |
| WAF-01 | vs-02 | No WAF policy on HTTP virtual service | WAF policy: none |

### Compliance gaps

| Framework | Status | Alignment | Gaps |
|---|---|---|---|
| CNSA 1.0 | Partial | 70.0% | 5 |
| CNSA 2.0 | Partial | 65.0% | 7 |
| FIPS 140-3 | Partial | 64.4% | 8 |
| FIPS 140-2 | Partial | 62.5% | 7 |
| GDPR | Partial | 63.3% | 19 |
| HIPAA | Partial | 60.0% | 22 |
| PCI-DSS 4.0.1 | Gap | 59.5% | 26 |
| NIST SP 800-207 | Gap | 58.2% | 23 |
| DoD ZT RA 2.0 | Gap | 55.6% | 31 |
| NIST SP 800-53 | Gap | 55.2% | 31 |

## 2. Cryptographic Posture

### TLS version inventory

| TLS version | VS count | Virtual services |
|---|---|---|
| TLSv1.0 | 1 | vs-02 |
| TLSv1.1 | 1 | vs-02 |
| TLSv1.2 | 4 | vs-02, vs-03, vs-04, vs-06 |
| TLSv1.3 | 4 | vs-03, vs-04, vs-05, vs-06 |

### Cipher suite analysis

| VS | Profile | Strong | Legacy | Weak | Insecure | Non-FIPS | Observed TLS1.3 % |
|---|---|---|---|---|---|---|---|
| vs-02 | sslprofile-01 | 1 | 1 | 3 | 0 | 3 | 0.0 |
| vs-03 | sslprofile-02 | 6 | 0 | 0 | 0 | 0 | 88.8 |
| vs-04 | System-Standard | 9 | 2 | 0 | 0 | 3 | 97.0 |
| vs-05 | sslprofile-03 | 1 | 0 | 0 | 0 | 0 | 100.0 |
| vs-06 | System-Standard | 9 | 2 | 0 | 0 | 3 | 42.3 |

### PQC readiness

| VS | Readiness | ML-KEM groups | ML-DSA cert | Observed PQC KEX % | Notes |
|---|---|---|---|---|---|
| vs-02 | Not Ready (no TLS 1.3) | none | none | n/a | EC Named Curve is 'auto': ML-KEM groups are not explicitly pinned; confirm the effective group list on the Service Engine. |
| vs-03 | PQC Key Exchange at CNSA 2.0 level (ML-KEM-1024) | X25519MLKEM768, SecP384r1MLKEM1024 | none | 67.7 |  |
| vs-04 | PQC-Capable (TLS 1.3, no ML-KEM configured) | none | none | n/a | EC Named Curve is 'auto': ML-KEM groups are not explicitly pinned; confirm the effective group list on the Service Engine. |
| vs-05 | CNSA 2.0 Aligned (ML-KEM-1024 + ML-DSA-87) | mlkem1024, SecP384r1MLKEM1024 | 87 | 100.0 |  |
| vs-06 | PQC-Capable (TLS 1.3, no ML-KEM configured) | none | none | 0.0 | EC Named Curve is 'auto': ML-KEM groups are not explicitly pinned; confirm the effective group list on the Service Engine. |

### PQC client compatibility

| VS | Warning | Evidence | What to do |
|---|---|---|---|
| vs-05 | Many clients cannot trust an ML-DSA certificate | ML-DSA certificate attached: ML-DSA-87 | Client support as of December 2026: macOS and Safari cannot trust ML-DSA certificates, Windows 11 needs current updates and your own root, and public CAs do not issue them. Until your clients support ML-DSA, keep an ECDSA or RSA certificate attached and protect traffic with hybrid key exchange (X25519MLKEM768). Hybrid key exchange protects confidentiality; it does not replace the certificate. |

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
| vs-02 | AES128-SHA, AES256-SHA, DES-CBC3-SHA |
| vs-03 | none |
| vs-04 | ECDHE-ECDSA-CHACHA20-POLY1305, ECDHE-RSA-CHACHA20-POLY1305, TLS\_CHACHA20\_POLY1305\_SHA256 |
| vs-05 | none |
| vs-06 | ECDHE-ECDSA-CHACHA20-POLY1305, ECDHE-RSA-CHACHA20-POLY1305, TLS\_CHACHA20\_POLY1305\_SHA256 |

### Certificates

| Certificate | Key | Signature | Expires | Days | Status | Used by |
|---|---|---|---|---|---|---|
| cert-01 | RSA 1024 | sha1WithRSAEncryption | 2026-12-18 | -6 | expired | vs-02 |
| cert-06 | RSA 2048 | sha256WithRSAEncryption | 2027-01-04 | 11 | warning | vs-06 |
| cert-03 | RSA 3072 | sha384WithRSAEncryption | 2027-02-06 | 44 | ok | vs-04 |
| cert-02 | EC 384 | ecdsa-with-SHA384 | 2027-07-22 | 210 | ok | vs-03 |
| cert-04 | ML-DSA 87 | ML-DSA-87 | 2027-10-19 | 299 | ok | vs-05 |
| cert-05 | EC 384 | ecdsa-with-SHA384 | 2027-10-19 | 299 | ok | vs-05 |

## 3. Application Security

### WAF signature coverage

| VS | Policy | Mode | Paranoia | CRS | Coverage | Disabled groups | PSM/Learning | Events (pass/flag/reject) |
|---|---|---|---|---|---|---|---|---|
| vs-01 | n/a |  |  |  |  |  |  |  |
| vs-02 | none |  |  |  |  |  |  |  |
| vs-03 | wafpolicy-01 | ENFORCEMENT | MEDIUM | CRS-2026-2 | 98.7% |  | True/True | 901221/9120/4209 |
| vs-04 | none |  |  |  |  |  |  |  |
| vs-05 | wafpolicy-02 | ENFORCEMENT | HIGH | CRS-2026-2 | 100.0% |  | True/True | 399120/0/3211 |
| vs-06 | wafpolicy-03 | DETECTION\_ONLY | LOW | CRS-2023-1 | 78.5% | CRS\_942\_Application\_Attack\_SQLI | False/False | 498000/23402/0 |

### WAF warnings (not scored)

| VS | Warning | Evidence | What to do |
|---|---|---|---|
| vs-03 | Rules only log in an enforcing policy | wafpolicy-01: 2 rule(s) in detection mode: 932100, 932110 | Requests that match these rules are logged but not blocked. Set them back to enforcement once they are tuned. |
| vs-03 | WAF fails open | wafpolicy-01: failure mode is Open, which is Avi's default | If the WAF cannot process a request, the request passes uninspected. Set the failure mode to Closed where blocking matters more than availability. |
| vs-06 | WAF fails open | wafpolicy-03: failure mode is Open, which is Avi's default | If the WAF cannot process a request, the request passes uninspected. Set the failure mode to Closed where blocking matters more than availability. |

### API discovery results

| VS | Source | Active | Shadow | Zombie | Orphan | Unclassified | No-auth |
|---|---|---|---|---|---|---|---|
| vs-02 | none | 0 | 0 | 0 | 0 | 0 | 0 |
| vs-03 | Application logs (derived) | 0 | 0 | 1 | 0 | 5 | 2 |
| vs-04 | Application logs (derived) | 0 | 0 | 0 | 0 | 3 | 3 |
| vs-05 | Avi WAAP API discovery (native) | 3 | 1 | 1 | 1 | 0 | 1 |
| vs-06 | Application logs (derived) | 0 | 0 | 0 | 0 | 2 | 1 |

### Endpoint security flags

| VS | Path | Method | Class | Hits | Auth | Sensitive |
|---|---|---|---|---|---|---|
| vs-03 | /api/v2/res-01 |  | Discovered (no spec baseline) | 211000 | app-level (401/403 observed) |  |
| vs-03 | /api/v2/res-02 |  | Discovered (no spec baseline) | 98000 | app-level (401/403 observed) |  |
| vs-03 | /api/v2/res-01/{id} |  | Discovered (no spec baseline) | 15400 | app-level (401/403 observed) |  |
| vs-03 | /api/v1/res-01 |  | Zombie (suspected) | 3100 | app-level (401/403 observed) |  |
| vs-03 | /api/v2/res-02/res-03 |  | Discovered (no spec baseline) | 1450 | none detected |  |
| vs-03 | /api/res-04/res-05 |  | Discovered (no spec baseline) | 37 | none detected |  |
| vs-04 | /apis/res-06 |  | Discovered (no spec baseline) | 30000 | none detected |  |
| vs-04 | /api/v1/res-07 |  | Discovered (no spec baseline) | 4000 | none detected |  |
| vs-04 | /api/v1/res-08 |  | Discovered (no spec baseline) | 120 | none detected |  |
| vs-05 | /api/v1/res-09 | POST | Zombie | 1302 | authenticated |  |
| vs-05 | /api/v2/res-03/res-11 | GET | Shadow | 88 | none detected | PAN,EMAIL |
| vs-05 | /api/v2/res-12/{id}/res-13 | PUT | Orphan | 0 | authenticated |  |
| vs-06 | /api/res-14 |  | Discovered (no spec baseline) | 30500 | app-level (401/403 observed) |  |
| vs-06 | /api/res-15/{id} |  | Discovered (no spec baseline) | 17000 | none detected |  |

### Bot and DDoS protections

| VS | Bot policy | Detectors | Rate limiters | NSP | DoS events |
|---|---|---|---|---|---|
| vs-01 | none | 0 | none | none | n/a |
| vs-02 | none | 0 | none | none | 0.0 |
| vs-03 | botpolicy-01 | 3 | app-profile:client\_ip\_connections\_rate\_limit, app-profile:client\_ip\_requests\_rate\_limit | none | 0.0 |
| vs-04 | none | 0 | app-profile:client\_ip\_connections\_rate\_limit, app-profile:client\_ip\_requests\_rate\_limit | none | 0.0 |
| vs-05 | botpolicy-02 | 1 | app-profile:client\_ip\_connections\_rate\_limit, app-profile:client\_ip\_requests\_rate\_limit, httppolicy:httppolicy-01/rule-01 | nsp-01 | 1.0 |
| vs-06 | none | 0 | none | none | 3.0 |

### Logging warnings (not scored)

| VS | Warning | Evidence | What to do |
|---|---|---|---|
| vs-03 | Logging is temporary | Non-significant logs: on, no throttle, limited to 30 minutes | Avi goes back to logging only errors when the time is up, and LOG-01 will then fail. Set the duration to 0 to keep non-significant logs on. |
| vs-06 | Logging is throttled | Non-significant logs: on, throttled to 10 per second on each Service Engine, no time limit | Requests above the limit are not logged. Set the throttle to 0 if every request must be recorded. The Service Engine group has its own throttle, which this tool does not read. |

## 4. Compliance Mapping

### CNSA 1.0: Partial (70.0% aligned, 21 pass / 9 fail)

| Check | Control | Severity | Gap | Affected VS |
|---|---|---|---|---|
| CRY-01 | TLS 1.2+ | Critical | Deprecated TLS/SSL versions enabled | vs-02 |
| CRY-04 | TLS 1.2+ | High | Weak or legacy cipher suites enabled (3DES, non-PFS, CBC) | vs-02, vs-04, vs-06 |
| CRY-08 | TLS 1.2+ | High | Deprecated TLS observed in live traffic | vs-02 |
| CRY-06 | AES-256, SHA-384, ECDH/ECDSA P-384, RSA 3072 | Low | No CNSA 1.0 suite (AES-256-GCM/SHA-384 with P-384 or RSA-3072) | vs-02, vs-06 |
| CRT-05 | RSA 3072+ or ECDSA P-384 | Low | Certificate key below CNSA 1.0 strength (RSA &lt; 3072 / EC &lt; P-384) | vs-02, vs-06 |

### CNSA 2.0: Partial (65.0% aligned, 26 pass / 14 fail)
*CNSA 2.0 targets ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384/512 over TLS 1.3.*

| Check | Control | Severity | Gap | Affected VS |
|---|---|---|---|---|
| CRY-01 | TLS 1.3 | Critical | Deprecated TLS/SSL versions enabled | vs-02 |
| CRY-04 | TLS 1.3 | High | Weak or legacy cipher suites enabled (3DES, non-PFS, CBC) | vs-02, vs-04, vs-06 |
| CRY-08 | TLS 1.3 | High | Deprecated TLS observed in live traffic | vs-02 |
| CRY-02 | TLS 1.3 required | Medium | TLS 1.3 not enabled | vs-02 |
| PQC-01 | ML-KEM-1024 key establishment | Medium | No post-quantum (ML-KEM) key exchange configured | vs-02, vs-04, vs-06 |
| PQC-03 | ML-DSA-87 signatures | Low | No usable ML-DSA-87 (CNSA 2.0) certificate | vs-02, vs-03, vs-04, vs-06 |
| PQC-04 | Transition monitoring | Info | Low post-quantum adoption in observed handshakes | vs-06 |

### FIPS 140-3: Partial (64.4% aligned, 29 pass / 16 fail)
*Checks evaluate approved-algorithm use (SP 800-52r2 / SP 800-131A) and controller FIPS mode. Module validation status must be confirmed against the NIST CMVP listing.*

| Check | Control | Severity | Gap | Affected VS |
|---|---|---|---|---|
| CRY-01 | SP 800-52r2 3.1 | Critical | Deprecated TLS/SSL versions enabled | vs-02 |
| CRT-02 | SP 800-131A (RSA &gt;= 2048, ECC &gt;= P-256) | Critical | Weak certificate key | vs-02 |
| CRY-04 | SP 800-52r2 3.1 | High | Weak or legacy cipher suites enabled (3DES, non-PFS, CBC) | vs-02, vs-04, vs-06 |
| CRY-08 | SP 800-52r2 3.1 | High | Deprecated TLS observed in live traffic | vs-02 |
| CRT-03 | SP 800-131A (SHA-1 signatures disallowed) | High | Weak certificate signature hash (SHA-1/MD5) | vs-02 |
| CRY-02 | SP 800-52r2 3.1 (TLS 1.3 support) | Medium | TLS 1.3 not enabled | vs-02 |
| CRY-05 | Approved algorithms (SP 800-140C, SP 800-131A) | Medium | Non-FIPS-approved cipher suites enabled | vs-02, vs-04, vs-06 |
| PLT-01 | FIPS-validated module operation | Low | Controller FIPS mode disabled | vs-02, vs-03, vs-04, vs-05, vs-06 |

### FIPS 140-2: Partial (62.5% aligned, 25 pass / 15 fail)
*FIPS 140-2 validations moved to the CMVP Historical list on 21 Sep 2026; new procurements need FIPS 140-3 modules. Algorithm checks are shared with 140-3.*

| Check | Control | Severity | Gap | Affected VS |
|---|---|---|---|---|
| CRY-01 | SP 800-52r2 3.1 | Critical | Deprecated TLS/SSL versions enabled | vs-02 |
| CRT-02 | SP 800-131A | Critical | Weak certificate key | vs-02 |
| CRY-04 | SP 800-52r2 3.1 | High | Weak or legacy cipher suites enabled (3DES, non-PFS, CBC) | vs-02, vs-04, vs-06 |
| CRY-08 | SP 800-52r2 3.1 | High | Deprecated TLS observed in live traffic | vs-02 |
| CRY-02 | SP 800-52r2 3.1 | Medium | TLS 1.3 not enabled | vs-02 |
| CRY-05 | Annex A approved algorithms | Medium | Non-FIPS-approved cipher suites enabled | vs-02, vs-04, vs-06 |
| PLT-01 | FIPS-validated module operation | Low | Controller FIPS mode disabled | vs-02, vs-03, vs-04, vs-05, vs-06 |

### GDPR: Partial (63.3% aligned, 57 pass / 33 fail)

| Check | Control | Severity | Gap | Affected VS |
|---|---|---|---|---|
| CRY-01 | Art. 32(1)(a) | Critical | Deprecated TLS/SSL versions enabled | vs-02 |
| CRT-01 | Art. 32(1)(a) | Critical | Certificate expired or nearing expiration | vs-02, vs-06 |
| CRT-02 | Art. 32(1)(a) | Critical | Weak certificate key | vs-02 |
| WAF-01 | Art. 32(1)(b) | Critical | No WAF policy on HTTP virtual service | vs-02, vs-04 |
| API-01 | Art. 25, Art. 32 | Critical | API endpoints with no authentication signal | vs-03, vs-04, vs-05, vs-06 |
| CRY-04 | Art. 32(1)(a) | High | Weak or legacy cipher suites enabled (3DES, non-PFS, CBC) | vs-02, vs-04, vs-06 |
| CRY-08 | Art. 32(1)(a) | High | Deprecated TLS observed in live traffic | vs-02 |
| CRT-03 | Art. 32(1)(a) | High | Weak certificate signature hash (SHA-1/MD5) | vs-02 |
| TRN-01 | Art. 32(1)(a) | High | Plain HTTP listener without HTTPS redirect | vs-02, vs-06 |
| API-02 | Art. 25, Art. 32 | High | Shadow or Zombie APIs receiving traffic | vs-03, vs-05 |
| WAF-02 | Art. 32(1)(b) | High | WAF in detection-only mode | vs-06 |
| WAF-03 | Art. 32(1)(b) | High | Critical CRS rule groups disabled or low coverage | vs-06 |
| CRT-04 | Art. 32(1)(a) | Medium | Self-signed certificate on virtual service | vs-02 |
| TRN-02 | Art. 32(1)(a) | Medium | HSTS not enabled or shorter than 365 days | vs-02, vs-06 |
| LOG-01 | Art. 30 / Art. 32(1)(d) | Medium | Non-significant logs off (only errors are logged) | vs-02, vs-04 |
| LOG-02 | Art. 30 / Art. 32(1)(d) | Medium | No external log streaming (retention cannot be verified) | vs-02, vs-04, vs-06 |
| WAF-04 | Art. 32(1)(b) | Medium | WAF CRS ruleset outdated (&gt; 12 months) | vs-06 |
| GDP-01 | Art. 5(1)(c) data minimisation, Art. 25 | Medium | Logs may capture personal data without field masking | vs-06 |
| TRN-03 | Art. 32 | Low | Secure/HttpOnly cookie flags not enforced | vs-02, vs-06 |

### HIPAA: Partial (60.0% aligned, 63 pass / 42 fail)

| Check | Control | Severity | Gap | Affected VS |
|---|---|---|---|---|
| CRY-01 | 164.312(e)(1) | Critical | Deprecated TLS/SSL versions enabled | vs-02 |
| CRT-01 | 164.312(e)(1) | Critical | Certificate expired or nearing expiration | vs-02, vs-06 |
| CRT-02 | 164.312(e)(1) | Critical | Weak certificate key | vs-02 |
| WAF-01 | 164.308(a)(1)(ii)(B) | Critical | No WAF policy on HTTP virtual service | vs-02, vs-04 |
| API-01 | 164.312(d) entity authentication | Critical | API endpoints with no authentication signal | vs-03, vs-04, vs-05, vs-06 |
| CRY-04 | 164.312(e)(1) | High | Weak or legacy cipher suites enabled (3DES, non-PFS, CBC) | vs-02, vs-04, vs-06 |
| CRY-08 | 164.312(e)(1) | High | Deprecated TLS observed in live traffic | vs-02 |
| CRT-03 | 164.312(e)(1) | High | Weak certificate signature hash (SHA-1/MD5) | vs-02 |
| TRN-01 | 164.312(e)(1) | High | Plain HTTP listener without HTTPS redirect | vs-02, vs-06 |
| API-02 | 164.312(d) entity authentication | High | Shadow or Zombie APIs receiving traffic | vs-03, vs-05 |
| WAF-02 | 164.308(a)(1)(ii)(B) | High | WAF in detection-only mode | vs-06 |
| WAF-03 | 164.308(a)(1)(ii)(B) | High | Critical CRS rule groups disabled or low coverage | vs-06 |
| CRY-05 | 164.312(e)(2)(ii) | Medium | Non-FIPS-approved cipher suites enabled | vs-02, vs-04, vs-06 |
| CRT-04 | 164.312(e)(1) | Medium | Self-signed certificate on virtual service | vs-02 |
| DOS-01 | 164.308(a)(7) (availability) | Medium | No rate limiting / DoS controls | vs-02, vs-06 |
| TRN-02 | 164.312(e)(1) | Medium | HSTS not enabled or shorter than 365 days | vs-02, vs-06 |
| LOG-01 | 164.312(b) audit controls | Medium | Non-significant logs off (only errors are logged) | vs-02, vs-04 |
| LOG-02 | 164.312(b) audit controls | Medium | No external log streaming (retention cannot be verified) | vs-02, vs-04, vs-06 |
| BKD-01 | 164.312(e)(1) (PHI in transit) | Medium | Backend traffic is not encrypted, or the server is not verified | vs-02, vs-06 |
| WAF-04 | 164.308(a)(1)(ii)(B) | Medium | WAF CRS ruleset outdated (&gt; 12 months) | vs-06 |
| GDP-01 | 164.502(b) minimum necessary | Medium | Logs may capture personal data without field masking | vs-06 |
| AUT-01 | 164.312(d) | Low | No VS-level authentication (zero trust) | vs-02, vs-03, vs-04, vs-06 |

### PCI-DSS 4.0.1: Gap (59.5% aligned, 75 pass / 51 fail)
*PCI-DSS v4.0.1 future-dated requirements (6.4.2, 12.3.3, ip-public-01) are mandatory since 31 Mar 2025.*

| Check | Control | Severity | Gap | Affected VS |
|---|---|---|---|---|
| CRY-01 | 4.2.1 | Critical | Deprecated TLS/SSL versions enabled | vs-02 |
| CRT-01 | 4.2.1 (valid certificates), ip-public-01 | Critical | Certificate expired or nearing expiration | vs-02, vs-06 |
| CRT-02 | 4.2.1 (valid certificates), ip-public-01 | Critical | Weak certificate key | vs-02 |
| WAF-01 | 6.4.2 (automated attack detection for public web apps) | Critical | No WAF policy on HTTP virtual service | vs-02, vs-04 |
| API-01 | 6.3.2 (software inventory), 6.4.2 | Critical | API endpoints with no authentication signal | vs-03, vs-04, vs-05, vs-06 |
| CRY-04 | 4.2.1 | High | Weak or legacy cipher suites enabled (3DES, non-PFS, CBC) | vs-02, vs-04, vs-06 |
| CRY-08 | 4.2.1 | High | Deprecated TLS observed in live traffic | vs-02 |
| CRT-03 | 4.2.1 (valid certificates), ip-public-01 | High | Weak certificate signature hash (SHA-1/MD5) | vs-02 |
| TRN-01 | 4.2.1 | High | Plain HTTP listener without HTTPS redirect | vs-02, vs-06 |
| API-02 | 6.3.2 (software inventory), 6.4.2 | High | Shadow or Zombie APIs receiving traffic | vs-03, vs-05 |
| WAF-03 | 6.4.2 (automated attack detection for public web apps) | High | Critical CRS rule groups disabled or low coverage | vs-06 |
| CRY-05 | 4.2.1 (strong cryptography) | Medium | Non-FIPS-approved cipher suites enabled | vs-02, vs-04, vs-06 |
| CRT-04 | 4.2.1 (valid certificates), ip-public-01 | Medium | Self-signed certificate on virtual service | vs-02 |
| BOT-01 | 6.4.2 | Medium | No bot management policy | vs-02, vs-04, vs-05, vs-06 |
| DOS-01 | 6.4.2 | Medium | No rate limiting / DoS controls | vs-02, vs-06 |
| TRN-02 | 4.2.1 | Medium | HSTS not enabled or shorter than 365 days | vs-02, vs-06 |
| LOG-01 | 10.2.1, 10.5.1 (12-month retention) | Medium | Non-significant logs off (only errors are logged) | vs-02, vs-04 |
| LOG-02 | 10.2.1, 10.5.1 (12-month retention) | Medium | No external log streaming (retention cannot be verified) | vs-02, vs-04, vs-06 |
| BKD-01 | 4.2.1 (where in scope) | Medium | Backend traffic is not encrypted, or the server is not verified | vs-02, vs-04, vs-06 |
| WAF-04 | 6.4.2 (automated attack detection for public web apps) | Medium | WAF CRS ruleset outdated (&gt; 12 months) | vs-06 |
| GDP-01 | 3.3 / 3.5 (no SAD/PAN in logs) | Medium | Logs may capture personal data without field masking | vs-06 |
| TRN-03 | 6.2.4 | Low | Secure/HttpOnly cookie flags not enforced | vs-02, vs-06 |
| API-04 | 6.3.2 | Low | API traffic seen but no OpenAPI baseline (SOZA cannot be fully classified) | vs-03, vs-04, vs-06 |
| CRY-07 | 6.2.4 | Low | TLS 1.3 0-RTT early data enabled | vs-04, vs-06 |
| API-03 | 6.3.2 | Low | Orphaned APIs (documented, no traffic) | vs-05 |
| WAF-05 | 6.4.2 | Low | WAF paranoia level LOW | vs-06 |

**Needs your evidence** (neither passed nor failed)

| Check | Control | Finding | What to show | Affected VS |
|---|---|---|---|---|
| PQC-01 | 12.3.3 (cipher suite inventory and review) | No post-quantum (ML-KEM) key exchange configured | 12.3.3 asks for a cipher inventory and a plan for weakened cryptography, not for ML-KEM itself. Show the documented review. | vs-02, vs-04, vs-06 |
| WAF-02 | 6.4.2 (automated attack detection for public web apps) | WAF in detection-only mode | 6.4.2 allows detection mode when every alert is investigated immediately. Show the alerting and investigation process, or switch the WAF to enforcement. | vs-06 |

### NIST SP 800-207: Gap (58.2% aligned, 64 pass / 46 fail)
*Tenets are quoted from NIST SP 800-207 Section 2.1. Each gap lists the tenet(s) the control supports.*

- **Tenet 1**: All data sources and computing services are considered resources
- **Tenet 2**: All communication is secured regardless of network location
- **Tenet 3**: Access to individual enterprise resources is granted on a per-session basis
- **Tenet 4**: Access to resources is determined by dynamic policy
- **Tenet 5**: The enterprise monitors and measures the integrity and security posture of all owned and associated assets
- **Tenet 6**: All resource authentication and authorization are dynamic and strictly enforced before access is allowed
- **Tenet 7**: The enterprise collects as much information as possible about the current state of assets, network infrastructure and communications and uses it to improve its security posture

| Check | Control | Severity | Gap | Affected VS |
|---|---|---|---|---|
| CRY-01 | Tenet 2: All communication is secured regardless of network location | Critical | Deprecated TLS/SSL versions enabled | vs-02 |
| CRT-01 | Tenet 6: All resource authentication and authorization are dynamic and strictly enforced before access is allowed | Critical | Certificate expired or nearing expiration | vs-02, vs-06 |
| CRT-02 | Tenet 6: All resource authentication and authorization are dynamic and strictly enforced before access is allowed | Critical | Weak certificate key | vs-02 |
| WAF-01 | Tenet 5: The enterprise monitors and measures the integrity and security posture of all owned and associated assets | Critical | No WAF policy on HTTP virtual service | vs-02, vs-04 |
| API-01 | Tenet 1: All data sources and computing services are considered resources; Tenet 6: All resource authentication and authorization are dynamic and strictly enforced before access is allowed | Critical | API endpoints with no authentication signal | vs-03, vs-04, vs-05, vs-06 |
| CRY-04 | Tenet 2: All communication is secured regardless of network location | High | Weak or legacy cipher suites enabled (3DES, non-PFS, CBC) | vs-02, vs-04, vs-06 |
| CRY-08 | Tenet 2: All communication is secured regardless of network location | High | Deprecated TLS observed in live traffic | vs-02 |
| CRT-03 | Tenet 6: All resource authentication and authorization are dynamic and strictly enforced before access is allowed | High | Weak certificate signature hash (SHA-1/MD5) | vs-02 |
| TRN-01 | Tenet 2: All communication is secured regardless of network location | High | Plain HTTP listener without HTTPS redirect | vs-02, vs-06 |
| API-02 | Tenet 1: All data sources and computing services are considered resources; Tenet 6: All resource authentication and authorization are dynamic and strictly enforced before access is allowed | High | Shadow or Zombie APIs receiving traffic | vs-03, vs-05 |
| WAF-02 | Tenet 5: The enterprise monitors and measures the integrity and security posture of all owned and associated assets | High | WAF in detection-only mode | vs-06 |
| WAF-03 | Tenet 5: The enterprise monitors and measures the integrity and security posture of all owned and associated assets | High | Critical CRS rule groups disabled or low coverage | vs-06 |
| CRY-02 | Tenet 2: All communication is secured regardless of network location | Medium | TLS 1.3 not enabled | vs-02 |
| PQC-01 | Tenet 2: All communication is secured regardless of network location | Medium | No post-quantum (ML-KEM) key exchange configured | vs-02, vs-04, vs-06 |
| CRT-04 | Tenet 6: All resource authentication and authorization are dynamic and strictly enforced before access is allowed | Medium | Self-signed certificate on virtual service | vs-02 |
| BOT-01 | Tenet 7: The enterprise collects as much information as possible about the current state of assets, network infrastructure and communications and uses it to improve its security posture | Medium | No bot management policy | vs-02, vs-04, vs-05, vs-06 |
| TRN-02 | Tenet 2: All communication is secured regardless of network location | Medium | HSTS not enabled or shorter than 365 days | vs-02, vs-06 |
| LOG-01 | Tenet 7: The enterprise collects as much information as possible about the current state of assets, network infrastructure and communications and uses it to improve its security posture | Medium | Non-significant logs off (only errors are logged) | vs-02, vs-04 |
| LOG-02 | Tenet 7: The enterprise collects as much information as possible about the current state of assets, network infrastructure and communications and uses it to improve its security posture | Medium | No external log streaming (retention cannot be verified) | vs-02, vs-04, vs-06 |
| BKD-01 | Tenet 2: All communication is secured regardless of network location | Medium | Backend traffic is not encrypted, or the server is not verified | vs-02, vs-04, vs-06 |
| WAF-04 | Tenet 5: The enterprise monitors and measures the integrity and security posture of all owned and associated assets | Medium | WAF CRS ruleset outdated (&gt; 12 months) | vs-06 |
| AUT-01 | Tenet 6: All resource authentication and authorization are dynamic and strictly enforced before access is allowed | Low | No VS-level authentication (zero trust) | vs-02, vs-03, vs-04, vs-06 |
| WAF-06 | Tenet 4: Access to resources is determined by dynamic policy | Low | No positive security model or application learning | vs-06 |

### DoD ZT RA 2.0: Gap (55.6% aligned, 80 pass / 64 fail)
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

| Check | Activity | Severity | Gap | Affected VS |
|---|---|---|---|---|
| CRY-01 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Critical | Deprecated TLS/SSL versions enabled | vs-02 |
| CRT-01 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Critical | Certificate expired or nearing expiration | vs-02, vs-06 |
| CRT-02 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Critical | Weak certificate key | vs-02 |
| WAF-01 | 3.3.2 Vulnerability Management Program Pt1 (Target, Application &amp; Workload pillar); 3.4.1 Resource Authorization Pt1 (Target, Application &amp; Workload pillar) | Critical | No WAF policy on HTTP virtual service | vs-02, vs-04 |
| API-01 | 1.2.1 Implement App Based Permissions per Enterprise (Target, User pillar); 3.4.1 Resource Authorization Pt1 (Target, Application &amp; Workload pillar) | Critical | API endpoints with no authentication signal | vs-03, vs-04, vs-05, vs-06 |
| CRY-04 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | High | Weak or legacy cipher suites enabled (3DES, non-PFS, CBC) | vs-02, vs-04, vs-06 |
| CRY-08 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar); 7.1.3 Log Analysis (Target, Visibility &amp; Analytics pillar) | High | Deprecated TLS observed in live traffic | vs-02 |
| CRT-03 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | High | Weak certificate signature hash (SHA-1/MD5) | vs-02 |
| TRN-01 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | High | Plain HTTP listener without HTTPS redirect | vs-02, vs-06 |
| API-02 | 3.1.1 Application/Code Identification (Target, Application &amp; Workload pillar) | High | Shadow or Zombie APIs receiving traffic | vs-03, vs-05 |
| WAF-02 | 3.3.2 Vulnerability Management Program Pt1 (Target, Application &amp; Workload pillar); 3.4.1 Resource Authorization Pt1 (Target, Application &amp; Workload pillar) | High | WAF in detection-only mode | vs-06 |
| WAF-03 | 3.3.2 Vulnerability Management Program Pt1 (Target, Application &amp; Workload pillar) | High | Critical CRS rule groups disabled or low coverage | vs-06 |
| CRY-02 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Medium | TLS 1.3 not enabled | vs-02 |
| CRY-05 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Medium | Non-FIPS-approved cipher suites enabled | vs-02, vs-04, vs-06 |
| PQC-01 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Medium | No post-quantum (ML-KEM) key exchange configured | vs-02, vs-04, vs-06 |
| CRT-04 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar); 1.9.1 Enterprise PKI/IDP Pt1 (Target, User pillar) | Medium | Self-signed certificate on virtual service | vs-02 |
| BOT-01 | 7.5.1 Cyber Threat Intelligence Program Pt1 (Target, Visibility &amp; Analytics pillar) | Medium | No bot management policy | vs-02, vs-04, vs-05, vs-06 |
| TRN-02 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Medium | HSTS not enabled or shorter than 365 days | vs-02, vs-06 |
| LOG-01 | 7.1.2 Log Parsing (Target, Visibility &amp; Analytics pillar) | Medium | Non-significant logs off (only errors are logged) | vs-02, vs-04 |
| LOG-02 | 7.2.1 Threat Alerting Pt1 (Target, Visibility &amp; Analytics pillar) | Medium | No external log streaming (retention cannot be verified) | vs-02, vs-04, vs-06 |
| BKD-01 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Medium | Backend traffic is not encrypted, or the server is not verified | vs-02, vs-04, vs-06 |
| WAF-04 | 3.3.2 Vulnerability Management Program Pt1 (Target, Application &amp; Workload pillar) | Medium | WAF CRS ruleset outdated (&gt; 12 months) | vs-06 |
| GDP-01 | 4.6.1 Implement Enforcement Points (Target, Data pillar) | Medium | Logs may capture personal data without field masking | vs-06 |
| CRY-06 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Low | No CNSA 1.0 suite (AES-256-GCM/SHA-384 with P-384 or RSA-3072) | vs-02, vs-06 |
| CRT-05 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Low | Certificate key below CNSA 1.0 strength (RSA &lt; 3072 / EC &lt; P-384) | vs-02, vs-06 |
| AUT-01 | 1.2.1 Implement App Based Permissions per Enterprise (Target, User pillar); 1.8.1 Single Authentication (Target, User pillar) | Low | No VS-level authentication (zero trust) | vs-02, vs-03, vs-04, vs-06 |
| PLT-01 | 5.4.4 Protect Data In Transit (Target, Network &amp; Environment pillar) | Low | Controller FIPS mode disabled | vs-02, vs-03, vs-04, vs-05, vs-06 |
| API-04 | 3.1.1 Application/Code Identification (Target, Application &amp; Workload pillar); 3.4.7 REST API Micro-Segments (Advanced, Application &amp; Workload pillar) | Low | API traffic seen but no OpenAPI baseline (SOZA cannot be fully classified) | vs-03, vs-04, vs-06 |
| API-03 | 3.1.1 Application/Code Identification (Target, Application &amp; Workload pillar) | Low | Orphaned APIs (documented, no traffic) | vs-05 |
| WAF-05 | 3.3.2 Vulnerability Management Program Pt1 (Target, Application &amp; Workload pillar) | Low | WAF paranoia level LOW | vs-06 |
| WAF-06 | 3.4.1 Resource Authorization Pt1 (Target, Application &amp; Workload pillar) | Low | No positive security model or application learning | vs-06 |

### NIST SP 800-53: Gap (55.2% aligned, 80 pass / 65 fail)

| Check | Control | Severity | Gap | Affected VS |
|---|---|---|---|---|
| CRY-01 | SC-8, SC-13 | Critical | Deprecated TLS/SSL versions enabled | vs-02 |
| CRT-01 | SC-17, SC-12 | Critical | Certificate expired or nearing expiration | vs-02, vs-06 |
| CRT-02 | SC-17, SC-12 | Critical | Weak certificate key | vs-02 |
| WAF-01 | SI-10, SC-7, SI-4 | Critical | No WAF policy on HTTP virtual service | vs-02, vs-04 |
| API-01 | CM-8, AC-3, IA-2 | Critical | API endpoints with no authentication signal | vs-03, vs-04, vs-05, vs-06 |
| CRY-04 | SC-8, SC-13 | High | Weak or legacy cipher suites enabled (3DES, non-PFS, CBC) | vs-02, vs-04, vs-06 |
| CRY-08 | SC-8, SC-13 | High | Deprecated TLS observed in live traffic | vs-02 |
| CRT-03 | SC-17, SC-12 | High | Weak certificate signature hash (SHA-1/MD5) | vs-02 |
| TRN-01 | SC-8 | High | Plain HTTP listener without HTTPS redirect | vs-02, vs-06 |
| API-02 | CM-8, AC-3, IA-2 | High | Shadow or Zombie APIs receiving traffic | vs-03, vs-05 |
| WAF-02 | SI-10, SC-7, SI-4 | High | WAF in detection-only mode | vs-06 |
| WAF-03 | SI-10, SC-7, SI-4 | High | Critical CRS rule groups disabled or low coverage | vs-06 |
| CRY-02 | SC-13 | Medium | TLS 1.3 not enabled | vs-02 |
| CRY-05 | SC-13 | Medium | Non-FIPS-approved cipher suites enabled | vs-02, vs-04, vs-06 |
| PQC-01 | SC-13, SC-12 | Medium | No post-quantum (ML-KEM) key exchange configured | vs-02, vs-04, vs-06 |
| CRT-04 | SC-17, SC-12 | Medium | Self-signed certificate on virtual service | vs-02 |
| BOT-01 | SI-4, SC-5 | Medium | No bot management policy | vs-02, vs-04, vs-05, vs-06 |
| DOS-01 | SC-5 (denial-of-service protection) | Medium | No rate limiting / DoS controls | vs-02, vs-06 |
| TRN-02 | SC-8 | Medium | HSTS not enabled or shorter than 365 days | vs-02, vs-06 |
| LOG-01 | AU-2, AU-11, AU-12 | Medium | Non-significant logs off (only errors are logged) | vs-02, vs-04 |
| LOG-02 | AU-2, AU-11, AU-12 | Medium | No external log streaming (retention cannot be verified) | vs-02, vs-04, vs-06 |
| BKD-01 | SC-8 | Medium | Backend traffic is not encrypted, or the server is not verified | vs-02, vs-04, vs-06 |
| WAF-04 | SI-10, SC-7, SI-4 | Medium | WAF CRS ruleset outdated (&gt; 12 months) | vs-06 |
| TRN-03 | SC-23 | Low | Secure/HttpOnly cookie flags not enforced | vs-02, vs-06 |
| AUT-01 | IA-2, AC-3 | Low | No VS-level authentication (zero trust) | vs-02, vs-03, vs-04, vs-06 |
| PLT-01 | SC-13 | Low | Controller FIPS mode disabled | vs-02, vs-03, vs-04, vs-05, vs-06 |
| API-04 | CM-8 | Low | API traffic seen but no OpenAPI baseline (SOZA cannot be fully classified) | vs-03, vs-04, vs-06 |
| CRY-07 | SC-23 (session authenticity) | Low | TLS 1.3 0-RTT early data enabled | vs-04, vs-06 |
| API-03 | CM-7, CM-8 | Low | Orphaned APIs (documented, no traffic) | vs-05 |
| WAF-05 | SI-10 | Low | WAF paranoia level LOW | vs-06 |
| WAF-06 | SI-10, CM-7 | Low | No positive security model or application learning | vs-06 |

## 5. Risk Ratings and Remediation

### Severity scoring by virtual service

| VS | Security posture | Level | Critical | High | Medium | Low |
|---|---|---|---|---|---|---|
| vs-02 | 4/100 | Low | 4 | 4 | 10 | 6 |
| vs-06 | 47/100 | Low | 0 | 4 | 11 | 10 |
| vs-04 | 63/100 | Medium | 1 | 1 | 6 | 6 |
| vs-05 | 75/100 | Medium | 1 | 1 | 1 | 2 |
| vs-03 | 84/100 | High | 0 | 2 | 0 | 4 |
| vs-01 | 100/100 | High | 0 | 0 | 0 | 0 |

### Compliance-driven remediation priorities

| Priority | Severity | Issue | Affected | Frameworks | Recommended fix |
|---|---|---|---|---|---|
| P1 (immediate) | Critical | CRY-01 Deprecated TLS/SSL versions enabled | vs-02 | CNSA 1.0, CNSA 2.0, DoD ZT RA 2.0, FIPS 140-2, FIPS 140-3, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Templates &gt; Security &gt; SSL/TLS Profile: disable SSLv3, TLS 1.0 and TLS 1.1 (API: sslprofile.accepted\_versions = \[SSL\_VERSION\_TLS1\_2, SSL\_VERSION\_TLS1\_3\]). |
| P1 (immediate) | Critical | CRT-02 Weak certificate key | vs-02 | DoD ZT RA 2.0, FIPS 140-2, FIPS 140-3, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Reissue with RSA 3072+ or ECDSA P-384 (CNSA 1.0) or ML-DSA-87 (CNSA 2.0). |
| P1 (immediate) | Critical | API-01 API endpoints with no authentication signal | vs-03, vs-04, vs-06, vs-05 | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Enforce authentication (JWT validation, SSO/OAuth, mTLS) at the VS or per path via API Protection policy; verify each flagged endpoint. |
| P1 (immediate) | Critical | CRT-01 Certificate expired or nearing expiration | vs-02, vs-06 | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Renew and replace the certificate; enable automated renewal (ACME / Let's Encrypt or CA integration) under Templates &gt; SSL/TLS Certificate. |
| P1 (immediate) | Critical | WAF-01 No WAF policy on HTTP virtual service | vs-04, vs-02 | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Attach a WAF policy (Applications &gt; Virtual Services &gt; Policies &gt; WAF) using the current CRS; start in detection mode with learning, then move to enforcement. |
| P1 (immediate) | High | CRY-04 Weak or legacy cipher suites enabled (3DES, non-PFS, CBC) | vs-04, vs-02, vs-06 | CNSA 1.0, CNSA 2.0, DoD ZT RA 2.0, FIPS 140-2, FIPS 140-3, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Remove 3DES and static-RSA key exchange ciphers; remove CBC-mode suites where clients allow. Keep ECDHE + AES-GCM for TLS 1.2. |
| P1 (immediate) | High | CRY-08 Deprecated TLS observed in live traffic | vs-02 | CNSA 1.0, CNSA 2.0, DoD ZT RA 2.0, FIPS 140-2, FIPS 140-3, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Identify clients from logs (filter ssl\_version) and migrate them before disabling legacy TLS. |
| P1 (immediate) | High | CRT-03 Weak certificate signature hash (SHA-1/MD5) | vs-02 | DoD ZT RA 2.0, FIPS 140-3, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Reissue the certificate with SHA-256 or stronger (SHA-384 for CNSA 1.0). |
| P1 (immediate) | High | API-02 Shadow or Zombie APIs receiving traffic | vs-03, vs-05 | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Import the OpenAPI spec into the Avi API Protection policy, document or block Shadow endpoints and retire Zombie (deprecated) versions. |
| P1 (immediate) | High | TRN-01 Plain HTTP listener without HTTPS redirect | vs-02, vs-06 | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Enable 'HTTP to HTTPS redirect' in the HTTP application profile (http\_to\_https) or add a redirect rule, or remove the non-SSL service port. |
| P1 (immediate) | High | WAF-02 WAF in detection-only mode | vs-06 | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Set wafpolicy.mode to WAF\_MODE\_ENFORCEMENT after tuning false positives. |
| P1 (immediate) | High | WAF-03 Critical CRS rule groups disabled or low coverage | vs-06 | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Re-enable disabled attack groups (SQLi 942, XSS 941, RCE 932, LFI/RFI 930/931); tune with rule-level exceptions instead of disabling groups. |
| P3 (90 days) | Medium | CRY-05 Non-FIPS-approved cipher suites enabled | vs-04, vs-02, vs-06 | DoD ZT RA 2.0, FIPS 140-2, FIPS 140-3, HIPAA, NIST SP 800-53, PCI-DSS 4.0.1 | Restrict ciphers to AES-GCM/AES-CBC with ECDHE/DHE (TLS 1.2) and TLS\_AES\_128/256\_GCM (TLS 1.3); remove ChaCha20-Poly1305 and RSA key transport when FIPS alignment is required. |
| P3 (90 days) | Medium | LOG-02 No external log streaming (retention cannot be verified) | vs-04, vs-02, vs-06 | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Configure client log streaming to a SIEM in the analytics profile (client\_log\_streaming\_config) and retain logs for at least 12 months (3 months immediately available) for PCI-DSS. |
| P3 (90 days) | Medium | LOG-01 Non-significant logs off (only errors are logged) | vs-04, vs-02 | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Turn on Non-significant logs on the Analytics tab of regulated virtual services (API: analytics\_policy.full\_client\_logs.enabled). Set its duration to 0 to keep it on and its throttle to 0 to log every request. Full logging uses more Service Engine and Controller storage, so plan retention first. |
| P3 (90 days) | Medium | TRN-02 HSTS not enabled or shorter than 365 days | vs-02, vs-06 | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Enable HSTS in the HTTP application profile (hsts\_enabled, max-age &gt;= 365 days, include subdomains). |
| P3 (90 days) | Medium | CRT-04 Self-signed certificate on virtual service | vs-02 | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Replace with a certificate issued by a trusted internal or public CA. |
| P3 (90 days) | Medium | CRY-02 TLS 1.3 not enabled | vs-02 | CNSA 2.0, DoD ZT RA 2.0, FIPS 140-2, FIPS 140-3, NIST SP 800-207, NIST SP 800-53 | Enable SSL\_VERSION\_TLS1\_3 in the SSL/TLS profile. TLS 1.3 is a prerequisite for ML-KEM key exchange. |
| P3 (90 days) | Medium | WAF-04 WAF CRS ruleset outdated (&gt; 12 months) | vs-06 | DoD ZT RA 2.0, GDPR, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Update to the latest CRS (Templates &gt; WAF &gt; CRS), or turn on Enable CRS auto-update in the WAF policy (wafpolicy.auto\_update\_crs), which needs Cloud Services. |
| P3 (90 days) | Medium | BKD-01 Backend traffic is not encrypted, or the server is not verified | vs-04, vs-02, vs-06 | DoD ZT RA 2.0, HIPAA, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Attach an SSL profile to the pool (pool.ssl\_profile\_ref) so traffic is re-encrypted, and a PKI profile (pool.pki\_profile\_ref) so the Service Engine checks the server certificate. |
| P3 (90 days) | Medium | PQC-01 No post-quantum (ML-KEM) key exchange configured | vs-04, vs-02, vs-06 | CNSA 2.0, DoD ZT RA 2.0, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Set EC Named Curve on the SSL/TLS profile to a hybrid list, e.g. 'X25519MLKEM768:SecP384r1MLKEM1024:x25519:P-384' (HSM deployments: x25519\_mlkem768 style). Requires TLS 1.3 and Avi 31.2.1+; not supported with FIPS mode or Intel QAT. A wrong string faults the VS: test on a cloned profile first. |
| P3 (90 days) | Medium | BOT-01 No bot management policy | vs-04, vs-02, vs-06, vs-05 | DoD ZT RA 2.0, NIST SP 800-207, NIST SP 800-53, PCI-DSS 4.0.1 | Attach a Bot Detection policy with IP reputation, IP location and user-agent detectors enabled. |
| P3 (90 days) | Medium | GDP-01 Logs may capture personal data without field masking | vs-06 | DoD ZT RA 2.0, GDPR, HIPAA, PCI-DSS 4.0.1 | Add a sensitive log profile to the analytics profile to mask Authorization/Cookie headers, query parameters and WAF matched data. |
| P3 (90 days) | Medium | DOS-01 No rate limiting / DoS controls | vs-02, vs-06 | HIPAA, NIST SP 800-53, PCI-DSS 4.0.1 | Configure rate limits in the application profile DoS/RL settings or an HTTP security policy rate-limit rule, or a rate-limit rule in a network security policy. Allow and deny rules alone do not count. |
| P4 (planned) | Low | PLT-01 Controller FIPS mode disabled | vs-03, vs-04, vs-02, vs-06, vs-05 | DoD ZT RA 2.0, FIPS 140-2, FIPS 140-3, NIST SP 800-53 | Enable FIPS mode only where FIPS operation is mandated. Note: Avi 32.1 does not support PQC KEM/ML-DSA in FIPS mode, so FIPS and CNSA 2.0 PQC goals currently conflict on the same deployment. |
| P4 (planned) | Low | AUT-01 No VS-level authentication (zero trust) | vs-03, vs-04, vs-02, vs-06 | DoD ZT RA 2.0, HIPAA, NIST SP 800-207, NIST SP 800-53 | Consider SSO/SAML/OAuth, JWT validation or mTLS at the VS for applications not handling their own auth. |
| P4 (planned) | Low | API-04 API traffic seen but no OpenAPI baseline (SOZA cannot be fully classified) | vs-03, vs-04, vs-06 | DoD ZT RA 2.0, NIST SP 800-53, PCI-DSS 4.0.1 | Provide the OpenAPI spec (--openapi-spec VS=FILE) or enable Avi WAAP API discovery for full classification. |
| P4 (planned) | Low | TRN-03 Secure/HttpOnly cookie flags not enforced | vs-02, vs-06 | GDPR, NIST SP 800-53, PCI-DSS 4.0.1 | Enable secure\_cookie\_enabled and httponly\_enabled in the HTTP application profile. |
| P4 (planned) | Low | API-03 Orphaned APIs (documented, no traffic) | vs-05 | DoD ZT RA 2.0, NIST SP 800-53, PCI-DSS 4.0.1 | Remove orphaned endpoints from the specification and backend, or confirm they are still required. |
| P4 (planned) | Low | WAF-05 WAF paranoia level LOW | vs-06 | DoD ZT RA 2.0, NIST SP 800-53, PCI-DSS 4.0.1 | Raise paranoia\_level to MEDIUM or HIGH for sensitive applications and tune exceptions. |
| P4 (planned) | Low | WAF-06 No positive security model or application learning | vs-06 | DoD ZT RA 2.0, NIST SP 800-207, NIST SP 800-53 | Enable Application Learning and the Positive Security Model (PSM) groups for known-good request profiles. |
| P4 (planned) | Low | CRT-05 Certificate key below CNSA 1.0 strength (RSA &lt; 3072 / EC &lt; P-384) | vs-02, vs-06 | CNSA 1.0, DoD ZT RA 2.0 | Reissue with ECDSA P-384 or RSA 3072+. |
| P4 (planned) | Low | CRY-06 No CNSA 1.0 suite (AES-256-GCM/SHA-384 with P-384 or RSA-3072) | vs-02, vs-06 | CNSA 1.0, DoD ZT RA 2.0 | Offer ECDHE-ECDSA-AES256-GCM-SHA384 / TLS\_AES\_256\_GCM\_SHA384 with P-384 curve and a P-384 or RSA-3072 certificate. |
| P4 (planned) | Low | CRY-07 TLS 1.3 0-RTT early data enabled | vs-04, vs-06 | NIST SP 800-53, PCI-DSS 4.0.1 | Disable enable\_early\_data in the SSL profile unless every 0-RTT request path is idempotent. |
| P4 (planned) | Low | PQC-03 No usable ML-DSA-87 (CNSA 2.0) certificate | vs-03, vs-04, vs-02, vs-06 | CNSA 2.0 | Create an MLDSA certificate (Templates &gt; SSL/TLS Certificate, Algorithm MLDSA, Key Size MLDSA87), attach it alongside the ECDSA/RSA certificate, and list MLDSA87 before the classical algorithm in the profile Signature Algorithm (for example MLDSA87:ECDSA+SHA384). Client support as of December 2026: macOS and Safari cannot trust ML-DSA certificates, Windows 11 needs current updates and your own root, and public CAs do not issue them. Until your clients support ML-DSA, keep an ECDSA or RSA certificate attached and protect traffic with hybrid key exchange (X25519MLKEM768). Hybrid key exchange protects confidentiality; it does not replace the certificate. |
| P4 (planned) | Info | PQC-04 Low post-quantum adoption in observed handshakes | vs-06 | CNSA 2.0 | Use logs (filter by key exchange / cipher) to find clients without ML-KEM support and plan upgrades. |

### All findings

| Severity | Check | VS | Evidence |
|---|---|---|---|
| Critical | API-01 API endpoints with no authentication signal | vs-05 | 1 endpoint(s): /api/v2/res-03/res-11 |
| Critical | CRT-01 Certificate expired or nearing expiration | vs-02 | cert-01: -6 days (2026-12-18) |
| Critical | CRT-02 Weak certificate key | vs-02 | cert-01: RSA 1024 |
| Critical | CRY-01 Deprecated TLS/SSL versions enabled | vs-02 | Enabled: TLSv1.0, TLSv1.1, TLSv1.2 (profile sslprofile-01) |
| Critical | WAF-01 No WAF policy on HTTP virtual service | vs-04 | WAF policy: none |
| Critical | WAF-01 No WAF policy on HTTP virtual service | vs-02 | WAF policy: none |
| High | API-01 API endpoints with no authentication signal | vs-03 | 2 endpoint(s): /api/v2/res-02/res-03, /api/res-04/res-05 |
| High | API-01 API endpoints with no authentication signal | vs-04 | 3 endpoint(s): /apis/res-06, /api/v1/res-07, /api/v1/res-08 |
| High | API-01 API endpoints with no authentication signal | vs-06 | 1 endpoint(s): /api/res-15/{id} |
| High | API-02 Shadow or Zombie APIs receiving traffic | vs-03 | Shadow: 0; Zombie: 1 (source: Application logs (derived)) |
| High | API-02 Shadow or Zombie APIs receiving traffic | vs-05 | Shadow: 1; Zombie: 1 (source: Avi WAAP API discovery (native)) |
| High | CRT-03 Weak certificate signature hash (SHA-1/MD5) | vs-02 | cert-01: sha1WithRSAEncryption |
| High | CRY-04 Weak or legacy cipher suites enabled (3DES, non-PFS, CBC) | vs-02 | Weak: AES128-SHA, AES256-SHA, DES-CBC3-SHA; legacy CBC: ECDHE-RSA-AES256-SHA |
| High | CRY-08 Deprecated TLS observed in live traffic | vs-02 | 8.1% of 44,810 handshakes used TLS 1.1 or older in the window |
| High | TRN-01 Plain HTTP listener without HTTPS redirect | vs-02 | Plain ports: \[80\]; redirect: False |
| High | TRN-01 Plain HTTP listener without HTTPS redirect | vs-06 | Plain ports: \[80\]; redirect: False |
| High | WAF-02 WAF in detection-only mode | vs-06 | Mode: DETECTION\_ONLY |
| High | WAF-03 Critical CRS rule groups disabled or low coverage | vs-06 | Coverage 78.5% (50 of 233 rules disabled); critical groups disabled: CRS\_942\_Application\_Attack\_SQLI |
| Medium | BKD-01 Backend traffic is not encrypted, or the server is not verified | vs-02 | Unencrypted pools: pool-02; encrypted without a server certificate check: none |
| Medium | BKD-01 Backend traffic is not encrypted, or the server is not verified | vs-06 | Unencrypted pools: pool-06; encrypted without a server certificate check: none |
| Medium | BOT-01 No bot management policy | vs-04 | Bot policy: none; detectors enabled: 0/3 |
| Medium | BOT-01 No bot management policy | vs-02 | Bot policy: none; detectors enabled: 0/3 |
| Medium | BOT-01 No bot management policy | vs-06 | Bot policy: none; detectors enabled: 0/3 |
| Medium | BOT-01 No bot management policy | vs-05 | Bot policy: botpolicy-02; detectors enabled: 1/3 |
| Medium | CRT-01 Certificate expired or nearing expiration | vs-06 | cert-06: 11 days (2027-01-04) |
| Medium | CRT-04 Self-signed certificate on virtual service | vs-02 | Self-signed: cert-01 |
| Medium | CRY-02 TLS 1.3 not enabled | vs-02 | TLS 1.3 not enabled on sslprofile-01 |
| Medium | CRY-04 Weak or legacy cipher suites enabled (3DES, non-PFS, CBC) | vs-04 | Weak: none; legacy CBC: ECDHE-ECDSA-AES128-SHA256, ECDHE-RSA-AES128-SHA256 |
| Medium | CRY-04 Weak or legacy cipher suites enabled (3DES, non-PFS, CBC) | vs-06 | Weak: none; legacy CBC: ECDHE-ECDSA-AES128-SHA256, ECDHE-RSA-AES128-SHA256 |
| Medium | CRY-05 Non-FIPS-approved cipher suites enabled | vs-04 | Non-approved: ECDHE-ECDSA-CHACHA20-POLY1305, ECDHE-RSA-CHACHA20-POLY1305, TLS\_CHACHA20\_POLY1305\_SHA256 |
| Medium | CRY-05 Non-FIPS-approved cipher suites enabled | vs-02 | Non-approved: AES128-SHA, AES256-SHA, DES-CBC3-SHA |
| Medium | CRY-05 Non-FIPS-approved cipher suites enabled | vs-06 | Non-approved: ECDHE-ECDSA-CHACHA20-POLY1305, ECDHE-RSA-CHACHA20-POLY1305, TLS\_CHACHA20\_POLY1305\_SHA256 |
| Medium | DOS-01 No rate limiting / DoS controls | vs-02 | Rate limiters: none; NSP: none |
| Medium | DOS-01 No rate limiting / DoS controls | vs-06 | Rate limiters: none; NSP: none |
| Medium | GDP-01 Logs may capture personal data without field masking | vs-06 | Masking rules: 0; all headers logged: True |
| Medium | LOG-01 Non-significant logs off (only errors are logged) | vs-04 | Non-significant logs: off |
| Medium | LOG-01 Non-significant logs off (only errors are logged) | vs-02 | Non-significant logs: off |
| Medium | LOG-02 No external log streaming (retention cannot be verified) | vs-04 | Streaming target: none |
| Medium | LOG-02 No external log streaming (retention cannot be verified) | vs-02 | Streaming target: none |
| Medium | LOG-02 No external log streaming (retention cannot be verified) | vs-06 | Streaming target: none |
| Medium | PQC-01 No post-quantum (ML-KEM) key exchange configured | vs-04 | EC Named Curve: auto; PQC readiness: PQC-Capable (TLS 1.3, no ML-KEM configured) |
| Medium | PQC-01 No post-quantum (ML-KEM) key exchange configured | vs-02 | EC Named Curve: auto; PQC readiness: Not Ready (no TLS 1.3) |
| Medium | PQC-01 No post-quantum (ML-KEM) key exchange configured | vs-06 | EC Named Curve: auto; PQC readiness: PQC-Capable (TLS 1.3, no ML-KEM configured) |
| Medium | TRN-02 HSTS not enabled or shorter than 365 days | vs-02 | HSTS: off |
| Medium | TRN-02 HSTS not enabled or shorter than 365 days | vs-06 | HSTS: off |
| Medium | WAF-04 WAF CRS ruleset outdated (&gt; 12 months) | vs-06 | CRS-2023-1 (~1408 days old) |
| Low | API-03 Orphaned APIs (documented, no traffic) | vs-05 | Orphan: 1 |
| Low | API-04 API traffic seen but no OpenAPI baseline (SOZA cannot be fully classified) | vs-03 | 5 endpoint(s) without spec baseline |
| Low | API-04 API traffic seen but no OpenAPI baseline (SOZA cannot be fully classified) | vs-04 | 3 endpoint(s) without spec baseline |
| Low | API-04 API traffic seen but no OpenAPI baseline (SOZA cannot be fully classified) | vs-06 | 2 endpoint(s) without spec baseline |
| Low | AUT-01 No VS-level authentication (zero trust) | vs-03 | Mechanisms: none |
| Low | AUT-01 No VS-level authentication (zero trust) | vs-04 | Mechanisms: none |
| Low | AUT-01 No VS-level authentication (zero trust) | vs-02 | Mechanisms: none |
| Low | AUT-01 No VS-level authentication (zero trust) | vs-06 | Mechanisms: none |
| Low | BKD-01 Backend traffic is not encrypted, or the server is not verified | vs-04 | Unencrypted pools: none; encrypted without a server certificate check: pool-04 |
| Low | CRT-05 Certificate key below CNSA 1.0 strength (RSA &lt; 3072 / EC &lt; P-384) | vs-02 | Below CNSA 1.0: cert-01 |
| Low | CRT-05 Certificate key below CNSA 1.0 strength (RSA &lt; 3072 / EC &lt; P-384) | vs-06 | Below CNSA 1.0: cert-06 |
| Low | CRY-06 No CNSA 1.0 suite (AES-256-GCM/SHA-384 with P-384 or RSA-3072) | vs-02 | CNSA1 suites: none; P-384/RSA-3072 cert: False |
| Low | CRY-06 No CNSA 1.0 suite (AES-256-GCM/SHA-384 with P-384 or RSA-3072) | vs-06 | CNSA1 suites: ECDHE-ECDSA-AES256-GCM-SHA384, ECDHE-RSA-AES256-GCM-SHA384, TLS\_AES\_256\_GCM\_SHA384; P-384/RSA-3072 cert: False |
| Low | CRY-07 TLS 1.3 0-RTT early data enabled | vs-04 | 0-RTT early data enabled |
| Low | CRY-07 TLS 1.3 0-RTT early data enabled | vs-06 | 0-RTT early data enabled |
| Low | PLT-01 Controller FIPS mode disabled | vs-03 | systemconfiguration.fips\_mode = False |
| Low | PLT-01 Controller FIPS mode disabled | vs-04 | systemconfiguration.fips\_mode = False |
| Low | PLT-01 Controller FIPS mode disabled | vs-02 | systemconfiguration.fips\_mode = False |
| Low | PLT-01 Controller FIPS mode disabled | vs-06 | systemconfiguration.fips\_mode = False |
| Low | PLT-01 Controller FIPS mode disabled | vs-05 | systemconfiguration.fips\_mode = False |
| Low | PQC-03 No usable ML-DSA-87 (CNSA 2.0) certificate | vs-03 | ML-DSA certificates: none |
| Low | PQC-03 No usable ML-DSA-87 (CNSA 2.0) certificate | vs-04 | ML-DSA certificates: none |
| Low | PQC-03 No usable ML-DSA-87 (CNSA 2.0) certificate | vs-02 | ML-DSA certificates: none |
| Low | PQC-03 No usable ML-DSA-87 (CNSA 2.0) certificate | vs-06 | ML-DSA certificates: none |
| Low | TRN-03 Secure/HttpOnly cookie flags not enforced | vs-02 | Secure: False; HttpOnly: False |
| Low | TRN-03 Secure/HttpOnly cookie flags not enforced | vs-06 | Secure: False; HttpOnly: False |
| Low | WAF-05 WAF paranoia level LOW | vs-06 | Paranoia: LOW |
| Low | WAF-06 No positive security model or application learning | vs-06 | PSM: False; learning: False |
| Info | PQC-04 Low post-quantum adoption in observed handshakes | vs-06 | 0.0% of handshakes used an ML-KEM group (log field ssl\_key\_exchange) |

## Appendix: method

Configuration is point-in-time at report generation. Traffic statistics (TLS versions, ciphers, key exchange, WAF events, URI paths, DoS metrics) cover the selected window and are limited by the controller's log retention. API authentication status derived from logs is heuristic (VS-level auth config, or 401/403 responses observed per endpoint) and should be verified.
