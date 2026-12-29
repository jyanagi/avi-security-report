# Executive Summary: Web &amp; Application Security

*6 virtual service(s) \| Tenants: All Tenants \| Clouds: All Clouds \| Window: Last 7 Days \| Controller: https://controller.example (v32.1.4)*

*Generated 2026-12-29 22:07 UTC. Profile: Custom. Frameworks: CNSA 1.0, CNSA 2.0, FIPS 140-3, FIPS 140-2, GDPR, HIPAA, PCI-DSS 4.0.1, NIST SP 800-207, DoD ZT RA 2.0, NIST SP 800-53*

> **SANITIZED: tenant, cloud, virtual service, host, IP, certificate, policy and API path identifiers are replaced with consistent placeholders.**

**Action required: 6 critical finding(s) across 3 of 6 virtual service(s) need immediate remediation.**

**Security posture: 65/100 (Medium)**

**PQC readiness: 45/100 (Low)**

| Security posture | Critical | High | PQC key exchange | Compliance | Certificates |
|---|---|---|---|---|---|
| 65/100 (Medium) | 6 findings | 12 findings | 2/5 TLS services | 64.2% average alignment | 2 expired or expiring |

## Key messages

- Overall security posture is Medium (65/100) across 6 virtual service(s): 6 critical, 12 high and 28 medium findings.
- Post-quantum readiness: 2 of 5 TLS services offer ML-KEM key exchange and 2 reach the CNSA 2.0 ML-KEM-1024 level. 1 service(s) cannot negotiate PQC because TLS 1.3 is disabled.
- Compliance alignment averages 64.2% across 10 framework(s); weakest is NIST SP 800-53 (57.4%), strongest is GDPR (72.7%).
- Certificates: 1 expired and 1 expiring within the warning window out of 6 in use.
- Application exposure: 2 web service(s) have no WAF; 7 API endpoint(s) show no authentication; 3 Shadow or Zombie API(s) are receiving traffic.
- Software: 1 Service Engine(s): se-01 run a version affected by a published security advisory. Other versions need a patch check. The overview lists the versions and fixes.
- Evidence needed: PQC-01, WAF-02 cannot be settled from the configuration alone. The compliance section lists what to show.

## Recommended projects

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


## Compliance scorecard

| Framework | Status | Alignment | Open gaps |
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

## Virtual service risk

| Virtual service | Tenant | Security posture | Critical | High | PQC | Most severe issue |
|---|---|---|---|---|---|---|
| vs-02 | admin | 8 (Low) | 4 | 4 | Not ready | Certificate expired or nearing expiration |
| vs-06 | tenant-03 | 56 (Medium) | 0 | 4 | TLS 1.3 only | API endpoints with no authentication signal |
| vs-04 | tenant-01 | 66 (Medium) | 1 | 1 | TLS 1.3 only | No WAF policy on HTTP virtual service |
| vs-05 | tenant-02 | 76 (Medium) | 1 | 1 | CNSA 2.0 | API endpoints with no authentication signal |
| vs-03 | tenant-01 | 85 (High) | 0 | 2 | CNSA 2.0 KEM | API endpoints with no authentication signal |
| vs-01 | admin | 100 (High) | 0 | 0 | n/a | No open findings |

## Top priorities

| Priority | Timing | Issue | Services | Action |
|---|---|---|---|---|
| P1 | immediate | Outdated TLS or SSL versions enabled | 1 | Templates &gt; Security &gt; SSL/TLS Profile: disable SSLv3, TLS 1.0 and TLS 1.1 (API: sslprofile.accepted\_versions = \[SSL\_VERSION\_TLS1\_2, SSL\_VERSION\_TLS1\_3\]). |
| P1 | immediate | Weak certificate key | 1 | Reissue with RSA 3072+ or ECDSA P-384 (CNSA 1.0) or ML-DSA-87 (CNSA 2.0). |
| P1 | immediate | API endpoints with no authentication signal | 4 | Enforce authentication (JWT validation, SSO/OAuth, mTLS) at the VS or per path via API Protection policy |
| P1 | immediate | Certificate expired or nearing expiration | 2 | Renew and replace the certificate |
| P1 | immediate | No WAF policy on HTTP virtual service | 2 | Attach a WAF policy with the current CRS. |
| P1 | immediate | Weak or legacy cipher suites enabled (3DES, CBC, no forward secrecy) | 3 | Remove 3DES and static-RSA key exchange ciphers |

*Technical detail, evidence and full remediation steps: avi\_full\_security\_report\_sanitized.pdf*
