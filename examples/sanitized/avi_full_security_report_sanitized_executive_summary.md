# Executive Summary: Application and Web Security

*6 virtual service(s) \| Tenants: All Tenants \| Clouds: All Clouds \| Window: Last 7 Days \| Controller: https://controller.example (v32.1.4)*

*Generated 2026-12-16 01:55 UTC. Frameworks: CNSA 1.0, CNSA 2.0, FIPS 140-3, FIPS 140-2, GDPR, HIPAA, PCI-DSS 4.0, NIST SP 800-207, DoD ZT RA 2.0, NIST SP 800-53*

> **SANITIZED: tenant, cloud, virtual service, host, IP, certificate, policy and API path identifiers are replaced with consistent placeholders.**

**Action required: 6 critical finding(s) across 3 of 6 virtual service(s) need immediate remediation.**

**Security posture: 62/100 (Medium)**

**PQC readiness: 45/100 (Low)**

| Security posture | Critical | High | PQC key exchange | Compliance | Certificates |
|---|---|---|---|---|---|
| 62/100 (Medium) | 6 findings | 12 findings | 2/5 TLS services | 61.3% average alignment | 2 expired or expiring |

## Key messages

- Overall security posture is Medium (62/100) across 6 virtual service(s): 6 critical, 12 high and 28 medium findings.
- Post-quantum readiness: 2 of 5 TLS services offer ML-KEM key exchange and 2 reach the CNSA 2.0 ML-KEM-1024 level. 1 service(s) cannot negotiate PQC because TLS 1.3 is disabled.
- Compliance alignment averages 61.3% across 10 framework(s); weakest is NIST SP 800-53 (54.7%), strongest is CNSA 1.0 (70.0%).
- Certificates: 1 expired and 1 expiring within the warning window out of 6 in use.
- Application exposure: 2 web service(s) have no WAF; 7 API endpoint(s) show no authentication; 3 Shadow or Zombie API(s) are receiving traffic.

## Recommended projects

| Project | Checks passing | Services affected | Most severe | Key metrics |
|---|---|---|---|---|
| Adopt Post-Quantum Cryptography | 11/20 | 4 | Medium | TLS services without ML-KEM key exchange: 3/5; Without an ML-DSA certificate: 4/5 |
| Retire Legacy TLS and Weak Ciphers | 22/39 | 3 | Critical | TLS services allowing TLS 1.1 or older: 1/5; Insecure or weak cipher suites enabled: 3 |
| Harden Certificates | 18/25 | 2 | Critical | Expired certificates: 1/6; Expiring within warning window: 1/6 |
| Enforce Web Application Firewall Protection | 13/20 | 3 | Critical | HTTP services without a WAF policy: 2/5; WAF in detection-only mode: 1/3 |
| Secure API Endpoints | 7/21 | 5 | Critical | Endpoints without an authentication signal: 7/17; Shadow or Zombie APIs receiving traffic: 3/17 |
| Strengthen Bot and DDoS Defenses | 4/10 | 4 | Medium | HTTP services without bot management: 3/5; Services without rate limiting or DoS controls: 2/5 |
| Enforce Secure Transport | 12/20 | 2 | High | Plain HTTP without HTTPS redirect: 2/5; HSTS disabled: 2/5 |
| Improve Logging and Visibility | 7/13 | 3 | Medium | Services without full client logs: 2/5; Services without external log streaming: 3/5 |


## Compliance scorecard

| Framework | Status | Alignment | Open gaps |
|---|---|---|---|
| CNSA 1.0 | Partial | 70.0% | 5 |
| CNSA 2.0 | Partial | 65.0% | 7 |
| FIPS 140-3 | Partial | 64.4% | 8 |
| FIPS 140-2 | Partial | 62.5% | 7 |
| GDPR | Partial | 63.3% | 19 |
| HIPAA | Partial | 60.0% | 22 |
| PCI-DSS 4.0 | Gap | 58.5% | 28 |
| NIST SP 800-207 | Gap | 59.1% | 23 |
| DoD ZT RA 2.0 | Gap | 55.6% | 32 |
| NIST SP 800-53 | Gap | 54.7% | 32 |

## Virtual service risk

| Virtual service | Tenant | Security posture | Critical | High | PQC | Most severe issue |
|---|---|---|---|---|---|---|
| vs-02 | admin | 4 (Low) | 4 | 4 | Not ready | Certificate expired or nearing expiration |
| vs-06 | tenant-03 | 47 (Low) | 0 | 4 | TLS 1.3 only | API endpoints with no authentication signal |
| vs-04 | tenant-01 | 64 (Medium) | 1 | 1 | TLS 1.3 only | No WAF policy on HTTP virtual service |
| vs-05 | tenant-02 | 75 (Medium) | 1 | 1 | CNSA 2.0 | API endpoints with no authentication signal |
| vs-03 | tenant-01 | 84 (High) | 0 | 2 | CNSA 2.0 KEM | API endpoints with no authentication signal |
| vs-01 | admin | 100 (High) | 0 | 0 | n/a | No open findings |

## Top priorities

| Priority | Timing | Issue | Services | Action |
|---|---|---|---|---|
| P1 | immediate | Deprecated TLS/SSL versions enabled | 1 | Templates &gt; Security &gt; SSL/TLS Profile: disable SSLv3, TLS 1.0 and TLS 1.1 (API: sslprofile.accepted\_versions = \[SSL\_VERSION\_TLS1\_2, SSL\_VERSION\_TLS1\_3\]). |
| P1 | immediate | Weak certificate key | 1 | Reissue with RSA 3072+ or ECDSA P-384 (CNSA 1.0) or ML-DSA-87 (CNSA 2.0). |
| P1 | immediate | API endpoints with no authentication signal | 4 | Enforce authentication (JWT validation, SSO/OAuth, mTLS) at the VS or per path via API Protection policy |
| P1 | immediate | Certificate expired or nearing expiration | 2 | Renew and replace the certificate |
| P1 | immediate | No WAF policy on HTTP virtual service | 2 | Attach a WAF policy (Applications &gt; Virtual Services &gt; Policies &gt; WAF) using the current CRS |
| P1 | immediate | Weak or legacy cipher suites enabled (3DES, non-PFS, CBC) | 3 | Remove 3DES and static-RSA key exchange ciphers |

*Technical detail, evidence and full remediation steps: avi\_full\_security\_report\_sanitized.pdf*
