# VMware Avi Security Assessment Report: Platform Security: VMware STIG Readiness Guide

*Generated 2026-12-23 20:55 UTC by avi_security_report.py v1.2.0-rc.1*

## 1. Executive Summary

How the Avi Controller and Service Engines compare with the VMware STIG Readiness Guide.

| Item | Value |
|---|---|
| Baseline | VMware Avi Load Balancer Controller and Service Engine STIG Readiness Guides, V1R1, 10 Oct 2023 |
| Controller | https://avi-demo.lab |
| Avi version | 32.1.4 |
| FIPS mode | Disabled |
| Virtual services | 6 |

**Platform Security Score: 38/100**

| Area | Results passing |
|---|---|
| Management Access | 2/6 |
| Accounts and Authentication | 3/7 |
| Logging, SNMP and Time | 0/3 |
| Backup and Software | 1/2 |
| Service Engines and Virtual Services | 17/31 |

**Action required: 3 CAT I result(s) are open.**

- The Platform Security Score is 38/100 (Low): 23 of 49 results pass.
- The weakest area is Logging, SNMP and Time, with 0 of 3 results passing.
- 4 result(s) need a person: the configuration alone cannot settle them. They do not count in the score.
- The Readiness Guide was written for Avi 31.x and this Controller runs 32.1.4. Some settings moved; the checks read both forms.

## 2. Results Overview

- Results open: **26**
- CAT I open: **3**
- CAT II open: **23**
- Results that need review: **4**

Results by status (total 59): Not a finding 23, Open 26, Not reviewed 4, Not applicable 6

**Results by Area**

| Area | Not a finding | Open | Not reviewed | Not applicable | Most severe |
|---|---|---|---|---|---|
| Management Access | 2 | 4 | 0 | 0 | CAT I |
| Accounts and Authentication | 3 | 4 | 2 | 0 | CAT II |
| Logging, SNMP and Time | 0 | 3 | 1 | 0 | CAT II |
| Backup and Software | 1 | 1 | 0 | 0 | CAT I |
| Service Engines and Virtual Services | 17 | 14 | 1 | 6 | CAT I |

*The Readiness Guide is a draft written for Avi 31.x. It is not a DISA-published STIG, and this report is not an authorization decision. CAT I, II and III are the guide's high, medium and low severities.*

## 3. Results by Area

### 3.1 Management Access

Who can reach the management interfaces, and how those connections are protected.

| Check | Severity | Found | Expected | Result |
|---|---|---|---|---|
| NALB-CO-000094 Portal certificate authority | CAT II | System-Default-Portal-Cert, self-signed | Issued by an approved certificate authority | Open |
| NALB-CO-000013 DoD notice and consent banner | CAT II | Login banner: set, but not the DoD text | Standard Mandatory DoD Notice and Consent Banner | Open |
| NALB-CO-000052 Management session timeout | CAT I | Session timeout: 15 minutes | 10 minutes or less | Open |
| NALB-CO-000034 HTTP access to the portal | CAT I | HTTP access: off | Off | Not a finding |
| NALB-CO-000088 Basic authentication to the API | CAT II | Basic authentication: off | Off | Not a finding |
| NALB-CO-000097 SSH ciphers | CAT II | SSH ciphers: aes128-ctr, aes256-ctr, aes256-cbc | Only aes128-ctr and aes256-ctr | Open |

**How to fix it**

- **NALB-CO-000052 Management session timeout** (Controller): User menu &gt; My Account: set Session Timeout to 10.
- **NALB-CO-000013 DoD notice and consent banner** (Controller): Administration &gt; System Settings &gt; Access: paste the Standard Mandatory DoD Notice and Consent Banner into Login Banner.
- **NALB-CO-000094 Portal certificate authority** (Controller): Templates &gt; Security &gt; SSL/TLS Certificates: import a certificate from an approved CA, then select it under Administration &gt; System Settings &gt; Access.
- **NALB-CO-000097 SSH ciphers** (Controller): Administration &gt; System Settings &gt; Access: set Allowed Ciphers to aes128-ctr,aes256-ctr.

### 3.2 Accounts and Authentication

How administrators sign in, what they can do, and how local accounts are protected.

| Check | Severity | Found | Expected | Result |
|---|---|---|---|---|
| NALB-CO-000079 Account lock timeout | CAT II | Account lock timeout: 30 | 0 (locked until an administrator unlocks the account) | Open |
| NALB-CO-000001 Concurrent administrator sessions | CAT II | Max concurrent sessions: 0 (unlimited) | 5 or fewer | Open |
| NALB-CO-000010 User roles | CAT I | 3 local user(s); super users: admin, jsmith | Every user has only an authorized role and tenant | Not reviewed |
| NALB-CO-000015 Remote sign-in with multi-factor authentication | CAT II | Remote authentication is on (1 profile(s)) | Remote authentication through an identity provider that enforces MFA | Not reviewed |
| NALB-CO-000040 Password complexity | CAT II | Uppercase, lowercase, digit and special characters are required | Password strength check on | Not a finding |
| NALB-CO-000035 Local accounts | CAT II | Local accounts besides admin: jsmith, backup-svc | Only the local account admin | Open |
| NALB-CO-000039 Password length | CAT II | Minimum password length: 12 | 15 characters or more | Open |
| NALB-CO-000012 Invalid sign-in attempts | CAT II | Failed sign-ins before lockout: 3 | 3 or fewer | Not a finding |
| NALB-CO-000099 Credential expiry | CAT II | Credentials expire after: 90 days | 90 days or less | Not a finding |

**How to fix it**

- **NALB-CO-000001 Concurrent administrator sessions** (Controller): Administration &gt; Accounts &gt; User Profiles &gt; Default-User-Account-Profile: set Max Concurrent Sessions to 5. Assign this profile to every local user.
- **NALB-CO-000035 Local accounts** (Controller): Administration &gt; Accounts &gt; Users: delete every local user except admin.
- **NALB-CO-000039 Password length** (Controller): Controller shell: configure systemconfiguration &gt; portal\_configuration &gt; minimum\_password\_length 15. On 32.1, set the minimum length in the user account profile.
- **NALB-CO-000079 Account lock timeout** (Controller): Administration &gt; Accounts &gt; User Profiles &gt; Default-User-Account-Profile: set Account Lock Timeout to 0. Assign this profile to every local user.

### 3.3 Logging, SNMP and Time

Whether events leave the Controller in time to be useful, with clocks you can trust.

| Check | Severity | Found | Expected | Result |
|---|---|---|---|---|
| NALB-CO-000067 Redundant time sources | CAT II | NTP servers: ntp1.demo.lab, ntp2.demo.lab | Two or more authoritative NTP servers | Not reviewed |
| NALB-CO-000074 NTP authentication | CAT II | NTP servers without a key: ntp1.demo.lab, ntp2.demo.lab | Every NTP server uses an authentication key | Open |
| NALB-CO-000087 Audit records sent to syslog | CAT II | Syslog servers: siem.demo.lab; action Syslog-System has no syslog server | Syslog-Config and Syslog-System actions and events send to an approved syslog server | Open |
| NALB-CO-000073 SNMP authentication | CAT II | SNMP v2 | SNMPv3 with an authentication type other than MD5 | Open |

**How to fix it**

- **NALB-CO-000073 SNMP authentication** (Controller): Administration &gt; System Settings &gt; SNMP: choose SNMP V3 and an Auth Type other than MD5.
- **NALB-CO-000074 NTP authentication** (Controller): Administration &gt; System Settings &gt; DNS/NTP: add trusted keys and give each NTP server its key number.
- **NALB-CO-000087 Audit records sent to syslog** (Controller): Operations &gt; Notifications &gt; Syslog: add the servers. Set them on the Syslog-Config and Syslog-System alert actions, and use those actions in Syslog-Config-Events and Syslog-System-Events.

### 3.4 Backup and Software

Whether the Controller can be restored, and whether it runs a fixed release.

| Check | Severity | Found | Expected | Result |
|---|---|---|---|---|
| NALB-CO-000092 Configuration backups | CAT II | Scheduled: yes; remote copy: remote server backup.demo.lab | Scheduled backups with a copy on a remote server | Not a finding |
| NALB-CO-000078 FIPS mode | CAT I | FIPS mode: off | On | Open |

**How to fix it**

- **NALB-CO-000078 FIPS mode** (Controller): Enable FIPS mode with the Controller upgrade package, after reviewing the feature limits. On Avi 32.1, post-quantum key exchange and ML-DSA do not work in FIPS mode.

### 3.5 Service Engines and Virtual Services

How the data plane is set up on each virtual service.

| Check | Severity | Found | Expected | Result |
|---|---|---|---|---|
| NALB-SE-000035 Unused virtual services | CAT II | 6 enabled virtual service(s): gslb-dns, legacy-intranet, acme-scm-web, k3s-ingress-gw, payments-api, patient-portal | Virtual services that are not in use are disabled | Not reviewed |
| NALB-SE-000042 OCSP stapling on CA certificates | CAT II | CA certificates without OCSP stapling: demo-lab-issuing-ca | On for every root and intermediate CA | Open |

**By virtual service**

| Check | Severity | Virtual service | Found | Result |
|---|---|---|---|---|
| NALB-SE-000004 WAF signature updates | CAT II | acme-scm-web | CRS auto-update: on | Not a finding |
| NALB-SE-000004 WAF signature updates | CAT II | gslb-dns | Not an HTTP virtual service | Not applicable |
| NALB-SE-000004 WAF signature updates | CAT II | k3s-ingress-gw | WAF policy: none | Open |
| NALB-SE-000004 WAF signature updates | CAT II | legacy-intranet | WAF policy: none | Open |
| NALB-SE-000004 WAF signature updates | CAT II | patient-portal | CRS auto-update: off | Open |
| NALB-SE-000004 WAF signature updates | CAT II | payments-api | CRS auto-update: on | Not a finding |
| NALB-SE-000018 TLS versions | CAT I | acme-scm-web | Accepted versions: TLSv1.2, TLSv1.3 | Not a finding |
| NALB-SE-000018 TLS versions | CAT I | gslb-dns | TLS is not enabled | Not applicable |
| NALB-SE-000018 TLS versions | CAT I | k3s-ingress-gw | Accepted versions: TLSv1.2, TLSv1.3 | Not a finding |
| NALB-SE-000018 TLS versions | CAT I | legacy-intranet | Accepted versions: TLSv1.0, TLSv1.1, TLSv1.2 | Open |
| NALB-SE-000018 TLS versions | CAT I | patient-portal | Accepted versions: TLSv1.2, TLSv1.3 | Not a finding |
| NALB-SE-000018 TLS versions | CAT I | payments-api | Accepted versions: TLSv1.3 | Not a finding |
| NALB-SE-000047 Idle connections | CAT II | acme-scm-web | TCP proxy: auto learn | Not a finding |
| NALB-SE-000047 Idle connections | CAT II | gslb-dns | The TCP/UDP profile is not a TCP proxy | Not applicable |
| NALB-SE-000047 Idle connections | CAT II | k3s-ingress-gw | TCP proxy: auto learn | Not a finding |
| NALB-SE-000047 Idle connections | CAT II | legacy-intranet | Idle duration: 3600 seconds | Open |
| NALB-SE-000047 Idle connections | CAT II | patient-portal | TCP proxy: auto learn | Not a finding |
| NALB-SE-000047 Idle connections | CAT II | payments-api | TCP proxy: auto learn | Not a finding |
| NALB-SE-000072 WAF injection signatures | CAT II | acme-scm-web | Disabled groups: none of the four | Not a finding |
| NALB-SE-000072 WAF injection signatures | CAT II | gslb-dns | Not an HTTP virtual service | Not applicable |
| NALB-SE-000072 WAF injection signatures | CAT II | k3s-ingress-gw | WAF policy: none | Open |
| NALB-SE-000072 WAF injection signatures | CAT II | legacy-intranet | WAF policy: none | Open |
| NALB-SE-000072 WAF injection signatures | CAT II | patient-portal | Disabled groups: 942 (SQLi) | Open |
| NALB-SE-000072 WAF injection signatures | CAT II | payments-api | Disabled groups: none of the four | Not a finding |
| NALB-SE-000073 WAF enforcement | CAT II | acme-scm-web | WAF mode: enforcement | Not a finding |
| NALB-SE-000073 WAF enforcement | CAT II | gslb-dns | Not an HTTP virtual service | Not applicable |
| NALB-SE-000073 WAF enforcement | CAT II | k3s-ingress-gw | WAF policy: none | Open |
| NALB-SE-000073 WAF enforcement | CAT II | legacy-intranet | WAF policy: none | Open |
| NALB-SE-000073 WAF enforcement | CAT II | patient-portal | WAF mode: detection | Open |
| NALB-SE-000073 WAF enforcement | CAT II | payments-api | WAF mode: enforcement | Not a finding |
| NALB-SE-000077 WAF policy assigned | CAT II | acme-scm-web | WAF policy: scm-waf-policy | Not a finding |
| NALB-SE-000077 WAF policy assigned | CAT II | gslb-dns | Not an HTTP virtual service | Not applicable |
| NALB-SE-000077 WAF policy assigned | CAT II | k3s-ingress-gw | WAF policy: none | Open |
| NALB-SE-000077 WAF policy assigned | CAT II | legacy-intranet | WAF policy: none | Open |
| NALB-SE-000077 WAF policy assigned | CAT II | patient-portal | WAF policy: portal-waf-policy | Not a finding |
| NALB-SE-000077 WAF policy assigned | CAT II | payments-api | WAF policy: payments-waf-policy | Not a finding |

**How to fix it**

- **NALB-SE-000018 TLS versions** (legacy-intranet): Applications &gt; Virtual Services &gt; SSL Profile: accept only TLS 1.2 and TLS 1.3.
- **NALB-SE-000004 WAF signature updates** (k3s-ingress-gw, legacy-intranet, patient-portal): Applications &gt; Virtual Services &gt; Settings &gt; Profiles &gt; WAF Policy &gt; Signatures: turn on Enable CRS auto-update.
- **NALB-SE-000042 OCSP stapling on CA certificates** (Controller): Templates &gt; Security &gt; SSL/TLS Certificates &gt; Root/Intermediate CA: turn on Enable OCSP Stapling. If your environment has no OCSP, mark this rule as not applicable in a risk policy.
- **NALB-SE-000047 Idle connections** (legacy-intranet): Applications &gt; Virtual Services &gt; TCP/UDP Profile &gt; TCP Proxy: choose Custom and an Idle Duration of 600 or less.
- **NALB-SE-000072 WAF injection signatures** (k3s-ingress-gw, legacy-intranet, patient-portal): Applications &gt; Virtual Services &gt; Settings &gt; Profiles &gt; WAF Policy &gt; Signatures: enable CRS groups 920, 931, 932 and 942.
- **NALB-SE-000073 WAF enforcement** (k3s-ingress-gw, legacy-intranet, patient-portal): Applications &gt; Virtual Services &gt; Settings &gt; Profiles &gt; WAF Policy: set the policy to enforcement mode after tuning.
- **NALB-SE-000077 WAF policy assigned** (k3s-ingress-gw, legacy-intranet): Applications &gt; Virtual Services &gt; Settings &gt; Profiles &gt; WAF Policy: select or create a WAF policy.

## 4. What You Need to Confirm

These results do not count in the score. Confirm each one, then record it with a risk policy or in your own system.

**Results a Person Has to Settle**

| Check | Severity | Where | What the tool saw | What to confirm |
|---|---|---|---|---|
| NALB-CO-000010 User roles | CAT I | Controller | 3 local user(s); super users: admin, jsmith | Compare each user's role and tenant with what was authorized, including the mapping rules for remote users. |
| NALB-CO-000015 Remote sign-in with multi-factor authentication | CAT II | Controller | Remote authentication is on (1 profile(s)) | Confirm that the identity provider enforces MFA for administrators. |
| NALB-CO-000067 Redundant time sources | CAT II | Controller | NTP servers: ntp1.demo.lab, ntp2.demo.lab | Confirm that these are authoritative time sources for your environment. |
| NALB-SE-000035 Unused virtual services | CAT II | Controller | 6 enabled virtual service(s): gslb-dns, legacy-intranet, acme-scm-web, k3s-ingress-gw, payments-api, patient-portal | Confirm that each one is still in use. |

## 5. Remediation

**Remediation Priorities**

| Priority | Severity | Finding | Where | How to fix it |
|---|---|---|---|---|
| P2 (30 days) | CAT I | NALB-CO-000052 Management session timeout | Controller | User menu &gt; My Account: set Session Timeout to 10. |
| P2 (30 days) | CAT I | NALB-CO-000078 FIPS mode | Controller | Enable FIPS mode with the Controller upgrade package, after reviewing the feature limits. On Avi 32.1, post-quantum key exchange and ML-DSA do not work in FIPS mode. |
| P2 (30 days) | CAT I | NALB-SE-000018 TLS versions | legacy-intranet | Applications &gt; Virtual Services &gt; SSL Profile: accept only TLS 1.2 and TLS 1.3. |
| P3 (90 days) | CAT II | NALB-SE-000004 WAF signature updates | k3s-ingress-gw, legacy-intranet, patient-portal | Applications &gt; Virtual Services &gt; Settings &gt; Profiles &gt; WAF Policy &gt; Signatures: turn on Enable CRS auto-update. |
| P3 (90 days) | CAT II | NALB-SE-000072 WAF injection signatures | k3s-ingress-gw, legacy-intranet, patient-portal | Applications &gt; Virtual Services &gt; Settings &gt; Profiles &gt; WAF Policy &gt; Signatures: enable CRS groups 920, 931, 932 and 942. |
| P3 (90 days) | CAT II | NALB-SE-000073 WAF enforcement | k3s-ingress-gw, legacy-intranet, patient-portal | Applications &gt; Virtual Services &gt; Settings &gt; Profiles &gt; WAF Policy: set the policy to enforcement mode after tuning. |
| P3 (90 days) | CAT II | NALB-SE-000077 WAF policy assigned | k3s-ingress-gw, legacy-intranet | Applications &gt; Virtual Services &gt; Settings &gt; Profiles &gt; WAF Policy: select or create a WAF policy. |
| P3 (90 days) | CAT II | NALB-CO-000001 Concurrent administrator sessions | Controller | Administration &gt; Accounts &gt; User Profiles &gt; Default-User-Account-Profile: set Max Concurrent Sessions to 5. Assign this profile to every local user. |
| P3 (90 days) | CAT II | NALB-CO-000013 DoD notice and consent banner | Controller | Administration &gt; System Settings &gt; Access: paste the Standard Mandatory DoD Notice and Consent Banner into Login Banner. |
| P3 (90 days) | CAT II | NALB-CO-000035 Local accounts | Controller | Administration &gt; Accounts &gt; Users: delete every local user except admin. |
| P3 (90 days) | CAT II | NALB-CO-000039 Password length | Controller | Controller shell: configure systemconfiguration &gt; portal\_configuration &gt; minimum\_password\_length 15. On 32.1, set the minimum length in the user account profile. |
| P3 (90 days) | CAT II | NALB-CO-000073 SNMP authentication | Controller | Administration &gt; System Settings &gt; SNMP: choose SNMP V3 and an Auth Type other than MD5. |
| P3 (90 days) | CAT II | NALB-CO-000074 NTP authentication | Controller | Administration &gt; System Settings &gt; DNS/NTP: add trusted keys and give each NTP server its key number. |
| P3 (90 days) | CAT II | NALB-CO-000079 Account lock timeout | Controller | Administration &gt; Accounts &gt; User Profiles &gt; Default-User-Account-Profile: set Account Lock Timeout to 0. Assign this profile to every local user. |
| P3 (90 days) | CAT II | NALB-CO-000087 Audit records sent to syslog | Controller | Operations &gt; Notifications &gt; Syslog: add the servers. Set them on the Syslog-Config and Syslog-System alert actions, and use those actions in Syslog-Config-Events and Syslog-System-Events. |
| P3 (90 days) | CAT II | NALB-CO-000094 Portal certificate authority | Controller | Templates &gt; Security &gt; SSL/TLS Certificates: import a certificate from an approved CA, then select it under Administration &gt; System Settings &gt; Access. |
| P3 (90 days) | CAT II | NALB-CO-000097 SSH ciphers | Controller | Administration &gt; System Settings &gt; Access: set Allowed Ciphers to aes128-ctr,aes256-ctr. |
| P3 (90 days) | CAT II | NALB-SE-000042 OCSP stapling on CA certificates | Controller | Templates &gt; Security &gt; SSL/TLS Certificates &gt; Root/Intermediate CA: turn on Enable OCSP Stapling. If your environment has no OCSP, mark this rule as not applicable in a risk policy. |
| P3 (90 days) | CAT II | NALB-SE-000047 Idle connections | legacy-intranet | Applications &gt; Virtual Services &gt; TCP/UDP Profile &gt; TCP Proxy: choose Custom and an Idle Duration of 600 or less. |

## Appendix A. Rule Reference

Source: VMware Avi Load Balancer Controller and Service Engine STIG Readiness Guides, V1R1, 10 Oct 2023. The Readiness Guide is a draft written for Avi 31.x. It is not a DISA-published STIG, and this report is not an authorization decision. CAT I, II and III are the guide's high, medium and low severities.

| Rule | CAT | Requirement | CCI | SRG |
|---|---|---|---|---|
| NALB-CO-000001 | CAT II | The VMware Avi Load Balancer Controller must limit the number of concurrent sessions to 5 for each administrator account and/or administrator account type. | CCI-000054 | SRG-APP-000001-NDM-000200 |
| NALB-CO-000010 | CAT I | The VMware Avi Load Balancer Controller must be configured to assign appropriate user roles. | CCI-000213 | SRG-APP-000033-NDM-000212 |
| NALB-CO-000012 | CAT II | The VMware Avi Load Balancer Controller must be configured to enforce the limit of three consecutive invalid logon attempts. | CCI-000044 | SRG-APP-000065-NDM-000214 |
| NALB-CO-000013 | CAT II | The VMware Avi Load Balancer Controller must display the Standard Mandatory DoD Notice and Consent Banner before granting access to the device. | CCI-000048 | SRG-APP-000068-NDM-000215 |
| NALB-CO-000015 | CAT II | The VMware Avi Load Balancer Controller must protect against an individual (or process acting on behalf of an individual) falsely denying having performed organization-defined actions to be covered by non- repudiation. | CCI-000166 | SRG-APP-000080-NDM-000220 |
| NALB-CO-000034 | CAT I | The VMware Avi Load Balancer Controller must disable HTTP access. | CCI-000382 | SRG-APP-000142-NDM-000245 |
| NALB-CO-000035 | CAT II | The VMware Avi Load Balancer Controller must be configured with only one local account to be used as the account of last resort in the event the authentication server is unavailable. | CCI-001358 | SRG-APP-000148-NDM-000346 |
| NALB-CO-000039 | CAT II | The VMware Avi Load Balancer Controller must enforce a minimum 15-character password length. | CCI-000205 | SRG-APP-000164-NDM-000252 |
| NALB-CO-000040 | CAT II | The VMware Avi Load Balancer Controller must enforce password complexity requirements. | CCI-000192 | SRG-APP-000166-NDM-000254 |
| NALB-CO-000052 | CAT I | The VMware Avi Load Balancer Controller must terminate all network connections associated with a device management session after 10 minutes of inactivity. | CCI-001133 | SRG-APP-000190-NDM-000267 |
| NALB-CO-000067 | CAT II | The VMware Avi Load Balancer Controller must be configured to synchronize internal information system clocks using redundant authoritative time sources. | CCI-001893 | SRG-APP-000373-NDM-000298 |
| NALB-CO-000073 | CAT II | The VMware Avi Load Balancer Controller must be configured to authenticate SNMP messages using a FIPS- validated Keyed-Hash Message Authentication Code (HMAC). | CCI-001967 | SRG-APP-000395-NDM-000310 |
| NALB-CO-000074 | CAT II | The VMware Avi Load Balancer Controller must authenticate Network Time Protocol sources using authentication that is cryptographically based. | CCI-001967 | SRG-APP-000395-NDM-000347 |
| NALB-CO-000078 | CAT I | The VMware Avi Load Balancer Controller must enable FIPS mode to protect the confidentiality of remote sessions. | CCI-003123 | SRG-APP-000412-NDM-000331 |
| NALB-CO-000079 | CAT II | The VMware Avi Load Balancer Controller must be configured to protect against known types of denial-of- service (DoS) attacks by configuring an account lock timeout. | CCI-002385 | SRG-APP-000435-NDM-000315 |
| NALB-CO-000087 | CAT II | The VMware Avi Load Balancer Controller must off-load audit records onto a different system or media than the system being audited. | CCI-001851 | SRG-APP-000515-NDM-000325 |
| NALB-CO-000088 | CAT II | The VMware Avi Load Balancer Controller must disable basic authentication to the API. | CCI-000366 | SRG-APP-000516-NDM-000317 |
| NALB-CO-000092 | CAT II | The VMware Avi Load Balancer Controller must be configured to conduct backups. | CCI-000366 | SRG-APP-000516-NDM-000340 |
| NALB-CO-000094 | CAT II | The VMware Avi Load Balancer Controller must obtain its public key certificates from an approved certificate authority. | CCI-000366 | SRG-APP-000516-NDM-000344 |
| NALB-CO-000097 | CAT II | The VMware Avi Load Balancer Controller must disable insecure SSH ciphers. | CCI-000366 | SRG-APP-000516-NDM-000317 |
| NALB-CO-000099 | CAT II | The VMware Avi Load Balancer Controller must expire credentials after 90 days. | CCI-000366 | SRG-APP-000516-NDM-000317 |
| NALB-SE-000004 | CAT II | The VMware Avi Load Balancer must immediately use updates made to WAF signatures. | CCI-001414 | SRG-NET-000019-ALG-000019 |
| NALB-SE-000018 | CAT I | The VMware Avi Load Balancer must use secure versions of TLS. | CCI-000068 | SRG-NET-000062-ALG-000150 |
| NALB-SE-000035 | CAT II | The VMware Avi Load Balancer must be configured to remove or disable unrelated or unneeded application proxy services. | CCI-000381 | SRG-NET-000131-ALG-000086 |
| NALB-SE-000042 | CAT II | The VMware Avi Load Balancer that provides intermediary services for TLS must validate certificates used for TLS functions by performing RFC 5280-compliant certification path validation. | CCI-000185 | SRG-NET-000164-ALG-000100 |
| NALB-SE-000047 | CAT II | The VMware Avi Load Balancer must terminate all network connections associated with a communications session at the end of the session or after 10 minutes of inactivity. | CCI-001133 | SRG-NET-000213-ALG-000107 |
| NALB-SE-000072 | CAT II | The VMware Avi Load Balancer must enable WAF policy signatures to detect and prevent code injection attacks. | CCI-002346 | SRG-NET-000318-ALG-000014 |
| NALB-SE-000073 | CAT II | The VMware Avi Load Balancer must enable a WAF policy in enforcement mode on virtual services to prevent attacks. | CCI-002346 | SRG-NET-000318-ALG-000151 |
| NALB-SE-000077 | CAT II | The VMware Avi Load Balancer must enable a WAF policy on virtual services to detect attacks. | CCI-002347 | SRG-NET-000319-ALG-000153 |

## Appendix B. Method and Data Collection Gaps

The score is the share of rules with a clear result that pass. A rule checked on several virtual services counts once, in proportion. An open CAT I rule caps the score at 80. Results that need review or do not apply are left out. Configuration is a snapshot taken when the report was generated, and settings the API leaves out are read as Avi's default.

- No data collection gaps.

