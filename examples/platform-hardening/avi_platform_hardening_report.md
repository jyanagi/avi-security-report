# VMware Avi Security Assessment Report: Platform Security: Avi Hardening Guide

*Generated 2026-12-29 22:07 UTC by avi_security_report.py v1.2.0-rc.2*

## 1. Executive Summary

How the Avi Controller compares with the Avi Hardening Guide.

| Item | Value |
|---|---|
| Baseline | VMware Avi Load Balancer Hardening Guide 32.1.x, version 1 |
| Controller | https://avi-demo.lab |
| Avi version | 32.1.4 |
| FIPS mode | Disabled |

**Platform Security Score: 45/100**

| Area | Results passing |
|---|---|
| Management Access | 3/8 |
| Accounts and Authentication | 5/6 |
| Logging, SNMP and Time | 1/5 |
| Backup and Software | 1/3 |

**Action required: 2 High finding(s) need attention first.**

- The Platform Security Score is 45/100 (Low): 10 of 22 results pass.
- The weakest area is Logging, SNMP and Time, with 1 of 5 results passing.
- 6 result(s) need a person: the configuration alone cannot settle them. They do not count in the score.

## 2. Results Overview

- Results that fail: **12**
- Critical findings: **0**
- High findings: **2**
- Results that need review: **6**

Results by status (total 28): Pass 10, Fail 12, Needs review 6, Not applicable 0

**Results by Area**

| Area | Pass | Fail | Needs review | Not applicable | Most severe |
|---|---|---|---|---|---|
| Management Access | 3 | 5 | 1 | 0 | High |
| Accounts and Authentication | 5 | 1 | 4 | 0 | Low |
| Logging, SNMP and Time | 1 | 4 | 0 | 0 | High |
| Backup and Software | 1 | 2 | 1 | 0 | Medium |

*The guide does not number or rate its recommendations. The check IDs (HG) and severities are this tool's own.*

## 3. Results by Area

### 3.1 Management Access

Who can reach the management interfaces, and how those connections are protected.

| Check | Severity | Found | Expected | Result |
|---|---|---|---|---|
| HG-ACC-01 Trusted addresses for the UI and API | High | UI and API access: 1 trusted entry | Only trusted networks | Pass |
| HG-ACC-02 Trusted addresses for SSH and the CLI shell | High | SSH: any address; CLI shell: any address | Only trusted networks | Fail |
| HG-ACC-03 Portal TLS versions | High | Accepted versions: TLSv1.2, TLSv1.3 | Only TLS 1.2 and 1.3 | Pass |
| HG-ACC-04 Portal certificate | Medium | System-Default-Portal-Cert, self-signed | A certificate signed by your CA | Fail |
| HG-ACC-05 Idle session timeout | Medium | Session timeout: 15 minutes | 10 minutes or less | Fail |
| HG-ACC-06 Login banner and message of the day | Low | Not set: message of the day | Both set | Fail |
| HG-ACC-07 SSH ciphers | Medium | Other ciphers allowed: aes256-cbc | Only ChaCha20-Poly1305, AES-GCM and AES-CTR | Fail |
| HG-ACC-08 SSH message authentication | Medium | SSH HMACs: not limited, so the defaults of this release apply | SHA-2 and UMAC only, without MD5 or SHA-1 | Needs review |
| HG-ACC-09 Clickjacking protection | Low | Clickjacking protection: on | On (the default) | Pass |

**How to fix it**

- **HG-ACC-02 Trusted addresses for SSH and the CLI shell** (Controller): Administration &gt; System Settings &gt; Access: list the trusted networks for SSH and the CLI shell. Include the Controller and Service Engine addresses in the SSH list.
- **HG-ACC-04 Portal certificate** (Controller): Import a certificate from your CA under Templates &gt; Security &gt; SSL/TLS Certificates, then select it for the portal.
- **HG-ACC-05 Idle session timeout** (Controller): User menu &gt; My Account: set Session Timeout to 10, or set api\_idle\_timeout 10 in the controller properties.
- **HG-ACC-07 SSH ciphers** (Controller): Administration &gt; System Settings &gt; Access: list only ChaCha20-Poly1305, AES-GCM and AES-CTR ciphers.
- **HG-ACC-06 Login banner and message of the day** (Controller): Administration &gt; System Settings &gt; Access: set Login Banner and Message of the Day.

### 3.2 Accounts and Authentication

How administrators sign in, what they can do, and how local accounts are protected.

| Check | Severity | Found | Expected | Result |
|---|---|---|---|---|
| HG-USR-01 Password complexity | Medium | Meets every complexity rule | 12 or more characters with 2 uppercase, 1 lowercase, 1 digit and 1 special | Pass |
| HG-USR-02 Central sign-in | High | Remote authentication profiles: 1 | TACACS+, LDAP or SAML | Pass |
| HG-USR-03 Redundant sign-in servers | Low | SAML sign-in | More than one AAA server | Needs review |
| HG-USR-04 Account lockout | Medium | Failed sign-ins before lockout: 3 | After 3 failed sign-ins | Pass |
| HG-USR-05 Lockout evaluation period | Low | Evaluation period: 600 seconds | 600 seconds or more | Pass |
| HG-USR-06 Password expiry | Medium | Passwords expire after: 90 days | 90 days or less | Pass |
| HG-USR-07 Password history | Low | Passwords remembered: 4 | The last 8 passwords or more | Fail |
| HG-USR-08 Super users | High | Super users: admin, jsmith | Only network administrators | Needs review |
| HG-USR-09 Daily and dormant accounts | Medium | Active local accounts: admin, jsmith, backup-svc | Named accounts for daily work; dormant accounts removed | Needs review |
| HG-USR-10 Tenant mapping for remote users | Medium | Mapping rules or profiles: 1 | Each remote user reaches only the tenants they need | Needs review |

**How to fix it**

- **HG-USR-07 Password history** (Controller): Administration &gt; Accounts &gt; User Profiles &gt; Default-User-Account-Profile: set the password history to 8.

### 3.3 Logging, SNMP and Time

Whether events leave the Controller in time to be useful, with clocks you can trust.

| Check | Severity | Found | Expected | Result |
|---|---|---|---|---|
| HG-LOG-01 SNMP access list | Medium | SNMP access: any address | Only trusted networks | Fail |
| HG-LOG-02 SNMP version | Medium | SNMP v2 | SNMPv3 | Fail |
| HG-LOG-03 Remote syslog | High | Syslog servers: siem.demo.lab | At least two servers | Fail |
| HG-LOG-04 Syslog encryption | Medium | Syslog servers without TLS: siem.demo.lab | TLS | Fail |
| HG-LOG-05 Time synchronization | Medium | NTP servers: ntp1.demo.lab, ntp2.demo.lab | NTP configured | Pass |

**How to fix it**

- **HG-LOG-03 Remote syslog** (Controller): Operations &gt; Notifications &gt; Syslog: add two remote syslog servers.
- **HG-LOG-01 SNMP access list** (Controller): Administration &gt; System Settings &gt; Access: list the trusted networks for SNMP.
- **HG-LOG-02 SNMP version** (Controller): Administration &gt; System Settings &gt; SNMP: choose SNMP V3.
- **HG-LOG-04 Syslog encryption** (Controller): Controller shell: configure alertsyslogconfig &lt;name&gt; &gt; syslog\_servers &gt; tls\_enable, with a client certificate.

### 3.4 Backup and Software

Whether the Controller can be restored, and whether it runs a fixed release.

| Check | Severity | Found | Expected | Result |
|---|---|---|---|---|
| HG-SYS-01 Remote backup | High | Scheduled: yes; remote copy: remote server backup.demo.lab | Scheduled backups copied to a remote server | Pass |
| HG-SYS-02 Backup passphrase | Medium | Passphrase: set | A complex passphrase | Needs review |
| HG-SYS-03 Security advisories | Medium | avi-se-3 on 32.1.3: affected by VMSA-2026-0011, up to eight vulnerabilities, rated Moderate or Low for Avi; most need an administrator account (CVE-2026-123919 to CVE-2026-123926). Fixed in 32.1.4. To check: Controller and avi-se-1, avi-se-2 on 32.1.4: CVE-2026-98432 (a Linux kernel flaw in the Controller and the Service Engines, reachable on their management interfaces) is fixed in 32.1.4-2p1. https://knowledge.broadcom.com/external/article/461453; avi-se-3 on 32.1.3: CVE-2026-98432 (a Linux kernel flaw in the Controller and the Service Engines, reachable on their management interfaces) is fixed in 32.1.4-2p1. https://knowledge.broadcom.com/external/article/461453 | No advisory in the list applies | Fail |
| HG-SYS-04 Service Engine versions | Medium | On another release: avi-se-3 | The same release as the Controller | Fail |

**How to fix it**

- **HG-SYS-03 Security advisories** (Controller): Upgrade the Controller and the Service Engines to the fixed release named in the finding, or later.
- **HG-SYS-04 Service Engine versions** (Controller): Administration &gt; Controller &gt; System Update: upgrade the Service Engine groups to the Controller's release.

## 4. What You Need to Confirm

These results do not count in the score. Confirm each one, then record it with a risk policy or in your own system.

**Results a Person Has to Settle**

| Check | Severity | Where | What the tool saw | What to confirm |
|---|---|---|---|---|
| HG-ACC-08 SSH message authentication | Medium | Controller | SSH HMACs: not limited, so the defaults of this release apply | Check the default SSH HMACs of your release, or list the allowed ones. |
| HG-USR-03 Redundant sign-in servers | Low | Controller | SAML sign-in | Confirm that the identity provider is highly available. |
| HG-USR-08 Super users | High | Controller | Super users: admin, jsmith | Confirm that each one is a network administrator who needs this access. |
| HG-USR-09 Daily and dormant accounts | Medium | Controller | Active local accounts: admin, jsmith, backup-svc | Confirm that each one is in use and that admin is not used for daily work. |
| HG-USR-10 Tenant mapping for remote users | Medium | Controller | Mapping rules or profiles: 1 | Confirm that they give each group only the tenants and roles it needs. |
| HG-SYS-02 Backup passphrase | Medium | Controller | Passphrase: set | Confirm that it is complex and stored safely. The tool never sees its value. |

**Recommendations No API Shows**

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

## 5. Remediation

**Remediation Priorities**

| Priority | Severity | Finding | Where | How to fix it |
|---|---|---|---|---|
| P2 (30 days) | High | HG-ACC-02 Trusted addresses for SSH and the CLI shell | Controller | Administration &gt; System Settings &gt; Access: list the trusted networks for SSH and the CLI shell. Include the Controller and Service Engine addresses in the SSH list. |
| P2 (30 days) | High | HG-LOG-03 Remote syslog | Controller | Operations &gt; Notifications &gt; Syslog: add two remote syslog servers. |
| P3 (90 days) | Medium | HG-ACC-04 Portal certificate | Controller | Import a certificate from your CA under Templates &gt; Security &gt; SSL/TLS Certificates, then select it for the portal. |
| P3 (90 days) | Medium | HG-ACC-05 Idle session timeout | Controller | User menu &gt; My Account: set Session Timeout to 10, or set api\_idle\_timeout 10 in the controller properties. |
| P3 (90 days) | Medium | HG-ACC-07 SSH ciphers | Controller | Administration &gt; System Settings &gt; Access: list only ChaCha20-Poly1305, AES-GCM and AES-CTR ciphers. |
| P3 (90 days) | Medium | HG-LOG-01 SNMP access list | Controller | Administration &gt; System Settings &gt; Access: list the trusted networks for SNMP. |
| P3 (90 days) | Medium | HG-LOG-02 SNMP version | Controller | Administration &gt; System Settings &gt; SNMP: choose SNMP V3. |
| P3 (90 days) | Medium | HG-LOG-04 Syslog encryption | Controller | Controller shell: configure alertsyslogconfig &lt;name&gt; &gt; syslog\_servers &gt; tls\_enable, with a client certificate. |
| P3 (90 days) | Medium | HG-SYS-03 Security advisories | Controller | Upgrade the Controller and the Service Engines to the fixed release named in the finding, or later. |
| P3 (90 days) | Medium | HG-SYS-04 Service Engine versions | Controller | Administration &gt; Controller &gt; System Update: upgrade the Service Engine groups to the Controller's release. |
| P4 (planned) | Low | HG-ACC-06 Login banner and message of the day | Controller | Administration &gt; System Settings &gt; Access: set Login Banner and Message of the Day. |
| P4 (planned) | Low | HG-USR-07 Password history | Controller | Administration &gt; Accounts &gt; User Profiles &gt; Default-User-Account-Profile: set the password history to 8. |

## Appendix A. Rule Reference

Source: VMware Avi Load Balancer Hardening Guide 32.1.x, version 1. The guide does not number or rate its recommendations. The check IDs (HG) and severities are this tool's own.

| Check | Severity | Title | Expected |
|---|---|---|---|
| HG-ACC-01 | High | Trusted addresses for the UI and API | Only trusted networks |
| HG-ACC-02 | High | Trusted addresses for SSH and the CLI shell | Only trusted networks |
| HG-ACC-03 | High | Portal TLS versions | Only TLS 1.2 and 1.3 |
| HG-ACC-04 | Medium | Portal certificate | A certificate signed by your CA |
| HG-ACC-05 | Medium | Idle session timeout | 10 minutes or less |
| HG-ACC-06 | Low | Login banner and message of the day | Both set |
| HG-ACC-07 | Medium | SSH ciphers | Only ChaCha20-Poly1305, AES-GCM and AES-CTR |
| HG-ACC-08 | Medium | SSH message authentication | SHA-2 and UMAC only, without MD5 or SHA-1 |
| HG-ACC-09 | Low | Clickjacking protection | On (the default) |
| HG-USR-01 | Medium | Password complexity | 12 or more characters with 2 uppercase, 1 lowercase, 1 digit and 1 special |
| HG-USR-02 | High | Central sign-in | TACACS+, LDAP or SAML |
| HG-USR-03 | Low | Redundant sign-in servers | More than one AAA server |
| HG-USR-04 | Medium | Account lockout | After 3 failed sign-ins |
| HG-USR-05 | Low | Lockout evaluation period | 600 seconds or more |
| HG-USR-06 | Medium | Password expiry | 90 days or less |
| HG-USR-07 | Low | Password history | The last 8 passwords or more |
| HG-USR-08 | High | Super users | Only network administrators |
| HG-USR-09 | Medium | Daily and dormant accounts | Named accounts for daily work; dormant accounts removed |
| HG-USR-10 | Medium | Tenant mapping for remote users | Each remote user reaches only the tenants they need |
| HG-LOG-01 | Medium | SNMP access list | Only trusted networks |
| HG-LOG-02 | Medium | SNMP version | SNMPv3 |
| HG-LOG-03 | High | Remote syslog | At least two servers |
| HG-LOG-04 | Medium | Syslog encryption | TLS |
| HG-LOG-05 | Medium | Time synchronization | NTP configured |
| HG-SYS-01 | High | Remote backup | Scheduled backups copied to a remote server |
| HG-SYS-02 | Medium | Backup passphrase | A complex passphrase |
| HG-SYS-03 | Critical | Security advisories | No advisory in the list applies |
| HG-SYS-04 | Medium | Service Engine versions | The same release as the Controller |

## Appendix B. Method and Data Collection Gaps

The score is the share of rules with a clear result that pass. A rule checked on several virtual services counts once, in proportion. An open Critical or High rule caps the score at 80. Results that need review or do not apply are left out. Configuration is a snapshot taken when the report was generated, and settings the API leaves out are read as Avi's default.

- No data collection gaps.

