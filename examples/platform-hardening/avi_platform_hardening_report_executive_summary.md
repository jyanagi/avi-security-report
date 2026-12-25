# VMware Avi Security Assessment Report: Platform Security: Avi Hardening Guide - Executive Summary

*Generated 2026-12-23 20:55 UTC by avi_security_report.py v1.2.0-rc.1*

## 1. Executive Summary

How the Avi Controller compares with the Avi Hardening Guide.

| Item | Value |
|---|---|
| Baseline | VMware Avi Load Balancer Hardening Guide 32.1.x, version 1 |
| Controller | https://avi-demo.lab |
| Avi version | 32.1.4 |
| FIPS mode | Disabled |

**Platform Security Score: 50/100**

| Area | Results passing |
|---|---|
| Management Access | 3/8 |
| Accounts and Authentication | 5/6 |
| Logging, SNMP and Time | 1/5 |
| Backup and Software | 2/3 |

**Action required: 2 High finding(s) need attention first.**

- The Platform Security Score is 50/100 (Medium): 11 of 22 results pass.
- The weakest area is Logging, SNMP and Time, with 1 of 5 results passing.
- 6 result(s) need a person: the configuration alone cannot settle them. They do not count in the score.

## 2. Results

Results by status (total 28): Pass 11, Fail 11, Needs review 6, Not applicable 0

**Results by Area**

| Area | Pass | Fail | Needs review | Not applicable | Most severe |
|---|---|---|---|---|---|
| Management Access | 3 | 5 | 1 | 0 | High |
| Accounts and Authentication | 5 | 1 | 4 | 0 | Low |
| Logging, SNMP and Time | 1 | 4 | 0 | 0 | High |
| Backup and Software | 2 | 1 | 1 | 0 | Medium |

**Top Priorities**

| Priority | Severity | Finding | Where | How to fix it |
|---|---|---|---|---|
| P2 (30 days) | High | HG-ACC-02 Trusted addresses for SSH and the CLI shell | Controller | Administration &gt; System Settings &gt; Access: list the trusted networks for SSH and the CLI shell. Include the Controller and Service Engine addresses in the SSH list. |
| P2 (30 days) | High | HG-LOG-03 Remote syslog | Controller | Operations &gt; Notifications &gt; Syslog: add two remote syslog servers. |
| P3 (90 days) | Medium | HG-ACC-04 Portal certificate | Controller | Import a certificate from your CA under Templates &gt; Security &gt; SSL/TLS Certificates, then select it for the portal. |
| P3 (90 days) | Medium | HG-ACC-05 Idle session timeout | Controller | User menu &gt; My Account: set Session Timeout to 10, or set api\_idle\_timeout 10 in the controller properties. |
| P3 (90 days) | Medium | HG-ACC-07 SSH ciphers | Controller | Administration &gt; System Settings &gt; Access: list only ChaCha20-Poly1305, AES-GCM and AES-CTR ciphers. |
| P3 (90 days) | Medium | HG-LOG-01 SNMP access list | Controller | Administration &gt; System Settings &gt; Access: list the trusted networks for SNMP. |

*Every result, with evidence and steps to fix it: avi\_platform\_hardening\_report.pdf. The guide does not number or rate its recommendations. The check IDs (HG) and severities are this tool's own.*

