# VMware Avi Security Assessment Report: Platform Security: VMware STIG Readiness Guide - Executive Summary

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

## 2. Results

Results by status (total 59): Not a finding 23, Open 26, Not reviewed 4, Not applicable 6

**Results by Area**

| Area | Not a finding | Open | Not reviewed | Not applicable | Most severe |
|---|---|---|---|---|---|
| Management Access | 2 | 4 | 0 | 0 | CAT I |
| Accounts and Authentication | 3 | 4 | 2 | 0 | CAT II |
| Logging, SNMP and Time | 0 | 3 | 1 | 0 | CAT II |
| Backup and Software | 1 | 1 | 0 | 0 | CAT I |
| Service Engines and Virtual Services | 17 | 14 | 1 | 6 | CAT I |

**Top Priorities**

| Priority | Severity | Finding | Where | How to fix it |
|---|---|---|---|---|
| P2 (30 days) | CAT I | NALB-CO-000052 Management session timeout | Controller | User menu &gt; My Account: set Session Timeout to 10. |
| P2 (30 days) | CAT I | NALB-CO-000078 FIPS mode | Controller | Enable FIPS mode with the Controller upgrade package, after reviewing the feature limits. On Avi 32.1, post-quantum key exchange and ML-DSA do not work in FIPS mode. |
| P2 (30 days) | CAT I | NALB-SE-000018 TLS versions | legacy-intranet | Applications &gt; Virtual Services &gt; SSL Profile: accept only TLS 1.2 and TLS 1.3. |
| P3 (90 days) | CAT II | NALB-SE-000004 WAF signature updates | k3s-ingress-gw, legacy-intranet, patient-portal | Applications &gt; Virtual Services &gt; Settings &gt; Profiles &gt; WAF Policy &gt; Signatures: turn on Enable CRS auto-update. |
| P3 (90 days) | CAT II | NALB-SE-000072 WAF injection signatures | k3s-ingress-gw, legacy-intranet, patient-portal | Applications &gt; Virtual Services &gt; Settings &gt; Profiles &gt; WAF Policy &gt; Signatures: enable CRS groups 920, 931, 932 and 942. |
| P3 (90 days) | CAT II | NALB-SE-000073 WAF enforcement | k3s-ingress-gw, legacy-intranet, patient-portal | Applications &gt; Virtual Services &gt; Settings &gt; Profiles &gt; WAF Policy: set the policy to enforcement mode after tuning. |

*Every result, with evidence and steps to fix it: avi\_platform\_stig\_report.pdf. The Readiness Guide is a draft written for Avi 31.x. It is not a DISA-published STIG, and this report is not an authorization decision. CAT I, II and III are the guide's high, medium and low severities.*

