"""Platform Security report for avi_security_report.py.

Checks the Avi Controller and Service Engines themselves against one of two baselines:

  hardening   VMware Avi Load Balancer Hardening Guide 32.1.x
  stig        VMware Avi Load Balancer Controller and Service Engine STIG Readiness Guides, V1R1 (10 Oct 2023, for 31.x)

This module is loaded by avi_security_report.py when a Platform Security report is selected. It only reads the
configuration (GET requests) and reuses the main script's page design, risk policy, history and sanitizing.
"""
import csv
import datetime as dt
import html
import json
import logging
import os
import re
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

LOG = logging.getLogger("avi_security_report")

BASELINES = {
    "hardening": {
        "label": "Avi Hardening Guide", "chip": "Hardening Guide",
        "source": "VMware Avi Load Balancer Hardening Guide 32.1.x, version 1",
        "note": "The guide does not number or rate its recommendations. The check IDs (HG) and severities are this tool's own.",
        "words": {"PASS": "Pass", "FAIL": "Fail", "N/A": "Not applicable", "REVIEW": "Needs review"}},
    "stig": {
        "label": "VMware STIG Readiness Guide", "chip": "STIG Readiness Guide",
        "source": "VMware Avi Load Balancer Controller and Service Engine STIG Readiness Guides, V1R1, 10 Oct 2023",
        "note": "The Readiness Guide is a draft written for Avi 31.x. It is not a DISA-published STIG, and this report is not an "
                "authorization decision. CAT I, II and III are the guide's high, medium and low severities.",
        "words": {"PASS": "Not a finding", "FAIL": "Open", "N/A": "Not applicable", "REVIEW": "Not reviewed"}},
}
CAT = {"High": "CAT I", "Medium": "CAT II", "Low": "CAT III"}
CONTROLLER = "Controller"
NO_READ = "Not read: this account cannot read {}. Use an account with read access to system settings and accounts."

AREAS = [
    ("access", "Management Access", "Who can reach the management interfaces, and how those connections are protected."),
    ("accounts", "Accounts and Authentication", "How administrators sign in, what they can do, and how local accounts are "
                                                "protected."),
    ("audit", "Logging, SNMP and Time", "Whether events leave the Controller in time to be useful, with clocks you can trust."),
    ("system", "Backup and Software", "Whether the Controller can be restored, and whether it runs a fixed release."),
    ("engine", "Service Engines and Virtual Services", "How the data plane is set up on each virtual service."),
]

# --------------------------------------------------------------------------
# Security advisories: read from advisories.json, so that the list can be updated without changing the program
# --------------------------------------------------------------------------

ADVISORY_FILE = "advisories.json"
ADVISORY_STALE_DAYS = 30
ADVISORY_PAGE = "https://support.broadcom.com/web/ecx/security-advisory"
ADVISORY_API = ADVISORY_PAGE + "/-/securityadvisory/getSecurityAdvisoryList"
ADVISORY_LOOKBACK_DAYS = 365
SEVERITIES = ("Critical", "High", "Medium", "Low")
_VERSION = re.compile(r"\d+\.\d+\.\d+(-\d+p\d+)?")
_AVI = re.compile(r"\bAvi\b|NSX Advanced Load Balancer", re.I)
_list: Optional[Dict[str, Any]] = None  # the list in use


class AdvisoryError(Exception):
    pass


def load_advisories(path: Optional[str] = None) -> Dict[str, Any]:
    """Read and check a list, then use it for this run. A mistake stops the run: a wrong range could hide an advisory."""
    global _list
    src = path or os.path.join(os.path.dirname(os.path.abspath(__file__)), ADVISORY_FILE)
    try:
        with open(src, encoding="utf-8") as fh:
            raw = json.load(fh)
    except OSError as e:
        raise AdvisoryError(f"cannot read the advisory list {src} ({e.strerror or e})")
    except ValueError as e:
        raise AdvisoryError(f"{src} is not valid JSON: {e}")
    bad: List[str] = []
    if not isinstance(raw, dict) or not isinstance(raw.get("advisories"), list) or not isinstance(raw.get("reviewed", []), list):
        raise AdvisoryError(f"{src} needs 'updated' and a list called 'advisories'; 'reviewed' is an optional list")
    try:
        updated = dt.date.fromisoformat(str(raw.get("updated")))
        if updated > dt.date.today() + dt.timedelta(days=1):  # a day of slack for time zones
            bad.append("'updated' is in the future")
    except ValueError:
        bad.append("'updated' must be a date such as 2026-12-29")
        updated = dt.date.today()
    if not raw["advisories"]:
        bad.append("'advisories' is empty")
    seen = set()
    for n, a in enumerate(raw["advisories"], 1):
        if not isinstance(a, dict):
            bad.append(f"entry {n} is not an object")
            continue
        name = str(a.get("id") or f"entry {n}")
        if name in seen:
            bad.append(f"{name} is listed twice")
        seen.add(name)
        bad += [f"{name}: '{k}' is missing" for k in ("id", "url", "summary") if not isinstance(a.get(k), str) or not a[k].strip()]
        if not str(a.get("url") or "https://").startswith("https://"):
            bad.append(f"{name}: 'url' must start with https://")
        if a.get("confirm") not in (None, True, False):
            bad.append(f"{name}: 'confirm' must be true or false")
        if not a.get("confirm") and a.get("severity") not in SEVERITIES:
            bad.append(f"{name}: 'severity' must be one of {', '.join(SEVERITIES)}")
        rows = a.get("affected")
        if not isinstance(rows, list) or not rows:
            bad.append(f"{name}: 'affected' needs at least one version range")
            continue
        for r in rows:
            vals = [str(r.get(k) or "") for k in ("from", "to", "fixed")] if isinstance(r, dict) else ["", "", ""]
            if not all(_VERSION.fullmatch(v) for v in vals) or "p" in vals[0] + vals[1]:
                bad.append(f"{name}: each range needs 'from' and 'to' such as 32.1.1, and 'fixed' such as 32.1.4 or 32.1.4-2p1")
                continue
            (low, _), (high, _), (fix, patch) = map(_version_of, vals)
            if low > high:
                bad.append(f"{name}: 'from' {vals[0]} is later than 'to' {vals[1]}")
            elif low <= fix <= high and not (patch and fix == high):
                bad.append(f"{name}: the fixed release {vals[2]} is inside the affected range {vals[0]} to {vals[1]}")
    if bad:
        raise AdvisoryError(f"{src} has {len(bad)} problem(s): " + "; ".join(bad))
    _list = {**raw, "updated": updated, "source": os.path.basename(src)}
    return _list


def advisory_list() -> Dict[str, Any]:
    return _list or load_advisories()


def advisory_age() -> Dict[str, Any]:
    d = advisory_list()["updated"]
    age = max(0, (dt.date.today() - d).days)
    return {"updated": d.isoformat(), "age_days": age, "stale": age > ADVISORY_STALE_DAYS}


def stale_warning() -> str:
    """Empty when the list is recent enough."""
    a = advisory_age()
    return (f"The security advisory list is {a['age_days']} days old (last updated {a['updated']}), so newer advisories may be "
            "missing from this report.") if a["stale"] else ""


def _known_text() -> str:
    return stale_warning() or f"Check for advisories newer than {advisory_list()['updated'].isoformat()}"


def advisories_for(version: str) -> Tuple[List[Tuple[dict, str]], Optional[str], bool]:
    """(advisories that apply with their fixed release, note on what has to be confirmed, version understood)"""
    v, patch = _version_of(version)
    if len(v) < 3:
        return [], None, False
    hits, check = [], []
    for a in advisory_list()["advisories"]:
        for r in a["affected"]:
            if not _version_of(r["from"])[0] <= v <= _version_of(r["to"])[0]:
                continue
            fix, fix_patch = _version_of(r["fixed"])
            if fix_patch and v == fix:  # fixed by a patch of this same release
                if patch is not None and patch >= fix_patch:
                    continue
                if patch is None and not a.get("confirm"):
                    check.append(f"{a['id']} applies below {r['fixed']}. {a['url']}")
                    continue
            if a.get("confirm"):
                check.append(f"{a['id']} ({a['summary']}) is fixed in {r['fixed']}. {a['url']}")
            else:
                hits.append((a, r["fixed"]))
    return hits, "; ".join(check) or None, True


def _day(text: Any) -> Optional[dt.date]:
    """'06 October 2026' -> date, whatever the language of the computer."""
    m = re.match(r"\s*(\d{1,2})\s+([A-Za-z]{3})[a-z]*\s+(\d{4})", str(text or ""))
    months = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
    try:
        return dt.date(int(m.group(3)), months.index(m.group(2).lower()) + 1, int(m.group(1))) if m else None
    except ValueError:
        return None


def fetch_advisory_catalog(version: str) -> List[Dict[str, Any]]:
    """Broadcom's public list of advisories. It has titles and dates, but not the affected and fixed versions."""
    import requests
    size = 10000
    try:
        r = requests.post(ADVISORY_API, timeout=120, headers={"Accept": "application/json", "User-Agent": f"avi-security-report/{version}"},
                          json={"pageNumber": 0, "pageSize": size, "searchVal": "", "segment": "",
                                "sortInfo": {"column": "", "order": ""}})
    except requests.RequestException as e:
        raise AdvisoryError(f"could not reach support.broadcom.com ({type(e).__name__})")
    if r.status_code in (403, 429, 503):
        raise AdvisoryError(f"Broadcom's site refused the request (HTTP {r.status_code}). It does not always answer scripts")
    try:
        data = r.json() if r.ok else {}
        items = data["data"]["list"] if data.get("success") else None
    except (ValueError, KeyError, TypeError, AttributeError):
        items = None
    if not isinstance(items, list) or not items or not all(isinstance(x, dict) for x in items):
        raise AdvisoryError(f"Broadcom's answer was not a list of advisories (HTTP {r.status_code})")
    if len(items) >= size:
        raise AdvisoryError("Broadcom's list is longer than this check reads")
    if not any("title" in x and _day(x.get("published")) for x in items):
        raise AdvisoryError("the format of Broadcom's list has changed")
    return items


def compare_catalog(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Advisories that mention Avi and are not in the list, listed ones that changed since, and ones that cannot be told."""
    cur = advisory_list()
    updated = cur["updated"]
    since = updated - dt.timedelta(days=ADVISORY_LOOKBACK_DAYS)
    listed = {str(a["id"]).upper() for a in cur["advisories"]}
    done = {str(x.get("id") if isinstance(x, dict) else x).upper() for x in cur.get("reviewed", [])}
    out: Dict[str, Any] = {"new": [], "changed": [], "unclear": [], "since": since, "read": len(items)}
    for x in items:
        title, products = str(x.get("title") or ""), str(x.get("supportProducts") or "")
        m = re.search(r"VMSA-\d{4}-\d+", title, re.I)
        aid = m.group(0).upper() if m else str(x.get("documentId") or x.get("notificationId") or "?").upper()
        last = max([d for d in (_day(x.get("published")), _day(x.get("updated"))) if d], default=None)
        item = {"id": aid, "title": title, "published": str(x.get("published") or "?"), "updated": str(x.get("updated") or "?"),
                "severity": str(x.get("severity") or "?").capitalize(), "url": str(x.get("notificationUrl") or ADVISORY_PAGE),
                "cves": str(x.get("affectedCve") or "")}
        if aid in listed or aid in done:
            if last and last > updated:
                out["changed"].append(item)
        elif _AVI.search(title + " " + products):
            if not last or last >= since:
                out["new"].append(item)
        elif products.rstrip().endswith("...") and m and (not last or last >= updated):
            out["unclear"].append(item)  # the product names are cut off, so Avi could be among them
    return out


def check_advisories(version: str) -> int:
    """--check-advisories: 0 nothing to review, 1 something to review, 2 the check could not be done."""
    a = advisory_age()
    print(f"Advisory list: {advisory_list()['source']}, last updated {a['updated']} ({a['age_days']} days ago), "
          f"{len(advisory_list()['advisories'])} entries.")
    try:
        found = compare_catalog(fetch_advisory_catalog(version))
    except AdvisoryError as e:
        print(f"\nThe check could NOT be done: {e}.\nThis does not mean that there is nothing new. Open {ADVISORY_PAGE} in a "
              "browser, search for \"Avi\" and compare the result with the list.")
        return 2
    print(f"Compared with {found['read']:,} Broadcom advisories. Avi advisories are looked for since {found['since'].isoformat()}.")
    for key, head in (("new", "Mention Avi and are not in your list"),
                      ("changed", "Already in your list, but changed at Broadcom since its date"),
                      ("unclear", "Product names are cut off in Broadcom's list. Open them to see whether Avi is affected")):
        if found[key]:
            print(f"\n{head}:")
            for x in found[key]:
                print(f"  {x['id']}  {x['severity']}  published {x['published']}, updated {x['updated']}\n    {x['title']}\n"
                      f"    {x['url']}")
    if found["new"]:
        print("\nStarting point for the new entries. Take severity, summary and versions from the advisory page:")
        for x in found["new"]:
            sev = x["severity"] if x["severity"] in SEVERITIES else ""
            print(json.dumps({"id": x["id"], "severity": sev, "url": x["url"], "summary": x["cves"],
                              "affected": [{"from": "", "to": "", "fixed": ""}]}, indent=2))
    todo = any(found[k] for k in ("new", "changed", "unclear"))
    print("\nAfter the review, set 'updated' in the file to today. Put advisories that do not affect Avi in 'reviewed'." if todo else
          "\nNothing new for Avi. Set 'updated' in the file to today to record this check.")
    print("Flaws that Broadcom covers only in a support article or in the release notes are not in this list. Check the Avi "
          "release notes too.")
    return 1 if todo else 0


def software_status(core, client, version: str) -> Dict[str, Any]:
    """Controller and Service Engine versions against the advisories, for the web and application reports."""
    groups: Dict[str, List[str]] = {}
    note = (f"Compared with the list of Broadcom advisories last updated {advisory_list()['updated'].isoformat()}. "
            + (stale_warning() or "Check for newer ones.") + " This table does not change a score.")
    try:
        for s in client.paginate("/api/serviceengine-inventory", tenant="*"):
            v = str((s.get("runtime") or {}).get("version") or "").split("(")[0].strip()
            groups.setdefault(v, []).append(str((s.get("config") or {}).get("name") or s.get("uuid")))
    except core.AviError as e:
        client.gaps.append(f"Service Engine versions unavailable: {e}")
        note += " The Service Engine versions could not be read."
    rows = []
    for comp, ver, names in [("Controller", version, [])] + [
            (f"{len(n)} Service Engine(s): {', '.join(sorted(n)[:4])}" + (" ..." if len(n) > 4 else ""), v, sorted(n))
            for v, n in sorted(groups.items())]:
        hits, check, known = advisories_for(ver)
        base = {"component": comp, "version": ver or "not reported", "engines": names}
        for a, fixed in hits:
            rows.append({**base, "status": "Affected", "advisory": f"{a['id']} ({a['severity']}): {a['summary']}. {a['url']}",
                         "action": f"Upgrade to {fixed} or later."})
        if check or not known:
            rows.append({**base, "status": "Check", "advisory": check if check else
                         "The version could not be compared",
                         "action": "Confirm the installed patch, or that Broadcom's workaround is in place. The API does not "
                                   "show either one." if known else "Compare the version with the current Broadcom advisories."})
        elif not hits:
            rows.append({**base, "status": "No match", "advisory": "None known", "action": "Nothing to do now."})
    return {"rows": rows, "note": note, "list": advisory_age(), "warning": stale_warning()}


# Text a Standard Mandatory DoD Notice and Consent Banner has to contain, from NALB-CO-000013
DOD_BANNER = (
    "You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use "
    "only. By using this IS (which includes any device attached to this IS), you consent to the following "
    "conditions: -The USG routinely intercepts and monitors communications on this IS for purposes including, but "
    "not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct "
    "(PM), law enforcement (LE), and counterintelligence (CI) investigations. -At any time, the USG may inspect "
    "and seize data stored on this IS. -Communications using, or data stored on, this IS are not private, are "
    "subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized "
    "purpose. -This IS includes security measures (e.g., authentication and access controls) to protect USG "
    "interests--not for your personal benefit or privacy. -Notwithstanding the above, using this IS does not "
    "constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged "
    "communications, or work product, related to personal representation or services by attorneys, "
    "psychotherapists, or clergy, and their assistants. Such communications and work product are private and "
    "confidential. See User Agreement for details.")

# From the two XCCDF files: rule -> (severity, requirement title, CCI, SRG)
STIG = {
    "NALB-CO-000001": (
        "Medium", "The VMware Avi Load Balancer Controller must limit the number of concurrent sessions to 5 for each "
        "administrator account and/or administrator account type.",
        "CCI-000054", "SRG-APP-000001-NDM-000200"),
    "NALB-CO-000010": (
        "High", "The VMware Avi Load Balancer Controller must be configured to assign appropriate user roles.",
        "CCI-000213", "SRG-APP-000033-NDM-000212"),
    "NALB-CO-000012": (
        "Medium", "The VMware Avi Load Balancer Controller must be configured to enforce the limit of three consecutive "
        "invalid logon attempts.",
        "CCI-000044", "SRG-APP-000065-NDM-000214"),
    "NALB-CO-000013": (
        "Medium", "The VMware Avi Load Balancer Controller must display the Standard Mandatory DoD Notice and Consent "
        "Banner before granting access to the device.",
        "CCI-000048", "SRG-APP-000068-NDM-000215"),
    "NALB-CO-000015": (
        "Medium", "The VMware Avi Load Balancer Controller must protect against an individual (or process acting on behalf "
        "of an individual) falsely denying having performed organization-defined actions to be covered by non- "
        "repudiation.",
        "CCI-000166", "SRG-APP-000080-NDM-000220"),
    "NALB-CO-000034": (
        "High", "The VMware Avi Load Balancer Controller must disable HTTP access.",
        "CCI-000382", "SRG-APP-000142-NDM-000245"),
    "NALB-CO-000035": (
        "Medium", "The VMware Avi Load Balancer Controller must be configured with only one local account to be used as the "
        "account of last resort in the event the authentication server is unavailable.",
        "CCI-001358", "SRG-APP-000148-NDM-000346"),
    "NALB-CO-000039": (
        "Medium", "The VMware Avi Load Balancer Controller must enforce a minimum 15-character password length.",
        "CCI-000205", "SRG-APP-000164-NDM-000252"),
    "NALB-CO-000040": (
        "Medium", "The VMware Avi Load Balancer Controller must enforce password complexity requirements.",
        "CCI-000192", "SRG-APP-000166-NDM-000254"),
    "NALB-CO-000052": (
        "High", "The VMware Avi Load Balancer Controller must terminate all network connections associated with a device "
        "management session after 10 minutes of inactivity.",
        "CCI-001133", "SRG-APP-000190-NDM-000267"),
    "NALB-CO-000067": (
        "Medium", "The VMware Avi Load Balancer Controller must be configured to synchronize internal information system "
        "clocks using redundant authoritative time sources.",
        "CCI-001893", "SRG-APP-000373-NDM-000298"),
    "NALB-CO-000073": (
        "Medium", "The VMware Avi Load Balancer Controller must be configured to authenticate SNMP messages using a FIPS- "
        "validated Keyed-Hash Message Authentication Code (HMAC).",
        "CCI-001967", "SRG-APP-000395-NDM-000310"),
    "NALB-CO-000074": (
        "Medium", "The VMware Avi Load Balancer Controller must authenticate Network Time Protocol sources using "
        "authentication that is cryptographically based.",
        "CCI-001967", "SRG-APP-000395-NDM-000347"),
    "NALB-CO-000078": (
        "High", "The VMware Avi Load Balancer Controller must enable FIPS mode to protect the confidentiality of remote "
        "sessions.",
        "CCI-003123", "SRG-APP-000412-NDM-000331"),
    "NALB-CO-000079": (
        "Medium", "The VMware Avi Load Balancer Controller must be configured to protect against known types of denial-of- "
        "service (DoS) attacks by configuring an account lock timeout.",
        "CCI-002385", "SRG-APP-000435-NDM-000315"),
    "NALB-CO-000087": (
        "Medium", "The VMware Avi Load Balancer Controller must off-load audit records onto a different system or media "
        "than the system being audited.",
        "CCI-001851", "SRG-APP-000515-NDM-000325"),
    "NALB-CO-000088": (
        "Medium", "The VMware Avi Load Balancer Controller must disable basic authentication to the API.",
        "CCI-000366", "SRG-APP-000516-NDM-000317"),
    "NALB-CO-000092": (
        "Medium", "The VMware Avi Load Balancer Controller must be configured to conduct backups.",
        "CCI-000366", "SRG-APP-000516-NDM-000340"),
    "NALB-CO-000094": (
        "Medium", "The VMware Avi Load Balancer Controller must obtain its public key certificates from an approved "
        "certificate authority.",
        "CCI-000366", "SRG-APP-000516-NDM-000344"),
    "NALB-CO-000097": (
        "Medium", "The VMware Avi Load Balancer Controller must disable insecure SSH ciphers.",
        "CCI-000366", "SRG-APP-000516-NDM-000317"),
    "NALB-CO-000099": (
        "Medium", "The VMware Avi Load Balancer Controller must expire credentials after 90 days.",
        "CCI-000366", "SRG-APP-000516-NDM-000317"),
    "NALB-SE-000004": (
        "Medium", "The VMware Avi Load Balancer must immediately use updates made to WAF signatures.",
        "CCI-001414", "SRG-NET-000019-ALG-000019"),
    "NALB-SE-000018": (
        "High", "The VMware Avi Load Balancer must use secure versions of TLS.",
        "CCI-000068", "SRG-NET-000062-ALG-000150"),
    "NALB-SE-000035": (
        "Medium", "The VMware Avi Load Balancer must be configured to remove or disable unrelated or unneeded application "
        "proxy services.",
        "CCI-000381", "SRG-NET-000131-ALG-000086"),
    "NALB-SE-000042": (
        "Medium", "The VMware Avi Load Balancer that provides intermediary services for TLS must validate certificates used "
        "for TLS functions by performing RFC 5280-compliant certification path validation.",
        "CCI-000185", "SRG-NET-000164-ALG-000100"),
    "NALB-SE-000047": (
        "Medium", "The VMware Avi Load Balancer must terminate all network connections associated with a communications "
        "session at the end of the session or after 10 minutes of inactivity.",
        "CCI-001133", "SRG-NET-000213-ALG-000107"),
    "NALB-SE-000072": (
        "Medium", "The VMware Avi Load Balancer must enable WAF policy signatures to detect and prevent code injection "
        "attacks.",
        "CCI-002346", "SRG-NET-000318-ALG-000014"),
    "NALB-SE-000073": (
        "Medium", "The VMware Avi Load Balancer must enable a WAF policy in enforcement mode on virtual services to prevent "
        "attacks.",
        "CCI-002346", "SRG-NET-000318-ALG-000151"),
    "NALB-SE-000077": (
        "Medium", "The VMware Avi Load Balancer must enable a WAF policy on virtual services to detect attacks.",
        "CCI-002347", "SRG-NET-000319-ALG-000153"),
}


@dataclass
class Rule:
    rid: str
    baseline: str
    area: str
    severity: str
    title: str
    expected: str
    fix: str
    fn: Callable
    per_vs: bool = False


RULES: List[Rule] = []


def rule(rid, area, title, expected, fix, severity=None, per_vs=False):
    def deco(fn):
        stig = rid.startswith("NALB")
        RULES.append(Rule(rid, "stig" if stig else "hardening", area, STIG[rid][0] if stig else severity, title, expected,
                          fix, fn, per_vs))
        return fn
    return deco


def rule_ids() -> set:
    return {r.rid for r in RULES}


# --------------------------------------------------------------------------
# Reading the platform configuration
# --------------------------------------------------------------------------


class Unread(Exception):
    """An object this account cannot read. The rules that need it are reported for review, never as a pass."""


class Platform:
    """Controller objects, read once. Every accessor raises Unread when the object is not available."""

    def __init__(self, core, client, version: str):
        self.core, self.client, self.version = core, client, version
        self.cache: Dict[str, Any] = {}
        self.gaps: List[str] = []
        self.names: Dict[str, str] = {}  # names quoted in the results, for sanitizing

    def _load(self, key: str, fn: Callable) -> Any:
        if key not in self.cache:
            try:
                self.cache[key] = fn()
            except self.core.AviError as e:
                self.cache[key] = None
                self.gaps.append(f"Platform: {key} could not be read ({e})")
        if self.cache[key] is None:
            raise Unread(key)
        return self.cache[key]

    def one(self, kind: str) -> dict:
        return self._load(kind, lambda: self.client.get_one(kind) or None)

    def all(self, kind: str) -> List[dict]:
        return self._load(kind, lambda: self.client.paginate(f"/api/{kind}", tenant="*"))

    def by_ref(self, kind: str, ref: Optional[str]) -> dict:
        """The object behind a reference."""
        uid = self.core.uuid_from_ref(ref) if ref else None
        o = next((x for x in self.all(kind) if x.get("uuid") == uid), None)
        if o is None:
            raise Unread(kind)
        return o

    def who(self, names: List[Any], kind: str = "user", limit: int = 6) -> str:
        """Names for a result, remembered so a sanitized report can replace them."""
        names = [str(n) for n in names if n]
        self.names.update({n: kind for n in names})
        return ", ".join(names[:limit]) + (f" and {len(names) - limit} more" if len(names) > limit else "") if names else "none"

    # ---- shared settings -------------------------------------------------
    @property
    def system(self) -> dict:
        return self.one("systemconfiguration")

    @property
    def portal(self) -> dict:
        return self.system.get("portal_configuration") or {}

    @property
    def account_profile(self) -> dict:
        items = self.all("useraccountprofile")
        p = next((x for x in items if x.get("name") == "Default-User-Account-Profile"), None)
        if p is None:
            raise Unread("useraccountprofile")
        return p

    def limit(self, group: str, new: str, old: str, default: Optional[int]) -> Optional[int]:
        """An account limit. 32.1 keeps them in constraint objects; earlier releases on the profile itself."""
        p = self.account_profile
        v = (p.get(group) or {}).get(new) if p.get(group) is not None else p.get(old)
        return default if v is None else int(v)

    def local_users(self) -> List[dict]:
        return [u for u in self.all("user") if u.get("local") is not False and not u.get("is_internal_user")
                and u.get("is_active") is not False]

    def other_profile_users(self) -> List[str]:
        uid = self.account_profile.get("uuid")
        return [u.get("username") or u.get("name") for u in self.local_users()
                if u.get("user_profile_ref") and self.core.uuid_from_ref(u["user_profile_ref"]) != uid]

    def remote_auth(self) -> List[str]:
        """References to the authentication profiles administrators sign in with."""
        a = self.system.get("admin_auth_configuration") or {}
        refs = [x.get("auth_profile_ref") for x in a.get("remote_auth_configurations") or []] + [a.get("auth_profile_ref")]
        return [r for r in refs if r]

    def ntp(self) -> List[Dict[str, Any]]:
        n = self.system.get("ntp_configuration") or {}
        out = [{"addr": (s.get("server") or {}).get("addr"), "key": s.get("key_number")} for s in n.get("ntp_servers") or []]
        return out or [{"addr": s.get("addr"), "key": None} for s in n.get("ntp_server_list") or []]

    def syslog_servers(self) -> List[Dict[str, Any]]:
        return [s for c in self.all("alertsyslogconfig") for s in c.get("syslog_servers") or [] if s.get("syslog_server")]

    def backup(self) -> Dict[str, Any]:
        b = self.one("backupconfiguration")
        try:
            sched = [s for s in self.all("scheduler") if s.get("backup_config_ref")]
            enabled: Optional[bool] = any(s.get("enabled") is not False for s in sched)
        except Unread:
            enabled = None
        remote = (f"remote server {self.who([b.get('remote_hostname')], 'host')}" if b.get("upload_to_remote_host") else
                  "S3 bucket" if b.get("upload_to_s3") else None)
        return {"enabled": enabled, "remote": remote, "passphrase": bool(b.get("backup_passphrase")), "s3": not
                b.get("upload_to_remote_host") and bool(b.get("upload_to_s3"))}

    def snmp(self) -> Dict[str, Any]:
        """version 0 when SNMP is not configured (Avi lists version 2 with no community by default)."""
        s = self.system.get("snmp_configuration") or {}
        v3 = "3" in str(s.get("version", ""))
        auth = ((s.get("snmp_v3_config") or {}).get("user") or {}).get("auth_type") or ""
        return {"version": 3 if v3 else 2 if s.get("community") else 0, "auth": str(auth).replace("SNMP_V3_AUTH_", "")}

    def portal_certs(self) -> List[dict]:
        refs = self.portal.get("sslkeyandcertificate_refs") or []
        return [self.by_ref("sslkeyandcertificate", r) for r in refs]


def shown(value: Any, unit: str = "") -> str:
    return "not set" if value is None else f"{value}{unit}"


def within(value: Optional[int], low: int, high: int) -> str:
    return "PASS" if value is not None and low <= value <= high else "FAIL"


def is_default_cert(c: dict) -> bool:
    return str(c.get("name", "")).startswith("System-Default")


def cert_facts(d: Platform, c: dict) -> Tuple[str, bool]:
    """(description, whether nobody but the certificate itself vouches for it)"""
    cert = c.get("certificate") or {}
    issuer = (cert.get("issuer") or {}).get("common_name") or "unknown issuer"
    own = bool(cert.get("self_signed")) or is_default_cert(c)
    return f"{d.who([c.get('name')], 'cert')}, " + ("self-signed" if own else f"issued by {d.who([issuer], 'issuer')}"), own


def subset_of(values: List[str], allowed: set) -> List[str]:
    return [v for v in values if v.strip().lower() not in allowed]


def on_default_profile(d: Platform, status: str, found: str) -> Tuple[str, str]:
    """The STIG account limits also need every local user on the default account profile."""
    others = d.other_profile_users()
    return ("FAIL", f"{found}; local users on another profile: {d.who(others)}") if others else (status, found)


# --------------------------------------------------------------------------
# STIG Readiness Guide: Controller
# --------------------------------------------------------------------------
PROFILE_UI = "Administration > Accounts > User Profiles > Default-User-Account-Profile"
SYSTEM_UI = "Administration > System Settings"


@rule("NALB-CO-000079", "accounts", "Account lock timeout", "0 (locked until an administrator unlocks the account)",
      f"{PROFILE_UI}: set Account Lock Timeout to 0. Assign this profile to every local user.")
def _(d):
    v = d.limit("lockout_constraint", "lockout_period", "account_lock_timeout", 30)
    return on_default_profile(d, within(v, 0, 0), f"Account lock timeout: {shown(v)}")


@rule("NALB-CO-000001", "accounts", "Concurrent administrator sessions", "5 or fewer",
      f"{PROFILE_UI}: set Max Concurrent Sessions to 5. Assign this profile to every local user.")
def _(d):
    v = int(d.account_profile.get("max_concurrent_sessions") or 0)
    return on_default_profile(d, within(v, 1, 5), f"Max concurrent sessions: {v or '0 (unlimited)'}")


@rule("NALB-CO-000094", "access", "Portal certificate authority", "Issued by an approved certificate authority",
      f"Templates > Security > SSL/TLS Certificates: import a certificate from an approved CA, then select it under {SYSTEM_UI} "
      "> Access.")
def _(d):
    certs = d.portal_certs()
    if not certs:
        return "REVIEW", "No portal certificate is listed", "Check which certificate the Controller portal presents."
    facts = [cert_facts(d, c) for c in certs]
    text = "; ".join(t for t, _own in facts)
    return ("FAIL", text) if any(own for _t, own in facts) else \
        ("REVIEW", text, "Confirm that the issuer is an approved certificate authority.")


@rule("NALB-CO-000010", "accounts", "User roles", "Every user has only an authorized role and tenant",
      "Administration > Accounts > Users: correct each user's tenant and role. For remote users, correct the mapping in the "
      "authentication profile.")
def _(d):
    users = d.local_users()
    sup = [u.get("username") or u.get("name") for u in users if u.get("is_superuser")]
    return "REVIEW", f"{len(users)} local user(s); super users: {d.who(sup)}", \
        "Compare each user's role and tenant with what was authorized, including the mapping rules for remote users."


@rule("NALB-CO-000015", "accounts", "Remote sign-in with multi-factor authentication",
      "Remote authentication through an identity provider that enforces MFA",
      f"{SYSTEM_UI} > Authentication: choose Remote and add an authentication profile for an identity provider with MFA.")
def _(d):
    n = len(d.remote_auth())
    return ("REVIEW", f"Remote authentication is on ({n} profile(s))",
            "Confirm that the identity provider enforces MFA for administrators.") if n else \
        ("FAIL", "Administrators sign in with local accounts only")


@rule("NALB-CO-000067", "audit", "Redundant time sources", "Two or more authoritative NTP servers",
      f"{SYSTEM_UI} > DNS/NTP: add at least two authoritative time servers for your environment.")
def _(d):
    s = [x["addr"] for x in d.ntp()]
    if len(s) < 2:
        return "FAIL", f"NTP servers: {d.who(s, 'host')}"
    return "REVIEW", f"NTP servers: {d.who(s, 'host')}", "Confirm that these are authoritative time sources for your environment."


@rule("NALB-CO-000040", "accounts", "Password complexity", "Password strength check on",
      "Controller shell: configure systemconfiguration > portal_configuration > password_strength_check. On 32.1, set the "
      "complexity rules in the user account profile.")
def _(d):
    on = d.portal.get("password_strength_check")
    if on is None:
        c = d.account_profile.get("complexity_constraint")
        if c is not None:
            need = {"uppercase": "min_uppercase", "lowercase": "min_lowercase", "digit": "min_numeric", "special": "min_special"}
            off = [k for k, f in need.items() if not c.get(f)]
            return ("FAIL" if off else "PASS"), "Not required: " + ", ".join(off) if off else \
                "Uppercase, lowercase, digit and special characters are required"
    return ("PASS" if on else "FAIL"), f"Password strength check: {'on' if on else 'off'}"


@rule("NALB-CO-000013", "access", "DoD notice and consent banner", "Standard Mandatory DoD Notice and Consent Banner",
      f"{SYSTEM_UI} > Access: paste the Standard Mandatory DoD Notice and Consent Banner into Login Banner.")
def _(d):
    text = (d.system.get("linux_configuration") or {}).get("banner") or ""
    squash = lambda t: re.sub(r"[^a-z]", "", t.lower())  # noqa: E731
    if not text.strip():
        return "FAIL", "Login banner: not set"
    return ("PASS", "Login banner: the DoD text") if squash(DOD_BANNER) in squash(text) else \
        ("FAIL", "Login banner: set, but not the DoD text")


@rule("NALB-CO-000035", "accounts", "Local accounts", "Only the local account admin",
      "Administration > Accounts > Users: delete every local user except admin.")
def _(d):
    extra = [n for n in (u.get("username") or u.get("name") for u in d.local_users()) if n != "admin"]
    return ("FAIL" if extra else "PASS"), f"Local accounts besides admin: {d.who(extra)}"


@rule("NALB-CO-000052", "access", "Management session timeout", "10 minutes or less",
      "User menu > My Account: set Session Timeout to 10.")
def _(d):
    v = d.one("controllerproperties").get("api_idle_timeout")
    v = 15 if v is None else int(v)
    return within(v, 1, 10), f"Session timeout: {v} minutes" if v else "Session timeout: 0 (never)"


@rule("NALB-CO-000039", "accounts", "Password length", "15 characters or more",
      "Controller shell: configure systemconfiguration > portal_configuration > minimum_password_length 15. On 32.1, set the "
      "minimum length in the user account profile.")
def _(d):
    v = d.portal.get("minimum_password_length")
    if v is None:
        v = (d.account_profile.get("complexity_constraint") or {}).get("min_length")
    return within(v, 15, 10 ** 6), f"Minimum password length: {shown(v)}"


@rule("NALB-CO-000092", "system", "Configuration backups", "Scheduled backups with a copy on a remote server",
      "Administration > Controller > Configuration Backup: enable backups with a passphrase, then enable Remote Server Backup.")
def _(d):
    b = d.backup()
    found = f"Scheduled: {'unknown' if b['enabled'] is None else 'yes' if b['enabled'] else 'no'}; remote copy: " \
            f"{b['remote'] or 'none'}"
    if b["enabled"] is False or not b["remote"]:
        return "FAIL", found
    if b["enabled"] is None:
        return "REVIEW", found, "Confirm that backups are scheduled."
    return ("REVIEW", found, "Confirm that an S3 bucket is accepted as the remote backup server.") if b["s3"] else \
        ("PASS", found)


@rule("NALB-CO-000034", "access", "HTTP access to the portal", "Off",
      f"{SYSTEM_UI} > Access: clear Enable HTTP Access to System.")
def _(d):
    on = d.portal.get("enable_http", True)
    return ("FAIL" if on else "PASS"), f"HTTP access: {'on' if on else 'off'}"


@rule("NALB-CO-000012", "accounts", "Invalid sign-in attempts", "3 or fewer",
      f"{PROFILE_UI}: set Max Login Failure Count to 3. Assign this profile to every local user.")
def _(d):
    v = d.limit("lockout_constraint", "lockout_max_auth_failures", "max_login_failure_count", 20)
    return on_default_profile(d, within(v, 1, 3), f"Failed sign-ins before lockout: {v or '0 (never locks)'}")


@rule("NALB-CO-000074", "audit", "NTP authentication", "Every NTP server uses an authentication key",
      f"{SYSTEM_UI} > DNS/NTP: add trusted keys and give each NTP server its key number.")
def _(d):
    s = d.ntp()
    keys = {k.get("key_number") for k in (d.system.get("ntp_configuration") or {}).get("ntp_authentication_keys") or []}
    bare = [x["addr"] for x in s if not x["key"] or x["key"] not in keys]
    return ("PASS" if s and not bare else "FAIL"), "No NTP servers" if not s else \
        f"NTP servers without a key: {d.who(bare, 'host')}"


@rule("NALB-CO-000087", "audit", "Audit records sent to syslog",
      "Syslog-Config and Syslog-System actions and events send to an approved syslog server",
      "Operations > Notifications > Syslog: add the servers. Set them on the Syslog-Config and Syslog-System alert actions, and "
      "use those actions in Syslog-Config-Events and Syslog-System-Events.")
def _(d):
    servers = d.syslog_servers()
    if not servers:
        return "FAIL", "Syslog servers: none"
    bad = []
    actions = {a.get("name"): a for a in d.all("actiongroupconfig")}
    alerts = {a.get("name"): a for a in d.all("alertconfig")}
    for name in ("Syslog-Config", "Syslog-System"):
        a, ev = actions.get(name) or {}, alerts.get(f"{name}-Events") or {}
        if not a.get("syslog_config_ref"):
            bad.append(f"action {name} has no syslog server")
        if not a or d.core.uuid_from_ref(ev.get("action_group_ref") or "") != a.get("uuid"):
            bad.append(f"event {name}-Events does not use action {name}")
    names = d.who([s["syslog_server"] for s in servers], "host")
    return ("FAIL", f"Syslog servers: {names}; " + "; ".join(bad)) if bad else \
        ("REVIEW", f"Configuration and system events go to {names}", "Confirm that these are approved syslog servers.")


@rule("NALB-CO-000099", "accounts", "Credential expiry", "90 days or less",
      f"{PROFILE_UI}: set Credential Timeout Threshold to 90. Assign this profile to every local user.")
def _(d):
    v = d.limit("expiration_constraint", "password_expiration_days", "credentials_timeout_threshold", 0)
    return on_default_profile(d, within(v, 1, 90), f"Credentials expire after: {f'{v} days' if v else 'never'}")


@rule("NALB-CO-000088", "access", "Basic authentication to the API", "Off",
      f"{SYSTEM_UI} > Access: clear Allow Basic Authentication.")
def _(d):
    on = bool(d.portal.get("allow_basic_authentication"))
    return ("FAIL" if on else "PASS"), f"Basic authentication: {'on' if on else 'off'}"


@rule("NALB-CO-000078", "system", "FIPS mode", "On",
      "Enable FIPS mode with the Controller upgrade package, after reviewing the feature limits. On Avi 32.1, post-quantum key "
      "exchange and ML-DSA do not work in FIPS mode.")
def _(d):
    on = bool(d.system.get("fips_mode"))
    return ("PASS" if on else "FAIL"), f"FIPS mode: {'on' if on else 'off'}"


@rule("NALB-CO-000097", "access", "SSH ciphers", "Only aes128-ctr and aes256-ctr",
      f"{SYSTEM_UI} > Access: set Allowed Ciphers to aes128-ctr,aes256-ctr.")
def _(d):
    c = d.system.get("ssh_ciphers") or []
    bad = subset_of(c, {"aes128-ctr", "aes256-ctr"})
    return ("PASS" if c and not bad else "FAIL"), "SSH ciphers: not limited, so every default cipher is allowed" if not c else \
        f"SSH ciphers: {', '.join(c)}"


@rule("NALB-CO-000073", "audit", "SNMP authentication", "SNMPv3 with an authentication type other than MD5",
      f"{SYSTEM_UI} > SNMP: choose SNMP V3 and an Auth Type other than MD5.")
def _(d):
    s = d.snmp()
    if not s["version"]:
        return "N/A", "SNMP is not configured"
    ok = s["version"] == 3 and s["auth"] and "MD5" not in s["auth"]
    return ("PASS" if ok else "FAIL"), f"SNMP v{s['version']}" + (f", authentication: {s['auth'] or 'none'}"
                                                                  if s["version"] == 3 else "")


# --------------------------------------------------------------------------
# STIG Readiness Guide: Service Engine
# --------------------------------------------------------------------------
WAF_UI = "Applications > Virtual Services > Settings > Profiles > WAF Policy"
STIG_CRS = {"920": "Protocol Validation", "931": "RFI", "932": "RCE", "942": "SQLi"}


def waf_or(b, fn) -> Tuple:
    """Run a WAF check on an HTTP virtual service. Without a policy the check is open."""
    if not b["is_http"]:
        return "N/A", "Not an HTTP virtual service"
    return fn(b["waf_policy"]) if b["waf_policy"] else ("FAIL", "WAF policy: none")


@rule("NALB-SE-000004", "engine", "WAF signature updates", "CRS auto-update on",
      f"{WAF_UI} > Signatures: turn on Enable CRS auto-update.", per_vs=True)
def _(d, b):
    return waf_or(b, lambda p: (("PASS" if p.get("auto_update_crs") else "FAIL"),
                                f"CRS auto-update: {'on' if p.get('auto_update_crs') else 'off'}"))


@rule("NALB-SE-000018", "engine", "TLS versions", "Only TLS 1.2 and 1.3",
      "Applications > Virtual Services > SSL Profile: accept only TLS 1.2 and TLS 1.3.", per_vs=True)
def _(d, b):
    if not b["ssl_enabled"]:
        return "N/A", "TLS is not enabled"
    if not b["ssl_profile"]:
        raise Unread("sslprofile")
    v = d.core.analyze_ssl_profile(b["ssl_profile"])["tls_versions"]
    return ("FAIL" if set(v) - {"TLSv1.2", "TLSv1.3"} else "PASS"), f"Accepted versions: {', '.join(v)}"


@rule("NALB-SE-000035", "engine", "Unused virtual services", "Virtual services that are not in use are disabled",
      "Applications > Virtual Services: disable or remove the virtual services that are not in use.")
def _(d):
    on = [v["name"] for v in d.vss if v.get("enabled") is not False]
    return "REVIEW", f"{len(on)} enabled virtual service(s): {d.who(on, 'vs', 12)}", "Confirm that each one is still in use."


@rule("NALB-SE-000042", "engine", "OCSP stapling on CA certificates", "On for every root and intermediate CA",
      "Templates > Security > SSL/TLS Certificates > Root/Intermediate CA: turn on Enable OCSP Stapling. If your environment has "
      "no OCSP, mark this rule as not applicable in a risk policy.")
def _(d):
    cas = [c for c in d.all("sslkeyandcertificate") if c.get("type") == "SSL_CERTIFICATE_TYPE_CA"]
    can = [c for c in cas if not (c.get("certificate") or {}).get("self_signed")]  # not possible on self-signed ones
    off = [c.get("name") for c in can if not c.get("enable_ocsp_stapling")]
    if not can:
        return "N/A", f"No intermediate CA certificates ({len(cas)} self-signed root(s))"
    return ("FAIL" if off else "PASS"), f"CA certificates without OCSP stapling: {d.who(off, 'cert')}"


@rule("NALB-SE-000047", "engine", "Idle connections", "TCP proxy idle duration of 600 seconds or less, or auto learn",
      "Applications > Virtual Services > TCP/UDP Profile > TCP Proxy: choose Custom and an Idle Duration of 600 or less.",
      per_vs=True)
def _(d, b):
    ref = b["vs"].get("network_profile_ref")
    if not ref:
        return "REVIEW", "TCP/UDP profile: not listed", "Check the TCP/UDP profile of this virtual service."
    p = d.by_ref("networkprofile", ref).get("profile") or {}
    if p.get("type") != "PROTOCOL_TYPE_TCP_PROXY":
        return "N/A", "The TCP/UDP profile is not a TCP proxy"
    t = p.get("tcp_proxy_profile") or {}
    if t.get("automatic", True):
        return "PASS", "TCP proxy: auto learn"
    v = int(t.get("idle_connection_timeout", 600))
    return within(v, 1, 600), f"Idle duration: {v} seconds" if v else "Idle duration: 0 (never)"


@rule("NALB-SE-000072", "engine", "WAF injection signatures", "CRS groups 920, 931, 932 and 942 enabled",
      f"{WAF_UI} > Signatures: enable CRS groups 920, 931, 932 and 942.", per_vs=True)
def _(d, b):
    def check(p):
        off = {m.group(1) for g in (p.get("crs_overrides") or []) + (p.get("crs_groups") or []) if g.get("enable") is False
               for m in [re.search(r"CRS_(\d{3})", str(g.get("name")))] if m} & set(STIG_CRS)
        return ("FAIL" if off else "PASS"), "Disabled groups: " + (", ".join(f"{x} ({STIG_CRS[x]})" for x in sorted(off))
                                                                    or "none of the four")
    return waf_or(b, check)


@rule("NALB-SE-000073", "engine", "WAF enforcement", "Enforcement mode",
      f"{WAF_UI}: set the policy to enforcement mode after tuning.", per_vs=True)
def _(d, b):
    return waf_or(b, lambda p: (("PASS" if p.get("mode") == "WAF_MODE_ENFORCEMENT" else "FAIL"), "WAF mode: " + (
        "enforcement" if p.get("mode") == "WAF_MODE_ENFORCEMENT" else "detection")))


@rule("NALB-SE-000077", "engine", "WAF policy assigned", "Every HTTP virtual service has a WAF policy",
      f"{WAF_UI}: select or create a WAF policy.", per_vs=True)
def _(d, b):
    return waf_or(b, lambda p: ("PASS", f"WAF policy: {d.who([p.get('name')], 'wafpolicy')}"))


# --------------------------------------------------------------------------
# Hardening Guide
# --------------------------------------------------------------------------
STRONG_SSH = {"chacha20-poly1305@openssh.com", "chacha20-poly1305", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com",
              "aes128-gcm", "aes256-gcm", "aes128-ctr", "aes192-ctr", "aes256-ctr"}


def access_rule(d: Platform, key: str) -> Tuple[str, str]:
    a = (d.system.get("mgmt_ip_access_control") or {}).get(key) or {}
    n = sum(len(a.get(k) or []) for k in ("addrs", "prefixes", "ranges", "group_refs"))
    anyone = any((p.get("mask") == 0) for p in a.get("prefixes") or [])
    if not n or anyone or a.get("match_criteria") == "IS_NOT_IN":
        return "FAIL", "any address" if not n or anyone else "every address except a list"
    return "PASS", f"{n} trusted entr{'y' if n == 1 else 'ies'}"


@rule("HG-ACC-01", "access", "Trusted addresses for the UI and API", "Only trusted networks",
      f"{SYSTEM_UI} > Access: list the trusted networks for API access, including your own, before you save.", "High")
def _(d):
    st, t = access_rule(d, "api_access")
    return st, f"UI and API access: {t}"


@rule("HG-ACC-02", "access", "Trusted addresses for SSH and the CLI shell", "Only trusted networks",
      f"{SYSTEM_UI} > Access: list the trusted networks for SSH and the CLI shell. Include the Controller and Service Engine "
      "addresses in the SSH list.", "High")
def _(d):
    (s1, t1), (s2, t2) = access_rule(d, "ssh_access"), access_rule(d, "shell_server_access")
    return ("FAIL" if "FAIL" in (s1, s2) else "PASS"), f"SSH: {t1}; CLI shell: {t2}"


@rule("HG-ACC-03", "access", "Portal TLS versions", "Only TLS 1.2 and 1.3",
      "Create an SSL/TLS profile of type System that accepts only TLS 1.2 and 1.3, then select it for the portal.", "High")
def _(d):
    ref = d.portal.get("sslprofile_ref")
    if not ref:
        return "REVIEW", "Portal SSL/TLS profile: not listed", "Check which SSL/TLS profile the portal uses."
    v = d.core.analyze_ssl_profile(d.by_ref("sslprofile", ref))["tls_versions"]
    return ("FAIL" if set(v) - {"TLSv1.2", "TLSv1.3"} else "PASS"), f"Accepted versions: {', '.join(v)}"


@rule("HG-ACC-04", "access", "Portal certificate", "A certificate signed by your CA",
      "Import a certificate from your CA under Templates > Security > SSL/TLS Certificates, then select it for the portal.", "Medium")
def _(d):
    facts = [cert_facts(d, c) for c in d.portal_certs()]
    if not facts:
        return "REVIEW", "No portal certificate is listed", "Check which certificate the Controller portal presents."
    return ("FAIL" if any(own for _t, own in facts) else "PASS"), "; ".join(t for t, _own in facts)


@rule("HG-ACC-05", "access", "Idle session timeout", "10 minutes or less",
      "User menu > My Account: set Session Timeout to 10, or set api_idle_timeout 10 in the controller properties.", "Medium")
def _(d):
    v = d.one("controllerproperties").get("api_idle_timeout")
    v = 15 if v is None else int(v)
    return within(v, 1, 10), f"Session timeout: {v} minutes" if v else "Session timeout: 0 (never)"


@rule("HG-ACC-06", "access", "Login banner and message of the day", "Both set",
      f"{SYSTEM_UI} > Access: set Login Banner and Message of the Day.", "Low")
def _(d):
    lc = d.system.get("linux_configuration") or {}
    off = [n for n, k in (("login banner", "banner"), ("message of the day", "motd")) if not str(lc.get(k) or "").strip()]
    return ("FAIL" if off else "PASS"), f"Not set: {', '.join(off)}" if off else "Both are set"


@rule("HG-ACC-07", "access", "SSH ciphers", "Only ChaCha20-Poly1305, AES-GCM and AES-CTR",
      f"{SYSTEM_UI} > Access: list only ChaCha20-Poly1305, AES-GCM and AES-CTR ciphers.", "Medium")
def _(d):
    c = d.system.get("ssh_ciphers") or []
    bad = subset_of(c, STRONG_SSH)
    if not c:
        return "REVIEW", "SSH ciphers: not limited, so the defaults of this release apply", \
            "Check the default SSH ciphers of your release, or list the allowed ones."
    return ("FAIL", f"Other ciphers allowed: {', '.join(bad)}") if bad else ("PASS", f"SSH ciphers: {', '.join(c)}")


@rule("HG-ACC-08", "access", "SSH message authentication", "SHA-2 and UMAC only, without MD5 or SHA-1",
      f"{SYSTEM_UI} > Access: list only SHA-2 and UMAC-128 HMACs.", "Medium")
def _(d):
    c = d.system.get("ssh_hmacs") or []
    bad = [x for x in c if not re.match(r"(hmac-sha2-(256|512)|umac-128)", x.strip().lower())]
    if not c:
        return "REVIEW", "SSH HMACs: not limited, so the defaults of this release apply", \
            "Check the default SSH HMACs of your release, or list the allowed ones."
    return ("FAIL", f"Other HMACs allowed: {', '.join(bad)}") if bad else ("PASS", f"SSH HMACs: {', '.join(c)}")


@rule("HG-ACC-09", "access", "Clickjacking protection", "On (the default)",
      "Controller shell: configure systemconfiguration > portal_configuration > enable_clickjacking_protection.", "Low")
def _(d):
    on = d.portal.get("enable_clickjacking_protection", True)
    return ("PASS" if on else "FAIL"), f"Clickjacking protection: {'on' if on else 'off'}"


@rule("HG-USR-01", "accounts", "Password complexity",
      "12 or more characters with 2 uppercase, 1 lowercase, 1 digit and 1 special",
      f"{PROFILE_UI}: set the complexity rules to 12 characters, 2 uppercase, 1 lowercase, 1 digit and 1 special.", "Medium")
def _(d):
    c = d.account_profile.get("complexity_constraint")
    if c is None:  # before 32.1 there is one length and one strength switch
        n, on = d.portal.get("minimum_password_length"), d.portal.get("password_strength_check")
        return ("PASS" if on and (n or 0) >= 12 else "FAIL"), \
            f"Minimum length: {shown(n)}; strength check: {'on' if on else 'off'}"
    need = {"min_length": 12, "min_uppercase": 2, "min_lowercase": 1, "min_numeric": 1, "min_special": 1}
    low = [f"{k[4:]} {c.get(k) or 0} (needs {v})" for k, v in need.items() if (c.get(k) or 0) < v]
    return ("FAIL" if low else "PASS"), "Too low: " + ", ".join(low) if low else "Meets every complexity rule"


@rule("HG-USR-02", "accounts", "Central sign-in", "TACACS+, LDAP or SAML",
      f"{SYSTEM_UI} > Authentication: choose Remote and add an authentication profile.", "High")
def _(d):
    n = len(d.remote_auth())
    return ("PASS" if n else "FAIL"), f"Remote authentication profiles: {n}" if n else "Local accounts only"


@rule("HG-USR-03", "accounts", "Redundant sign-in servers", "More than one AAA server",
      "Templates > Security > Auth Profile: add a second LDAP or TACACS+ server.", "Low")
def _(d):
    refs = d.remote_auth()
    if not refs:
        return "N/A", "Remote authentication is not used"
    profs = [d.by_ref("authprofile", r) for r in refs]
    servers = [s for p in profs for k in ("ldap", "tacacs_plus") for s in (p.get(k) or {}).get("server") or []]
    if not servers and any(p.get("saml") for p in profs):
        return "REVIEW", "SAML sign-in", "Confirm that the identity provider is highly available."
    return ("PASS" if len(servers) > 1 else "FAIL"), f"AAA servers: {d.who(servers, 'host')}"


@rule("HG-USR-04", "accounts", "Account lockout", "After 3 failed sign-ins",
      f"{PROFILE_UI}: set the failed sign-in limit to 3.", "Medium")
def _(d):
    v = d.limit("lockout_constraint", "lockout_max_auth_failures", "max_login_failure_count", 20)
    return within(v, 1, 3), f"Failed sign-ins before lockout: {v or '0 (never locks)'}"


@rule("HG-USR-05", "accounts", "Lockout evaluation period", "600 seconds or more",
      f"{PROFILE_UI}: set the lockout evaluation period to 600 seconds.", "Low")
def _(d):
    c = d.account_profile.get("lockout_constraint")
    if c is None:
        return "N/A", "This release does not have the setting"
    v = c.get("lockout_evaluation_period") or 0
    return within(v, 600, 10 ** 9), f"Evaluation period: {v} seconds"


@rule("HG-USR-06", "accounts", "Password expiry", "90 days or less",
      f"{PROFILE_UI}: set passwords to expire after 90 days.", "Medium")
def _(d):
    v = d.limit("expiration_constraint", "password_expiration_days", "credentials_timeout_threshold", 0)
    return within(v, 1, 90), f"Passwords expire after: {f'{v} days' if v else 'never'}"


@rule("HG-USR-07", "accounts", "Password history", "The last 8 passwords or more",
      f"{PROFILE_UI}: set the password history to 8.", "Low")
def _(d):
    v = d.limit("complexity_constraint", "password_history", "max_password_history_count", 0)
    return within(v, 8, 10 ** 6), f"Passwords remembered: {v}"


@rule("HG-USR-08", "accounts", "Super users", "Only network administrators",
      "Administration > Accounts > Users: remove Super User from accounts that do not need it.", "High")
def _(d):
    sup = [u.get("username") or u.get("name") for u in d.all("user") if u.get("is_superuser") and not u.get("is_internal_user")]
    return "REVIEW", f"Super users: {d.who(sup)}", "Confirm that each one is a network administrator who needs this access."


@rule("HG-USR-09", "accounts", "Daily and dormant accounts", "Named accounts for daily work; dormant accounts removed",
      "Delete accounts that are no longer used, and keep the admin password in a vault for emergencies.", "Medium")
def _(d):
    n = [u.get("username") or u.get("name") for u in d.local_users()]
    return "REVIEW", f"Active local accounts: {d.who(n)}", "Confirm that each one is in use and that admin is not used for daily work."


@rule("HG-USR-10", "accounts", "Tenant mapping for remote users", "Each remote user reaches only the tenants they need",
      "Edit the mapping rules of the authentication profile so that users get only the tenants they need.", "Medium")
def _(d):
    if not d.remote_auth():
        return "N/A", "Remote authentication is not used"
    a = d.system.get("admin_auth_configuration") or {}
    n = len(a.get("mapping_rules") or []) or len([x for x in a.get("remote_auth_configurations") or []
                                                  if x.get("auth_mapping_profile_ref")])
    return "REVIEW", f"Mapping rules or profiles: {n}", "Confirm that they give each group only the tenants and roles it needs."


@rule("HG-LOG-01", "audit", "SNMP access list", "Only trusted networks",
      f"{SYSTEM_UI} > Access: list the trusted networks for SNMP.", "Medium")
def _(d):
    if not d.snmp()["version"]:
        return "N/A", "SNMP is not configured"
    st, t = access_rule(d, "snmp_access")
    return st, f"SNMP access: {t}"


@rule("HG-LOG-02", "audit", "SNMP version", "SNMPv3", f"{SYSTEM_UI} > SNMP: choose SNMP V3.", "Medium")
def _(d):
    v = d.snmp()["version"]
    return ("N/A", "SNMP is not configured") if not v else (("PASS" if v == 3 else "FAIL"), f"SNMP v{v}")


@rule("HG-LOG-03", "audit", "Remote syslog", "At least two servers",
      "Operations > Notifications > Syslog: add two remote syslog servers.", "High")
def _(d):
    s = sorted({x["syslog_server"] for x in d.syslog_servers()})
    return ("PASS" if len(s) > 1 else "FAIL"), f"Syslog servers: {d.who(s, 'host')}"


@rule("HG-LOG-04", "audit", "Syslog encryption", "TLS",
      "Controller shell: configure alertsyslogconfig <name> > syslog_servers > tls_enable, with a client certificate.", "Medium")
def _(d):
    s = d.syslog_servers()
    if not s:
        return "N/A", "No syslog servers"
    bare = sorted({x["syslog_server"] for x in s if not x.get("tls_enable")})
    return ("FAIL" if bare else "PASS"), f"Syslog servers without TLS: {d.who(bare, 'host')}"


@rule("HG-LOG-05", "audit", "Time synchronization", "NTP configured", f"{SYSTEM_UI} > DNS/NTP: add your NTP servers.", "Medium")
def _(d):
    s = [x["addr"] for x in d.ntp()]
    return ("PASS" if s else "FAIL"), f"NTP servers: {d.who(s, 'host')}"


@rule("HG-SYS-01", "system", "Remote backup", "Scheduled backups copied to a remote server",
      "Administration > Controller > Configuration Backup: enable backups and Remote Server Backup.", "High")
def _(d):
    b = d.backup()
    found = f"Scheduled: {'unknown' if b['enabled'] is None else 'yes' if b['enabled'] else 'no'}; remote copy: " \
            f"{b['remote'] or 'none'}"
    if b["enabled"] is False or not b["remote"]:
        return "FAIL", found
    return ("PASS", found) if b["enabled"] else ("REVIEW", found, "Confirm that backups are scheduled.")


@rule("HG-SYS-02", "system", "Backup passphrase", "A complex passphrase",
      "Administration > Controller > Configuration Backup: set a complex passphrase and store it in a vault.", "Medium")
def _(d):
    return ("REVIEW", "Passphrase: set", "Confirm that it is complex and stored safely. The tool never sees its value.") \
        if d.backup()["passphrase"] else ("FAIL", "Passphrase: not set")


def _version_of(text: str) -> Tuple[Tuple[int, ...], Optional[int]]:
    """'31.2.2-2p3' -> ((31, 2, 2), 3)"""
    nums = tuple(int(x) for x in re.findall(r"\d+", text.split("-")[0])[:3])
    p = re.search(r"-\d+p(\d+)", text)
    return nums, int(p.group(1)) if p else None


@rule("HG-SYS-03", "system", "Security advisories", "No advisory in the list applies",
      "Upgrade the Controller and the Service Engines to the fixed release named in the finding, or later.", "Critical")
def _(d):
    vers = {CONTROLLER: d.version}
    unread = ""
    try:
        for s in d.all("serviceengine-inventory"):
            name = (s.get("config") or {}).get("name") or s.get("uuid")
            vers[name] = str((s.get("runtime") or {}).get("version") or "").split("(")[0].strip()
    except Unread:
        unread = ". The Service Engine versions could not be read"
    late = f". {stale_warning()}" if stale_warning() else ""
    bad, ask = {}, {}
    for name, ver in vers.items():
        hits, check, known = advisories_for(ver)
        for a, fixed in hits:
            bad.setdefault((a["id"], ver, fixed), (a, []))[1].append(name)
        if check or not known:
            ask.setdefault((ver or "not reported", check or "the version could not be compared"), []).append(name)

    def who(names):
        ses = [n for n in names if n != CONTROLLER]
        return " and ".join(([CONTROLLER] if CONTROLLER in names else []) + ([d.who(ses, "se")] if ses else []))
    todo = "; ".join(f"{who(n)} on {v}: {c}" for (v, c), n in ask.items())
    if bad:
        text = ". ".join(f"{who(n)} on {v}: affected by {a['id']}, {a['summary']}. Fixed in {fixed}" for (_i, v, fixed), (a, n) in
                         bad.items())
        worst = min((a["severity"] for a, _ in bad.values()), key=("Critical", "High", "Medium", "Low").index)
        return "FAIL", text + (f". To check: {todo}" if todo else "") + unread + late, "", worst
    if todo or unread:
        return "REVIEW", (todo or f"{CONTROLLER} on {d.version}: no match") + unread + late, \
            "Confirm the installed patch, or that Broadcom's workaround is in place. The API does not show either one."
    return "PASS", f"No match for the Controller or its Service Engines. {_known_text()}"


@rule("HG-SYS-04", "system", "Service Engine versions", "The same release as the Controller",
      "Administration > Controller > System Update: upgrade the Service Engine groups to the Controller's release.", "Medium")
def _(d):
    ses = d.all("serviceengine-inventory")
    if not ses:
        return "N/A", "No Service Engines"
    want = _version_of(d.version)[0]
    seen = {(s.get("config") or {}).get("name") or s.get("uuid"): str((s.get("runtime") or {}).get("version") or "") for s in ses}
    if not all(seen.values()):
        return "REVIEW", f"{len(ses)} Service Engine(s), version not reported", "Check the Service Engine versions in System Update."
    old = [n for n, v in seen.items() if _version_of(v.split("(")[0])[0] != want]
    return ("FAIL", f"On another release: {d.who(old, 'se')}") if old else ("PASS", f"{len(ses)} Service Engine(s) on the same release")


# What the guide recommends that no API shows
HARDENING_MANUAL = [
    ("Physical security", "Appliances and hosts are in a locked rack at a secure location, with redundant power."),
    ("Management network", "The management interface is not reachable from the internet, and administrators use a jump server."),
    ("Separate interfaces", "Management and data interfaces use different physical network cards."),
    ("Third-party software", "No packages were installed on the Controller or the Service Engines."),
    ("Default admin password", "It was changed at first sign-in and is kept in a vault."),
    ("Integration accounts", "vCenter, NSX and other integrations use their own service accounts."),
    ("vCenter access", "Avi components are in dedicated folders, and only Avi administrators can open their consoles."),
    ("Hosts and firmware", "The hypervisor and its hardware run current versions."),
    ("FIPS mode", "It is enabled only where required, after reviewing the pre-checks."),
]


# --------------------------------------------------------------------------
# Assessment
# --------------------------------------------------------------------------


def run_rules(core, d: Platform, baseline: str, vss: List[Tuple[dict, str]], workers: int,
              progress) -> List[Dict[str, Any]]:
    """One result per rule and target. A rule that cannot read what it needs is left for review."""
    d.vss = [v for v, _t in vss]
    rules = [r for r in RULES if r.baseline == baseline]
    out: List[Dict[str, Any]] = []

    def result(r: Rule, target: str, uuid: str, tenant: str, *args) -> Dict[str, Any]:
        try:
            res = r.fn(d, *args)
        except Unread as e:
            res = ("REVIEW", NO_READ.format(e), "Run again with more access, or check this setting yourself.")
        except core.RunCancelled:
            raise
        except Exception as e:  # never let one rule cost the report
            LOG.debug("Rule %s failed", r.rid, exc_info=True)
            d.gaps.append(f"Platform: rule {r.rid} could not be evaluated on {target} ({e})")
            res = ("REVIEW", "The setting has an unexpected format", "Check this setting yourself.")
        return {"check_id": r.rid, "vs": target, "vs_uuid": uuid, "tenant": tenant, "status": res[0],
                "severity": res[3] if len(res) > 3 else r.severity,  # a rule can rate what it found
                "found": res[1], "confirm": res[2] if len(res) > 2 else ""}

    for r in rules:
        if not r.per_vs:
            progress.status(f"Controller: {r.rid} {r.title}")
            out.append(result(r, CONTROLLER, "controller", "admin"))
    progress.advance("analyze")
    per_vs = [r for r in rules if r.per_vs]

    def one(item: Tuple[dict, str]) -> List[Dict[str, Any]]:
        v, tenant = item
        gaps: List[str] = []
        progress.status(f"{v.get('name')}: reading configuration")
        b = core.collect_vs_bundle(d.client, v, tenant, gaps)
        d.gaps += gaps
        res = [result(r, v["name"], v["uuid"], tenant, b) for r in per_vs]
        progress.advance("analyze")
        return res

    if per_vs and vss:
        for typ in ("networkprofile",):  # read once before the workers share it
            try:
                d.all(typ)
            except Unread:
                pass
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="avi") as ex:
            for res in ex.map(one, vss):
                out += res
    return out


def score_of(evals: List[Dict[str, Any]]) -> Optional[int]:
    """Share of rules with a clear result that pass. An open CAT I or Critical rule caps it at 80. A rule checked on
    several virtual services counts once, in proportion."""
    per: Dict[str, List[bool]] = {}
    for e in evals:
        if e["status"] in ("PASS", "FAIL"):
            per.setdefault(e["check_id"], []).append(e["status"] == "PASS")
    if not per:
        return None
    s = int(100 * sum(sum(v) / len(v) for v in per.values()) / len(per) + 0.5)
    top = any(e["status"] == "FAIL" and e["severity"] in ("Critical", "High") for e in evals)
    return min(s, 80) if top else s


def run(core, client, args, sel: Dict[str, Any], ctxc: Dict[str, Any], baseline: str, progress) -> Dict[str, Any]:
    """Assess one baseline and write its report and executive summary."""
    started = time.time()
    outdir = core.open_report_folder(args, f"platform-{baseline}")
    tl = threading.local()

    def on_request(desc: str) -> None:
        if getattr(progress, "cancelled", False):
            raise core.RunCancelled("Run cancelled")
        progress.status(f"{getattr(tl, 'vs', 'Platform')}: {desc}")

    vss = [(v, sel["vs_tenant"](v)) for v in sel["sel_vs"]] if baseline == "stig" else []
    d = Platform(core, client, ctxc["version"])
    client.on_request = on_request
    progress.start("analyze", "Checking platform", 1 + len(vss))
    try:
        if vss and not args.no_prefetch and len(vss) > 1:
            client.prefetch([v for v, _t in vss])
        evals = run_rules(core, d, baseline, vss, core.resolve_workers(args.workers, len(vss) or 1), progress)
    finally:
        client.on_request = None
    progress.finish("analyze", "Checked platform")

    progress.start("evaluate", "Evaluating", 1)
    rules = {r.rid: r for r in RULES if r.baseline == baseline}
    order = core.SEVERITY_ORDER.index

    def to_finding(e):
        r = rules[e["check_id"]]
        return core.Finding(r.rid, r.title, r.area, e["severity"], "FAIL", e["vs"], e["tenant"], e["found"], r.fix, {},
                            residual_risk=e["severity"])

    findings = sorted((to_finding(e) for e in evals if e["status"] == "FAIL"), key=lambda f: (order(f.severity), f.check_id, f.vs))
    governance, with_na = None, score_of(evals)
    policy = core.policy_for(args, set(rules))
    if policy:
        findings, governance = core.apply_risk_policy(policy, findings, evals)
        governance["score_with_not_applicable"] = with_na
        for n in governance["notes"]:
            LOG.info("Risk policy: %s on %s: %s", n["check_id"], n["vs"], n["note"])
    report = build_report(core, client, args, sel, ctxc, baseline, d, rules, evals, findings, governance)
    core.attach_history(args, report)
    sanitizer = None
    if args.sanitize:
        sanitizer = core.run_sanitizer(args)
        report = sanitize(core, sanitizer, d, sel, report)
        core.write_sanitize_key(args, sanitizer)
    if report["history"]:
        report["history"].pop("names", None)
    progress.advance("evaluate")
    progress.finish("evaluate", "Evaluated")

    stem, planned = output_names(core, args, baseline)
    fmts = core.formats_of(args)
    progress.start("write", "Writing report", max(1, len(planned)))
    written: List[str] = []

    def done(name: str) -> None:
        written.append(name)
        progress.advance("write", 1)

    p = lambda name: os.path.join(outdir, name)  # noqa: E731
    if "json" in fmts:
        core.write_json(report, p(f"{stem}.json"))
        done(f"{stem}.json")
    if "csv" in fmts:
        for x in write_csvs(core, report, outdir, stem):
            done(os.path.basename(x))
    full = f"{stem}." + next((x for x in ("pdf", "html", "md", "json") if x in fmts), "json")
    for summary, name in ((False, stem), (True, f"{stem}_executive_summary")):
        if summary and args.no_exec_summary:
            continue
        page = build_page(core, report, summary, full)
        if "md" in fmts:
            write_markdown(core, page, p(f"{name}.md"))
            done(f"{name}.md")
        if "html" in fmts:
            write_html(core, page, p(f"{name}.html"))
            done(f"{name}.html")
        if "pdf" in fmts and write_pdf(core, page, p(f"{name}.pdf")):
            done(f"{name}.pdf")
    cal = core.review_calendar(report) if report["governance"] else None
    if cal:
        with open(p(f"{stem}_review_dates.ics"), "w", encoding="utf-8", newline="") as fh:
            fh.write(cal)
        done(f"{stem}_review_dates.ics")
    progress.finish("write", f"Wrote {len(written)} file(s)")
    if sanitizer:
        core.scrub_log(outdir, sanitizer, lambda t: hide_names(sanitizer, d, t))
    return {"report": report, "outdir": outdir, "written": written, "elapsed": time.time() - started, "platform": baseline}


def build_report(core, client, args, sel, ctxc, baseline, d, rules, evals, findings, governance) -> Dict[str, Any]:
    info, now = BASELINES[baseline], core.utcnow()
    score = score_of(evals)
    counts = Counter(e["status"] for e in evals)
    sev = Counter(f.severity for f in findings)
    meta = {
        "controller": getattr(client, "base", args.controller), "controller_version": ctxc["version"],
        "generated_at": now.strftime("%Y-%m-%d %H:%M UTC"), "generated_ts": now.isoformat(timespec="seconds"),
        "report_type": "platform", "report_type_label": "Platform Security", "baseline": baseline,
        "baseline_label": info["label"], "baseline_source": info["source"],
        "tenants": ["All Tenants"] if sel["all_tenants"] else [t["name"] for t in sel["sel_t"]],
        "clouds": ["All Clouds"] if len(sel["sel_c"]) == len(sel["clouds"]) else [c["name"] for c in sel["sel_c"]],
        "virtual_services": [v["name"] for v in d.vss], "duration_label": "Point in time",
        "period_start": now.strftime("%Y-%m-%d"), "period_end": now.strftime("%Y-%m-%d"), "fips_mode": ctxc["fips_mode"],
        "script_version": core.SCRIPT_VERSION, "demo": bool(args.demo),
        "tls_verification": bool(args.demo or args.ca_bundle or not args.insecure),
        "framework_keys": [baseline], "frameworks": [info["label"]], "pqc_target": "CNSA 2.0",
        "advisory_list": advisory_age(),
        "checks_in_scope": sorted(rules), "rule_fingerprints": fingerprints(core, rules),
        "report_id": str(__import__("uuid").uuid4()),
        "generated_by": getattr(client, "username", None) or ("demo" if args.demo else "unknown"),
        "report_title": args.report_title, "brand_logo": args.brand_logo}
    for e in evals:
        r = rules[e["check_id"]]
        e.update(title=r.title, area=r.area, expected=r.expected, fix=r.fix)
        if baseline == "stig":
            _s, req, cci, srg = STIG[r.rid]
            e.update(requirement=req, cci=cci, srg=srg, vuln_id=f"V-{r.rid}", cat=CAT[r.severity])
    return {
        "meta": meta,
        "executive_summary": {
            "overall_score": score if score is not None else 0,
            "overall_level": core.posture_level(score) if score is not None else "Not assessed",
            "pqc_score": None, "pqc_level": None, "status_counts": {k: counts[k] for k in ("PASS", "FAIL", "REVIEW", "N/A")},
            "severity_counts": {s: sev[s] for s in core.SEVERITY_ORDER},
            "critical_findings": [asdict(f) for f in findings if f.severity == "Critical"]},
        "compliance_mapping": {},
        "risk": {"vs_scores": {}, "findings": [asdict(f) for f in findings], "remediation_plan": core.remediation_plan(findings)},
        "advisories": [], "governance": governance, "history": None, "evaluations": evals,
        "data_gaps": sorted(set(d.gaps)),
        "inventory": [{"name": CONTROLLER, "uuid": "controller", "tenant": "admin"}]
                     + [{"name": v["name"], "uuid": v["uuid"], "tenant": sel["vs_tenant"](v)} for v in d.vss]}


def fingerprints(core, rules: Dict[str, Rule]) -> Dict[str, str]:
    import hashlib
    import inspect
    out = {}
    for rid, r in rules.items():
        try:
            src = inspect.getsource(r.fn)
        except (OSError, TypeError):
            src = core.SCRIPT_VERSION
        extra = json.dumps(advisory_list()["advisories"], sort_keys=True) if rid == "HG-SYS-03" else ""
        out[rid] = hashlib.sha256(f"{r.severity}{src}{extra}".encode()).hexdigest()[:12]
    out["_scoring"] = "platform-1"
    return out


def hide_names(s, d: Platform, text: str) -> str:
    """Replace the names a result quotes. Only results are searched, so a user called 'backup' cannot change other text."""
    for n in sorted(d.names, key=len, reverse=True):
        kind = d.names[n]
        if kind in ("vs", "host") or n in ("admin",) or n.startswith(("System-", "Default-")):
            continue  # virtual services and addresses are replaced everywhere, by the shared sanitizer
        text = re.sub(rf"(?<![\w-]){re.escape(n)}(?![\w-])", s._person(n, kind), text)
    return text


def sanitize(core, s, d: Platform, sel, report) -> Dict[str, Any]:
    for n, kind in d.names.items():
        if kind == "host":
            s.host(n)
    for v in d.vss:
        s.token(v["name"], "vs")
        s.token(v["uuid"], "uuid")
        s.token(sel["vs_tenant"](v), "tenant")
    for e in report["evaluations"]:
        e["found"] = hide_names(s, d, e["found"])
    for f in report["risk"]["findings"] + report["executive_summary"]["critical_findings"]:
        f["evidence"] = hide_names(s, d, f["evidence"])
    out = s.sanitize_report(report, [])
    out["meta"]["generated_by"] = "redacted"
    return out


# --------------------------------------------------------------------------
# Output files
# --------------------------------------------------------------------------


def output_names(core, args, baseline: str) -> Tuple[str, List[str]]:
    stem = f"avi_platform_{baseline}_report" + ("_sanitized" if args.sanitize else "")
    fmts = core.formats_of(args)
    policy = core.policy_for(args, {r.rid for r in RULES if r.baseline == baseline})
    names = [f"{stem}.json"] if "json" in fmts else []
    if "csv" in fmts:
        names += [f"{stem}_{n}.csv" for n in ("checks", "findings") + (("risk_register", "risk_policy_notes") if policy else ())
                  + (("history", "changes") if getattr(args, "_history_used", False) else ())]
    for name in (stem,) if args.no_exec_summary else (stem, f"{stem}_executive_summary"):
        names += [f"{name}.{x}" for x in ("md", "html", "pdf") if x in fmts]
    if policy and any(r.get("review_by") for sec in core.POLICY_SECTIONS for r in policy[sec]):
        names.append(f"{stem}_review_dates.ics")
    return stem, names


def write_csvs(core, report: dict, outdir: str, stem: str) -> List[str]:
    files, stig = [], report["meta"]["baseline"] == "stig"
    words = BASELINES[report["meta"]["baseline"]]["words"]

    def w(name, header, rows):
        path = os.path.join(outdir, f"{stem}_{name}.csv")
        with open(path, "w", newline="", encoding="utf-8") as fh:
            cw = csv.writer(fh)
            cw.writerow(header)
            cw.writerows(rows)
        files.append(path)

    areas = {k: t for k, t, _w in AREAS}
    extra = ["vuln_id", "cat", "cci", "srg", "requirement"] if stig else []
    w("checks", ["check_id", "title", "area", "severity", "status", "target", "found", "expected", "confirm", "fix"] + extra,
      [[e["check_id"], e["title"], areas[e["area"]], e["severity"], words[e["status"]], e["vs"], e["found"], e["expected"],
        e["confirm"], e["fix"]] + [e[k] for k in extra] for e in report["evaluations"]])
    w("findings", ["severity", "check_id", "title", "area", "target", "found", "fix", "residual_risk"],
      [[f["severity"], f["check_id"], f["title"], areas[f["category"]], f["vs"], f["evidence"], f["remediation"],
        f["residual_risk"]] for f in report["risk"]["findings"]])
    core.write_tracking_csvs(report, w)
    return files


# --------------------------------------------------------------------------
# Pages: one list of blocks, drawn as HTML, PDF and Markdown
# --------------------------------------------------------------------------
STATUS_CLS = {"PASS": "ok", "FAIL": "bad", "N/A": "na", "REVIEW": "warn"}
STATUS_COLOR = {"PASS": "#4f9a1a", "FAIL": "#c21d00", "REVIEW": "#d98b00", "N/A": "#8c989d"}


def build_page(core, report: dict, summary: bool, full_name: str) -> Dict[str, Any]:
    m, es, evals = report["meta"], report["executive_summary"], report["evaluations"]
    base, stig = BASELINES[m["baseline"]], m["baseline"] == "stig"
    words, n, fnd = base["words"], es["status_counts"], report["risk"]["findings"]
    rated = n["PASS"] + n["FAIL"]
    level = (lambda s: CAT.get(s, s)) if stig else (lambda s: s)
    sev = es["severity_counts"]
    top = [s for s in ("Critical", "High") if sev[s]]
    status = lambda e: {"badge": words[e["status"]], "cls": STATUS_CLS[e["status"]]}  # noqa: E731
    areas = []
    for key, title, why in AREAS:
        ev = [e for e in evals if e["area"] == key]
        if ev:
            areas.append({"title": title, "why": why, "evals": ev, "count": Counter(e["status"] for e in ev),
                          "worst": min((e["severity"] for e in ev if e["status"] == "FAIL"), key=core.SEVERITY_ORDER.index,
                                       default=None)})
    ratio = lambda a: (a["count"]["PASS"], a["count"]["PASS"] + a["count"]["FAIL"])  # noqa: E731
    if top:
        verdict = "Action required: " + " and ".join(f"{sev[s]} {level(s)}" for s in top) + \
                  (" result(s) are open." if stig else " finding(s) need attention first.")
    elif fnd:
        verdict = f"Attention needed: {len(fnd)} result(s) are open, none of them {'CAT I' if stig else 'critical or high'}."
    elif rated:
        verdict = "Good standing: every rule with a clear result passes."
    else:
        verdict = "Attention needed: no setting could be read. Check the access of the account."
    msgs = [f"The Platform Security Score is {es['overall_score']}/100 ({es['overall_level']}): {n['PASS']} of {rated} results pass."
            if rated else "The Platform Security Score could not be calculated."]
    if areas and any(ratio(a)[1] for a in areas):
        weak = min((a for a in areas if ratio(a)[1]), key=lambda a: ratio(a)[0] / ratio(a)[1])
        if ratio(weak)[0] < ratio(weak)[1]:
            msgs.append(f"The weakest area is {weak['title']}, with {ratio(weak)[0]} of {ratio(weak)[1]} results passing.")
    if n["REVIEW"]:
        msgs.append(f"{n['REVIEW']} result(s) need a person: the configuration alone cannot settle them. They do not count in the "
                    f"score.")
    unread = [e for e in evals if e["found"].startswith("Not read:")]
    if unread:
        msgs.append(f"{len(unread)} result(s) could not be read with this account. See Appendix B of the full report.")
    if stig and not m["controller_version"].startswith("31."):
        msgs.append(f"The Readiness Guide was written for Avi 31.x and this Controller runs {m['controller_version']}. Some settings "
                    f"moved; the checks read both forms.")
    if stale_warning():
        msgs.append(stale_warning())
    g = report["governance"]
    if g:
        msgs.append(f"Customer decisions: {g['lowered']} finding(s) rated lower, {g['raised']} rated higher and "
                    f"{len(g['not_applicable'])} marked not applicable.")
    info = [("Baseline", m["baseline_source"]), ("Controller", m["controller"]), ("Avi version", m["controller_version"]),
            ("FIPS mode", "Enabled" if m["fips_mode"] else "Disabled")] + \
           ([("Virtual services", str(len(m["virtual_services"])))] if stig else [])
    card = {"title": "Platform Security Score", "score": es["overall_score"] if rated else None, "chip": base["chip"],
            "rows": [(a["title"], "Results passing", ratio(a)[0] / ratio(a)[1] if ratio(a)[1] else None,
                      f"{ratio(a)[0]}/{ratio(a)[1]}" if ratio(a)[1] else "N/A") for a in areas],
            "foot": "Results that need review or do not apply are not counted" if summary else
                    "Refer to Appendix B for how the score is calculated"}
    stack = {"title": f"Results by status (total {len(evals)})",
             "parts": [(words[s], n[s], STATUS_COLOR[s]) for s in ("PASS", "FAIL", "REVIEW", "N/A")]}
    area_table = {"title": "Results by Area", "header": ["Area", words["PASS"], words["FAIL"], words["REVIEW"], words["N/A"],
                                                         "Most severe"], "widths": [2.6, 0.9, 0.7, 0.95, 0.95, 1.0],
                  "rows": [[a["title"], a["count"]["PASS"], a["count"]["FAIL"], a["count"]["REVIEW"], a["count"]["N/A"],
                            sev_cell(a["worst"], stig) if a["worst"] else "None"] for a in areas]}
    plan = report["risk"]["remediation_plan"]
    rem = {"title": "Remediation Priorities", "header": ["Priority", "Severity", "Finding", "Where", "How to fix it"],
           "widths": [0.95, 0.85, 1.9, 1.4, 3.6],
           "rows": [[p["priority"], sev_cell(p["severity"], stig), f"{p['check_id']} {p['title']}", ", ".join(p["vs"]),
                     p["remediation"]] for p in plan]}
    if g:
        rem["header"].insert(2, "Residual risk")
        rem["widths"].insert(2, 0.85)
        for row, p in zip(rem["rows"], plan):
            row.insert(2, {"sev": p["residual_risk"]})
    review = {"title": "Results a Person Has to Settle", "header": ["Check", "Severity", "Where", "What the tool saw", "What to confirm"],
              "widths": [1.7, 0.8, 1.0, 2.5, 2.6],
              "rows": [[f"{e['check_id']} {e['title']}", sev_cell(e["severity"], stig), e["vs"], e["found"], e["confirm"]]
                       for e in evals if e["status"] == "REVIEW"]}
    gov, hist = core.build_governance_view(report), core.build_history_view(report)
    title = m.get("report_title") or core.DEFAULT_REPORT_TITLE
    header = f"Platform Security: {base['label']} | {m['period_end']}"
    page = {"meta": m, "title": title, "header": header, "cards": [card], "governance": gov, "history": hist, "report": report,
            "subtitle": f"Platform Security: {base['label']}" + (" - Executive Summary" if summary else ""), "summary": summary,
            "sections": []}
    sec = page["sections"].append
    sec({"level": 0, "id": "s1", "title": "1. Executive Summary", "blocks": [
        ("lead", f"How the Avi {'Controller and Service Engines compare' if stig else 'Controller compares'} with the "
                 f"{base['label']}."), ("info", info), ("cards",), ("verdict", verdict), ("bullets", msgs)]})
    if summary:
        first = dict(rem, title="Top Priorities", rows=rem["rows"][:6])
        sec({"level": 0, "id": "s2", "title": "2. Results", "blocks": [("stack", stack), ("table", area_table), ("table", first)]})
        k = 3
        if gov:
            sec({"level": 0, "id": "s3", "title": f"{k}. Risk Governance", "blocks": governance_blocks(gov, True)})
            k += 1
        if hist:
            sec({"level": 0, "id": "s4", "title": f"{k}. {hist['title']}", "blocks": [("history", True)]})
        page["sections"][-1]["blocks"].append(("small", f"Every result, with evidence and steps to fix it: {full_name}. "
                                                        f"{base['note']}"))
        return page
    tiles = [(n["FAIL"], len(evals), f"Results {'open' if stig else 'that fail'}")] + \
            ([(sev["High"], None, "CAT I open"), (sev["Medium"], None, "CAT II open")] if stig else
             [(sev["Critical"], None, "Critical findings"), (sev["High"], None, "High findings")]) + \
            [(n["REVIEW"], None, "Results that need review")]
    sec({"level": 0, "id": "s2", "title": "2. Results Overview", "break": True, "blocks": [
        ("tiles", tiles, 4), ("stack", stack), ("table", area_table), ("small", base["note"])]})
    sec({"level": 0, "id": "s3", "title": "3. Results by Area", "break": True, "blocks": []})
    for i, a in enumerate(areas, 1):
        single = [e for e in a["evals"] if e["vs"] == CONTROLLER]
        many = [e for e in a["evals"] if e["vs"] != CONTROLLER]
        blocks: List[Tuple] = [("lead", a["why"])]
        if single:
            blocks.append(("table", {"title": None, "header": ["Check", "Severity", "Found", "Expected", "Result"],
                                     "widths": [2.0, 0.8, 2.6, 2.1, 0.95],
                                     "rows": [[f"{e['check_id']} {e['title']}", sev_cell(e["severity"], stig), e["found"], e["expected"],
                                               status(e)] for e in single]}))
        if many:
            blocks.append(("table", {"title": "By virtual service", "header": ["Check", "Severity", "Virtual service", "Found", "Result"],
                                     "widths": [2.1, 0.8, 1.4, 2.8, 0.95],
                                     "rows": [[f"{e['check_id']} {e['title']}", sev_cell(e["severity"], stig), e["vs"], e["found"],
                                               status(e)] for e in sorted(many, key=lambda e: (e["check_id"], e["vs"]))]}))
        acts: Dict[str, dict] = {}
        for f in fnd:
            if f["category"] == next(k for k, t, _w in AREAS if t == a["title"]):
                acts.setdefault(f["check_id"], {"id": f["check_id"], "title": f["title"], "text": f["remediation"], "vs": []})[
                    "vs"].append(f["vs"])
        blocks.append(("actions", list(acts.values())))
        sec({"level": 1, "id": f"a{i}", "title": f"3.{i} {a['title']}", "blocks": blocks})
    manual = [("lead", "These results do not count in the score. Confirm each one, then record it with a risk policy or in your own "
                       "system."), ("table", review)] if review["rows"] else [("lead", "Nothing is left to confirm.")]
    if not stig:
        manual.append(("table", {"title": "Recommendations No API Shows", "header": ["Topic", "What the guide recommends"],
                                 "widths": [1.6, 5.6], "rows": [[t, x] for t, x in HARDENING_MANUAL]}))
    sec({"level": 0, "id": "s4", "title": "4. What You Need to Confirm", "break": True, "blocks": manual})
    sec({"level": 0, "id": "s5", "title": "5. Remediation", "break": True, "blocks": [("table", rem)]})
    k = 6
    if gov:
        sec({"level": 0, "id": "s6", "title": f"{k}. Risk Governance", "break": True, "blocks": governance_blocks(gov, False)})
        k += 1
    if hist:
        sec({"level": 0, "id": "s7", "title": f"{k}. {hist['title']}", "break": True, "blocks": [("history", False)]})
    if stig:
        seen: Dict[str, dict] = {e["check_id"]: e for e in evals}
        ref = {"title": None, "header": ["Rule", "CAT", "Requirement", "CCI", "SRG"], "widths": [1.15, 0.6, 4.0, 0.9, 1.7],
               "rows": [[r, e["cat"], e["requirement"], e["cci"], e["srg"]] for r, e in sorted(seen.items())]}
    else:
        ref = {"title": None, "header": ["Check", "Severity", "Title", "Expected"], "widths": [0.9, 0.8, 2.4, 3.4],
               "rows": [[r.rid, {"sev": r.severity}, r.title, r.expected] for r in RULES if r.baseline == "hardening"]}
    sec({"level": 0, "id": "apA", "title": "Appendix A. Rule Reference", "break": True,
         "blocks": [("lead", f"Source: {m['baseline_source']}. {base['note']}"), ("table", ref)]})
    sec({"level": 0, "id": "apB", "title": "Appendix B. Method and Data Collection Gaps", "break": True, "blocks": [
        ("lead", f"The score is the share of rules with a clear result that pass. A rule checked on several virtual services counts "
                 f"once, in proportion. An open {'CAT I' if stig else 'Critical or High'} rule caps the score at 80. Results that need "
                 f"review or do not apply are left out. Configuration is a snapshot taken when the report was generated, and settings "
                 f"the API leaves out are read as Avi's default."),
        ("bullets", report["data_gaps"] or ["No data collection gaps."])]})
    return page


def sev_cell(s: str, stig: bool) -> Any:
    return {"sev": s, "as": CAT[s]} if stig else {"sev": s}


def governance_blocks(g: Dict[str, Any], summary: bool) -> List[Tuple]:
    return [("lead", g["lead"]), ("tiles", g["tiles"], 3), ("stack", g["stack"])] + \
        [("table", t) for t in (g["summary_tables"] if summary else g["tables"])]


def write_html(core, page: Dict[str, Any], path: str) -> None:
    h = core._h
    out = []
    if not page["summary"]:
        out.append("<h1>Table of Contents</h1><nav class='toc'><ol>" + "".join(
            f"<li class='{'sub' if s['level'] else ''}'><a href='#{s['id']}'>{h(s['title'])}</a></li>"
            for s in page["sections"]) + "</ol></nav>")
    for s in page["sections"]:
        tag = "h2" if s["level"] else "h1"
        out.append(f"<{tag} id='{s['id']}'>{h(s['title'])}</{tag}>")
        for b in s["blocks"]:
            k = b[0]
            if k in ("lead", "small"):
                out.append(f"<p class='{k}'>{h(b[1])}</p>")
            elif k == "info":
                out.append("<div class='info'>" + "".join(f"<div><span>{h(a)}:</span><span>{h(v)}</span></div>" for a, v in b[1])
                           + "</div>")
            elif k == "cards":
                out.append(core._html_cards(page))
            elif k == "verdict":
                out.append(f"<div class='verdict {core._verdict_cls(b[1])}'>{h(b[1])}</div>")
            elif k == "bullets":
                out.append("<ul>" + "".join(f"<li>{h(x)}</li>" for x in b[1]) + "</ul>")
            elif k == "tiles":
                out.append(core._html_tiles(b[1], b[2]))
            elif k == "stack":
                out.append(core._html_stack(b[1]))
            elif k == "table":
                out.append(core._html_table(b[1]))
            elif k == "history":
                out.append(core._html_history(page, summary=b[1]).split("</h2>" if b[1] else "</h1>", 1)[1])
            elif k == "actions":
                acts = "".join(f"<li><b>{h(a['id'])} {h(a['title'])}</b>{h(a['text'])}<div class='small'>Affected: "
                               f"{h(', '.join(sorted(set(a['vs']))))}</div></li>" for a in b[1])
                out.append("<h3>How to fix it</h3>" + (f"<ul class='actions'>{acts}</ul>" if acts else
                                                       "<div class='empty'>Nothing is open in this area</div>"))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(core._html_shell(page, page["title"], page["subtitle"], "".join(out)))


def write_pdf(core, page: Dict[str, Any], path: str) -> bool:
    def story(H_, avail, st, F, C):
        from reportlab.platypus import CondPageBreak, KeepTogether, PageBreak, Paragraph, Spacer
        esc, s = html.escape, []
        for sec in page["sections"]:
            if sec.get("break"):
                s.append(PageBreak())
            elif sec["level"] or page["summary"] and s:
                s.append(CondPageBreak(3.2 * 72))
            s.append(H_(sec["level"], sec["title"]))
            for b in sec["blocks"]:
                k = b[0]
                if k in ("lead", "small"):
                    s.append(Paragraph(esc(b[1]), st[k]))
                elif k == "info":
                    s += core._pdf_info(b[1], avail, st, F)
                elif k == "cards":
                    s += core._pdf_cards(page, avail, st, F, C)
                elif k == "verdict":
                    s += core._pdf_verdict(b[1], avail, st, F, C)
                elif k == "bullets":
                    s += [Paragraph("\u2022 " + esc(x), st["body"]) for x in b[1]]
                elif k == "tiles":
                    s += [core._pdf_tiles(b[1], avail, st, F, C, per_row=b[2]), Spacer(1, 6)]
                elif k == "stack":
                    s += core._pdf_stack(b[1], avail, st, F, C)
                elif k == "table":
                    s += core._pdf_table(b[1], avail, st, F, C)
                elif k == "history":
                    s += core._pdf_history(page, H_, avail, st, F, C, summary=b[1])[2:]
                elif k == "actions":
                    s += [CondPageBreak(72), Paragraph("How to fix it", st["h3"])]
                    s += [KeepTogether([Paragraph(
                        f"<font name='{F['medium']}'>{esc(a['id'])} {esc(a['title'])}</font><br/>{esc(a['text'])}<br/>"
                        f"<font color='{core.BRAND['muted']}' size='7.2'>Affected: {esc(', '.join(sorted(set(a['vs']))))}</font>",
                        st["body"].clone("act", leftIndent=8, spaceAfter=5))]) for a in b[1]] or \
                        [Paragraph("Nothing is open in this area.", st["body"])]
        return s

    return core._pdf_build(path, page, story, page["title"], page["subtitle"], toc=not page["summary"])


def write_markdown(core, page: Dict[str, Any], path: str) -> None:
    md, m = core.md, page["meta"]
    out = [f"# {md(page['title'])}: {md(page['subtitle'])}", "", f"*Generated {md(m['generated_at'])} by avi_security_report.py "
           f"v{core.SCRIPT_VERSION}*", ""] + [f"> **{md(b)}**\n" for b in core.report_banners(m)]
    for s in page["sections"]:
        out += [f"{'###' if s['level'] else '##'} {md(s['title'])}", ""]
        for b in s["blocks"]:
            k = b[0]
            if k == "lead":
                out += [md(b[1]), ""]
            elif k == "small":
                out += [f"*{md(b[1])}*", ""]
            elif k == "verdict":
                out += [f"**{md(b[1])}**", ""]
            elif k == "info":
                out += [core._md_table(["Item", "Value"], [list(x) for x in b[1]]), ""]
            elif k == "cards":
                c = page["cards"][0]
                out += [f"**{c['title']}: {c['score']}/100**" if c["score"] is not None else f"**{c['title']}: not assessed**", "",
                        core._md_table(["Area", "Results passing"], [[r[0], r[3]] for r in c["rows"]]), ""]
            elif k == "bullets":
                out += [f"- {md(x)}" for x in b[1]] + [""]
            elif k == "tiles":
                out += [f"- {md(label)}: **{n}**" for n, _d, label in b[1]] + [""]
            elif k == "stack":
                out += [md(b[1]["title"]) + ": " + ", ".join(f"{md(a)} {n}" for a, n, _c in b[1]["parts"]), ""]
            elif k == "table":
                t = b[1]
                out += ([f"**{md(t['title'])}**", ""] if t.get("title") else []) + \
                    [core._md_table(t["header"], [[core._cell_text(c) for c in r] for r in t["rows"]]) if t["rows"] else "None.", ""]
            elif k == "history":
                out += core._md_history(page["report"], summary=b[1])[3:] + [""]
            elif k == "actions":
                out += ["**How to fix it**", ""] + ([f"- **{md(a['id'])} {md(a['title'])}** ({md(', '.join(sorted(set(a['vs']))))}): "
                                                    f"{md(a['text'])}" for a in b[1]] or ["Nothing is open in this area."]) + [""]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")


def print_summary(res: Dict[str, Any]) -> None:
    es, m = res["report"]["executive_summary"], res["report"]["meta"]
    n, words = es["status_counts"], BASELINES[m["baseline"]]["words"]
    print("\n" + "=" * 70)
    print(f" Platform Security report complete in {res['elapsed']:.1f}s ({m['baseline_label']})")
    print(f" Platform score {es['overall_score']}/100 ({es['overall_level']}) | "
          + ", ".join(f"{words[k]}: {n[k]}" for k in ("PASS", "FAIL", "REVIEW", "N/A")))
    g, h = res["report"]["governance"], res["report"]["history"]
    if g:
        print(f" Customer decisions | rated lower: {g['lowered']}, rated higher: {g['raised']}, not applicable: "
              f"{len(g['not_applicable'])}")
    if h and h["compared"]:
        print(f" Since last assessment | platform score {h['trend'][-2]['score']} to {h['trend'][-1]['score']}, new: "
              f"{h['changes']['New']}, resolved: {len(h['resolved'])}")
    print(f" Output: {os.path.abspath(res['outdir'])}")
    for w in res["written"]:
        print(f"   - {w}")
    print("=" * 70)
