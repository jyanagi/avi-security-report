#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
avi_security_report.py  v1.2.0-rc.1

Web Security / Application Security and Post-Quantum Cryptography (PQC)
compliance reporting for VMware Avi Load Balancer (built for the 32.1.x
object model; works read-only against any 31.2.1+ controller).

What it does
  * Prompts for tenant(s), cloud(s), virtual service(s), report type and
    duration (paginated numbered menus, 10 per page, "A" = all).
  * Pulls configuration (SSL/TLS profiles, certificates, WAF policies and CRS,
    bot policies, application/analytics profiles, network security and HTTP
    policies, pools) and traffic analytics (application logs, metrics).
  * Analyzes TLS versions, cipher suites (FIPS / CNSA classification), PQC
    readiness (ML-KEM key exchange groups, ML-DSA certificates), certificates,
    WAF coverage, API discovery (Shadow / Orphan / Zombie / Active), bot and
    DDoS protections, HTTP hardening, logging and authentication.
  * Evaluates CNSA 1.0/2.0, FIPS 140-3/140-2, GDPR, HIPAA, PCI-DSS 4.0.1,
    NIST SP 800-207 and NIST SP 800-53 alignment.
  * Writes JSON, CSV, Markdown, HTML and PDF reports plus a run log.

The script never changes controller configuration (GET requests only, plus
/login and /logout).

Run `python3 avi_security_report.py --help` for options, or `--demo` to
generate a sample report from built-in data with no controller.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import getpass
import html
import json
import logging
import math
import os
import re
import ssl
import sys
import threading
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
except ImportError:  # demo mode still works without requests
    requests = None

SCRIPT_VERSION = "1.2.0-rc.2"
DEFAULT_REPORT_TITLE = "VMware Avi Security Assessment Report"
PRODUCT_NAME = "VMware Avi Load Balancer"
LOG = logging.getLogger("avi_secreport")

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

DURATIONS = {
    "7d": ("Last 7 Days", 7 * 86400),
    "month": ("Last Month (30 days)", 30 * 86400),
    "quarter": ("Last Quarter (90 days)", 90 * 86400),
    "year": ("Last Year (365 days)", 365 * 86400),
}

REPORT_TYPES = {
    "app": "Application Security",
    "web": "Web Security",
    "full": "Web & Application Security",
}

# What the report menu and --report-type offer. Platform Security is a separate report with its own baselines.
REPORT_MENU = [("platform", "Platform Security"), ("app", "Application Security"), ("web", "Web Security"),
               ("full", "Web & Application Security"), ("all", "All (Platform Security, Web & Application Security)")]
BASELINE_MENU = [("hardening", "Avi Hardening Guide"), ("stig", "VMware STIG Readiness Guide"),
                 ("both", "Both (one report for each)")]

# Which check categories feed each report type.
REPORT_SCOPE = {
    "web": {"crypto", "pqc", "certificate", "transport", "waf_presence", "logging", "backend", "platform"},
    "app": {"waf_presence", "waf", "api", "bot_ddos", "auth", "transport", "logging"},
    "full": {"crypto", "pqc", "certificate", "transport", "waf_presence", "waf", "api",
             "bot_ddos", "auth", "logging", "backend", "platform"},
}

TLS_ENUM = {
    "SSL_VERSION_SSLV3": "SSLv3",
    "SSL_VERSION_TLS1": "TLSv1.0",
    "SSL_VERSION_TLS1_1": "TLSv1.1",
    "SSL_VERSION_TLS1_2": "TLSv1.2",
    "SSL_VERSION_TLS1_3": "TLSv1.3",
}
DEPRECATED_TLS = {"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"}

# Avi 32.1 PQC key-exchange group strings (EC Named Curve field).
# Source: Avi 32.1 Configuration Guide, "Post Quantum Cryptography".
# value: (kind, ML-KEM parameter set)
PQC_GROUPS = {
    "mlkem512": ("pure", 512), "mlkem768": ("pure", 768), "mlkem1024": ("pure", 1024),
    "p256_mlkem512": ("hybrid", 512), "x25519_mlkem512": ("hybrid", 512),
    "p384_mlkem768": ("hybrid", 768), "x448_mlkem768": ("hybrid", 768),
    "x25519mlkem768": ("hybrid", 768), "x25519_mlkem768": ("hybrid", 768),
    "secp256r1mlkem768": ("hybrid", 768), "p256_mlkem768": ("hybrid", 768),
    "p521_mlkem1024": ("hybrid", 1024), "secp384r1mlkem1024": ("hybrid", 1024),
    "p384_mlkem1024": ("hybrid", 1024),
}
HSM_ONLY_GROUPS = {"x25519_mlkem768", "p256_mlkem768", "p384_mlkem1024"}
NON_HSM_ONLY_GROUPS = {"x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024"}
CLASSICAL_GROUPS = {
    "x25519": "X25519", "x448": "X448", "p-256": "P-256", "prime256v1": "P-256",
    "secp256r1": "P-256", "p-384": "P-384", "secp384r1": "P-384", "p-521": "P-521",
    "secp521r1": "P-521",
}
MIN_PQC_VERSION = (31, 2, 1)

# Log fields used for traffic analytics. The key-exchange group field is not
# documented publicly, so several candidates are probed; override with
# --kex-log-field once you confirm the field name in your controller's logs.
LOG_FIELD_TLS = "ssl_version"
LOG_FIELD_CIPHER = "ssl_cipher"
KEX_LOG_FIELD_CANDIDATES = ["ssl_key_exchange", "ssl_ec_curve", "ec_curve"]

# Bulk configuration loading (AviClient.prefetch)
PREFETCH_PAGE_SIZE = 200
PREFETCH_MIN_OBJECTS = 3  # below this many missing objects of a type, per-object GETs are cheaper
PREFETCH_REFS = [("vsvip_ref", "vsvip"), ("pool_ref", "pool"), ("pool_group_ref", "poolgroup"),
                 ("application_profile_ref", "applicationprofile"), ("ssl_profile_ref", "sslprofile"),
                 ("waf_policy_ref", "wafpolicy"), ("bot_policy_ref", "botdetectionpolicy"),
                 ("network_security_policy_ref", "networksecuritypolicy"),
                 ("analytics_profile_ref", "analyticsprofile")]
LOG_FIELD_URI = "uri_path"
LOG_FIELD_WAF_STATUS = "waf_log.status"
WAF_SOURCE_FIELDS = ("client_ip", "client_location")  # confirmed on 32.1.4 with a filter on the WAF status
LOG_FIELD_WAF_RULE = "waf_log.rule_logs.rule_id"  # confirmed on 32.1.4: one count per rule match, not per request
EVALUATION_MIN_VERSION = (31, 2, 1)  # first release with WAF evaluation mode
METRIC_DOS_ATTACKS = "dos.avg_attack_count"

# Candidate native API discovery endpoints (Avi WAAP). The public API name is
# not documented in the material available when this was written: confirm in
# https://<controller>/swagger/ and pass --api-discovery-endpoint.
API_DISCOVERY_CANDIDATES = [
    "/api/analytics/apidiscovery/virtualservice/{vs_uuid}",
    "/api/apidiscovery?virtualservice_ref.uuid={vs_uuid}",
]

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
# Score deductions per finding, capped per severity so many low findings cannot outweigh one critical.
SEVERITY_WEIGHT = {"Critical": 15, "High": 7, "Medium": 2, "Low": 0.5, "Info": 0}
SEVERITY_CAP = {"Critical": 45, "High": 35, "Medium": 20, "Low": 5, "Info": 0}

FRAMEWORKS = {
    "CNSA1": "CNSA 1.0",
    "CNSA2": "CNSA 2.0",
    "FIPS3": "FIPS 140-3",
    "FIPS2": "FIPS 140-2",
    "GDPR": "GDPR",
    "HIPAA": "HIPAA",
    "PCI": "PCI-DSS 4.0.1",
    "ZT": "NIST SP 800-207",
    "DODZT": "DoD ZT RA 2.0",
    "N53": "NIST SP 800-53",
}

# Menu order and CLI aliases for --framework
FRAMEWORK_ALIASES = {
    "CNSA1": ["cnsa1", "cnsa-1", "cnsa1.0"], "CNSA2": ["cnsa2", "cnsa-2", "cnsa2.0", "pqc"],
    "FIPS3": ["fips140-3", "fips3", "fips-140-3", "fips"], "FIPS2": ["fips140-2", "fips2", "fips-140-2"],
    "GDPR": ["gdpr"], "HIPAA": ["hipaa"], "PCI": ["pci", "pci-dss", "pcidss"],
    "ZT": ["800-207", "zt", "nist-800-207", "sp800-207", "zerotrust", "zero-trust"],
    "DODZT": ["dod-zt", "dodzt", "dod", "dod-zt-ra", "dodztra", "dod-zero-trust"],
    "N53": ["800-53", "n53", "nist-800-53", "sp800-53"],
}
FRAMEWORK_DESCRIPTIONS = {
    "CNSA1": "NSA Commercial National Security Algorithm Suite 1.0",
    "CNSA2": "NSA CNSA 2.0 (post-quantum: ML-KEM-1024, ML-DSA-87)",
    "FIPS3": "FIPS 140-3 approved cryptography",
    "FIPS2": "FIPS 140-2 approved cryptography (legacy validations)",
    "GDPR": "EU General Data Protection Regulation",
    "HIPAA": "HIPAA Security Rule (45 CFR 164.3xx)",
    "PCI": "PCI-DSS v4.0.1",
    "ZT": "NIST SP 800-207 Zero Trust Architecture",
    "DODZT": "DoD Zero Trust Reference Architecture v2.0 (7 pillars)",
    "N53": "NIST SP 800-53 Rev. 5 controls",
}


def resolve_frameworks(values: Optional[List[str]]) -> Optional[List[str]]:
    """Map --framework values (names, aliases, 'all') to framework keys. None = not specified."""
    if not values:
        return None
    lookup = {}
    for k, names in FRAMEWORK_ALIASES.items():
        for n in names + [k.lower(), FRAMEWORKS[k].lower(), FRAMEWORKS[k].lower().replace(" ", "")]:
            lookup[n] = k
    out: List[str] = []
    for v in values:
        for tok in [t.strip().lower() for t in v.split(",") if t.strip()]:
            if tok in ("all", "*"):
                return list(FRAMEWORKS)
            k = lookup.get(tok) or lookup.get(tok.replace(" ", ""))
            if not k:
                raise AviError(f"Unknown framework '{tok}'. Valid: all, " + ", ".join(
                    FRAMEWORK_ALIASES[x][0] for x in FRAMEWORKS))
            if k not in out:
                out.append(k)
    return [k for k in FRAMEWORKS if k in out]


# Deployment profiles: where Avi runs decides which frameworks are selected. A profile never changes a check or a severity.
PROFILES = {
    "federal": ("Federal civilian", ["FIPS3", "ZT", "N53"]),
    "dod": ("DoD and national security", ["CNSA2", "FIPS3", "ZT", "DODZT", "N53"]),
    "financial": ("Financial services", ["PCI", "GDPR"]),
    "healthcare": ("Healthcare", ["HIPAA", "GDPR"]),
    "commercial": ("Commercial", ["PCI", "GDPR", "ZT"]),
    "custom": ("Custom", []),
}


def profile_frameworks(profile: Optional[str], values: Optional[List[str]]) -> Optional[List[str]]:
    """Frameworks set by --profile and --framework together. None when neither one names any."""
    chosen = resolve_frameworks(values) or []
    keys = set(PROFILES[profile][1] if profile else []) | set(chosen)
    return [k for k in FRAMEWORKS if k in keys] or None


def profile_menu() -> List[Tuple[str, str]]:
    return [(k, f"{lbl:<27}" + (", ".join(FRAMEWORKS[x] for x in fws) if fws else "Choose the frameworks yourself"))
            for k, (lbl, fws) in PROFILES.items()]


# NIST SP 800-207 Section 2.1, Tenets of Zero Trust (official wording).
ZT_TENETS = {
    1: "All data sources and computing services are considered resources",
    2: "All communication is secured regardless of network location",
    3: "Access to individual enterprise resources is granted on a per-session basis",
    4: "Access to resources is determined by dynamic policy",
    5: "The enterprise monitors and measures the integrity and security posture of all owned and associated assets",
    6: "All resource authentication and authorization are dynamic and strictly enforced before access is allowed",
    7: "The enterprise collects as much information as possible about the current state of assets, network "
       "infrastructure and communications and uses it to improve its security posture",
}

# DoD Zero Trust Reference Architecture v2.0 pillars, with the DoD ZT Capability Execution Roadmap
# capabilities that load balancer controls contribute to.
DODZT_PILLARS = {
    1: "User", 2: "Device", 3: "Application & Workload", 4: "Data", 5: "Network & Environment",
    6: "Automation & Orchestration", 7: "Visibility & Analytics",
}
# DoD Zero Trust activities (ID: name, level), from the DoD ZT Capability Execution Roadmap.
DODZT_ACTIVITIES = {
    "1.2.1": ("Implement App Based Permissions per Enterprise", "Target"),
    "1.8.1": ("Single Authentication", "Target"),
    "1.9.1": ("Enterprise PKI/IDP Pt1", "Target"),
    "3.1.1": ("Application/Code Identification", "Target"),
    "3.3.2": ("Vulnerability Management Program Pt1", "Target"),
    "3.4.1": ("Resource Authorization Pt1", "Target"),
    "3.4.7": ("REST API Micro-Segments", "Advanced"),
    "4.6.1": ("Implement Enforcement Points", "Target"),
    "5.4.4": ("Protect Data In Transit", "Target"),
    "7.1.2": ("Log Parsing", "Target"),
    "7.1.3": ("Log Analysis", "Target"),
    "7.2.1": ("Threat Alerting Pt1", "Target"),
    "7.5.1": ("Cyber Threat Intelligence Program Pt1", "Target"),
}


def zt_tenets(*nums: int) -> str:
    return "; ".join(f"Tenet {n}: {ZT_TENETS[n]}" for n in nums)


def dodzt_activities(*ids: str) -> str:
    return "; ".join(f"{i} {DODZT_ACTIVITIES[i][0]} ({DODZT_ACTIVITIES[i][1]}, "
                     f"{DODZT_PILLARS[int(i.split('.')[0])]} pillar)" for i in ids)


# What the framework's references are called in gap tables (default "Control")
REQUIREMENT_LABEL = {"DODZT": "Activity"}


FRAMEWORK_REFERENCE = {
    "ZT": [(f"Tenet {n}", t) for n, t in ZT_TENETS.items()],
    "DODZT": [("Target", "Activities required to reach Target Level ZT (DoD deadline: end of FY2027)"),
              ("Advanced", "Activities required to reach Advanced Level ZT (DoD goal: FY2032)")]
             + [(f"Pillar {n}", p) for n, p in DODZT_PILLARS.items()],
}

FRAMEWORK_NOTES = {
    "ZT": "Tenets are quoted from NIST SP 800-207 Section 2.1. Each gap lists the tenet(s) the control supports.",
    "DODZT": "Mapped to DoD ZT activities from the Capability Execution Roadmap, with each activity's Target or "
             "Advanced level. Load balancer controls contribute to these activities; none completes an activity "
             "on its own.",
    "CNSA2": "CNSA 2.0 targets ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384/512 over TLS 1.3.",
    "FIPS2": "FIPS 140-2 validations moved to the CMVP Historical list on 21 Sep 2026; "
             "new procurements need FIPS 140-3 modules. Algorithm checks are shared with 140-3.",
    "FIPS3": "Checks evaluate approved-algorithm use (SP 800-52r2 / SP 800-131A) and controller FIPS mode. "
             "Module validation status must be confirmed against the NIST CMVP listing.",
    "PCI": "PCI-DSS v4.0.1 future-dated requirements (6.4.2, 12.3.3, 4.2.1.1) are mandatory since 31 Mar 2025.",
}

# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def uuid_from_ref(ref: Optional[str]) -> Optional[str]:
    if not ref:
        return None
    path = urlparse(ref.split("#")[0]).path.rstrip("/")
    return path.split("/")[-1] or None


def name_from_ref(ref: Optional[str]) -> Optional[str]:
    if ref and "#" in ref:
        return ref.split("#", 1)[1]
    return None


def path_from_ref(ref: str) -> str:
    return urlparse(ref.split("#")[0]).path


def parse_version(v: Optional[str]) -> Tuple[int, ...]:
    nums = re.findall(r"\d+", v or "")
    return tuple(int(n) for n in nums[:3]) if nums else (0,)


def parse_avi_time(s: Optional[str]) -> Optional[dt.datetime]:
    if not s:
        return None
    s = str(s).strip().replace("T", " ").replace("Z", "")
    s = re.sub(r"[+-]\d\d:?\d\d$", "", s).strip()
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return dt.datetime.strptime(s, fmt).replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    try:  # e.g. "Mar  1 12:00:00 2027 GMT"
        return dt.datetime.strptime(re.sub(r"\s+", " ", s.replace(" GMT", "")), "%b %d %H:%M:%S %Y").replace(
            tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def pct(n: float, d: float) -> Optional[float]:
    return round(100.0 * n / d, 1) if d else None


def safe_filename(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._ -]", "_", s)


def deep_get(d: Any, *keys, default=None):
    for k in keys:
        if not isinstance(d, dict):
            return default
        d = d.get(k)
        if d is None:
            return default
    return d


# --------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------


class AviError(Exception):
    pass


class AviAuthError(AviError):
    pass


class AviApiError(AviError):
    def __init__(self, status: int, url: str, body: str = ""):
        super().__init__(f"HTTP {status} for {url}: {body[:200]}")
        self.status = status


# --------------------------------------------------------------------------
# Avi API client
# --------------------------------------------------------------------------


class AviClient:
    """Thin read-only Avi REST client with session auth, retries and pagination."""

    def __init__(self, controller: str, username: str, password: Optional[str] = None,
                 token: Optional[str] = None, verify: Any = True, api_version: str = "32.1.4",
                 timeout: int = 60):
        if requests is None:
            raise AviError("The 'requests' package is required (pip install requests).")
        base = controller if controller.startswith("http") else f"https://{controller}"
        self.base = base.rstrip("/")
        self.username, self.password, self.token = username, password, token
        self.timeout = timeout
        self.gaps: List[str] = []
        self._cache: Dict[str, Any] = {}
        self._api_disc_template: Optional[str] = None
        self._api_disc_unavailable = False
        self.api_discovery_candidates = list(API_DISCOVERY_CANDIDATES)
        self.verify = verify
        self.on_request: Optional[Callable[[str], None]] = None  # progress hook: description of the call
        self.latencies: List[float] = []
        self._tl = threading.local()
        self._auth_lock = threading.Lock()
        self._disc_lock = threading.Lock()
        self._auth_gen = 0
        self.s = self._new_session()
        self.s.headers.update({"X-Avi-Version": api_version, "Accept": "application/json",
                               "Content-Type": "application/json"})
        if verify is False:
            try:
                import urllib3
                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            except Exception:
                pass

    def _new_session(self):
        sess = requests.Session()
        retry = Retry(total=5, connect=3, read=3, backoff_factor=1.0,
                      status_forcelist=(429, 500, 502, 503, 504),
                      allowed_methods=frozenset(["GET"]), respect_retry_after_header=True)
        adapter = HTTPAdapter(max_retries=retry, pool_maxsize=16)
        sess.mount("https://", adapter)
        sess.mount("http://", adapter)
        sess.verify = self.verify
        return sess

    def _session(self):
        """Main thread uses the login session; worker threads get their own session sharing its cookies."""
        if threading.current_thread() is threading.main_thread():
            return self.s
        sess = getattr(self._tl, "sess", None)
        if sess is None or getattr(self._tl, "gen", -1) != self._auth_gen:
            sess = self._new_session()
            sess.headers.update(self.s.headers)
            sess.cookies.update(self.s.cookies)
            self._tl.sess, self._tl.gen = sess, self._auth_gen
        return sess

    def _describe(self, path: str, params: Optional[dict]) -> str:
        p = urlparse(path).path if path.startswith("http") else path.split("?")[0]
        if "/analytics/logs" in p:
            g = (params or {}).get("groupby", "")
            return f"analytics logs ({g}{', filtered' if (params or {}).get('filter') else ''})"
        if "/analytics/metrics" in p:
            return f"metrics ({(params or {}).get('metric_id', '')})"
        parts = [x for x in p.split("/") if x]
        return f"GET {parts[1] if len(parts) > 1 else p}"

    # ---- auth -----------------------------------------------------------
    def login(self) -> None:
        body: Dict[str, str] = {"username": self.username}
        if self.token:
            body["token"] = self.token  # Avi accepts username + API token on /login
        else:
            body["password"] = self.password or ""
        LOG.debug("POST %s/login (user=%s, method=%s)", self.base, self.username,
                  "token" if self.token else "password")
        try:
            r = self.s.post(f"{self.base}/login", json=body, timeout=self.timeout, allow_redirects=False)
            if r.status_code == 401 and self.token:  # Avi also documents the token used as the password
                LOG.debug("Token login refused; retrying with the token as the password")
                r = self.s.post(f"{self.base}/login", json={"username": self.username, "password": self.token},
                                timeout=self.timeout, allow_redirects=False)
        except requests.RequestException as e:
            raise AviAuthError(f"Cannot reach controller {self.base}: {e}") from e
        if 300 <= r.status_code < 400:
            raise AviAuthError(f"Login returned a redirect (HTTP {r.status_code}) to "
                               f"{r.headers.get('Location', '?')}; refusing to follow. Check the controller URL.")
        if r.status_code != 200:
            hint = (" If this account signs in with SAML single sign-on, generate an API token in the Avi UI "
                    "(user menu > Generate Token) and use it with --token." if r.status_code == 401 and not self.token
                    else "")
            raise AviAuthError(f"Login failed (HTTP {r.status_code}): {r.text[:200]}{hint}")
        csrf = self.s.cookies.get("csrftoken")
        if csrf:
            self.s.headers.update({"X-CSRFToken": csrf, "Referer": self.base})
        LOG.info("Authenticated to %s as %s", self.base, self.username)

    def logout(self) -> None:
        try:
            self.s.post(f"{self.base}/logout", timeout=10, allow_redirects=False)
        except Exception:
            pass

    # ---- core GET -------------------------------------------------------
    def _url(self, path_or_url: str) -> str:
        if path_or_url.startswith("http"):
            p = urlparse(path_or_url)  # rebuild on our base (controllers behind NAT/VIP)
            return f"{self.base}{p.path}" + (f"?{p.query}" if p.query else "")
        return f"{self.base}{path_or_url}"

    def get(self, path_or_url: str, tenant: str = "admin", params: Optional[dict] = None,
            _retry_auth: bool = True) -> Any:
        url = self._url(path_or_url)
        if self.on_request:
            try:
                self.on_request(self._describe(path_or_url, params))
            except Exception:
                pass
        gen = self._auth_gen
        t0 = time.monotonic()
        try:
            r = self._session().get(url, params=params, headers={"X-Avi-Tenant": tenant}, timeout=self.timeout,
                                    allow_redirects=False)
        except requests.RequestException as e:
            raise AviApiError(0, url, str(e)) from e
        self.latencies.append(time.monotonic() - t0)
        if r.status_code in (401, 419) and _retry_auth:
            with self._auth_lock:
                if gen == self._auth_gen:  # only one thread re-authenticates
                    LOG.warning("Session expired, re-authenticating")
                    self.login()
                    self._auth_gen += 1
            return self.get(path_or_url, tenant, params, _retry_auth=False)
        if 300 <= r.status_code < 400:
            raise AviApiError(r.status_code, url, f"unexpected redirect to {r.headers.get('Location', '?')}; "
                                                  "redirects are not followed")
        if r.status_code >= 400:
            raise AviApiError(r.status_code, url, r.text)
        try:
            return r.json()
        except ValueError as e:
            raise AviApiError(r.status_code, url, "non-JSON response") from e

    def paginate(self, path: str, tenant: str = "*", params: Optional[dict] = None,
                 page_size: int = 200, max_items: Optional[int] = None) -> List[dict]:
        p = dict(params or {})
        p.setdefault("page_size", page_size)
        p.setdefault("include_name", "true")
        data = self.get(path, tenant, p)
        results = list(data.get("results", []))
        nxt, pages = data.get("next"), 1
        while nxt:
            if max_items and len(results) >= max_items:
                break
            data = self.get(nxt, tenant)
            results.extend(data.get("results", []))
            nxt, pages = data.get("next"), pages + 1
        LOG.debug("GET %s -> %d objects in %d page(s)", path, len(results), pages)
        return results[:max_items] if max_items else results

    def get_one(self, obj_type: str) -> Optional[dict]:
        """A settings object that exists once per Controller, such as systemconfiguration."""
        data = self.get(f"/api/{obj_type}", "admin")
        return next(iter(data["results"]), None) if isinstance(data, dict) and "results" in data else data

    def get_ref(self, ref: Optional[str], tenant: str = "admin") -> Optional[dict]:
        if not ref:
            return None
        uid = uuid_from_ref(ref)
        if uid in self._cache:
            return self._cache[uid]
        path = path_from_ref(ref)
        last_err: Optional[Exception] = None
        for t in dict.fromkeys([tenant, "admin", "*"]):
            try:
                obj = self.get(path, t, {"include_name": "true"})
                self._cache[uid] = obj
                return obj
            except AviApiError as e:
                last_err = e
                if e.status not in (403, 404):
                    break
        raise last_err or AviError(f"Unable to resolve {ref}")

    def prefetch(self, sel_vs: List[dict]) -> Dict[str, int]:
        """Load the objects the selected virtual services reference with collection GETs (200 per page)
        instead of one GET per object. Per type, it stops as soon as paging would cost more calls than
        the objects still missing; anything not found is fetched individually as before."""
        stats = {"calls": 0, "objects": 0, "saved": 0}

        def need(ref_lists) -> set:
            return {uuid_from_ref(r) for r in ref_lists if r and uuid_from_ref(r) not in self._cache}

        def load(obj_type: str, wanted: set) -> None:
            if len(wanted) < PREFETCH_MIN_OBJECTS:
                return
            try:
                data = self.get(f"/api/{obj_type}", "*", {"page_size": PREFETCH_PAGE_SIZE, "include_name": "true"})
                stats["calls"] += 1
                pages = max(1, -(-int(data.get("count") or 0) // PREFETCH_PAGE_SIZE))
                if pages > len(wanted):  # a huge collection: paging is dearer than per-object GETs
                    pages = 1
                while True:
                    for o in data.get("results", []):
                        if o.get("uuid"):
                            self._cache[o["uuid"]] = o
                            stats["objects"] += 1
                    nxt = data.get("next")
                    if not nxt or stats["calls"] >= 10_000 or not (wanted - self._cache.keys()) or pages <= 1:
                        break
                    data = self.get(nxt, "*")
                    stats["calls"] += 1
                    pages -= 1
            except AviError as e:  # e.g. no access to the '*' tenant view: fall back to per-object GETs
                LOG.debug("Bulk load of %s skipped: %s", obj_type, e)
                return
            stats["saved"] += len(wanted & self._cache.keys())

        refs = defaultdict(list)
        for v in sel_vs:
            for key, typ in PREFETCH_REFS:
                refs[typ].append(v.get(key))
            refs["sslkeyandcertificate"] += v.get("ssl_key_and_certificate_refs") or []
            refs["httppolicyset"] += [p.get("http_policy_set_ref") for p in v.get("http_policies") or []]
        for typ in ("wafpolicy", "vsvip", "applicationprofile", "sslprofile", "sslkeyandcertificate",
                    "botdetectionpolicy", "networksecuritypolicy", "analyticsprofile", "httppolicyset"):
            load(typ, need(refs[typ]))
        # second level: pool groups and pools (direct, from HTTP policies and from pool groups) and the WAF rule sets
        for x in set(filter(None, refs["httppolicyset"])):
            p_, g_ = policy_pool_refs(self._cache.get(uuid_from_ref(x)))
            refs["pool"] += p_
            refs["poolgroup"] += g_
        load("poolgroup", need(refs["poolgroup"]))
        refs["pool"] += [m.get("pool_ref") for x in set(filter(None, refs["poolgroup"]))
                         for m in (self._cache.get(uuid_from_ref(x)) or {}).get("members", []) or []]
        load("pool", need(refs["pool"]))
        load("wafcrs", need((self._cache.get(uuid_from_ref(r)) or {}).get("waf_crs_ref") for r in refs["wafpolicy"] if r))
        stats["saved"] = max(0, stats["saved"] - stats["calls"])
        return stats

    # ---- platform -------------------------------------------------------
    def get_version(self) -> str:
        try:
            d = self.get("/api/initial-data")
            return deep_get(d, "version", "Version", default="unknown")
        except AviError as e:
            self.gaps.append(f"Controller version unavailable: {e}")
            return "unknown"

    def get_system_config(self) -> dict:
        try:
            return self.get("/api/systemconfiguration", "admin")
        except AviError as e:
            self.gaps.append(f"System configuration unavailable (FIPS mode unknown): {e}")
            return {}

    # ---- analytics ------------------------------------------------------
    def logs_groupby(self, vs_uuid: str, tenant: str, duration: int, field: str,
                     filt: Optional[str] = None, page_size: int = 1000) -> Dict[str, int]:
        params = {"type": 1, "virtualservice": vs_uuid, "duration": duration, "groupby": field,
                  "page_size": page_size, "udf": "true", "nf": "true"}
        if filt:
            params["filter"] = filt
        data = self.get("/api/analytics/logs", tenant, params)
        self._check_window(data, duration)
        out: Dict[str, int] = {}
        leaf = field.split(".")[-1]
        for row in data.get("results", []):
            key = row.get(field, row.get(leaf))
            if key is None or key == "":
                continue
            out[str(key)] = out.get(str(key), 0) + int(row.get("count", 0) or 0)
        return out

    def waf_rule_sample(self, vs_uuid: str, tenant: str, duration: int, rule_id: str) -> Dict[str, str]:
        """Name and group of a rule as one log entry recorded them; nothing else from the entry is kept."""
        data = self.get("/api/analytics/logs", tenant, {
            "type": 1, "virtualservice": vs_uuid, "duration": duration, "page_size": 1, "udf": "true", "nf": "true",
            "filter": f"eq({LOG_FIELD_WAF_RULE},{rule_id})"})
        for entry in data.get("results") or []:
            for r in deep_get(entry, "waf_log", "rule_logs", default=[]) or []:
                if str(r.get("rule_id")) == rule_id:
                    return {"name": str(r.get("rule_name") or ""), "group": str(r.get("rule_group") or "")}
        return {}

    def _check_window(self, data: dict, duration: int) -> None:
        """Say so once when the controller answers for a longer period than the report asked for."""
        try:
            start, end = (dt.datetime.fromisoformat(str(data[k])) for k in ("start", "end"))
            days, asked = (end - start).total_seconds() / 86400, duration / 86400
        except (KeyError, TypeError, ValueError):
            return
        if days > asked * 1.2 and not getattr(self, "_window_noted", False):
            self._window_noted = True
            self.gaps.append(f"The controller returned log totals for {days:.0f} days although {asked:.0f} were requested. "
                             "Counts taken from logs in this report cover the longer period.")

    def metric_sum(self, vs_uuid: str, tenant: str, metric_id: str, duration: int) -> Optional[float]:
        step = 86400 if duration > 2 * 86400 else 3600
        params = {"metric_id": metric_id, "step": step, "limit": max(1, duration // step),
                  "pad_missing_data": "false"}
        data = self.get(f"/api/analytics/metrics/virtualservice/{vs_uuid}", tenant, params)
        series = data.get("series") or []
        if not series:
            return None
        return float(sum((pt.get("value") or 0) for pt in series[0].get("data", [])))

    def api_discovery(self, vs_uuid: str, tenant: str) -> Optional[Any]:
        if self._api_disc_unavailable:
            return None
        if not self._api_disc_template:  # probe once, even with parallel workers
            with self._disc_lock:
                if self._api_disc_unavailable:
                    return None
                if not self._api_disc_template:
                    return self._api_discovery_probe(vs_uuid, tenant)
        return self._api_discovery_probe(vs_uuid, tenant)

    def _api_discovery_probe(self, vs_uuid: str, tenant: str) -> Optional[Any]:
        templates = [self._api_disc_template] if self._api_disc_template else self.api_discovery_candidates
        for t in templates:
            try:
                data = self.get(t.format(vs_uuid=vs_uuid), tenant)
                self._api_disc_template = t
                return data
            except AviApiError as e:
                LOG.debug("API discovery endpoint %s unavailable: %s", t, e)
                if self._api_disc_template:  # known endpoint but no data for this VS
                    return None
        self._api_disc_unavailable = True
        self.gaps.append("Native Avi WAAP API discovery endpoint not found; API inventory derived from "
                         "application logs (set --api-discovery-endpoint to use the native SOZA results).")
        return None


# --------------------------------------------------------------------------
# Demo dataset + mock client (used by --demo and by the offline test harness)
# --------------------------------------------------------------------------

DEMO_HOST = "https://avi-demo.lab"


def _ref(obj_type: str, uuid: str, name: str) -> str:
    return f"{DEMO_HOST}/api/{obj_type}/{uuid}#{name}"


def demo_system(tref: Dict[str, str]) -> dict:
    """Controller system settings for the demo: a mostly careful setup with some gaps."""
    trusted = {"match_criteria": "IS_IN", "prefixes": [{"ip_addr": {"addr": "10.10.0.0", "type": "V4"}, "mask": 24}]}
    return {
        "uuid": "default", "fips_mode": False,
        "portal_configuration": {
            "enable_http": False, "enable_https": True, "redirect_to_https": True, "allow_basic_authentication": False,
            "enable_clickjacking_protection": True, "sslprofile_ref": _ref("sslprofile", "sslprofile-portal", "System-Standard-Portal"),
            "sslkeyandcertificate_refs": [_ref("sslkeyandcertificate", "cert-portal-default", "System-Default-Portal-Cert")]},
        "linux_configuration": {"banner": "Authorized use only.", "motd": ""},
        "mgmt_ip_access_control": {"api_access": trusted, "ssh_access": {}, "shell_server_access": {}, "snmp_access": {}},
        "ntp_configuration": {"ntp_servers": [{"server": {"addr": "ntp1.demo.lab", "type": "DNS"}},
                                              {"server": {"addr": "ntp2.demo.lab", "type": "DNS"}}]},
        "snmp_configuration": {"version": "SNMP_VER2", "community": "demo"},
        "ssh_ciphers": ["aes128-ctr", "aes256-ctr", "aes256-cbc"], "ssh_hmacs": [],
        "admin_auth_configuration": {"allow_local_user_login": True, "remote_auth_configurations": [
            {"index": 1, "auth_profile_ref": _ref("authprofile", "auth-saml", "demo-adfs-saml"),
             "auth_mapping_profile_ref": _ref("authmappingprofile", "map-1", "demo-admins")}]}}


def demo_platform(tref: Dict[str, str], exp: Callable) -> Dict[str, List[dict]]:
    """Accounts, alerting, backup and Service Engine objects for the demo."""
    prof = _ref("useraccountprofile", "uap-default", "Default-User-Account-Profile")

    def user(uuid, name, superuser, role, active=True):
        return {"uuid": uuid, "username": name, "name": name, "local": True, "is_active": active, "is_superuser": superuser,
                "user_profile_ref": prof, "access": [{"role_ref": _ref("role", f"role-{role}", role), "tenant_ref": tref["admin"]}]}
    act = {n: {"uuid": f"act-{n.lower()}", "name": n, "syslog_config_ref": _ref("alertsyslogconfig", "syslog-1", "demo-syslog")}
           for n in ("Syslog-Config", "Syslog-System")}
    del act["Syslog-System"]["syslog_config_ref"]
    return {
        "controllerproperties": [{"uuid": "global", "api_idle_timeout": 15}],
        "useraccountprofile": [{
            "uuid": "uap-default", "name": "Default-User-Account-Profile", "max_concurrent_sessions": 0,
            "complexity_constraint": {"min_length": 12, "min_uppercase": 2, "min_lowercase": 1, "min_numeric": 1, "min_special": 1,
                                      "password_history": 4},
            "expiration_constraint": {"password_expiration_days": 90},
            "lockout_constraint": {"lockout_max_auth_failures": 3, "lockout_evaluation_period": 600, "lockout_period": 30}}],
        "user": [user("user-1", "admin", True, "System-Admin"), user("user-2", "jsmith", True, "System-Admin"),
                 user("user-3", "backup-svc", False, "Application-Operator"), user("user-4", "old-contractor", False, "Tenant-Admin",
                                                                                    active=False)],
        "authprofile": [{"uuid": "auth-saml", "name": "demo-adfs-saml", "type": "AUTH_PROFILE_SAML", "saml": {"idp": {}}}],
        "alertsyslogconfig": [{"uuid": "syslog-1", "name": "demo-syslog", "syslog_servers": [
            {"syslog_server": "siem.demo.lab", "syslog_server_port": 514, "udp": True, "tls_enable": False}]}],
        "actiongroupconfig": list(act.values()),
        "alertconfig": [{"uuid": f"alert-{n.lower()}", "name": f"{n}-Events", "action_group_ref": _ref("actiongroupconfig", a["uuid"], n)}
                        for n, a in act.items()],
        "backupconfiguration": [{"uuid": "backup-1", "name": "Backup-Configuration", "save_local": True,
                                 "upload_to_remote_host": True, "remote_hostname": "backup.demo.lab", "backup_passphrase": "<sensitive>"}],
        "scheduler": [{"uuid": "sched-1", "name": "Default-Scheduler", "enabled": True,
                       "backup_config_ref": _ref("backupconfiguration", "backup-1", "Backup-Configuration")}],
        "networkprofile": [
            {"uuid": "np-auto", "name": "System-TCP-Proxy", "profile": {"type": "PROTOCOL_TYPE_TCP_PROXY",
                                                                        "tcp_proxy_profile": {"automatic": True}}},
            {"uuid": "np-long", "name": "legacy-tcp", "profile": {"type": "PROTOCOL_TYPE_TCP_PROXY", "tcp_proxy_profile": {
                "automatic": False, "idle_connection_timeout": 3600}}},
            {"uuid": "np-udp", "name": "System-UDP-Per-Pkt", "profile": {"type": "PROTOCOL_TYPE_UDP_FAST_PATH"}}],
        "serviceengine-inventory": [
            {"uuid": f"se-{i}", "config": {"name": f"avi-se-{i}"}, "runtime": {"version": v}}
            for i, v in ((1, "32.1.4"), (2, "32.1.4"), (3, "32.1.3"))]}


def demo_dataset() -> Dict[str, Any]:
    """Realistic but fictional Avi objects covering good, mixed and bad postures."""
    now = utcnow()

    def exp(days: int) -> str:
        return (now + dt.timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")

    T = {n: f"tenant-{n}" for n in ("admin", "finance", "healthcare", "engineering")}
    C = {"Default-Cloud": "cloud-default", "vcenter-prod": "cloud-vcenter", "nsx-overlay": "cloud-nsx"}
    tref = {n: _ref("tenant", u, n) for n, u in T.items()}
    cref = {n: _ref("cloud", u, n) for n, u in C.items()}

    tenants = [{"uuid": u, "name": n, "url": tref[n]} for n, u in T.items()]
    clouds = [{"uuid": u, "name": n, "url": cref[n], "tenant_ref": tref["admin"]} for n, u in C.items()]

    sslprofiles = [
        {"uuid": "sslprofile-pqc", "name": "PQC-Hybrid-Standard", "tenant_ref": tref["admin"],
         "accepted_versions": [{"type": "SSL_VERSION_TLS1_2"}, {"type": "SSL_VERSION_TLS1_3"}],
         "accepted_ciphers": "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
                             "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256",
         "ciphersuites": "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256",
         "ec_named_curve": "X25519MLKEM768:SecP384r1MLKEM1024:x25519:P-384",
         "signature_algorithm": "auto", "enable_early_data": False},
        {"uuid": "sslprofile-cnsa2", "name": "CNSA2-Strict", "tenant_ref": tref["admin"],
         "accepted_versions": [{"type": "SSL_VERSION_TLS1_3"}],
         "accepted_ciphers": "ECDHE-ECDSA-AES256-GCM-SHA384",
         "ciphersuites": "TLS_AES_256_GCM_SHA384",
         "ec_named_curve": "mlkem1024:SecP384r1MLKEM1024",
         "signature_algorithm": "MLDSA87:ECDSA+SHA384", "enable_early_data": False},
        {"uuid": "sslprofile-standard", "name": "System-Standard", "tenant_ref": tref["admin"],
         "accepted_versions": [{"type": "SSL_VERSION_TLS1_2"}, {"type": "SSL_VERSION_TLS1_3"}],
         "accepted_ciphers": "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:"
                             "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:"
                             "ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256:"
                             "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305",
         "ciphersuites": "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256",
         "ec_named_curve": "auto", "signature_algorithm": "auto", "enable_early_data": True},
        {"uuid": "sslprofile-legacy", "name": "Legacy-Compat", "tenant_ref": tref["admin"],
         "accepted_versions": [{"type": "SSL_VERSION_TLS1"}, {"type": "SSL_VERSION_TLS1_1"},
                               {"type": "SSL_VERSION_TLS1_2"}],
         "accepted_ciphers": "ECDHE-RSA-AES256-SHA:AES128-SHA:AES256-SHA:DES-CBC3-SHA:"
                             "ECDHE-RSA-AES128-GCM-SHA256",
         "ec_named_curve": "auto", "signature_algorithm": "auto"},
        {"uuid": "sslprofile-portal", "name": "System-Standard-Portal", "tenant_ref": tref["admin"],
         "type": "SSL_PROFILE_TYPE_SYSTEM",
         "accepted_versions": [{"type": "SSL_VERSION_TLS1_2"}, {"type": "SSL_VERSION_TLS1_3"}],
         "accepted_ciphers": "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384",
         "ciphersuites": "TLS_AES_256_GCM_SHA384", "ec_named_curve": "auto", "signature_algorithm": "auto"},
    ]

    def cert(uuid, name, algo, key, sig, days, cn, issuer="demo-lab Issuing CA", self_signed=False):
        kp: Dict[str, Any] = {"algorithm": algo}
        if algo == "SSL_KEY_ALGORITHM_RSA":
            kp["rsa_params"] = {"key_size": f"SSL_KEY_{key}_BITS"}
        elif algo == "SSL_KEY_ALGORITHM_EC":
            kp["ec_params"] = {"curve": key}
        else:
            kp["mldsa_params"] = {"key_size": key}
        return {"uuid": uuid, "name": name, "tenant_ref": tref["admin"], "type": "SSL_CERTIFICATE_TYPE_VIRTUALSERVICE",
                "key_params": kp, "enable_ocsp_stapling": algo != "SSL_KEY_ALGORITHM_RSA",
                "certificate": {"not_after": exp(days), "signature_algorithm": sig, "self_signed": self_signed,
                                "subject": {"common_name": cn}, "issuer": {"common_name": issuer}}}

    certs = [
        cert("cert-scm", "scm-web-ec384", "SSL_KEY_ALGORITHM_EC", "SSL_KEY_EC_CURVE_SECP384R1",
             "ecdsa-with-SHA384", 211, "scm.demo.lab"),
        cert("cert-portal", "patient-portal-rsa2048", "SSL_KEY_ALGORITHM_RSA", 2048,
             "sha256WithRSAEncryption", 12, "portal.demo.lab"),
        cert("cert-pay-mldsa", "payments-mldsa87", "SSL_KEY_ALGORITHM_MLDSA", "MLDSA87", "ML-DSA-87", 300,
             "pay.demo.lab", issuer="demo-lab PQC CA"),
        cert("cert-pay-ec", "payments-ec384-fallback", "SSL_KEY_ALGORITHM_EC", "SSL_KEY_EC_CURVE_SECP384R1",
             "ecdsa-with-SHA384", 300, "pay.demo.lab"),
        cert("cert-intranet", "legacy-intranet-rsa1024", "SSL_KEY_ALGORITHM_RSA", 1024,
             "sha1WithRSAEncryption", -5, "intranet.demo.lab", issuer="intranet.demo.lab", self_signed=True),
        cert("cert-k3s", "k3s-wildcard-rsa3072", "SSL_KEY_ALGORITHM_RSA", 3072,
             "sha384WithRSAEncryption", 45, "*.k3s.demo.lab"),
    ]

    crs_groups_def = [("CRS_911_Method_Enforcement", 911, 3), ("CRS_913_Scanner_Detection", 913, 5),
                      ("CRS_920_Protocol_Enforcement", 920, 40), ("CRS_921_Protocol_Attack", 921, 15),
                      ("CRS_930_Application_Attack_LFI", 930, 6), ("CRS_931_Application_Attack_RFI", 931, 6),
                      ("CRS_932_Application_Attack_RCE", 932, 35), ("CRS_933_Application_Attack_PHP", 933, 20),
                      ("CRS_934_Application_Attack_Generic", 934, 8),
                      ("CRS_941_Application_Attack_XSS", 941, 30),
                      ("CRS_942_Application_Attack_SQLI", 942, 50),
                      ("CRS_943_Application_Attack_Session_Fixation", 943, 3),
                      ("CRS_944_Application_Attack_Java", 944, 12)]
    groups = [{"name": n, "rules": [{"rule_id": f"{p}{100 + i * 10}", "enable": True} for i in range(cnt)]}
              for n, p, cnt in crs_groups_def]
    wafcrs = [
        {"uuid": "wafcrs-2026-2", "name": "CRS-2026-2", "version": "CRS-2026-2", "release_date": "2026-10-20",
         "tenant_ref": tref["admin"], "groups": groups},
        {"uuid": "wafcrs-2023-1", "name": "CRS-2023-1", "version": "CRS-2023-1", "release_date": "2023-02-14",
         "tenant_ref": tref["admin"], "groups": groups},
    ]
    crs25, crs23 = (_ref("wafcrs", "wafcrs-2026-2", "CRS-2026-2"), _ref("wafcrs", "wafcrs-2023-1", "CRS-2023-1"))
    wafpolicies = [
        {"uuid": "waf-scm", "name": "scm-waf-policy", "tenant_ref": tref["engineering"],
         "mode": "WAF_MODE_ENFORCEMENT", "paranoia_level": "WAF_PARANOIA_LEVEL_MEDIUM", "waf_crs_ref": crs25,
         "crs_overrides": [{"name": "CRS_920_Protocol_Enforcement", "rule_overrides": [
             {"rule_id": "920100", "enable": False}, {"rule_id": "920110", "enable": False},
             {"rule_id": "920120", "enable": False}]},
                           {"name": "CRS_932_Application_Attack_RCE", "rule_overrides": [
                               {"rule_id": "932100", "mode": "WAF_MODE_DETECTION_ONLY"},
                               {"rule_id": "932110", "mode": "WAF_MODE_DETECTION_ONLY"}]}],
         "pre_crs_groups": [{"name": "scm-virtual-patches", "rules": [
             {"rule_id": "4000001", "name": "Block Log4Shell lookups (CVE-2021-44228)", "enable": True},
             {"rule_id": "4000002", "name": "Block export path traversal", "enable": True}]}],
         "application_signatures": {"provider_ref": _ref("wafapplicationsignatureprovider", "sig-1",
                                                         "System-WafApplicationSignatureProvider")},
         "positive_security_model": {"group_refs": [_ref("wafpolicypsmgroup", "psm-1", "scm-psm")]},
         "enable_app_learning": True, "enable_auto_rule_updates": True, "auto_update_crs": True},
        {"uuid": "waf-portal", "name": "portal-waf-policy", "tenant_ref": tref["healthcare"],
         "mode": "WAF_MODE_DETECTION_ONLY", "paranoia_level": "WAF_PARANOIA_LEVEL_LOW", "waf_crs_ref": crs23,
         "crs_overrides": [{"name": "CRS_942_Application_Attack_SQLI", "enable": False}],
         "enable_app_learning": False, "enable_auto_rule_updates": False},
        {"uuid": "waf-pay", "name": "payments-waf-policy", "tenant_ref": tref["finance"],
         "mode": "WAF_MODE_ENFORCEMENT", "paranoia_level": "WAF_PARANOIA_LEVEL_HIGH", "waf_crs_ref": crs25,
         "application_signatures": {"provider_ref": _ref("wafapplicationsignatureprovider", "sig-1",
                                                         "System-WafApplicationSignatureProvider")},
         "positive_security_model": {"group_refs": [_ref("wafpolicypsmgroup", "psm-2", "payments-psm")]},
         "failure_mode": "WAF_FAILURE_MODE_CLOSED",
         "enable_app_learning": True, "enable_auto_rule_updates": True, "auto_update_crs": True},
    ]
    botpolicies = [
        {"uuid": "bot-scm", "name": "scm-bot-policy", "tenant_ref": tref["engineering"],
         "ip_reputation_detector": {"enabled": True}, "ip_location_detector": {"enabled": True},
         "user_agent_detector": {"enabled": True},
         "system_bot_mapping_ref": _ref("botmapping", "bm-1", "System-Bot-Mapping")},
        {"uuid": "bot-pay", "name": "payments-bot-policy", "tenant_ref": tref["finance"],
         "ip_reputation_detector": {"enabled": True}, "ip_location_detector": {"enabled": False},
         "user_agent_detector": {"enabled": False}},
    ]
    rl = {"rate_limiter": {"count": 500, "period": 1}, "action": {"type": "RL_ACTION_DROP_CONN"}}
    appprofiles = [
        {"uuid": "ap-secure", "name": "Secure-HTTP", "type": "APPLICATION_PROFILE_TYPE_HTTP",
         "tenant_ref": tref["admin"],
         "http_profile": {"http_to_https": True, "hsts_enabled": True, "hsts_max_age": 365,
                          "hsts_subdomains_enabled": True, "secure_cookie_enabled": True, "httponly_enabled": True,
                          "x_forwarded_proto_enabled": True,
                          "ssl_client_certificate_mode": "SSL_CLIENT_CERTIFICATE_NONE"},
         "dos_rl_profile": {"rl_profile": {"client_ip_connections_rate_limit": rl,
                                           "client_ip_requests_rate_limit": rl}}},
        {"uuid": "ap-portal", "name": "Portal-HTTP", "type": "APPLICATION_PROFILE_TYPE_HTTP",
         "tenant_ref": tref["admin"],
         "http_profile": {"http_to_https": False, "hsts_enabled": False, "secure_cookie_enabled": False,
                          "httponly_enabled": False}},
        {"uuid": "ap-dns", "name": "System-DNS", "type": "APPLICATION_PROFILE_TYPE_DNS",
         "tenant_ref": tref["admin"]},
    ]
    analyticsprofiles = [
        {"uuid": "anp-default", "name": "System-Analytics-Profile", "tenant_ref": tref["admin"]},
        {"uuid": "anp-secure", "name": "Secure-Analytics", "tenant_ref": tref["admin"],
         "sensitive_log_profile": {"header_field_rules": [{"name": "mask-auth", "match": {"value": ["Authorization"]},
                                                           "action": "LOG_FIELD_MASKOFF"}],
                                   "uri_query_field_rules": [{"name": "mask-pan"}]},
         "client_log_streaming_config": {"external_server": "siem.demo.lab", "external_server_port": 514}},
    ]
    nsps = [{"uuid": "nsp-pay", "name": "payments-nsp", "tenant_ref": tref["finance"],
             "rules": [{"name": "allow-partners", "action": "NETWORK_SECURITY_POLICY_ACTION_TYPE_ALLOW"},
                       {"name": "deny-rest", "action": "NETWORK_SECURITY_POLICY_ACTION_TYPE_DENY"}]}]
    httppolicysets = [{"uuid": "hps-pay", "name": "payments-rate-limit", "tenant_ref": tref["finance"],
                       "http_security_policy": {"rules": [{"name": "rl-api", "action": {
                           "action": "HTTP_SECURITY_ACTION_RATE_LIMIT", "rate_profile": {"rate_limiter": {
                               "count": 100, "period": 1}}}}]}}]
    pools = [
        {"uuid": "pool-scm", "name": "scm-pool", "tenant_ref": tref["engineering"],
         "ssl_profile_ref": _ref("sslprofile", "sslprofile-standard", "System-Standard"),
         "pki_profile_ref": _ref("pkiprofile", "pki-1", "demo-lab-ca")},
        {"uuid": "pool-portal", "name": "portal-pool", "tenant_ref": tref["healthcare"]},
        {"uuid": "pool-pay", "name": "payments-pool", "tenant_ref": tref["finance"],
         "ssl_profile_ref": _ref("sslprofile", "sslprofile-pqc", "PQC-Hybrid-Standard"),
         "pki_profile_ref": _ref("pkiprofile", "pki-1", "demo-lab-ca")},
        {"uuid": "pool-intranet", "name": "intranet-pool", "tenant_ref": tref["admin"]},
        {"uuid": "pool-k3s", "name": "k3s-pool", "tenant_ref": tref["engineering"],
         "ssl_profile_ref": _ref("sslprofile", "sslprofile-standard", "System-Standard")},
        {"uuid": "pool-dns", "name": "dns-pool", "tenant_ref": tref["admin"]},
    ]
    vsvips = [{"uuid": f"vsvip-{i}", "name": f"vip-{i}", "vip": [{"ip_address": {"addr": f"10.10.20.{10 + i}"}}]}
              for i in range(1, 7)]

    def vs(i, uuid, name, tenant, cloud, ssl_prof, cert_uuids, waf, bot, ap, anp, pool, ports, **extra):
        o = {"uuid": uuid, "name": name, "enabled": True, "tenant_ref": tref[tenant], "cloud_ref": cref[cloud],
             "url": _ref("virtualservice", uuid, name),
             "vsvip_ref": _ref("vsvip", f"vsvip-{i}", f"vip-{i}"),
             "services": [{"port": p, "enable_ssl": s} for p, s in ports],
             "application_profile_ref": _ref("applicationprofile", ap, ap),
             "analytics_profile_ref": _ref("analyticsprofile", anp, anp),
             "pool_ref": _ref("pool", pool, pool),
             "network_profile_ref": _ref("networkprofile", *{"legacy-intranet": ("np-long", "legacy-tcp"), "gslb-dns": (
                 "np-udp", "System-UDP-Per-Pkt")}.get(name, ("np-auto", "System-TCP-Proxy"))),
             "analytics_policy": {"full_client_logs": {"enabled": extra.pop("full_logs", False), "duration": extra.pop("log_minutes", 0),
                                                       "throttle": extra.pop("log_throttle", 0)},
                                  "all_headers": extra.pop("all_headers", False)}}
        if ssl_prof:
            o["ssl_profile_ref"] = _ref("sslprofile", ssl_prof, ssl_prof)
        if cert_uuids:
            o["ssl_key_and_certificate_refs"] = [_ref("sslkeyandcertificate", c, c) for c in cert_uuids]
        if waf:
            o["waf_policy_ref"] = _ref("wafpolicy", waf, waf)
        if bot:
            o["bot_policy_ref"] = _ref("botdetectionpolicy", bot, bot)
        o.update(extra)
        return o

    vss = [
        vs(1, "vs-scm", "acme-scm-web", "engineering", "vcenter-prod", "sslprofile-pqc", ["cert-scm"], "waf-scm",
           "bot-scm", "ap-secure", "anp-secure", "pool-scm", [(443, True), (80, False)], full_logs=True,
           log_minutes=30),
        vs(2, "vs-portal", "patient-portal", "healthcare", "vcenter-prod", "sslprofile-standard", ["cert-portal"],
           "waf-portal", None, "ap-portal", "anp-default", "pool-portal", [(443, True), (80, False)],
           full_logs=True, log_throttle=10, all_headers=True),
        vs(3, "vs-pay", "payments-api", "finance", "nsx-overlay", "sslprofile-cnsa2",
           ["cert-pay-mldsa", "cert-pay-ec"], "waf-pay", "bot-pay", "ap-secure", "anp-secure", "pool-pay",
           [(443, True)], full_logs=True,
           network_security_policy_ref=_ref("networksecuritypolicy", "nsp-pay", "payments-nsp"),
           http_policies=[{"index": 11, "http_policy_set_ref": _ref("httppolicyset", "hps-pay",
                                                                     "payments-rate-limit")}],
           jwt_config={"jwt_profile_ref": _ref("jwtserverprofile", "jwt-1", "payments-jwt"), "audience": "pay"}),
        vs(4, "vs-intranet", "legacy-intranet", "admin", "Default-Cloud", "sslprofile-legacy", ["cert-intranet"],
           None, None, "ap-portal", "anp-default", "pool-intranet", [(443, True), (80, False)]),
        vs(5, "vs-k3s", "k3s-ingress-gw", "engineering", "nsx-overlay", "sslprofile-standard", ["cert-k3s"],
           None, None, "ap-secure", "anp-default", "pool-k3s", [(443, True)], full_logs=False),
        vs(6, "vs-dns", "gslb-dns", "admin", "Default-Cloud", None, [], None, None, "ap-dns", "anp-default",
           "pool-dns", [(53, False)]),
    ]

    logs = {
        "vs-scm": {
            "ssl_version": {"TLSv1.3": 812340, "TLSv1.2": 102210},
            "ssl_cipher": {"TLS_AES_256_GCM_SHA384": 640112, "TLS_AES_128_GCM_SHA256": 172228,
                           "ECDHE-ECDSA-AES256-GCM-SHA384": 90110, "ECDHE-ECDSA-AES128-GCM-SHA256": 12100},
            "ssl_key_exchange": {"X25519MLKEM768": 598003, "SecP384r1MLKEM1024": 21544, "x25519": 270880,
                                 "P-384": 24123},
            "waf_log.status": {"PASSED": 901221, "FLAGGED": 9120, "REJECTED": 4209},
            LOG_FIELD_WAF_RULE: {"920170": 7310, "942100": 2280, "4000001": 1604, "932100": 1490, "941110": 412, "930110": 233},
            "client_ip|eq(waf_log.status,FLAGGED)": {"198.51.100.23": 5210, "203.0.113.77": 2904, "10.10.4.18": 1006},
            "client_ip|eq(waf_log.status,REJECTED)": {"203.0.113.77": 2630, "198.51.100.23": 1022, "192.0.2.140": 557},
            "client_location|eq(waf_log.status,FLAGGED)": {"US": 5210, "NL": 2904, "Internal": 1006},
            "client_location|eq(waf_log.status,REJECTED)": {"NL": 2630, "US": 1022, "BR": 557},
            "uri_path": {"/api/v2/orders": 211000, "/api/v2/orders/10023": 8000, "/api/v2/orders/10077": 7400,
                         "/api/v1/orders": 3100, "/api/v2/inventory": 98000, "/api/v2/inventory/export": 1450,
                         "/api/internal/debug": 37, "/index.html": 300000, "/static/app.js": 250000},
            "uri_path|eq(response_code,401)": {"/api/v2/orders": 1400, "/api/v2/inventory": 220,
                                               "/api/v1/orders": 12},
            "uri_path|eq(response_code,403)": {"/api/v2/orders/10023": 3},
        },
        "vs-portal": {
            "ssl_version": {"TLSv1.3": 220400, "TLSv1.2": 301002},
            "ssl_cipher": {"TLS_AES_256_GCM_SHA384": 150000, "TLS_CHACHA20_POLY1305_SHA256": 70400,
                           "ECDHE-RSA-AES128-GCM-SHA256": 210002, "ECDHE-RSA-AES128-SHA256": 91000},
            "ssl_key_exchange": {"x25519": 400100, "P-256": 121302},
            "waf_log.status": {"PASSED": 498000, "FLAGGED": 23402},
            LOG_FIELD_WAF_RULE: {"920170": 15200, "941100": 4120, "932130": 2204, "930100": 1311, "913100": 567},
            "client_ip|eq(waf_log.status,FLAGGED)": {"203.0.113.77": 9120, "10.10.4.18": 8033, "198.51.100.60": 4105,
                                                     "192.0.2.15": 2144},
            "client_location|eq(waf_log.status,FLAGGED)": {"NL": 9120, "Internal": 8033, "DE": 4105, "US": 2144},
            "uri_path": {"/login": 120000, "/records": 90000, "/api/patients/48213": 9000,
                         "/api/patients/48214": 8000, "/api/appointments": 30500},
            "uri_path|eq(response_code,401)": {"/api/appointments": 410},
        },
        "vs-pay": {
            "ssl_version": {"TLSv1.3": 402331},
            "ssl_cipher": {"TLS_AES_256_GCM_SHA384": 402331},
            "ssl_key_exchange": {"mlkem1024": 120330, "SecP384r1MLKEM1024": 282001},
            "waf_log.status": {"PASSED": 399120, "REJECTED": 3211},
            LOG_FIELD_WAF_RULE: {"942100": 1402, "942110": 903, "944150": 611, "913100": 295},
            "client_ip|eq(waf_log.status,REJECTED)": {"203.0.113.77": 1874, "192.0.2.140": 1337},
            "client_location|eq(waf_log.status,REJECTED)": {"NL": 1874, "BR": 1337},
        },
        "vs-intranet": {
            "ssl_version": {"TLSv1.2": 41200, "TLSv1.0": 3200, "TLSv1.1": 410},
            "ssl_cipher": {"ECDHE-RSA-AES128-GCM-SHA256": 30100, "AES128-SHA": 9000, "DES-CBC3-SHA": 5710},
        },
        "vs-k3s": {
            "ssl_version": {"TLSv1.3": 61200, "TLSv1.2": 1900},
            "ssl_cipher": {"TLS_AES_256_GCM_SHA384": 58000, "TLS_CHACHA20_POLY1305_SHA256": 3200,
                           "ECDHE-RSA-AES256-GCM-SHA384": 1900},
            "uri_path": {"/apis/healthz": 30000, "/api/v1/metrics": 4000, "/api/v1/config": 120},
        },
    }
    api_native = {
        "vs-pay": {"results": [
            {"path": "/api/v2/payments", "method": "POST", "classification": "ACTIVE", "hits": 220110,
             "authenticated": True, "sensitive_data": ["PAN"]},
            {"path": "/api/v2/payments/{id}", "method": "GET", "classification": "ACTIVE", "hits": 98110,
             "authenticated": True},
            {"path": "/api/v2/refunds", "method": "POST", "classification": "ACTIVE", "hits": 4010,
             "authenticated": True},
            {"path": "/api/v1/payments", "method": "POST", "classification": "ZOMBIE", "hits": 1302,
             "authenticated": True},
            {"path": "/api/v2/export/transactions", "method": "GET", "classification": "SHADOW", "hits": 88,
             "authenticated": False, "sensitive_data": ["PAN", "EMAIL"]},
            {"path": "/api/v2/accounts/{id}/limits", "method": "PUT", "classification": "ORPHAN", "hits": 0,
             "authenticated": True},
        ]}
    }
    metrics = {"vs-scm": {METRIC_DOS_ATTACKS: 0.0}, "vs-portal": {METRIC_DOS_ATTACKS: 3.0},
               "vs-pay": {METRIC_DOS_ATTACKS: 1.0}, "vs-intranet": {METRIC_DOS_ATTACKS: 0.0},
               "vs-k3s": {METRIC_DOS_ATTACKS: 0.0}}

    objects = {
        "tenant": tenants, "cloud": clouds, "virtualservice": vss, "sslprofile": sslprofiles,
        "sslkeyandcertificate": certs, "wafpolicy": wafpolicies, "wafcrs": wafcrs,
        "botdetectionpolicy": botpolicies, "applicationprofile": appprofiles,
        "analyticsprofile": analyticsprofiles, "networksecuritypolicy": nsps, "httppolicyset": httppolicysets,
        "pool": pools, "vsvip": vsvips, **demo_platform(tref, exp),
    }
    objects["sslkeyandcertificate"] += [
        {"uuid": "cert-portal-default", "name": "System-Default-Portal-Cert", "tenant_ref": tref["admin"],
         "type": "SSL_CERTIFICATE_TYPE_SYSTEM",
         "certificate": {"self_signed": True, "subject": {"common_name": "avi"}, "issuer": {"common_name": "avi"}}},
        {"uuid": "cert-root-ca", "name": "demo-lab-root-ca", "tenant_ref": tref["admin"], "type": "SSL_CERTIFICATE_TYPE_CA",
         "certificate": {"self_signed": True, "issuer": {"common_name": "demo-lab Root CA"}}},
        {"uuid": "cert-issuing-ca", "name": "demo-lab-issuing-ca", "tenant_ref": tref["admin"],
         "type": "SSL_CERTIFICATE_TYPE_CA", "enable_ocsp_stapling": False,
         "certificate": {"self_signed": False, "issuer": {"common_name": "demo-lab Root CA"}}}]
    return {"objects": objects, "logs": logs, "api_native": api_native, "metrics": metrics,
            "system": demo_system(tref), "version": "32.1.4"}


class MockAviClient:
    """Implements the AviClient interface over demo_dataset()."""

    def __init__(self, data: Optional[dict] = None):
        self.data = data or demo_dataset()
        self.gaps: List[str] = []
        self.base = DEMO_HOST
        self._index = {o["uuid"]: o for objs in self.data["objects"].values() for o in objs}
        self._api_disc_unavailable = False
        self.api_discovery_candidates = list(API_DISCOVERY_CANDIDATES)
        self.on_request: Optional[Callable[[str], None]] = None
        self.latencies: List[float] = []
        self._delay = float(os.environ.get("AVI_DEMO_LATENCY", "0") or 0)  # simulate controller latency

    def _tick(self, desc: str) -> None:
        if self.on_request:
            self.on_request(desc)
        if self._delay:
            time.sleep(self._delay)
        self.latencies.append(self._delay or 0.001)

    def login(self):
        LOG.info("Demo mode: using built-in sample controller data (no network calls)")

    def logout(self):
        pass

    def paginate(self, path, tenant="*", params=None, page_size=200, max_items=None):
        obj_type = path.strip("/").split("/")[-1]
        return [dict(o) for o in self.data["objects"].get(obj_type, [])]

    def get_one(self, obj_type):
        self._tick(f"GET {obj_type}")
        return self.get_system_config() if obj_type == "systemconfiguration" else \
            next((dict(o) for o in self.data["objects"].get(obj_type, [])), None)

    def prefetch(self, sel_vs):
        return {"calls": 0, "objects": 0, "saved": 0}  # demo data is local

    def get_ref(self, ref, tenant="admin"):
        if not ref:
            return None
        self._tick(f"GET {path_from_ref(ref).strip('/').split('/')[1]}")
        o = self._index.get(uuid_from_ref(ref))
        if o is None:
            raise AviApiError(404, ref, "not found")
        return o

    def get_version(self):
        return self.data["version"]

    def get_system_config(self):
        return dict(self.data["system"])

    def logs_groupby(self, vs_uuid, tenant, duration, field, filt=None, page_size=1000):
        self._tick(f"analytics logs ({field}{', filtered' if filt else ''})")
        key = f"{field}|{filt}" if filt else field
        vs_logs = self.data["logs"].get(vs_uuid, {})
        if key not in vs_logs:
            if field in ("ssl_version", "ssl_cipher", "uri_path", "waf_log.status", "ssl_key_exchange",
                         LOG_FIELD_WAF_RULE) or filt:
                return {}  # a valid field with no data in the window
            raise AviApiError(400, "/api/analytics/logs", f"unknown groupby field {field}")
        scale = duration / (7 * 86400)
        return {k: max(1, int(v * scale)) for k, v in vs_logs[key].items()}

    def waf_rule_sample(self, vs_uuid, tenant, duration, rule_id):
        self._tick("analytics logs (WAF rule name)")
        return dict(self.data["logs"].get(vs_uuid, {}).get("rule_samples", {}).get(rule_id, {}))

    def metric_sum(self, vs_uuid, tenant, metric_id, duration):
        self._tick(f"metrics ({metric_id})")
        v = self.data["metrics"].get(vs_uuid, {}).get(metric_id)
        return None if v is None else v * duration / (7 * 86400)

    def api_discovery(self, vs_uuid, tenant):
        self._tick("API discovery")
        return self.data["api_native"].get(vs_uuid)


# --------------------------------------------------------------------------
# Interactive selection (paginated numbered menus)
# --------------------------------------------------------------------------


def _parse_selection(text: str, n: int) -> Optional[List[int]]:
    idx: List[int] = []
    for part in re.split(r"[,\s]+", text.strip()):
        if not part:
            continue
        m = re.fullmatch(r"(\d+)-(\d+)", part)
        if m:
            a, b = int(m.group(1)), int(m.group(2))
            if a > b:
                a, b = b, a
            idx.extend(range(a, b + 1))
        elif part.isdigit():
            idx.append(int(part))
        else:
            return None
    if not idx or any(i < 1 or i > n for i in idx):
        return None
    return sorted(set(i - 1 for i in idx))


class GoBack(Exception):
    """Raised when the user asks to return to the previous menu."""


def paginated_select(title: str, items: List[Any], label: Callable[[Any], str], all_label: str,
                     page_size: int = 10, multi: bool = True, allow_back: bool = False) -> List[Any]:
    if not items:
        raise AviError(f"No items available for: {title}")
    pages = max(1, math.ceil(len(items) / page_size))
    page = 0
    while True:
        start = page * page_size
        print(f"\n{title}" + (f"  (page {page + 1}/{pages}, {len(items)} total)" if pages > 1 else ""))
        print("-" * 60)
        print(f"    0. {all_label}")
        for i, it in enumerate(items[start:start + page_size], start=start + 1):
            print(f"  {i:>3}. {label(it)}")
        nav = []
        if page < pages - 1:
            nav.append("[n] next page")
        if page > 0:
            nav.append("[p] previous page")
        if allow_back:
            nav.append("[b] back")
        nav.append("[q] quit")
        print("  " + "   ".join(nav))
        hint = "numbers, e.g. 1,3,5-7" if multi else "one number"
        choice = input(f"Select ({hint}; 0 or A = all): ").strip()
        lc = choice.lower()
        if lc == "n" and page < pages - 1:
            page += 1
            continue
        if lc == "p" and page > 0:
            page -= 1
            continue
        if lc == "q":
            raise KeyboardInterrupt
        if lc == "b" and allow_back:
            raise GoBack
        if lc in ("0", "a", "all"):
            return list(items)
        sel = _parse_selection(choice, len(items))
        if sel is None or (not multi and len(sel) != 1):
            print("  Invalid selection, try again.")
            continue
        return [items[i] for i in sel]


def simple_choice(title: str, options: List[Tuple[str, str]], allow_back: bool = False) -> str:
    while True:
        print(f"\n{title}\n" + "-" * 60)
        for i, (_, lbl) in enumerate(options, 1):
            print(f"  {i}. {lbl}")
        print("  " + "   ".join((["[b] back"] if allow_back else []) + ["[q] quit"]))
        c = input("Select: ").strip()
        if c.isdigit() and 1 <= int(c) <= len(options):
            return options[int(c) - 1][0]
        if c.lower() == "q":
            raise KeyboardInterrupt
        if c.lower() == "b" and allow_back:
            raise GoBack
        print("  Invalid selection, try again.")


def choose_frameworks(valid: List[str], start: List[str], rtype: str, allow_back: bool = False) -> List[str]:
    """Framework menu with the profile's frameworks already selected. Numbers add or remove; Enter accepts."""
    chosen = set(start)
    while True:
        print("\nWhich compliance frameworks? [x] = selected\n" + "-" * 60)
        for i, k in enumerate(valid, 1):
            print(f"  [{'x' if k in chosen else ' '}] {i:>2}. {FRAMEWORKS[k]:<16} {FRAMEWORK_DESCRIPTIONS[k]:<58} "
                  f"({len(checks_in_scope(REPORT_SCOPE[rtype], [k]))} checks)")
        print("  " + "   ".join((["[b] back"] if allow_back else []) + ["[q] quit"]))
        c = input("Press Enter to continue, or type numbers to add or remove (e.g. 1,3; A = all): ").strip()
        if not c:
            if chosen:
                return [k for k in valid if k in chosen]
            print("  Select at least one framework.")
        elif c.lower() == "q":
            raise KeyboardInterrupt
        elif c.lower() == "b" and allow_back:
            raise GoBack
        elif c.lower() in ("a", "all", "0"):
            chosen = set(valid)
        else:
            sel = _parse_selection(c, len(valid))
            if sel is None:
                print("  Invalid selection, try again.")
            else:
                chosen ^= {valid[i] for i in sel}


def filter_by_names(items: List[dict], names: Optional[List[str]], what: str) -> Optional[List[dict]]:
    if not names:
        return None
    flat = [n.strip() for x in names for n in x.split(",") if n.strip()]
    if any(n.lower() in ("all", "*") for n in flat):
        return list(items)
    wanted = {n.lower() for n in flat}
    sel = [i for i in items if i.get("name", "").lower() in wanted]
    missing = wanted - {i.get("name", "").lower() for i in sel}
    if missing:
        LOG.warning("%s not found: %s", what, ", ".join(sorted(missing)))
    return sel


# --------------------------------------------------------------------------
# Cryptographic analysis
# --------------------------------------------------------------------------

TLS13_SUITES = {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
                "TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_8_SHA256"}
RISKY_ALIASES = {"ALL", "LOW", "EXP", "EXPORT", "ENULL", "ANULL", "NULL", "RC4", "DES", "3DES", "MD5", "MEDIUM",
                 "COMPLEMENTOFALL", "COMPLEMENTOFDEFAULT", "ADH", "AECDH", "SSLV3"}


def _enc_from(s: str) -> str:
    if "NULL" in s and "ANULL" not in s:
        return "NULL"
    if "CHACHA20" in s:
        return "CHACHA20-POLY1305"
    if "RC4" in s:
        return "RC4"
    if "3DES" in s or "DES_EDE" in s or "DES-CBC3" in s or "DES-EDE" in s:
        return "3DES"
    if re.search(r"(^|[-_])DES([-_]|$)", s) or "DES-CBC" in s or "DES_CBC" in s:
        return "DES"
    m = re.search(r"AES[_-]?(128|256)", s)
    if m:
        mode = "GCM" if "GCM" in s else "CCM" if "CCM" in s else "CBC"
        return f"AES{m.group(1)}-{mode}"
    for c in ("CAMELLIA", "ARIA", "SEED", "IDEA"):
        if c in s:
            return c
    return "?"


def _mac_from(s: str) -> str:
    if s.endswith("MD5"):
        return "MD5"
    if s.endswith("SHA384"):
        return "SHA384"
    if s.endswith("SHA256"):
        return "SHA256"
    if s.endswith("SHA"):
        return "SHA1"
    return "?"


def parse_cipher(name: str) -> Dict[str, Any]:
    u = name.strip().upper()
    info: Dict[str, Any] = {"name": name.strip(), "kex": "?", "auth": "?", "enc": _enc_from(u), "mac": _mac_from(u),
                            "tls13": False, "export": "EXPORT" in u or u.startswith("EXP")}
    if u in TLS13_SUITES or (u.startswith("TLS_") and "_WITH_" not in u):
        info.update(kex="TLS13", auth="cert", tls13=True)
    elif u.startswith("TLS_") or u.startswith("SSL_"):
        left = u.split("_", 1)[1].split("_WITH_")[0]
        parts = left.split("_")
        if "ANON" in parts:
            info.update(kex="anon", auth="anon")
        elif parts[0] in ("ECDHE", "DHE"):
            info.update(kex=parts[0], auth=parts[1] if len(parts) > 1 else "RSA")
        elif parts[0] in ("ECDH", "DH"):
            info.update(kex=parts[0], auth=parts[1] if len(parts) > 1 else "?")
        elif parts[0] == "RSA":
            info.update(kex="PSK" if "PSK" in parts else "RSA", auth="RSA")
        elif parts[0] in ("PSK", "SRP"):
            info.update(kex=parts[0], auth=parts[0])
    else:
        t = u.split("-")
        if t[0] in ("ECDHE", "EECDH"):
            info.update(kex="ECDHE", auth=t[1] if len(t) > 1 and t[1] in ("RSA", "ECDSA", "PSK") else "RSA")
        elif t[0] in ("DHE", "EDH"):
            info.update(kex="DHE", auth=t[1] if len(t) > 1 and t[1] in ("RSA", "DSS", "PSK") else "RSA")
        elif t[0] in ("ADH", "AECDH"):
            info.update(kex="anon", auth="anon")
        elif t[0] in ("ECDH", "DH"):
            info.update(kex=t[0], auth=t[1] if len(t) > 1 else "?")
        elif t[0] in ("PSK", "SRP") or (t[0] == "RSA" and len(t) > 1 and t[1] == "PSK"):
            info.update(kex="PSK", auth="PSK")
        elif t[0].startswith("EXP"):
            info.update(kex="RSA", auth="RSA", export=True)
        else:
            info.update(kex="RSA", auth="RSA")
    return classify_cipher(info)


def classify_cipher(c: Dict[str, Any]) -> Dict[str, Any]:
    enc, kex, auth, mac = c["enc"], c["kex"], c["auth"], c["mac"]
    pfs = kex in ("ECDHE", "DHE", "TLS13")
    aead = enc.endswith(("GCM", "CCM")) or enc.startswith("CHACHA")
    reasons = []
    if c.get("export") or enc in ("NULL", "RC4", "DES", "IDEA") or "anon" in (kex, auth) or mac == "MD5":
        strength = "insecure"
        reasons.append("broken primitive (NULL/RC4/DES/EXPORT/anon/MD5)")
    elif enc == "3DES" or not pfs:
        strength = "weak"
        reasons.append("3DES (SWEET32)" if enc == "3DES" else "no forward secrecy (static RSA/DH key exchange)")
    elif not aead:
        strength = "legacy"
        reasons.append("CBC mode (not AEAD)")
    else:
        strength = "strong"
    # FIPS: AES only; RSA key transport (PKCS#1 v1.5) disallowed after 2023 per SP 800-131A Rev.2
    fips = (enc.startswith("AES") and kex in ("ECDHE", "DHE", "TLS13", "ECDH", "DH")
            and auth != "anon" and mac != "MD5" and not c.get("export"))
    if not fips:
        if enc.startswith("CHACHA"):
            reasons.append("ChaCha20-Poly1305 is not FIPS-approved")
        elif kex == "RSA" and enc.startswith("AES"):
            reasons.append("RSA key transport not FIPS-approved after 2023 (SP 800-131A)")
    cnsa1 = enc == "AES256-GCM" and kex in ("ECDHE", "DHE", "TLS13") and (mac == "SHA384" or c["name"].upper().endswith("SHA384"))
    cnsa2 = bool(c["tls13"]) and enc == "AES256-GCM"
    c.update(pfs=pfs, aead=aead, strength=strength, fips_approved=fips, cnsa1_suite=cnsa1,
             cnsa2_suite=cnsa2, notes="; ".join(reasons))
    return c


def expand_openssl_cipher_string(s: str) -> Tuple[List[str], List[str]]:
    """Return (cipher names, risky aliases). Uses local OpenSSL to expand aliases and
    unions in explicit cipher names so weak ciphers missing from the local build are kept."""
    tokens = [t.strip() for t in re.split(r"[:,\s]+", s or "") if t.strip()]
    explicit = [t for t in tokens if t[0] not in "!-+" and re.fullmatch(r"[A-Za-z0-9]+(-[A-Za-z0-9]+)+", t)]
    risky = sorted({t.upper() for t in tokens if t[0] not in "!-" and t.lstrip("+").upper() in RISKY_ALIASES})
    expanded: List[str] = []
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.set_ciphers(s)
        expanded = [c["name"] for c in ctx.get_ciphers() if c.get("protocol") != "TLSv1.3"
                    and c["name"] not in TLS13_SUITES]
    except (ssl.SSLError, ValueError):
        pass
    if explicit and not any(t.upper() in RISKY_ALIASES or "+" in t or t.startswith("k") for t in tokens):
        names = explicit  # fully explicit list: trust it as written
    else:
        names = list(dict.fromkeys(expanded + explicit))
    return names, risky


def analyze_ssl_profile(prof: Optional[dict]) -> Dict[str, Any]:
    if not prof:
        return {"present": False}
    versions = [TLS_ENUM.get(v.get("type"), v.get("type")) for v in prof.get("accepted_versions", [])]
    tls12_names, risky = expand_openssl_cipher_string(prof.get("accepted_ciphers", ""))
    names = list(tls12_names)
    for e in prof.get("cipher_enums", []) or []:
        names.append(e)
    tls13 = "TLSv1.3" in versions
    tls13_suites = []
    if tls13:
        cs = prof.get("ciphersuites") or "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"
        tls13_suites = [x.strip() for x in cs.split(":") if x.strip()]
    tls12_enabled = any(v in versions for v in ("TLSv1.2", "TLSv1.1", "TLSv1.0", "SSLv3"))
    seen, ciphers = set(), []
    for n in (names if tls12_enabled else []) + tls13_suites:
        key = n.upper().replace("_", "-")
        if key in seen:
            continue
        seen.add(key)
        ciphers.append(parse_cipher(n))
    counts = Counter(c["strength"] for c in ciphers)
    return {
        "present": True, "name": prof.get("name"), "tls_versions": versions,
        "deprecated_versions": [v for v in versions if v in DEPRECATED_TLS], "tls13": tls13,
        "ciphers": ciphers, "cipher_counts": dict(counts),
        "insecure": [c["name"] for c in ciphers if c["strength"] == "insecure"],
        "weak": [c["name"] for c in ciphers if c["strength"] == "weak"],
        "legacy": [c["name"] for c in ciphers if c["strength"] == "legacy"],
        "non_fips": [c["name"] for c in ciphers if not c["fips_approved"]],
        "cnsa1_suites": [c["name"] for c in ciphers if c["cnsa1_suite"]],
        "cnsa2_suites": [c["name"] for c in ciphers if c["cnsa2_suite"]],
        "risky_aliases": risky, "early_data": bool(prof.get("enable_early_data")),
        "ec_named_curve": prof.get("ec_named_curve") or "auto",
        "signature_algorithm": prof.get("signature_algorithm") or "auto",
    }


def analyze_pqc(crypto: Dict[str, Any], certs: List[Dict[str, Any]], fips_mode: bool,
                version: Tuple[int, ...]) -> Dict[str, Any]:
    if not crypto.get("present"):
        return {"applicable": False}
    raw = crypto["ec_named_curve"]
    tokens = [t.strip() for t in raw.split(":") if t.strip()]
    pqc, classical, unknown = [], [], []
    for t in tokens:
        k = t.lower()
        if k in PQC_GROUPS:
            kind, level = PQC_GROUPS[k]
            pqc.append({"group": t, "kind": kind, "mlkem": level})
        elif k in CLASSICAL_GROUPS:
            classical.append(CLASSICAL_GROUPS[k])
        elif k != "auto":
            unknown.append(t)
    sig_raw = crypto["signature_algorithm"]
    mldsa_sig = sorted(set(re.findall(r"MLDSA(44|65|87)", sig_raw.upper().replace("-", "").replace("_", ""))))
    cert_mldsa = sorted({c["mldsa_level"] for c in certs if c.get("mldsa_level")})
    sig_auto = sig_raw.strip().lower() == "auto"
    usable = [x for x in cert_mldsa if sig_auto or x in mldsa_sig]  # the profile has to allow the certificate
    classical_sigs = [t for t in sig_raw.upper().split(":") if "RSA" in t or "ECDSA" in t]  # RSA, RSA-PSS, ECDSA
    fallback = any(c.get("algorithm") == "EC" and (sig_auto or any("ECDSA" in t for t in classical_sigs))
                   or c.get("algorithm") == "RSA" and (sig_auto or any(t.startswith("RSA") for t in classical_sigs))
                   for c in certs)
    max_kem = max((p["mlkem"] for p in pqc), default=0)
    notes = []
    if "auto" in [t.lower() for t in tokens] or not tokens:
        notes.append("EC Named Curve is 'auto': ML-KEM groups are not explicitly pinned; confirm the effective "
                     "group list on the Service Engine.")
    if unknown:
        notes.append(f"Unrecognized group strings {unknown}: an incorrect string puts the VS in a fault state.")
    hsm_mix = [p["group"] for p in pqc if p["group"].lower() in HSM_ONLY_GROUPS]
    if hsm_mix and any(p["group"].lower() in NON_HSM_ONLY_GROUPS for p in pqc):
        notes.append("Profile mixes HSM-style and non-HSM-style hybrid group names; use one convention.")
    fips_conflict = fips_mode and (bool(pqc) or bool(mldsa_sig) or bool(cert_mldsa))
    if fips_conflict:
        notes.append("Controller FIPS mode is enabled: Avi 32.1 does not support PQC KEMs or ML-DSA with FIPS mode, "
                     "so configured PQC groups will not be negotiated.")
    if version and version != (0,) and version < MIN_PQC_VERSION:
        notes.append("Controller is older than 31.2.1: PQC is not available.")
    tls13 = crypto["tls13"]
    if not tls13:
        level, score = "Not Ready (no TLS 1.3)", 0
    elif max_kem == 1024 and "87" in usable:
        level, score = "CNSA 2.0 Aligned (ML-KEM-1024 + ML-DSA-87)", 4
    elif max_kem == 1024:
        level, score = "PQC Key Exchange at CNSA 2.0 level (ML-KEM-1024)", 3
    elif pqc:
        level, score = f"Hybrid/PQC Key Exchange (ML-KEM-{max_kem})", 2
    else:
        level, score = "PQC-Capable (TLS 1.3, no ML-KEM configured)", 1
    if fips_conflict and score > 1:
        level += " [blocked by FIPS mode]"
    return {"applicable": True, "ec_named_curve": raw, "pqc_groups": pqc, "classical_groups": classical,
            "max_mlkem": max_kem, "pure_pqc": any(p["kind"] == "pure" for p in pqc),
            "hybrid": any(p["kind"] == "hybrid" for p in pqc), "signature_algorithm": sig_raw,
            "mldsa_signature_algs": mldsa_sig, "cert_mldsa_levels": cert_mldsa,
            "mldsa_usable_levels": usable, "classical_fallback": fallback, "level": level, "score": score,
            "fips_conflict": fips_conflict, "notes": notes}


def analyze_certificate(c: Optional[dict], warn_days: int, crit_days: int) -> Dict[str, Any]:
    if not c:
        return {}
    cert = c.get("certificate", {}) or {}
    kp = c.get("key_params", {}) or {}
    algo_raw = (kp.get("algorithm") or "").upper()
    blob = json.dumps(kp).upper() + " " + str(cert.get("signature_algorithm", "")).upper()
    m = re.search(r"ML[-_]?DSA[-_]?(44|65|87)", blob)
    mldsa = m.group(1) if m else None
    algo, size, curve = "?", None, None
    if mldsa or "MLDSA" in algo_raw:
        algo = "ML-DSA"
    elif "RSA" in algo_raw:
        algo = "RSA"
        mm = re.search(r"(\d{3,5})", str(deep_get(kp, "rsa_params", "key_size", default="")))
        size = int(mm.group(1)) if mm else None
    elif "EC" in algo_raw:
        algo = "EC"
        cv = str(deep_get(kp, "ec_params", "curve", default="")).upper()
        mm = re.search(r"(256|384|521)", cv)
        curve = f"P-{mm.group(1)}" if mm else cv or None
        size = int(mm.group(1)) if mm else None
    pem = cert.get("certificate")
    if pem and algo == "?":  # fall back to parsing the PEM
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives.asymmetric import rsa, ec
            x = x509.load_pem_x509_certificate(pem.encode())
            pk = x.public_key()
            if isinstance(pk, rsa.RSAPublicKey):
                algo, size = "RSA", pk.key_size
            elif isinstance(pk, ec.EllipticCurvePublicKey):
                algo, size = "EC", pk.curve.key_size
                curve = f"P-{pk.curve.key_size}"
            if not cert.get("not_after"):
                cert["not_after"] = x.not_valid_after.strftime("%Y-%m-%d %H:%M:%S")
        except Exception as e:  # noqa
            LOG.debug("PEM parse failed for %s: %s", c.get("name"), e)
    na = parse_avi_time(cert.get("not_after"))
    days = (na - utcnow()).days if na else None
    sig = str(cert.get("signature_algorithm", ""))
    weak_sig = bool(re.search(r"md5|sha1(?!\d)|sha-1", sig, re.I))
    if days is None:
        exp_status = "unknown"
    elif days < 0:
        exp_status = "expired"
    elif days <= crit_days:
        exp_status = "critical"
    elif days <= warn_days:
        exp_status = "warning"
    else:
        exp_status = "ok"
    key_strength = "ok"
    if algo == "RSA" and size and size < 2048:
        key_strength = "weak"
    elif algo == "EC" and size and size < 256:
        key_strength = "weak"
    cnsa1_key = (algo == "RSA" and (size or 0) >= 3072) or (algo == "EC" and (size or 0) >= 384)
    return {"name": c.get("name"), "uuid": c.get("uuid"), "cn": deep_get(cert, "subject", "common_name"),
            "issuer": deep_get(cert, "issuer", "common_name"), "algorithm": algo, "key_size": size,
            "curve": curve, "mldsa_level": mldsa, "signature_algorithm": sig, "weak_signature": weak_sig,
            "not_after": na.strftime("%Y-%m-%d") if na else None, "days_to_expiry": days,
            "expiry_status": exp_status, "key_strength": key_strength, "cnsa1_key": cnsa1_key,
            "cnsa2_key": mldsa == "87", "self_signed": bool(cert.get("self_signed")),
            "ocsp_stapling": bool(c.get("enable_ocsp_stapling"))}


def new_kex_state() -> Dict[str, Any]:
    """Shared across workers: which key-exchange log field works on this controller."""
    return {"lock": threading.Lock(), "good": None, "bad": set()}


def analyze_traffic(client, vs_uuid: str, tenant: str, duration: int, kex_fields: List[str],
                    gaps: List[str], vs_name: str, kex_state: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    out: Dict[str, Any] = {"available": False}
    kex_state = kex_state or new_kex_state()
    try:
        tls = client.logs_groupby(vs_uuid, tenant, duration, LOG_FIELD_TLS)
        if not tls:  # no log entries in the window: the cipher and key-exchange queries would be empty too
            out.update(total_handshakes=0, tls_observed={}, ciphers_observed={}, no_logs=True)
            return out
        ciphers = client.logs_groupby(vs_uuid, tenant, duration, LOG_FIELD_CIPHER)
    except AviError as e:
        gaps.append(f"{vs_name}: TLS log analytics unavailable ({e})")
        return out
    tls_n = defaultdict(int)
    for k, v in tls.items():
        kk = {"TLSv1": "TLSv1.0", "TLS1.0": "TLSv1.0", "TLS1.2": "TLSv1.2", "TLS1.3": "TLSv1.3"}.get(k, k)
        tls_n[kk] += v
    total = sum(tls_n.values())
    out.update(available=total > 0, total_handshakes=total, tls_observed=dict(tls_n),
               ciphers_observed=ciphers)
    if total:
        out["pct_tls13"] = pct(tls_n.get("TLSv1.3", 0), total)
        out["pct_deprecated"] = pct(sum(v for k, v in tls_n.items() if k in DEPRECATED_TLS), total)
    ct = sum(ciphers.values())
    if ct:
        cls = {k: parse_cipher(k) for k in ciphers}
        out["pct_non_fips_cipher"] = pct(sum(v for k, v in ciphers.items() if not cls[k]["fips_approved"]), ct)
        out["pct_weak_cipher"] = pct(sum(v for k, v in ciphers.items()
                                         if cls[k]["strength"] in ("weak", "insecure")), ct)
    with kex_state["lock"]:
        fields = [kex_state["good"]] if kex_state["good"] else [f for f in kex_fields if f not in kex_state["bad"]]
    for f in fields:
        try:
            kex = client.logs_groupby(vs_uuid, tenant, duration, f)
        except AviApiError as e:
            if 400 <= e.status < 500:  # the controller does not know this field: never ask again
                with kex_state["lock"]:
                    kex_state["bad"].add(f)
            continue
        except AviError:
            continue
        if kex:
            with kex_state["lock"]:
                kex_state["good"] = kex_state["good"] or f
            kt = sum(kex.values())
            pq = sum(v for k, v in kex.items() if k.lower() in PQC_GROUPS or "mlkem" in k.lower())
            out.update(kex_field=f, kex_observed=kex, pct_pqc_kex=pct(pq, kt))
            break
    return out


# --------------------------------------------------------------------------
# Application security analysis
# --------------------------------------------------------------------------

# CRS rule number prefix -> attack type, and what to look at before enforcing
ATTACK_TYPES = {
    "911": "Disallowed HTTP method", "913": "Vulnerability scanner", "920": "Malformed or unusual request",
    "921": "Protocol attack", "930": "Local file inclusion", "931": "Remote file inclusion",
    "932": "Remote command execution", "933": "PHP injection", "934": "Application code injection",
    "941": "Cross-site scripting", "942": "SQL injection", "943": "Session fixation", "944": "Java attack"}
NOISY_PREFIXES = ("911", "920")  # protocol rules that legitimate but unusual clients often match
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
RULE_TEXT_ID = re.compile(r"\bid\s*:\s*'?(\d+)")
MAX_RULE_HITS = 50
MAX_RULE_LOOKUPS = 10  # rule names read from the logs, per virtual service
MAX_WAF_SOURCES = 100


def _rule_id(r: dict) -> Optional[str]:
    """The rule's number: its own field, or the id inside the ModSecurity text of a custom rule."""
    if r.get("rule_id") not in (None, ""):
        return str(r["rule_id"])
    m = RULE_TEXT_ID.search(str(r.get("rule") or ""))
    return m.group(1) if m else None


def waf_rule_groups(pol: dict) -> List[Dict[str, Any]]:
    """The customer's own rule groups. The API does not label virtual patches, so a CVE number or the word 'patch'
    in the group or its rules is what identifies one."""
    out = []
    for key, where in (("pre_crs_groups", "Before CRS"), ("post_crs_groups", "After CRS")):
        for g in pol.get(key) or []:
            rules = g.get("rules") or []
            on = [r for r in rules if r.get("enable") is not False] if g.get("enable") is not False else []
            text = " ".join([str(g.get("name") or "")] + [f"{r.get('name') or ''} {r.get('rule') or ''} "
                                                         f"{' '.join(map(str, r.get('tags') or []))}" for r in rules])
            names = " ".join([str(g.get("name") or "")] + [str(r.get("name") or "") for r in rules])
            cves = sorted({c.upper() for c in CVE_RE.findall(text)})
            delegated = pol.get("allow_mode_delegation") is not False
            out.append({"name": g.get("name") or "unnamed", "position": where, "rules": len(rules), "enabled": len(on),
                        "log_only": sum(1 for r in on if delegated and r.get("mode") == "WAF_MODE_DETECTION_ONLY"),
                        "cves": cves, "virtual_patch": bool(cves or re.search(r"patch", names, re.I)),
                        "rule_names": {i: str(r.get("name") or "") for r in rules if (i := _rule_id(r))}})
    return out


def waf_rule_hits(client, b: dict, ctx: dict, waf: Dict[str, Any], crs: dict, gaps: List[str]) -> List[Dict[str, Any]]:
    """Rules that matched in the window, most matches first, with a name for each where the policy has one."""
    try:
        hits = client.logs_groupby(b["vs"]["uuid"], b["tenant"], ctx["duration"], LOG_FIELD_WAF_RULE)
    except AviError as e:
        gaps.append(f"{b['vs']['name']}: matched WAF rules unavailable ({e})")
        return []
    known = {str(r.get("rule_id")): (str(r.get("name") or ""), g.get("name") or "")
             for g in (crs.get("groups") or []) + (b["waf_policy"].get("crs_groups") or []) for r in g.get("rules") or []}
    own = {i: (n, g["name"]) for g in waf["rule_groups"] for i, n in g["rule_names"].items()}
    out, lookups = [], 0
    for rid, n in sorted(hits.items(), key=lambda x: (-x[1], x[0]))[:MAX_RULE_HITS]:
        prefix = rid[:3] if len(rid) == 6 else ""
        name, group = own.get(rid) or known.get(rid) or ("", "")
        logged = {}
        if not (name or group) and lookups < MAX_RULE_LOOKUPS:  # the logs still name rules that the policy no longer has
            lookups += 1
            try:
                logged = client.waf_rule_sample(b["vs"]["uuid"], b["tenant"], ctx["duration"], rid)
            except AviError as e:
                gaps.append(f"{b['vs']['name']}: name of WAF rule {rid} unavailable ({e})")
                lookups = MAX_RULE_LOOKUPS
            name, group = logged.get("name", ""), logged.get("group", "")
        kind = ("Virtual patch" if CVE_RE.search(name) and prefix not in ATTACK_TYPES else
                "Custom rule" if rid in own else ATTACK_TYPES.get(prefix)) or "Not found in the policy"
        out.append({"rule_id": rid, "name": name, "group": group, "attack": kind, "hits": n,
                    "custom": rid in own or bool(logged),
                    "log_only": not waf["enforcement"] or rid in waf["detection_only_rules"]})
    return out


def waf_sources(client, b: dict, ctx: dict, events: Dict[str, int], gaps: List[str]) -> Dict[str, List[Dict[str, Any]]]:
    """Client addresses and locations of the requests the WAF flagged or rejected, most requests first."""
    out: Dict[str, List[Dict[str, Any]]] = {}
    for field in WAF_SOURCE_FIELDS:
        seen: Dict[str, Dict[str, int]] = defaultdict(lambda: {"FLAGGED": 0, "REJECTED": 0})
        try:
            for status in ("FLAGGED", "REJECTED"):
                if not events.get(status):
                    continue
                got = client.logs_groupby(b["vs"]["uuid"], b["tenant"], ctx["duration"], field, f"eq({LOG_FIELD_WAF_STATUS},{status})")
                # More than the WAF counted means that the filter did not work, and ordinary clients would be listed
                if sum(got.values()) > events[status] * 1.1 + 10:
                    raise AviError(f"the controller did not limit {field} to {status} requests")
                for k, n in got.items():
                    seen[k][status] += n
        except AviError as e:
            gaps.append(f"{b['vs']['name']}: WAF {field} totals unavailable ({e})")
            continue
        out[field] = [{"value": k, "flagged": v["FLAGGED"], "rejected": v["REJECTED"]} for k, v in
                      sorted(seen.items(), key=lambda x: (-sum(x[1].values()), x[0]))[:MAX_WAF_SOURCES]]
    return out


CRITICAL_CRS_GROUPS = ("930", "931", "932", "933", "941", "942", "944")


def analyze_waf(b: dict, client, ctx: dict, gaps: List[str]) -> Dict[str, Any]:
    if not b["is_http"]:
        return {"applicable": False}
    pol = b.get("waf_policy")
    if not pol:
        return {"applicable": True, "present": False}
    crs = b.get("waf_crs") or {}
    crs_name = crs.get("name") or name_from_ref(pol.get("waf_crs_ref")) or "unknown"
    rel = parse_avi_time(crs.get("release_date"))
    if not rel:
        y = re.search(r"(20\d\d)", crs_name)
        rel = dt.datetime(int(y.group(1)), 6, 30, tzinfo=dt.timezone.utc) if y else None
    crs_age = (utcnow() - rel).days if rel else None
    group_rules = {g.get("name"): [r.get("rule_id") for r in g.get("rules", [])] for g in crs.get("groups", [])}
    total = sum(len(v) for v in group_rules.values())
    disabled, disabled_groups = set(), []
    for o in pol.get("crs_overrides", []) or []:
        if o.get("enable") is False:
            disabled_groups.append(o.get("name"))
            disabled.update(group_rules.get(o.get("name"), []))
        for ro in o.get("rule_overrides", []) or []:
            if ro.get("enable") is False:
                disabled.add(ro.get("rule_id"))
    for g in pol.get("crs_groups", []) or []:  # older embedded-CRS policies
        if g.get("enable") is False:
            disabled_groups.append(g.get("name"))
            disabled.update(r.get("rule_id") for r in g.get("rules", []))
        else:
            disabled.update(r.get("rule_id") for r in g.get("rules", []) if r.get("enable") is False)
        if not crs:
            total += len(g.get("rules", []))
    detect_only = set()  # rules an enforcing policy only logs
    if pol.get("mode") == "WAF_MODE_ENFORCEMENT" and pol.get("allow_mode_delegation") is not False:
        only = "WAF_MODE_DETECTION_ONLY"
        for o in (pol.get("crs_overrides") or []) + (pol.get("crs_groups") or []):
            if o.get("mode") == only:
                detect_only.update(group_rules.get(o.get("name"), []) or [o.get("name")])
            detect_only.update(x.get("rule_id") for x in (o.get("rule_overrides") or []) + (o.get("rules") or [])
                               if x.get("mode") == only and x.get("enable") is not False)
        detect_only.update(x.get("rule_id") for x in deep_get(pol, "application_signatures", "rule_overrides", default=[])
                           or [] if x.get("mode") == only)
    critical_disabled = [g for g in disabled_groups if any(c in (g or "") for c in CRITICAL_CRS_GROUPS)]
    custom = sum(len(g.get("rules", [])) for g in (pol.get("pre_crs_groups") or []) + (pol.get("post_crs_groups") or []))
    out = {
        "applicable": True, "present": True, "policy": pol.get("name"),
        "mode": (pol.get("mode") or "").replace("WAF_MODE_", ""),
        "enforcement": pol.get("mode") == "WAF_MODE_ENFORCEMENT",
        "paranoia": (pol.get("paranoia_level") or "WAF_PARANOIA_LEVEL_LOW").replace("WAF_PARANOIA_LEVEL_", ""),
        "crs_version": crs_name, "crs_age_days": crs_age, "crs_total_rules": total,
        "fails_open": pol.get("failure_mode") != "WAF_FAILURE_MODE_CLOSED",  # Avi's default is open
        "detection_only_rules": sorted(str(x) for x in detect_only - disabled),
        "rules_disabled": len(disabled), "groups_disabled": disabled_groups,
        "critical_groups_disabled": critical_disabled,
        "coverage_pct": pct(total - len(disabled), total) if total else None,
        "custom_rules": custom, "rule_groups": waf_rule_groups(pol), "rule_hits": [], "sources": {},
        "selected_applications": sorted(str(x) for x in deep_get(pol, "application_signatures", "selected_applications",
                                                                  default=[]) or []),
        "app_signatures": bool(deep_get(pol, "application_signatures", "provider_ref")),
        "positive_security_model": bool(deep_get(pol, "positive_security_model", "group_refs")),
        "learning": bool(pol.get("enable_app_learning")),
        "auto_rule_updates": bool(pol.get("enable_auto_rule_updates")),
    }
    if b.get("no_logs") and not ctx["no_traffic"]:
        out["waf_events"] = {}  # no log entries in the window
    elif not ctx["no_traffic"]:
        try:
            st = client.logs_groupby(b["vs"]["uuid"], b["tenant"], ctx["duration"], LOG_FIELD_WAF_STATUS)
            out["waf_events"] = st
            if st.get("FLAGGED") or st.get("REJECTED"):
                out["rule_hits"] = waf_rule_hits(client, b, ctx, out, crs, gaps)
                out["sources"] = waf_sources(client, b, ctx, st, gaps)
        except AviError as e:
            gaps.append(f"{b['vs']['name']}: WAF event analytics unavailable ({e})")
    return out


def analyze_bot_ddos(b: dict, client, ctx: dict, gaps: List[str]) -> Dict[str, Any]:
    vs = b["vs"]
    bot = b.get("bot_policy")
    bot_out = {"present": bool(bot)}
    if bot:
        dets = {k: bool(deep_get(bot, k, "enabled")) for k in
                ("ip_reputation_detector", "ip_location_detector", "user_agent_detector")}
        bot_out.update(policy=bot.get("name"), detectors=dets,
                       detectors_enabled=sum(dets.values()),
                       mapping=bool(bot.get("system_bot_mapping_ref") or bot.get("user_bot_mapping_refs")))
    limiters = []
    rl_prof = deep_get(b.get("app_profile") or {}, "dos_rl_profile", "rl_profile", default={}) or {}
    for k, v in rl_prof.items():
        if isinstance(v, dict) and (deep_get(v, "rate_limiter", "count", default=0) or 0) > 0:
            limiters.append(f"app-profile:{k}")
    for k in ("connections_rate_limit", "requests_rate_limit"):
        if (deep_get(vs, k, "rate_limiter", "count", default=0) or deep_get(vs, k, "count", default=0) or 0) > 0:
            limiters.append(f"vs:{k}")
    perf = vs.get("performance_limits") or {}
    if perf.get("max_concurrent_connections") or perf.get("max_throughput"):
        limiters.append("vs:performance_limits")
    for hp in b.get("http_policies") or []:
        for r in deep_get(hp, "http_security_policy", "rules", default=[]) or []:
            if r.get("enable") is not False and deep_get(r, "action", "action") == "HTTP_SECURITY_ACTION_RATE_LIMIT":
                limiters.append(f"httppolicy:{hp.get('name')}/{r.get('name')}")
    nsp = b.get("nsp")
    for r in (nsp or {}).get("rules", []) or []:  # allow and deny rules filter addresses; they do not limit traffic
        if r.get("enable") is not False and str(r.get("action", "")).endswith("RATE_LIMIT"):
            limiters.append(f"nsp:{nsp.get('name')}/{r.get('name')}")
    ddos = {"rate_limiters": limiters, "network_security_policy": nsp.get("name") if nsp else None,
            "nsp_rules": len(nsp.get("rules", [])) if nsp else 0,
            "protected": bool(limiters)}
    if not ctx["no_traffic"] and (b["ssl_enabled"] or b["is_http"]):
        try:
            ddos["dos_attacks_in_window"] = client.metric_sum(vs["uuid"], b["tenant"], METRIC_DOS_ATTACKS,
                                                              ctx["duration"])
        except AviError as e:
            gaps.append(f"{vs['name']}: DoS metrics unavailable ({e})")
    return {"bot": bot_out, "ddos": ddos}


def analyze_http(b: dict) -> Dict[str, Any]:
    if not b["is_http"]:
        return {"applicable": False}
    hp = (b.get("app_profile") or {}).get("http_profile", {}) or {}
    services = b["vs"].get("services", [])
    plain_ports = [s.get("port") for s in services if not s.get("enable_ssl")]
    policy_redirect = False
    for pol in b.get("http_policies") or []:
        for r in deep_get(pol, "http_request_policy", "rules", default=[]) or []:
            if str(deep_get(r, "redirect_action", "protocol", default="")).upper() == "HTTPS":
                policy_redirect = True
    redirect = bool(hp.get("http_to_https") or hp.get("server_side_redirect_to_https") or policy_redirect)
    return {"applicable": True, "plain_http_ports": plain_ports, "https_redirect": redirect,
            "hsts": bool(hp.get("hsts_enabled")), "hsts_max_age_days": hp.get("hsts_max_age"),
            "hsts_subdomains": bool(hp.get("hsts_subdomains_enabled")),
            "secure_cookie": bool(hp.get("secure_cookie_enabled")), "httponly": bool(hp.get("httponly_enabled")),
            "client_cert_mode": (hp.get("ssl_client_certificate_mode") or "SSL_CLIENT_CERTIFICATE_NONE").replace(
                "SSL_CLIENT_CERTIFICATE_", "")}


LOG_THROTTLE_DEFAULT = 10  # Avi defaults for full_client_logs, used when the controller leaves a field out
LOG_MINUTES_DEFAULT = 30


def _log_limits(full: dict) -> Dict[str, int]:
    def num(key: str, default: int) -> int:
        try:
            return int(full[key])
        except (KeyError, TypeError, ValueError):
            return default
    return {"log_throttle": num("throttle", LOG_THROTTLE_DEFAULT), "log_minutes": num("duration", LOG_MINUTES_DEFAULT)}


def _log_limit_text(lg: dict) -> str:
    rate = f"throttled to {lg['log_throttle']} per second on each Service Engine" if lg["log_throttle"] else "no throttle"
    span = f"limited to {lg['log_minutes']} minutes" if lg["log_minutes"] else "no time limit"
    return f"{rate}, {span}"


def analyze_logging(b: dict) -> Dict[str, Any]:
    ap = b["vs"].get("analytics_policy") or {}
    anp = b.get("analytics_profile") or {}
    slp = anp.get("sensitive_log_profile") or {}
    masking_rules = sum(len(v) for v in slp.values() if isinstance(v, list))
    stream = deep_get(anp, "client_log_streaming_config", "external_server")
    return {"full_client_logs": bool(deep_get(ap, "full_client_logs", "enabled")),
            **_log_limits(ap.get("full_client_logs") or {}),
            "all_headers": bool(ap.get("all_headers")), "analytics_profile": anp.get("name"),
            "sensitive_field_masking_rules": masking_rules, "external_log_streaming": bool(stream),
            "streaming_target": stream}


def analyze_auth(b: dict, http: Dict[str, Any]) -> Dict[str, Any]:
    vs = b["vs"]
    mech = []
    if vs.get("jwt_config"):
        mech.append("JWT validation")
    if vs.get("sso_policy_ref"):
        mech.append("SSO policy")
    if vs.get("saml_sp_config"):
        mech.append("SAML SP")
    if vs.get("ldap_vs_config"):
        mech.append("LDAP basic auth")
    if http.get("client_cert_mode") in ("REQUIRE",):
        mech.append("mTLS (client cert required)")
    return {"mechanisms": mech, "vs_level_auth": bool(mech)}


def _normalize_api_path(p: str) -> str:
    p = p.split("?")[0]
    segs = []
    for s in p.split("/"):
        if re.fullmatch(r"\d+", s) or re.fullmatch(r"[0-9a-fA-F-]{16,}", s) or re.fullmatch(r"\{[^}]+\}", s):
            segs.append("{id}")
        else:
            segs.append(s)
    return "/".join(segs) or "/"


API_PATH_RE = re.compile(r"^/(api|apis|rest|graphql|services|odata|v\d+)(/|$)", re.I)


def load_openapi_spec(path: str) -> Dict[str, bool]:
    """Return {normalized_path: deprecated} from an OpenAPI 2/3 JSON or YAML file."""
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    try:
        spec = json.loads(text)
    except ValueError:
        import yaml  # optional dependency
        spec = yaml.safe_load(text)
    base = ""
    if spec.get("servers"):
        base = urlparse(spec["servers"][0].get("url", "")).path.rstrip("/")
    elif spec.get("basePath"):
        base = spec["basePath"].rstrip("/")
    out = {}
    for p, ops in (spec.get("paths") or {}).items():
        dep = any(isinstance(o, dict) and o.get("deprecated") for o in (ops or {}).values())
        out[_normalize_api_path(base + p)] = dep
    return out


def _classify_native(item: dict) -> str:
    txt = " ".join(str(item.get(k, "")) for k in ("classification", "category", "state", "status", "type")).lower()
    for c in ("shadow", "orphan", "zombie", "active"):
        if c in txt:
            return c.capitalize()
    return "Discovered"


def analyze_api(b: dict, client, ctx: dict, auth: Dict[str, Any], gaps: List[str]) -> Dict[str, Any]:
    if not b["is_http"]:
        return {"applicable": False}
    vs, tenant = b["vs"], b["tenant"]
    endpoints: List[Dict[str, Any]] = []
    source = None
    native = None
    try:
        native = client.api_discovery(vs["uuid"], tenant)
    except AviError as e:
        gaps.append(f"{vs['name']}: API discovery query failed ({e})")
    items = []
    if isinstance(native, dict):
        items = native.get("results") or native.get("endpoints") or native.get("apis") or []
    elif isinstance(native, list):
        items = native
    if items:
        source = "Avi WAAP API discovery (native)"
        for it in items:
            path = it.get("path") or it.get("uri") or it.get("endpoint") or it.get("name") or "?"
            authd = it.get("authenticated", it.get("auth", it.get("authentication")))
            endpoints.append({"path": path, "method": it.get("method") or ",".join(it.get("methods", []) or []),
                              "classification": _classify_native(it),
                              "hits": int(it.get("hits") or it.get("count") or 0),
                              "auth_signal": ("authenticated" if authd else "none detected") if authd is not None
                              else ("vs-level" if auth["vs_level_auth"] else "unknown"),
                              "sensitive_data": ",".join(it.get("sensitive_data", []) or [])})
    elif not ctx["no_traffic"] and not b.get("no_logs"):
        try:
            paths = client.logs_groupby(vs["uuid"], tenant, ctx["duration"], LOG_FIELD_URI,
                                        page_size=ctx["max_api_paths"])
        except AviError as e:
            gaps.append(f"{vs['name']}: URI analytics unavailable for API discovery ({e})")
            paths = {}
        agg: Dict[str, int] = defaultdict(int)
        for p, n in paths.items():
            if API_PATH_RE.match(p):
                agg[_normalize_api_path(p)] += n
        if agg:
            source = "Application logs (derived)"
            denied: Dict[str, int] = defaultdict(int)
            for code in (401, 403):
                try:
                    for p, n in client.logs_groupby(vs["uuid"], tenant, ctx["duration"], LOG_FIELD_URI,
                                                    filt=f"eq(response_code,{code})",
                                                    page_size=ctx["max_api_paths"]).items():
                        denied[_normalize_api_path(p)] += n
                except AviError:
                    pass
            spec = ctx["openapi"].get(vs["name"])
            versions: Dict[str, List[Tuple[int, str]]] = defaultdict(list)
            for p in agg:
                m = re.search(r"/v(\d+)(/|$)", p)
                if m:
                    versions[re.sub(r"/v\d+(/|$)", "/v*/", p, count=1)].append((int(m.group(1)), p))
            zombie_guess = set()
            for lst in versions.values():
                if len(lst) > 1:
                    top = max(v for v, _ in lst)
                    zombie_guess.update(p for v, p in lst if v < top)
            for p, n in sorted(agg.items(), key=lambda x: -x[1]):
                if spec is not None:
                    if p in spec:
                        cls = "Zombie" if spec[p] else "Active"
                    else:
                        cls = "Shadow"
                else:
                    cls = "Zombie (suspected)" if p in zombie_guess else "Discovered (no spec baseline)"
                sig = "vs-level" if auth["vs_level_auth"] else (
                    "app-level (401/403 observed)" if denied.get(p) else "none detected")
                endpoints.append({"path": p, "method": "", "classification": cls, "hits": n,
                                  "auth_signal": sig, "sensitive_data": ""})
            if spec is not None:
                for p, dep in spec.items():
                    if p not in agg:
                        endpoints.append({"path": p, "method": "", "classification": "Orphan", "hits": 0,
                                          "auth_signal": "n/a", "sensitive_data": ""})
    counts = Counter(e["classification"].split(" ")[0] for e in endpoints)
    unauth = [e for e in endpoints if e["auth_signal"] == "none detected" and e["hits"] > 0]
    return {"applicable": True, "source": source, "endpoints": endpoints, "total": len(endpoints),
            "counts": dict(counts), "unauthenticated": [e["path"] for e in unauth],
            "sensitive_unauth": [e["path"] for e in unauth if e.get("sensitive_data")]}


# --------------------------------------------------------------------------
# Collection
# --------------------------------------------------------------------------


def policy_pool_refs(policy: Optional[dict]) -> Tuple[List[str], List[str]]:
    """(pool refs, pool group refs) an HTTP policy set can send requests to."""
    pools, groups = [], []
    for r in deep_get(policy or {}, "http_request_policy", "rules", default=[]) or []:
        act = r.get("switching_action") or {}
        if r.get("enable") is False:
            continue
        pools += [act["pool_ref"]] if act.get("pool_ref") else []
        groups += [act["pool_group_ref"]] if act.get("pool_group_ref") else []
    return pools, groups


def collect_vs_bundle(client, vs: dict, tenant: str, gaps: List[str]) -> dict:
    def r(ref, what):
        if not ref:
            return None
        try:
            return client.get_ref(ref, tenant)
        except AviError as e:
            gaps.append(f"{vs.get('name')}: could not resolve {what} ({e})")
            return None

    b: Dict[str, Any] = {"vs": vs, "tenant": tenant}
    b["app_profile"] = r(vs.get("application_profile_ref"), "application profile")
    b["ssl_profile"] = r(vs.get("ssl_profile_ref"), "SSL profile")
    b["certs"] = [x for x in (r(c, "certificate") for c in vs.get("ssl_key_and_certificate_refs", []) or []) if x]
    b["waf_policy"] = r(vs.get("waf_policy_ref"), "WAF policy")
    b["waf_crs"] = r((b["waf_policy"] or {}).get("waf_crs_ref"), "WAF CRS") if b["waf_policy"] else None
    b["bot_policy"] = r(vs.get("bot_policy_ref"), "bot policy")
    b["nsp"] = r(vs.get("network_security_policy_ref"), "network security policy")
    b["analytics_profile"] = r(vs.get("analytics_profile_ref"), "analytics profile")
    b["http_policies"] = [x for x in (r(p.get("http_policy_set_ref"), "HTTP policy set")
                                      for p in vs.get("http_policies", []) or []) if x]
    b["vsvip"] = r(vs.get("vsvip_ref"), "VIP")
    pool_refs = [vs.get("pool_ref")]
    group_refs = [vs.get("pool_group_ref")]
    for hp in b["http_policies"]:
        p_, g_ = policy_pool_refs(hp)
        pool_refs += p_
        group_refs += g_
    for ref in dict.fromkeys(x for x in group_refs if x):
        pool_refs += [m.get("pool_ref") for m in (r(ref, "pool group") or {}).get("members", []) or []]
    pools: Dict[str, dict] = {}
    for ref in dict.fromkeys(x for x in pool_refs if x):
        p = r(ref, "pool")
        if p:
            pools.setdefault(p.get("uuid") or ref, p)
    b["pools"] = list(pools.values())
    app_type = (b["app_profile"] or {}).get("type", "")
    b["app_type"] = app_type.replace("APPLICATION_PROFILE_TYPE_", "") or "UNKNOWN"
    b["is_http"] = app_type == "APPLICATION_PROFILE_TYPE_HTTP"
    b["ssl_enabled"] = any(s.get("enable_ssl") for s in vs.get("services", []) or [])
    return b


def build_facts(client, vs: dict, tenant: str, cloud: str, ctx: dict) -> Dict[str, Any]:
    gaps: List[str] = []
    b = collect_vs_bundle(client, vs, tenant, gaps)
    crypto = analyze_ssl_profile(b["ssl_profile"]) if b["ssl_enabled"] else {"present": False}
    certs = [analyze_certificate(c, ctx["cert_warn_days"], ctx["cert_crit_days"]) for c in b["certs"]]
    pqc = analyze_pqc(crypto, certs, ctx["fips_mode"], ctx["version_tuple"]) if b["ssl_enabled"] else {
        "applicable": False}
    traffic = {"available": False}
    if b["ssl_enabled"] and not ctx["no_traffic"]:
        traffic = analyze_traffic(client, vs["uuid"], tenant, ctx["duration"], ctx["kex_fields"], gaps, vs["name"],
                                  ctx.get("kex_state"))
        b["no_logs"] = bool(traffic.get("no_logs"))
    http = analyze_http(b)
    auth = analyze_auth(b, http)
    vip = deep_get(b.get("vsvip") or {}, "vip", default=[{}])
    vip_addr = deep_get(vip[0] if vip else {}, "ip_address", "addr")
    facts = {
        "name": vs.get("name"), "uuid": vs.get("uuid"), "tenant": tenant, "cloud": cloud,
        "enabled": vs.get("enabled", True), "vip": vip_addr,
        "ports": [f"{s.get('port')}{'/ssl' if s.get('enable_ssl') else ''}" for s in vs.get("services", []) or []],
        "app_type": b["app_type"], "is_http": b["is_http"], "ssl_enabled": b["ssl_enabled"],
        "crypto": crypto, "pqc": pqc, "certs": certs, "traffic": traffic,
        "waf": analyze_waf(b, client, ctx, gaps), "http": http, "auth": auth,
        "logging": analyze_logging(b),
        "backend": {"pools": [p.get("name") for p in b["pools"]],
                    "unencrypted_pools": [p.get("name") for p in b["pools"] if not p.get("ssl_profile_ref")],
                    "unverified_pools": [p.get("name") for p in b["pools"]
                                         if p.get("ssl_profile_ref") and not p.get("pki_profile_ref")]},
        "gaps": gaps,
    }
    facts.update(analyze_bot_ddos(b, client, ctx, gaps))
    facts["api"] = analyze_api(b, client, ctx, auth, gaps)
    return facts


# --------------------------------------------------------------------------
# Compliance engine
# --------------------------------------------------------------------------


@dataclass
class Check:
    cid: str
    title: str
    category: str
    severity: str
    frameworks: Dict[str, str]
    remediation: str
    fn: Callable[[dict, dict], Optional[Tuple]]


@dataclass
class Finding:
    check_id: str
    title: str
    category: str
    severity: str
    status: str
    vs: str
    tenant: str
    evidence: str
    remediation: str
    frameworks: Dict[str, str] = field(default_factory=dict)
    # Risk governance attributes. severity above is the technical severity and never changes.
    residual_risk: str = ""
    control_effectiveness: str = "Not implemented"
    framework_results: Dict[str, str] = field(default_factory=dict)
    decision: Optional[Dict[str, Any]] = None  # the customer's residual risk decision, as written in the policy


CHECKS: List[Check] = []


def check(cid, title, category, severity, frameworks, remediation):
    def deco(fn):
        CHECKS.append(Check(cid, title, category, severity, frameworks, remediation, fn))
        return fn
    return deco


TLS_FW = {"PCI": "4.2.1", "HIPAA": "164.312(e)(1)", "GDPR": "Art. 32(1)(a)", "FIPS3": "SP 800-52r2 3.1",
          "FIPS2": "SP 800-52r2 3.1", "N53": "SC-8, SC-13", "ZT": "Tenet 2 (secure all comms)", "CNSA1": "TLS 1.2+",
          "CNSA2": "TLS 1.3"}


@check("CRY-01", "Outdated TLS or SSL versions enabled", "crypto", "Critical", TLS_FW,
       "Templates > Security > SSL/TLS Profile: disable SSLv3, TLS 1.0 and TLS 1.1 "
       "(API: sslprofile.accepted_versions = [SSL_VERSION_TLS1_2, SSL_VERSION_TLS1_3]).")
def _c_deprecated_tls(f, ctx):
    c = f["crypto"]
    if not c.get("present"):
        return None
    dep = c["deprecated_versions"]
    sev = "Critical" if any(v in ("SSLv3", "TLSv1.0") for v in dep) else "High"
    return (not dep, f"Enabled: {', '.join(c['tls_versions'])} (profile {c['name']})", sev)


@check("CRY-02", "TLS 1.3 not enabled", "crypto", "Medium",
       {"FIPS3": "SP 800-52r2 3.1 (TLS 1.3 support)", "FIPS2": "SP 800-52r2 3.1", "CNSA2": "TLS 1.3 required",
        "N53": "SC-13", "ZT": "Tenet 2"},
       "Enable SSL_VERSION_TLS1_3 in the SSL/TLS profile. TLS 1.3 is a prerequisite for ML-KEM key exchange.")
def _c_tls13(f, ctx):
    c = f["crypto"]
    if not c.get("present"):
        return None
    return (c["tls13"], f"TLS 1.3 {'enabled' if c['tls13'] else 'not enabled'} on {c['name']}")


@check("CRY-03", "Insecure cipher suites enabled", "crypto", "Critical", TLS_FW,
       "Remove NULL, EXPORT, RC4, DES, anonymous and MD5 ciphers from accepted_ciphers. Prefer an explicit "
       "AEAD-only list (ECDHE-ECDSA/RSA-AES-GCM).")
def _c_insecure_cipher(f, ctx):
    c = f["crypto"]
    if not c.get("present"):
        return None
    bad = c["insecure"] + [f"alias:{a}" for a in c["risky_aliases"]]
    return (not bad, "Insecure: " + (", ".join(bad) if bad else "none"))


@check("CRY-04", "Weak or legacy cipher suites enabled (3DES, CBC, no forward secrecy)", "crypto", "High", TLS_FW,
       "Remove 3DES and static-RSA key exchange ciphers; remove CBC-mode suites where clients allow. Keep ECDHE + "
       "AES-GCM for TLS 1.2.")
def _c_weak_cipher(f, ctx):
    c = f["crypto"]
    if not c.get("present"):
        return None
    weak, legacy = c["weak"], c["legacy"]
    sev = "High" if weak else "Medium"
    return (not weak and not legacy,
            f"Weak: {', '.join(weak) or 'none'}; legacy CBC: {', '.join(legacy) or 'none'}", sev)


@check("CRY-05", "Non-FIPS-approved cipher suites enabled", "crypto", "Medium",
       {"FIPS3": "Approved algorithms (SP 800-140C, SP 800-131A)", "FIPS2": "Annex A approved algorithms",
        "N53": "SC-13", "PCI": "4.2.1 (strong cryptography)", "HIPAA": "164.312(e)(2)(ii)"},
       "Restrict ciphers to AES-GCM/AES-CBC with ECDHE/DHE (TLS 1.2) and TLS_AES_128/256_GCM (TLS 1.3); remove "
       "ChaCha20-Poly1305 and RSA key transport when FIPS alignment is required.")
def _c_fips_cipher(f, ctx):
    c = f["crypto"]
    if not c.get("present"):
        return None
    sev = "High" if ctx["require_fips"] else "Medium"
    return (not c["non_fips"], "Non-approved: " + (", ".join(c["non_fips"]) or "none"), sev)


@check("CRY-06", "No CNSA 1.0 suite (AES-256-GCM/SHA-384 with P-384 or RSA-3072)", "crypto", "Low",
       {"CNSA1": "AES-256, SHA-384, ECDH/ECDSA P-384, RSA 3072"},
       "Offer ECDHE-ECDSA-AES256-GCM-SHA384 / TLS_AES_256_GCM_SHA384 with P-384 curve and a P-384 or RSA-3072 "
       "certificate.")
def _c_cnsa1(f, ctx):
    c = f["crypto"]
    if not c.get("present"):
        return None
    key_ok = any(x.get("cnsa1_key") for x in f["certs"])
    ok = bool(c["cnsa1_suites"]) and key_ok
    return (ok, f"CNSA1 suites: {', '.join(c['cnsa1_suites']) or 'none'}; P-384/RSA-3072 cert: {key_ok}")


@check("CRY-07", "TLS 1.3 0-RTT early data enabled", "crypto", "Low",
       {"N53": "SC-23 (session authenticity)", "PCI": "6.2.4"},
       "Disable enable_early_data in the SSL profile unless every 0-RTT request path is idempotent.")
def _c_early(f, ctx):
    c = f["crypto"]
    if not c.get("present") or not c["tls13"]:
        return None
    return (not c["early_data"], f"0-RTT early data {'enabled' if c['early_data'] else 'disabled'}")


@check("CRY-08", "Clients still connect with TLS 1.1 or older", "crypto", "High", TLS_FW,
       "Identify clients from logs (filter ssl_version) and migrate them before disabling legacy TLS.")
def _c_obs_tls(f, ctx):
    t = f["traffic"]
    if not t.get("available"):
        return None
    p = t.get("pct_deprecated") or 0
    return (p == 0, f"{p}% of {t['total_handshakes']:,} logged requests in the window used TLS 1.1 or older")


PQC_FW = {"CNSA2": "ML-KEM-1024 key establishment", "N53": "SC-13, SC-12", "ZT": "Tenet 2",
          "PCI": "12.3.3 (cipher suite inventory and review)"}


# What clients could do with ML-DSA certificates when this list was last checked. Update both together.
CLIENT_SUPPORT_DATE = "December 2026"
CLIENT_SUPPORT = [
    ("macOS, Safari", "No", "Keychain cannot install an ML-DSA root, so Safari cannot trust the certificate."),
    ("iOS, iPadOS", "Unconfirmed", "An ML-DSA root can be installed. Use in TLS is not confirmed; test it."),
    ("Windows 11 24H2 and later", "Opt-in", "Works in TLS 1.3 through Schannel with the July 2026 updates. The root has to "
                                            "be deployed by your organization."),
    ("Windows Server 2025", "Unconfirmed", "Microsoft sources disagree on support. Test before relying on it."),
    ("Android", "No", "An ML-DSA root cannot be installed."),
    ("Firefox", "Private PKI", "Supported for organizations that run their own PKI, since November 2026."),
    ("Chrome, Edge", "No", "Chrome does not plan ML-DSA X.509 roots. It is moving to Merkle Tree Certificates in 2027."),
    ("Public certificate authorities", "No", "None issue ML-DSA certificates for websites. Let's Encrypt targets Merkle "
                                             "Tree Certificates for early February 2027."),
]
CLIENT_ADVICE = (f"Client support as of {CLIENT_SUPPORT_DATE}: macOS and Safari cannot trust ML-DSA certificates, Windows 11 "
                 f"needs current updates and your own root, and public CAs do not issue them. Until your clients support "
                 f"ML-DSA, keep an ECDSA or RSA certificate attached and protect traffic with hybrid key exchange "
                 f"(X25519MLKEM768). Hybrid key exchange protects confidentiality; it does not replace the certificate.")


@check("PQC-01", "No post-quantum (ML-KEM) key exchange configured", "pqc", "High", PQC_FW,
       "Set EC Named Curve on the SSL/TLS profile to a hybrid list, e.g. "
       "'X25519MLKEM768:SecP384r1MLKEM1024:x25519:P-384' (HSM deployments: x25519_mlkem768 style). Requires TLS 1.3 "
       "and Avi 31.2.1+; not supported with FIPS mode or Intel QAT. A wrong string faults the VS: test on a cloned "
       "profile first.")
def _c_pqc_kem(f, ctx):
    p = f["pqc"]
    if not p.get("applicable"):
        return None
    ok = bool(p["pqc_groups"]) and f["crypto"]["tls13"] and not p["fips_conflict"]
    sev = "Medium" if (not p["pqc_groups"] and p["ec_named_curve"].lower().strip() in ("auto", "")) else "High"
    ev = f"EC Named Curve: {p['ec_named_curve']}; PQC readiness: {p['level']}"
    if p["fips_conflict"]:
        ev += "; FIPS mode prevents PQC negotiation"
    return (ok, ev, sev)


@check("PQC-02", "ML-KEM key exchange below CNSA 2.0 level (no ML-KEM-1024)", "pqc", "Medium",
       {"CNSA2": "ML-KEM-1024 (FIPS 203 Category 5)"},
       "Add 'mlkem1024' or 'SecP384r1MLKEM1024' to the EC Named Curve list for National Security System workloads.")
def _c_pqc_1024(f, ctx):
    p = f["pqc"]
    if not p.get("applicable") or not p["pqc_groups"]:
        return None
    return (p["max_mlkem"] >= 1024, f"Highest ML-KEM parameter set: ML-KEM-{p['max_mlkem']}")


@check("PQC-03", "No usable ML-DSA-87 (CNSA 2.0) certificate", "pqc", "Low",
       {"CNSA2": "ML-DSA-87 signatures"},
       "Create an MLDSA certificate (Templates > SSL/TLS Certificate, Algorithm MLDSA, Key Size MLDSA87), attach it "
       "alongside the ECDSA/RSA certificate, and list MLDSA87 before the classical algorithm in the profile Signature "
       "Algorithm (for example MLDSA87:ECDSA+SHA384). " + CLIENT_ADVICE)
def _c_mldsa(f, ctx):
    p = f["pqc"]
    if not p.get("applicable"):
        return None
    lv, ok = p["cert_mldsa_levels"], p["mldsa_usable_levels"]
    ev = f"ML-DSA certificates: {', '.join('ML-DSA-' + x for x in lv) or 'none'}"
    if lv and "87" not in lv:
        ev += "; CNSA 2.0 requires ML-DSA-87"
    if set(lv) - set(ok):
        ev += f"; not allowed by the profile Signature Algorithm ({p['signature_algorithm']})"
    return ("87" in ok, ev, "Low")


@check("PQC-04", "Fewer than half of requests use post-quantum key exchange", "pqc", "Info",
       {"CNSA2": "Transition monitoring"},
       "Use logs (filter by key exchange / cipher) to find clients without ML-KEM support and plan upgrades.")
def _c_pqc_obs(f, ctx):
    t = f["traffic"]
    if not t.get("available") or t.get("pct_pqc_kex") is None:
        return None
    v = t["pct_pqc_kex"]
    return (v >= 50, f"{v}% of logged requests came over connections protected by ML-KEM (log field {t['kex_field']})")


CERT_FW = {"PCI": "4.2.1 (valid certificates), 4.2.1.1", "HIPAA": "164.312(e)(1)", "N53": "SC-17, SC-12",
           "ZT": "Tenet 6 (strict authentication)", "GDPR": "Art. 32(1)(a)"}


@check("CRT-01", "Certificate expired or nearing expiration", "certificate", "High", CERT_FW,
       "Renew and replace the certificate; enable automated renewal (ACME / Let's Encrypt or CA integration) "
       "under Templates > SSL/TLS Certificate.")
def _c_cert_exp(f, ctx):
    if not f["certs"]:
        return None
    bad = [c for c in f["certs"] if c["expiry_status"] in ("expired", "critical", "warning")]
    if not bad:
        return (True, "All certificates valid beyond warning window")
    worst = min(c["days_to_expiry"] for c in bad)
    sev = "Critical" if worst < 0 else "High" if worst <= ctx["cert_crit_days"] else "Medium"
    return (False, "; ".join(f"{c['name']}: {c['days_to_expiry']} days ({c['not_after']})" for c in bad), sev)


@check("CRT-02", "Weak certificate key", "certificate", "Critical",
       {**CERT_FW, "FIPS3": "SP 800-131A (RSA >= 2048, ECC >= P-256)", "FIPS2": "SP 800-131A"},
       "Reissue with RSA 3072+ or ECDSA P-384 (CNSA 1.0) or ML-DSA-87 (CNSA 2.0).")
def _c_cert_key(f, ctx):
    if not f["certs"]:
        return None
    bad = [c for c in f["certs"] if c["key_strength"] == "weak"]
    return (not bad, "; ".join(f"{c['name']}: {c['algorithm']} {c['key_size']}" for c in f["certs"]))


@check("CRT-03", "Weak certificate signature hash (SHA-1/MD5)", "certificate", "High",
       {**CERT_FW, "FIPS3": "SP 800-131A (SHA-1 signatures disallowed)"},
       "Reissue the certificate with SHA-256 or stronger (SHA-384 for CNSA 1.0).")
def _c_cert_sig(f, ctx):
    if not f["certs"]:
        return None
    bad = [c for c in f["certs"] if c["weak_signature"]]
    return (not bad, "; ".join(f"{c['name']}: {c['signature_algorithm']}" for c in f["certs"]))


@check("CRT-04", "Self-signed certificate on virtual service", "certificate", "Medium", CERT_FW,
       "Replace with a certificate issued by a trusted internal or public CA.")
def _c_cert_self(f, ctx):
    if not f["certs"]:
        return None
    bad = [c["name"] for c in f["certs"] if c["self_signed"]]
    return (not bad, f"Self-signed: {', '.join(bad) or 'none'}")


@check("CRT-05", "Certificate key below CNSA 1.0 strength (RSA < 3072 / EC < P-384)", "certificate", "Low",
       {"CNSA1": "RSA 3072+ or ECDSA P-384"},
       "Reissue with ECDSA P-384 or RSA 3072+.")
def _c_cert_cnsa1(f, ctx):
    classical = [c for c in f["certs"] if c["algorithm"] in ("RSA", "EC")]
    if not classical:
        return None
    bad = [c["name"] for c in classical if not c["cnsa1_key"]]
    return (not bad, f"Below CNSA 1.0: {', '.join(bad) or 'none'}")


WAF_FW = {"PCI": "6.4.2 (automated attack detection for public web apps)", "HIPAA": "164.308(a)(1)(ii)(B)",
          "N53": "SI-10, SC-7, SI-4", "ZT": "Tenet 5 (monitor asset integrity)", "GDPR": "Art. 32(1)(b)"}


@check("WAF-01", "No WAF policy on HTTP virtual service", "waf_presence", "Critical", WAF_FW,
       "Attach a WAF policy with the current CRS. On Avi 31.2.1 and later, start with WAF evaluation (edit the virtual "
       "service and select Try out WAF): it inspects a sample of the traffic, never blocks a request and produces a report of "
       "the attacks it saw. On earlier releases, start in detection mode. Then tune and move to enforcement.")
def _c_waf_present(f, ctx):
    w = f["waf"]
    if not w.get("applicable"):
        return None
    return (w["present"], f"WAF policy: {w.get('policy') or 'none'}")


@check("WAF-02", "WAF logs attacks but does not block them", "waf_presence", "High", WAF_FW,
       "Review the matched rules listed in the WAF section with the application owner. Add an exception for each rule that "
       "matches legitimate requests, run a full business cycle without new false positives, then set the policy to "
       "enforcement (wafpolicy.mode = WAF_MODE_ENFORCEMENT). To go step by step, turn on mode delegation and leave only the "
       "untuned rules in detection. A policy in evaluation mode moves to detection first, with adaptive sampling turned off.")
def _c_waf_mode(f, ctx):
    w = f["waf"]
    if not w.get("present"):
        return None
    if w["enforcement"]:
        return (True, "Mode: enforcement")
    ev = "Mode: evaluation (a sample of the traffic is inspected)" if w["mode"] == "EVALUATION" else "Mode: detection"
    n = (w.get("waf_events") or {}).get("FLAGGED")
    if n:
        ev += f"; {n:,} suspicious requests were logged and let through"
        top = [f"{x['attack']} ({x['rule_id']})" for x in w["rule_hits"][:3]]
        ev += f"; most matched: {', '.join(top)}" if top else ""
    return (False, ev)


@check("WAF-03", "Critical CRS rule groups disabled or low coverage", "waf", "High", WAF_FW,
       "Re-enable disabled attack groups (SQLi 942, XSS 941, RCE 932, LFI/RFI 930/931); tune with rule-level "
       "exceptions instead of disabling groups.")
def _c_waf_cov(f, ctx):
    w = f["waf"]
    if not w.get("present") or w.get("coverage_pct") is None:
        return None
    crit = w["critical_groups_disabled"]
    ok = not crit and w["coverage_pct"] >= 90
    sev = "High" if crit else "Medium"
    return (ok, f"Coverage {w['coverage_pct']}% ({w['rules_disabled']} of {w['crs_total_rules']} rules disabled); "
                f"critical groups disabled: {', '.join(crit) or 'none'}", sev)


@check("WAF-04", "WAF rule set (CRS) older than 12 months", "waf", "Medium", WAF_FW,
       "Update to the latest CRS (Templates > WAF > CRS), or turn on Enable CRS auto-update in the WAF policy "
       "(wafpolicy.auto_update_crs), which needs Cloud Services.")
def _c_waf_crs(f, ctx):
    w = f["waf"]
    if not w.get("present") or w.get("crs_age_days") is None:
        return None
    return (w["crs_age_days"] <= 365, f"{w['crs_version']} (~{w['crs_age_days']} days old)")


@check("WAF-05", "WAF paranoia level is Low", "waf", "Low", {"N53": "SI-10", "PCI": "6.4.2"},
       "Raise paranoia_level to MEDIUM or HIGH for sensitive applications and tune exceptions.")
def _c_waf_para(f, ctx):
    w = f["waf"]
    if not w.get("present") or w["mode"] == "EVALUATION":  # evaluation mode only allows Low
        return None
    return (w["paranoia"] != "LOW", f"Paranoia: {w['paranoia']}")


@check("WAF-06", "No positive security model or application learning", "waf", "Low",
       {"N53": "SI-10, CM-7", "ZT": "Tenet 4 (dynamic policy)"},
       "Enable Application Learning and the Positive Security Model (PSM) groups for known-good request profiles.")
def _c_waf_psm(f, ctx):
    w = f["waf"]
    if not w.get("present") or w["mode"] == "EVALUATION":  # evaluation mode does not support a positive security model
        return None
    return (w["positive_security_model"] or w["learning"],
            f"PSM: {w['positive_security_model']}; learning: {w['learning']}")


@check("BOT-01", "No bot management policy", "bot_ddos", "Medium",
       {"PCI": "6.4.2", "N53": "SI-4, SC-5", "ZT": "Tenet 7 (collect posture data)"},
       "Attach a Bot Detection policy with IP reputation, IP location and user-agent detectors enabled.")
def _c_bot(f, ctx):
    if not f["is_http"]:
        return None
    b = f["bot"]
    ok = b["present"] and b.get("detectors_enabled", 0) >= 2
    return (ok, f"Bot policy: {b.get('policy') or 'none'}; detectors enabled: {b.get('detectors_enabled', 0)}/3")


@check("DOS-01", "No rate limiting or DoS controls", "bot_ddos", "Medium",
       {"N53": "SC-5 (denial-of-service protection)", "PCI": "6.4.2", "HIPAA": "164.308(a)(7) (availability)"},
       "Configure rate limits in the application profile DoS/RL settings or an HTTP security policy rate-limit rule, "
       "or a rate-limit rule in a network security policy. Allow and deny rules alone do not count.")
def _c_dos(f, ctx):
    if not (f["is_http"] or f["ssl_enabled"]):
        return None
    d = f["ddos"]
    return (d["protected"], f"Rate limiters: {', '.join(d['rate_limiters']) or 'none'}; NSP: "
                            f"{d['network_security_policy'] or 'none'}")


HTTP_FW = {"PCI": "4.2.1", "HIPAA": "164.312(e)(1)", "GDPR": "Art. 32(1)(a)", "N53": "SC-8", "ZT": "Tenet 2"}


@check("TRN-01", "Plaintext HTTP listener without HTTPS redirect", "transport", "High", HTTP_FW,
       "Enable 'HTTP to HTTPS redirect' in the HTTP application profile (http_to_https) or add a redirect rule, or "
       "remove the non-SSL service port.")
def _c_redirect(f, ctx):
    h = f["http"]
    if not h.get("applicable"):
        return None
    ok = not h["plain_http_ports"] or h["https_redirect"]
    return (ok, f"Plaintext HTTP ports: {h['plain_http_ports'] or 'none'}; redirect: {h['https_redirect']}")


HSTS_MIN_DAYS = 365


@check("TRN-02", "HSTS not enabled or shorter than 365 days", "transport", "Medium", HTTP_FW,
       "Enable HSTS in the HTTP application profile (hsts_enabled, max-age >= 365 days, include subdomains).")
def _c_hsts(f, ctx):
    h = f["http"]
    if not h.get("applicable") or not f["ssl_enabled"]:
        return None
    if not h["hsts"]:
        return (False, "HSTS: off")
    days = h.get("hsts_max_age_days") or HSTS_MIN_DAYS  # Avi's default is 365 days
    return (days >= HSTS_MIN_DAYS, f"HSTS: on, max-age {days} days", "Low")


@check("TRN-03", "Secure/HttpOnly cookie flags not enforced", "transport", "Low",
       {"PCI": "6.2.4", "N53": "SC-23", "GDPR": "Art. 32"},
       "Enable secure_cookie_enabled and httponly_enabled in the HTTP application profile.")
def _c_cookie(f, ctx):
    h = f["http"]
    if not h.get("applicable"):
        return None
    return (h["secure_cookie"] and h["httponly"], f"Secure: {h['secure_cookie']}; HttpOnly: {h['httponly']}")


LOG_FW = {"PCI": "10.2.1, 10.5.1 (12-month retention)", "HIPAA": "164.312(b) audit controls",
          "GDPR": "Art. 30 / Art. 32(1)(d)", "N53": "AU-2, AU-11, AU-12", "ZT": "Tenet 7"}


@check("LOG-01", "Only errors are logged (non-significant logs are off)", "logging", "Medium", LOG_FW,
       "Turn on Non-significant logs on the Analytics tab of regulated virtual services (API: "
       "analytics_policy.full_client_logs.enabled). Set its duration to 0 to keep it on and its throttle to 0 to log "
       "every request. Full logging uses more Service Engine and Controller storage, so plan retention first.")
def _c_fulllog(f, ctx):
    if not (f["is_http"] or f["ssl_enabled"]):
        return None
    lg = f["logging"]
    return (lg["full_client_logs"], "Non-significant logs: " + (f"on, {_log_limit_text(lg)}" if lg["full_client_logs"]
                                                                else "off"))


@check("LOG-02", "No external log streaming (retention cannot be verified)", "logging", "Medium", LOG_FW,
       "Configure client log streaming to a SIEM in the analytics profile (client_log_streaming_config) and retain "
       "logs for at least 12 months (3 months immediately available) for PCI-DSS.")
def _c_stream(f, ctx):
    if not (f["is_http"] or f["ssl_enabled"]):
        return None
    lg = f["logging"]
    return (lg["external_log_streaming"], f"Streaming target: {lg['streaming_target'] or 'none'}")


@check("GDP-01", "Logs may capture personal data without field masking", "logging", "Medium",
       {"GDPR": "Art. 5(1)(c) data minimisation, Art. 25", "HIPAA": "164.502(b) minimum necessary",
        "PCI": "3.3 / 3.5 (no SAD/PAN in logs)"},
       "Add a sensitive log profile to the analytics profile to mask Authorization/Cookie headers, query "
       "parameters and WAF matched data.")
def _c_mask(f, ctx):
    lg = f["logging"]
    if not f["is_http"] or not (lg["full_client_logs"] or lg["all_headers"]):
        return None
    return (lg["sensitive_field_masking_rules"] > 0,
            f"Masking rules: {lg['sensitive_field_masking_rules']}; all headers logged: {lg['all_headers']}")


API_FW = {"PCI": "6.3.2 (software inventory), 6.4.2", "N53": "CM-8, AC-3, IA-2", "ZT": "Tenet 1, Tenet 6",
          "HIPAA": "164.312(d) entity authentication", "GDPR": "Art. 25, Art. 32"}


@check("API-01", "API endpoints with no authentication signal", "api", "High", API_FW,
       "Enforce authentication (JWT validation, SSO/OAuth, mTLS) at the VS or per path via API Protection policy; "
       "verify each flagged endpoint.")
def _c_api_auth(f, ctx):
    a = f["api"]
    if not a.get("applicable") or not a["endpoints"]:
        return None
    u = a["unauthenticated"]
    sev = "Critical" if a["sensitive_unauth"] else "High"
    return (not u, f"{len(u)} endpoint(s): {', '.join(u[:8])}" + (" ..." if len(u) > 8 else ""), sev)


@check("API-02", "Shadow or Zombie APIs receiving traffic", "api", "High", API_FW,
       "Import the OpenAPI spec into the Avi API Protection policy, document or block Shadow endpoints and retire "
       "Zombie (deprecated) versions.")
def _c_api_soza(f, ctx):
    a = f["api"]
    if not a.get("applicable") or not a["endpoints"]:
        return None
    sh = a["counts"].get("Shadow", 0)
    zo = a["counts"].get("Zombie", 0)
    return (sh == 0 and zo == 0, f"Shadow: {sh}; Zombie: {zo} (source: {a['source']})")


@check("API-03", "Orphaned APIs (documented, no traffic)", "api", "Low", {"N53": "CM-7, CM-8", "PCI": "6.3.2"},
       "Remove orphaned endpoints from the specification and backend, or confirm they are still required.")
def _c_api_orphan(f, ctx):
    a = f["api"]
    if not a.get("applicable") or not a["endpoints"]:
        return None
    o = a["counts"].get("Orphan", 0)
    return (o == 0, f"Orphan: {o}")


@check("API-04", "API traffic without an OpenAPI specification to compare with", "api", "Low",
       {"N53": "CM-8", "PCI": "6.3.2"},
       "Provide the OpenAPI spec (--openapi-spec VS=FILE) or enable Avi WAAP API discovery for full classification.")
def _c_api_spec(f, ctx):
    a = f["api"]
    if not a.get("applicable") or not a["endpoints"]:
        return None
    unk = a["counts"].get("Discovered", 0)
    return (unk == 0, f"{unk} endpoint(s) without spec baseline")


@check("AUT-01", "No authentication at the virtual service", "auth", "Low",
       {"ZT": "Tenet 6 (dynamic, strict authentication)", "N53": "IA-2, AC-3", "HIPAA": "164.312(d)"},
       "Consider SSO/SAML/OAuth, JWT validation or mTLS at the VS for applications not handling their own auth.")
def _c_vsauth(f, ctx):
    if not f["is_http"]:
        return None
    return (f["auth"]["vs_level_auth"], f"Mechanisms: {', '.join(f['auth']['mechanisms']) or 'none'}")


@check("BKD-01", "Backend traffic is not encrypted, or the server is not verified", "backend", "Medium",
       {"HIPAA": "164.312(e)(1) (PHI in transit)", "ZT": "Tenet 2", "N53": "SC-8", "PCI": "4.2.1 (where in scope)"},
       "Attach an SSL profile to the pool (pool.ssl_profile_ref) so traffic is re-encrypted, and a PKI profile "
       "(pool.pki_profile_ref) so the Service Engine checks the server certificate.")
def _c_backend(f, ctx):
    if not f["ssl_enabled"] or not f["backend"]["pools"]:
        return None
    u, v = f["backend"]["unencrypted_pools"], f["backend"]["unverified_pools"]
    ev = f"Unencrypted pools: {', '.join(u) or 'none'}; encrypted without a server certificate check: {', '.join(v) or 'none'}"
    # Encrypting the traffic meets HIPAA; checking who receives it is what is missing.
    return (not u and not v, ev, "Medium" if u else "Low", () if u else ("HIPAA",))


@check("PLT-01", "Controller FIPS mode disabled", "platform", "Low",
       {"FIPS3": "FIPS-validated module operation", "FIPS2": "FIPS-validated module operation", "N53": "SC-13"},
       "Enable FIPS mode only where FIPS operation is mandated. Note: Avi 32.1 does not support PQC KEM/ML-DSA in "
       "FIPS mode, so FIPS and CNSA 2.0 PQC goals currently conflict on the same deployment.")
def _c_fips_mode(f, ctx):
    if not f["ssl_enabled"]:
        return None
    sev = "High" if ctx["require_fips"] else "Low"
    return (ctx["fips_mode"], f"systemconfiguration.fips_mode = {ctx['fips_mode']}", sev)


# DoD ZT RA capability mapping per check (checks not listed do not map to DoD ZT).
DODZT_MAP = {  # check -> DoD ZT activity IDs
    "CRY-01": ("5.4.4",), "CRY-02": ("5.4.4",), "CRY-03": ("5.4.4",), "CRY-04": ("5.4.4",), "CRY-05": ("5.4.4",),
    "CRY-06": ("5.4.4",), "CRY-08": ("5.4.4", "7.1.3"),
    "PQC-01": ("5.4.4",),
    "CRT-01": ("5.4.4",), "CRT-02": ("5.4.4",), "CRT-03": ("5.4.4",), "CRT-04": ("5.4.4", "1.9.1"),
    "CRT-05": ("5.4.4",),
    "WAF-01": ("3.3.2", "3.4.1"), "WAF-02": ("3.3.2", "3.4.1"), "WAF-03": ("3.3.2",), "WAF-04": ("3.3.2",),
    "WAF-05": ("3.3.2",), "WAF-06": ("3.4.1",),
    "BOT-01": ("7.5.1",), "TRN-01": ("5.4.4",), "TRN-02": ("5.4.4",),
    "LOG-01": ("7.1.2",), "LOG-02": ("7.2.1",), "GDP-01": ("4.6.1",),
    "API-01": ("1.2.1", "3.4.1"), "API-02": ("3.1.1",), "API-03": ("3.1.1",), "API-04": ("3.1.1", "3.4.7"),
    "AUT-01": ("1.2.1", "1.8.1"), "BKD-01": ("5.4.4",), "PLT-01": ("5.4.4",),
}


# How a check relates to a framework. Only Mandated and Supporting count in the alignment.
#   Mandated     the framework's text asks for this
#   Supporting   helps meet a requirement that does not name it
#   Recommended  good practice; the framework does not ask for it
# The algorithm suites state exact algorithms, so their mappings are mandated unless listed. The others set outcomes.
LEVEL_DEFAULT = {"CNSA1": "Mandated", "CNSA2": "Mandated", "FIPS3": "Mandated", "FIPS2": "Mandated", "PCI": "Supporting",
                 "HIPAA": "Supporting", "GDPR": "Supporting", "N53": "Supporting", "ZT": "Supporting", "DODZT": "Supporting"}
MAPPING_LEVELS = {
    "PCI": {"Mandated": ("CRY-01", "CRY-03", "CRY-08", "CRT-01", "CRT-02", "CRT-03", "WAF-01", "WAF-02", "TRN-01"),
            "Recommended": ("CRY-05", "CRY-07", "WAF-05", "BOT-01", "DOS-01", "TRN-02", "TRN-03", "API-01", "BKD-01")},
    "HIPAA": {"Recommended": ("WAF-01", "WAF-02", "WAF-03", "WAF-04", "DOS-01", "TRN-02", "API-02", "AUT-01")},
    "GDPR": {"Recommended": ("WAF-03", "WAF-04", "TRN-02", "TRN-03", "LOG-01", "LOG-02", "API-01", "API-02")},
    "N53": {"Recommended": ("PQC-01", "WAF-05", "WAF-06", "BOT-01", "TRN-03", "API-03", "API-04")},
    "ZT": {"Recommended": ("PQC-01", "WAF-06", "BOT-01")},
    "DODZT": {"Recommended": ("PQC-01", "WAF-05", "WAF-06", "BOT-01")},
    "FIPS3": {"Supporting": ("CRY-04",)}, "FIPS2": {"Supporting": ("CRY-04",)},
    "CNSA2": {"Recommended": ("PQC-04",)},
}
LEVEL_NOTE = ("Mandated: the framework's text asks for it. Supporting: it helps meet a requirement that does not name it. "
              "Recommended: good practice the framework does not ask for; listed separately and not counted in the alignment. "
              "The levels are this tool's reading of each framework. Confirm them with your assessor.")


def mapping_level(cid: str, fk: str, severity: Optional[str] = None) -> str:
    if cid == "CRT-01" and severity not in (None, "Critical"):
        return "Recommended"  # the certificate is still valid; renewing it early is good practice
    for level, cids in MAPPING_LEVELS.get(fk, {}).items():
        if cid in cids:
            return level
    return LEVEL_DEFAULT[fk]


# Broadcom documentation for each check, per major Avi version: 32.x links to the 32.1 documentation, 31.x to 31.2, 30.x to 30.2
# and 22.x to 22.1. Where a release has no page on a topic, the link opens the closest section or guide of that same release.
# For a new release, add a block here and its key to DOC_RELEASES.
DOCS_BASE = "https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/avi-load-balancer/avi-load-balancer/"
DOC_RELEASES = {32: "32-1", 31: "31-2", 30: "30-2", 22: "22-1"}
_P = "vmware-avi-load-balancer-"
_LB, _SEC = _P + "configuration-guide/load-balancing-overview/", _P + "configuration-guide/security/"
_CERT, _MON = _P + "administration-guide/access-settings/certificates/", "monitoring-and-operability-guide/application-monitoring/"
_WAF, _APPSEC = _P + "waf-guide/architecture/", "application-security-guide/web-application-firewall/architecture/"
_CONFIG_GUIDE = ("Configuration Guide", _P + "configuration-guide")
# The same page in every release
_DOC_ALL = {
    "tls": ("Overview of SSL/TLS Termination", _LB + "overview-of-ssl-tls-termination"),
    "http": ("Application Profile", _LB + "application-profile"),
    "analytics": ("Analytics Profile", _LB + "analytics-profile"),
    "rate": ("DDoS Attack Mitigation", _P + "configuration-guide/ddos-attack-mitigation"),
    "enable": ("Enabling WAF on Virtual Server", _WAF + "enabling-waf-on-virtual-server"),
    "wafmode": ("WAF Mode", _WAF + "waf-policy/waf-mode"),
    "wafpolicy": ("Configuring WAF Policy", _WAF + "waf-policy/configuring-waf-policy"),
    "crs": ("Updating CRS Rules", _WAF + "configuration/signatures-crs-rules"),
    "psm": ("Positive Security and Learning", _WAF + "positive-security-and-learning"),
}
# From 30.2 on
_DOC_30 = {
    **_DOC_ALL,
    "cert": ("SSL Certificates", _CERT + "ssl-certificates"),
    "renew": ("Automatic Certificate Renewal", _CERT + "certificate-management-integration-for-csr-automation/"
                                                       "automatic-certificate-renewal"),
    "pki": ("PKI Profile", _SEC + "client-ssl-certificate-validation/pki-profile"),
    "logs": ("Virtual Service Application Logs", _MON + "vs-application-logs"),
    "stream": ("Streaming Client Logs to an External Server", _MON + "streaming-avi-vantage-client-logs-to-an-external-server"),
    "jwt": ("Client Authentication", _P + "configuration-guide/client-authentication"),
}
_PQC = ("Post Quantum Cryptography", _SEC + "ssl-tls-profile/ssl-profile-templates/post-quantum-cryptography")
_EVAL = ("WAF Evaluation", _LB + "virtual-services/virtual-service-policies/waf-evaluation")
_BOT = ("Bot Management", _P + "waf-guide/bot-management")
DOC_PAGES = {
    "32-1": {**_DOC_30, "pqc": _PQC, "eval": _EVAL, "bot": _BOT,
             "wafmode": ("WAF Mode", _APPSEC + "waf-policy/waf-mode"),
             "wafpolicy": ("Configuring WAF Policy", _APPSEC + "waf-policy/configuring-waf-policy"),
             "psm": ("Positive Security and Learning", _APPSEC + "positive-security-and-learning"),
             "enable": ("Enabling WAF on Virtual Server", _APPSEC + "enabling-waf-on-virtual-server"),
             "rate": ("Rate Limiters", _P + "configuration-guide/ddos-attack-mitigation/rate-limiters/static-rate-limiter"),
             "jwt": ("JWT Validation", _P + "configuration-guide/client-authentication/json-web-tokens-jwt-validation"),
             "appsec": ("Application Security Guide", "application-security-guide/security-overview-and-access")},
    "31-2": {**_DOC_30, "pqc": _PQC, "eval": _EVAL, "bot": _BOT, "appsec": _CONFIG_GUIDE,
             "crs": ("Configuring CRS Rules for WAF Signatures", _WAF + "configuration")},
    "30-2": {**_DOC_30, "pqc": ("Security", _P + "configuration-guide/security"), "eval": _DOC_ALL["enable"],
             "bot": ("WAF Guide", _P + "waf-guide"), "appsec": _CONFIG_GUIDE},
    "22-1": {**_DOC_ALL, "pqc": ("Security", _P + "configuration-guide/security"), "eval": _DOC_ALL["enable"],
             "bot": ("WAF Guide", _P + "waf-guide"), "appsec": _CONFIG_GUIDE, "jwt": _CONFIG_GUIDE,
             "pki": ("Security", _P + "configuration-guide/security"),
             "cert": ("Administration Guide", _P + "administration-guide"),
             "renew": ("Administration Guide", _P + "administration-guide"),
             "logs": ("Monitoring and Operability Guide", "monitoring-and-operability-guide"),
             "stream": ("Streaming Client Logs to an External Server",
                        _MON + "streaming-avi-vantage-client-logs-to-an-external-server")},
}
CHECK_DOCS = {
    "CRY-01": "tls", "CRY-02": "tls", "CRY-03": "tls", "CRY-04": "tls", "CRY-05": "tls", "CRY-06": "tls", "CRY-07": "tls",
    "CRY-08": "logs", "PQC-01": "pqc", "PQC-02": "pqc", "PQC-03": "pqc", "PQC-04": "pqc", "CRT-01": "renew", "CRT-02": "cert",
    "CRT-03": "cert", "CRT-04": "cert", "CRT-05": "cert", "WAF-01": "eval", "WAF-02": "wafmode", "WAF-03": "wafpolicy",
    "WAF-04": "crs", "WAF-05": "wafpolicy", "WAF-06": "psm", "BOT-01": "bot", "DOS-01": "rate", "TRN-01": "http",
    "TRN-02": "http", "TRN-03": "http", "LOG-01": "logs", "LOG-02": "stream", "GDP-01": "analytics", "API-01": "jwt",
    "API-02": "appsec", "API-03": "appsec", "API-04": "appsec", "AUT-01": "jwt", "BKD-01": "pki", "PLT-01": "pqc",
}


def doc_release(version: Optional[str]) -> str:
    """Documentation release for a Controller version: the same major version, or the newest one the tool knows."""
    major = parse_version(version)[0]
    if major in DOC_RELEASES:
        return DOC_RELEASES[major]
    older = [m for m in DOC_RELEASES if m < major]
    return DOC_RELEASES[max(older)] if older and major < max(DOC_RELEASES) else DOC_RELEASES[max(DOC_RELEASES)]


def doc_link(cid: str, version: Optional[str]) -> Optional[Dict[str, str]]:
    """Title and address of the documentation for a check, for the Controller's version. Platform Security rules cite their
    guide instead."""
    if cid not in CHECK_DOCS:
        return None
    rel, topic = doc_release(version), CHECK_DOCS[cid]
    if topic == "eval" and (0,) < parse_version(version) < EVALUATION_MIN_VERSION:
        topic = "enable"  # no evaluation mode in this version
    title, page = DOC_PAGES[rel][topic]
    return {"title": f"{title} ({rel.replace('-', '.')})", "url": f"{DOCS_BASE}{rel}/{page}.html"}


# Why a check has its default severity. Critical: exploitable now or no protection at all. High: a known weakness on an exposed
# service. Medium: a missing layer, or a weakness that needs other conditions. Low: hardening.
CHECK_WHY = {
    "CRY-01": "SSLv3 and TLS 1.0 have published attacks and are banned by payment and government rules. TLS 1.1 alone is High.",
    "CRY-02": "TLS 1.2 is still secure, but post-quantum key exchange needs TLS 1.3.",
    "CRY-03": "These ciphers offer little or no protection, so traffic can be read or changed.",
    "CRY-04": "Without forward secrecy, one stolen server key exposes recorded traffic. Only CBC left is Medium.",
    "CRY-05": "ChaCha20 is strong; it matters only where FIPS is required. High with --require-fips.",
    "CRY-06": "Applies to national security systems. It does not mean the current ciphers are weak.",
    "CRY-07": "Early data can be replayed, which matters only for requests that change something.",
    "CRY-08": "Clients depend on a weak protocol now, so it cannot simply be turned off.",
    "PQC-01": "Traffic recorded today could be decrypted later. Medium when the setting is auto, because the groups are not known.",
    "PQC-02": "ML-KEM-768 protects traffic; only CNSA 2.0 asks for ML-KEM-1024.",
    "PQC-03": "Most clients cannot use ML-DSA certificates yet, so this is planning work.",
    "PQC-04": "Depends on client upgrades, not on the load balancer.",
    "CRT-01": "Expired is Critical because clients are refused or warned. High inside the critical window, Medium inside the warning window.",
    "CRT-02": "Keys this short can be broken, which allows impersonation of the service.",
    "CRT-03": "SHA-1 and MD5 signatures can be forged.",
    "CRT-04": "Clients cannot verify the service, but an attacker still has to intercept traffic.",
    "CRT-05": "Applies to national security systems. RSA 2048 is still accepted elsewhere.",
    "WAF-01": "Nothing inspects requests for attacks, so every application flaw is reachable.",
    "WAF-02": "Attacks are seen but still reach the application. Less severe than no WAF, because they are at least visible.",
    "WAF-03": "A disabled critical group leaves a whole attack class uninspected. Low coverage alone is Medium.",
    "WAF-04": "Older rules still work but miss newer techniques.",
    "WAF-05": "Low is Avi's default and a sound starting point. Raising it adds depth and more tuning.",
    "WAF-06": "An added layer on top of signatures.",
    "BOT-01": "Automated abuse needs other weaknesses to do lasting damage.",
    "DOS-01": "Affects availability, and other layers often limit traffic too.",
    "TRN-01": "Credentials and data can cross the network unencrypted.",
    "TRN-02": "Needs an attacker on the network at the client's first visit. A short max-age is Low.",
    "TRN-03": "Matters only together with another flaw, such as cross-site scripting.",
    "LOG-01": "Does not expose data, but limits any investigation.",
    "LOG-02": "Local logs are overwritten, so evidence can be lost before anyone looks.",
    "GDP-01": "Logs can become a second copy of personal data.",
    "API-01": "Anyone may be able to call these endpoints. Critical when the path suggests sensitive data.",
    "API-02": "Endpoints nobody tracks are rarely patched or monitored.",
    "API-03": "Unused, so little exposure; mostly housekeeping.",
    "API-04": "Limits what the report can classify; not a weakness by itself.",
    "AUT-01": "Many applications authenticate users themselves, which this tool cannot see.",
    "BKD-01": "Needs access to the internal network. Encrypted but unverified traffic is Low.",
    "PLT-01": "Matters only where FIPS is required. High with --require-fips.",
}


def _finalize_check_mappings() -> None:
    for c in CHECKS:
        c.frameworks = dict(c.frameworks)  # checks share mapping dicts; give each its own copy
        if "ZT" in c.frameworks:  # expand "Tenet 2 (...)" shorthand to the official tenet text
            nums = sorted({int(n) for n in re.findall(r"Tenet\s*(\d)", c.frameworks["ZT"])})
            if nums:
                c.frameworks["ZT"] = zt_tenets(*nums)
        if c.cid in DODZT_MAP:
            c.frameworks["DODZT"] = dodzt_activities(*DODZT_MAP[c.cid])


_finalize_check_mappings()


# These measure one algorithm suite's own requirement and are not a weakness elsewhere. They run only when a framework that
# lists them is selected, count in that framework's compliance result, and never change the security score.
COMPLIANCE_ONLY = {"CRY-05", "CRY-06", "CRT-05", "PQC-02", "PQC-03", "PQC-04", "PLT-01"}


def checks_to_run(scope: set, frameworks: List[str]) -> List[Check]:
    """Every security check of the report type, whatever frameworks are selected, plus their compliance-only checks."""
    sel = set(frameworks)
    return [c for c in CHECKS if c.category in scope and (c.cid not in COMPLIANCE_ONLY or sel.intersection(c.frameworks))]


def checks_in_scope(scope: set, frameworks: List[str]) -> List[Check]:
    """Checks for the report type that map to at least one selected framework."""
    sel = set(frameworks)
    return [c for c in CHECKS if c.category in scope and sel.intersection(c.frameworks)]


REPORT_TYPE_MENU = [("app", "Application Security"), ("web", "Web Security"),
                    ("full", "Web & Application Security")]


def applicable_frameworks(rtype: str) -> List[str]:
    """Frameworks with at least one check in the given report type."""
    return [k for k in FRAMEWORKS if checks_in_scope(REPORT_SCOPE[rtype], [k])]


def split_report_type(value: Optional[str]) -> Tuple[bool, Optional[str]]:
    """'platform', 'app', 'web', 'full', 'all' or a comma list -> (platform report, web/application report type)"""
    parts = {x.strip().lower() for x in (value or "full").split(",") if x.strip()}
    unknown = parts - {k for k, _ in REPORT_MENU}
    if unknown or not parts:
        raise ValueError(f"unknown report type {', '.join(sorted(unknown)) or '(none)'}; use "
                         + ", ".join(k for k, _ in REPORT_MENU))
    work = parts - {"platform"}
    return bool(parts & {"platform", "all"}), None if not work else work.pop() if work in ({"app"}, {"web"}) else "full"


def platform_module():
    """The Platform Security checks. They live in their own file and load only when they are needed."""
    try:
        import avi_platform_report
    except ImportError as e:
        raise AviError("Platform Security needs avi_platform_report.py in the same folder as this script") from e
    return avi_platform_report


def report_types_for(fw_keys: List[str]) -> List[str]:
    """Report types in which every given framework has at least one check ('full' always qualifies)."""
    return [t for t, _ in REPORT_TYPE_MENU if all(checks_in_scope(REPORT_SCOPE[t], [k]) for k in fw_keys)]


# Failing checks that do not settle a framework on their own: check -> framework -> what the customer has to show.
NEEDS_EVIDENCE = {
    "WAF-02": {"PCI": "6.4.2 allows detection mode when every alert is investigated immediately. Show the alerting and "
                      "investigation process, or switch the WAF to enforcement."},
    "PQC-01": {"PCI": "12.3.3 asks for a cipher inventory and a plan for weakened cryptography, not for ML-KEM itself. Show "
                      "the documented review."},
}


def _open_frameworks(c: Check, res: tuple, sel: set) -> Dict[str, str]:
    """Selected frameworks a failing check leaves unmet. A check can report that some are met anyway."""
    met = res[3] if len(res) > 3 else ()
    return {k: v for k, v in c.frameworks.items() if k in sel and k not in met}


def evaluate(facts_list: List[dict], ctx: dict, scope: set,
             frameworks: Optional[List[str]] = None) -> Tuple[List[Finding], List[Dict[str, Any]]]:
    frameworks = frameworks or list(FRAMEWORKS)
    sel = set(frameworks)
    findings, evals = [], []
    for f in facts_list:
        for c in checks_to_run(scope, frameworks):
            try:
                res = c.fn(f, ctx)
            except Exception as e:  # never let one check kill the report
                LOG.exception("Check %s failed on %s", c.cid, f["name"])
                res = None
                f["gaps"].append(f"Check {c.cid} error: {e}")
            if res is None:
                evals.append({"check_id": c.cid, "vs": f["name"], "vs_uuid": f["uuid"], "status": "N/A"})
                continue
            passed, evidence = res[0], res[1]
            # The result must not depend on the selection: a check passes only if no framework at all is left unmet
            passed = passed or not _open_frameworks(c, res, set(c.frameworks))
            fws = _open_frameworks(c, res, sel)
            sev = res[2] if len(res) > 2 else c.severity
            status = "PASS" if passed else "FAIL"
            evals.append({"check_id": c.cid, "vs": f["name"], "vs_uuid": f["uuid"], "status": status,
                          "severity": sev})
            if not passed:
                evals[-1]["met"] = [k for k in c.frameworks if k in sel and k not in fws]
                ask = evals[-1]["needs_evidence"] = [
                    k for k in fws if k in NEEDS_EVIDENCE.get(c.cid, {})
                    and not (c.cid == "WAF-02" and f["waf"]["mode"] == "EVALUATION")]  # a sample is not continuous detection
                eff = control_effectiveness(c.cid, sev, evidence)
                evals[-1]["control_effectiveness"] = eff
                findings.append(Finding(c.cid, c.title, c.category, sev, status, f["name"], f["tenant"],
                                        evidence, c.remediation, fws, residual_risk=sev, control_effectiveness=eff,
                                        framework_results={
                                            k: "Recommended" if mapping_level(c.cid, k, sev) == "Recommended" else
                                            "Needs evidence" if k in ask else
                                            "Partial" if eff == "Partially implemented" else "Fail" for k in fws}))
    findings.sort(key=lambda x: (SEVERITY_ORDER.index(x.severity), x.check_id, x.vs))
    return findings, evals


def pqc_advisories(facts_list: List[dict]) -> List[Dict[str, Any]]:
    """Client compatibility warnings. They are not compliance failures, so they never affect a score."""
    out = []

    def add(f, title, evidence, action):
        out.append({"area": "pqc", "vs": f["name"], "title": title, "evidence": evidence, "action": action})

    for f in facts_list:
        p = f["pqc"]
        if not p.get("applicable"):
            continue
        sigs, certs = p["mldsa_signature_algs"], p["cert_mldsa_levels"]
        raw = f"Signature Algorithm: {p['signature_algorithm']}"
        attached = ", ".join(c["name"] for c in f["certs"] if c.get("algorithm") in ("EC", "RSA"))
        if sigs and not p["classical_fallback"]:
            why = (f"{attached} is attached but the profile does not allow its signature type" if attached
                   else "no ECDSA or RSA certificate is attached")
            add(f, "Clients without ML-DSA cannot connect", f"{raw}; {why}",
                "Add the classical algorithm that matches the attached certificate, for example "
                "MLDSA87:ECDSA+SHA384, and keep that certificate attached.")
        elif certs and not attached:
            add(f, "Clients without ML-DSA cannot connect", "Only ML-DSA certificates are attached",
                "Attach an ECDSA or RSA certificate next to the ML-DSA certificate.")
        if sigs and not f["crypto"]["tls13"]:
            add(f, "ML-DSA cannot be used without TLS 1.3", raw, "Enable TLS 1.3 on the SSL/TLS profile.")
        if certs and p["signature_algorithm"].strip().lower() == "auto":
            add(f, "ML-DSA certificate may never be used", "Signature Algorithm is 'auto', which Broadcom documents as "
                "ECDSA+SHA256:RSA+SHA256", "List the ML-DSA algorithm explicitly, followed by the classical one.")
        elif certs and set(certs) - set(sigs):
            add(f, "ML-DSA certificate is not allowed by the profile",
                f"{raw}; certificate: {', '.join('ML-DSA-' + x for x in certs)}",
                "Make the Signature Algorithm match the parameter set of the certificate.")
        elif set(sigs) - set(certs):
            add(f, "Profile lists ML-DSA without a matching certificate", raw,
                "Attach a certificate with that parameter set, or remove the algorithm.")
        if certs:
            add(f, "Many clients cannot trust an ML-DSA certificate",
                f"ML-DSA certificate attached: {', '.join('ML-DSA-' + x for x in certs)}", CLIENT_ADVICE)
    return out


def logging_advisories(facts_list: List[dict]) -> List[Dict[str, Any]]:
    """Services that pass LOG-01 but still do not record every request. Reported, never scored."""
    out = []
    for f in facts_list:
        lg = f["logging"]
        if not (f["is_http"] or f["ssl_enabled"]) or not lg["full_client_logs"]:
            continue
        ev = f"Non-significant logs: on, {_log_limit_text(lg)}"
        if lg["log_minutes"]:
            out.append({"area": "logging", "vs": f["name"], "title": "Logging is temporary", "evidence": ev,
                        "action": "Avi goes back to logging only errors when the time is up, and LOG-01 will then fail. "
                                  "Set the duration to 0 to keep non-significant logs on."})
        if lg["log_throttle"]:
            out.append({"area": "logging", "vs": f["name"], "title": "Logging is throttled", "evidence": ev,
                        "action": "Requests above the limit are not logged. Set the throttle to 0 if every request must be "
                                  "recorded. The Service Engine group has its own throttle, which this tool does not read."})
    return out


def waf_advisories(facts_list: List[dict]) -> List[Dict[str, Any]]:
    """Ways around a WAF policy that its mode does not show. Reported, never scored."""
    out = []
    for f in facts_list:
        w = f["waf"]
        if not w.get("present"):
            continue
        if w["detection_only_rules"]:
            r = w["detection_only_rules"]
            out.append({"area": "waf", "vs": f["name"], "title": "Rules only log in an enforcing policy",
                        "evidence": f"{w['policy']}: {len(r)} rule(s) in detection mode: {', '.join(r[:6])}"
                                    + (" ..." if len(r) > 6 else ""),
                        "action": "Requests that match these rules are logged but not blocked. Set them back to enforcement "
                                  "once they are tuned."})
        if w["fails_open"]:
            out.append({"area": "waf", "vs": f["name"], "title": "WAF fails open", "evidence": f"{w['policy']}: failure "
                        "mode is Open, which is Avi's default",
                        "action": "If the WAF cannot process a request, the request passes uninspected. Set the failure mode to "
                                  "Closed where blocking matters more than availability."})
    return out


# Typical effort to fix each check. Low: a profile or policy setting. Medium: needs testing, tuning or a reissued
# certificate. High: changes the application, its clients or the PKI. These are planning estimates.
CHECK_EFFORT = {
    "CRY-01": "Medium", "CRY-02": "Low", "CRY-03": "Medium", "CRY-04": "Medium", "CRY-05": "Low", "CRY-06": "Medium",
    "CRY-07": "Low", "CRY-08": "Medium", "PQC-01": "Medium", "PQC-02": "Low", "PQC-03": "High", "PQC-04": "Medium",
    "CRT-01": "Low", "CRT-02": "Medium", "CRT-03": "Medium", "CRT-04": "Medium", "CRT-05": "Medium",
    "WAF-01": "High", "WAF-02": "Medium", "WAF-03": "Medium", "WAF-04": "Medium", "WAF-05": "Medium",
    "WAF-06": "Medium", "BOT-01": "Medium", "DOS-01": "Medium", "TRN-01": "Low", "TRN-02": "Low", "TRN-03": "Low",
    "LOG-01": "Low", "LOG-02": "Medium", "GDP-01": "Low", "API-01": "High", "API-02": "Medium", "API-03": "Low",
    "API-04": "Medium", "AUT-01": "High", "BKD-01": "Medium", "PLT-01": "High",
}
EFFORT_ORDER = ["High", "Medium", "Low"]
# Blue scale, so effort is never read as a severity: background, text, border
EFFORT_STYLE = {"High": ("#0c3550", "#ffffff", "#0c3550"), "Medium": ("#a9d0e4", "#0c3550", "#a9d0e4"),
                "Low": ("#eef8fb", "#0c3550", "#8fbdd3")}
EFFORT_NOTE = ("Effort is the highest effort among the open checks in a project. Low: a profile or policy setting. Medium: "
               "needs testing, tuning or a reissued certificate. High: changes the application, its clients or the PKI. "
               "These are planning estimates that do not account for the number of services.")


def project_effort(cids: List[str]) -> Dict[str, Any]:
    """Highest effort among the open checks, which checks set it, and the low-effort ones to start with."""
    if not cids:
        return {"effort": None, "drivers": [], "quick": []}
    top = min((CHECK_EFFORT[c] for c in cids), key=EFFORT_ORDER.index)
    return {"effort": top, "drivers": [c for c in cids if CHECK_EFFORT[c] == top],
            "quick": [c for c in cids if CHECK_EFFORT[c] == "Low"]}


def project_rows(projects: List[Dict[str, Any]]) -> List[List[Any]]:
    return [[p["title"], f"{p['passed']}/{p['evaluated']}" if p["evaluated"] else "N/A", len(p["vs_affected"]),
             {"sev": p["severity"]} if p["severity"] else "None",
             {"effort": p["effort"]["effort"]} if p["effort"]["effort"] else "None",
             ", ".join(p["effort"]["drivers"]) or "None", ", ".join(p["effort"]["quick"]) or "None"] for p in projects]


PROJECT_HEADER = ["Project", "Checks passing", "Services affected", "Most severe", "Effort", "Effort set by",
                  "Low-effort fixes"]


def framework_rollup(evals: List[dict], frameworks: Optional[List[str]] = None) -> Dict[str, Dict[str, Any]]:
    by_id = {c.cid: c for c in CHECKS}
    out = {}
    for fk in (frameworks or list(FRAMEWORKS)):
        fname = FRAMEWORKS[fk]
        p = fl = partial = 0
        asks: Dict[str, Dict[str, Any]] = {}
        gaps: Dict[str, Dict[str, Any]] = {}
        advice: Dict[str, Dict[str, Any]] = {}  # failing checks the framework does not ask for
        for e in evals:
            c = by_id[e["check_id"]]
            if fk not in c.frameworks or e["status"] == "N/A":
                continue
            level = mapping_level(c.cid, fk, e.get("severity") if e["status"] == "FAIL" else None)
            if level == "Recommended":
                if e["status"] == "FAIL" and fk not in e.get("met", ()):
                    advice.setdefault(c.cid, {"check_id": c.cid, "title": c.title, "control": c.frameworks[fk],
                                              "severity": e.get("severity", c.severity), "level": level,
                                              "vs": []})["vs"].append(e["vs"])
                continue
            if e["status"] == "PASS" or fk in e.get("met", ()):
                p += 1
            elif fk in e.get("needs_evidence", ()):  # neither a pass nor a fail until the customer shows the evidence
                asks.setdefault(c.cid, {"check_id": c.cid, "title": c.title, "control": c.frameworks[fk], "vs": [],
                                        "evidence_needed": NEEDS_EVIDENCE[c.cid][fk]})["vs"].append(e["vs"])
            else:
                fl += 1
                partial += e.get("control_effectiveness") == "Partially implemented"
                g = gaps.setdefault(c.cid, {"check_id": c.cid, "title": c.title, "control": c.frameworks[fk],
                                            "severity": e.get("severity", c.severity), "level": level, "vs": []})
                g["vs"].append(e["vs"])
                if SEVERITY_ORDER.index(e.get("severity", c.severity)) < SEVERITY_ORDER.index(g["severity"]):
                    g["severity"] = e["severity"]
        total = p + fl
        align = pct(p, total)
        status = "Not assessed" if align is None else "Aligned" if align >= 90 else "Partial" if align >= 60 else "Gap"
        out[fk] = {"framework": fname, "passed": p, "failed": fl,
                   "failed_partial": partial, "needs_evidence": list(asks.values()), "alignment_pct": align, "status": status,
                   "gaps": sorted(gaps.values(), key=lambda g: (g["level"] != "Mandated",
                                                                SEVERITY_ORDER.index(g["severity"]))),
                   "recommendations": sorted(advice.values(), key=lambda g: SEVERITY_ORDER.index(g["severity"])),
                   "note": FRAMEWORK_NOTES.get(fk, ""), "requirement_label": REQUIREMENT_LABEL.get(fk, "Control"),
                   "reference": [{"id": i, "text": t} for i, t in FRAMEWORK_REFERENCE.get(fk, [])]}
    return out


# Security posture levels: Low (red) below 50, Medium (yellow) 50 to 80, High (green) above 80.
POSTURE_STYLE = {
    "Low": {"fill": "#e02200", "light": "#f0543a", "stroke": "#a91900", "text": "#ffffff", "ink": "#c21d00"},
    "Medium": {"fill": "#ffa600", "light": "#ffc24d", "stroke": "#d98b00", "text": "#ffffff", "ink": "#b36b00"},
    "High": {"fill": "#4f9a1a", "light": "#7cc142", "stroke": "#3d7a12", "text": "#ffffff", "ink": "#3d7a12"},
}
CRITICAL_SCORE_CAP = 80  # any Critical finding keeps the posture at Medium or below


# PQC readiness points per level (0 to 4) for each target. Without CNSA 2.0 in scope, any ML-KEM group is full marks.
PQC_POINTS = {"CNSA 2.0": [0, 25, 50, 75, 100], "Hybrid ML-KEM": [0, 25, 100, 100, 100]}


def pqc_target(framework_keys: List[str]) -> str:
    return "CNSA 2.0" if "CNSA2" in framework_keys else "Hybrid ML-KEM"


def pqc_points(p: Dict[str, Any], target: str) -> int:
    return PQC_POINTS[target][1 if p["fips_conflict"] and p["score"] > 1 else p["score"]]


def posture_level(score: float) -> str:
    return "High" if score > 80 else "Medium" if score >= 50 else "Low"


# Findings about how a WAF is set up. Together they never cost as much as having no WAF, so adding one never lowers a score.
WAF_TUNING_CHECKS = {"WAF-02", "WAF-03", "WAF-04", "WAF-05", "WAF-06"}
WAF_TUNING_CAP = 10
SCORE_NOTE = ("The score always covers every security check of the report type, whichever frameworks are selected. Checks that only "
              "measure a CNSA or FIPS requirement (CRY-05, CRY-06, CRT-05, PQC-02 to PQC-04, PLT-01) count in "
              "those frameworks' compliance results and cost no points.")


NO_FRAMEWORK = "None of the selected frameworks"
SCORE_BASIS = "all security checks"  # saved in each report: its score does not depend on the selected frameworks


def severity_deduction(counts: Dict[str, int]) -> float:
    return float(sum(min(SEVERITY_CAP[s], SEVERITY_WEIGHT[s] * n) for s, n in counts.items()))


def vs_deduction(fs: List[Finding]) -> Tuple[float, float]:
    """(points lost, points the WAF limit gave back) for the findings of one virtual service."""
    full = severity_deduction(Counter(x.severity for x in fs))
    if not any(x.check_id in WAF_TUNING_CHECKS for x in fs):
        return full, 0.0
    other = Counter(x.severity for x in fs if x.check_id not in WAF_TUNING_CHECKS)
    no_waf = severity_deduction(other + Counter(["Critical"]))
    ded = min(full, severity_deduction(other) + WAF_TUNING_CAP, no_waf)
    return ded, full - ded


def score_vs(facts_list: List[dict], findings: List[Finding]) -> Dict[str, Dict[str, Any]]:
    out = {}
    for f in facts_list:
        every = [x for x in findings if x.vs == f["name"]]
        fs = [x for x in every if x.check_id not in COMPLIANCE_ONLY]
        counts = Counter(x.severity for x in fs)
        ded, credit = vs_deduction(fs)
        score = int(round(max(0.0, 100.0 - float(ded))))
        if counts.get("Critical"):
            score = min(score, CRITICAL_SCORE_CAP)
        out[f["name"]] = {"score": score, "level": posture_level(score), "counts": dict(counts),
                          "open": dict(Counter(x.severity for x in every)), "deduction": ded, "waf_limit": credit}
    return out


def overall_score(scores: Dict[str, Dict[str, Any]]) -> int:
    """Average of the virtual service scores, capped while any Critical finding exists."""
    avg = int(round(sum(s["score"] for s in scores.values()) / len(scores))) if scores else 0
    return min(avg, CRITICAL_SCORE_CAP) if any(s["counts"].get("Critical") for s in scores.values()) else avg


def remediation_plan(findings: List[Finding], version: Optional[str] = None) -> List[Dict[str, Any]]:
    grouped: Dict[str, Dict[str, Any]] = {}
    for x in findings:
        g = grouped.setdefault(x.check_id, {"check_id": x.check_id, "title": x.title, "severity": x.severity, "open": set(),
                                            "vs": [], "frameworks": sorted(FRAMEWORKS[k] for k in x.frameworks),
                                            "remediation": x.remediation, "residual_risk": x.residual_risk,
                                            "docs": doc_link(x.check_id, version)})
        g["vs"].append(x.vs)
        g["open"] |= {k for k, v in x.framework_results.items() if v in ("Fail", "Partial")
                      and mapping_level(x.check_id, k, x.severity) == "Mandated"}
        g["residual_risk"] = _worse(g["residual_risk"], x.residual_risk)
        if SEVERITY_ORDER.index(x.severity) < SEVERITY_ORDER.index(g["severity"]):
            g["severity"] = x.severity
    plan = []
    for g in grouped.values():
        regulated = g.pop("open") & {"PCI", "HIPAA", "CNSA2"}  # only what the framework mandates
        rank = g["residual_risk"]  # the technical severity, unless the customer set another rating
        if rank == "Critical" or (rank == "High" and regulated):
            pr = "P1 (immediate)"
        elif rank == "High":
            pr = "P2 (30 days)"
        elif rank == "Medium":
            pr = "P3 (90 days)"
        else:
            pr = "P4 (planned)"
        g["priority"] = pr
        g["affected"] = len(set(g["vs"]))
        g["vs"] = sorted(set(g["vs"]))
        plan.append(g)
    plan.sort(key=lambda g: (g["priority"], SEVERITY_ORDER.index(g["residual_risk"]), -len(g["frameworks"]),
                             -g["affected"]))
    return plan


# --------------------------------------------------------------------------
# Risk governance: two decisions a customer can record next to the assessment
#
#   not_applicable   the requirement does not apply; the check leaves the score and the framework results
#   residual_risk    the customer's own rating, higher or lower; it orders the work and changes nothing else
#
# The tool records these decisions and shows them. It does not judge who made them or for how long.
# --------------------------------------------------------------------------

PARTIAL_CHECKS = {"CRY-04", "CRY-05", "PQC-02", "PQC-04", "WAF-02", "WAF-03", "WAF-05", "API-02"}
INEFFECTIVE_CHECKS = {"CRY-01", "CRY-03", "CRY-07", "CRY-08", "CRT-02", "CRT-03", "CRT-04", "CRT-05", "WAF-04"}

POLICY_SECTIONS = {"not_applicable": {"check"}, "residual_risk": {"check", "set"}}  # section -> required fields
POLICY_OPTIONAL = {"vs", "reason", "approver", "review_by"}
REMOVED_SECTIONS = {
    "accepted_risks": "use residual_risk to set the rating you accept",
    "exceptions": "use residual_risk to set the rating while the exception runs, with review_by as a reminder",
    "compensating_controls": "use residual_risk with the control as the reason",
    "remediation_plans": "no longer needed; track planned work in your own system",
    "red_lines": "use residual_risk with set: Critical",
    "max_days": "decisions have no time limit; use review_by as a reminder",
    "compensating_max_days": "decisions have no time limit; use review_by as a reminder"}
REMOVED_FIELDS = {"approved_by": "approver", "approvals": "approver", "expires": "review_by"}


class PolicyError(Exception):
    """The policy file cannot be used; .problems lists every reason."""

    def __init__(self, problems: List[str]):
        super().__init__("; ".join(problems))
        self.problems = problems


def _worse(a: str, b: str) -> str:
    return min(a, b, key=SEVERITY_ORDER.index)


def control_effectiveness(cid: str, sev: str, evidence: str) -> str:
    if cid == "CRT-01":
        return "Ineffective" if sev == "Critical" else "Partially implemented"
    if cid == "BOT-01" and not evidence.startswith("Bot policy: none"):
        return "Partially implemented"
    return ("Partially implemented" if cid in PARTIAL_CHECKS else "Ineffective" if cid in INEFFECTIVE_CHECKS
            else "Not implemented")


def _read_policy_file(path: str) -> Any:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()

    def unique(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise PolicyError([f"'{k}' appears twice in the same block; merge the two"])
            out[k] = v
        return out

    if path.lower().endswith(".json"):
        try:
            return json.loads(text, object_pairs_hook=unique)
        except ValueError as e:
            raise PolicyError([f"not valid JSON: {e}"]) from e
    try:
        import yaml
    except ImportError as e:
        raise PolicyError(["reading a YAML policy needs PyYAML (pip install PyYAML), or use a .json file"]) from e

    class Loader(yaml.SafeLoader):  # plain YAML keeps only the last of two equal keys, which would drop rules
        pass

    Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
                           lambda ld, node: unique(ld.construct_pairs(node, deep=True)))
    try:
        return yaml.load(text, Loader=Loader)
    except (yaml.YAMLError, TypeError) as e:
        raise PolicyError([f"not valid YAML: {e}"]) from e


def _policy_date(v: Any) -> Optional[dt.date]:
    if isinstance(v, dt.datetime):
        return v.date()
    if isinstance(v, dt.date):
        return v
    try:
        return dt.date.fromisoformat(str(v))
    except ValueError:
        return None


def load_risk_policy(path: str) -> Dict[str, Any]:
    """Read a policy file. Raises PolicyError with every problem that would make a rule mean something else."""
    raw = _read_policy_file(path)
    if not isinstance(raw, dict):
        raise PolicyError([f"the file must contain {' or '.join(POLICY_SECTIONS)}"])
    bad: List[str] = []
    if raw.get("version", 1) != 1:
        bad.append("version must be 1")
    for k in raw:
        if k in REMOVED_SECTIONS:
            bad.append(f"'{k}' is no longer supported: {REMOVED_SECTIONS[k]}")
        elif k not in POLICY_SECTIONS and k not in ("version", "name"):
            bad.append(f"unknown section '{k}' (use {', '.join(POLICY_SECTIONS)})")
    known = {c.cid for c in CHECKS}
    try:
        known |= platform_module().rule_ids()
    except AviError:  # without the platform file, its rules are simply unknown
        pass
    policy: Dict[str, Any] = {"name": str(raw.get("name") or ""), "rules": 0}
    for sec, req in POLICY_SECTIONS.items():
        policy[sec], seen = [], {}
        items = raw.get(sec) or []
        if not isinstance(items, list):
            bad.append(f"{sec} must be a list of rules")
            continue
        for i, r in enumerate(items, 1):
            if not isinstance(r, dict):
                bad.append(f"{sec} rule {i} must be a set of fields")
                continue
            r = {k: v for k, v in r.items() if v not in (None, "", [], {})}
            where = f"{sec} rule {i} ({r.get('check', 'no check')}{', ' + str(r['vs']) if r.get('vs') else ''})"
            missing = sorted(req - set(r))
            if missing:
                bad.append(f"{where}: missing {', '.join(missing)}")
            for k in sorted(str(k) for k in set(r) - req - POLICY_OPTIONAL):
                bad.append(f"{where}: unknown field {k}" + (f" (use {REMOVED_FIELDS[k]})" if k in REMOVED_FIELDS else ""))
            for k in ("check", "set", "vs", "reason", "approver"):
                if isinstance(r.get(k), (dict, list)):
                    bad.append(f"{where}: {k} must be a single value")
                if k in r:
                    r[k] = str(r[k]).strip()
            if "check" in r:
                r["check"] = r["check"].upper()
                if r["check"] not in known:
                    bad.append(f"{where}: no such check ID")
            if "set" in r and sec == "residual_risk":
                r["set"] = r["set"].capitalize()
                if r["set"] not in SEVERITY_ORDER:
                    bad.append(f"{where}: set must be one of {', '.join(SEVERITY_ORDER)}")
            if "review_by" in r:
                r["review_by"] = _policy_date(r["review_by"])
                if r["review_by"] is None:
                    bad.append(f"{where}: review_by must be a date such as 2027-01-31")
            key = (r.get("check"), r.get("vs"))
            if key in seen:
                bad.append(f"{where}: already covered by rule {seen[key]}")
            seen[key] = i
            policy[sec].append(dict(r, section=sec, rule=i))
            policy["rules"] += 1
    if bad:
        raise PolicyError(bad)
    return policy


def policy_for(args, ids: set) -> Optional[Dict[str, Any]]:
    """The part of the risk policy that is about these checks. None when there is none, so a report without
    decisions has no risk governance section."""
    p = getattr(args, "_policy", None)
    if not p:
        return None
    part = {sec: [r for r in p[sec] if r["check"] in ids] for sec in POLICY_SECTIONS}
    n = sum(len(v) for v in part.values())
    return {**p, **part, "rules": n} if n else None


def _rule_record(r: dict) -> Dict[str, Any]:
    """The optional parts of a decision as stored in the report; what was not given is left out."""
    return {k: r[k].isoformat() if isinstance(r[k], dt.date) else r[k] for k in ("reason", "approver", "review_by")
            if k in r}


def apply_risk_policy(policy: Dict[str, Any], findings: List[Finding], evals: List[Dict[str, Any]],
                      today: Optional[dt.date] = None) -> Tuple[List[Finding], Dict[str, Any]]:
    """Record the customer's decisions. A technical severity never changes, and only a requirement that does not apply
    leaves the assessment. A past review date is a reminder: the decision stays in effect."""
    today = today or utcnow().date()
    used: set = set()
    notes: List[Dict[str, Any]] = []

    def pick(sec: str, cid: str, vs: str) -> Optional[dict]:
        hits = [r for r in policy[sec] if r["check"] == cid and r.get("vs") in (None, vs)]
        r = next((r for r in hits if r.get("vs")), hits[0] if hits else None)  # a named service wins
        if r:
            used.add(id(r))
        return r

    kept, na = [], []
    for f in findings:
        r = pick("not_applicable", f.check_id, f.vs)
        if r:
            na.append({"check_id": f.check_id, "title": f.title, "vs": f.vs, "severity": f.severity,
                       "frameworks": sorted(f.frameworks, key=list(FRAMEWORKS).index), "decision": _rule_record(r)})
        else:
            kept.append(f)
    excluded = 0
    for e in evals:
        if e["status"] != "N/A" and pick("not_applicable", e["check_id"], e["vs"]):
            e.update(status="N/A", not_applicable_by_policy=True)
            excluded += 1
    rank = SEVERITY_ORDER.index
    raised = lowered = 0
    for f in kept:
        r = pick("residual_risk", f.check_id, f.vs)
        if r:
            f.residual_risk, f.decision = r["set"], _rule_record(r)
            raised += rank(f.residual_risk) < rank(f.severity)
            lowered += rank(f.residual_risk) > rank(f.severity)
    for sec in POLICY_SECTIONS:
        for r in policy[sec]:
            row = {"check_id": r["check"], "vs": r.get("vs") or "All", "section": sec, "rule": r["rule"]}
            if id(r) not in used:
                notes.append({**row, "kind": "No match", "note": "No finding matches this rule in this run. The check may "
                              "pass now, or the virtual service name may differ."})
            elif r.get("review_by") and r["review_by"] <= today:
                notes.append({**row, "kind": "Review due", "note": f"The review date was {r['review_by']}. The decision "
                              "stays in effect."})
    notes.sort(key=lambda x: (x["kind"] != "Review due", x["check_id"], x["vs"]))
    return kept, {"policy_name": policy["name"], "rules": policy["rules"], "evaluated_on": today.isoformat(),
                  "raised": raised, "lowered": lowered, "results_excluded": excluded, "not_applicable": na, "notes": notes}


# --------------------------------------------------------------------------
# History: compare this run with earlier JSON reports (on by default)
#
# Findings are followed by virtual service UUID and check ID, so a renamed service keeps its history. A finding is
# resolved only when the same check ran again on the same service and passed.
# --------------------------------------------------------------------------

HISTORY_SHOWN = 12  # runs shown in the report; the CSV file has all of them
HISTORY_MAX_BYTES = 200 * 1024 * 1024
RULES_CHANGED_SINCE_1_0 = {"PQC-03", "BKD-01", "DOS-01", "TRN-02"}
CHANGE_LABELS = ["New", "Reopened", "Rule changed", "First assessment", "Still open"]


class HistoryError(Exception):
    """The history folder cannot be used."""


def rule_fingerprints(ctx: dict) -> Dict[str, str]:
    """Short hash per check, plus '_scoring', so a changed rule is not mistaken for a changed environment."""
    import hashlib
    import inspect

    def h(*parts) -> str:
        return hashlib.sha256(repr(parts).encode()).hexdigest()[:12]

    settings = {"CRT-01": (ctx["cert_warn_days"], ctx["cert_crit_days"]), "PLT-01": (ctx["require_fips"],)}
    out = {}
    for c in CHECKS:
        try:
            src = inspect.getsource(c.fn)
        except (OSError, TypeError):
            src = SCRIPT_VERSION  # source not available, for example in a packaged build
        out[c.cid] = h(c.severity, src, settings.get(c.cid))
    out["_scoring"] = h(SEVERITY_WEIGHT, SEVERITY_CAP, CRITICAL_SCORE_CAP, PQC_POINTS, WAF_TUNING_CAP,
                        sorted(WAF_TUNING_CHECKS), sorted(COMPLIANCE_ONLY), SCORE_BASIS)
    out["_mappings"] = h(LEVEL_DEFAULT, MAPPING_LEVELS)
    return out


def _history_run(raw: dict) -> Dict[str, Any]:
    """The parts of a saved report that history needs, in one shape for every report version."""
    m, es = raw["meta"], raw["executive_summary"]
    when = m.get("generated_ts") or m["generated_at"].replace(" UTC", "")
    ts = dt.datetime.fromisoformat(when)
    ts = ts.replace(tzinfo=dt.timezone.utc) if ts.tzinfo is None else ts.astimezone(dt.timezone.utc)
    names = Counter(i["name"] for i in raw["inventory"])
    services = {i["uuid"]: {"name": str(i["name"]), "tenant": str(i["tenant"])} for i in raw["inventory"]}
    by_name = {i["name"]: i["uuid"] for i in raw["inventory"] if names[i["name"]] == 1}
    by_tenant = {(i["name"], i["tenant"]): i["uuid"] for i in raw["inventory"]}
    states: Dict[Tuple[str, str], str] = {}
    for e in raw["evaluations"]:
        u = e.get("vs_uuid") or by_name.get(e["vs"])
        if u:
            states[(u, e["check_id"])] = "Ruled out" if e.get("not_applicable_by_policy") else e["status"]
    found: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for f in raw["risk"]["findings"]:
        u = by_tenant.get((f["vs"], f["tenant"]))
        if not u:
            continue
        found[(u, f["check_id"])] = {"title": str(f["title"]), "severity": f["severity"]}
        if f["severity"] not in SEVERITY_ORDER:
            raise ValueError("unknown severity")
    return {
        "report_id": str(m.get("report_id") or ""), "ts": ts, "controller": m["controller"],
        "report_type": m["report_type"], "frameworks": sorted(m["framework_keys"]), "demo": bool(m.get("demo")),
        "sanitized": bool(m.get("sanitized")), "duration": str(m.get("duration_label", "")),
        "version": str(m.get("script_version", "")), "rules": m.get("rule_fingerprints") or {},
        "score": int(es["overall_score"]), "score_basis": m.get("score_basis"),
        "pqc_target": m.get("pqc_target") or "CNSA 2.0",
        # before profiles, every score was measured against CNSA 2.0
        "pqc": int(es["pqc_score"]) if es.get("pqc_score") is not None
        and (m.get("pqc_target") or "CNSA 2.0") == pqc_target(m["framework_keys"]) else None,
        "severity_counts": {s: int(es["severity_counts"].get(s, 0)) for s in SEVERITY_ORDER},
        "alignment": {k: float(r["alignment_pct"]) for k, r in raw["compliance_mapping"].items()
                      if k in FRAMEWORKS and r["alignment_pct"] is not None},
        "vs_scores": {by_name[n]: {"score": int(s["score"]), "counts": dict(s["counts"])}
                      for n, s in raw["risk"]["vs_scores"].items() if n in by_name},
        "services": services, "states": states, "findings": found}


def load_history(folder: str) -> Dict[str, Any]:
    """Read every saved JSON report below a folder. Files that are not reports are ignored."""
    if not os.path.isdir(folder):
        raise HistoryError(f"history folder not found: {folder}")
    runs, skipped, seen = [], Counter(), set()
    for root, dirs, files in os.walk(folder):
        dirs.sort()
        for name in sorted(files):
            if not name.lower().endswith(".json"):
                continue
            path = os.path.join(root, name)
            try:
                if os.path.getsize(path) > HISTORY_MAX_BYTES:
                    skipped["file too large"] += 1
                    continue
                with open(path, encoding="utf-8") as fh:
                    raw = json.load(fh)
            except (OSError, ValueError, RecursionError):
                skipped["unreadable JSON"] += 1
                continue
            if not isinstance(raw, dict) or "evaluations" not in raw or "executive_summary" not in raw:
                continue  # some other JSON file
            try:
                run = _history_run(raw)
            except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
                skipped["incomplete report"] += 1
                continue
            if run["sanitized"]:
                skipped["sanitized report"] += 1
            elif run["report_id"] and run["report_id"] in seen:
                skipped["copy of another report"] += 1
            else:
                seen.add(run["report_id"])
                runs.append(run)
    runs.sort(key=lambda r: r["ts"])
    return {"runs": runs, "skipped": dict(skipped)}


def load_baseline(path: str) -> Dict[str, Any]:
    """One saved JSON report to compare with, whatever ran in between."""
    try:
        with open(path, encoding="utf-8") as fh:
            run = _history_run(json.load(fh))
    except (OSError, ValueError, RecursionError, KeyError, TypeError, AttributeError, OverflowError) as e:
        raise HistoryError(f"{path} is not a JSON report from this tool ({type(e).__name__})")
    if run["sanitized"]:
        raise HistoryError(f"{path} is a sanitized report. Its placeholders differ between runs, so it cannot be a baseline")
    return run


def find_history(args) -> Optional[Dict[str, Any]]:
    """Earlier reports for this run: --baseline, --history, or by default the folder this tool writes to."""
    if getattr(args, "_baseline", None):
        return {"runs": [args._baseline], "skipped": {}, "baseline": True}
    if getattr(args, "no_history", False):
        return None
    if getattr(args, "history", None):
        return load_history(args.history)
    return load_history(args.output_dir) if os.path.isdir(args.output_dir) else None


def _comparable(old: Dict[str, Any], now: Dict[str, Any]) -> Optional[str]:
    """None when two runs can be compared, otherwise why not."""
    if old["controller"] != now["controller"] or old["demo"] != now["demo"]:
        return "different controller"
    if old["report_type"] != now["report_type"]:
        return "different report type"
    if old["frameworks"] != now["frameworks"] and not (old["score_basis"] and old["score_basis"] == now["score_basis"]):
        return "different platform baseline" if now["report_type"] == "platform" else "different frameworks"
    if old["report_id"] and old["report_id"] == now["report_id"]:
        return "copy of another report"
    return "dated after this run" if old["ts"] > now["ts"] else None


def _adopt_identities(old: Dict[str, Any], now: Dict[str, Any]) -> Dict[str, Any]:
    """Follow a service that was deleted and created again under the same name and tenant (new UUID)."""
    current = {(s["name"], s["tenant"]): u for u, s in now["services"].items()}
    ren = {}
    for u, s in old["services"].items():
        new = current.get((s["name"], s["tenant"]))
        if u not in now["services"] and new and new not in old["services"]:
            ren[u] = new
    if not ren:
        return old
    out = dict(old)
    out["services"] = {ren.get(u, u): s for u, s in old["services"].items()}
    out["vs_scores"] = {ren.get(u, u): s for u, s in old["vs_scores"].items()}
    for k in ("states", "findings"):
        out[k] = {(ren.get(u, u), c): v for (u, c), v in old[k].items()}
    return out


def _rules_differ(a: Dict[str, Any], b: Dict[str, Any], cid: str) -> bool:
    if a["rules"] and b["rules"]:
        return a["rules"].get(cid) != b["rules"].get(cid)
    return cid in RULES_CHANGED_SINCE_1_0  # reports from 1.0.0 did not record their rules


def compare_history(history: Dict[str, Any], report: Dict[str, Any]) -> Dict[str, Any]:
    """Trends and finding changes. Adds first_seen, open_since, days_open and change to each current finding."""
    now = _history_run(report)
    skipped = Counter(history["skipped"])
    runs = []
    for r in history["runs"]:
        why = _comparable(r, now)
        if why:
            skipped[why] += 1
        else:
            runs.append(_adopt_identities(r, now))
    timeline = runs + [now]
    today = now["ts"].date()

    def past(key):
        """(run, state) for every earlier run that gave a verdict on this check and service."""
        return [(r, r["states"][key]) for r in runs if r["states"].get(key) in ("PASS", "FAIL")]

    by_service = {(s["name"], s["tenant"]): u for u, s in now["services"].items()}
    changes: Counter = Counter()
    for f in report["risk"]["findings"]:
        key = (by_service[(f["vs"], f["tenant"])], f["check_id"])
        seen = past(key)
        streak = [now]  # runs since the finding last passed
        for r, st in reversed(seen):
            if st == "PASS":
                break
            streak.insert(0, r)
        first = next((r for r, st in seen if st == "FAIL"), now)
        if not runs:
            f["change"] = "First assessment"
        elif not seen:
            f["change"] = "First assessment"
        elif seen[-1][1] == "FAIL":
            f["change"] = "Still open"
        elif _rules_differ(seen[-1][0], now, f["check_id"]):
            f["change"] = "Rule changed"
        else:
            f["change"] = "Reopened" if first is not now else "New"
        changes[f["change"]] += 1
        f["first_seen"] = first["ts"].date().isoformat()
        f["open_since"] = streak[0]["ts"].date().isoformat()
        f["days_open"] = (today - streak[0]["ts"].date()).days

    resolved, rule_changed, ruled_out, unseen = [], [], [], {}
    for key in sorted({k for r in runs for k in r["findings"]}):
        if key in now["findings"]:
            continue
        seen = past(key)
        if not seen or seen[-1][1] != "FAIL":
            continue  # it had already passed in an earlier run
        last = seen[-1][0]
        rec = last["findings"].get(key)
        if rec is None:
            continue
        u, cid = key
        streak_start = last
        for r, st in reversed(seen):
            if st == "PASS":
                break
            streak_start = r
        svc = now["services"].get(u) or last["services"][u]
        item = {"check_id": cid, "title": rec["title"], "vs": svc["name"], "severity": rec["severity"],
                "open_since": streak_start["ts"].date().isoformat(), "last_open": last["ts"].date().isoformat()}
        state = now["states"].get(key)
        if state == "PASS":
            (rule_changed if _rules_differ(last, now, cid) else resolved).append(item)
        elif state == "Ruled out":
            ruled_out.append(item)
        else:
            g = unseen.setdefault((u, state is None and u not in now["services"]), {
                "vs": svc["name"], "tenant": svc["tenant"], "counts": Counter(), "last": item["last_open"],
                "reason": "The service is not in this run. It was not selected, or it no longer exists"
                if u not in now["services"] else "The check did not apply or had no data in this run"})
            g["counts"][rec["severity"]] += 1
            g["last"] = max(g["last"], item["last_open"])
    sev_key = lambda x: (SEVERITY_ORDER.index(x["severity"]), x["check_id"], x["vs"])  # noqa: E731
    for lst in (resolved, rule_changed, ruled_out):
        lst.sort(key=sev_key)

    def row(r: Dict[str, Any], prev: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        notes = []
        if prev:
            added, gone = set(r["services"]) - set(prev["services"]), set(prev["services"]) - set(r["services"])
            if added or gone:
                notes.append("services changed: " + ", ".join(
                    ([f"{len(added)} added"] if added else []) + ([f"{len(gone)} not included"] if gone else [])))
            if r["rules"] and prev["rules"]:
                n = sum(1 for k in set(r["rules"]) | set(prev["rules"]) if r["rules"].get(k) != prev["rules"].get(k)
                        and not k.startswith("_"))
                if n:
                    notes.append(f"{n} check rule(s) changed")
                if r["rules"].get("_scoring") != prev["rules"].get("_scoring"):
                    notes.append("scoring changed")
                if r["rules"].get("_mappings") != prev["rules"].get("_mappings"):
                    notes.append("framework mappings changed, so alignment is not comparable")
            elif r["version"] != prev["version"]:
                notes.append(f"tool version changed to {r['version']}")
            if r["frameworks"] != prev["frameworks"]:
                notes.append("frameworks changed; the score still covers the same checks" if r["score_basis"] == prev["score_basis"]
                             else "frameworks changed")
            if r["duration"] != prev["duration"]:
                notes.append("traffic window changed")
        out = sum(1 for s in r["states"].values() if s == "Ruled out")
        before = sum(1 for s in prev["states"].values() if s == "Ruled out") if prev else 0
        if out != before:
            notes.append(f"{out} result(s) ruled not applicable" + (f" (was {before})" if prev else ""))
        return {"generated": r["ts"].strftime("%Y-%m-%d %H:%M"), "report_id": r["report_id"], "score": r["score"],
                "level": posture_level(r["score"]),
                "pqc": r["pqc"] if r["pqc_target"] == now["pqc_target"] else None, "severity_counts": r["severity_counts"],
                "alignment": r["alignment"], "services": len(r["services"]), "notes": notes}

    trend = [row(r, timeline[i - 1] if i else None) for i, r in enumerate(timeline)]
    like = None
    if runs:
        common = set(now["vs_scores"]) & set(runs[-1]["vs_scores"])
        if common:
            like = {"services": len(common),
                    "before": overall_score({u: runs[-1]["vs_scores"][u] for u in common}),
                    "after": overall_score({u: now["vs_scores"][u] for u in common})}
    return {"compared": len(runs), "baseline": bool(history.get("baseline")), "skipped": dict(sorted(skipped.items())), "trend": trend, "same_services": like,
            "changes": {k: changes[k] for k in CHANGE_LABELS}, "resolved": resolved,
            "rule_changed_passing": rule_changed, "ruled_out": ruled_out,
            "not_assessed": [{**g, "counts": {s: g["counts"][s] for s in SEVERITY_ORDER if g["counts"][s]}}
                             for g in unseen.values()],
            "names": sorted({(s["name"], s["tenant"]) for r in runs for s in r["services"].values()})}


# --------------------------------------------------------------------------
# Calendar file with the review date of every decision
# --------------------------------------------------------------------------


def review_calendar(report: dict) -> Optional[str]:
    """iCalendar text with one all-day event per review date. None when the policy sets none."""
    import hashlib

    def esc(t: Any) -> str:
        return re.sub(r"([\\;,])", r"\\\1", str(t)).replace("\r", " ").replace("\n", "\\n")

    def fold(line: str) -> str:
        out, cur = [], b""
        for c in line:
            b = c.encode("utf-8")
            if len(cur) + len(b) > 73:
                out.append(cur)
                cur = b""
            cur += b
        return "\r\n ".join(x.decode("utf-8") for x in out + [cur])

    m, events = report["meta"], []
    stamp = dt.datetime.fromisoformat(m["generated_ts"]).strftime("%Y%m%dT%H%M%SZ")
    rows = [(f, f"residual risk set to {f['residual_risk']}") for f in report["risk"]["findings"] if f["decision"]] + \
        [(n, "not applicable") for n in (report["governance"] or {}).get("not_applicable", [])]
    for f, what in rows:
        d = f["decision"]
        if not d.get("review_by"):
            continue
        day = _policy_date(d["review_by"])
        text = [f"{f['title']}. Decision: {what}.", "The decision stays in effect after this date."]
        text += [f"{label}: {d[k]}" for k, label in (("reason", "Reason"), ("approver", "Approver")) if d.get(k)]
        uid = hashlib.sha256(f"{m['controller']}|{f['check_id']}|{f['vs']}|{what}|{day}".encode()).hexdigest()[:32]
        title = f"Review: {f['check_id']} on {f['vs']}"
        events += ["BEGIN:VEVENT", f"UID:{uid}@avi-security-report", f"DTSTAMP:{stamp}",
                   f"DTSTART;VALUE=DATE:{day:%Y%m%d}", f"DTEND;VALUE=DATE:{day + dt.timedelta(days=1):%Y%m%d}",
                   f"SUMMARY:{esc(title)}", f"DESCRIPTION:{esc(chr(10).join(text))}", "TRANSP:TRANSPARENT",
                   "BEGIN:VALARM", "ACTION:DISPLAY", f"DESCRIPTION:{esc(title)}", "TRIGGER:-P7D", "END:VALARM",
                   "END:VEVENT"]
    if not events:
        return None
    head = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//avi-security-report//risk decisions//EN", "CALSCALE:GREGORIAN",
            "METHOD:PUBLISH"]
    return "\r\n".join(fold(x) for x in head + events + ["END:VCALENDAR"]) + "\r\n"


# --------------------------------------------------------------------------
# Report model
# --------------------------------------------------------------------------


def build_report(meta: dict, facts_list: List[dict], findings: List[Finding], evals: List[dict],
                 global_gaps: List[str], governance: Optional[Dict[str, Any]] = None,
                 software: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    scores = score_vs(facts_list, findings)
    rollup = framework_rollup(evals, meta.get("framework_keys"))
    plan = remediation_plan(findings, meta["controller_version"])
    sev_counts = Counter(f.severity for f in findings)
    tls_vs = [f for f in facts_list if f["pqc"].get("applicable")]
    pqc_ready = [f for f in tls_vs if f["pqc"]["score"] >= 2 and not f["pqc"]["fips_conflict"]]
    cnsa2 = [f for f in tls_vs if f["pqc"]["score"] >= 3 and not f["pqc"]["fips_conflict"]]
    pts = [pqc_points(f["pqc"], meta["pqc_target"]) for f in tls_vs]
    pqc_score = int(round(sum(pts) / len(pts))) if pts and meta["pqc_in_report"] else None
    avg = overall_score(scores)
    level = posture_level(avg)
    certs: Dict[str, Dict[str, Any]] = {}
    for f in facts_list:
        for c in f["certs"]:
            e = certs.setdefault(c["uuid"] or c["name"], dict(c, used_by=[]))
            e["used_by"].append(f["name"])
    advisories = pqc_advisories(facts_list) if any(c.startswith("PQC") for c in meta["checks_in_scope"]) else []
    if "LOG-01" in meta["checks_in_scope"]:
        advisories = advisories + logging_advisories(facts_list)
    if "WAF-02" in meta["checks_in_scope"]:
        advisories = advisories + waf_advisories(facts_list)
    tls_inv: Dict[str, List[str]] = defaultdict(list)
    for f in tls_vs:
        for v in f["crypto"]["tls_versions"]:
            tls_inv[v].append(f["name"])
    weakest = sorted((r for r in rollup.values() if r["alignment_pct"] is not None),
                     key=lambda r: r["alignment_pct"])[:3]
    summary_lines = [
        f"Assessed {len(facts_list)} virtual service(s) across {len({f['tenant'] for f in facts_list})} tenant(s) "
        f"and {len({f['cloud'] for f in facts_list})} cloud(s); traffic window: {meta['duration_label']}.",
        f"Overall security posture: {level} ({avg}/100) with {sev_counts.get('Critical', 0)} critical, "
        f"{sev_counts.get('High', 0)} high, {sev_counts.get('Medium', 0)} medium and {sev_counts.get('Low', 0)} "
        f"low findings.",
    ]
    if tls_vs:
        summary_lines.append(
            f"PQC readiness: {len(pqc_ready)} of {len(tls_vs)} TLS-terminating VS offer ML-KEM key exchange"
            + (f"; {len(cnsa2)} {'reaches' if len(cnsa2) == 1 else 'reach'} the CNSA 2.0 ML-KEM-1024 level."
               if meta["pqc_target"] == "CNSA 2.0" else "."))
    if meta.get("fips_mode") and any(f["pqc"].get("fips_conflict") for f in tls_vs):
        summary_lines.append("FIPS mode is enabled, which blocks PQC negotiation on Avi 32.1: FIPS 140-3 and "
                             "CNSA 2.0 PQC objectives need separate deployments.")
    if weakest:
        summary_lines.append("Largest compliance gaps: " + ", ".join(
            f"{r['framework']} ({r['alignment_pct']}%)" for r in weakest) + ".")
    return {
        "meta": meta,
        "executive_summary": {
            "overall_level": level, "overall_score": avg,
            "pqc_score": pqc_score, "pqc_level": posture_level(pqc_score) if pqc_score is not None else None, "severity_counts": {s: sev_counts.get(s, 0)
                                                                           for s in SEVERITY_ORDER},
            "summary": summary_lines,
            "critical_findings": [asdict(f) for f in findings if f.severity == "Critical"],
            "compliance_gaps": [{"framework": r["framework"], "alignment_pct": r["alignment_pct"],
                                 "status": r["status"], "gap_count": len(r["gaps"])} for r in rollup.values()],
            "pqc": {"tls_vs": len(tls_vs), "pqc_kex": len(pqc_ready), "cnsa2_kem": len(cnsa2)},
        },
        "cryptographic_posture": {
            "tls_version_inventory": dict(tls_inv),
            "virtual_services": [{"vs": f["name"], "tenant": f["tenant"], "profile": f["crypto"].get("name"),
                                  "tls_versions": f["crypto"].get("tls_versions"),
                                  "cipher_counts": f["crypto"].get("cipher_counts"),
                                  "ciphers": f["crypto"].get("ciphers"), "non_fips": f["crypto"].get("non_fips"),
                                  "pqc": f["pqc"], "traffic": f["traffic"]} for f in tls_vs],
            "certificates": sorted(certs.values(), key=lambda c: (c["days_to_expiry"] is None,
                                                                  c["days_to_expiry"] or 0)),
            "fips_mode": meta.get("fips_mode"),
        },
        "application_security": [{"vs": f["name"], "tenant": f["tenant"], "app_type": f["app_type"],
                                  "waf": f["waf"], "api": f["api"], "bot": f["bot"], "ddos": f["ddos"],
                                  "http": f["http"], "auth": f["auth"], "logging": f["logging"],
                                  "backend": f["backend"], "ssl_enabled": f["ssl_enabled"]}
                                 for f in facts_list],
        "compliance_mapping": rollup,
        "risk": {"vs_scores": scores, "findings": [asdict(f) for f in findings], "remediation_plan": plan},
        "advisories": advisories,
        "software": software,
        "governance": governance,
        "evaluations": evals,
        "data_gaps": global_gaps + [g for f in facts_list for g in f["gaps"]],
        "inventory": [{k: f[k] for k in ("name", "uuid", "tenant", "cloud", "enabled", "vip", "ports", "app_type",
                                         "ssl_enabled")} for f in facts_list],
    }


# --------------------------------------------------------------------------
# Writers: JSON, CSV, Markdown, HTML, PDF
# --------------------------------------------------------------------------


# --------------------------------------------------------------------------
# Security posture graphics (shield badge and gauge; SVG for HTML, ReportLab for PDF)
# --------------------------------------------------------------------------

SHIELD_RIGHT = ("M68 27.6688V7C68 4.79086 66.2091 3 64 3H35.9878V69C45.2779 66.2065 53.3863 60.6967 59.1409 53.2669"
                "C64.8954 45.8372 67.998 36.8725 68 27.6688Z")
SHIELD_LEFT = ("M4 27.6688V7C4 4.79086 5.79086 3 8 3H36.0122V69C26.7221 66.2065 18.6137 60.6967 12.8591 53.2669"
               "C7.10456 45.8372 4.00202 36.8725 4 27.6688Z")
SHIELD_OUTLINE = ("M36 68.2C26.9 65.4 19 60 13.6 52.65C8.02 45.39 5 36.64 5 27.67V7C5 5.34 6.34 4 8 4H64"
                  "C65.66 4 67 5.34 67 7V27.67C67 36.65 63.97 45.4 58.35 52.65C53 60 45.1 65.4 36 68.2Z")
_svg_ids = [0]


def _shield_group(score: int, level: str, label: bool = True) -> str:
    st = POSTURE_STYLE[level]
    _svg_ids[0] += 1
    gid = f"psg{_svg_ids[0]}"
    num_y, num_size = (37, 28) if label else (45, 32)
    if score >= 100:
        num_size -= 6
    text = (f"<text x='36' y='{num_y}' text-anchor='middle' font-size='{num_size}' font-weight='700' "
            f"fill='{st['text']}'>{int(score)}</text>")
    if label:
        text += (f"<text x='36' y='51' text-anchor='middle' font-size='11' font-weight='600' "
                 f"fill='{st['text']}'>{level}</text>")
    return (f"<defs><linearGradient id='{gid}' x1='68' y1='36' x2='18.5' y2='36' gradientUnits='userSpaceOnUse'>"
            f"<stop stop-color='{st['light']}'/><stop offset='1' stop-color='{st['fill']}'/></linearGradient></defs>"
            f"<path d='{SHIELD_RIGHT}' fill='url(#{gid})'/><path d='{SHIELD_LEFT}' fill='{st['fill']}'/>"
            f"<path d='{SHIELD_OUTLINE}' fill='none' stroke='{st['stroke']}' stroke-width='2'/>{text}")


def posture_shield_svg(score: int, width: int = 30) -> str:
    """Small shield with the score, for table cells."""
    level = posture_level(score)
    return (f"<svg viewBox='0 0 72 74' width='{width}' height='{round(width * 74 / 72)}' role='img' "
            f"aria-label='Security posture {int(score)} ({level})' style='vertical-align:middle;"
            f"font-family:Metropolis,Arial,Helvetica,sans-serif'>{_shield_group(score, level, label=False)}</svg>")


def posture_badge_html(score: int) -> str:
    level = posture_level(score)
    return (f"<span style='display:inline-flex;align-items:center;gap:6px;white-space:nowrap'>"
            f"{posture_shield_svg(score)}<b style='color:{POSTURE_STYLE[level]['ink']}'>{level}</b></span>")


def _arc_pt(angle: float, cx: float = 100, cy: float = 100, r: float = 80) -> Tuple[float, float]:
    a = math.radians(angle)
    return cx + r * math.cos(a), cy - r * math.sin(a)


def posture_gauge_svg(score: int, width: int = 180) -> str:
    """Gauge arc from 0 to 100 with the shield badge in the middle (light background)."""
    level = posture_level(score)
    st = POSTURE_STYLE[level]
    f = max(0.0, min(1.0, score / 100.0))
    start, end = 210.0, -30.0
    val = start - 240.0 * f
    sx, sy = _arc_pt(start)
    ex, ey = _arc_pt(end)
    vx, vy = _arc_pt(val)
    track = f"M{sx:.2f} {sy:.2f}A80 80 0 1 1 {ex:.2f} {ey:.2f}"
    value = (f"<path d='M{sx:.2f} {sy:.2f}A80 80 0 {1 if start - val > 180 else 0} 1 {vx:.2f} {vy:.2f}' "
             f"stroke='{st['fill']}' stroke-width='14' stroke-linecap='round' fill='none'/>") if f > 0 else         f"<circle cx='{sx:.2f}' cy='{sy:.2f}' r='7' fill='{st['fill']}'/>"
    sc = 1.15
    return (f"<svg viewBox='0 0 200 172' width='{width}' height='{round(width * 172 / 200)}' role='img' "
            f"aria-label='Security posture {int(score)} of 100 ({level})' "
            f"style='font-family:Metropolis,Arial,Helvetica,sans-serif'>"
            f"<path d='{track}' stroke='#cbd4d8' stroke-width='14' stroke-linecap='round' fill='none'/>{value}"
            f"<g transform='translate({100 - 36 * sc:.2f} {98 - 37 * sc:.2f}) scale({sc})'>"
            f"{_shield_group(score, level)}</g>"
            f"<text x='{sx:.1f}' y='165' text-anchor='middle' font-size='13' fill='#5b6475'>0</text>"
            f"<text x='{ex:.1f}' y='165' text-anchor='middle' font-size='13' fill='#5b6475'>100</text></svg>")


def _rl_shield(d, x0: float, y0: float, s: float, score: int, label: bool = True) -> None:
    """Draw the shield into a ReportLab Drawing; (x0, y0) is the bottom-left of the 72x74 box."""
    from reportlab.graphics.shapes import Path, String
    from reportlab.lib import colors
    st = POSTURE_STYLE[posture_level(score)]

    def T(px, py):
        return x0 + px * s, y0 + (74 - py) * s

    def half(xs):  # xs maps x for left/right mirror
        p = Path(strokeColor=None)
        p.moveTo(*T(xs(68), 27.67))
        p.lineTo(*T(xs(68), 7))
        p.curveTo(*T(xs(68), 4.79), *T(xs(66.21), 3), *T(xs(64), 3))
        p.lineTo(*T(36, 3))
        p.lineTo(*T(36, 69))
        p.curveTo(*T(xs(45.28), 66.21), *T(xs(53.39), 60.70), *T(xs(59.14), 53.27))
        p.curveTo(*T(xs(64.90), 45.84), *T(xs(68), 36.87), *T(xs(68), 27.67))
        p.closePath()
        return p

    right = half(lambda x: x)
    right.fillColor = colors.HexColor(st["light"])
    left = half(lambda x: 72 - x)
    left.fillColor = colors.HexColor(st["fill"])
    out = Path(fillColor=None, strokeColor=colors.HexColor(st["stroke"]), strokeWidth=max(0.6, 2 * s))
    out.moveTo(*T(5, 27.67))
    out.lineTo(*T(5, 7))
    out.curveTo(*T(5, 5.34), *T(6.34, 4), *T(8, 4))
    out.lineTo(*T(64, 4))
    out.curveTo(*T(65.66, 4), *T(67, 5.34), *T(67, 7))
    out.lineTo(*T(67, 27.67))
    out.curveTo(*T(67, 36.65), *T(63.97, 45.4), *T(58.35, 52.65))
    out.curveTo(*T(53, 60), *T(45.1, 65.4), *T(36, 68.2))
    out.curveTo(*T(26.9, 65.4), *T(19, 60), *T(13.6, 52.65))
    out.curveTo(*T(8.02, 45.39), *T(5, 36.64), *T(5, 27.67))
    out.closePath()
    for shp in (right, left, out):
        d.add(shp)
    tc = colors.HexColor(st["text"])
    big = 0.8 if score >= 100 else 1.0
    if label:
        d.add(String(*T(36, 37), str(int(score)), textAnchor="middle", fontName=rl_fonts()["bold"],
                     fontSize=28 * s * big, fillColor=tc))
        d.add(String(*T(36, 51), posture_level(score), textAnchor="middle", fontName=rl_fonts()["bold"],
                     fontSize=11 * s, fillColor=tc))
    else:
        d.add(String(*T(36, 45), str(int(score)), textAnchor="middle", fontName=rl_fonts()["bold"],
                     fontSize=32 * s * big, fillColor=tc))


def rl_posture_gauge(score: int, width: float = 110):
    from reportlab.graphics.shapes import Drawing, ArcPath, Circle, String
    from reportlab.lib import colors
    k = width / 200.0
    h = 172 * k
    d = Drawing(width, h)
    st = POSTURE_STYLE[posture_level(score)]
    cx, cy, r = 100 * k, h - 100 * k, 80 * k
    track = ArcPath(strokeColor=colors.HexColor("#cbd4d8"), strokeWidth=14 * k, fillColor=None, strokeLineCap=1)
    track.addArc(cx, cy, r, -30, 210, moveTo=1)
    d.add(track)
    f = max(0.0, min(1.0, score / 100.0))
    if f > 0:
        val = ArcPath(strokeColor=colors.HexColor(st["fill"]), strokeWidth=14 * k, fillColor=None, strokeLineCap=1)
        val.addArc(cx, cy, r, 210 - 240 * f, 210, moveTo=1)
        d.add(val)
    else:
        d.add(Circle(cx + r * math.cos(math.radians(210)), cy + r * math.sin(math.radians(210)), 7 * k,
                     fillColor=colors.HexColor(st["fill"]), strokeColor=None))
    sc = 1.15 * k
    _rl_shield(d, cx - 36 * sc, (h - 98 * k) - 37 * sc, sc, score, label=True)
    gy = cy + r * math.sin(math.radians(210)) - 24 * k
    for ang, txt in ((210, "0"), (-30, "100")):
        d.add(String(cx + r * math.cos(math.radians(ang)), gy, txt, textAnchor="middle", fontName=rl_fonts()["regular"],
                     fontSize=12 * k, fillColor=colors.HexColor("#5b6475")))
    return d


def rl_posture_badge(score: int, width: float = 74, height: float = 20):
    """Small shield plus level text for PDF table cells."""
    from reportlab.graphics.shapes import Drawing, String
    from reportlab.lib import colors
    d = Drawing(width, height)
    s = height / 74.0
    _rl_shield(d, 0, 0, s, score, label=False)
    lvl = posture_level(score)
    d.add(String(72 * s + 4, height / 2 - 3, lvl, fontName=rl_fonts()["medium"], fontSize=8,
                 fillColor=colors.HexColor(POSTURE_STYLE[lvl]["ink"])))
    return d


def report_banners(m: dict) -> List[str]:
    out = []
    if m.get("sanitized"):
        out.append("SANITIZED: tenant, cloud, virtual service, host, IP, certificate, policy and API path "
                   "identifiers are replaced with consistent placeholders.")
    if m.get("tls_verification") is False:
        out.append("WARNING: controller certificate verification was disabled (--insecure) for this run.")
    return out


# --------------------------------------------------------------------------
# Sanitization (consistent pseudonymization)
# --------------------------------------------------------------------------

SAFE_NAMES = {"admin", "Default-Cloud", "Default-Group", "*", "?", "none", "n/a", ""}
API_KEEP_SEGMENT = re.compile(r"^(api|apis|rest|graphql|services|odata|v\d+|\{id\}|)$", re.I)
COMMON_TLDS = ("com|net|org|edu|gov|mil|int|io|co|us|uk|ca|de|fr|jp|au|in|cn|nl|se|ch|it|es|be|eu|info|biz|"
               "cloud|app|dev|ai|tech|online|site|lab|local|internal|intranet|corp|lan|home|test|localdomain|"
               "priv|private|domain|ad|mgmt|svc")
FQDN_RE = re.compile(r"(?<![\w.@/-])(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:" + COMMON_TLDS +
                     r")(?![\w-])", re.I)
IPV4_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|"
                     r"(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,5})?)(?![0-9A-Fa-f:])")
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
UUID_RE = re.compile(r"\b[a-z]+-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)


class Sanitizer:
    """Replaces identifying values with stable placeholders so the report keeps its meaning.

    The same real value always becomes the same placeholder (vs-03 is the same virtual service in every
    table, finding and CSV). Avi built-in names (admin tenant, Default-Cloud, System-* objects), CRS
    versions, ciphers, TLS versions, counts, dates and compliance data are kept."""

    def __init__(self, keep_paths: bool = False):
        self.keep_paths = keep_paths
        self.map: Dict[str, str] = {}
        self.segmap: Dict[str, str] = {}
        self.counters: Counter = Counter()
        self._rx = None
        self.people: Dict[str, str] = {}

    # Policy text is written by the customer, so it is removed or replaced by field instead of by pattern.
    def _person(self, name: Any, kind: str = "person") -> str:
        k = f"{kind}:{str(name).strip().casefold()}"
        if k not in self.people:
            self.people[k] = self._new(kind)
        return self.people[k]

    def _decision(self, d: Optional[dict]) -> Optional[dict]:
        if d:
            d = dict(d)
            if "reason" in d:
                d["reason"] = "[redacted]"
            if "approver" in d:
                d["approver"] = self._person(d["approver"])
        return d

    def scrub_policy(self, report: dict) -> dict:
        g = report.get("governance")
        if not g:
            return report
        for x in g["notes"]:  # may name a service that is not in this run
            if x["vs"] != "All":
                self.token(x["vs"], "vs")
        for x in report["risk"]["findings"] + report["executive_summary"]["critical_findings"] + g["not_applicable"]:
            x["decision"] = self._decision(x["decision"])
        g["policy_name"] = "[redacted]" if g["policy_name"] else ""
        return report

    def _new(self, kind: str, fmt: str = "{kind}-{n:02d}") -> str:
        self.counters[kind] += 1
        return fmt.format(kind=kind, n=self.counters[kind])

    def token(self, real: Any, kind: str, fmt: str = "{kind}-{n:02d}") -> Any:
        if real is None or not isinstance(real, str):
            return real
        r = real.strip()
        if r in SAFE_NAMES or r.startswith(("System-", "Default-")):
            return real
        if r not in self.map:
            self.map[r] = self._new(kind, fmt)
            self._rx = None
        return self.map[r]

    def host(self, h: Optional[str]) -> Optional[str]:
        if not h:
            return h
        h = h.strip().rstrip(".")
        if h in self.map:
            return self.map[h]
        if IPV4_RE.fullmatch(h) or IPV6_RE.fullmatch(h):
            return self.ip(h)
        if h.startswith("*."):
            base = self.token(h[2:], "domain", "{kind}-{n:02d}.example")
            self.map[h] = f"*.{base}"
            self._rx = None
            return self.map[h]
        if "." not in h:
            return self.token(h, "name")
        return self.token(h, "host", "{kind}-{n:02d}.example")

    def ip(self, addr: Optional[str]) -> Optional[str]:
        if not addr:
            return addr
        if addr in self.map:
            return self.map[addr]
        try:
            import ipaddress
            kind = "ip-private" if ipaddress.ip_address(addr).is_private else "ip-public"
        except ValueError:
            kind = "ip"
        return self.token(addr, kind)

    def api_path(self, p: Optional[str]) -> Optional[str]:
        if not p or self.keep_paths or p in self.map:
            return self.map.get(p, p) if p else p
        segs = []
        for seg in p.split("/"):
            if API_KEEP_SEGMENT.match(seg):
                segs.append(seg)
            else:
                if seg not in self.segmap:
                    self.segmap[seg] = self._new("res")
                segs.append(self.segmap[seg])
        self.map[p] = "/".join(segs)
        self._rx = None
        return self.map[p]

    # -- collection -------------------------------------------------------
    def learn(self, report: dict, facts_list: List[dict]) -> None:
        m = report["meta"]
        self.map[m["controller"]] = "https://controller.example"
        ch = urlparse(m["controller"]).hostname
        if ch:
            self.map[ch] = "controller.example"
        for t in m.get("tenants", []):
            if t != "All Tenants":
                self.token(t, "tenant")
        for c in m.get("clouds", []):
            if c != "All Clouds":
                self.token(c, "cloud")
        for f in facts_list:
            self.token(f["tenant"], "tenant")
            self.token(f["cloud"], "cloud")
            self.token(f["name"], "vs")
            self.token(f["uuid"], "uuid")
            self.ip(f.get("vip"))
            self.token(f["crypto"].get("name"), "sslprofile")
            for c in f["certs"]:
                self.token(c.get("name"), "cert")
                self.token(c.get("uuid"), "uuid")
                if c.get("cn"):
                    self.host(c["cn"])
                self.token(c.get("issuer"), "issuer")
            w = f.get("waf") or {}
            self.token(w.get("policy"), "wafpolicy")
            for g in w.get("rule_groups") or []:
                self.token(g["name"], "wafgroup")
            self.token((f.get("bot") or {}).get("policy"), "botpolicy")
            d = f.get("ddos") or {}
            self.token(d.get("network_security_policy"), "nsp")
            for lim in d.get("rate_limiters", []):
                if lim.startswith("httppolicy:"):
                    hp, _, rule = lim.split(":", 1)[1].partition("/")
                    self.token(hp, "httppolicy")
                    self.token(rule, "rule")
            lg = f.get("logging") or {}
            self.token(lg.get("analytics_profile"), "analyticsprofile")
            if lg.get("streaming_target"):
                self.host(lg["streaming_target"])
            for pool in f["backend"]["pools"]:
                self.token(pool, "pool")
            for e in (f.get("api") or {}).get("endpoints", []) or []:
                self.api_path(e["path"])

    # -- application ------------------------------------------------------
    def _regex(self):
        if self._rx is None:
            keys = sorted((k for k in self.map if k), key=len, reverse=True)
            self._rx = re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(k) for k in keys) + r")(?![\w-])") \
                if keys else None
        return self._rx

    def text(self, t: str) -> str:
        rx = self._regex()
        if rx:
            t = rx.sub(lambda mt: self.map[mt.group(0)], t)
        t = EMAIL_RE.sub("user@example.invalid", t)
        t = UUID_RE.sub(lambda mt: self.token(mt.group(0), "uuid"), t)
        t = IPV4_RE.sub(lambda mt: self.ip(mt.group(0)), t)
        t = IPV6_RE.sub(lambda mt: self.ip(mt.group(0)) if mt.group(0).count(":") >= 2 else mt.group(0), t)
        t = FQDN_RE.sub(lambda mt: self.host(mt.group(0)), t)
        return t

    def apply(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.text(obj)
        if isinstance(obj, list):
            return [self.apply(x) for x in obj]
        if isinstance(obj, dict):
            return {(self.text(k) if isinstance(k, str) else k): self.apply(v) for k, v in obj.items()}
        return obj

    def sanitize_report(self, report: dict, facts_list: List[dict]) -> dict:
        self.learn(report, facts_list)
        report = self.scrub_policy(report)
        for a in report.get("application_security", []):  # names the customer gave to their own rules
            for g in a["waf"].get("rule_groups") or []:
                g["rule_names"] = {i: "[custom rule]" for i in g["rule_names"]}
            for x in a["waf"].get("rule_hits") or []:
                if x["custom"]:
                    x["name"] = "[custom rule]"
                    x["group"] = self.token(x["group"], "wafgroup") if x["group"] else ""
            for x in (a["waf"].get("sources") or {}).get("client_location") or []:
                # Country codes stay; a location the customer named in a geo database does not
                if not re.fullmatch(r"[A-Z]{2}|Internal|Unknown", x["value"]):
                    x["value"] = self.token(x["value"], "location")
        for r in (report.get("software") or {}).get("rows", []):
            for n in r["engines"]:
                self.token(n, "se")
        for name, tenant in (report.get("history") or {}).pop("names", []):
            self.token(name, "vs")
            self.token(tenant, "tenant")
        out = self.apply(report)
        out["meta"]["sanitized"] = True
        out["meta"]["sanitization"] = {
            "replaced": self.summary(),
            "kept": "Avi built-in names (admin, Default-Cloud, System-*), CRS versions, ciphers, TLS versions, "
                    "PQC groups, counts, scores, dates and compliance mappings",
            "api_paths": "kept" if self.keep_paths else "segments replaced (api, vN, {id} kept)",
        }
        return out

    def summary(self) -> Dict[str, int]:
        """Count of replaced identifiers by kind (for the report metadata)."""
        out = {("api_path_segment" if k == "res" else k.replace("-", "_")): n for k, n in self.counters.items()}
        out["api_path"] = sum(1 for r in self.map if r.startswith("/"))
        out["controller"] = 1
        return dict(sorted((k, v) for k, v in out.items() if v))

    def key(self) -> Dict[str, str]:
        """Placeholder -> real value (keep private; never share with the sanitized report)."""
        k = {v: r for r, v in self.map.items()}
        k.update({v: f"(path segment) {r}" for r, v in self.segmap.items()})
        k.update({v: r.replace("person:", "(person) ", 1).replace("ticket:", "(ticket) ", 1)
                  for r, v in self.people.items()})
        return dict(sorted(k.items()))


def write_private(path: str, text: str) -> None:
    """Create a file readable only by the current user."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def write_json(report: dict, path: str) -> None:
    out = dict(report)
    if out.get("meta", {}).get("brand_logo"):  # never write a local filesystem path into the report data
        out["meta"] = dict(out["meta"], brand_logo=os.path.basename(out["meta"]["brand_logo"]))
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2, default=str)


def write_tracking_csvs(report: dict, w: Callable) -> None:
    """Risk register, policy notes and history files. w(name, header, rows) writes one CSV."""
    if report.get("governance"):
        g = report["governance"]
        rows = []
        for f in report["risk"]["findings"] + [dict(n, residual_risk="N/A") for n in g["not_applicable"]]:
            d = f["decision"] or {}
            what = ("Not applicable" if f["residual_risk"] == "N/A" else
                    f"Set to {f['residual_risk']}" if f["decision"] is not None else "")
            rows.append([f["check_id"], f["title"], f["vs"], f["severity"], f["residual_risk"], what,
                         "N/A" if f["residual_risk"] == "N/A" else _framework_result(f), d.get("reason", ""),
                         d.get("approver", ""), d.get("review_by", "")])
        w("risk_register", ["check_id", "title", "virtual_service", "technical_severity", "residual_risk",
                            "customer_decision", "framework_result", "reason", "approver", "review_by"], rows)
        w("risk_policy_notes", ["status", "check_id", "virtual_service", "policy_section", "rule", "note"],
          [[i["kind"], i["check_id"], i["vs"], i["section"], i["rule"], i["note"]] for i in g["notes"]])
    h = report.get("history")
    if h:
        fws = [k for k in FRAMEWORKS if any(k in x["alignment"] for x in h["trend"])]
        w("history", ["generated_utc", "report_id", "posture_score", "pqc_score"] + [x.lower() for x in SEVERITY_ORDER]
          + ["virtual_services"] + [f"{FRAMEWORKS[k]} alignment_pct" for k in fws] + ["notes"],
          [[x["generated"], x["report_id"], x["score"], x["pqc"]] + [x["severity_counts"][q] for q in SEVERITY_ORDER]
           + [x["services"]] + [x["alignment"].get(k) for k in fws] + ["; ".join(x["notes"])] for x in h["trend"]])
        rows = [[f["change"], f["check_id"], f["title"], f["vs"], f["severity"], f["residual_risk"], f["first_seen"],
                 f["open_since"], f["days_open"]] for f in report["risk"]["findings"]]
        for label, items in (("Resolved", h["resolved"]), ("Passing after rule change", h["rule_changed_passing"]),
                             ("Ruled not applicable", h["ruled_out"])):
            rows += [[label, x["check_id"], x["title"], x["vs"], x["severity"], "", "", x["open_since"], ""] for x in items]
        w("changes", ["change", "check_id", "title", "virtual_service", "severity", "residual_risk", "first_seen",
                      "open_since", "days_open"], rows)


def write_csvs(report: dict, outdir: str, stem: str) -> List[str]:
    files = []

    def w(name, header, rows):
        p = os.path.join(outdir, f"{stem}_{name}.csv")
        with open(p, "w", newline="", encoding="utf-8") as fh:
            cw = csv.writer(fh)
            cw.writerow(header)
            cw.writerows(rows)
        files.append(p)

    w("findings", ["severity", "check_id", "title", "category", "virtual_service", "tenant", "evidence",
                   "frameworks", "remediation", "residual_risk", "control_effectiveness", "documentation"],
      [[f["severity"], f["check_id"], f["title"], f["category"], f["vs"], f["tenant"], f["evidence"],
        "; ".join(f"{FRAMEWORKS[k]}: {v}" for k, v in f["frameworks"].items()), f["remediation"],
        f["residual_risk"], f["control_effectiveness"], (doc_link(f["check_id"], report["meta"]["controller_version"]) or {}).get("url", "")]
       for f in report["risk"]["findings"]])
    scores = report["risk"]["vs_scores"]
    w("vs_inventory", ["virtual_service", "tenant", "cloud", "vip", "ports", "app_type", "posture_score",
                       "posture_level",
                       "tls_versions", "pqc_readiness", "waf_mode", "bot", "api_endpoints"],
      [[i["name"], i["tenant"], i["cloud"], i["vip"], " ".join(i["ports"]), i["app_type"],
        scores[i["name"]]["score"], scores[i["name"]]["level"],
        " ".join(next((v["tls_versions"] for v in report["cryptographic_posture"]["virtual_services"]
                       if v["vs"] == i["name"]), []) or []),
        next((v["pqc"]["level"] for v in report["cryptographic_posture"]["virtual_services"]
              if v["vs"] == i["name"]), "n/a"),
        next((a["waf"].get("mode", "none") if a["waf"].get("present") else
              ("none" if a["waf"].get("applicable") else "n/a")
              for a in report["application_security"] if a["vs"] == i["name"]), ""),
        next((a["bot"].get("policy") or "none" for a in report["application_security"] if a["vs"] == i["name"]), ""),
        next((a["api"].get("total", 0) if a["api"].get("applicable") else "n/a"
              for a in report["application_security"] if a["vs"] == i["name"]), "")]
       for i in report["inventory"]])
    rows = []
    for v in report["cryptographic_posture"]["virtual_services"]:
        for c in v["ciphers"] or []:
            rows.append([v["vs"], v["profile"], c["name"], "TLS1.3" if c["tls13"] else "TLS1.2-",
                         c["kex"], c["enc"], c["strength"], c["fips_approved"], c["cnsa1_suite"], c["cnsa2_suite"],
                         c["pfs"], c["notes"]])
    w("cipher_inventory", ["virtual_service", "ssl_profile", "cipher", "protocol", "key_exchange", "encryption",
                           "strength", "fips_approved", "cnsa1", "cnsa2_suite", "forward_secrecy", "notes"], rows)
    w("certificates", ["name", "common_name", "issuer", "algorithm", "key_size", "curve", "mldsa", "signature",
                       "not_after", "days_to_expiry", "expiry_status", "cnsa1_key", "cnsa2_key", "self_signed",
                       "used_by"],
      [[c["name"], c["cn"], c["issuer"], c["algorithm"], c["key_size"], c["curve"], c["mldsa_level"],
        c["signature_algorithm"], c["not_after"], c["days_to_expiry"], c["expiry_status"], c["cnsa1_key"],
        c["cnsa2_key"], c["self_signed"], " ".join(c["used_by"])]
       for c in report["cryptographic_posture"]["certificates"]])
    rows = []
    for a in report["application_security"]:
        for e in (a["api"].get("endpoints") or []):
            rows.append([a["vs"], e["path"], e["method"], e["classification"], e["hits"], e["auth_signal"],
                         e["sensitive_data"], a["api"]["source"]])
    w("api_inventory", ["virtual_service", "path", "method", "classification", "hits", "auth_signal",
                        "sensitive_data", "source"], rows)
    w("waf_rule_matches", ["virtual_service", "waf_policy", "waf_mode", "rule_id", "attack_type", "rule_name", "rule_group",
                           "matches", "logged_only"],
      [[a["vs"], a["waf"]["policy"], a["waf"]["mode"], x["rule_id"], x["attack"], x["name"], x["group"], x["hits"], x["log_only"]]
       for a in report["application_security"] for x in a["waf"].get("rule_hits") or []])
    w("waf_sources", ["virtual_service", "type", "source", "requests_blocked", "requests_let_through"],
      [[a["vs"], f, x["value"], x["rejected"], x["flagged"]] for a in report["application_security"]
       for f, items in (a["waf"].get("sources") or {}).items() for x in items])
    w("compliance_matrix", ["framework", "status", "alignment_pct", "passed", "failed", "gap_check", "control",
                            "severity", "affected_vs", "evidence_needed", "mapping_level"],
      [[r["framework"], r["status"], r["alignment_pct"], r["passed"], r["failed"], g["check_id"], g["control"],
        g["severity"], " ".join(sorted(set(g["vs"]))), g.get("evidence_needed", ""), g.get("level", "")]
       for k, r in report["compliance_mapping"].items()
       for g in (r["gaps"] + [dict(x, severity="Needs evidence", level=mapping_level(x["check_id"], k))
                              for x in r["needs_evidence"]] + r["recommendations"]
                 or [{"check_id": "", "control": "", "severity": "", "vs": []}])])
    write_tracking_csvs(report, w)
    return files


def md(x: Any) -> str:
    """Escape untrusted text for Markdown: neutralize HTML and link/emphasis syntax."""
    t = str("" if x is None else x).replace("\r", " ").replace("\n", " ")
    t = t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\`*_\[\]|])", r"\\\1", t)  # [ ] escaped: no links/images; HTML already neutralized


def _md_table(header: List[str], rows: List[List[Any]]) -> str:
    def cell(x):
        return md(x)
    out = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    out += ["| " + " | ".join(cell(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def _md_projects(report: dict) -> List[str]:
    rows = [[_cell_text(c) for c in r] for r in project_rows(build_projects(report))]
    return ["## Recommended projects", "", _md_table(PROJECT_HEADER, rows), "", f"*{md(EFFORT_NOTE)}*", ""]


def _md_scores(es: dict) -> List[str]:
    out = [f"**Security posture: {es['overall_score']}/100 ({es['overall_level']})**"]
    if es.get("pqc_score") is not None:
        out += ["", f"**PQC readiness: {es['pqc_score']}/100 ({es['pqc_level']})**"]
    return out


def _framework_result(f: dict) -> str:
    n = Counter(f["framework_results"].values())
    if len(n) == 1:
        return next(iter(n))
    return ", ".join(f"{k}: {c}" for k, c in sorted(n.items()))


def build_governance_view(report: dict) -> Optional[Dict[str, Any]]:
    """Customer decisions, shared by the HTML, PDF and Markdown writers. None without a policy."""
    g = report.get("governance")
    if not g:
        return None
    rank = SEVERITY_ORDER.index
    fnd = sorted(report["risk"]["findings"], key=lambda f: (rank(f["residual_risk"]), f["check_id"], f["vs"]))
    name = lambda f: f"{f['check_id']} {f['title']}"  # noqa: E731
    due = sum(1 for n in g["notes"] if n["kind"] == "Review due")
    tiles = [(g["lowered"], None, "Findings rated lower by the customer"),
             (g["raised"], None, "Findings rated higher by the customer"),
             (len(g["not_applicable"]), None, "Findings marked not applicable")]
    count = Counter(f["residual_risk"] for f in fnd)
    stack = {"title": f"Findings by residual risk (total {len(fnd)})",
             "parts": [(s, count[s], SEV_COLOR[s]) for s in SEVERITY_ORDER if s != "Info" or count[s]]}
    tables = []

    def add(title, cols, items):
        """cols: (header, width, value(item), optional). An optional column shows only when some item fills it."""
        cols = [c for c in cols if not c[3] or any(c[2](x) for x in items)]
        if items:
            tables.append({"title": title, "header": [c[0] for c in cols], "widths": [c[1] for c in cols],
                           "rows": [[c[2](x) for c in cols] for x in items]})

    given = [("Reason", 2.2, lambda x: x["decision"].get("reason", ""), True),
             ("Approver", 1.1, lambda x: x["decision"].get("approver", ""), True),
             ("Review by", 0.85, lambda x: x["decision"].get("review_by", ""), True)]
    add("Residual Risk Set by the Customer",
        [("Finding", 2.1, name, False), ("Virtual service", 1.15, lambda f: f["vs"], False),
         ("Technical severity", 0.85, lambda f: {"sev": f["severity"]}, False),
         ("Residual risk", 0.8, lambda f: {"sev": f["residual_risk"]}, False)] + given,
        [f for f in fnd if f["decision"] is not None])
    add("Marked Not Applicable",
        [("Finding", 2.1, name, False), ("Virtual service", 1.15, lambda n: n["vs"], False),
         ("Technical severity", 0.85, lambda n: {"sev": n["severity"]}, False),
         ("Frameworks affected", 1.6, lambda n: ", ".join(FRAMEWORKS[k] for k in n["frameworks"]), True)] + given,
        sorted(g["not_applicable"], key=lambda n: (rank(n["severity"]), n["check_id"], n["vs"])))
    add("Notes on the Policy File",
        [("Status", 0.85, lambda n: n["kind"], False), ("Check", 0.7, lambda n: n["check_id"], False),
         ("Virtual service", 1.2, lambda n: n["vs"], False),
         ("Rule", 1.3, lambda n: f"{n['section']} {n['rule']}", False), ("Note", 3.6, lambda n: n["note"], False)],
        g["notes"])
    score, with_na = report["executive_summary"]["overall_score"], g["score_with_not_applicable"]
    lead = ("Decisions the customer recorded for this assessment. Residual risk is the customer's own rating. It sets the "
            "order of the remediation plan and does not change a technical severity, the score or a framework result.")
    if g["results_excluded"]:
        lead += (f" {g['results_excluded']} result(s) marked not applicable are left out of the score and the frameworks; "
                 + ("the score would be the same with them." if with_na == score else
                    f"with them the score would be {with_na} instead of {score}."))
    if due:
        lead += f" {due} decision(s) have reached their review date and stay in effect."
    return {"lead": lead, "tiles": tiles, "stack": stack, "tables": tables, "summary_tables": tables[:2]}


def _cell_text(c: Any) -> str:
    return str(c.get("as", c.get("sev", c.get("effort", c.get("badge", c.get("t", "")))))) if isinstance(c, dict) else str(c)


def _md_governance(report: dict, summary: bool) -> List[str]:
    v = build_governance_view(report)
    if not v:
        return []
    L = ["", "## Risk governance" if summary else "## 6. Risk Governance", "", md(v["lead"]), ""]
    L += [f"- {md(label)}: **{n}**" for n, _, label in v["tiles"]]
    for t in (v["summary_tables"] if summary else v["tables"]):
        L += ["", f"### {md(t['title'])}", ""]
        L.append(_md_table(t["header"], [[_cell_text(c) for c in r] for r in t["rows"]]) if t["rows"] else "None.")
    return L


TREND_SERIES = [("score", "Security posture", "#0079ad"), ("pqc", "PQC readiness", "#c44f00")]


def _trend_points(rows: List[dict]) -> List[Tuple[str, str, List[Tuple[int, int]]]]:
    name = rows[0].get("score_label") if rows else None  # a platform report has a score of its own
    return [(name if name and k == "score" else label, col, [(i, r[k]) for i, r in enumerate(rows) if r[k] is not None]) for k, label, col in TREND_SERIES]


def build_history_view(report: dict) -> Optional[Dict[str, Any]]:
    """'Changes Since Last Assessment', shared by the HTML, PDF and Markdown writers. None when there is nothing to compare with."""
    h = report.get("history")
    if not h:
        return None
    number = 7 if report.get("governance") else 6
    skipped = ", ".join(f"{n} {k}" for k, n in h["skipped"].items())
    skip_note = f" Not compared: {skipped}." if skipped else ""
    title = "Changes Since the Baseline" if h.get("baseline") else "Changes Since Last Assessment"
    if h.get("baseline") and not h["compared"]:
        return {"number": number, "title": title, "tiles": [], "tables": [], "summary_tables": [], "rows": [],
                "lead": f"The baseline report cannot be compared with this one: {', '.join(h['skipped'])}. Both need the same "
                        "controller and report type or baseline, and older reports the same frameworks."}
    if not h["compared"]:
        return {"number": number, "title": title, "tiles": [], "tables": [], "summary_tables": [], "rows": [],
                "lead": "No earlier comparable report was found, so this run is the starting point. Comparable reports "
                        "have the same controller and report type or baseline." + skip_note}
    fnd, ch = report["risk"]["findings"], h["changes"]
    plat = report["meta"]["report_type"] == "platform"
    score_name = "Platform Security Score" if plat else "Security Posture Score"
    prev, cur = h["trend"][-2], h["trend"][-1]
    name = lambda f: f"{f['check_id']} {f['title']}"  # noqa: E731
    lead = ((f"Compared with the baseline from {prev['generated']} UTC, not with reports made in between. The " if
             h.get("baseline") else
             f"Compared with {h['compared']} earlier report(s). The previous one is from {prev['generated']} UTC. The ")
            + f"{score_name} went from {prev['score']} to {cur['score']}")
    s = h["same_services"]
    if s and (s["before"], s["after"]) != (prev["score"], cur["score"]):
        lead += f"; on the {s['services']} service(s) in both runs it went from {s['before']} to {s['after']}"
    lead += (". A finding counts as resolved only when the same check ran again on the same service and passed."
             + skip_note)
    tiles = [(ch["New"], None, "New findings"), (ch["Reopened"], None, "Reopened findings"),
             (len(h["resolved"]), None, "Resolved findings"), (ch["Still open"], None, "Still open")]
    rows = h["trend"][-HISTORY_SHOWN:]
    tables = []

    def add(title, header, widths, body):
        if body:
            tables.append({"title": title, "header": header, "widths": widths, "rows": body})

    changed = [f for f in fnd if f["change"] in ("New", "Reopened", "Rule changed")]
    order = {"Reopened": 0, "New": 1, "Rule changed": 2}
    changed.sort(key=lambda f: (order[f["change"]], SEVERITY_ORDER.index(f["severity"]), f["check_id"], f["vs"]))
    add("New and Reopened Findings", ["Change", "Severity", "Finding", "Virtual service", "First seen"],
        [0.9, 0.8, 3.0, 1.4, 1.0],
        [[f["change"], {"sev": f["severity"]}, name(f), f["vs"], f["first_seen"]] for f in changed])
    add("Resolved Findings", ["Severity", "Finding", "Virtual service", "Open since", "Last seen open"],
        [0.8, 3.0, 1.4, 1.0, 1.0],
        [[{"sev": x["severity"]}, name(x), x["vs"], x["open_since"], x["last_open"]] for x in h["resolved"]])
    oldest = sorted((f for f in fnd if f["days_open"] and SEVERITY_ORDER.index(f["residual_risk"]) < 2),
                    key=lambda f: (-f["days_open"], SEVERITY_ORDER.index(f["residual_risk"]), f["check_id"], f["vs"]))[:15]
    add("Critical and High Findings Open Longest",
        ["Residual risk", "Finding", "Virtual service", "Open since", "Days open"], [0.9, 3.0, 1.4, 1.0, 0.8],
        [[{"sev": f["residual_risk"]}, name(f), f["vs"], f["open_since"], f["days_open"]] for f in oldest])
    trend = {"title": "Assessment History" + (f" (latest {len(rows)} of {len(h['trend'])} runs)"
                                              if len(rows) < len(h["trend"]) else ""),
             "header": ["Report (UTC)", "Posture", "PQC", "Critical", "High", "Medium", "Low", "Services",
                        "What to know when comparing"],
             "widths": [1.15, 0.65, 0.5, 0.65, 0.5, 0.65, 0.5, 0.7, 2.6],
             "rows": [[r["generated"], r["score"], r["pqc"] if r["pqc"] is not None else "n/a"]
                      + [r["severity_counts"][x] for x in SEVERITY_ORDER[:4]] + [r["services"], "; ".join(r["notes"])]
                      for r in reversed(rows)]}
    tables.append(trend)
    first = h["trend"][0]
    add("Framework Alignment Over Time", ["Framework", f"First ({first['generated'][:10]})",
                                          f"Previous ({prev['generated'][:10]})", "This run", "Since previous"],
        [1.8, 1.1, 1.1, 1.0, 1.0],
        [[FRAMEWORKS[k], *(f"{r['alignment'][k]:g}%" if k in r["alignment"] else "n/a" for r in (first, prev, cur)),
          f"{cur['alignment'][k] - prev['alignment'][k]:+.1f}" if k in cur["alignment"] and k in prev["alignment"]
          else "n/a"] for k in FRAMEWORKS if k in cur["alignment"] or k in prev["alignment"]])
    add("Open When Last Assessed, Not Assessed Now", ["Virtual service", "Findings", "Last seen", "Why"],
        [1.3, 1.8, 0.9, 3.4],
        [[g["vs"], ", ".join(f"{n} {s}" for s, n in g["counts"].items()), g["last"], g["reason"]]
         for g in h["not_assessed"]])
    add("No Longer Failing Because the Rule Changed", ["Severity", "Finding", "Virtual service", "Last seen open"],
        [0.8, 3.2, 1.4, 1.2],
        [[{"sev": x["severity"]}, name(x), x["vs"], x["last_open"]] for x in h["rule_changed_passing"]])
    add("Closed by a Not Applicable Ruling", ["Severity", "Finding", "Virtual service", "Last seen open"],
        [0.8, 3.2, 1.4, 1.2],
        [[{"sev": x["severity"]}, name(x), x["vs"], x["last_open"]] for x in h["ruled_out"]])
    short = [dict(t, rows=t["rows"][:10], title=t["title"] + (f" (first 10 of {len(t['rows'])})"
                                                              if len(t["rows"]) > 10 else ""))
             for t in tables if t["title"].startswith(("New and", "Resolved", "Critical and"))]
    return {"number": number, "title": title, "lead": lead, "tiles": tiles, "tables": tables, "summary_tables": short,
            "rows": [dict(r, score_label="Platform security") for r in rows] if plat else rows}


def _spread(ends: List[Tuple[float, Any]], gap: float) -> Dict[Any, float]:
    """Move end labels apart so they never overlap."""
    out, last = {}, None
    for y, k in sorted(ends, key=lambda x: x[0]):
        y = y if last is None else max(y, last + gap)
        out[k] = last = y
    return out


def trend_svg(rows: List[dict]) -> str:
    """Posture and PQC scores per run, 0 to 100, with the posture level boundary lines."""
    if len(rows) < 2:
        return ""
    w, h_, left, right, top, bottom = 960, 230, 36, 170, 14, 28
    x = lambda i: left + (w - left - right) * i / (len(rows) - 1)  # noqa: E731
    y = lambda v: top + (h_ - top - bottom) * (1 - v / 100)  # noqa: E731
    out = [f"<svg viewBox='0 0 {w} {h_}' width='100%' role='img' aria-label='Scores by assessment' "
           f"style='font-family:Metropolis,Arial,sans-serif;display:block'>"]
    for v in (0, 50, 80, 100):
        out.append(f"<line x1='{left}' x2='{w - right}' y1='{y(v):.1f}' y2='{y(v):.1f}' stroke='#dde3e6'/>"
                   f"<text x='{left - 8}' y='{y(v) + 4:.1f}' text-anchor='end' font-size='12' fill='#5f6a70'>{v}</text>")
    step = max(1, -(-len(rows) // 8))
    for i, r in enumerate(rows):
        if (len(rows) - 1 - i) % step == 0:
            out.append(f"<text x='{x(i):.1f}' y='{h_ - 8}' text-anchor='middle' font-size='12' fill='#5f6a70'>"
                       f"{_h(r['generated'][:10])}</text>")
    series = [s for s in _trend_points(rows) if s[2]]
    ends = _spread([(y(p[-1][1]), label) for label, _, p in series], 17)
    for label, col, p in series:
        out.append(f"<polyline points='{' '.join(f'{x(i):.1f},{y(v):.1f}' for i, v in p)}' fill='none' "
                   f"stroke='{col}' stroke-width='2'/>")
        out += [f"<circle cx='{x(i):.1f}' cy='{y(v):.1f}' r='5' fill='{col}' stroke='#fff' stroke-width='2'>"
                f"<title>{_h(rows[i]['generated'])}: {_h(label)} {v}</title></circle>" for i, v in p]
        i, v = p[-1]
        out.append(f"<text x='{x(i) + 12:.1f}' y='{ends[label] + 4:.1f}' font-size='13' font-weight='500' "
                   f"fill='#2f3337'>{_h(label)} {v}</text>")
    return "".join(out) + "</svg>"


def _pdf_trend(rows: List[dict], avail: float, F: dict, C) -> List[Any]:
    from reportlab.graphics.shapes import Circle, Drawing, Line, PolyLine, String
    if len(rows) < 2:
        return []
    h_, left, right, top, bottom = 118, 20, 104, 8, 16
    d = Drawing(avail, h_)
    x = lambda i: left + (avail - left - right) * i / (len(rows) - 1)  # noqa: E731
    y = lambda v: bottom + (h_ - top - bottom) * v / 100  # noqa: E731
    for v in (0, 50, 80, 100):
        d.add(Line(left, y(v), avail - right, y(v), strokeColor=C("#dde3e6"), strokeWidth=0.6))
        d.add(String(left - 5, y(v) - 2.5, str(v), fontName=F["regular"], fontSize=7, fillColor=C("#5f6a70"),
                     textAnchor="end"))
    step = max(1, -(-len(rows) // 7))
    for i, r in enumerate(rows):
        if (len(rows) - 1 - i) % step == 0:
            d.add(String(x(i), 3, r["generated"][:10], fontName=F["regular"], fontSize=7, fillColor=C("#5f6a70"),
                         textAnchor="middle"))
    series = [s for s in _trend_points(rows) if s[2]]
    ends = _spread([(y(p[-1][1]), label) for label, _, p in series], 10)
    for label, col, p in series:
        if len(p) > 1:
            d.add(PolyLine([c for i, v in p for c in (x(i), y(v))], strokeColor=C(col), strokeWidth=1.4))
        for i, v in p:
            d.add(Circle(x(i), y(v), 2.8, fillColor=C(col), strokeColor=C("#ffffff"), strokeWidth=1))
        i, v = p[-1]
        d.add(String(x(i) + 7, ends[label] - 2.5, f"{label} {v}", fontName=F["medium"], fontSize=8,
                     fillColor=C(BRAND["ink"])))
    return [d]


def _md_history(report: dict, summary: bool) -> List[str]:
    v = build_history_view(report)
    if not v:
        return []
    L = ["", f"## {v['title'].capitalize()}" if summary else f"## {v['number']}. {v['title']}", "",
         md(v["lead"]), ""]
    L += [f"- {md(label)}: **{n}**" for n, _, label in v["tiles"]]
    for t in (v["summary_tables"] if summary else v["tables"]):
        L += ["", f"### {md(t['title'])}", "",
              _md_table(t["header"], [[_cell_text(c) for c in r] for r in t["rows"]])]
    return L


def write_markdown(report: dict, path: str) -> None:
    m, es = report["meta"], report["executive_summary"]
    L = [f"# {m['report_type_label']} Report: Avi Load Balancer",
         "", f"*Generated {m['generated_at']} by avi_security_report.py v{SCRIPT_VERSION}*", ""]
    L += [f"> **{md(b)}**" for b in report_banners(m)] + ([""] if report_banners(m) else [])
    L += [
         _md_table(["Controller", "Version", "Tenants", "Clouds", "Window", "FIPS mode", "Profile", "Frameworks"],
                   [[m["controller"], m["controller_version"], ", ".join(m["tenants"]), ", ".join(m["clouds"]),
                     m["duration_label"], m["fips_mode"], m["profile_label"], ", ".join(m.get("frameworks", []))]]),
         "", "## 1. Executive Summary", ""]
    L += [f"- {md(s)}" for s in es["summary"]]
    L += [""] + _md_scores(es) + ["",
          _md_table(SEVERITY_ORDER, [[es["severity_counts"][s] for s in SEVERITY_ORDER]]), ""] + \
        ["#" + x if x.startswith("## ") else x for x in _md_projects(report)] + ["### Critical findings", ""]
    L.append(_md_table(["Check", "VS", "Finding", "Evidence"],
                       [[f["check_id"], f["vs"], f["title"], f["evidence"]] for f in es["critical_findings"]])
             if es["critical_findings"] else "No critical findings.")
    L += ["", "### Compliance gaps", "",
          _md_table(["Framework", "Status", "Alignment", "Gaps"],
                    [[g["framework"], g["status"], f"{g['alignment_pct']}%" if g["alignment_pct"] is not None
                      else "n/a", g["gap_count"]] for g in es["compliance_gaps"]])]
    sw = software_table(report)
    if sw:
        L += ["", f"### {sw['title']}", "", _md_table(sw["header"], [[_cell_text(c) for c in r] for r in sw["rows"]]), "",
              f"*{md(sw['note'])}*"]
    cp = report["cryptographic_posture"]
    L += ["", "## 2. Cryptographic Posture", "", "### TLS version inventory", "",
          _md_table(["TLS version", "VS count", "Virtual services"],
                    [[k, len(v), ", ".join(v)] for k, v in sorted(cp["tls_version_inventory"].items())]),
          "", "### Cipher suite analysis", "",
          _md_table(["VS", "Profile", "Strong", "Legacy", "Weak", "Insecure", "Non-FIPS", "Requests over TLS 1.3 %"],
                    [[v["vs"], v["profile"], (v["cipher_counts"] or {}).get("strong", 0),
                      (v["cipher_counts"] or {}).get("legacy", 0), (v["cipher_counts"] or {}).get("weak", 0),
                      (v["cipher_counts"] or {}).get("insecure", 0), len(v["non_fips"] or []),
                      v["traffic"].get("pct_tls13", "n/a")] for v in cp["virtual_services"]]),
          "", "### PQC readiness", "",
          _md_table(["VS", "Readiness", "ML-KEM groups", "ML-DSA cert", "Requests over PQC connections %", "Notes"],
                    [[v["vs"], v["pqc"]["level"], ", ".join(p["group"] for p in v["pqc"]["pqc_groups"]) or "none",
                      ", ".join(v["pqc"]["cert_mldsa_levels"]) or "none", v["traffic"].get("pct_pqc_kex", "n/a"),
                      " ".join(v["pqc"]["notes"])] for v in cp["virtual_services"]]),
          "", "### PQC client compatibility", "",
          _md_table(["VS", "Warning", "Evidence", "What to do"], _advisory_rows(report, "pqc"))
          if _advisory_rows(report, "pqc") else "No client compatibility warnings.", "",
          f"ML-DSA certificate support by client, as of {CLIENT_SUPPORT_DATE}:", "",
          _md_table(["Client", "ML-DSA certificates", "Detail"], [list(x) for x in CLIENT_SUPPORT]),
          "", "### FIPS compliance status", "",
          f"Controller FIPS mode: **{cp['fips_mode']}**. " + FRAMEWORK_NOTES["FIPS3"], "",
          _md_table(["VS", "Non-FIPS ciphers"], [[v["vs"], ", ".join(v["non_fips"] or []) or "none"]
                                                 for v in cp["virtual_services"]]),
          "", "### Certificates", "",
          _md_table(["Certificate", "Key", "Signature", "Expires", "Days", "Status", "Used by"],
                    [[c["name"], f"{c['algorithm']} {c['key_size'] or c['mldsa_level'] or ''}",
                      c["signature_algorithm"], c["not_after"], c["days_to_expiry"], c["expiry_status"],
                      ", ".join(c["used_by"])] for c in cp["certificates"]])]
    L += ["", "## 3. Application Security"]
    for t in (waf_path_table(report), waf_top_table(report), *(waf_source_table(report, f) for f in WAF_SOURCE_FIELDS),
              waf_vpatch_table(report)):
        if t and t["rows"]:
            L += ["", f"### {t['title']}", "", _md_table(t["header"], [[_cell_text(c) for c in r] for r in t["rows"]])]
            L += ["", f"*{md(t['note'])}*"] if t.get("note") else []
    L += ["", "### WAF signature coverage", "",
          _md_table(["VS", "Policy", "Mode", "Paranoia", "CRS", "Coverage", "Disabled groups", "PSM/Learning",
                     "Events (pass/flag/reject)"],
                    [[a["vs"], a["waf"].get("policy", "none" if a["waf"].get("applicable") else "n/a"),
                      a["waf"].get("mode", ""), a["waf"].get("paranoia", ""), a["waf"].get("crs_version", ""),
                      f"{a['waf'].get('coverage_pct')}%" if a["waf"].get("coverage_pct") is not None else "",
                      ", ".join(a["waf"].get("groups_disabled", [])),
                      f"{a['waf'].get('positive_security_model', '')}/{a['waf'].get('learning', '')}"
                      if a["waf"].get("present") else "",
                      "/".join(str((a["waf"].get("waf_events") or {}).get(k, 0)) for k in
                               ("PASSED", "FLAGGED", "REJECTED")) if a["waf"].get("present") else ""]
                     for a in report["application_security"]]),
          *(["", "### WAF warnings (not scored)", "", _md_table(["VS", "Warning", "Evidence", "What to do"],
                                                                 _advisory_rows(report, "waf"))]
            if _advisory_rows(report, "waf") else []), "", "### API discovery results", ""]
    api_rows = [[a["vs"], a["api"]["source"] or "none", a["api"]["counts"].get("Active", 0),
                 a["api"]["counts"].get("Shadow", 0), a["api"]["counts"].get("Zombie", 0),
                 a["api"]["counts"].get("Orphan", 0), a["api"]["counts"].get("Discovered", 0),
                 len(a["api"]["unauthenticated"])] for a in report["application_security"]
                if a["api"].get("applicable")]
    L.append(_md_table(["VS", "Source", "Active", "Shadow", "Zombie", "Orphan", "Unclassified", "No-auth"], api_rows))
    L += ["", "### Endpoint security flags", ""]
    ep_rows = [[a["vs"], e["path"], e["method"], e["classification"], e["hits"], e["auth_signal"],
                e["sensitive_data"]] for a in report["application_security"] if a["api"].get("applicable")
               for e in a["api"]["endpoints"] if e["classification"] != "Active" or e["auth_signal"] == "none detected"]
    L.append(_md_table(["VS", "Path", "Method", "Class", "Hits", "Auth", "Sensitive"], ep_rows)
             if ep_rows else "No flagged endpoints.")
    L += ["", "### Bot and DDoS protections", "",
          _md_table(["VS", "Bot policy", "Detectors", "Rate limiters", "NSP", "DoS events"],
                    [[a["vs"], a["bot"].get("policy") or "none", a["bot"].get("detectors_enabled", 0),
                      ", ".join(a["ddos"]["rate_limiters"]) or "none", a["ddos"]["network_security_policy"] or "none",
                      a["ddos"].get("dos_attacks_in_window", "n/a")] for a in report["application_security"]])]
    if _advisory_rows(report, "logging"):
        L += ["", "### Logging warnings (not scored)", "",
              _md_table(["VS", "Warning", "Evidence", "What to do"], _advisory_rows(report, "logging"))]
    L += ["", "## 4. Compliance Mapping", "", f"*{md(LEVEL_NOTE)}*", ""]
    for r in report["compliance_mapping"].values():
        L += [f"### {r['framework']}: {r['status']} ({r['alignment_pct']}% aligned, {r['passed']} pass / "
              f"{r['failed']} fail)" if r["alignment_pct"] is not None else f"### {r['framework']}: not assessed"]
        if r["note"]:
            L.append(f"*{r['note']}*")
        if r.get("reference"):
            L += [""] + [f"- **{x['id']}**: {x['text']}" for x in r["reference"]]
        if r["gaps"]:
            L += ["", _md_table(["Check", r.get("requirement_label", "Control"), "Level", "Severity", "Gap", "Affected VS"],
                                [[g["check_id"], g["control"], g["level"], g["severity"], g["title"],
                                  ", ".join(sorted(set(g["vs"])))] for g in r["gaps"]])]
        if r["needs_evidence"]:
            L += ["", "**Needs your evidence** (neither passed nor failed)", "",
                  _md_table(["Check", r.get("requirement_label", "Control"), "Finding", "What to show", "Affected VS"],
                            [[g["check_id"], g["control"], g["title"], g["evidence_needed"],
                              ", ".join(sorted(set(g["vs"])))] for g in r["needs_evidence"]])]
        if r["recommendations"]:
            L += ["", "**Recommended, not required by this framework** (not counted in the alignment)", "",
                  _md_table(["Check", "Related " + r.get("requirement_label", "Control").lower(), "Severity", "Recommendation",
                             "Affected VS"], [[g["check_id"], g["control"], g["severity"], g["title"],
                                               ", ".join(sorted(set(g["vs"])))] for g in r["recommendations"]])]
        L.append("")
    rk = report["risk"]
    L += ["## 5. Risk Ratings and Remediation", "", "### Severity scoring by virtual service", "",
          _md_table(["VS", "Security posture", "Level"] + SEVERITY_ORDER[:4],
                    [[k, f"{v['score']}/100", v["level"]] + [v["counts"].get(s, 0) for s in SEVERITY_ORDER[:4]]
                     for k, v in sorted(rk["vs_scores"].items(), key=lambda x: x[1]["score"])]),
          "", "### Compliance-driven remediation priorities", "",
          _md_table(["Priority", "Severity", "Issue", "Affected", "Frameworks", "Recommended fix"],
                    [[p["priority"], p["severity"], f"{p['check_id']} {p['title']}", ", ".join(p["vs"]),
                      ", ".join(p["frameworks"]) or NO_FRAMEWORK, p["remediation"] + (
                          f" Documentation: {p['docs']['url']}" if p["docs"] else "")] for p in rk["remediation_plan"]]),
          "", "### All findings", "",
          _md_table(["Severity", "Check", "VS", "Evidence"],
                    [[f["severity"], f"{f['check_id']} {f['title']}", f["vs"], f["evidence"]] for f in rk["findings"]])]
    L += _md_governance(report, summary=False) + _md_history(report, summary=False)
    if report["data_gaps"]:
        L += ["", "## Appendix: data collection gaps", ""] + [f"- {md(g)}" for g in report["data_gaps"]]
    L += ["", "## Appendix: method", "",
          "Configuration is point-in-time at report generation. Traffic statistics (TLS versions, ciphers, key exchange, "
          "WAF events, URI paths, DoS metrics) cover the selected window and are limited by the controller's log "
          "retention. API authentication status derived from logs is heuristic (VS-level auth config, or 401/403 "
          "responses observed per endpoint) and should be verified."]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L) + "\n")


# --------------------------------------------------------------------------
# Report layout: assessment-report style shared by the full report and the executive summary
# --------------------------------------------------------------------------

BRAND = {
    "heading": "#005c8a", "link": "#0079ad", "ink": "#2f3337", "muted": "#6b767c", "alert": "#e02200",
    "card": "#fafcfd", "card_border": "#cbd4d8", "tile_border": "#bde8f1", "row": "#eef8fb",
    "bar": "#67a9cf", "track": "#cfe6ef", "navy": "#0c3550",
    "rule": ["#60a210", "#138370", "#008bac", "#007eac", "#165989", "#6a4b91"],
}
SEV_COLOR = {"Critical": "#c21d00", "High": "#e05a00", "Medium": "#d98b00", "Low": "#0079ad", "Info": "#6b767c",
             "PASS": "#4f9a1a"}
STATUS_COLOR = {"ok": "#4f9a1a", "warn": "#d98b00", "bad": "#e02200", "na": "#8c989d", "info": "#0079ad"}
ASSET_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")
FONT_FILES = {"light": "Metropolis-Light", "regular": "Metropolis-Regular", "medium": "Metropolis-Medium",
              "bold": "Metropolis-Bold"}
RLF = {"light": "Helvetica", "regular": "Helvetica", "medium": "Helvetica-Bold", "bold": "Helvetica-Bold"}
_FONTS_LOADED = [False]


def rl_fonts() -> Dict[str, str]:
    """Register the bundled Metropolis TrueType fonts with ReportLab (falls back to Helvetica)."""
    if not _FONTS_LOADED[0]:
        _FONTS_LOADED[0] = True
        try:
            from reportlab.pdfbase import pdfmetrics
            from reportlab.pdfbase.ttfonts import TTFont
            for k, n in FONT_FILES.items():
                fp = os.path.join(ASSET_DIR, "fonts", n + ".ttf")
                if os.path.exists(fp):
                    pdfmetrics.registerFont(TTFont(n, fp))
                    RLF[k] = n
        except Exception as e:  # missing reportlab or unreadable font: keep Helvetica
            LOG.debug("Font registration skipped: %s", e)
    return RLF


def html_font_css() -> str:
    import base64
    out = []
    for w, n in ((300, "Metropolis-Light"), (400, "Metropolis-Regular"), (500, "Metropolis-Medium"),
                 (700, "Metropolis-Bold")):
        fp = os.path.join(ASSET_DIR, "fonts", n + ".woff2")
        if os.path.exists(fp):
            with open(fp, "rb") as fh:
                b = base64.b64encode(fh.read()).decode()
            out.append(f"@font-face{{font-family:'Metropolis';font-weight:{w};font-style:normal;"
                       f"src:url(data:font/woff2;base64,{b}) format('woff2')}}")
    return "".join(out)


def _logo_data_uri(path: Optional[str]) -> Optional[str]:
    if not path or not os.path.exists(path):
        return None
    import base64
    ext = os.path.splitext(path)[1].lower().lstrip(".")
    mime = {"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "svg": "image/svg+xml"}.get(ext)
    if not mime:
        return None
    with open(path, "rb") as fh:
        return f"data:{mime};base64,{base64.b64encode(fh.read()).decode()}"


# Recommended projects: groups of checks presented as remediation workstreams (presentation only;
# scoring is unchanged and remains decremental per finding).
PROJECTS = [
    ("pqc", "Adopt Post-Quantum Cryptography", ["PQC-01", "PQC-02", "PQC-03", "PQC-04", "CRY-02"],
     "Traffic recorded today can be decrypted once large quantum computers exist (harvest now, decrypt later). "
     "Hybrid ML-KEM key exchange over TLS 1.3 protects sessions now; CNSA 2.0 targets ML-KEM-1024 and ML-DSA-87."),
    ("tls", "Retire Legacy TLS and Weak Ciphers", ["CRY-01", "CRY-03", "CRY-04", "CRY-05", "CRY-06", "CRY-07",
                                                   "CRY-08", "PLT-01"],
     "Deprecated protocol versions and weak cipher suites allow downgrade and decryption attacks and fail "
     "PCI-DSS, HIPAA and FIPS requirements for strong cryptography in transit."),
    ("cert", "Harden Certificates", ["CRT-01", "CRT-02", "CRT-03", "CRT-04", "CRT-05"],
     "Expired, weak or self-signed certificates cause outages and let attackers impersonate services. "
     "Key strength and signature hashes also determine CNSA and FIPS alignment."),
    ("waf", "Enforce Web Application Firewall Protection", ["WAF-01", "WAF-02", "WAF-03", "WAF-04", "WAF-05",
                                                             "WAF-06"],
     "Public web applications need automated attack detection (PCI-DSS 6.4.2). A policy that only logs, disabled rule groups "
     "and outdated rule sets leave known attacks unblocked. Virtual patches cover a known flaw while the application is fixed."),
    ("api", "Secure API Endpoints", ["API-01", "API-02", "API-03", "API-04", "AUT-01"],
     "Undocumented, deprecated and unauthenticated APIs are a leading cause of data exposure. A complete API "
     "inventory with enforced authentication closes those paths."),
    ("bot", "Strengthen Bot and DDoS Defenses", ["BOT-01", "DOS-01"],
     "Automated traffic drives credential stuffing, scraping and denial of service. Bot detection and rate "
     "limits protect availability and accounts."),
    ("transport", "Enforce Secure Transport", ["TRN-01", "TRN-02", "TRN-03", "BKD-01"],
     "Plaintext HTTP listeners, missing HSTS, unprotected cookies and unencrypted server-side traffic expose "
     "sessions and regulated data in transit."),
    ("logging", "Improve Logging and Visibility", ["LOG-01", "LOG-02", "GDP-01"],
     "Complete, retained and privacy-aware logs are required for incident response and audits (PCI-DSS 10, "
     "HIPAA 164.312(b), GDPR Art. 5 and 30)."),
]

# Checks that test a controller-wide setting: reported once as a controller tile, not as affected services.
CONTROLLER_LEVEL_CHECKS = {"PLT-01": ("Controller FIPS mode", "Disabled")}

# Which checks each curated project metric represents (by metric label)
METRIC_CHECKS = {
    "TLS services without ML-KEM key exchange": ("PQC-01",), "Below CNSA 2.0 level (ML-KEM-1024)": ("PQC-02",),
    "Without a usable ML-DSA-87 certificate": ("PQC-03",), "Requests over post-quantum connections (ML-KEM)": ("PQC-04",),
    "TLS services allowing TLS 1.1 or older": ("CRY-01",),
    "Insecure or weak cipher suites enabled": ("CRY-03", "CRY-04"), "Non-FIPS cipher suites enabled": ("CRY-05",),
    "Requests over TLS 1.1 or older": ("CRY-08",),
    "Expired certificates": ("CRT-01",), "Expiring within warning window": ("CRT-01",),
    "Weak keys or SHA-1/MD5 signatures": ("CRT-02", "CRT-03"), "Self-signed certificates": ("CRT-04",),
    "HTTP services without a WAF policy": ("WAF-01",), "WAF policies that log but do not block": ("WAF-02",),
    "Critical rule groups disabled": ("WAF-03",), "Rule set older than 12 months": ("WAF-04",),
    "Endpoints without an authentication signal": ("API-01",),
    "Shadow or Zombie APIs receiving traffic": ("API-02",), "Orphaned APIs": ("API-03",),
    "HTTP services without VS-level authentication": ("AUT-01",),
    "HTTP services without bot management": ("BOT-01",), "Services without rate limiting or DoS controls": ("DOS-01",),
    "Plaintext HTTP without HTTPS redirect": ("TRN-01",), "HSTS disabled": ("TRN-02",),
    "Cookie flags not enforced": ("TRN-03",), "Unencrypted backend pools": ("BKD-01",), "Encrypted pools that do not verify the server": ("BKD-01",),
    "Services logging errors only (non-significant logs off)": ("LOG-01",), "Services without external log streaming": ("LOG-02",),
    "Full logging without field masking": ("GDP-01",),
}

TERMS = [
    ("Security Posture Score", "0 to 100 per virtual service. Each service starts at 100 and loses points per open "
     "finding (Critical 15, High 7, Medium 2, Low 0.5, capped per severity). Low below 50, Medium 50 to 80, High "
     "above 80. Any Critical finding caps the score at 80. Findings about an existing WAF cost at most 10 points together."),
    ("PQC Readiness Score", "Average post-quantum readiness level of TLS services, scaled to 100: no TLS 1.3 = 0, "
     "TLS 1.3 only = 25, hybrid ML-KEM = 50, ML-KEM-1024 = 75, ML-KEM-1024 plus ML-DSA-87 certificate = 100."),
    ("ML-KEM", "Module-Lattice Key Encapsulation Mechanism (FIPS 203). Post-quantum key exchange; ML-KEM-1024 is "
     "the CNSA 2.0 parameter set."),
    ("Hybrid key exchange", "Combines a classical group (X25519, P-256, P-384) with ML-KEM, for example "
     "X25519MLKEM768, so the session stays secure if either algorithm holds."),
    ("ML-DSA", "Module-Lattice Digital Signature Algorithm (FIPS 204). Post-quantum certificate signatures; "
     "ML-DSA-87 is the CNSA 2.0 parameter set."),
    ("CNSA 1.0 / 2.0", "NSA Commercial National Security Algorithm suites. 2.0 adds post-quantum algorithms and "
     "requires TLS 1.3 with AES-256."),
    ("FIPS-approved cipher", "AES-based suites with ECDHE, DHE or TLS 1.3 key exchange. ChaCha20-Poly1305 and RSA "
     "key transport are not approved."),
    ("Forward secrecy", "Key exchange (ECDHE, DHE, TLS 1.3) that protects past sessions if the server key is later "
     "compromised."),
    ("Deprecated TLS", "SSLv3, TLS 1.0 and TLS 1.1. TLS 1.2 is the minimum for PCI-DSS and NIST SP 800-52r2."),
    ("Logged requests", "Percentages of traffic are counted from Avi application logs in the report window: one log entry per "
     "HTTP request, or per connection for services that are not HTTP. They show what clients did, not what the configuration "
     "allows. When a service logs only errors, they describe those entries and not all traffic."),
    ("Requests over post-quantum connections", "Share of logged requests whose TLS connection agreed its keys with ML-KEM. "
     "Offering ML-KEM is a server setting; a connection uses it only when the client supports it too. A low share with ML-KEM "
     "enabled therefore points to older clients, not to a wrong setting. Traffic on the other connections could be recorded "
     "today and decrypted once large quantum computers exist."),
    ("Mandated / Supporting / Recommended", "How a check relates to a framework. Mandated: the text asks for it. Supporting: it "
     "helps meet a requirement that does not name it. Recommended: good practice the framework does not ask for; it is listed "
     "but does not count in the alignment."),
    ("WAF evaluation, detection, enforcement", "Evaluation inspects a sample of the traffic and reports what it saw. Detection "
     "inspects all of it and logs matches. Only enforcement blocks requests."),
    ("Virtual patch", "A WAF rule that blocks attempts to exploit a known vulnerability until the application itself is fixed."),
    ("Active / Shadow / Zombie / Orphan API", "Active: documented and in use. Shadow: receiving traffic but not "
     "documented. Zombie: deprecated or older version still receiving traffic. Orphan: documented but unused."),
    ("Authentication signal", "VS-level authentication (JWT, SSO, SAML, LDAP, mTLS) or 401/403 responses observed "
     "for an endpoint. 'None detected' is a heuristic that should be verified."),
    ("CRS / paranoia level", "Core Rule Set version used by the WAF policy, and how aggressively its rules match "
     "(Low, Medium, High, Extreme)."),
    ("Positive security model", "Allow-list of expected request patterns learned or defined per application, "
     "used alongside signature rules."),
    ("Technical severity / residual risk", "Technical severity rates the finding itself and never changes. Residual risk "
     "is the same rating unless the customer sets another one in a risk policy."),
    ("Needs evidence", "The configuration alone cannot settle the requirement. It counts as neither passed nor failed until "
     "the customer shows the evidence listed in the compliance section."),
    ("Data gap", "Information the controller could not provide during the run; affected checks are marked N/A."),
]


def _fmt_num(n: Optional[float]) -> str:
    if n is None:
        return "n/a"
    n = float(n)
    for div, suf in ((1e9, " B"), (1e6, " M"), (1e3, " k")):
        if n >= div:
            return f"{n / div:.2f}".rstrip("0").rstrip(".") + suf
    return f"{int(n)}"


def _weighted_pct(vs_list: List[dict], field: str) -> Optional[float]:
    num = den = 0.0
    for v in vs_list:
        t = v.get("traffic") or {}
        if t.get(field) is not None and t.get("total_handshakes"):
            num += t[field] * t["total_handshakes"]
            den += t["total_handshakes"]
    return round(num / den, 1) if den else None


def build_projects(report: dict) -> List[Dict[str, Any]]:
    m, cp, app, rk = report["meta"], report["cryptographic_posture"], report["application_security"], report["risk"]
    scope = set(m.get("checks_in_scope", []))
    tls = [v for v in cp["virtual_services"] if v["pqc"].get("applicable")]
    http = [a for a in app if a["waf"].get("applicable")]
    waf = [a for a in http if a["waf"].get("present")]
    certs = cp["certificates"]
    eps = [e for a in app if a["api"].get("applicable") for e in a["api"].get("endpoints", [])]
    tlsn = len(tls)
    svc = [a for a in app if a["ssl_enabled"] or a["waf"].get("applicable")]

    def cnt(seq, pred):
        return sum(1 for x in seq if pred(x))

    metrics = {
        "pqc": [("TLS services without ML-KEM key exchange",
                 cnt(tls, lambda v: v["pqc"]["score"] < 2 or v["pqc"]["fips_conflict"]), tlsn),
                ("Below CNSA 2.0 level (ML-KEM-1024)", cnt(tls, lambda v: v["pqc"]["score"] < 3), tlsn),
                ("Without a usable ML-DSA-87 certificate", cnt(tls, lambda v: "87" not in v["pqc"]["mldsa_usable_levels"]), tlsn),
                ("Requests over post-quantum connections (ML-KEM)", _weighted_pct(tls, "pct_pqc_kex"), "%")],
        "tls": [("TLS services allowing TLS 1.1 or older", cnt(tls, lambda v: any(
            x in DEPRECATED_TLS for x in v["tls_versions"] or [])), tlsn),
                ("Insecure or weak cipher suites enabled", len({c["name"] for v in tls for c in v["ciphers"] or []
                                                                if c["strength"] in ("insecure", "weak")}), None),
                ("Non-FIPS cipher suites enabled", len({n for v in tls for n in v["non_fips"] or []}), None),
                ("Requests over TLS 1.1 or older", _weighted_pct(tls, "pct_deprecated"), "%")],
        "cert": [("Expired certificates", cnt(certs, lambda c: c["expiry_status"] == "expired"), len(certs)),
                 ("Expiring within warning window",
                  cnt(certs, lambda c: c["expiry_status"] in ("critical", "warning")), len(certs)),
                 ("Weak keys or SHA-1/MD5 signatures",
                  cnt(certs, lambda c: c["key_strength"] == "weak" or c["weak_signature"]), len(certs)),
                 ("Self-signed certificates", cnt(certs, lambda c: c["self_signed"]), len(certs))],
        "waf": [("HTTP services without a WAF policy", cnt(http, lambda a: not a["waf"].get("present")), len(http)),
                ("WAF policies that log but do not block", cnt(waf, lambda a: not a["waf"]["enforcement"]), len(waf)),
                ("Critical rule groups disabled", cnt(waf, lambda a: a["waf"]["critical_groups_disabled"]), len(waf)),
                ("Rule set older than 12 months", cnt(waf, lambda a: (a["waf"].get("crs_age_days") or 0) > 365),
                 len(waf))],
        "api": [("Endpoints without an authentication signal",
                 cnt(eps, lambda e: e["auth_signal"] == "none detected" and e["hits"] > 0), len(eps)),
                ("Shadow or Zombie APIs receiving traffic",
                 cnt(eps, lambda e: e["classification"].startswith(("Shadow", "Zombie"))), len(eps)),
                ("Orphaned APIs", cnt(eps, lambda e: e["classification"] == "Orphan"), len(eps)),
                ("HTTP services without VS-level authentication",
                 cnt(http, lambda a: not a["auth"]["vs_level_auth"]), len(http))],
        "bot": [("HTTP services without bot management", cnt(http, lambda a: not a["bot"]["present"]), len(http)),
                ("Services without rate limiting or DoS controls", cnt(svc, lambda a: not a["ddos"]["protected"]),
                 len(svc)),
                ("DoS attack events in window", int(sum((a["ddos"].get("dos_attacks_in_window") or 0) for a in app)),
                 None)],
        "transport": [("Plaintext HTTP without HTTPS redirect", cnt(http, lambda a: a["http"].get("plain_http_ports")
                                                             and not a["http"].get("https_redirect")), len(http)),
                      ("HSTS disabled", cnt(http, lambda a: a["ssl_enabled"] and not a["http"].get("hsts")),
                       cnt(http, lambda a: a["ssl_enabled"])),
                      ("Cookie flags not enforced", cnt(http, lambda a: not (a["http"].get("secure_cookie")
                                                                              and a["http"].get("httponly"))),
                       len(http)),
                      ("Encrypted pools that do not verify the server", sum(len(a["backend"]["unverified_pools"])
                                                                            for a in app if a["ssl_enabled"]), None),
                      ("Unencrypted backend pools", sum(len(a["backend"]["unencrypted_pools"]) for a in app
                                                        if a["ssl_enabled"]), None)],
        "logging": [("Services logging errors only (non-significant logs off)", cnt(svc, lambda a: not a["logging"]["full_client_logs"]),
                     len(svc)),
                    ("Services without external log streaming",
                     cnt(svc, lambda a: not a["logging"]["external_log_streaming"]), len(svc)),
                    ("Full logging without field masking", cnt(http, lambda a: (a["logging"]["full_client_logs"] or
                                                                                a["logging"]["all_headers"]) and not
                                                                 a["logging"]["sensitive_field_masking_rules"]),
                     len(http))],
    }
    if m["pqc_target"] != "CNSA 2.0":
        metrics["pqc"] = [x for x in metrics["pqc"] if "CNSA" not in x[0] and "ML-DSA" not in x[0]]
    titles = {c.cid: c.title for c in CHECKS}
    ruled_out = {e["check_id"] for e in report["evaluations"] if e.get("not_applicable_by_policy")}
    out = []
    for pid, title, checks, why in PROJECTS:
        if pid == "pqc" and m["pqc_target"] != "CNSA 2.0":
            why = why.split("; CNSA 2.0")[0] + "."
        cs = [c for c in checks if c in scope]
        if not cs:
            continue
        ev = [e for e in report["evaluations"] if e["check_id"] in cs and e["status"] != "N/A"]
        passed = sum(1 for e in ev if e["status"] == "PASS")
        fnd = [f for f in rk["findings"] if f["check_id"] in cs]
        svc_fnd = [f for f in fnd if f["check_id"] not in CONTROLLER_LEVEL_CHECKS]
        sev = min((SEVERITY_ORDER.index(f["severity"]) for f in svc_fnd), default=None)
        actions: Dict[str, Dict[str, Any]] = {}
        for f in fnd:
            a = actions.setdefault(f["check_id"], {"check_id": f["check_id"], "title": f["title"], "vs": [],
                                                   "severity": f["severity"], "remediation": f["remediation"]})
            a["vs"].append(f["vs"])
            if SEVERITY_ORDER.index(f["severity"]) < SEVERITY_ORDER.index(a["severity"]):
                a["severity"] = f["severity"]
        acts = sorted(actions.values(), key=lambda a: (SEVERITY_ORDER.index(a["severity"]), a["check_id"]))
        # Tiles: curated metrics whose checks fail come first, then a tile for every failing check that no
        # curated metric shows, so a card never claims affected services without saying why.
        fails: Dict[str, int] = defaultdict(int)
        evaluated: Dict[str, int] = defaultdict(int)
        for e in ev:
            evaluated[e["check_id"]] += 1
            if e["status"] != "PASS":
                fails[e["check_id"]] += 1
        curated = [(lbl, val, den, set(METRIC_CHECKS.get(lbl, ())) & set(cs)) for lbl, val, den in metrics[pid]
                   if not (isinstance(den, int) and den == 0)
                   and not (METRIC_CHECKS.get(lbl) and set(METRIC_CHECKS[lbl]) <= ruled_out - set(evaluated))]
        covered = set().union(*(m[3] for m in curated)) if curated else set()
        generic = []
        for cid in cs:
            if fails.get(cid) and cid not in covered:
                if cid in CONTROLLER_LEVEL_CHECKS:
                    generic.append((CONTROLLER_LEVEL_CHECKS[cid][0], CONTROLLER_LEVEL_CHECKS[cid][1], None))
                else:
                    generic.append((f"{titles[cid]} ({cid})", fails[cid], evaluated[cid]))
        bad = [m[:3] for m in curated if any(fails.get(c) for c in m[3])]
        good = [m[:3] for m in curated if not any(fails.get(c) for c in m[3])]
        mets = bad + generic + good
        affected = sorted({f["vs"] for f in svc_fnd})
        if affected:
            chip = f"{len(affected)} service(s) affected, highest {SEVERITY_ORDER[sev]}"
        elif fnd:
            chip = "Controller setting only"
        else:
            chip = "No open findings" if ev else "Not applicable"
        out.append({"id": pid, "title": title, "why": why, "checks": cs, "evaluated": len(ev), "passed": passed,
                    "findings": fnd, "vs_affected": affected, "chip": chip,
                    "severity": SEVERITY_ORDER[sev] if sev is not None else
                    (min((f["severity"] for f in fnd), key=SEVERITY_ORDER.index) if fnd else None),
                    "effort": project_effort(sorted({f["check_id"] for f in svc_fnd or fnd})),
                    "metrics": mets, "card_metrics": mets[:4], "actions": acts})
    return out


def _title_words(v: Any) -> str:
    """ENFORCEMENT -> Enforcement, DETECTION_ONLY -> Detection only (display only)."""
    v = "" if v is None else str(v)
    return v.replace("_", " ").capitalize() if v.isupper() else v


def _status_cell(text: str, cls: str) -> Dict[str, str]:
    return {"badge": text, "cls": cls}


def _yn(v: Any, good_when: bool = True) -> Dict[str, str]:
    if v is None or v == "n/a":
        return _status_cell("n/a", "na")
    ok = bool(v) == good_when
    return _status_cell("Yes" if v else "No", "ok" if ok else "bad")


def build_view(report: dict) -> Dict[str, Any]:
    """Structured content consumed by both the HTML and the PDF renderers."""
    m, es, cp, app, rk = (report["meta"], report["executive_summary"], report["cryptographic_posture"],
                          report["application_security"], report["risk"])
    scope = set(m.get("checks_in_scope", []))
    tls = [v for v in cp["virtual_services"] if v["pqc"].get("applicable")]
    http = [a for a in app if a["waf"].get("applicable")]
    certs = cp["certificates"]
    inv = report["inventory"]
    projects = build_projects(report)
    ex = build_exec_summary(report)
    sev = es["severity_counts"]
    total_hs = sum((v["traffic"].get("total_handshakes") or 0) for v in tls)
    days = max(1, int(m["duration_seconds"] // 86400))
    rtype_short = {"app": "Application security", "web": "Web security", "full": "Full assessment"}[m["report_type"]]

    info = [("Report period", f"{days} days ({m.get('period_start', '')} to {m.get('period_end', '')})"),
            ("Traffic analyzed", f"{_fmt_num(total_hs)} logged TLS requests" if total_hs else "n/a"),
            ("Controller", m["controller"]),
            ("Virtual services", f"{len(inv)} ({len(tls)} TLS, {len(http)} HTTP)"),
            ("Avi version", m["controller_version"]),
            ("Report type", m["report_type_label"]),
            ("FIPS mode", "Enabled" if m.get("fips_mode") else "Disabled"),
            ("Profile", m["profile_label"]), ("Frameworks", ", ".join(m.get("frameworks", [])))]

    posture_card = {"title": "Security Posture Score", "score": es["overall_score"], "chip": rtype_short,
                    "rows": [(p["title"], "Checks passing", (p["passed"] / p["evaluated"]) if p["evaluated"] else None,
                              f"{p['passed']}/{p['evaluated']}" if p["evaluated"] else "N/A") for p in projects],
                    "foot": "Refer to Appendix B for the full breakdown"}
    pqc_in_scope = m["pqc_in_report"] and tls
    cnsa = m["pqc_target"] == "CNSA 2.0"
    pqc_card = None
    if pqc_in_scope:
        n = len(tls)
        kex_pct = _weighted_pct(tls, "pct_pqc_kex")
        pqc_card = {"title": "PQC Readiness Score", "score": es.get("pqc_score"), "chip": f"{m['pqc_target']} target",
                    "rows": [("TLS 1.3 enabled", "Prerequisite for ML-KEM key exchange",
                              sum(1 for v in tls if v["pqc"]["score"] >= 1) / n,
                              f"{sum(1 for v in tls if v['pqc']['score'] >= 1)}/{n}"),
                             ("ML-KEM key exchange", "Hybrid or pure ML-KEM groups configured",
                              sum(1 for v in tls if v["pqc"]["score"] >= 2) / n,
                              f"{sum(1 for v in tls if v['pqc']['score'] >= 2)}/{n}"),
                             ("CNSA 2.0 key exchange", "ML-KEM-1024 configured",
                              sum(1 for v in tls if v["pqc"]["score"] >= 3) / n,
                              f"{sum(1 for v in tls if v['pqc']['score'] >= 3)}/{n}"),
                             ("ML-DSA-87 certificates", "CNSA 2.0 certificate signatures",
                              sum(1 for v in tls if "87" in v["pqc"]["mldsa_usable_levels"]) / n,
                              f"{sum(1 for v in tls if '87' in v['pqc']['mldsa_usable_levels'])}/{n}"),
                             ("Requests over PQC connections", "Share of logged requests protected by ML-KEM",
                              (kex_pct / 100) if kex_pct is not None else None,
                              f"{kex_pct}%" if kex_pct is not None else "N/A")],
                    "foot": "Refer to Appendix C for the full breakdown"}

        if not cnsa:
            pqc_card["rows"] = [r for r in pqc_card["rows"] if "CNSA" not in r[0] + r[1]]

    at_risk = sorted({f["vs"] for f in rk["findings"] if f["severity"] in ("Critical", "High")})
    eps = [e for a in app if a["api"].get("applicable") for e in a["api"].get("endpoints", [])]
    tiles = [(len(at_risk), len(inv), "Virtual services with critical or high findings"),
             (sev["Critical"], None, "Critical findings"), (sev["High"], None, "High findings")]
    if tls and scope & {"CRY-01", "CRY-08"}:
        tiles.append((sum(1 for v in tls if any(x in DEPRECATED_TLS for x in v["tls_versions"] or [])), len(tls),
                      "TLS services allowing deprecated TLS"))
    if pqc_in_scope:
        tiles.append((sum(1 for v in tls if v["pqc"]["score"] < 2 or v["pqc"]["fips_conflict"]), len(tls),
                      "TLS services without ML-KEM"))
    if certs and "CRT-01" in scope:
        tiles.append((sum(1 for c in certs if c["expiry_status"] in ("expired", "critical", "warning")), len(certs),
                      "Certificates expired or expiring"))
    if http and "WAF-01" in scope:
        tiles.append((sum(1 for a in http if not a["waf"].get("present")), len(http), "HTTP services without WAF"))
    if eps and "API-01" in scope:
        tiles.append((sum(1 for e in eps if e["auth_signal"] == "none detected" and e["hits"] > 0), len(eps),
                      "API endpoints without an authentication signal"))
    tls_mix: Dict[str, int] = defaultdict(int)
    for v in tls:
        for k, n in (v["traffic"].get("tls_observed") or {}).items():
            tls_mix[k] += n
    stacks = [{"title": f"Open findings by severity (total {sum(sev[s] for s in SEVERITY_ORDER[:4])})",
               "parts": [(s, sev[s], SEV_COLOR[s]) for s in SEVERITY_ORDER[:4]]}]
    if tls_mix:
        order = ["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1.0", "SSLv3"]
        colmap = {"TLSv1.3": "#4f9a1a", "TLSv1.2": "#67a9cf", "TLSv1.1": "#ffa600", "TLSv1.0": "#e05a00",
                  "SSLv3": "#c21d00"}
        stacks.append({"title": f"Logged requests by TLS version (total {_fmt_num(sum(tls_mix.values()))})",
                       "parts": [(k, tls_mix[k], colmap.get(k, "#8c989d")) for k in order if tls_mix.get(k)]})

    vs_rows = []
    for v in ex["vs"]:
        vs_rows.append([v["vs"], v["tenant"], {"posture": v["score"]}, v["critical"], v["high"],
                        rk["vs_scores"][v["vs"]]["open"].get("Medium", 0), v["pqc"],
                        {"sev": v["top_sev"], "t": v["top_issue"]} if v["top_sev"] != "PASS" else "No open findings"])
    overview = {"tiles": tiles, "stacks": stacks, "software": software_table(report),
                "vs_table": {"title": "Virtual Services and Security Posture",
                             "header": ["Virtual service", "Tenant", "Security posture", "Critical", "High",
                                        "Medium", "PQC", "Most severe issue"],
                             "widths": [1.4, 1.0, 1.25, 0.75, 0.6, 0.75, 1.0, 2.4], "rows": vs_rows}}

    details = []
    for p in projects:
        details.append({"id": p["id"], "title": p["title"], "why": p["why"], "metrics": p["metrics"],
                        "tables": _project_tables(p["id"], report), "actions": p["actions"],
                        "findings": {"title": "Findings", "header": ["Severity", "Check", "Virtual service",
                                                                     "Evidence"],
                                     "widths": [0.8, 2.2, 1.3, 4.0],
                                     "rows": [[{"sev": f["severity"]}, f"{f['check_id']} {f['title']}", f["vs"],
                                               f["evidence"]] for f in p["findings"]]}})

    comp = []
    for r in report["compliance_mapping"].values():
        comp.append({"framework": r["framework"], "status": r["status"], "alignment": r["alignment_pct"],
                     "passed": r["passed"], "failed": r["failed"], "note": r["note"],
                     "reference": r.get("reference") or [],
                     "gaps": {"title": None, "header": ["Check", r.get("requirement_label", "Control"), "Level", "Severity",
                                                        "Gap", "Affected services"],
                              "widths": [0.7, 2.2, 0.95, 0.8, 2.2, 1.7],
                              "rows": [[g["check_id"], g["control"], g["level"], {"sev": g["severity"]}, g["title"],
                                        ", ".join(sorted(set(g["vs"])))] for g in r["gaps"]]},
                     "advice": {"title": "Recommended, Not Required by This Framework", "widths": [0.7, 2.5, 0.8, 2.6, 1.9],
                                "header": ["Check", "Related " + r.get("requirement_label", "Control").lower(), "Severity",
                                           "Recommendation", "Affected services"],
                                "rows": [[g["check_id"], g["control"], {"sev": g["severity"]}, g["title"],
                                          ", ".join(sorted(set(g["vs"])))] for g in r["recommendations"]]},
                     "evidence": {"title": "Needs Your Evidence", "widths": [0.7, 1.6, 2.0, 2.8, 1.4],
                                  "header": ["Check", r.get("requirement_label", "Control"), "Finding", "What to show",
                                             "Affected services"],
                                  "rows": [[g["check_id"], g["control"], g["title"], g["evidence_needed"],
                                            ", ".join(sorted(set(g["vs"])))] for g in r["needs_evidence"]]}})
    status_cls = {"Aligned": "ok", "Partial": "warn", "Gap": "bad", "Not assessed": "na"}
    comp_table = {"title": "Compliance Scorecard", "header": ["Framework", "Status", "Alignment", "Passed",
                                                              "Failed", "Open gaps"],
                  "widths": [1.9, 1.0, 1.9, 0.75, 0.75, 0.85],
                  "rows": [[c["framework"], _status_cell(c["status"], status_cls.get(c["status"], "na")),
                            {"bar": c["alignment"]}, c["passed"], c["failed"], len(c["gaps"]["rows"])]
                           for c in comp]}
    if any(c["evidence"]["rows"] for c in comp):
        comp_table["header"].insert(5, "Needs evidence")
        comp_table["widths"] = [1.8, 0.95, 1.75, 0.75, 0.75, 0.9, 0.8]
        for row, r in zip(comp_table["rows"], report["compliance_mapping"].values()):
            row.insert(5, sum(len(g["vs"]) for g in r["needs_evidence"]))

    remediation = {"title": "Remediation Priorities",
                   "header": ["Priority", "Severity", "Issue", "Affected services", "Frameworks", "Recommended fix"],
                   "widths": [1.2, 0.8, 1.65, 1.45, 1.6, 2.9],
                   "rows": [[pl["priority"], {"sev": pl["severity"]}, f"{pl['check_id']} {pl['title']}",
                             ", ".join(pl["vs"]), ", ".join(pl["frameworks"]) or NO_FRAMEWORK,
                             {"t": pl["remediation"], "doc": pl["docs"]}]
                            for pl in rk["remediation_plan"]]}
    all_findings = {"title": "All Findings", "header": ["Severity", "Check", "Virtual service", "Tenant", "Evidence"],
                    "widths": [0.8, 2.2, 1.3, 1.0, 3.6],
                    "rows": [[{"sev": f["severity"]}, f"{f['check_id']} {f['title']}", f["vs"], f["tenant"],
                              f["evidence"]] for f in rk["findings"]]}

    gov = build_governance_view(report)
    if gov:  # show the separate risk attributes next to the technical ones
        remediation["header"].insert(2, "Residual risk")
        remediation["widths"].insert(2, 0.8)
        for row, pl in zip(remediation["rows"], rk["remediation_plan"]):
            row.insert(2, {"sev": pl["residual_risk"]})
        all_findings["header"].insert(1, "Residual risk")
        all_findings["widths"].insert(1, 0.8)
        for row, f in zip(all_findings["rows"], rk["findings"]):
            row.insert(1, {"sev": f["residual_risk"]})

    # Appendix B: decremental score breakdown per VS
    brk_rows = []
    for name, sc in sorted(rk["vs_scores"].items(), key=lambda x: x[1]["score"]):
        cells = [name]
        total = 0.0
        for s in SEVERITY_ORDER[:4]:
            n = sc["counts"].get(s, 0)
            d = min(SEVERITY_CAP[s], SEVERITY_WEIGHT[s] * n)
            total += d
            cells.append(f"{n} (-{d:g})" if n else "0")
        total = sc["deduction"]
        cells.append(f"+{sc['waf_limit']:g}" if sc["waf_limit"] else "0")
        capped = sc["counts"].get("Critical") and (100 - total) > CRITICAL_SCORE_CAP
        cells += [f"-{total:g}", "Yes" if capped else "No", {"posture": sc["score"]}]
        brk_rows.append(cells)
    appendix_b = {
        "weights": {"title": "Deductions per open finding", "header": ["Severity", "Points per finding",
                                                                        "Maximum deduction"],
                    "widths": [1.2, 1.2, 1.2],
                    "rows": [[{"sev": s}, f"{SEVERITY_WEIGHT[s]:g}", f"{SEVERITY_CAP[s]:g}"]
                             for s in SEVERITY_ORDER[:4]]},
        "why": {"title": "Why each check has its severity", "header": ["Check", "Default severity", "Reason"],
                "widths": [2.6, 0.9, 4.6],
                "rows": [[f"{c.cid} {c.title}", {"sev": c.severity},
                          CHECK_WHY[c.cid] + (" Costs no points." if c.cid in COMPLIANCE_ONLY else "")] for c in CHECKS if c.cid in scope]},
        "per_vs": {"title": "Score breakdown by virtual service",
                   "header": ["Virtual service", "Critical", "High", "Medium", "Low", "WAF limit", "Total deduction",
                              "Critical cap (80)", "Score"],
                   "widths": [1.5, 0.85, 0.85, 0.85, 0.8, 0.7, 0.95, 0.9, 1.25], "rows": brk_rows},
        "projects": {"title": "Checks passing by project", "header": ["Project", "Checks in scope", "Passing",
                                                                      "Pass rate"],
                     "widths": [3.0, 1.0, 1.0, 1.6],
                     "rows": [[p["title"], ", ".join(p["checks"]), f"{p['passed']}/{p['evaluated']}",
                               {"bar": round(100 * p["passed"] / p["evaluated"], 1) if p["evaluated"] else None}]
                              for p in projects]}}
    appendix_c = None
    if pqc_in_scope:
        appendix_c = {
            "levels": {"title": "Readiness levels", "header": ["Level", "Points", "Criteria"],
                       "widths": [1.6, 0.6, 4.6],
                       "rows": ([["Not ready", "0", "TLS 1.3 disabled; ML-KEM cannot be negotiated"],
                                ["TLS 1.3 only", "25", "TLS 1.3 enabled, no ML-KEM group configured"],
                                ["Hybrid PQC", "50", "ML-KEM-512 or ML-KEM-768 group configured (pure or hybrid)"],
                                ["CNSA 2.0 KEM", "75", "ML-KEM-1024 group configured (pure or hybrid)"],
                                ["CNSA 2.0", "100", "ML-KEM-1024 plus an ML-DSA-87 certificate"]] if cnsa else [
                                    ["Not ready", "0", "TLS 1.3 disabled; ML-KEM cannot be negotiated"],
                                    ["TLS 1.3 only", "25", "TLS 1.3 enabled, no ML-KEM group configured"],
                                    ["Hybrid PQC or higher", "100", "Any ML-KEM group configured (pure or hybrid)"]])
                       + ([["FIPS mode enabled", "25", "The controller runs in FIPS mode, where Avi does not support "
                                                       "PQC; configured ML-KEM groups count at the TLS 1.3 level"]]
                          if m.get("fips_mode") else [])},
            "per_vs": {"title": "Readiness by virtual service",
                       "header": ["Virtual service", "TLS 1.3", "ML-KEM groups", "ML-DSA", "Level", "Points"],
                       "widths": [1.5, 0.7, 2.6, 1.0, 1.6, 0.6],
                       "rows": [[v["vs"], _yn(v["pqc"]["score"] >= 1),
                                 ", ".join(g["group"] for g in v["pqc"]["pqc_groups"]) or "none",
                                 ", ".join("ML-DSA-" + x for x in v["pqc"]["cert_mldsa_levels"]) or "none",
                                 PQC_SHORT.get(v["pqc"]["score"], "?"),
                                 str(pqc_points(v["pqc"], m["pqc_target"]))] for v in tls]}}
    project_table = {"title": "Projects at a Glance", "header": PROJECT_HEADER,
                     "widths": [2.5, 0.8, 0.85, 0.85, 0.75, 1.3, 1.5], "rows": project_rows(projects)}
    return {"meta": m, "es": es, "ex": ex, "info": info, "project_table": project_table, "cards": [c for c in (posture_card, pqc_card) if c],
            "projects": projects, "overview": overview, "governance": gov,
            "history": build_history_view(report), "details": details, "compliance": comp,
            "comp_table": comp_table, "remediation": remediation, "all_findings": all_findings,
            "appendix_b": appendix_b, "appendix_c": appendix_c, "terms": TERMS, "gaps": report["data_gaps"],
            "header": f"{m['report_type_label']} | {m.get('period_start', '')} to {m.get('period_end', '')}"}


def software_table(report: dict) -> Optional[Dict[str, Any]]:
    """Controller and Service Engine versions against the published security advisories."""
    sw = report.get("software")
    if not sw:
        return None
    cls = {"Affected": "bad", "Check": "warn", "No match": "ok"}
    return {"title": "Software Versions and Security Advisories",
            "header": ["Component", "Version", "Status", "Advisory", "What to do"], "widths": [1.3, 0.9, 0.8, 3.2, 2.6],
            "rows": [[r["component"], r["version"], _status_cell(r["status"], cls[r["status"]]), r["advisory"], r["action"]]
                     for r in sw["rows"]], "note": sw["note"]}


def _advisory_rows(report: dict, area: str) -> List[List[str]]:
    return [[x["vs"], x["title"], x["evidence"], x["action"]] for x in report.get("advisories") or []
            if x["area"] == area]


WAF_TOP = 10


def waf_path_table(report: dict) -> Dict[str, Any]:
    """Where each HTTP service stands on the way to blocking attacks, with what this run saw and the next step."""
    can_eval = parse_version(report["meta"]["controller_version"]) >= EVALUATION_MIN_VERSION
    order = {"No WAF": 0, "Evaluation": 1, "Detection": 2, "Enforcement": 3}
    rows = []
    for a in report["application_security"]:
        w, api = a["waf"], a["api"]
        if not w.get("applicable"):
            continue
        ev = w.get("waf_events") or {}
        if not w.get("present"):
            seen = ["Requests reach the application without inspection"]
            if api.get("applicable") and api.get("endpoints"):
                n, u = len(api["endpoints"]), len(api["unauthenticated"])
                seen.append(f"{n} API endpoint(s) seen" + (f", {u} without an authentication signal" if u else ""))
            if a["ddos"].get("dos_attacks_in_window"):
                seen.append(f"{int(a['ddos']['dos_attacks_in_window']):,} DoS attack event(s) in the window")
            stage, cls = "No WAF", "bad"
            step = ("Start WAF evaluation: it inspects a sample of the traffic, never blocks a request, and its report shows the "
                    "attacks on this application and the capacity a WAF needs.") if can_eval else \
                ("Attach a WAF policy in detection mode: it logs attacks and never blocks a request. WAF evaluation needs Avi "
                 "31.2.1 or later.")
        else:
            flagged, rejected = ev.get("FLAGGED", 0), ev.get("REJECTED", 0)
            kinds: Dict[str, int] = defaultdict(int)
            for x in w.get("rule_hits") or []:
                kinds[x["attack"]] += x["hits"]
            seen = [f"{flagged:,} request(s) flagged and let through, {rejected:,} blocked"] if ev else ["No WAF events in the window"]
            if kinds:
                seen.append("Rule matches by type: " + ", ".join(f"{k} {n:,}" for k, n in
                                                                 sorted(kinds.items(), key=lambda x: -x[1])[:3]))
            if w["enforcement"]:
                stage, cls = "Enforcement", "ok"
                step = (f"Move the {len(w['detection_only_rules'])} rule(s) still in detection to enforcement once tuned."
                        if w["detection_only_rules"] else "Keep the rule set current and review new exceptions.")
            elif w["mode"] == "EVALUATION":
                stage, cls = "Evaluation", "warn"
                step = ("Generate the WAF Evaluation Report, tune false positives, then switch to detection and turn off adaptive "
                        "sampling. Do not go straight to enforcement.")
            else:
                stage, cls = "Detection", "warn"
                noisy = [x["rule_id"] for x in w.get("rule_hits") or [] if x["rule_id"][:3] in NOISY_PREFIXES
                         and not x["custom"] and len(x["rule_id"]) == 6]
                step = ("Review the matched rules below with the application owner"
                        + (f", starting with {', '.join(noisy[:3])}, which legitimate clients often match" if noisy else "")
                        + ". Add exceptions where needed, then enforce.") if w.get("rule_hits") else \
                    "Confirm that logs cover normal use of the application, then enforce."
        rows.append((order[stage], [a["vs"], _status_cell(stage, cls), ". ".join(seen), step]))
    return {"title": "Path to WAF enforcement", "header": ["Virtual service", "Stage", "What this run saw", "Next step"],
            "widths": [1.1, 0.9, 2.8, 3.3], "rows": [r for _, r in sorted(rows, key=lambda x: (x[0], x[1][0]))]}


def waf_top_table(report: dict) -> Optional[Dict[str, Any]]:
    """The rules that matched most, across every service with a WAF. None when no matches were read."""
    top: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for a in report["application_security"]:
        for x in a["waf"].get("rule_hits") or []:
            # a custom rule number can mean something else in another policy, so those are kept per policy
            g = top.setdefault((x["rule_id"], a["waf"]["policy"] if x["custom"] or len(x["rule_id"]) != 6 else ""),
                               {**x, "hits": 0, "vs": [], "logged": []})
            g["hits"] += x["hits"]
            g["vs"].append(a["vs"])
            if x["log_only"]:
                g["logged"].append(a["vs"])
    if not top:
        return None
    best = sorted(top.values(), key=lambda g: (-g["hits"], g["rule_id"]))[:WAF_TOP]
    return {"title": f"Top {WAF_TOP} matched WAF rules, all applications",
            "header": ["Rule", "Attack type", "Name or group", "Matches", "Virtual services", "Rule setting"],
            "widths": [0.75, 1.5, 2.1, 0.75, 1.6, 1.5],
            "rows": [[g["rule_id"], g["attack"], g["name"] or g["group"], f"{g['hits']:,}", ", ".join(sorted(g["vs"])),
                      _status_cell("Set to block", "ok") if not g["logged"] else
                      _status_cell("Logs only" if len(g["logged"]) == len(g["vs"]) else
                                   f"Logs only on {', '.join(sorted(g['logged']))}", "warn")] for g in best],
            "note": "A request that matches several rules counts once for each. The rule setting is what the policy "
                    "says now; the coverage table counts the requests that were really rejected. A match is not proof of an attack: rules for "
                    "unusual requests (911 and 920) often match legitimate clients. \"Not found in the policy\" means that "
                    "neither the policy nor the logs name the rule."}


def waf_source_table(report: dict, field: str) -> Optional[Dict[str, Any]]:
    """Where the flagged and rejected requests came from, across every service with a WAF."""
    top: Dict[str, Dict[str, Any]] = {}
    for a in report["application_security"]:
        for x in (a["waf"].get("sources") or {}).get(field) or []:
            g = top.setdefault(x["value"], {"flagged": 0, "rejected": 0, "vs": []})
            g["flagged"] += x["flagged"]
            g["rejected"] += x["rejected"]
            g["vs"].append(a["vs"])
    if not top:
        return None
    best = sorted(top.items(), key=lambda g: (-g[1]["flagged"] - g[1]["rejected"], g[0]))[:WAF_TOP]
    ip = field == "client_ip"
    return {"title": f"Top {WAF_TOP} {'client IP addresses' if ip else 'client locations'} in WAF events, all applications",
            "header": ["Client IP" if ip else "Location", "Requests", "Blocked", "Let through", "Virtual services"],
            "widths": [1.8, 0.9, 0.9, 0.9, 3.6],
            "rows": [[k, f"{g['flagged'] + g['rejected']:,}", f"{g['rejected']:,}", f"{g['flagged']:,}",
                      ", ".join(sorted(g["vs"]))] for k, g in best],
            "note": ("Requests that matched a WAF rule, counted once each. An address can belong to a proxy, a CDN or a shared "
                     "connection, and an internal one can be a scanner or a test. Check before blocking it." if ip else
                     "Locations as Avi recorded them for the client address. Internal means a private address.")}


def waf_vpatch_table(report: dict) -> Dict[str, Any]:
    rows = []
    for a in report["application_security"]:
        w = a["waf"]
        if not w.get("present"):
            continue
        hits = {x["rule_id"]: x["hits"] for x in w.get("rule_hits") or [] if x["custom"]}
        for g in w["rule_groups"]:
            blocks = w["enforcement"] and g["enabled"] > g["log_only"]
            state = ("Disabled", "bad") if not g["enabled"] else ("Set to block", "ok") if blocks else ("Logs only", "warn")
            rows.append([a["vs"], g["name"], "Virtual patch" if g["virtual_patch"] else "Custom rules",
                         ", ".join(g["cves"]) or "none named", f"{g['enabled']}/{g['rules']}",
                         f"{sum(hits.get(i, 0) for i in g['rule_names']):,}", _status_cell(*state)])
        if w["selected_applications"]:
            sa = w["selected_applications"]
            rows.append([a["vs"], "Application signatures", "Virtual patch", "in Avi's signature feed",
                         ", ".join(sa[:4]) + (f" and {len(sa) - 4} more" if len(sa) > 4 else ""), "n/a",
                         _status_cell("Set to block", "ok") if w["enforcement"] else _status_cell("Logs only", "warn")])
    return {"title": "Virtual patches and custom rules",
            "header": ["Virtual service", "Rule group", "Type", "Vulnerabilities", "Rules on", "Matches", "Rule setting"],
            "widths": [1.2, 1.5, 1.0, 1.4, 1.0, 0.75, 0.95], "rows": rows,
            "note": "A virtual patch blocks attempts to exploit a known vulnerability while the application waits for its own "
                    "fix. Avi 32.1.3 and later can add signatures by CVE on the Virtual Patching tab of the WAF policy; they "
                    "block only when the policy is in enforcement mode. The API does not mark a group as a virtual patch, so "
                    "this table goes by CVE numbers and the word \"patch\" in names."}


def _project_tables(pid: str, report: dict) -> List[Dict[str, Any]]:
    cp, app = report["cryptographic_posture"], report["application_security"]
    tls = [v for v in cp["virtual_services"] if v["pqc"].get("applicable")]
    http = [a for a in app if a["waf"].get("applicable")]
    pqc_cls = {0: "bad", 1: "warn", 2: "warn", 3: "ok", 4: "ok"}
    if pid == "pqc":
        return [{"title": "PQC readiness by virtual service",
                 "header": ["Virtual service", "Readiness", "ML-KEM groups", "ML-DSA", "Requests over PQC", "Notes"],
                 "widths": [1.2, 1.8, 1.8, 0.8, 1.2, 2.4],
                 "rows": [[v["vs"], _status_cell(v["pqc"]["level"], "bad" if v["pqc"]["fips_conflict"] else
                                                 pqc_cls.get(v["pqc"]["score"], "na")),
                           ", ".join(g["group"] for g in v["pqc"]["pqc_groups"]) or "none",
                           ", ".join("ML-DSA-" + x for x in v["pqc"]["cert_mldsa_levels"]) or "none",
                           {"bar": v["traffic"].get("pct_pqc_kex")}, " ".join(v["pqc"]["notes"])] for v in tls]},
                *([{"title": "PQC client compatibility warnings (not scored)",
                    "header": ["Virtual service", "Warning", "Evidence", "What to do"], "widths": [1.1, 1.6, 2.2, 3.2],
                    "rows": _advisory_rows(report, "pqc")}] if _advisory_rows(report, "pqc") else []),
                {"title": f"ML-DSA certificate support by client, as of {CLIENT_SUPPORT_DATE}",
                 "header": ["Client", "ML-DSA certificates", "Detail"], "widths": [1.8, 1.2, 5.0],
                 "rows": [list(x) for x in CLIENT_SUPPORT]}]
    if pid == "tls":
        inv = cp["tls_version_inventory"]
        odd = [[v["vs"], {"code": c["name"]}, _status_cell(c["strength"], {"strong": "ok", "legacy": "warn",
                                                                           "weak": "bad", "insecure": "bad"}
                                                           [c["strength"]]),
                _yn(c["fips_approved"]), c["notes"]] for v in tls for c in (v["ciphers"] or [])
               if c["strength"] != "strong" or not c["fips_approved"]]
        return [{"title": "TLS version inventory", "header": ["TLS version", "Status", "Virtual services"],
                 "widths": [1.0, 1.0, 5.5],
                 "rows": [[k, _status_cell("Deprecated", "bad") if k in DEPRECATED_TLS else
                           _status_cell("Current", "ok"), ", ".join(vv)] for k, vv in sorted(inv.items())]},
                {"title": "Cipher suite analysis",
                 "header": ["Virtual service", "SSL profile", "Versions", "Strong", "Legacy", "Weak", "Insecure",
                            "Non-FIPS", "Requests over TLS 1.3", "Requests over TLS 1.1 or older"],
                 "widths": [1.2, 1.25, 1.05, 0.65, 0.65, 0.55, 0.72, 0.75, 1.12, 1.18],
                 "rows": [[v["vs"], v["profile"], " ".join(v["tls_versions"] or []),
                           (v["cipher_counts"] or {}).get("strong", 0), (v["cipher_counts"] or {}).get("legacy", 0),
                           (v["cipher_counts"] or {}).get("weak", 0), (v["cipher_counts"] or {}).get("insecure", 0),
                           len(v["non_fips"] or []), {"bar": v["traffic"].get("pct_tls13")},
                           {"bar": v["traffic"].get("pct_deprecated"), "bad": True}] for v in tls]},
                {"title": "Cipher suites outside policy (full list in the cipher inventory CSV)",
                 "header": ["Virtual service", "Cipher suite", "Strength", "FIPS", "Notes"],
                 "widths": [1.3, 2.4, 0.9, 0.6, 3.0], "rows": odd}]
    if pid == "cert":
        exp_cls = {"ok": "ok", "warning": "warn", "critical": "bad", "expired": "bad", "unknown": "na"}
        return [{"title": "Certificate inventory",
                 "header": ["Certificate", "Key", "Signature", "Expires", "Days", "Status", "CNSA 1.0 / 2.0",
                            "Used by"],
                 "widths": [1.6, 0.9, 1.4, 0.9, 0.5, 0.8, 0.9, 1.6],
                 "rows": [[c["name"], f"{c['algorithm']} {c['key_size'] or c['mldsa_level'] or ''}".strip(),
                           c["signature_algorithm"], c["not_after"], c["days_to_expiry"],
                           _status_cell(c["expiry_status"], exp_cls.get(c["expiry_status"], "na")),
                           f"{'Yes' if c['cnsa1_key'] else 'No'} / {'Yes' if c['cnsa2_key'] else 'No'}",
                           ", ".join(c["used_by"])] for c in cp["certificates"]]}]
    if pid == "waf":
        top = waf_top_table(report)
        return [waf_path_table(report), *([top] if top else []),
                *[t for t in (waf_source_table(report, f) for f in WAF_SOURCE_FIELDS) if t], waf_vpatch_table(report), {"title": "WAF coverage",
                 "header": ["Virtual service", "Policy", "Mode", "Paranoia", "CRS", "Coverage", "Disabled groups",
                            "Events pass / flag / reject"],
                 "widths": [1.45, 1.3, 1.15, 0.75, 0.95, 1.1, 1.2, 1.15],
                 "rows": [[a["vs"], a["waf"].get("policy") or _status_cell("None", "bad"),
                           _status_cell(_title_words(a["waf"]["mode"]), "ok" if a["waf"]["enforcement"] else "warn")
                           if a["waf"].get("present") else "",
                           _title_words(a["waf"].get("paranoia", "")), a["waf"].get("crs_version", ""),
                           {"bar": a["waf"].get("coverage_pct")} if a["waf"].get("present") else "",
                           ", ".join(a["waf"].get("groups_disabled", [])),
                           " / ".join(_fmt_num((a["waf"].get("waf_events") or {}).get(k, 0))
                                      for k in ("PASSED", "FLAGGED", "REJECTED")) if a["waf"].get("present") else ""]
                          for a in http]},
                *([{"title": "WAF warnings (not scored)",
                    "header": ["Virtual service", "Warning", "Evidence", "What to do"], "widths": [1.1, 1.3, 2.4, 3.3],
                    "rows": _advisory_rows(report, "waf")}] if _advisory_rows(report, "waf") else [])]
    if pid == "api":
        apis = [a for a in app if a["api"].get("applicable")]
        cls_map = {"Active": "ok", "Shadow": "bad", "Zombie": "bad", "Orphan": "warn"}
        return [{"title": "API discovery results",
                 "header": ["Virtual service", "Source", "Active", "Shadow", "Zombie", "Orphan", "Unclassified",
                            "No auth signal", "VS authentication"],
                 "widths": [1.2, 1.7, 0.6, 0.65, 0.65, 0.65, 0.95, 0.85, 1.3],
                 "rows": [[a["vs"], a["api"]["source"] or "No API traffic", a["api"]["counts"].get("Active", 0),
                           a["api"]["counts"].get("Shadow", 0), a["api"]["counts"].get("Zombie", 0),
                           a["api"]["counts"].get("Orphan", 0), a["api"]["counts"].get("Discovered", 0),
                           len(a["api"]["unauthenticated"]), ", ".join(a["auth"]["mechanisms"]) or "none"]
                          for a in apis]},
                {"title": "API endpoint inventory (full list in the API inventory CSV)",
                 "header": ["Virtual service", "Path", "Method", "Class", "Hits", "Auth signal", "Sensitive data"],
                 "widths": [1.2, 2.2, 0.6, 1.4, 0.7, 1.5, 0.9],
                 "rows": [[a["vs"], {"code": e["path"]}, e["method"],
                           _status_cell(e["classification"], cls_map.get(e["classification"].split(" ")[0], "na")),
                           _fmt_num(e["hits"]),
                           _status_cell("None detected", "bad") if e["auth_signal"] == "none detected"
                           else e["auth_signal"], e["sensitive_data"]]
                          for a in apis for e in a["api"]["endpoints"]]}]
    if pid == "bot":
        return [{"title": "Bot management and DDoS protection",
                 "header": ["Virtual service", "Bot policy", "Detectors (reputation / geo / UA)", "Rate limiters",
                            "Network security policy", "DoS events"],
                 "widths": [1.3, 1.3, 1.5, 2.4, 1.2, 0.7],
                 "rows": [[a["vs"], a["bot"].get("policy") or _status_cell("None", "bad"),
                           " / ".join("on" if x else "off" for x in (a["bot"].get("detectors") or {}).values()) or "",
                           ", ".join(a["ddos"]["rate_limiters"]) or _status_cell("None", "bad"),
                           a["ddos"]["network_security_policy"] or "none",
                           _fmt_num(a["ddos"].get("dos_attacks_in_window"))
                           if a["ddos"].get("dos_attacks_in_window") is not None else "n/a"] for a in http]}]
    if pid == "transport":
        return [{"title": "Transport hardening",
                 "header": ["Virtual service", "Plaintext HTTP ports", "HTTPS redirect", "HSTS", "Secure cookies",
                            "HttpOnly", "Backend encryption"],
                 "widths": [1.4, 1.0, 1.0, 0.7, 0.9, 0.8, 1.8],
                 "rows": [[a["vs"], ", ".join(str(x) for x in a["http"].get("plain_http_ports") or []) or "none",
                           _yn(a["http"].get("https_redirect")) if a["http"].get("plain_http_ports") else "n/a",
                           _yn(a["http"].get("hsts")), _yn(a["http"].get("secure_cookie")),
                           _yn(a["http"].get("httponly")),
                           _status_cell("Unencrypted: " + ", ".join(a["backend"]["unencrypted_pools"]), "bad")
                           if a["backend"]["unencrypted_pools"] else
                           _status_cell("Server not verified: " + ", ".join(a["backend"]["unverified_pools"]), "warn")
                           if a["backend"]["unverified_pools"] else _status_cell("Encrypted and verified", "ok")]
                          for a in http]}]
    if pid == "logging":
        return [{"title": "Logging and visibility",
                 "header": ["Virtual service", "Non-significant logs", "Throttle", "Time limit", "All headers",
                            "Masking rules", "Log streaming", "Analytics profile"],
                 "widths": [1.3, 1.05, 0.9, 0.85, 0.75, 0.8, 1.4, 1.35],
                 "rows": [[a["vs"], _status_cell("On", "ok") if a["logging"]["full_client_logs"]
                           else _status_cell("Off", "bad"),
                           "n/a" if not a["logging"]["full_client_logs"] else
                           f"{a['logging']['log_throttle']} per second" if a["logging"]["log_throttle"] else "None",
                           "n/a" if not a["logging"]["full_client_logs"] else
                           f"{a['logging']['log_minutes']} minutes" if a["logging"]["log_minutes"] else "None", "Yes" if a["logging"]["all_headers"]
                           else "No", a["logging"]["sensitive_field_masking_rules"],
                           a["logging"]["streaming_target"] or _status_cell("None", "bad"),
                           a["logging"]["analytics_profile"]] for a in app
                          if a["ssl_enabled"] or a["waf"].get("applicable")]},
                *([{"title": "Logging warnings (not scored)",
                    "header": ["Virtual service", "Warning", "Evidence", "What to do"], "widths": [1.1, 1.2, 2.5, 3.3],
                    "rows": _advisory_rows(report, "logging")}] if _advisory_rows(report, "logging") else [])]
    return []


# ---------------- HTML renderer ----------------

REPORT_CSS = """
:root{--h:#005c8a;--link:#0079ad;--ink:#2f3337;--muted:#6b767c;--alert:#e02200;--card:#fafcfd;--cb:#cbd4d8;
--tb:#bde8f1;--row:#eef8fb;--bar:#67a9cf;--track:#cfe6ef}
*{box-sizing:border-box}body{margin:0;background:#e9edf0;color:var(--ink);font-family:Metropolis,'Segoe UI',
Roboto,Helvetica,Arial,sans-serif;font-weight:300;font-size:14px;line-height:1.5}b,strong{font-weight:500}
.page{max-width:1080px;margin:0 auto;background:#fff;box-shadow:0 0 0 1px #dde3e6}
.rule{height:5px;background:linear-gradient(90deg,#60a210,#138370,#008bac,#007eac,#165989,#6a4b91)}
.runhead{padding:10px 52px 0;font-size:12px;color:var(--muted)}.runhead b{color:#1f2326}
.content{padding:4px 52px 30px}a{color:var(--link)}
h1{color:var(--h);font-weight:400;font-size:27px;margin:30px 0 10px;scroll-margin-top:12px}
h2{color:var(--h);font-weight:400;font-size:21px;margin:30px 0 8px;scroll-margin-top:12px}
h3{color:var(--h);font-weight:400;font-size:16px;margin:22px 0 8px}
.lead{margin:0 0 14px;color:#3a3f44}.small{font-size:12px;color:var(--muted)}
.cover{position:relative;background:#0c3550;color:#fff;overflow:hidden;min-height:360px;padding:0 52px 44px}
.cover .ct{position:relative;padding-top:84px;max-width:640px}
.cover h1{color:#fff;font-weight:300;font-size:42px;line-height:1.15;margin:0 0 10px;text-wrap:balance}
.cover .date{font-weight:500;font-size:16px;margin-bottom:18px;color:#e6f2f8}
.cover dl{display:grid;grid-template-columns:130px 1fr;gap:3px 14px;margin:0;font-size:13.5px}
.cover dt{color:#9ec3d8}.cover dd{margin:0;color:#fff;word-break:break-all}
.cover .logo{position:relative;margin-top:26px;max-height:34px}
.cover .crule{position:absolute;left:0;right:0;bottom:0;height:6px;background:linear-gradient(90deg,#60a210,
#138370,#008bac,#007eac,#165989,#6a4b91)}
.toc ol{list-style:none;padding:0;margin:6px 0}.toc li{display:flex;gap:8px;padding:5px 0;border-bottom:1px dotted
#d8dee2}.toc li.sub{padding-left:22px}.toc a{text-decoration:underline;text-underline-offset:3px}
.info{display:grid;grid-template-columns:1fr 1fr;gap:4px 40px;font-size:13px;margin:8px 0 18px}
.info div{display:grid;grid-template-columns:150px 1fr}.info span:first-child{color:#3a3f44;font-weight:400}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(380px,1fr));gap:18px;margin:8px 0 6px}
.card{background:var(--card);border:1px solid var(--cb);border-radius:14px;padding:16px 22px 12px}
.card h3{text-align:center;margin:0;font-size:18px}.card .g{text-align:center;margin:4px 0 0}
.card .g svg{display:inline-block}.chip{display:inline-block;border:1.5px solid #3d464d;border-radius:12px;
padding:0 12px;font-size:11px;font-weight:500;color:#2a2f33;background:#fff}.chipw{text-align:center;margin:2px 0 8px}
.srow{display:grid;grid-template-columns:1fr 64px 76px;align-items:center;gap:12px;padding:8px 0}
.srow .t{font-weight:500;font-size:13.5px;line-height:1.25}.srow .sub{font-size:11.5px;color:var(--muted)}
.mbar{height:7px;border-radius:5px;background:var(--track)}.mbar i{display:block;height:7px;border-radius:5px;
background:var(--bar)}.srow .v{font-weight:500;font-size:14px}.srow .v.na{color:#9aa4a9}
.cardfoot{font-size:12.5px;color:#3a3f44;margin-top:8px}
.verdict{border-left:5px solid var(--alert);background:#fdf1ee;color:#8f1a00;padding:11px 16px;border-radius:6px;
font-weight:500;margin:18px 0 6px}.verdict.warn{border-color:#ffa600;background:#fff6e6;color:#7a4b00}
.verdict.ok{border-color:#4f9a1a;background:#eef7e8;color:#2f5f10}
.projects{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin:10px 0}
.pcard{background:var(--card);border:1px solid var(--cb);border-radius:10px;padding:16px 18px}
.pcard h4{margin:0 0 6px;font-weight:400;font-size:16.5px;color:#1f2326}.pcard p{font-size:12.5px;margin:0 0 10px;
color:#454b50}.metrics{display:grid;grid-template-columns:1fr 1fr;gap:12px 14px;border-top:1px solid #e1e7ea;
padding-top:12px;margin-top:12px}.m .n{font-size:21px;font-weight:400;line-height:1.1}.m .n.bad{color:var(--alert)}
.m .n small{font-size:12.5px;color:var(--ink)}.m .l{font-size:11.5px;color:#4a5157;margin-top:2px}
.plink{display:inline-block;margin-top:12px;font-size:12.5px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px;margin:14px 0 10px}
.tile{border:1px solid var(--tb);border-radius:8px;padding:16px 10px;text-align:center;background:#fff}
.tile .n{font-size:25px;font-weight:400;line-height:1.1}.tile .n.bad{color:var(--alert)}
.tile .n small{font-size:15px;color:var(--ink)}.tile .l{font-size:12px;color:#454b50;margin-top:4px}
.stack{margin:16px 0}.stack .bar{display:flex;height:11px;border-radius:6px;overflow:hidden;background:#eef1f3;
margin:8px 0}.legend{display:flex;flex-wrap:wrap;gap:6px 26px;font-size:12.5px}.legend i{display:inline-block;
width:10px;height:10px;border-radius:50%;margin-right:6px;vertical-align:-1px}
table.dt{border-collapse:separate;border-spacing:0 5px;width:100%;font-size:12.8px;margin:2px 0 6px}
table.dt th{font-weight:500;color:#3d464d;font-size:11px;text-transform:uppercase;letter-spacing:.3px;
text-align:left;padding:4px 10px;vertical-align:bottom}table.dt td{background:var(--row);padding:8px 10px;
vertical-align:middle}table.dt td:first-child{border-radius:8px 0 0 8px}table.dt td:last-child{border-radius:0 8px 8px 0}
.empty{background:var(--row);border-radius:10px;padding:22px;text-align:center;color:#454b50;font-size:14px}
.eff{display:inline-block;flex:none;white-space:nowrap;border:1px solid;border-radius:12px;padding:0 11px;
font-size:11.5px;font-weight:500;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.phead{display:flex;justify-content:space-between;align-items:flex-start;gap:14px;margin-bottom:6px}
.pcard .phead h4{margin:0}
.b{display:inline-block;padding:1px 9px;border-radius:10px;font-size:11.5px;font-weight:500;color:#fff;
white-space:nowrap}.st{font-weight:500}.lw{overflow-wrap:anywhere}code{font-family:Consolas,Menlo,monospace;font-size:12px;
background:#fff;border:1px solid #d7e7ee;border-radius:4px;padding:0 4px}
.nw{white-space:nowrap}.cbar{display:inline-flex;align-items:center;gap:8px;white-space:nowrap}.cbar .mbar{width:70px}
.actions{margin:4px 0 0;padding:0;list-style:none}.actions li{border-left:3px solid var(--bar);padding:4px 0 4px 12px;
margin:8px 0;font-size:13px}.actions li b{display:block}
.ref{columns:2;column-gap:30px;font-size:12.5px;color:#3a3f44;margin:6px 0 10px;padding-left:16px}
.foot{display:flex;justify-content:space-between;align-items:center;padding:16px 52px;border-top:1px solid #e3e8eb;
color:var(--muted);font-size:12px}.foot img{max-height:22px}
.banner{background:#7a1d12;color:#fff;padding:7px 52px;font-size:12.5px;font-weight:500}
@media print{body{background:#fff}.page{box-shadow:none;max-width:none}}
@media screen and (max-width:1080px){.content{padding:4px 20px 30px}table.dt th,table.dt td{padding-left:6px;padding-right:6px}}
@media (max-width:800px){.projects,.info{grid-template-columns:1fr}.cards{grid-template-columns:1fr}}
"""


def _html_effort(level: str, label: str) -> str:
    bg, fg, bd = EFFORT_STYLE[level]
    return f"<span class='eff' style='background:{bg};color:{fg};border-color:{bd}'>{_h(label)}</span>"


def _html_cell(c: Any) -> str:
    if isinstance(c, dict):
        if "effort" in c:
            return _html_effort(c["effort"], c["effort"])
        if "posture" in c:
            return posture_badge_html(c["posture"])
        if "sev" in c:
            col = SEV_COLOR.get(c["sev"], "#6b767c")
            badge = f"<span class='b' style='background:{col}'>{_h(c.get('as', c['sev']))}</span>"
            return badge + (f" {_hw(c['t'])}" if c.get("t") else "")
        if "badge" in c:
            return f"<span class='st' style='color:{STATUS_COLOR.get(c.get('cls'), '#6b767c')}'>{_hw(c['badge'])}</span>"
        if "code" in c:
            return f"<code>{_hw(c['code'])}</code>"
        if "doc" in c:
            return f"{_hw(c['t'])}{_html_doc(c['doc'])}"
        if "bar" in c:
            v = c["bar"]
            if v is None:
                return "<span class='small'>n/a</span>"
            col = "#e05a00" if c.get("bad") and v > 0 else "var(--bar)"
            return (f"<span class='cbar'><span class='mbar'><i style='width:{max(0, min(100, v))}%;"
                    f"background:{col}'></i></span>{v:g}%</span>")
        return _hw(c.get("t", ""))
    text = "" if c is None else str(c)
    if text and " " not in text and len(text) <= 14:  # short identifiers such as CRY-01 stay on one line
        return f"<span class='nw'>{_h(text)}</span>"
    return _hw(c)


def _html_doc(d: Optional[Dict[str, str]]) -> str:
    return (f"<div class='small'>Documentation: <a href='{_h(d['url'])}' rel='noopener'>{_h(d['title'])}</a></div>"
            if d else "")


def _html_table(t: Dict[str, Any], heading: str = "h3") -> str:
    out = f"<{heading}>{_h(t['title'])}</{heading}>" if t.get("title") else ""
    if not t["rows"]:
        return out + "<div class='empty'>No Data Found</div>"
    th = "".join(f"<th>{_h(x)}</th>" for x in t["header"])
    body = "".join("<tr>" + "".join(f"<td>{_html_cell(c)}</td>" for c in r) + "</tr>" for r in t["rows"])
    return out + f"<table class='dt'><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table>" + (
        f"<p class='small'>{_h(t['note'])}</p>" if t.get("note") else "")


def _h(x: Any) -> str:
    return html.escape("" if x is None else str(x))


LONG_WORD = 18  # a word longer than this may be split inside a table cell


def _hw(x: Any) -> str:
    """Escaped text for a table cell. Long names can wrap, so they never push the table out of the page."""
    def word(w: str) -> str:
        if len(w) <= LONG_WORD:
            return _h(w)
        parts = re.findall(r"[^._/:,=@-]*[._/:,=@-]+|[^._/:,=@-]+", w)  # prefer a break after a separator
        return "<wbr>".join(f"<span class='lw'>{_h(p)}</span>" if len(p) > LONG_WORD else _h(p) for p in parts)
    return re.sub(r"\S+", lambda m: word(m.group(0)), "" if x is None else str(x)) if x else _h(x)


def _html_metric(label: str, val: Any, denom: Any, big: bool = False) -> Tuple[str, str]:
    if denom == "%":
        txt = "n/a" if val is None else f"{val:g}%"
        bad = val is not None and ("ML-KEM" in label and val < 50 or "deprecated" in label and val > 0)
        return txt, ("bad" if bad else "")
    if isinstance(val, str):
        return _h(val), "bad"
    bad = isinstance(val, (int, float)) and val > 0
    txt = f"{val}" + (f"<small> / {denom}</small>" if denom not in (None, "%") else "")
    return txt, ("bad" if bad else "")


def _html_cards(v: Dict[str, Any]) -> str:
    out = []
    for c in v["cards"]:
        rows = []
        for t, sub, f, val in c["rows"]:
            fill = "" if f is None else "<i style='width:%.0f%%'></i>" % (max(0.0, min(1.0, f)) * 100)
            rows.append(f"<div class='srow'><div><div class='t'>{_h(t)}</div><div class='sub'>{_h(sub)}</div></div>"
                        f"<div class='mbar'>{fill}</div><div class='v{' na' if f is None else ''}'>{_h(val)}</div>"
                        f"</div>")
        rows = "".join(rows)
        gauge = posture_gauge_svg(c["score"], 210) if c["score"] is not None else \
            "<div class='empty'>Not assessed</div>"
        out.append(f"<div class='card'><h3>{_h(c['title'])}</h3><div class='g'>{gauge}</div>"
                   f"<div class='chipw'><span class='chip'>{_h(c['chip'])}</span></div>{rows}</div>")
    feet = "".join(f"<div class='cardfoot'>{_h(c['foot'])}</div>" for c in v["cards"])
    return f"<div class='cards'>{''.join(out)}</div><div class='cards' style='margin-top:0'>{feet}</div>"


NEUTRAL_TILES = {"Findings rated lower by the customer", "Findings rated higher by the customer",
                 "Findings marked not applicable", "Resolved findings"}  # a high number is good news, so it is not shown in the alert color


def _html_tiles(items: List[Tuple[Any, Any, str]], per_row: Optional[int] = None) -> str:
    out = []
    for n, d, label in items:
        bad = isinstance(n, (int, float)) and n > 0 and label not in NEUTRAL_TILES
        out.append(f"<div class='tile'><div class='n{' bad' if bad else ''}'>{n}"
                   f"{f'<small> / {d}</small>' if d is not None else ''}</div><div class='l'>{_h(label)}</div></div>")
    cols = f" style='grid-template-columns:repeat({per_row},minmax(0,1fr))'" if per_row else ""
    return f"<div class='tiles'{cols}>{''.join(out)}</div>"


def _html_stack(st: Dict[str, Any]) -> str:
    tot = sum(n for _, n, _ in st["parts"]) or 1
    segs = "".join(f"<span style='width:{100 * n / tot:.2f}%;background:{col}'></span>"
                   for _, n, col in st["parts"] if n)
    leg = "".join(f"<span><i style='background:{col}'></i>{_h(k)} {_fmt_num(n)} ({100 * n / tot:.1f}%)</span>"
                  for k, n, col in st["parts"])
    return (f"<div class='stack'><b>{_h(st['title'])}</b><div class='bar'>{segs}</div>"
            f"<div class='legend'>{leg}</div></div>")


def _html_governance(v: Dict[str, Any], summary: bool) -> str:
    g = v["governance"]
    if not g:
        return ""
    head = "<h2>Risk Governance</h2>" if summary else "<h1 id='s6'>6. Risk Governance</h1>"
    return (f"{head}<p class='lead'>{_h(g['lead'])}</p>{_html_tiles(g['tiles'], 3)}{_html_stack(g['stack'])}"
            + "".join(_html_table(t) for t in (g["summary_tables"] if summary else g["tables"])))


def _html_history(v: Dict[str, Any], summary: bool) -> str:
    h = v["history"]
    if not h:
        return ""
    head = f"<h2>{h['title']}</h2>" if summary else f"<h1 id='s7'>{h['number']}. {h['title']}</h1>"
    chart = trend_svg(h["rows"])
    return (f"{head}<p class='lead'>{_h(h['lead'])}</p>" + (_html_tiles(h["tiles"], 4) if h["tiles"] else "")
            + (f"<h3>Scores by assessment</h3>{chart}" if chart else "")
            + "".join(_html_table(t) for t in (h["summary_tables"] if summary else h["tables"])))


def _html_projects(v: Dict[str, Any], link: bool = True) -> str:
    cards = []
    for p in v["projects"]:
        mets = []
        for label, val, denom in p["card_metrics"]:
            txt, cls = _html_metric(label, val, denom)
            mets.append(f"<div class='m'><div class='n {cls}'>{txt}</div><div class='l'>{_h(label)}</div></div>")
        chip = p["chip"]
        more = f"<a class='plink' href='#p-{p['id']}'>Go to project details</a>" if link else ""
        level = p["effort"]["effort"]
        pill = _html_effort(level, f"Effort: {level}") if level else ""
        cards.append(f"<div class='pcard'><div class='phead'><h4>{_h(p['title'])}</h4>{pill}</div><p>{_h(p['why'])}</p>"
                     f"<span class='chip'>{_h(chip)}</span><div class='metrics'>{''.join(mets)}</div>{more}</div>")
    return f"<div class='projects'>{''.join(cards)}</div>"


def _verdict_cls(text: str) -> str:
    return "" if text.startswith("Action") else "warn" if text.startswith("Attention") else "ok"


def _html_shell(v: Dict[str, Any], title: str, subtitle: Optional[str], body: str) -> str:
    m = v["meta"]
    logo = _logo_data_uri(m.get("brand_logo"))
    meta_rows = [("Report name", f"{title} {m['generated_at']}"), ("Report ID", m.get("report_id", "")),
                 ("Report period", f"{m.get('period_start', '')} to {m.get('period_end', '')}"),
                 ("Controller", m["controller"]), ("Generated by", m.get("generated_by", ""))]
    dl = "".join(f"<dt>{_h(k)}</dt><dd>{_h(val)}</dd>" for k, val in meta_rows)
    banners = "".join(f"<div class='banner'>{_h(b)}</div>" for b in report_banners(m))
    cover = (f"<div class='cover'><div class='ct'><h1>{_h(title)}"
             f"{'<br>' + _h(subtitle) if subtitle else ''}</h1><div class='date'>{_h(m['generated_at'])}</div>"
             f"<dl>{dl}</dl>{f'<img class=logo src={chr(39)}{logo}{chr(39)} alt=logo>' if logo else ''}</div>"
             f"<div class='crule'></div></div>")
    foot_left = f"<img src='{logo}' alt='logo'>" if logo else PRODUCT_NAME
    return (f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' "
            f"content='width=device-width,initial-scale=1'><title>{_h(title)}</title><style>{html_font_css()}"
            f"{REPORT_CSS}</style></head><body><div class='page'>{cover}{banners}<div class='rule'></div>"
            f"<div class='runhead'><b>Security Assessment Report</b> - {_h(v['header'])}</div>"
            f"<div class='content'>{body}</div><div class='foot'><span>{foot_left}</span>"
            f"<span>Security Assessment Report | avi_security_report.py v{SCRIPT_VERSION}</span></div></div>"
            f"</body></html>")


def _html_exec_section(v: Dict[str, Any], heading: str, link: bool) -> str:
    ex = v["ex"]
    info = "".join(f"<div><span>{_h(k)}:</span><span>{_h(val)}</span></div>" for k, val in v["info"])
    return (f"<{heading} id='s1'>1. Executive Summary</{heading}><p class='lead'>The scores summarize the "
            f"cryptographic, post-quantum and application security posture of the selected virtual services, with "
            f"compliance alignment for the selected frameworks.</p>"
            + f"<div class='info'>{info}</div>"
            f"{_html_cards(v)}<div class='verdict {_verdict_cls(ex['verdict'])}'>{_h(ex['verdict'])}</div>"
            f"<ul>{''.join(f'<li>{_h(x)}</li>' for x in ex['messages'])}</ul>"
            f"<h2 id='projects'>Recommended Projects</h2>{_html_table(v['project_table'])}"
            f"<p class='small'>{_h(EFFORT_NOTE)}</p>{_html_projects(v, link)}")


def write_html(report: dict, path: str) -> None:
    v = build_view(report)
    m = v["meta"]
    toc = [("s1", "1. Executive Summary", False), ("s2", "2. Overview of Current Security Posture", False),
           ("s3", "3. Recommended Project Details", False)]
    toc += [(f"p-{d['id']}", f"3.{i} Project: {d['title']}", True) for i, d in enumerate(v["details"], 1)]
    toc += [("s4", "4. Compliance Mapping", False), ("s5", "5. Risk Ratings and Remediation", False)]
    if v["governance"]:
        toc.append(("s6", "6. Risk Governance", False))
    if v["history"]:
        toc.append(("s7", f"{v['history']['number']}. {v['history']['title']}", False))
    toc += [("apA", "Appendix A. Terminology", False), ("apB", "Appendix B. Security Posture Score Breakdown", False)]
    if v["appendix_c"]:
        toc.append(("apC", "Appendix C. PQC Readiness Score Breakdown", False))
    toc.append(("apD", "Appendix D. Method and Data Collection Gaps", False))
    parts = ["<h1>Table of Contents</h1><nav class='toc'><ol>" + "".join(
        f"<li class='{'sub' if sub else ''}'><a href='#{a}'>{_h(t)}</a></li>" for a, t, sub in toc) + "</ol></nav>",
        _html_exec_section(v, "h1", True)]
    ov = v["overview"]
    parts.append(f"<h1 id='s2'>2. Overview of Current Security Posture</h1><p class='lead'>Where the selected "
                 f"virtual services stand today: open risk, cryptographic exposure and protection coverage.</p>"
                 f"{_html_tiles(ov['tiles'])}{''.join(_html_stack(x) for x in ov['stacks'])}"
                 + _html_table(ov["vs_table"], "h3") + (_html_table(ov["software"]) if ov["software"] else ""))
    parts.append("<h1 id='s3'>3. Recommended Project Details</h1>")
    for i, d in enumerate(v["details"], 1):
        tiles = []
        for label, val, denom in d["metrics"]:
            txt, cls = _html_metric(label, val, denom)
            tiles.append(f"<div class='tile'><div class='n {cls}'>{txt}</div><div class='l'>{_h(label)}</div></div>")
        acts = "".join(f"<li><b>{_h(a['check_id'])} {_h(a['title'])}</b>{_h(a['remediation'])}"
                       f"{_html_doc(doc_link(a['check_id'], report['meta']['controller_version']))}"
                       f"<div class='small'>Affected: {_h(', '.join(sorted(set(a['vs']))))}</div></li>"
                       for a in d["actions"])
        parts.append(f"<h2 id='p-{d['id']}'>3.{i} Project: {_h(d['title'])}</h2><p class='lead'>{_h(d['why'])}</p>"
                     f"<div class='tiles'>{''.join(tiles)}</div>"
                     + "".join(_html_table(t) for t in d["tables"]) + _html_table(d["findings"])
                     + "<h3>Recommended actions</h3>"
                     + (f"<ul class='actions'>{acts}</ul>" if acts else "<div class='empty'>No open findings</div>"))
    comp = ["<h1 id='s4'>4. Compliance Mapping</h1><p class='lead'>Alignment of load balancer controls with the "
            "selected frameworks. Mappings reflect technical controls observable at the load balancer and are not a "
            "certification.</p><p class='small'>" + _h(LEVEL_NOTE) + "</p>", _html_table(v["comp_table"])]
    st_cls = {"Aligned": "ok", "Partial": "warn", "Gap": "bad", "Not assessed": "na"}
    for c in v["compliance"]:
        comp.append(f"<h3>{_h(c['framework'])} <span class='st' style='color:"
                    f"{STATUS_COLOR[st_cls.get(c['status'], 'na')]}'>{_h(c['status'])}</span> <span class='small'>"
                    f"{c['alignment'] if c['alignment'] is not None else 'n/a'}% aligned, {c['passed']} pass / "
                    f"{c['failed']} fail</span></h3>")
        if c["note"]:
            comp.append(f"<p class='small'>{_h(c['note'])}</p>")
        if c["reference"]:
            comp.append("<ul class='ref'>" + "".join(f"<li><b>{_h(r['id'])}</b>: {_h(r['text'])}</li>"
                                                     for r in c["reference"]) + "</ul>")
        if c["gaps"]["rows"]:
            comp.append(_html_table(c["gaps"]))
        if c["evidence"]["rows"]:
            comp.append(_html_table(c["evidence"], "h4"))
        if c["advice"]["rows"]:
            comp.append(_html_table(c["advice"], "h4"))
    parts.append("".join(comp))
    parts.append("<h1 id='s5'>5. Risk Ratings and Remediation</h1>" + _html_table(v["remediation"])
                 + _html_table(v["all_findings"]) + _html_governance(v, summary=False)
                 + _html_history(v, summary=False))
    terms = "".join(f"<tr><td><b>{_h(k)}</b></td><td>{_h(d)}</td></tr>" for k, d in v["terms"])
    parts.append(f"<h1 id='apA'>Appendix A. Terminology</h1><table class='dt'><thead><tr><th>Term</th>"
                 f"<th>Description</th></tr></thead><tbody>{terms}</tbody></table>")
    b = v["appendix_b"]
    parts.append("<h1 id='apB'>Appendix B. Security Posture Score Breakdown</h1><p class='lead'>Each virtual service "
                 "starts at 100 and loses points for every open finding, capped per severity so many low findings "
                 "cannot outweigh a critical one. Findings about an existing WAF (WAF-02 to WAF-06) cost at most 10 "
                 "points together and never more than having no WAF; the WAF limit column shows the points given back. Any "
                 "Critical finding caps the score at 80. The overall score is the average across virtual services, with the "
                 "same cap. " + _h(SCORE_NOTE) + "</p>"
                 + _html_table(b["weights"]) + _html_table(b["per_vs"]) + _html_table(b["projects"]) + _html_table(b["why"]))
    if v["appendix_c"]:
        c = v["appendix_c"]
        parts.append("<h1 id='apC'>Appendix C. PQC Readiness Score Breakdown</h1><p class='lead'>The PQC Readiness "
                     "Score is the average readiness level of TLS virtual services, scaled to 100.</p>"
                     + _html_table(c["levels"]) + _html_table(c["per_vs"]))
    gaps = "".join(f"<li>{_h(g)}</li>" for g in v["gaps"]) or "<li>None</li>"
    parts.append(f"<h1 id='apD'>Appendix D. Method and Data Collection Gaps</h1><p class='lead'>Configuration is a "
                 f"point-in-time snapshot at report generation. Observed metrics cover the report window and depend "
                 f"on controller log retention. API authentication status derived from logs is heuristic and should "
                 f"be verified.</p><h3>Data collection gaps</h3><ul>{gaps}</ul>")
    doc = _html_shell(v, m.get("report_title") or DEFAULT_REPORT_TITLE, None,
                      "".join(parts))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


def write_exec_html(report: dict, path: str, full_name: str) -> None:
    v = build_view(report)
    ex = v["ex"]
    pr = {"title": "Top Priorities", "header": ["Priority", "Severity", "Issue", "Services", "Action"],
          "widths": [1.0, 0.8, 2.2, 0.7, 4.0],
          "rows": [[f"{p['priority']} ({p['when']})", {"sev": p["severity"]}, p["issue"], p["affected"],
                    p["action"]] for p in ex["priorities"]]}
    body = (_html_exec_section(v, "h1", False) + _html_governance(v, summary=True)
            + _html_history(v, summary=True) + _html_table(pr, "h2") + _html_table(v["comp_table"], "h2")
            + _html_table(v["overview"]["vs_table"], "h2")
            + f"<p class='small'>Technical detail, evidence and full remediation steps: {_h(full_name)}. Compliance "
              f"alignment reflects controls observable at the load balancer and is not a certification.</p>")
    doc = _html_shell(v, m_title(v), "Executive Summary", body)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


def m_title(v: Dict[str, Any]) -> str:
    return v["meta"].get("report_title") or DEFAULT_REPORT_TITLE


# ---------------- PDF renderer ----------------


def _pdf_kit():
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.styles import ParagraphStyle
    F = rl_fonts()
    C = colors.HexColor
    ink, muted, head = C(BRAND["ink"]), C(BRAND["muted"]), C(BRAND["heading"])

    def ps(name, font, size, color=ink, leading=None, **kw):
        return ParagraphStyle(name, fontName=F[font], fontSize=size, leading=leading or size * 1.32,
                              textColor=color, **kw)
    st = {"body": ps("body", "light", 8.8, leading=12.2), "lead": ps("lead", "light", 9.4, leading=13.2,
                                                                         spaceAfter=6),
          "small": ps("small", "light", 7.4, muted, leading=9.8), "cell": ps("cell", "light", 7.3, leading=9.3),
          "cellb": ps("cellb", "medium", 7.3, leading=9.3), "th": ps("th", "medium", 6.2, C("#3d464d"), leading=7.8,
                                                                   splitLongWords=0),
          "cellnw": ps("cellnw", "light", 7.1, leading=9, splitLongWords=0),
          "h1": ps("h1", "regular", 17, head, leading=22, spaceBefore=2, spaceAfter=8),
          "h2": ps("h2", "regular", 13.5, head, leading=18, spaceBefore=10, spaceAfter=6),
          "h3": ps("h3", "regular", 10.6, head, leading=14, spaceBefore=9, spaceAfter=4),
          "ctitle": ps("ctitle", "regular", 12, head, alignment=TA_CENTER),
          "rt": ps("rt", "medium", 8, leading=10), "rs": ps("rs", "light", 6.6, muted, leading=8.4),
          "rv": ps("rv", "medium", 8.4), "pt": ps("pt", "regular", 10.6, C("#1f2326"), leading=13.5),
          "pw": ps("pw", "light", 7.2, C("#454b50"), leading=9.4), "chip": ps("chip", "medium", 6.8, leading=8.5,
                                                                             alignment=TA_CENTER),
          "mn": ps("mn", "regular", 14, leading=16), "ml": ps("ml", "light", 6.7, C("#4a5157"), leading=8.4),
          "tn": ps("tn", "regular", 15.5, leading=18, alignment=TA_CENTER),
          "tl": ps("tl", "light", 7, C("#454b50"), leading=8.8, alignment=TA_CENTER),
          "code": ParagraphStyle("code", fontName="Courier", fontSize=6.8, leading=8.6, textColor=ink),
          "toc0": ps("toc0", "regular", 10, C(BRAND["link"]), leading=19),
          "toc1": ps("toc1", "regular", 9.4, C(BRAND["link"]), leading=17, leftIndent=14)}
    return F, C, st


def _rl_minibar(frac: Optional[float], w: float = 30, h: float = 4.2, color: Optional[str] = None):
    from reportlab.graphics.shapes import Drawing, Rect
    from reportlab.lib import colors
    d = Drawing(w, h + 2)
    d.add(Rect(0, 1, w, h, rx=h / 2, ry=h / 2, fillColor=colors.HexColor(BRAND["track"]), strokeColor=None))
    if frac:
        fw = max(h, w * max(0.0, min(1.0, frac)))
        d.add(Rect(0, 1, fw, h, rx=h / 2, ry=h / 2, fillColor=colors.HexColor(color or BRAND["bar"]),
                   strokeColor=None))
    return d


_BREAK_AFTER = re.compile(r"(?<=[-_./:@])")


def _pdf_wrap(text: str, font: str, size: float, width: Optional[float]) -> str:
    """Escape text for a ReportLab Paragraph. Words wider than the column (long names such as
    Horizon-ConnectionServer-A-L7-Vs) are broken after - _ . / : @ instead of mid-word."""
    if not width or width <= 0:
        return html.escape(text)
    from reportlab.pdfbase.pdfmetrics import stringWidth
    out = []
    for word in text.split(" "):
        if stringWidth(word, font, size) <= width:
            out.append(html.escape(word))
            continue
        lines, cur = [], ""
        for piece in (p for p in _BREAK_AFTER.split(word) if p):
            if cur and stringWidth(cur + piece, font, size) > width:
                lines.append(cur)
                cur = piece
            else:
                cur += piece
        lines.append(cur)
        out.append("<br/>".join(html.escape(x) for x in lines))
    return " ".join(out)


def _pdf_effort(level: str, label: str, F: dict) -> Any:
    """Pill for the PDF: a flowable just wide enough for its text."""
    from reportlab.graphics.shapes import Drawing, Rect, String
    from reportlab.lib.colors import HexColor
    from reportlab.pdfbase.pdfmetrics import stringWidth
    bg, fg, bd = EFFORT_STYLE[level]
    w = stringWidth(label, F["medium"], 7.2) + 13
    d = Drawing(w, 12)
    d.add(Rect(0.4, 0.4, w - 0.8, 11.2, rx=5.6, ry=5.6, fillColor=HexColor(bg), strokeColor=HexColor(bd),
               strokeWidth=0.7))
    d.add(String(w / 2, 3.5, label, fontName=F["medium"], fontSize=7.2, fillColor=HexColor(fg), textAnchor="middle"))
    return d


def _pdf_cell(c: Any, st: dict, F: dict, width: Optional[float] = None):
    from reportlab.platypus import Paragraph, Table, TableStyle
    if isinstance(c, dict):
        if "effort" in c:
            return _pdf_effort(c["effort"], c["effort"], F)
        if "posture" in c:
            return rl_posture_badge(c["posture"], 66, 15)
        if "sev" in c:
            col = SEV_COLOR.get(c["sev"], "#6b767c")
            tail = f" {html.escape(str(c['t']))}" if c.get("t") else ""
            return Paragraph(f"<font name='{F['medium']}' color='{col}'>{html.escape(c.get('as', c['sev']))}</font>{tail}",
                             st["cell"])
        if "badge" in c:
            return Paragraph(f"<font name='{F['medium']}' color='{STATUS_COLOR.get(c.get('cls'), '#6b767c')}'>"
                             f"{html.escape(str(c['badge']))}</font>", st["cell"])
        if "doc" in c:
            return Paragraph(html.escape(c["t"]) + _pdf_doc(c["doc"]), st["cell"])
        if "code" in c:
            return Paragraph(_pdf_wrap(str(c["code"]), "Courier", st["code"].fontSize, width), st["code"])
        if "bar" in c:
            val = c["bar"]
            if val is None:
                return Paragraph("n/a", st["cell"])
            col = "#e05a00" if c.get("bad") and val > 0 else None
            t = Table([[_rl_minibar(val / 100, 24, 4, col), Paragraph(f"{val:g}%", st["cellnw"])]],
                      colWidths=[27, 30])
            t.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                                   ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                                   ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
            return t
        return Paragraph(_pdf_wrap(str(c.get("t", "")), st["cell"].fontName, st["cell"].fontSize, width),
                         st["cell"])
    return Paragraph(_pdf_wrap("" if c is None else str(c), st["cell"].fontName, st["cell"].fontSize, width),
                     st["cell"])


def _pdf_doc(d: Optional[Dict[str, str]]) -> str:
    return (f"<br/><font color='{BRAND['muted']}' size='7.2'>Documentation: <link href='{html.escape(d['url'])}' "
            f"color='#0079ad'>{html.escape(d['title'])}</link></font>" if d else "")


def _pdf_table(t: Dict[str, Any], avail: float, st: dict, F: dict, C) -> List[Any]:
    from reportlab.platypus import CondPageBreak, Paragraph, Table, TableStyle, Spacer
    # keep a heading on the same page as the first rows of its table
    out: List[Any] = [CondPageBreak(1.3 * 72), Paragraph(html.escape(t["title"]), st["h3"])] if t.get("title") else []
    if not t["rows"]:
        e = Table([[Paragraph("No Data Found", st["body"])]], colWidths=[avail], cornerRadii=[6, 6, 6, 6])
        e.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), C(BRAND["row"])), ("ALIGN", (0, 0), (-1, -1),
                                                                                    "CENTER"),
                               ("TOPPADDING", (0, 0), (-1, -1), 12), ("BOTTOMPADDING", (0, 0), (-1, -1), 12)]))
        return out + [e, Spacer(1, 4)]
    ws = t.get("widths") or [1] * len(t["header"])
    tot = sum(ws)
    cw = [avail * w / tot for w in ws]
    data = [[Paragraph(html.escape(h.upper()), st["th"]) for h in t["header"]]] + \
           [[_pdf_cell(c, st, F, cw[i] - 10.5) for i, c in enumerate(r)] for r in t["rows"]]
    tb = Table(data, colWidths=cw, repeatRows=1)
    tb.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("VALIGN", (0, 0), (-1, 0), "BOTTOM"),
                            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C(BRAND["row"])]),
                            ("LINEBELOW", (0, 1), (-1, -1), 2.6, C("#ffffff")),
                            ("LINEBELOW", (0, 0), (-1, 0), 0.6, C("#d3dce0")),
                            ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                            ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5)]))
    return out + [tb, Spacer(1, 4)] + ([Paragraph(html.escape(t["note"]), st["small"]), Spacer(1, 4)] if t.get("note") else [])


def _pdf_metric(label, val, denom, st, F) -> Any:
    from reportlab.platypus import Paragraph
    if denom == "%":
        txt = "n/a" if val is None else f"{val:g}%"
        bad = val is not None and ("ML-KEM" in label and val < 50 or "deprecated" in label and val > 0)
    elif isinstance(val, str):
        bad, txt = True, html.escape(val)
    else:
        bad = isinstance(val, (int, float)) and val > 0
        txt = f"{val}" + (f"<font size='8.5' color='{BRAND['ink']}'> / {denom}</font>" if denom is not None else "")
    col = BRAND["alert"] if bad else BRAND["ink"]
    return [Paragraph(f"<font color='{col}'>{txt}</font>", st["mn"]), Paragraph(html.escape(label), st["ml"])]


def _pdf_cards(v, avail, st, F, C) -> List[Any]:
    from reportlab.platypus import Paragraph, Table, TableStyle, Spacer
    cw = (avail - 12) / 2 if len(v["cards"]) > 1 else avail
    built = []
    for c in v["cards"]:
        rows = [[Paragraph(html.escape(c["title"]), st["ctitle"])]]
        rows.append([rl_posture_gauge(c["score"], 112) if c["score"] is not None
                     else Paragraph("Not assessed", st["body"])])
        chip = Table([[Paragraph(html.escape(c["chip"]), st["chip"])]], colWidths=[1.25 * 72],
                     cornerRadii=[6, 6, 6, 6])
        chip.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.9, C("#3d464d")), ("TOPPADDING", (0, 0), (-1, -1), 1),
                                  ("BOTTOMPADDING", (0, 0), (-1, -1), 2), ("BACKGROUND", (0, 0), (-1, -1),
                                                                           C("#ffffff"))]))
        rows.append([chip])
        sub = []
        for t, s, f, val in c["rows"]:
            sub.append([Paragraph(f"{html.escape(t)}<br/><font name='{F['light']}' size='6.5' color='#6b767c'>"
                                  f"{html.escape(s)}</font>", st["rt"]),
                        _rl_minibar(f, 30, 4.4) if f is not None else Paragraph("", st["rt"]),
                        Paragraph(html.escape(val), st["rv"])])
        inner = Table(sub, colWidths=[cw - 112, 36, 52])
        inner.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("TOPPADDING", (0, 0), (-1, -1), 1.4),
                                   ("BOTTOMPADDING", (0, 0), (-1, -1), 1.4), ("LEFTPADDING", (0, 0), (-1, -1), 0)]))
        rows.append([inner])
        card = Table(rows, colWidths=[cw], cornerRadii=[9, 9, 9, 9])
        card.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), C(BRAND["card"])),
                                  ("BOX", (0, 0), (-1, -1), 0.7, C(BRAND["card_border"])),
                                  ("ALIGN", (0, 0), (0, 2), "CENTER"), ("LEFTPADDING", (0, 0), (-1, -1), 12),
                                  ("RIGHTPADDING", (0, 0), (-1, -1), 12), ("TOPPADDING", (0, 0), (-1, 0), 10),
                                  ("BOTTOMPADDING", (0, -1), (-1, -1), 8)]))
        built.append(card)
    grid = Table([built], colWidths=[cw + 6] * len(built))
    grid.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                              ("RIGHTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 0),
                              ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
    feet = Table([[Paragraph(html.escape(c["foot"]), st["small"]) for c in v["cards"]]],
                 colWidths=[cw + 6] * len(built))
    feet.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 2), ("TOPPADDING", (0, 0), (-1, -1), 4)]))
    return [grid, feet, Spacer(1, 6)]


def _pdf_projects(v, avail, st, F, C) -> List[Any]:
    from reportlab.platypus import Paragraph, Table, TableStyle, Spacer
    cw = (avail - 10) / 2
    cards = []
    for p in v["projects"]:
        chip_txt = p["chip"]
        chip = Table([[Paragraph(html.escape(chip_txt), st["chip"])]], colWidths=[2.05 * 72], cornerRadii=[6] * 4)
        chip.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.9, C("#3d464d")), ("TOPPADDING", (0, 0), (-1, -1), 1),
                                  ("BOTTOMPADDING", (0, 0), (-1, -1), 2), ("BACKGROUND", (0, 0), (-1, -1),
                                                                           C("#ffffff"))]))
        mets = [_pdf_metric(lbl, val, den, st, F) for lbl, val, den in p["card_metrics"]]
        if len(mets) % 2:
            mets.append(Paragraph("", st["mn"]))
        mg = Table([mets[i:i + 2] for i in range(0, len(mets), 2)], colWidths=[(cw - 24) / 2] * 2)
        mg.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                                ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                                ("LINEABOVE", (0, 0), (-1, 0), 0.5, C("#e1e7ea"))]))
        head: Any = Paragraph(html.escape(p["title"]), st["pt"])
        if p["effort"]["effort"]:
            pill = _pdf_effort(p["effort"]["effort"], f"Effort: {p['effort']['effort']}", F)
            head = Table([[head, pill]], colWidths=[cw - 20 - pill.width - 6, pill.width + 6])
            head.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("ALIGN", (1, 0), (1, 0), "RIGHT"),
                                      ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                                      ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
        card = Table([[head], [Paragraph(html.escape(p["why"]), st["pw"])],
                      [chip], [mg]], colWidths=[cw], cornerRadii=[7, 7, 7, 7])
        card.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), C(BRAND["card"])),
                                  ("BOX", (0, 0), (-1, -1), 0.7, C(BRAND["card_border"])),
                                  ("LEFTPADDING", (0, 0), (-1, -1), 10), ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                                  ("TOPPADDING", (0, 0), (-1, 0), 9), ("BOTTOMPADDING", (0, -1), (-1, -1), 8)]))
        cards.append(card)
    if len(cards) % 2:
        cards.append("")
    grid = Table([cards[i:i + 2] for i in range(0, len(cards), 2)], colWidths=[cw + 5, cw + 5])
    grid.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                              ("RIGHTPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
                              ("TOPPADDING", (0, 0), (-1, -1), 0)]))
    return [grid, Spacer(1, 4)]


def _pdf_tiles(items: List[Tuple[Any, Any, str]], avail, st, F, C, per_row: int = 4) -> Any:
    from reportlab.platypus import Paragraph, Table, TableStyle
    tw = (avail - 8 * (per_row - 1)) / per_row
    cells = []
    for val, denom, label in items:
        if denom == "%":
            txt = "n/a" if val is None else f"{val:g}%"
            bad = val is not None and ("ML-KEM" in label and val < 50 or "deprecated" in label and val > 0)
        elif isinstance(val, str):
            bad, txt = True, html.escape(val)
        else:
            bad = isinstance(val, (int, float)) and val > 0 and label not in NEUTRAL_TILES
            txt = f"{val}" + (f"<font size='10' color='{BRAND['ink']}'> / {denom}</font>" if denom is not None else "")
        t = Table([[Paragraph(f"<font color='{BRAND['alert'] if bad else BRAND['ink']}'>{txt}</font>", st["tn"])],
                   [Paragraph(html.escape(label), st["tl"])]], colWidths=[tw], cornerRadii=[6] * 4)
        t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.8, C(BRAND["tile_border"])),
                               ("TOPPADDING", (0, 0), (-1, 0), 9), ("BOTTOMPADDING", (0, -1), (-1, -1), 9)]))
        cells.append(t)
    while len(cells) % per_row:
        cells.append("")
    grid = Table([cells[i:i + per_row] for i in range(0, len(cells), per_row)], colWidths=[tw + 8] * per_row)
    grid.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                              ("RIGHTPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                              ("TOPPADDING", (0, 0), (-1, -1), 0)]))
    return grid


def _pdf_stack(stk, avail, st, F, C) -> List[Any]:
    from reportlab.graphics.shapes import Drawing, Rect
    from reportlab.platypus import Paragraph, Table, TableStyle
    tot = sum(n for _, n, _ in stk["parts"]) or 1
    d = Drawing(avail, 10)
    d.add(Rect(0, 1, avail, 8, rx=4, ry=4, fillColor=C("#eef1f3"), strokeColor=None))
    x = 0.0
    for _, n, col in stk["parts"]:
        if n:
            w = avail * n / tot
            d.add(Rect(x, 1, w, 8, fillColor=C(col), strokeColor=None))
            x += w
    leg = [Paragraph(f"<font name='Helvetica' size='11' color='{col}'>•</font> {html.escape(k)} "
                     f"{_fmt_num(n)} ({100 * n / tot:.1f}%)", st["cell"]) for k, n, col in stk["parts"]]
    lt = Table([leg], colWidths=[avail / max(1, len(leg))] * len(leg))
    lt.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 2)]))
    return [Paragraph(f"<font name='{F['medium']}'>{html.escape(stk['title'])}</font>", st["body"]), d, lt]


def _pdf_build(path: str, v: Dict[str, Any], story_fn, title: str, subtitle: Optional[str], toc: bool) -> bool:
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.units import inch
        from reportlab.platypus import (BaseDocTemplate, Frame, PageTemplate, Paragraph, Spacer, PageBreak,
                                        NextPageTemplate)
        from reportlab.platypus.tableofcontents import TableOfContents
    except ImportError:
        LOG.warning("reportlab not installed: skipping PDF (pip install reportlab)")
        return False
    F, C, st = _pdf_kit()
    m = v["meta"]
    W, H = letter
    LM = 0.68 * inch
    avail = W - 2 * LM
    logo = m.get("brand_logo") if m.get("brand_logo") and os.path.exists(m["brand_logo"]) and \
        os.path.splitext(m["brand_logo"])[1].lower() in (".png", ".jpg", ".jpeg") else None

    def grad(c, x, y, w, h):
        c.saveState()
        p = c.beginPath()
        p.rect(x, y, w, h)
        c.clipPath(p, stroke=0, fill=0)
        c.linearGradient(x, y, x + w, y, [C(k) for k in BRAND["rule"]], extend=False)
        c.restoreState()

    def draw_logo(c, x, y, h):
        if logo:
            try:
                c.drawImage(logo, x, y, height=h, width=h * 6, preserveAspectRatio=True, anchor="sw", mask="auto")
                return True
            except Exception as e:
                LOG.debug("Logo draw failed: %s", e)
        return False

    def on_cover(c, doc):
        c.saveState()
        top = H * 0.47
        c.setFillColor(C(BRAND["navy"]))
        c.rect(0, top, W, H - top, stroke=0, fill=1)
        grad(c, 0, top - 5, W, 5)
        x = 0.9 * inch
        y = top - 0.75 * inch
        from reportlab.pdfbase.pdfmetrics import stringWidth
        words = title.split()
        if stringWidth(title, F["light"], 29) > W - 2 * x and len(words) > 1:  # balance a two-line title
            cut = min(range(1, len(words)), key=lambda i: max(stringWidth(" ".join(words[:i]), F["light"], 29),
                                                               stringWidth(" ".join(words[i:]), F["light"], 29)))
            title_markup = html.escape(" ".join(words[:cut])) + "<br/>" + html.escape(" ".join(words[cut:]))
        else:
            title_markup = html.escape(title)
        tp = Paragraph(title_markup + (f"<br/><font name='{F['medium']}' size='18'>{html.escape(subtitle)}"
                                             f"</font>" if subtitle else ""),
                       st["h1"].clone("ct", fontName=F["light"], fontSize=29, leading=34, textColor=C(BRAND["heading"])))
        w, h = tp.wrap(W - 2 * x, 3 * inch)
        tp.drawOn(c, x, y - h)
        y = y - h - 22
        c.setFont(F["medium"], 12)
        c.setFillColor(C(BRAND["ink"]))
        c.drawString(x, y, m["generated_at"])
        y -= 28
        rows = [("Report Name:", f"{title} {m['generated_at']}"), ("Report ID:", m.get("report_id", "")),
                ("Report Period:", f"{m.get('period_start', '')} to {m.get('period_end', '')}"),
                ("Controller:", m["controller"]), ("Generated by:", m.get("generated_by", ""))]
        for k, val in rows:
            c.setFont(F["light"], 9.6)
            c.setFillColor(C(BRAND["muted"]))
            c.drawString(x, y, k)
            c.setFont(F["regular"], 9.6)
            c.setFillColor(C(BRAND["ink"]))
            c.drawString(x + 1.15 * inch, y, str(val)[:90])
            y -= 16
        for i, b in enumerate(report_banners(m)):
            c.setFont(F["medium"], 8.5)
            c.setFillColor(C(BRAND["alert"]))
            c.drawString(x, y - 6 - i * 12, b[:120])
        draw_logo(c, 0.6 * inch, 0.55 * inch, 0.36 * inch)
        grad(c, 0, 0, W, 4)
        c.restoreState()

    def on_page(c, doc):
        c.saveState()
        grad(c, 0, H - 4, W, 4)
        c.setFont(F["medium"], 7.4)
        c.setFillColor(C("#1f2326"))
        label = "Security Assessment Report"
        c.drawString(LM, H - 0.42 * inch, label)
        c.setFont(F["light"], 7.4)
        c.setFillColor(C(BRAND["muted"]))
        c.drawString(LM + c.stringWidth(label, F["medium"], 7.4) + 3, H - 0.42 * inch, f"- {v['header']}"[:140])
        if not draw_logo(c, LM, 0.42 * inch, 0.26 * inch):
            c.setFont(F["medium"], 8)
            c.setFillColor(C("#1f2326"))
            c.drawString(LM, 0.48 * inch, PRODUCT_NAME)
        c.setFont(F["regular"], 8.4)
        c.setFillColor(C("#1f2326"))
        c.drawRightString(W - LM, 0.48 * inch, f"Security Assessment Report | {doc.page}")
        c.restoreState()

    class Doc(BaseDocTemplate):
        def afterFlowable(self, fl):
            info = getattr(fl, "_toc", None)
            if info:
                level, text, key = info
                self.canv.bookmarkPage(key)
                self.canv.addOutlineEntry(text, key, level=level, closed=level > 0)
                self.notify("TOCEntry", (level, text, self.page, key))

    doc = Doc(path, pagesize=letter, title=title + (f" - {subtitle}" if subtitle else ""),
              author="avi_security_report.py", leftMargin=LM, rightMargin=LM, topMargin=0.7 * inch,
              bottomMargin=0.8 * inch)
    doc.addPageTemplates([PageTemplate("cover", [Frame(0, 0, W, H, id="c")], onPage=on_cover),
                          PageTemplate("body", [Frame(LM, 0.8 * inch, avail, H - 1.5 * inch, id="b",
                                                      leftPadding=0, rightPadding=0, topPadding=0,
                                                      bottomPadding=0)], onPage=on_page)])
    counter = [0]

    def H_(level: int, text: str):
        p = Paragraph(html.escape(text), st["h1"] if level == 0 else st["h2"])
        counter[0] += 1
        p._toc = (level, text, f"sec{counter[0]}")
        return p

    story: List[Any] = [Spacer(1, 1), NextPageTemplate("body"), PageBreak()]
    if toc:
        t = TableOfContents(dotsMinLevel=-1)
        t.levelStyles = [st["toc0"], st["toc1"]]
        story += [Paragraph("Table of Contents", st["h1"]), t, PageBreak()]
    story += story_fn(H_, avail, st, F, C)
    try:
        doc.multiBuild(story) if toc else doc.build(story)
    except Exception:
        LOG.exception("PDF generation failed for %s", path)
        return False
    return True


def _pdf_info(items: List[Tuple[str, str]], avail, st, F) -> List[Any]:
    from reportlab.platypus import Paragraph, Spacer, Table, TableStyle
    rows = []
    for i in range(0, len(items), 2):
        r = []
        for k, val in items[i:i + 2]:
            r += [Paragraph(f"<font name='{F['regular']}'>{html.escape(k)}:</font>", st["cell"]),
                  Paragraph(html.escape(str(val)), st["cell"])]
        rows.append(r + [""] * (4 - len(r)))
    it = Table(rows, colWidths=[1.05 * 72, avail / 2 - 1.05 * 72] * 2)
    it.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                            ("TOPPADDING", (0, 0), (-1, -1), 1.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 1.5)]))
    return [it, Spacer(1, 10)]


def _pdf_verdict(text: str, avail, st, F, C) -> List[Any]:
    from reportlab.platypus import Paragraph, Spacer, Table, TableStyle
    vcol = {"": BRAND["alert"], "warn": "#d98b00", "ok": "#4f9a1a"}[_verdict_cls(text)]
    vb = Table([[Paragraph(f"<font name='{F['medium']}' color='{vcol}'>{html.escape(text)}</font>", st["body"])]],
               colWidths=[avail])
    vb.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), C("#f7f9fa")),
                            ("LINEBEFORE", (0, 0), (0, -1), 3.5, C(vcol)), ("TOPPADDING", (0, 0), (-1, -1), 7),
                            ("BOTTOMPADDING", (0, 0), (-1, -1), 7), ("LEFTPADDING", (0, 0), (-1, -1), 10)]))
    return [vb, Spacer(1, 4)]


def _pdf_exec_section(v, H_, avail, st, F, C, link: bool) -> List[Any]:
    from reportlab.platypus import Paragraph
    ex = v["ex"]
    out = [H_(0, "1. Executive Summary"),
           Paragraph("The scores summarize the cryptographic, post-quantum and application security posture of the "
                     "selected virtual services, with compliance alignment for the selected frameworks.", st["lead"])]
    out += _pdf_info(v["info"], avail, st, F) + _pdf_cards(v, avail, st, F, C)
    out += _pdf_verdict(ex["verdict"], avail, st, F, C) + [Paragraph("• " + html.escape(x), st["body"]) for x in ex["messages"]]
    return out


def _pdf_project_table(v, avail, st, F, C) -> List[Any]:
    from reportlab.platypus import Paragraph, Spacer
    return _pdf_table(v["project_table"], avail, st, F, C) + [Paragraph(html.escape(EFFORT_NOTE), st["small"]),
                                                              Spacer(1, 8)]


def _pdf_governance(v, H_, avail, st, F, C, summary: bool) -> List[Any]:
    from reportlab.platypus import CondPageBreak, PageBreak, Paragraph, Spacer
    g = v["governance"]
    if not g:
        return []
    out = [CondPageBreak(6 * 72) if summary else PageBreak(),
           Paragraph("Risk Governance", st["h1"]) if summary else H_(0, "6. Risk Governance"),
           Paragraph(html.escape(g["lead"]), st["lead"]), _pdf_tiles(g["tiles"], avail, st, F, C, per_row=3),
           Spacer(1, 6)] + _pdf_stack(g["stack"], avail, st, F, C)
    for t in (g["summary_tables"] if summary else g["tables"]):
        out += [CondPageBreak(1.4 * 72)] + _pdf_table(t, avail, st, F, C)
    return out


def _pdf_history(v, H_, avail, st, F, C, summary: bool) -> List[Any]:
    from reportlab.platypus import CondPageBreak, PageBreak, Paragraph, Spacer
    h = v["history"]
    if not h:
        return []
    out = [CondPageBreak(6 * 72) if summary else PageBreak(),
           Paragraph(h["title"], st["h1"]) if summary
           else H_(0, f"{h['number']}. {h['title']}"), Paragraph(html.escape(h["lead"]), st["lead"])]
    if h["tiles"]:
        out += [_pdf_tiles(h["tiles"], avail, st, F, C, per_row=4), Spacer(1, 4)]
    chart = _pdf_trend(h["rows"], avail, F, C)
    if chart:
        out += [Paragraph("Scores by assessment", st["h3"])] + chart
    for t in (h["summary_tables"] if summary else h["tables"]):
        out += [CondPageBreak(1.4 * 72)] + _pdf_table(t, avail, st, F, C)
    return out


def write_pdf(report: dict, path: str) -> bool:
    v = build_view(report)

    def story(H_, avail, st, F, C):
        from reportlab.platypus import Paragraph, PageBreak, Spacer, CondPageBreak, KeepTogether
        s = _pdf_exec_section(v, H_, avail, st, F, C, True)
        s += [CondPageBreak(4.2 * 72), Paragraph("Recommended Projects", st["h2"])] + \
            _pdf_project_table(v, avail, st, F, C) + _pdf_projects(v, avail, st, F, C)
        ov = v["overview"]
        s += [PageBreak(), H_(0, "2. Overview of Current Security Posture"),
              Paragraph("Where the selected virtual services stand today: open risk, cryptographic exposure and "
                        "protection coverage.", st["lead"]), _pdf_tiles(ov["tiles"], avail, st, F, C)]
        for stk in ov["stacks"]:
            s += [Spacer(1, 6)] + _pdf_stack(stk, avail, st, F, C)
        s += _pdf_table(ov["vs_table"], avail, st, F, C)
        if ov["software"]:
            s += _pdf_table(ov["software"], avail, st, F, C)
        s += [PageBreak(), H_(0, "3. Recommended Project Details")]
        for i, d in enumerate(v["details"], 1):
            s += [CondPageBreak(3.2 * 72), H_(1, f"3.{i} Project: {d['title']}"),
                  Paragraph(html.escape(d["why"]), st["lead"]),
                  _pdf_tiles([(val, den, lbl) for lbl, val, den in d["metrics"]], avail, st, F, C)]
            for t in d["tables"]:
                s += _pdf_table(t, avail, st, F, C)
            s += _pdf_table(d["findings"], avail, st, F, C)
            s.append(Paragraph("Recommended actions", st["h3"]))
            if not d["actions"]:
                s.append(Paragraph("No open findings.", st["body"]))
            for a in d["actions"]:
                s.append(KeepTogether([Paragraph(
                    f"<font name='{F['medium']}'>{html.escape(a['check_id'])} {html.escape(a['title'])}</font>"
                    f"<br/>{html.escape(a['remediation'])}{_pdf_doc(doc_link(a['check_id'], report['meta']['controller_version']))}<br/><font color='{BRAND['muted']}' size='7.2'>Affected: "
                    f"{html.escape(', '.join(sorted(set(a['vs']))))}</font>",
                    st["body"].clone("act", leftIndent=8, borderPadding=(0, 0, 0, 6), spaceAfter=5))]))
        s += [PageBreak(), H_(0, "4. Compliance Mapping"),
              Paragraph("Alignment of load balancer controls with the selected frameworks. Mappings reflect technical "
                        "controls observable at the load balancer and are not a certification.", st["lead"]),
              Paragraph(html.escape(LEVEL_NOTE), st["small"])]
        s += _pdf_table(v["comp_table"], avail, st, F, C)
        st_cls = {"Aligned": "ok", "Partial": "warn", "Gap": "bad", "Not assessed": "na"}
        for c in v["compliance"]:
            s.append(CondPageBreak(1.6 * 72))
            s.append(Paragraph(f"{html.escape(c['framework'])} <font name='{F['medium']}' size='9' color='"
                               f"{STATUS_COLOR[st_cls.get(c['status'], 'na')]}'>{html.escape(c['status'])}</font>"
                               f"<font name='{F['light']}' size='8' color='{BRAND['muted']}'>  "
                               f"{c['alignment'] if c['alignment'] is not None else 'n/a'}% aligned, {c['passed']} "
                               f"pass / {c['failed']} fail</font>", st["h3"]))
            if c["note"]:
                s.append(Paragraph(html.escape(c["note"]), st["small"]))
            for r in c["reference"]:
                s.append(Paragraph(f"<font name='{F['medium']}'>{html.escape(r['id'])}</font>: "
                                   f"{html.escape(r['text'])}", st["small"]))
            if c["gaps"]["rows"]:
                s += _pdf_table(c["gaps"], avail, st, F, C)
            if c["evidence"]["rows"]:
                s += _pdf_table(c["evidence"], avail, st, F, C)
            if c["advice"]["rows"]:
                s += _pdf_table(c["advice"], avail, st, F, C)
        s += [PageBreak(), H_(0, "5. Risk Ratings and Remediation")]
        s += _pdf_table(v["remediation"], avail, st, F, C) + _pdf_table(v["all_findings"], avail, st, F, C)
        s += _pdf_governance(v, H_, avail, st, F, C, summary=False)
        s += _pdf_history(v, H_, avail, st, F, C, summary=False)
        s += [PageBreak(), H_(0, "Appendix A. Terminology")]
        s += _pdf_table({"title": None, "header": ["Term", "Description"], "widths": [1.6, 5.4],
                         "rows": [[{"t": k}, d] for k, d in v["terms"]]}, avail, st, F, C)
        b = v["appendix_b"]
        s += [PageBreak(), H_(0, "Appendix B. Security Posture Score Breakdown"),
              Paragraph("Each virtual service starts at 100 and loses points for every open finding, capped per "
                        "severity so many low findings cannot outweigh a critical one. Findings about an existing WAF "
                        "(WAF-02 to WAF-06) cost at most 10 points together and never more than having no WAF; the WAF "
                        "limit column shows the points given back. Any Critical finding caps the score at 80. The overall "
                        "score is the average across virtual services, with the same cap. "
                        + html.escape(SCORE_NOTE),
                        st["lead"])]
        s += _pdf_table(b["weights"], avail * 0.6, st, F, C) + _pdf_table(b["per_vs"], avail, st, F, C) + \
            _pdf_table(b["projects"], avail, st, F, C) + _pdf_table(b["why"], avail, st, F, C)
        if v["appendix_c"]:
            c = v["appendix_c"]
            s += [PageBreak(), H_(0, "Appendix C. PQC Readiness Score Breakdown"),
                  Paragraph("The PQC Readiness Score is the average readiness level of TLS virtual services, scaled "
                            "to 100.", st["lead"])]
            s += _pdf_table(c["levels"], avail, st, F, C) + _pdf_table(c["per_vs"], avail, st, F, C)
        s += [PageBreak(), H_(0, "Appendix D. Method and Data Collection Gaps"),
              Paragraph("Configuration is a point-in-time snapshot at report generation. Observed metrics cover the "
                        "report window and depend on controller log retention. API authentication status derived "
                        "from logs is heuristic and should be verified.", st["lead"]),
              Paragraph("Data collection gaps", st["h3"])]
        s += [Paragraph("• " + html.escape(g), st["body"]) for g in v["gaps"]] or \
             [Paragraph("None", st["body"])]
        return s

    return _pdf_build(path, v, story, m_title(v), None, toc=True)


def write_exec_pdf(report: dict, path: str, full_name: str) -> bool:
    v = build_view(report)
    ex = v["ex"]

    def story(H_, avail, st, F, C):
        from reportlab.platypus import Paragraph, CondPageBreak
        s = _pdf_exec_section(v, H_, avail, st, F, C, False)
        s += _pdf_governance(v, H_, avail, st, F, C, summary=True)
        s += _pdf_history(v, H_, avail, st, F, C, summary=True)
        s += [CondPageBreak(6 * 72), Paragraph("Recommended Projects", st["h1"])] + \
            _pdf_project_table(v, avail, st, F, C) + _pdf_projects(v, avail, st, F, C)
        pr = {"title": "Top Priorities", "header": ["Priority", "Severity", "Issue", "Services", "Action"],
              "widths": [1.0, 0.8, 2.2, 0.7, 4.0],
              "rows": [[f"{p['priority']} ({p['when']})", {"sev": p["severity"]}, p["issue"], p["affected"],
                        p["action"]] for p in ex["priorities"]]}
        s += [CondPageBreak(2.6 * 72)] + _pdf_table(pr, avail, st, F, C) + _pdf_table(v["comp_table"], avail, st, F, C) + \
            _pdf_table(v["overview"]["vs_table"], avail, st, F, C)
        s.append(Paragraph(f"Technical detail, evidence and full remediation steps: {html.escape(full_name)}. "
                           f"Compliance alignment reflects controls observable at the load balancer and is not a "
                           f"certification.", st["small"]))
        return s

    return _pdf_build(path, v, story, m_title(v), "Executive Summary", toc=False)


# --------------------------------------------------------------------------
# Executive summary (separate leadership report)
# --------------------------------------------------------------------------

PQC_SHORT = {0: "Not ready", 1: "TLS 1.3 only", 2: "Hybrid PQC", 3: "CNSA 2.0 KEM", 4: "CNSA 2.0"}


def _first_sentence(t: str) -> str:
    m = re.match(r"(.+?[.;])(\s|$)", t or "")
    return (m.group(1) if m else (t or "")).rstrip(";").strip()


def build_exec_summary(report: dict) -> Dict[str, Any]:
    """Distil the full report into a short leadership view."""
    m, es, rk = report["meta"], report["executive_summary"], report["risk"]
    findings = rk["findings"]
    scores = rk["vs_scores"]
    sev = es["severity_counts"]
    inv = {i["name"]: i for i in report["inventory"]}
    n_vs = len(inv)
    crit_vs = sorted({f["vs"] for f in findings if f["severity"] == "Critical"})
    if sev["Critical"]:
        verdict = (f"Action required: {sev['Critical']} critical finding(s) across {len(crit_vs)} of {n_vs} "
                   f"virtual service(s) need immediate remediation.")
    elif sev["High"]:
        verdict = f"Attention needed: no critical findings, but {sev['High']} high-severity finding(s) remain open."
    else:
        verdict = "Good standing: no critical or high-severity findings in scope."

    pq = es["pqc"]
    tls_vs = report["cryptographic_posture"]["virtual_services"]
    certs = report["cryptographic_posture"]["certificates"]
    expired = [c for c in certs if c["expiry_status"] == "expired"]
    expiring = [c for c in certs if c["expiry_status"] in ("critical", "warning")]
    scope_checks = set(m.get("checks_in_scope", []))
    rollup = [r for r in report["compliance_mapping"].values() if r["alignment_pct"] is not None]
    avg_align = round(sum(r["alignment_pct"] for r in rollup) / len(rollup), 1) if rollup else None

    msgs = [f"Overall security posture is {es['overall_level']} ({es['overall_score']}/100) across {n_vs} virtual "
            f"service(s): {sev['Critical']} critical, {sev['High']} high and {sev['Medium']} medium findings."]
    if tls_vs and m["pqc_in_report"]:
        msg = (f"Post-quantum readiness: {pq['pqc_kex']} of {pq['tls_vs']} TLS services offer ML-KEM key exchange"
               + (f" and {pq['cnsa2_kem']} reach the CNSA 2.0 ML-KEM-1024 level." if m["pqc_target"] == "CNSA 2.0" else "."))
        if pq["pqc_kex"] < pq["tls_vs"] and not {"CNSA2", "N53", "ZT", "PCI", "DODZT"} & set(m["framework_keys"]):
            msg += (" No selected framework asks for it, but it counts in the security score. A hybrid group such as X25519MLKEM768 in the SSL/TLS profile's EC "
                    "Named Curve protects sessions recorded today.")
        not_ready = [v["vs"] for v in tls_vs if v["pqc"]["score"] == 0]
        if not_ready:
            msg += f" {len(not_ready)} service(s) cannot negotiate PQC because TLS 1.3 is disabled."
        if any(v["pqc"].get("fips_conflict") for v in tls_vs):
            msg += " FIPS mode currently blocks PQC negotiation on this controller."
        msgs.append(msg)
    warn = [x for x in report.get("advisories", []) if x["title"].startswith("Clients without")]
    if warn:
        msgs.append(f"Client compatibility: {len(warn)} service(s) accept only ML-DSA signatures, so clients without "
                    f"ML-DSA support cannot connect ({', '.join(x['vs'] for x in warn)}).")
    outside = sum(1 for f in report["risk"]["findings"] if not f["frameworks"])
    if outside:
        msgs.append(f"{outside} finding(s) come from checks that the selected frameworks do not cover. They count in the security "
                    "score but not in a compliance result.")
    if len(rollup) == 1:
        r = rollup[0]
        msgs.append(f"{r['framework']} alignment is {r['alignment_pct']}% ({r['status']}) with {len(r['gaps'])} open "
                    f"gap(s).")
    elif rollup:
        lo, hi = min(rollup, key=lambda r: r["alignment_pct"]), max(rollup, key=lambda r: r["alignment_pct"])
        msgs.append(f"Compliance alignment averages {avg_align}% across {len(rollup)} framework(s); weakest is "
                    f"{lo['framework']} ({lo['alignment_pct']}%), strongest is {hi['framework']} "
                    f"({hi['alignment_pct']}%).")
    if certs and scope_checks & {"CRT-01"}:
        if expired or expiring:
            msgs.append(f"Certificates: {len(expired)} expired and {len(expiring)} expiring within the warning window "
                        f"out of {len(certs)} in use.")
    app = report["application_security"]
    no_waf = [a["vs"] for a in app if a["waf"].get("applicable") and not a["waf"].get("present")]
    unauth = sum(len(a["api"].get("unauthenticated", [])) for a in app if a["api"].get("applicable"))
    shadow = sum(a["api"]["counts"].get("Shadow", 0) + a["api"]["counts"].get("Zombie", 0)
                 for a in app if a["api"].get("applicable"))
    app_bits = []
    if no_waf and "WAF-01" in scope_checks:
        app_bits.append(f"{len(no_waf)} web service(s) have no WAF")
    if unauth and "API-01" in scope_checks:
        app_bits.append(f"{unauth} API endpoint(s) show no authentication")
    if shadow and "API-02" in scope_checks:
        app_bits.append(f"{shadow} Shadow or Zombie API(s) are receiving traffic")
    if app_bits:
        msgs.append("Application exposure: " + "; ".join(app_bits) + ".")

    hit = [r for r in (report.get("software") or {}).get("rows", []) if r["status"] != "No match"]
    if hit:
        bad = sorted({r["component"] for r in hit if r["status"] == "Affected"})
        msgs.append("Software: " + (f"{', '.join(bad)} run a version affected by a published security advisory. " if bad else "")
                    + ("Other versions need a patch check. " if bad and len(hit) > len(bad) else "" if bad else
                       "check that the latest security patch is installed. ") + "The overview lists the versions and fixes.")
    if (report.get("software") or {}).get("warning"):
        msgs.append(report["software"]["warning"])
    g = report.get("governance")
    if g:
        msgs.append(f"Customer decisions: {g['lowered']} finding(s) rated lower, {g['raised']} rated higher and "
                    f"{len(g['not_applicable'])} marked not applicable. Scores use the technical severity.")
    asks = sorted({x["check_id"] for r in report["compliance_mapping"].values() for x in r["needs_evidence"]})
    if asks:
        msgs.append(f"Evidence needed: {', '.join(asks)} cannot be settled from the configuration alone. The compliance "
                    f"section lists what to show.")

    vs_rows = []
    for name, sc in sorted(scores.items(), key=lambda x: x[1]["score"]):
        fs = [f for f in findings if f["vs"] == name]
        top = fs[0] if fs else None  # findings are sorted most severe first
        pqv = next((v["pqc"] for v in tls_vs if v["vs"] == name), None)
        vs_rows.append({"vs": name, "tenant": inv.get(name, {}).get("tenant"), "level": sc["level"],
                        "score": sc["score"], "critical": sc["counts"].get("Critical", 0),
                        "high": sc["counts"].get("High", 0),
                        "pqc": PQC_SHORT.get(pqv["score"], "n/a") if pqv and pqv.get("applicable") else "n/a",
                        "top_issue": f"{top['title']}" if top else "No open findings",
                        "top_sev": top["severity"] if top else "PASS"})
    priorities = [{"priority": pl["priority"].split(" ")[0], "when": pl["priority"].split(" ", 1)[-1].strip("()"),
                   "severity": pl["severity"], "issue": pl["title"], "affected": pl["affected"],
                   "frameworks": pl["frameworks"], "action": _first_sentence(pl["remediation"])}
                  for pl in rk["remediation_plan"][:6]]
    kpis = [("Security posture", es["overall_score"], es["overall_level"]),
            ("Critical", sev["Critical"], "findings"), ("High", sev["High"], "findings")]
    if tls_vs:
        kpis.append(("PQC key exchange", f"{pq['pqc_kex']}/{pq['tls_vs']}", "TLS services"))
    if avg_align is not None:
        kpis.append(("Compliance", f"{avg_align}%", "average alignment"))
    if certs:
        kpis.append(("Certificates", len(expired) + len(expiring), "expired or expiring"))
    return {"verdict": verdict, "kpis": kpis, "messages": msgs, "scorecard": rollup, "vs": vs_rows,
            "priorities": priorities, "n_vs": n_vs}


def _exec_scope(m: dict, ex: dict) -> str:
    return (f"{ex['n_vs']} virtual service(s) | Tenants: {', '.join(m['tenants'])} | Clouds: {', '.join(m['clouds'])} "
            f"| Window: {m['duration_label']} | Controller: {m['controller']} (v{m['controller_version']})")


def write_exec_markdown(report: dict, path: str, full_name: str) -> None:
    m, ex = report["meta"], build_exec_summary(report)
    L = [f"# Executive Summary: {md(m['report_type_label'])}", "",
         f"*{md(_exec_scope(m, ex))}*", "", f"*Generated {md(m['generated_at'])}. Profile: {md(m['profile_label'])}. Frameworks: "
         f"{md(', '.join(m.get('frameworks', [])))}*", ""]
    L += [f"> **{md(b)}**" for b in report_banners(m)] + ([""] if report_banners(m) else [])
    kp_md = [f"{k[1]}/100 ({k[2]})" if k[0] == "Security posture" else f"{k[1]} {k[2]}" for k in ex["kpis"]]
    L += [f"**{md(ex['verdict'])}**", ""] + _md_scores(report["executive_summary"]) + ["",
          _md_table([k[0] for k in ex["kpis"]], [kp_md]), "", "## Key messages", ""] + \
        [f"- {md(x)}" for x in ex["messages"]] + [""] + _md_projects(report)
    L += _md_governance(report, summary=True) + _md_history(report, summary=True)
    L += ["", "## Compliance scorecard", "",
          _md_table(["Framework", "Status", "Alignment", "Open gaps"],
                    [[r["framework"], r["status"], f"{r['alignment_pct']}%", len(r["gaps"])] for r in ex["scorecard"]]),
          "", "## Virtual service risk", "",
          _md_table(["Virtual service", "Tenant", "Security posture", "Critical", "High", "PQC", "Most severe issue"],
                    [[v["vs"], v["tenant"], f"{v['score']} ({v['level']})", v["critical"], v["high"], v["pqc"],
                      v["top_issue"]] for v in ex["vs"]]),
          "", "## Top priorities", "",
          _md_table(["Priority", "Timing", "Issue", "Services", "Action"],
                    [[p["priority"], p["when"], p["issue"], p["affected"], p["action"]] for p in ex["priorities"]]),
          "", f"*Technical detail, evidence and full remediation steps: {md(full_name)}*"]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L) + "\n")


def _report_type_arg(value: str) -> str:
    try:
        split_report_type(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from e
    return value.lower()


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Avi Load Balancer Web/Application Security and PQC compliance report",
                                formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    g = p.add_argument_group("connection")
    g.add_argument("--controller", default=os.environ.get("AVI_CONTROLLER"), help="Controller FQDN/IP or URL")
    g.add_argument("--username", default=os.environ.get("AVI_USERNAME"))
    g.add_argument("--password", default=os.environ.get("AVI_PASSWORD"), help="Prefer AVI_PASSWORD env or prompt")
    g.add_argument("--token", default=os.environ.get("AVI_TOKEN"), help="Avi API token (used with --username)")
    g.add_argument("--api-version", default=os.environ.get("AVI_API_VERSION", "32.1.4"))
    g.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification of the controller")
    g.add_argument("--ca-bundle", help="CA bundle for controller certificate verification")
    g.add_argument("--timeout", type=int, default=60)
    s = p.add_argument_group("selection (skip the prompts)")
    s.add_argument("--tenant", action="append", help="Tenant name(s), comma separated, or 'all'")
    s.add_argument("--cloud", action="append", help="Cloud name(s) or 'all'")
    s.add_argument("--vs", action="append", help="Virtual service name(s) or 'all'")
    s.add_argument("--report-type", type=_report_type_arg, metavar="TYPE",
                   help="platform, app, web, full (web and application) or all. A comma list such as platform,web works too. "
                        "Platform Security is always a separate report")
    s.add_argument("--platform-baseline", choices=[k for k, _ in BASELINE_MENU],
                   help="What Platform Security compares with: the Avi Hardening Guide, the VMware STIG Readiness Guide, or both "
                        "(default: stig with --profile dod, otherwise hardening)")
    s.add_argument("--duration", choices=list(DURATIONS))
    s.add_argument("--profile", choices=list(PROFILES),
                   help="Where Avi is deployed; selects the matching frameworks. Add more with --framework, or use custom "
                        "to choose them all yourself")
    s.add_argument("--framework", action="append", metavar="NAME",
                   help="Compliance framework(s), comma separated or repeated, or 'all'. Names: "
                        "cnsa1, cnsa2, fips140-3, fips140-2, gdpr, hipaa, pci, 800-207, dod-zt, 800-53")
    s.add_argument("--non-interactive", action="store_true", help="Never prompt; unspecified selections = all/full/7d")
    a = p.add_argument_group("analysis")
    a.add_argument("--cert-warn-days", type=int, default=30)
    a.add_argument("--cert-crit-days", type=int, default=7)
    a.add_argument("--require-fips", action="store_true", help="Raise FIPS findings to High (priority and compliance; the score is not affected)")
    a.add_argument("--risk-policy", metavar="FILE",
                   help="YAML or JSON file that marks checks as not applicable or sets your own residual risk")
    hist = a.add_mutually_exclusive_group()
    hist.add_argument("--history", metavar="FOLDER",
                      help="Compare with earlier JSON reports in FOLDER and its subfolders (default: the --output-dir "
                           "folder); adds score trends and finding changes")
    hist.add_argument("--baseline", metavar="REPORT.json",
                      help="Compare with this one saved JSON report, for example the first assessment, and ignore reports made "
                           "in between")
    hist.add_argument("--no-history", action="store_true", help="Do not compare with earlier reports")
    a.add_argument("--openapi-spec", action="append", default=[], metavar="VS_NAME=FILE",
                   help="OpenAPI spec used as the SOZA baseline for a VS (JSON, or YAML with PyYAML)")
    a.add_argument("--api-discovery-endpoint", action="append", default=[], metavar="TEMPLATE",
                   help="Native API discovery path template, e.g. /api/<object>?virtualservice_ref.uuid={vs_uuid}")
    a.add_argument("--kex-log-field", action="append", default=[],
                   help="Log field holding the negotiated key-exchange group")
    a.add_argument("--max-api-paths", type=int, default=1000)
    a.add_argument("--no-traffic", action="store_true", help="Configuration-only (skip log/metric queries)")
    o = p.add_argument_group("output")
    o.add_argument("--output-dir", default="./avi_reports")
    o.add_argument("--formats", default="json,md,html,csv,pdf")
    o.add_argument("--no-exec-summary", action="store_true",
                   help="Skip the separate executive summary (written in each of the md, html and pdf formats)")
    o.add_argument("--menu-page-size", type=int, default=10)
    o.add_argument("--sanitize", action="store_true",
                   help="Replace tenant, cloud, VS, host, IP, certificate, policy and API path identifiers with "
                        "consistent placeholders so the report can be shared")
    o.add_argument("--sanitize-keep-paths", action="store_true",
                   help="With --sanitize, keep API endpoint paths as observed")
    o.add_argument("--sanitize-key", metavar="FILE",
                   help="With --sanitize, write the placeholder-to-real mapping to FILE (0600). Keep it private and "
                        "outside the report folder")
    o.add_argument("--report-title", default=DEFAULT_REPORT_TITLE,
                   help="Title on the report cover")
    o.add_argument("--brand-logo", metavar="FILE",
                   help="PNG or JPEG logo for the cover and page footers (use only assets you are permitted to use)")
    o.add_argument("--demo", action="store_true", help="Use built-in sample data (no controller)")
    ad = p.add_argument_group("security advisories")
    ad.add_argument("--advisories", metavar="FILE", help="Advisory list to use instead of the advisories.json next to this script")
    ad.add_argument("--check-advisories", action="store_true",
                    help="Compare the advisory list with Broadcom's site, print what to review and exit. Needs internet access, "
                         "not a controller. Exit code: 0 nothing to review, 1 something to review, 2 the check failed")
    r = p.add_argument_group("run control")
    r.add_argument("--workers", type=int, default=None,
                   help="Virtual services analyzed in parallel, 1 to 16 (default: automatic, 4 below 20 virtual "
                        "services, 8 below 200, 12 above)")
    r.add_argument("--no-prefetch", action="store_true",
                   help="Fetch every referenced configuration object individually instead of in bulk")
    r.add_argument("--dry-run", action="store_true",
                   help="Resolve the selection and estimate API calls and run time, then exit without analyzing "
                        "or writing files")
    r.add_argument("--no-progress", action="store_true", help="Plain progress log lines instead of live bars")
    r.add_argument("--tui", action="store_true", help="Full-screen terminal interface (requires textual)")
    o.add_argument("-v", "--verbose", action="store_true")
    return p.parse_args(argv)


class RunCancelled(Exception):
    """Raised inside a run when the user cancels it (TUI)."""


class _StderrHandler(logging.StreamHandler):
    """Writes to whatever sys.stderr is at emit time (lets live progress displays capture log lines)."""

    @property
    def stream(self):
        return sys.stderr

    @stream.setter
    def stream(self, value):
        pass


def setup_logging(verbose: bool, logfile: Optional[str] = None) -> None:
    LOG.setLevel(logging.DEBUG)
    for h in list(LOG.handlers):
        if isinstance(h, logging.FileHandler):
            h.close()
    LOG.handlers.clear()
    ch = _StderrHandler()
    ch.setLevel(logging.DEBUG if verbose else logging.INFO)
    ch.setFormatter(logging.Formatter("%(levelname)-7s %(message)s"))
    LOG.addHandler(ch)
    if logfile:
        fh = logging.FileHandler(logfile, encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s"))
        LOG.addHandler(fh)


def make_client(args):
    if args.demo:
        return MockAviClient()
    interactive = sys.stdin.isatty() and not args.non_interactive
    if not args.controller:
        if not interactive:
            raise AviError("--controller (or AVI_CONTROLLER) is required")
        args.controller = input("Avi controller (FQDN or IP): ").strip()
    if not args.username:
        if not interactive:
            raise AviError("--username (or AVI_USERNAME) is required")
        args.username = input("Username: ").strip()
    if not args.password and not args.token:
        if not interactive:
            raise AviError("Provide --password/AVI_PASSWORD or --token/AVI_TOKEN")
        mode = input("Authenticate with [p]assword or API [t]oken? [p]: ").strip().lower()
        if mode.startswith("t"):
            args.token = getpass.getpass("API token: ")
        else:
            args.password = getpass.getpass("Password: ")
    verify: Any = args.ca_bundle or (not args.insecure)
    if args.insecure and not args.ca_bundle:
        LOG.warning("!" * 70)
        LOG.warning("TLS certificate verification is DISABLED (--insecure). Credentials are sent to %s without",
                    args.controller)
        LOG.warning("verifying its identity. Use --ca-bundle with your CA certificate outside of a lab.")
        LOG.warning("!" * 70)
    c = AviClient(args.controller, args.username, args.password, args.token, verify, args.api_version, args.timeout)
    if args.api_discovery_endpoint:
        c.api_discovery_candidates = args.api_discovery_endpoint
    return c


def select(items, names, title, label, all_label, interactive, page_size, what, allow_back=False):
    pre = filter_by_names(items, names, what)
    if pre is not None:
        return pre
    if not interactive:
        return list(items)
    return paginated_select(title, items, label, all_label, page_size, allow_back=allow_back)


def run_selection(client, args, interactive: bool) -> Dict[str, Any]:
    """Walk the selection menus as ordered steps. Any prompted menu after the first offers [b] back,
    which returns to the previous prompted menu with earlier answers kept for the steps before it.
    Steps fixed by command-line flags are applied silently and skipped when going back."""
    st: Dict[str, Any] = {}
    tenants = sorted(client.paginate("/api/tenant", tenant="admin"), key=lambda t: t.get("name", ""))
    if not tenants:
        raise AviError("No tenants visible to this account")
    tenant_by_uuid = {t["uuid"]: t["name"] for t in tenants}
    clouds = sorted({c["uuid"]: c for c in client.paginate("/api/cloud", tenant="*")}.values(),
                    key=lambda c: c.get("name", ""))
    cloud_by_uuid = {c["uuid"]: c["name"] for c in clouds}
    vs_cache: Dict[str, List[dict]] = {}

    def vs_tenant(v):
        return name_from_ref(v.get("tenant_ref")) or tenant_by_uuid.get(uuid_from_ref(v.get("tenant_ref")), "?")

    def list_vs(sel_t, all_tenants) -> List[dict]:
        key = "*" if all_tenants else ",".join(sorted(t["name"] for t in sel_t))
        if key not in vs_cache:
            LOG.info("Listing virtual services...")
            if all_tenants:
                vs_cache[key] = client.paginate("/api/virtualservice", tenant="*")
            else:
                out: List[dict] = []
                for t in sel_t:
                    out.extend(client.paginate("/api/virtualservice", tenant=t["name"]))
                vs_cache[key] = out
        return vs_cache[key]

    # The profile and --framework together. With neither, prompts ask for both; other runs use every framework.
    fixed = profile_frameworks(args.profile, args.framework)
    open_fw = interactive and args.framework is None and args.profile in (None, "custom")
    if args.profile == "custom" and not fixed and not interactive and split_report_type(args.report_type)[1]:
        raise AviError("--profile custom needs --framework with the frameworks to assess")
    preset = bool(args.profile and args.profile != "custom")
    pre_types = report_types_for(fixed) if fixed and not preset and len(fixed) < len(FRAMEWORKS) else None
    st.update(profile=args.profile or "custom", platform=[], fw_keys=[])

    def needs_vs() -> bool:
        return bool(st.get("rtype")) or "stig" in st["platform"]

    def step_tenant(back):
        if not needs_vs():
            st.update(sel_t=list(tenants), all_tenants=True)
            return
        st["sel_t"] = select(tenants, args.tenant, "Which tenant?", lambda t: t.get("name"), "All Tenants",
                             interactive, args.menu_page_size, "Tenant", back)
        if not st["sel_t"]:
            raise AviError("No tenants selected")
        st["all_tenants"] = len(st["sel_t"]) == len(tenants)

    def step_cloud(back):
        if not needs_vs():
            st["sel_c"] = list(clouds)
            return
        st["sel_c"] = select(clouds, args.cloud, "Which cloud?", lambda c: f"{c.get('name')}  "
                             f"({(c.get('vtype') or '').replace('CLOUD_', '')})".rstrip(" ()"), "All Clouds",
                             interactive, args.menu_page_size, "Cloud", back)
        if not st["sel_c"]:
            raise AviError("No clouds selected")

    def step_vs(back):
        if not needs_vs():
            st["sel_vs"] = []
            return
        names = {t["name"] for t in st["sel_t"]}
        cuuids = {c["uuid"] for c in st["sel_c"]}
        uniq = {v["uuid"]: v for v in list_vs(st["sel_t"], st["all_tenants"])}
        cands = sorted([v for v in uniq.values() if vs_tenant(v) in names
                        and uuid_from_ref(v.get("cloud_ref")) in cuuids],
                       key=lambda v: (vs_tenant(v), v.get("name", "")))
        if not cands:
            if back:
                print("\n  No virtual services match the selected tenants and clouds. Returning to the previous "
                      "menu.")
                raise GoBack
            raise AviError("No virtual services match the selected tenants and clouds")
        st["sel_vs"] = select(cands, args.vs, "Which virtual service?",
                              lambda v: f"{v.get('name')}  [tenant: {vs_tenant(v)}, cloud: "
                                        f"{cloud_by_uuid.get(uuid_from_ref(v.get('cloud_ref')), '?')}]",
                              "All Virtual Services", interactive, args.menu_page_size, "Virtual service", back)
        if not st["sel_vs"]:
            raise AviError("No virtual services selected")

    def step_report(back):
        value = args.report_type
        if value is None and interactive:
            menu = [(k, lbl) for k, lbl in REPORT_MENU if pre_types is None or k in pre_types or k == "all" and "full" in pre_types]
            value = simple_choice("Which type of report?", menu, back)
        elif value is None and pre_types and len(pre_types) == 1:
            value = pre_types[0]
        st["want_platform"], st["rtype"] = split_report_type(value)

    def step_baseline(back):
        st["platform"] = []
        if st["want_platform"]:
            b = args.platform_baseline or (simple_choice("Compare the platform with which guide?", BASELINE_MENU, back)
                                           if interactive else "stig" if args.profile == "dod" else "hardening")
            st["platform"] = ["hardening", "stig"] if b == "both" else [b]

    def step_profile(back):
        if st["rtype"] and open_fw and args.profile is None:
            st["profile"] = simple_choice("Where is Avi deployed?", profile_menu(), back)

    def step_frameworks(back):
        rtype, requested = st["rtype"], fixed
        if not rtype:
            st["fw_keys"] = []
            return
        valid_fw = applicable_frameworks(rtype)
        if open_fw:
            start = [k for k in PROFILES[st["profile"]][1] if k in valid_fw]
            excluded = [FRAMEWORKS[k] for k in FRAMEWORKS if k not in valid_fw]
            if excluded:
                print(f"\n  Note: {', '.join(excluded)} cover only cryptographic controls and are available in Web Security "
                      f"and {REPORT_TYPES['full']} reports.")
            st["fw_keys"] = choose_frameworks(valid_fw, start, rtype, back)
            if not set(start) <= set(st["fw_keys"]):  # a framework of the profile was removed
                st["profile"] = "custom"
            return
        if requested is None or len(requested) == len(FRAMEWORKS):
            st["fw_keys"] = valid_fw
            return
        fw_keys = [k for k in requested if k in valid_fw]
        dropped = [k for k in requested if k not in valid_fw]
        article = "an" if REPORT_TYPES[rtype][0] in "AEIOU" else "a"
        verb = "has" if len(dropped) == 1 else "have"
        if dropped and fw_keys:
            LOG.warning("%s %s no checks in %s %s report and %s been left out. Use --report-type web or full to "
                        "include %s.", ", ".join(FRAMEWORKS[k] for k in dropped), verb, article,
                        REPORT_TYPES[rtype], verb, "it" if len(dropped) == 1 else "them")
        elif dropped:  # nothing left: move to the narrowest report type that covers the request
            new_type = report_types_for(requested)[0]
            LOG.warning("%s %s no checks in %s %s report; switching the report type to %s.",
                        ", ".join(FRAMEWORKS[k] for k in dropped), verb, article, REPORT_TYPES[rtype],
                        REPORT_TYPES[new_type])
            st["rtype"], fw_keys = new_type, list(requested)
        st["fw_keys"] = fw_keys

    def step_duration(back):
        st["dkey"] = args.duration or (simple_choice("Duration?", [(k, v[0]) for k, v in DURATIONS.items()], back)
                                       if interactive and st["rtype"] else "7d")

    # each step with the condition under which it asks something
    steps = [
        (step_report, lambda: interactive and args.report_type is None),
        (step_baseline, lambda: interactive and st["want_platform"] and args.platform_baseline is None),
        (step_profile, lambda: st["rtype"] and open_fw and args.profile is None),
        (step_frameworks, lambda: st["rtype"] and open_fw),
        (step_tenant, lambda: interactive and needs_vs() and args.tenant is None),
        (step_cloud, lambda: interactive and needs_vs() and args.cloud is None),
        (step_vs, lambda: interactive and needs_vs() and args.vs is None),
        (step_duration, lambda: interactive and st["rtype"] and args.duration is None)]
    i = 0
    while i < len(steps):
        asked = [k for k in range(i) if steps[k][1]()]
        try:
            steps[i][0](bool(asked))
            i += 1
        except GoBack:
            i = asked[-1]
    st.update(tenants=tenants, clouds=clouds, cloud_by_uuid=cloud_by_uuid, vs_tenant=vs_tenant)
    return st


# --------------------------------------------------------------------------
# Progress reporting (rich live display, plain log lines, or the TUI)
# --------------------------------------------------------------------------


class ProgressReporter:
    """No-op base. Stages: 'analyze' (one step per VS), 'evaluate', 'write' (one step per output file)."""

    def start(self, key: str, label: str, total: Optional[int] = None) -> None: ...

    def advance(self, key: str, n: int = 1, label: Optional[str] = None) -> None: ...

    def finish(self, key: str, label: Optional[str] = None) -> None: ...

    def status(self, text: str) -> None:
        """Called from worker threads with what that worker is doing right now."""

    def close(self) -> None: ...

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class LogProgress(ProgressReporter):
    """Plain progress lines for cron, CI and redirected output (at most every 10 s or 10%)."""

    def __init__(self):
        self.t: Dict[str, Dict[str, Any]] = {}
        self.lock = threading.Lock()

    def start(self, key, label, total=None):
        self.t[key] = {"label": label, "total": total, "done": 0, "t0": time.monotonic(), "last": 0.0, "pct": -1}

    def advance(self, key, n=1, label=None):
        with self.lock:
            t = self.t.get(key)
            if not t:
                return
            t["done"] += n
            if not t["total"]:
                return
            pct = int(100 * t["done"] / t["total"])
            now = time.monotonic()
            small = t["total"] < 10  # short stages (evaluate, write) log only when complete
            if t["done"] >= t["total"] or (not small and (now - t["last"] >= 10 or pct // 10 > t["pct"] // 10)):
                el = now - t["t0"]
                eta = el / t["done"] * (t["total"] - t["done"]) if t["done"] else 0
                LOG.info("%s: %d/%d (%d%%), elapsed %s, ETA %s", t["label"], t["done"], t["total"], pct,
                         _fmt_secs(el), _fmt_secs(eta))
                t["last"], t["pct"] = now, pct


def _fmt_secs(sec: float) -> str:
    sec = int(sec)
    return f"{sec // 3600}:{sec % 3600 // 60:02d}:{sec % 60:02d}" if sec >= 3600 else f"{sec // 60}:{sec % 60:02d}"


class RichProgress(ProgressReporter):
    """Live multi-line progress: one bar per stage plus a status line per worker thread."""

    def __init__(self, title: str):
        from rich.console import Console
        from rich.progress import (Progress, ProgressColumn, SpinnerColumn, TextColumn, BarColumn,
                                   MofNCompleteColumn, TaskProgressColumn, TimeElapsedColumn, TimeRemainingColumn)
        from rich.text import Text

        class StageOnly(ProgressColumn):
            """Show the wrapped column on stage rows only; worker status rows stay text-only."""

            def __init__(self, inner):
                super().__init__()
                self.inner = inner

            def render(self, task):
                return Text("") if task.fields.get("worker") else self.inner.render(task)

        self.console = Console(stderr=True)
        self.console.print(f"[bold]{title}[/bold]")
        self.p = Progress(SpinnerColumn(), TextColumn("{task.description}", markup=False),
                          StageOnly(BarColumn(bar_width=32)), StageOnly(MofNCompleteColumn()),
                          StageOnly(TaskProgressColumn()), StageOnly(TimeElapsedColumn()),
                          StageOnly(TextColumn("ETA")), StageOnly(TimeRemainingColumn()), console=self.console,
                          transient=False, refresh_per_second=8, redirect_stderr=True, redirect_stdout=True)
        self.tasks: Dict[str, Any] = {}
        self.workers: Dict[int, Any] = {}
        self.lock = threading.Lock()
        self.p.start()

    def start(self, key, label, total=None):
        self.tasks[key] = self.p.add_task(f"{label:<16}", total=total)

    def advance(self, key, n=1, label=None):
        if key in self.tasks:
            self.p.advance(self.tasks[key], n)
            if label:
                self.p.update(self.tasks[key], description=f"{label:<16}")

    def finish(self, key, label=None):
        if key in self.tasks:
            tid = self.tasks[key]
            total = self.p.tasks[[t.id for t in self.p.tasks].index(tid)].total or 1
            self.p.update(tid, completed=total, total=total, description=f"{label or ''}"[:60] or None)
        if key == "analyze":
            with self.lock:
                for tid in self.workers.values():
                    self.p.remove_task(tid)
                self.workers.clear()

    def status(self, text):
        ident = threading.get_ident()
        with self.lock:
            if ident not in self.workers:
                self.workers[ident] = self.p.add_task("", total=None, worker=True)
            self.p.update(self.workers[ident], description=f"  {text}"[:90])

    def close(self):
        try:
            self.p.stop()
        except Exception:
            pass


def make_progress(args, title: str) -> ProgressReporter:
    if getattr(args, "no_progress", False):
        return LogProgress()
    if sys.stderr.isatty():
        try:
            return RichProgress(title)
        except ImportError:
            LOG.debug("rich not installed; using plain progress lines")
    return LogProgress()


# --------------------------------------------------------------------------
# Assessment pipeline (shared by the prompts, the TUI and non-interactive runs)
# --------------------------------------------------------------------------


def connect(args):
    """Create the client and log in. Raises AviError."""
    client = make_client(args)
    client.login()
    return client


def controller_context(client) -> Dict[str, Any]:
    version = client.get_version()
    if parse_version(version) != (0,) and parse_version(version) < MIN_PQC_VERSION:
        LOG.warning("Controller %s is older than 31.2.1: PQC checks will report not-ready.", version)
    sysconf = client.get_system_config()
    return {"version": version, "fips_mode": bool(sysconf.get("fips_mode"))}


def _load_openapi(args) -> Dict[str, Dict[str, bool]]:
    openapi = {}
    for spec in args.openapi_spec:
        if "=" not in spec:
            LOG.warning("Ignoring --openapi-spec %s (expected VS_NAME=FILE)", spec)
            continue
        vsn, fpath = spec.split("=", 1)
        try:
            openapi[vsn] = load_openapi_spec(fpath)
            LOG.info("Loaded OpenAPI baseline for %s (%d paths)", vsn, len(openapi[vsn]))
        except Exception as e:
            LOG.error("Could not load OpenAPI spec %s: %s", fpath, e)
    return openapi


def output_names(args, rtype: str) -> Tuple[str, List[str]]:
    policy = policy_for(args, {c.cid for c in CHECKS})
    stem = f"avi_{rtype}_security_report" + ("_sanitized" if args.sanitize else "")
    fmts = [x.strip().lower() for x in args.formats.split(",") if x.strip()]
    names = []
    if "json" in fmts:
        names.append(f"{stem}.json")
    if "csv" in fmts:
        names += [f"{stem}_{n}.csv" for n in ("findings", "vs_inventory", "cipher_inventory", "certificates",
                                               "api_inventory", "waf_rule_matches", "waf_sources", "compliance_matrix")
                  + (("risk_register", "risk_policy_notes") if policy else ())
                  + (("history", "changes") if getattr(args, "_history_used", False) else ())]
    for ext in ("md", "html", "pdf"):
        if ext in fmts:
            names.append(f"{stem}.{ext}")
    if any(r.get("review_by") for sec in POLICY_SECTIONS for r in (policy or {}).get(sec, [])):
        names.append(f"{stem}_review_dates.ics")
    if not args.no_exec_summary:
        names += [f"{stem}_executive_summary.{ext}" for ext in ("md", "html", "pdf") if ext in fmts]
    return stem, names


def estimate_run(client, args, sel: Dict[str, Any]) -> Dict[str, Any]:
    """Estimate API calls and duration for a run without performing it (used by --dry-run)."""
    ref_keys = ("application_profile_ref", "ssl_profile_ref", "waf_policy_ref", "bot_policy_ref",
                "network_security_policy_ref", "analytics_profile_ref", "vsvip_ref", "pool_ref", "pool_group_ref")
    per_type: Dict[str, set] = defaultdict(set)
    analytics = tls_vs = 0
    for v in sel["sel_vs"]:
        for k in ref_keys:
            if v.get(k):
                per_type[k].add(uuid_from_ref(v[k]))
        for r in v.get("ssl_key_and_certificate_refs") or []:
            per_type["cert"].add(uuid_from_ref(r))
        for hp in v.get("http_policies") or []:
            per_type["httppolicy"].add(uuid_from_ref(hp.get("http_policy_set_ref")))
        if v.get("waf_policy_ref"):
            per_type["crs"].add(uuid_from_ref(v["waf_policy_ref"]))  # about one rule set per WAF policy
        if args.no_traffic or not sel["rtype"]:
            continue
        ssl_on = any(sv.get("enable_ssl") for sv in v.get("services", []) or [])
        if ssl_on:
            tls_vs += 1
            analytics += 3  # TLS versions, ciphers, key exchange (field learned once)
        analytics += 1 + (6 if v.get("waf_policy_ref") else 0) + 2  # DoS metric, WAF events, rules and sources, API discovery/URIs
    analytics += len(args.kex_log_field or KEX_LOG_FIELD_CANDIDATES) - 1 if tls_vs and not args.no_traffic else 0
    bulk = not args.no_prefetch and len(sel["sel_vs"]) > 1
    cfg = sum(min(len(u), -(-len(u) // PREFETCH_PAGE_SIZE) + 1) if bulk and len(u) >= PREFETCH_MIN_OBJECTS
              else len(u) for u in per_type.values())
    cfg += 1 if sel["rtype"] else 0  # Service Engine versions
    cfg += 14 if sel.get("platform") else 0  # system settings, accounts, alerting, backup and Service Engines
    lat = sorted(client.latencies) or [0.2]
    med = lat[len(lat) // 2]
    workers = resolve_workers(args.workers, len(sel["sel_vs"]))
    low = cfg * med + analytics * med / workers
    high = cfg * med + analytics * max(med * 5, 1.0) / workers  # analytics queries are often much slower
    return {"vs": len(sel["sel_vs"]), "tls_vs": tls_vs, "config_calls": cfg, "analytics_calls": analytics,
            "median_latency_ms": round(med * 1000), "workers": workers, "est_low_s": low, "est_high_s": high,
            "bulk": bulk}


def dry_run_plan(client, args, sel: Dict[str, Any], ctxc: Dict[str, Any]) -> Tuple[List[Tuple[str, str]], List[str]]:
    """Rows describing what a run would do, and the files it would write (shared by the CLI and the TUI)."""
    rtype, fw_keys = sel["rtype"], sel["fw_keys"]
    earlier = find_history(args)
    found = len(earlier["runs"]) if earlier else 0
    args._history_used = bool(found or args.history)
    chosen = getattr(args, "_baseline", None)
    est = estimate_run(client, args, sel)
    names = [n for b in sel.get("platform") or []
             for n in platform_module().output_names(sys.modules[__name__], args, b)[1]] + \
        (output_names(args, rtype)[1] if rtype else [])
    folders = len(sel.get("platform") or []) + bool(rtype)
    by_tenant = Counter(sel["vs_tenant"](v) for v in sel["sel_vs"])
    rows = [
        ("Controller", f"{getattr(client, 'base', args.controller)} (v{ctxc['version']}, FIPS mode "
                       f"{'on' if ctxc['fips_mode'] else 'off'})"),
        *([("Virtual services", f"{est['vs']}" + (f" ({est['tls_vs']} with TLS)" if rtype else "") + " across " +
            ", ".join(f"{t}: {n}" for t, n in sorted(by_tenant.items())))] if sel["sel_vs"] else []),
        ("Reports" if folders > 1 else "Report", selection_label(sel) + (f", {DURATIONS[sel['dkey']][0]}" if rtype else "")),
        *([("Profile", PROFILES[sel.get("profile", "custom")][0]),
           ("Frameworks", ", ".join(FRAMEWORKS[k] for k in fw_keys) +
            f" ({len(checks_in_scope(REPORT_SCOPE[rtype], fw_keys))} checks mapped; the score uses all security checks)")] if rtype else []),
        ("API calls", f"about {est['config_calls']} configuration" + (" (bulk loaded)" if est["bulk"] else "")
                      + f" + up to {est['analytics_calls']} analytics"
                      + (" (traffic analysis skipped: --no-traffic)" if args.no_traffic else
                         "; services with no traffic in the window need fewer")),
        ("Measured latency", f"{est['median_latency_ms']} ms median per call (from discovery)"),
        ("Estimated time", f"{_fmt_secs(est['est_low_s'])} to {_fmt_secs(est['est_high_s'])} with "
                           f"{est['workers']} worker(s); long windows make analytics queries slower"),
        ("Sanitize", "yes" if args.sanitize else "no"),
        ("Risk policy", f"{args._policy['rules']} rule(s)" if getattr(args, "_policy", None) else "none"),
        ("History", "off (--no-history)" if args.no_history else
         f"baseline from {chosen['ts']:%Y-%m-%d %H:%M} UTC" if chosen else
         f"{found} earlier report(s) in {args.history or args.output_dir}; only comparable ones are used" if found
         else "no earlier reports found"),
        ("Would write", f"{len(names)} file(s) in {folders} folder(s) under {os.path.abspath(args.output_dir)}"),
    ]
    return rows, names


def print_dry_run(client, args, sel: Dict[str, Any], ctxc: Dict[str, Any]) -> None:
    rows, names = dry_run_plan(client, args, sel, ctxc)
    try:
        from rich.console import Console
        from rich.table import Table
        t = Table(title="Dry run: nothing has been queried for analysis and no files were written",
                  show_header=False, title_justify="left")
        t.add_column(style="bold")
        t.add_column()
        for k, v in rows:
            t.add_row(k, v)
        Console().print(t)
        Console().print("  " + "\n  ".join(names), style="dim")
    except ImportError:
        print("\nDry run: nothing has been queried for analysis and no files were written")
        for k, v in rows:
            print(f"  {k:<17} {v}")
        print("  " + "\n  ".join(names))


def resolve_workers(requested: Optional[int], n_vs: int) -> int:
    """--workers N, or automatic: 4 for small selections, 8 for 20+ virtual services, 12 for 200+."""
    if requested:
        return max(1, min(requested, 16, n_vs or 1))
    return max(1, min(4 if n_vs < 20 else 8 if n_vs < 200 else 12, n_vs or 1))


def formats_of(args) -> set:
    return {x.strip().lower() for x in args.formats.split(",") if x.strip()}


def open_report_folder(args, kind: str) -> str:
    """Create the owner-only folder of one report and send the log there."""
    ts = utcnow().strftime("%Y%m%d-%H%M%S")
    outdir = os.path.join(args.output_dir, f"avi-{kind}-report-{ts}" + ("-sanitized" if args.sanitize else ""))
    os.makedirs(outdir, mode=0o700, exist_ok=True)
    setup_logging(args.verbose, os.path.join(outdir, "run.log"))
    if getattr(args, "_quiet_console", False):  # TUI: keep log lines off the terminal
        for h in LOG.handlers:
            if not isinstance(h, logging.FileHandler):
                h.setLevel(logging.CRITICAL + 1)
    for h in getattr(args, "_extra_log_handlers", []):  # e.g. the TUI log pane
        LOG.addHandler(h)
    return outdir


def attach_history(args, report: dict) -> None:
    """Compare the report with earlier ones and add the result to it."""
    report["history"] = None
    earlier = find_history(args)
    h = None
    if earlier:
        try:
            h = compare_history(earlier, report)
        except Exception as e:  # a problem with old files must never cost the current report
            LOG.warning("Could not compare with earlier reports (%s); this report has no history section", e)
            LOG.debug("Traceback", exc_info=True)
    if h:
        LOG.info("History: compared with %d earlier report(s)%s", h["compared"],
                 "".join(f"; {n} skipped ({k})" for k, n in h["skipped"].items()))
        if h["baseline"] and not h["compared"]:
            LOG.warning("The baseline cannot be compared with this report: %s", ", ".join(h["skipped"]))
        if h["compared"] or args.history or h["baseline"]:  # a first run has nothing to show unless history was asked for
            report["history"] = h
    if not report["history"]:
        for f in report["risk"]["findings"]:
            for k in ("change", "first_seen", "open_since", "days_open"):
                f.pop(k, None)
    args._history_used = bool(report["history"])
    if "json" not in args.formats.lower() and not getattr(args, "no_history", False):
        LOG.info("This run is not saved as JSON, so later runs cannot compare with it (add json to --formats)")
    if report["history"]:  # the dates also belong to the critical findings list
        report["executive_summary"]["critical_findings"] = [dict(f) for f in report["risk"]["findings"]
                                                            if f["severity"] == "Critical"]


def run_sanitizer(args) -> Sanitizer:
    """One sanitizer per run, so the same name has the same placeholder in every report of the run."""
    if getattr(args, "_sanitizer", None) is None:
        args._sanitizer = Sanitizer(keep_paths=args.sanitize_keep_paths)
    return args._sanitizer


def write_sanitize_key(args, sanitizer: Sanitizer) -> None:
    LOG.info("Sanitized report: %d identifiers replaced", len(sanitizer.map) + len(sanitizer.segmap) + len(sanitizer.people))
    if args.sanitize_key:
        kp = os.path.abspath(args.sanitize_key)
        base = os.path.abspath(args.output_dir)
        if os.path.commonpath([kp, base]) == base:
            LOG.warning("--sanitize-key points inside the output folder; anyone you share the folder with "
                        "can reverse the sanitization. Store the key elsewhere.")
        write_private(kp, json.dumps(sanitizer.key(), indent=2))
        LOG.info("Sanitization key written to %s (owner-only). Do not share it.", kp)


def scrub_log(outdir: str, sanitizer: Sanitizer, extra: Optional[Callable[[str], str]] = None) -> None:
    """run.log was written with real names as the run progressed; replace them there too."""
    logpath = os.path.join(outdir, "run.log")
    for h in [h for h in LOG.handlers if isinstance(h, logging.FileHandler)]:
        h.close()
        LOG.removeHandler(h)
    if os.path.exists(logpath):
        with open(logpath, encoding="utf-8") as fh:
            text = fh.read()
        write_private(logpath, sanitizer.text(extra(text) if extra else text))


def selection_label(sel: Dict[str, Any]) -> str:
    """The reports of a run in words."""
    names = dict(BASELINE_MENU)
    out = [f"Platform Security ({', '.join(names[b] for b in sel['platform'])})"] if sel.get("platform") else []
    return " + ".join(out + ([REPORT_TYPES[sel["rtype"]]] if sel["rtype"] else []))


def run_reports(client, args, sel: Dict[str, Any], ctxc: Dict[str, Any],
                progress: Optional[ProgressReporter] = None) -> List[Dict[str, Any]]:
    """Write every selected report. Each has its own folder, full report and executive summary."""
    progress = progress or ProgressReporter()
    args._sanitizer = None
    out = []
    for b in sel.get("platform") or []:
        out.append(platform_module().run(sys.modules[__name__], client, args, sel, ctxc, b, progress))
    if sel["rtype"]:
        out.append(run_assessment(client, args, sel, ctxc, progress))
    return out


def run_assessment(client, args, sel: Dict[str, Any], ctxc: Dict[str, Any],
                   progress: Optional[ProgressReporter] = None) -> Dict[str, Any]:
    """Analyze the selected virtual services, evaluate, and write every requested output."""
    progress = progress or ProgressReporter()
    started = time.time()
    clouds, sel_t, sel_c, sel_vs = sel["clouds"], sel["sel_t"], sel["sel_c"], sel["sel_vs"]
    all_tenants, cloud_by_uuid, vs_tenant = sel["all_tenants"], sel["cloud_by_uuid"], sel["vs_tenant"]
    rtype, fw_keys, dkey = sel["rtype"], sel["fw_keys"], sel["dkey"]
    scope = REPORT_SCOPE[rtype]
    dlabel, dsec = DURATIONS[dkey]
    outdir = open_report_folder(args, rtype)
    ctx = {"duration": dsec, "fips_mode": ctxc["fips_mode"], "version_tuple": parse_version(ctxc["version"]),
           "cert_warn_days": args.cert_warn_days, "cert_crit_days": args.cert_crit_days,
           "require_fips": args.require_fips, "no_traffic": args.no_traffic,
           "kex_fields": args.kex_log_field or KEX_LOG_FIELD_CANDIDATES, "openapi": _load_openapi(args),
           "max_api_paths": args.max_api_paths, "kex_state": new_kex_state()}

    # -- analyze (parallel) --
    tl = threading.local()
    def on_request(desc: str) -> None:
        if getattr(progress, "cancelled", False):  # cooperative cancel: stop before the next API call
            raise RunCancelled("Run cancelled")
        progress.status(f"{getattr(tl, 'vs', '')}: {desc}")

    client.on_request = on_request
    progress.start("analyze", "Analyzing VS", len(sel_vs))
    results: List[Optional[dict]] = [None] * len(sel_vs)

    def work(i: int, v: dict) -> None:
        tl.vs = v.get("name")
        t = vs_tenant(v)
        cname = cloud_by_uuid.get(uuid_from_ref(v.get("cloud_ref")), "?")
        LOG.debug("Analyzing %s (tenant %s)", v.get("name"), t)
        results[i] = build_facts(client, v, t, cname, ctx)

    if not args.no_prefetch and len(sel_vs) > 1:
        progress.status("Loading configuration objects in bulk")
        t0 = time.monotonic()
        pf = client.prefetch(sel_vs)
        if pf["calls"]:
            LOG.info("Loaded %d configuration objects in %d bulk request(s) (%.1fs), saving about %d request(s)",
                     pf["objects"], pf["calls"], time.monotonic() - t0, pf["saved"])
    workers = resolve_workers(args.workers, len(sel_vs))
    LOG.info("Analyzing %d virtual service(s) with %d worker(s)", len(sel_vs), workers)
    try:
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="avi") as ex:
            futs = {ex.submit(work, i, v): v for i, v in enumerate(sel_vs)}
            for fut in as_completed(futs):
                v = futs[fut]
                if getattr(progress, "cancelled", False):
                    ex.shutdown(wait=True, cancel_futures=True)
                    raise RunCancelled("Run cancelled")
                try:
                    fut.result()
                except RunCancelled:
                    continue
                except Exception as e:
                    LOG.error("Failed to analyze %s: %s", v.get("name"), e)
                    LOG.debug("Traceback", exc_info=True)
                    client.gaps.append(f"{v.get('name')}: analysis failed ({e})")
                progress.advance("analyze")
    finally:
        client.on_request = None
    progress.finish("analyze", f"Analyzed {len(sel_vs)} VS")
    facts_list = [r for r in results if r is not None]

    # -- evaluate --
    progress.start("evaluate", "Evaluating", 1)
    findings, evals = evaluate(facts_list, ctx, scope, fw_keys)
    governance = None
    policy = policy_for(args, {c.cid for c in CHECKS})
    if policy:
        with_na = overall_score(score_vs(facts_list, findings))
        findings, governance = apply_risk_policy(policy, findings, evals)
        governance["score_with_not_applicable"] = with_na
        for x in governance["notes"]:
            LOG.info("Risk policy: %s on %s: %s", x["check_id"], x["vs"], x["note"])
    meta = {"controller": getattr(client, "base", args.controller), "controller_version": ctxc["version"],
            "generated_at": utcnow().strftime("%Y-%m-%d %H:%M UTC"), "report_type": rtype,
            "report_type_label": REPORT_TYPES[rtype],
            "tenants": [t["name"] for t in sel_t] if not all_tenants else ["All Tenants"],
            "clouds": [c["name"] for c in sel_c] if len(sel_c) != len(clouds) else ["All Clouds"],
            "virtual_services": [v.get("name") for v in sel_vs], "duration_key": dkey,
            "duration_label": dlabel, "duration_seconds": dsec, "fips_mode": ctxc["fips_mode"],
            "script_version": SCRIPT_VERSION, "demo": bool(args.demo),
            "tls_verification": bool(args.demo or args.ca_bundle or not args.insecure),
            "profile": sel.get("profile", "custom"), "profile_label": PROFILES[sel.get("profile", "custom")][0],
            "pqc_target": pqc_target(fw_keys), "pqc_in_report": "pqc" in scope,
            "framework_keys": fw_keys, "frameworks": [FRAMEWORKS[k] for k in fw_keys],
            "checks_in_scope": sorted(c.cid for c in checks_to_run(scope, fw_keys)), "score_basis": SCORE_BASIS,
            "generated_ts": utcnow().isoformat(timespec="seconds"), "rule_fingerprints": rule_fingerprints(ctx),
            "report_id": str(__import__("uuid").uuid4()),
            "generated_by": getattr(client, "username", None) or ("demo" if args.demo else "unknown"),
            "period_start": (utcnow() - dt.timedelta(seconds=dsec)).strftime("%Y-%m-%d"),
            "period_end": utcnow().strftime("%Y-%m-%d"),
            "report_title": args.report_title, "brand_logo": args.brand_logo}
    software = platform_module().software_status(sys.modules[__name__], client, ctxc["version"])
    report = build_report(meta, facts_list, findings, evals, list(client.gaps), governance, software)
    attach_history(args, report)
    sanitizer = None
    if args.sanitize:
        sanitizer = run_sanitizer(args)
        report = sanitizer.sanitize_report(report, facts_list)
        report["meta"]["generated_by"] = "redacted"
        write_sanitize_key(args, sanitizer)
    if report["history"]:
        report["history"].pop("names", None)  # only needed for sanitizing
    progress.advance("evaluate")
    progress.finish("evaluate", "Evaluated")

    # -- write --
    stem, planned = output_names(args, rtype)
    fmts = formats_of(args)
    progress.start("write", "Writing report", max(1, len(planned)))
    written: List[str] = []

    def done(name: str) -> None:
        written.append(name)
        progress.advance("write", 1)

    if "json" in fmts:
        write_json(report, os.path.join(outdir, f"{stem}.json"))
        done(f"{stem}.json")
    if "csv" in fmts:
        for x in write_csvs(report, outdir, stem):
            done(os.path.basename(x))
    if "md" in fmts:
        write_markdown(report, os.path.join(outdir, f"{stem}.md"))
        done(f"{stem}.md")
    if "html" in fmts:
        write_html(report, os.path.join(outdir, f"{stem}.html"))
        done(f"{stem}.html")
    if "pdf" in fmts and write_pdf(report, os.path.join(outdir, f"{stem}.pdf")):
        done(f"{stem}.pdf")
    cal = review_calendar(report) if report["governance"] else None
    if cal:
        with open(os.path.join(outdir, f"{stem}_review_dates.ics"), "w", encoding="utf-8", newline="") as fh:
            fh.write(cal)
        done(f"{stem}_review_dates.ics")
    if not args.no_exec_summary:
        full_name = f"{stem}." + next((x for x in ("pdf", "html", "md", "json") if x in fmts), "json")
        if "md" in fmts:
            write_exec_markdown(report, os.path.join(outdir, f"{stem}_executive_summary.md"), full_name)
            done(f"{stem}_executive_summary.md")
        if "html" in fmts:
            write_exec_html(report, os.path.join(outdir, f"{stem}_executive_summary.html"), full_name)
            done(f"{stem}_executive_summary.html")
        if "pdf" in fmts and write_exec_pdf(report, os.path.join(outdir, f"{stem}_executive_summary.pdf"),
                                            full_name):
            done(f"{stem}_executive_summary.pdf")
    progress.finish("write", f"Wrote {len(written)} file(s)")
    if sanitizer:
        scrub_log(outdir, sanitizer)
    return {"report": report, "outdir": outdir, "written": written, "elapsed": time.time() - started}


def print_summary(res: Dict[str, Any]) -> None:
    if res.get("platform"):
        platform_module().print_summary(res)
        return
    report, es = res["report"], res["report"]["executive_summary"]
    print("\n" + "=" * 70)
    print(f" {report['meta']['report_type_label']} report complete in {res['elapsed']:.1f}s")
    print(f" Security posture {es['overall_score']}/100 ({es['overall_level']}) | " +
          ", ".join(f"{k}: {v}" for k, v in es["severity_counts"].items() if k != "Info"))
    if es.get("pqc_score") is not None:
        print(f" PQC readiness {es['pqc_score']}/100 ({es['pqc_level']}) | {es['pqc']['pqc_kex']}/"
              f"{es['pqc']['tls_vs']} VS with ML-KEM" + (f", {es['pqc']['cnsa2_kem']} at CNSA 2.0 KEM level"
                                                       if report["meta"]["pqc_target"] == "CNSA 2.0" else ""))
    g = report.get("governance")
    if g:
        print(f" Customer decisions | rated lower: {g['lowered']}, rated higher: {g['raised']}, not applicable: "
              f"{len(g['not_applicable'])}")
    h = report.get("history")
    if h and h["compared"]:
        c = h["changes"]
        print(f" Since last assessment | posture {h['trend'][-2]['score']} to {h['trend'][-1]['score']}, new: {c['New']}, "
              f"reopened: {c['Reopened']}, resolved: {len(h['resolved'])}")
    elif h:
        print(" Since last assessment | no earlier comparable report found")
    print(f" Output: {os.path.abspath(res['outdir'])}")
    for w in res["written"]:
        print(f"   - {w}")
    if report["data_gaps"]:
        print(f" {len(report['data_gaps'])} data gap(s) noted (see report appendix / run.log)")
    print("=" * 70)


def main(argv=None) -> int:
    args = parse_args(argv)
    raw = list(argv if argv is not None else sys.argv[1:])
    setup_logging(args.verbose)
    interactive = sys.stdin.isatty() and not args.non_interactive and not args.demo
    for flag, env in (("--password", "AVI_PASSWORD"), ("--token", "AVI_TOKEN")):
        if any(a == flag or a.startswith(flag + "=") for a in raw):
            LOG.warning("%s on the command line is visible in the process list and shell history. Prefer the "
                        "hidden prompt or the %s environment variable.", flag, env)
    if (args.sanitize_key or args.sanitize_keep_paths) and not args.sanitize:
        LOG.error("--sanitize-key and --sanitize-keep-paths require --sanitize")
        return 2
    if args.history:
        if not os.path.isdir(args.history):  # say so before connecting; the reports are read when they are needed
            LOG.error("history folder not found: %s", args.history)
            return 2
    try:
        plat = platform_module()
        plat.load_advisories(args.advisories)
    except AviError as e:
        LOG.error("%s", e)
        return 2
    except plat.AdvisoryError as e:
        LOG.error("%s", e)
        return 2
    if args.check_advisories:
        return plat.check_advisories(SCRIPT_VERSION)
    if plat.stale_warning():
        LOG.warning("%s Run --check-advisories, or get a newer advisories.json.", plat.stale_warning())
    if args.baseline:
        try:
            args._baseline = load_baseline(args.baseline)
        except HistoryError as e:
            LOG.error("%s", e)
            return 2
    if args.risk_policy:
        try:
            args._policy = load_risk_policy(args.risk_policy)
        except PolicyError as e:
            LOG.error("The risk policy has %d problem(s); no report was generated:", len(e.problems))
            for x in e.problems:
                LOG.error("  %s", x)
            return 2
        except (OSError, UnicodeDecodeError) as e:
            LOG.error("Could not read the risk policy: %s", e)
            return 2
    old_umask = os.umask(0o077)  # every file and folder this run creates is owner-only
    if args.tui:
        try:
            import avi_report_tui  # optional full-screen interface
        except ImportError as e:
            LOG.warning("Terminal UI unavailable (%s). Install it with: pip install --require-hashes "
                        "-r requirements-tui.txt. Falling back to text prompts.", e)
        else:
            try:
                return avi_report_tui.run_tui(args, sys.modules[__name__])
            finally:
                os.umask(old_umask)
    client = None
    try:
        client = connect(args)
        ctxc = controller_context(client)
        sel = run_selection(client, args, interactive)
        LOG.info("Reports: %s", selection_label(sel))
        if sel["rtype"]:
            LOG.info("Profile: %s | Frameworks: %s (%d checks run)", PROFILES[sel["profile"]][0],
                     ", ".join(FRAMEWORKS[k] for k in sel["fw_keys"]),
                     len(checks_to_run(REPORT_SCOPE[sel["rtype"]], sel["fw_keys"])))
        if args.dry_run:
            print_dry_run(client, args, sel, ctxc)
            return 0
        what = f"{len(sel['sel_vs'])} virtual service(s) on " if sel["sel_vs"] else ""
        with make_progress(args, f"Avi security assessment: {what}{getattr(client, 'base', '')}") as progress:
            results = run_reports(client, args, sel, ctxc, progress)
        for res in results:
            print_summary(res)
        return 0
    except KeyboardInterrupt:
        print("\nAborted.")
        return 130
    except AviError as e:
        LOG.error("%s", e)
        return 1 if client else 2
    finally:
        if client:
            client.logout()
        os.umask(old_umask)


if __name__ == "__main__":
    sys.exit(main())
