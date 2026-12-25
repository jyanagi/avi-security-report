"""Checks for the Platform Security reports, their menus and the separate report folders, using the demo data.

Run from the repository root:  python3 tests/platform_test.py
"""
import contextlib, csv, datetime as dt, glob, io, json, logging, os, sys, tempfile
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
import avi_platform_report as plat
import avi_security_report as core

REAL = (core.utcnow, core.demo_dataset, core.MockAviClient.paginate, core.MockAviClient.get_one)
BANNER = plat.DOD_BANNER


def run(*argv, change=None, base=None, ago=0, policy=None):
    """Returns (exit code, {name: report}, output folder)."""
    def data():
        d = REAL[1]()
        if change:
            change(d)
        return d

    when = REAL[0]() - dt.timedelta(days=ago)
    out = tempfile.mkdtemp(dir=base)
    argv = ["--demo", "--no-progress", "--formats", "json,csv,md,html", "--output-dir", out, *argv]
    if policy:
        path = os.path.join(tempfile.mkdtemp(), "policy.json")
        with open(path, "w") as fh:
            json.dump({"version": 1, **policy}, fh)
        argv += ["--risk-policy", path]
    core.utcnow, core.demo_dataset = (lambda: when), data
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            code = core.main(argv)
    finally:
        core.utcnow, core.demo_dataset = REAL[:2]
    reps = {}
    for f in glob.glob(out + "/*/*report*.json"):
        r = json.load(open(f))
        reps[r["meta"].get("baseline") or r["meta"]["report_type"]] = r
    return code, reps, out


def results(rep):
    return {(e["check_id"], e["vs"]): e["status"] for e in rep["evaluations"]}


def one(rid, change, base="stig", target="Controller"):
    code, reps, _ = run("--report-type", "platform", "--platform-baseline", base, change=change)
    assert code == 0
    return results(reps[base])[(rid, target)]


def system(**kw):
    def change(d):
        for path, v in kw.items():
            o, parts = d["system"], path.split("__")
            for p in parts[:-1]:
                o = o.setdefault(p, {})
            o[parts[-1]] = v
    return change


def account(**kw):
    return lambda d: d["objects"]["useraccountprofile"][0].update(kw)


def test_all_rules_run():
    _, reps, _ = run("--report-type", "platform", "--platform-baseline", "both")
    assert set(reps) == {"hardening", "stig"}
    assert len({e["check_id"] for e in reps["stig"]["evaluations"]}) == 29 == len(plat.STIG)
    assert not any(r["data_gaps"] for r in reps.values())
    ids = {e["check_id"] for r in reps.values() for e in r["evaluations"]}
    assert ids == plat.rule_ids()


def test_a_compliant_controller():
    """Every rule can be met: nothing is open, and what is left needs a person."""
    def fix(d):
        s, o = d["system"], d["objects"]
        s["fips_mode"] = True
        s["linux_configuration"] = {"banner": BANNER, "motd": "Authorized use only"}
        s["ssh_ciphers"], s["ssh_hmacs"] = ["aes128-ctr", "aes256-ctr"], ["hmac-sha2-256"]
        s["snmp_configuration"] = {"version": "SNMP_VER3", "snmp_v3_config": {"user": {"auth_type": "SNMP_V3_AUTH_SHA"}}}
        s["ntp_configuration"]["ntp_authentication_keys"] = [{"key_number": 1}]
        for n in s["ntp_configuration"]["ntp_servers"]:
            n["key_number"] = 1
        for k in ("ssh_access", "shell_server_access", "snmp_access"):
            s["mgmt_ip_access_control"][k] = s["mgmt_ip_access_control"]["api_access"]
        o["controllerproperties"][0]["api_idle_timeout"] = 10
        p = o["useraccountprofile"][0]
        p["max_concurrent_sessions"] = 5
        p["complexity_constraint"].update(min_length=15, password_history=8)
        p["lockout_constraint"]["lockout_period"] = 0
        o["user"] = o["user"][:1]
        for c in o["sslkeyandcertificate"]:
            if c["uuid"] == "cert-portal-default":
                c["name"], c["certificate"] = "portal", {"self_signed": False, "issuer": {"common_name": "Corp CA"}}
            if c.get("type") == "SSL_CERTIFICATE_TYPE_CA":
                c["enable_ocsp_stapling"] = True
        o["alertsyslogconfig"][0]["syslog_servers"] = [
            {"syslog_server": f"siem{i}.demo.lab", "tls_enable": True} for i in (1, 2)]
        for a in o["actiongroupconfig"]:
            a["syslog_config_ref"] = o["actiongroupconfig"][0]["syslog_config_ref"]
        for e in o["serviceengine-inventory"]:
            e["runtime"]["version"] = d["version"]
        good = next(v for v in o["virtualservice"] if v["name"] == "acme-scm-web")
        for v in o["virtualservice"]:
            if v["name"] != "gslb-dns":
                for k in ("waf_policy_ref", "ssl_profile_ref", "network_profile_ref"):
                    v[k] = good[k]
    _, reps, _ = run("--report-type", "platform", "--platform-baseline", "both", change=fix)
    for name, r in reps.items():
        bad = [k for k, v in results(r).items() if v == "FAIL"]
        assert not bad and r["executive_summary"]["overall_score"] == 100, (name, bad)


def test_boundaries():
    assert one("NALB-CO-000052", lambda d: d["objects"]["controllerproperties"][0].update(api_idle_timeout=10)) == "PASS"
    assert one("NALB-CO-000052", lambda d: d["objects"]["controllerproperties"][0].update(api_idle_timeout=0)) == "FAIL"
    assert one("NALB-CO-000001", account(max_concurrent_sessions=6)) == "FAIL"
    assert one("NALB-CO-000013", system(linux_configuration__banner=BANNER.replace(" ", "\n"))) == "PASS"
    assert one("NALB-CO-000073", system(snmp_configuration={"version": "SNMP_VER2"})) == "N/A"
    assert one("NALB-CO-000073", system(snmp_configuration={
        "version": "SNMP_VER3", "snmp_v3_config": {"user": {"auth_type": "SNMP_V3_AUTH_MD5"}}})) == "FAIL"
    assert one("HG-ACC-01", system(mgmt_ip_access_control={"api_access": {"match_criteria": "IS_IN", "prefixes": [
        {"ip_addr": {"addr": "0.0.0.0"}, "mask": 0}]}}), "hardening") == "FAIL"


def test_earlier_releases_keep_the_limits_elsewhere():
    old = {"uuid": "uap-default", "name": "Default-User-Account-Profile", "max_login_failure_count": 3, "account_lock_timeout": 0,
           "credentials_timeout_threshold": 90, "max_password_history_count": 8, "max_concurrent_sessions": 5}

    def change(d):
        d["version"], d["objects"]["useraccountprofile"] = "31.1.1", [dict(old)]
        d["system"]["portal_configuration"].update(password_strength_check=True, minimum_password_length=15)
    _, reps, _ = run("--report-type", "platform", "--platform-baseline", "stig", change=change)
    r = results(reps["stig"])
    for rid in ("79", "01", "40", "39", "12", "99"):
        assert r[(f"NALB-CO-0000{rid}", "Controller")] == "PASS", rid


def test_local_users_on_another_profile():
    def change(d):
        d["objects"]["user"][1]["user_profile_ref"] = core._ref("useraccountprofile", "uap-2", "No-Lockout")
    assert one("NALB-CO-000012", change) == "FAIL"


def test_advisories_by_release():
    for version, status in (("32.1.1", "FAIL"), ("32.1.2", "PASS"), ("30.2.6", "FAIL"), ("30.2.7", "PASS")):
        assert one("HG-SYS-03", lambda d: d.update(version=version), "hardening") == status, version


def test_unreadable_settings_need_review():
    """An account that cannot read users or system settings gets no pass and no fail for them."""
    def paginate(self, path, *a, **kw):
        if path in ("/api/user", "/api/useraccountprofile"):
            raise core.AviError("HTTP 403")
        return REAL[2](self, path, *a, **kw)

    def get_one(self, kind):
        if kind in ("systemconfiguration", "backupconfiguration"):
            raise core.AviError("HTTP 403")
        return REAL[3](self, kind)
    core.MockAviClient.paginate, core.MockAviClient.get_one = paginate, get_one
    try:
        code, reps, _ = run("--report-type", "platform", "--platform-baseline", "both")
    finally:
        core.MockAviClient.paginate, core.MockAviClient.get_one = REAL[2:]
    assert code == 0
    r = results(reps["stig"])
    for rid in ("NALB-CO-000078", "NALB-CO-000035", "NALB-CO-000012", "NALB-CO-000092"):
        assert r[(rid, "Controller")] == "REVIEW", (rid, r[(rid, "Controller")])
    assert any("user" in g for g in reps["stig"]["data_gaps"]) and reps["hardening"]["data_gaps"]


def test_reports_are_separate():
    code, reps, out = run("--report-type", "all", "--platform-baseline", "both", "--formats", "json,md,html,pdf,csv")
    assert code == 0 and set(reps) == {"hardening", "stig", "full"}
    folders = sorted(os.listdir(out))
    assert len(folders) == 3
    for f in folders:
        names = os.listdir(os.path.join(out, f))
        for ext in ("html", "pdf", "md"):
            assert sum(n.endswith("executive_summary." + ext) for n in names) == 1, (f, names)
        assert "run.log" in names
        for n in names:
            assert os.stat(os.path.join(out, f, n)).st_mode & 0o77 == 0, n
    assert len({r["meta"]["report_id"] for r in reps.values()}) == 3
    # the platform results are not mixed into the web and application report
    assert not plat.rule_ids() & {e["check_id"] for e in reps["full"]["evaluations"]}
    _, alone, _ = run("--report-type", "full")
    assert alone["full"]["executive_summary"]["overall_score"] == reps["full"]["executive_summary"]["overall_score"]
    _, _, out = run("--report-type", "platform", "--no-exec-summary")
    assert not glob.glob(out + "/*/*executive*")


def test_command_line_choices():
    for argv, want in ((("--report-type", "platform"), {"hardening"}), (("--report-type", "platform", "--profile", "dod"), {"stig"}),
                       (("--report-type", "platform,web"), {"hardening", "web"}), ((), {"full"}), (("--report-type", "app,web"), {"full"}),
                       (("--profile", "dod"), {"full"})):
        assert set(run(*argv)[1]) == want, argv
    with contextlib.redirect_stderr(io.StringIO()):
        try:
            core.parse_args(["--report-type", "platfrom"])
        except SystemExit:
            pass
        else:
            raise AssertionError("typo accepted")
    code, reps, out = run("--report-type", "all", "--dry-run")
    assert code == 0 and not reps and not os.listdir(out)


def test_prompts():
    def ask(*answers, argv=()):
        it = iter(answers)
        core.input = lambda *_: next(it)
        try:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                sel = core.run_selection(core.MockAviClient(), core.parse_args(["--demo", *argv]), True)
        finally:
            del core.input
        assert next(it, None) is None, "a prompt was skipped"
        return sel, out.getvalue()
    sel, text = ask("1", "1")                                           # platform, hardening guide: nothing else to ask
    assert (sel["platform"], sel["rtype"], sel["sel_vs"]) == (["hardening"], None, []) and "Which tenant" not in text
    assert text.index("Platform Security") < text.index("Application Security") < text.index("Web & Application")
    sel, text = ask("1", "2", "A", "A", "A")                            # the STIG guide also has virtual service rules
    assert sel["platform"] == ["stig"] and len(sel["sel_vs"]) == 6 and "Where is Avi deployed" not in text
    sel, text = ask("5", "3", "2", "", "A", "A", "A", "1")              # all, both guides, DoD profile
    assert (sel["platform"], sel["rtype"], sel["profile"]) == (["hardening", "stig"], "full", "dod")
    assert text.index("type of report") < text.index("which guide") < text.index("deployed") < text.index("frameworks") \
        < text.index("tenant") < text.index("Duration")
    sel, _ = ask("1", "b", "3", "5", "", "A", "A", "A", "1")            # back from the guide, then web only
    assert (sel["platform"], sel["rtype"], sel["profile"]) == ([], "web", "commercial")
    sel, _ = ask("A", "b", "A", "A", "A", "1", argv=("--report-type", "web", "--profile", "federal"))
    assert sel["fw_keys"] == ["FIPS3", "ZT", "N53"]


def test_risk_policy_is_split_by_report():
    pol = {"not_applicable": [{"check": "NALB-SE-000042", "reason": "No OCSP"}],
           "residual_risk": [{"check": "NALB-CO-000078", "set": "Low", "approver": "Dana Reyes"},
                             {"check": "WAF-02", "vs": "patient-portal", "set": "Low"}]}
    code, reps, out = run("--report-type", "all", "--platform-baseline", "both", policy=pol)
    assert code == 0
    assert reps["hardening"]["governance"] is None                      # nothing in the policy is about this report
    g = reps["stig"]["governance"]
    assert results(reps["stig"])[("NALB-SE-000042", "Controller")] == "N/A"
    f = next(f for f in reps["stig"]["risk"]["findings"] if f["check_id"] == "NALB-CO-000078")
    assert f["severity"] == "High" and f["residual_risk"] == "Low"      # the technical severity stays
    assert not g["notes"] and not reps["full"]["governance"]["notes"], (g["notes"], reps["full"]["governance"]["notes"])
    assert len(glob.glob(out + "/*/*risk_register.csv")) == 2
    assert run("--report-type", "platform", policy={"not_applicable": [{"check": "NALB-CO-999999"}]})[0] == 2


def test_history_compares_the_same_baseline():
    base = tempfile.mkdtemp()
    run("--report-type", "platform", "--platform-baseline", "both", base=base, ago=30,
        change=system(portal_configuration__enable_http=True, fips_mode=True))
    _, reps, out = run("--report-type", "platform", "--platform-baseline", "both", "--history", base, base=base)
    h = reps["stig"]["history"]
    assert len(h["trend"]) == 2, h["trend"]
    f = {x["check_id"]: x for x in reps["stig"]["risk"]["findings"]}
    assert f["NALB-CO-000078"]["change"] == "New" and f["NALB-CO-000052"]["change"] == "Still open"
    assert [r["check_id"] for r in h["resolved"]] == ["NALB-CO-000034"]
    text = open(glob.glob(out + "/*stig*/*stig_report.md")[0]).read()
    assert "Platform Security Score went from" in text and "Security Posture Score" not in text


def test_sanitized_reports_hide_names():
    code, reps, out = run("--report-type", "all", "--platform-baseline", "both", "--sanitize", "--formats", "json,csv,md,html")
    assert code == 0 and len(os.listdir(out)) == 3
    secret = ("jsmith", "backup-svc", "siem.demo.lab", "ntp1.demo.lab", "backup.demo.lab", "avi-demo.lab", "avi-se-3",
              "demo-lab-issuing-ca", "payments-api", "patient-portal", "payments-waf-policy", "demo-adfs-saml")
    for path in glob.glob(out + "/*/*"):
        text = open(path, encoding="utf-8").read()
        for s in secret:
            assert s not in text, (s, os.path.basename(path))
    names = {}                                                          # one placeholder per service across the reports
    for k in ("stig", "full"):
        rows = reps[k]["evaluations"]
        names[k] = {e["vs"] for e in rows if e["vs"].startswith("vs-")}
    assert names["stig"] == names["full"], names


def test_values_are_escaped():
    evil = "<script>alert(1)</script>"

    def change(d):
        d["objects"]["user"][1]["username"] = evil
        d["objects"]["alertsyslogconfig"][0]["syslog_servers"][0]["syslog_server"] = "=cmd|' /C calc'!A0"
    _, _, out = run("--report-type", "platform", "--platform-baseline", "stig", change=change)
    for p in glob.glob(out + "/*/*.html") + glob.glob(out + "/*/*.md"):
        assert evil not in open(p).read(), p
    for p in glob.glob(out + "/*/*.csv"):
        for row in csv.reader(open(p)):
            assert not any(c.startswith(("=", "+", "@")) for c in row), row


def test_no_em_dashes():
    _, _, out = run("--report-type", "platform", "--platform-baseline", "both")
    for p in glob.glob(out + "/*/*.md"):
        assert "\u2014" not in open(p).read()


if __name__ == "__main__":
    setup = core.setup_logging

    def quiet(verbose, logfile=None):  # keep run.log, silence the console
        setup(verbose, logfile)
        for h in core.LOG.handlers:
            if not isinstance(h, logging.FileHandler):
                h.setLevel(logging.CRITICAL + 1)

    core.setup_logging = quiet
    failed = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            try:
                fn()
                print("ok  ", name[5:].replace("_", " "))
            except Exception:
                if "-k" not in sys.argv:
                    raise
                import traceback
                failed += 1
                print("FAIL", name); traceback.print_exc(limit=3)
    if failed:
        sys.exit(1)
    print("all platform checks passed")
