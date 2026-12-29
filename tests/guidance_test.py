"""Checks for WAF guidance, mapping levels, the WAF scoring limit, software advisories, --baseline and documentation links.

Run from the repository root:  python3 tests/guidance_test.py
"""
import glob, itertools, logging, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from history_test import core, drop_waf, find, folder, run
from checks_test import obj, result

plat = core.platform_module()
PORTAL = "patient-portal"

# The answer of an Avi 32.1.4 controller to groupby=waf_log.rule_logs.rule_id, asked for 604800 seconds
LAB = {"count": 3, "start": "2026-11-29T15:20:15.819751+00:00", "end": "2026-12-29T15:20:15.819751+00:00", "page_size": 10,
       "results": [{"count": 9, "percentage": 52.94, "waf_log.rule_logs.rule_id": 204},
                   {"count": 5, "percentage": 29.41, "waf_log.rule_logs.rule_id": 205},
                   {"count": 3, "percentage": 17.65, "waf_log.rule_logs.rule_id": 206}]}


def lab_client(answer=LAB):
    c = core.AviClient.__new__(core.AviClient)
    c.gaps, c.get = [], lambda *a, **k: answer
    return c


def app(r, name):
    return next(a for a in r["application_security"] if a["vs"] == name)


def test_real_rule_response():
    c = lab_client()
    assert c.logs_groupby("vs", "admin", 604800, core.LOG_FIELD_WAF_RULE) == {"204": 9, "205": 5, "206": 3}
    c.logs_groupby("vs", "admin", 604800, core.LOG_FIELD_WAF_RULE)
    assert len(c.gaps) == 1 and "30 days although 7 were requested" in c.gaps[0]      # said once, not per query
    c = lab_client()
    c.logs_groupby("vs", "admin", 30 * 86400, core.LOG_FIELD_WAF_RULE)
    assert not c.gaps


def test_custom_rules_get_their_name():
    pol = {"name": "p", "pre_crs_groups": [{"name": "vpatch", "rules": [
        {"name": "Block shell upload", "rule": "SecRule ARGS \"@rx x\" \"id:204,phase:2,block,tag:'CVE-2026-1234'\""},
        {"name": "Off", "rule_id": "205", "enable": False}]}]}
    groups = core.waf_rule_groups(pol)
    assert groups[0]["enabled"] == 1 and groups[0]["cves"] == ["CVE-2026-1234"] and groups[0]["virtual_patch"]
    b = {"vs": {"uuid": "u", "name": "v"}, "tenant": "admin", "waf_policy": pol}
    w = {"rule_groups": groups, "enforcement": True, "detection_only_rules": []}
    hits = core.waf_rule_hits(lab_client(), b, {"duration": 30 * 86400}, w, {}, [])
    assert [(h["rule_id"], h["name"], h["attack"]) for h in hits] == [
        ("204", "Block shell upload", "Custom rule"), ("205", "Off", "Custom rule"), ("206", "", "Not found in the policy")]


def test_rule_name_comes_from_the_log_when_the_policy_lacks_it():
    # The entry an Avi 32.1.4 controller returned for rule 204
    entry = {"client_ip": "10.15.148.84", "waf_log": {"status": "REJECTED", "rule_logs": [
        {"rule_id": 204, "rule_name": "PHP2Shell (CVE-2026-109619) - session.upload_progress field nam",
         "rule_group": "CRS Rulesets"}]}}
    c = lab_client()
    c.get = lambda path, tenant, p: LAB if "groupby" in p else {"results": [entry] if "id,204)" in p["filter"] else []}
    b = {"vs": {"uuid": "u", "name": "v"}, "tenant": "admin", "waf_policy": {}}
    w = {"rule_groups": [], "enforcement": True, "detection_only_rules": []}
    hits = core.waf_rule_hits(c, b, {"duration": 30 * 86400}, w, {}, [])
    assert hits[0]["attack"] == "Virtual patch" and hits[0]["name"].startswith("PHP2Shell") and hits[0]["custom"]
    assert hits[1]["attack"] == "Not found in the policy"


def test_sources_as_the_lab_returns_them():
    answers = {"client_ip": "10.15.148.84", "client_location": "Internal"}
    c, asked = lab_client(), []

    def get(path, tenant, p):
        asked.append(p["filter"])
        return {"results": [{"count": 3, "percentage": 100.0, p["groupby"]: answers[p["groupby"]]}]}
    c.get = get
    b, gaps = {"vs": {"uuid": "u", "name": "v"}, "tenant": "admin"}, []
    out = core.waf_sources(c, b, {"duration": 604800}, {"REJECTED": 3}, gaps)
    assert out == {k: [{"value": v, "flagged": 0, "rejected": 3}] for k, v in answers.items()} and not gaps
    assert asked == ["eq(waf_log.status,REJECTED)"] * 2                       # nothing was flagged, so it is not asked
    c.get = lambda path, tenant, p: {"results": [{"count": 90000, p["groupby"]: "x"}]}
    assert core.waf_sources(c, b, {"duration": 604800}, {"REJECTED": 3}, gaps) == {} and len(gaps) == 2


def test_top_sources_cover_all_applications():
    r = result(None, "WAF-02")[1]
    t = core.waf_source_table(r, "client_ip")
    assert t["rows"][0] == ["203.0.113.77", "16,528", "4,504", "12,024", "acme-scm-web, patient-portal, payments-api"]
    assert core.waf_source_table(r, "client_location")["rows"][0][:2] == ["NL", "16,528"]
    for a in r["application_security"]:                                       # the parts add up to the WAF totals
        for items in (a["waf"].get("sources") or {}).values():
            assert sum(x["rejected"] for x in items) == a["waf"]["waf_events"].get("REJECTED", 0)
            assert sum(x["flagged"] for x in items) == a["waf"]["waf_events"].get("FLAGGED", 0)


def test_top_rules_cover_all_applications():
    r = result(None, "WAF-02")[1]
    t = core.waf_top_table(r)
    assert t["rows"][0][:2] == ["920170", "Malformed or unusual request"] and t["rows"][0][3] == "22,510"
    assert t["rows"][0][4] == "acme-scm-web, patient-portal" and "Logs only on patient-portal" in t["rows"][0][5]["badge"]
    assert len(t["rows"]) == 10


def test_failed_rule_query_is_a_gap():
    real = core.MockAviClient.logs_groupby

    def fail(self, vs_uuid, tenant, duration, field, *a, **k):
        if field == core.LOG_FIELD_WAF_RULE:
            raise core.AviApiError(400, "/api/analytics/logs", "unknown field")
        return real(self, vs_uuid, tenant, duration, field, *a, **k)
    core.MockAviClient.logs_groupby = fail
    try:
        r = result(None, "WAF-02")[1]
    finally:
        core.MockAviClient.logs_groupby = real
    assert core.waf_top_table(r) is None and any("matched WAF rules unavailable" in g for g in r["data_gaps"])


def test_evaluation_is_its_own_stage():
    def change(d):
        obj(d, "wafpolicy", "waf-portal").update(mode="WAF_MODE_EVALUATION")
    f, r = result(change, "WAF-02", PORTAL)
    assert "Mode: evaluation" in f["evidence"] and f["framework_results"]["PCI"] == "Partial"     # a sample is not enough
    assert find(r, "WAF-05", PORTAL) is None and find(r, "WAF-06", PORTAL) is None
    stage = {x[0]: x[1]["badge"] for x in core.waf_path_table(r)["rows"]}
    assert stage == {"k3s-ingress-gw": "No WAF", "legacy-intranet": "No WAF", PORTAL: "Evaluation",
                     "acme-scm-web": "Enforcement", "payments-api": "Enforcement"}


def test_evaluation_is_only_suggested_where_it_exists():
    def step(version):
        r = result(lambda d: d.update(version=version), "WAF-01")[1]
        return next(x[3] for x in core.waf_path_table(r)["rows"] if x[0] == "legacy-intranet")
    assert step("32.1.4").startswith("Start WAF evaluation") and "needs Avi 31.2.1" in step("30.2.7")


def test_removing_a_waf_never_helps():
    before, after = result(None, "WAF-02")[1], result(drop_waf(PORTAL), "WAF-02")[1]
    s = lambda r: r["risk"]["vs_scores"][PORTAL]["score"]  # noqa: E731
    assert s(before) > s(after)
    F = lambda cid, sev: core.Finding(cid, "", "", sev, "FAIL", "v", "t", "", "")  # noqa: E731
    waf = [F("WAF-02", "High"), F("WAF-03", "High"), F("WAF-04", "Medium"), F("WAF-05", "Low"), F("WAF-06", "Low")]
    for c, h, m, lo in itertools.product(range(5), range(7), range(12), range(0, 12, 3)):
        rest = [F("CRY-01", "Critical")] * c + [F("CRY-04", "High")] * h + [F("CRY-02", "Medium")] * m + [F("AUT-01", "Low")] * lo
        none = core.vs_deduction(rest + [F("WAF-01", "Critical")])[0]
        for n in range(1, 6):
            ded, credit = core.vs_deduction(rest + waf[:n])
            assert core.vs_deduction(rest)[0] <= ded <= none and credit >= 0


def test_score_does_not_depend_on_the_frameworks():
    combos = [["all"], *[[a] for a in ("cnsa1", "cnsa2", "fips140-3", "fips140-2", "gdpr", "hipaa", "pci", "800-207", "dod-zt",
                                       "800-53")], ["pci,cnsa2"]]
    for kind in ("web", "full", "app"):
        seen = set()
        for c in combos:
            if kind == "app" and c[0].startswith(("cnsa", "fips")):
                continue
            r = run(folder(), 0, None, None, "--report-type", kind, "--framework", c[0])[1]
            seen.add(tuple(sorted((k, v["score"], v["deduction"]) for k, v in r["risk"]["vs_scores"].items())))
        assert len(seen) == 1, kind
    cnsa, pci = (run(folder(), 0, None, None, "--framework", f)[1] for f in ("cnsa2", "pci"))
    assert find(cnsa, "WAF-01", "legacy-intranet")["frameworks"] == {} and set(cnsa["compliance_mapping"]) == {"CNSA2"}
    assert any(x["check_id"] == "PQC-03" for x in cnsa["compliance_mapping"]["CNSA2"]["gaps"])
    assert not any(x["check_id"] in core.COMPLIANCE_ONLY - {"CRY-05"} for x in pci["risk"]["findings"])


def test_compliance_result_is_the_same_alone_or_with_others():
    both = result(None, "WAF-02")[1]["compliance_mapping"]
    for key, flag in (("PCI", "pci"), ("CNSA2", "cnsa2"), ("HIPAA", "hipaa"), ("FIPS3", "fips140-3")):
        alone = run(folder(), 0, None, None, "--framework", flag)[1]["compliance_mapping"][key]
        assert (alone["passed"], alone["failed"]) == (both[key]["passed"], both[key]["failed"]), key


def test_runs_with_other_frameworks_can_be_compared():
    h = folder()
    _, old, out = run(h, 9, None, None, "--framework", "pci")
    r = run(folder(), 0, None, None, "--framework", "hipaa", "--history", h)[1]["history"]
    assert r["compared"] == 1 and r["trend"][0]["score"] == r["trend"][1]["score"] and not r["changes"]["New"]
    assert "same checks" in "; ".join(r["trend"][1]["notes"])
    import json
    path = glob.glob(out + "/*/*.json")[0]
    del old["meta"]["score_basis"]                              # saved before the score covered every check
    json.dump(old, open(path, "w"))
    assert run(folder(), 0, None, None, "--framework", "hipaa", "--history", h)[1]["history"]["skipped"] == {
        "different frameworks": 1}


def test_breakdown_adds_up():
    r = result(None, "WAF-02")[1]
    for row in core.build_view(r)["appendix_b"]["per_vs"]["rows"]:
        lost = sum(float(c.split("(-")[1][:-1]) for c in row[1:5] if "(-" in c)
        assert lost - float(row[5]) == -float(row[6]), row


def test_mapping_levels():
    ids = {c.cid: c for c in core.CHECKS}
    for fk, levels in core.MAPPING_LEVELS.items():
        listed = [c for cs in levels.values() for c in cs]
        assert len(listed) == len(set(listed)) and all(fk in ids[c].frameworks for c in listed), fk
    r = result(None, "BOT-01", PORTAL, "--framework", "pci")[1]
    pci = r["compliance_mapping"]["PCI"]
    assert {"BOT-01", "DOS-01", "WAF-05"} <= {x["check_id"] for x in pci["recommendations"]}
    assert not {"BOT-01", "DOS-01", "WAF-05"} & {x["check_id"] for x in pci["gaps"]}
    assert [g["level"] for g in pci["gaps"]] == sorted((g["level"] for g in pci["gaps"]))         # Mandated comes first
    assert find(r, "BOT-01", PORTAL)["framework_results"] == {"PCI": "Recommended"}


def test_valid_certificate_is_not_a_pci_failure():
    r = result(None, "CRT-01", PORTAL, "--framework", "pci")[1]                                  # 12 days left
    assert find(r, "CRT-01", PORTAL)["framework_results"]["PCI"] == "Recommended"
    assert find(r, "CRT-01", "legacy-intranet")["framework_results"]["PCI"] == "Fail"            # expired


def test_priority_follows_mandated_requirements():
    plan = {p["check_id"]: p["priority"] for p in result(None, "WAF-02")[1]["risk"]["remediation_plan"]}
    assert plan["TRN-01"].startswith("P1") and plan["WAF-03"].startswith("P2") and plan["API-02"].startswith("P2")


def test_advisories():
    ids = lambda v: [a["id"] for a, _ in plat.advisories_for(v)[0]]  # noqa: E731
    assert ids("32.1.1") == ["VMSA-2026-0005", "VMSA-2026-0011"] and ids("32.1.3") == ["VMSA-2026-0011"] == ids("30.2.7")
    assert ids("31.2.2-2p3") == ["VMSA-2026-0011"] and ids("32.1.4") == [] == ids("32.1.5")
    kernel = lambda v: "CVE-2026-98432" in (plat.advisories_for(v)[1] or "")  # noqa: E731
    assert kernel("32.1.4") and kernel("30.2.7") and kernel("31.2.3")
    assert not any(kernel(v) for v in ("32.1.4-2p1", "32.1.5", "31.2.3-2p1", "32.2.1"))
    assert plat.advisories_for("unknown") == ([], None, False)


def test_each_service_engine_is_compared():
    r = result(None, "WAF-01")[1]
    rows = [(x["component"], x["status"]) for x in r["software"]["rows"]]
    assert ("Controller", "Check") in rows and ("1 Service Engine(s): avi-se-3", "Affected") in rows
    real = core.MockAviClient.paginate

    def denied(self, path, *a, **k):
        if "serviceengine" in path:
            raise core.AviApiError(403, path, "forbidden")
        return real(self, path, *a, **k)
    core.MockAviClient.paginate = denied
    try:
        r = result(None, "WAF-01")[1]
    finally:
        core.MockAviClient.paginate = real
    assert [x["component"] for x in r["software"]["rows"]] == ["Controller"] and "could not be read" in r["software"]["note"]


def saved(out):
    return glob.glob(out + "/*/*.json")[0]


def test_baseline_ignores_runs_in_between():
    b = folder()
    first = saved(run(b, 19)[2])
    run(b, 5, drop_waf(PORTAL))
    now = run(b, 0, drop_waf(PORTAL), None, "--baseline", first)
    h = now[1]["history"]
    assert h["compared"] == 1 and h["baseline"] and find(now[1], "WAF-01", PORTAL)["change"] == "New"
    assert "Changes Since the Baseline" in open(glob.glob(now[2] + "/*/*report.html")[0]).read()
    usual = run(b, 0, drop_waf(PORTAL), None, "--history", b)[1]
    assert find(usual, "WAF-01", PORTAL)["change"] == "Still open"


def test_baseline_that_cannot_be_used():
    b = folder()
    bad = os.path.join(b, "x.json")
    open(bad, "w").write("{}")
    assert run(b, 0, None, None, "--baseline", bad)[0] == 2
    assert run(b, 0, None, None, "--baseline", saved(run(b, 3, None, None, "--sanitize")[2]))[0] == 2
    web = saved(run(b, 3, None, None, "--report-type", "web")[2])
    r = run(b, 0, None, None, "--baseline", web)[1]
    assert r["history"]["compared"] == 0 and "cannot be compared" in core.build_history_view(r)["lead"]


def test_every_check_is_explained_and_linked():
    ids = {c.cid for c in core.CHECKS}
    assert ids == set(core.CHECK_WHY) == set(core.CHECK_DOCS)
    _, r, out = run(folder())
    for name in ("report.html", "report.md"):
        text = open(glob.glob(out + "/*/*" + name)[0]).read()
        assert "waf-evaluation.html" in text and "Recommended" in text and "\u2014" not in text, name


def test_links_match_the_avi_version():
    for version, rel in (("32.1.4", "32-1"), ("32.2.1", "32-1"), ("31.1.1", "31-2"), ("31.2.3", "31-2"), ("30.1.2", "30-2"),
                         ("30.2.7", "30-2"), ("22.1.7", "22-1"), ("33.1.1", "32-1"), ("21.1.1", "32-1"), ("unknown", "32-1")):
        for cid in core.CHECK_DOCS:
            d = core.doc_link(cid, version)
            assert d["url"].startswith(core.DOCS_BASE + rel + "/") and d["title"].endswith(f"({rel.replace('-', '.')})"), (cid, d)
    assert "evaluation" in core.doc_link("WAF-01", "31.2.1")["url"] and "enabling" in core.doc_link("WAF-01", "31.1.1")["url"]
    _, r, out = run(folder(), 0, lambda d: d.update(version="31.2.3"))
    assert all("/31-2/" in p["docs"]["url"] for p in r["risk"]["remediation_plan"])
    for name in ("report.html", "report.md", "findings.csv"):
        text = open(glob.glob(out + "/*/*" + name)[0]).read()
        assert "/31-2/" in text and not any(f"avi-load-balancer/{x}/" in text for x in ("22-1", "30-2", "32-1")), name


def test_long_names_can_wrap():
    pool = "k3s-cluster-1-cip--app.us-east.demo.lab_" + "x" * 40
    cell = core._html_cell({"badge": "Unencrypted: " + pool, "cls": "bad"})
    assert "<wbr>" in cell and "class='lw'" in cell and pool in cell.replace("<wbr>", "").replace("<span class='lw'>", "").replace("</span>", "")
    assert "&lt;script&gt;" in core._html_cell("<script>" + "a" * 40) and "nowrap" not in core._html_cell("a b")
    css = open(core.__file__).read().split(".st{", 1)[1].split("}", 1)[0]
    assert "nowrap" not in css


def test_sanitized_report_hides_new_names():
    def change(d):
        obj(d, "wafpolicy", "waf-scm")["pre_crs_groups"][0]["rules"][0]["name"] = "Secret Falcon rule"
        d["logs"]["vs-scm"]["client_location|eq(waf_log.status,FLAGGED)"] = {"Falcon Plant 9": 9120}
    _, _, out = run(folder(), 0, change, None, "--sanitize")
    for p in glob.glob(out + "/*/*"):
        text = open(p, errors="ignore").read()
        for secret in ("Falcon Plant", "203.0.113.77", "198.51.100.23", "Secret Falcon", "scm-virtual-patches", "avi-se-3"):
            assert secret not in text, (secret, p)


if __name__ == "__main__":
    setup = core.setup_logging

    def quiet(verbose, logfile=None):  # keep run.log, silence the console
        setup(verbose, logfile)
        for h in core.LOG.handlers:
            if not isinstance(h, logging.FileHandler):
                h.setLevel(logging.CRITICAL + 1)

    core.setup_logging = quiet
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok  ", name[5:].replace("_", " "))
    print("all guidance tests passed")
