"""Checks for backend, DoS, HSTS and WAF rules and for requirements that need evidence, using changed demo data.

Run from the repository root:  python3 tests/checks_test.py
"""
import glob, logging, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from history_test import core, find, folder, run, vs

SCM = "acme-scm-web"


def obj(d, kind, uuid):
    return next(x for x in d["objects"][kind] if x["uuid"] == uuid)


def result(change, cid, name=SCM, *extra):
    r = run(folder(), 0, change, None, *extra)[1]
    return find(r, cid, name), r


def pools(n, bad):
    """n encrypted and verified pools; the one at index bad has no encryption."""
    good = {"ssl_profile_ref": "/api/sslprofile/x", "pki_profile_ref": "/api/pkiprofile/y"}
    return [{"uuid": f"pool-x{i}", "name": f"x{i}", **({} if i == bad else good)} for i in range(n)]


def ref(p):
    return f"/api/pool/{p['uuid']}"


def test_backend_certificate_must_be_checked():
    assert result(None, "BKD-01")[0] is None
    f, r = result(lambda d: obj(d, "pool", "pool-scm").pop("pki_profile_ref"), "BKD-01")
    assert f["severity"] == "Low" and "server certificate check: scm-pool" in f["evidence"]
    assert "HIPAA" not in f["frameworks"] and "PCI" in f["frameworks"]          # the traffic is encrypted
    f, _ = result(lambda d: obj(d, "pool", "pool-scm").pop("ssl_profile_ref"), "BKD-01")
    assert f["severity"] == "Medium" and "HIPAA" in f["frameworks"]


def test_pools_past_the_tenth_are_read():
    def change(d):
        p = pools(14, 12)
        d["objects"]["pool"] += p
        d["objects"]["poolgroup"] = [{"uuid": "pg", "name": "pg", "members": [{"pool_ref": ref(x)} for x in p]}]
        v = vs(d, SCM)
        del v["pool_ref"]
        v["pool_group_ref"] = "/api/poolgroup/pg"
    assert "Unencrypted pools: x12;" in result(change, "BKD-01")[0]["evidence"]


def test_pools_chosen_by_http_policies_are_read():
    def change(enable):
        def inner(d):
            p = pools(3, 1)
            d["objects"]["pool"] += p
            d["objects"]["poolgroup"] = [{"uuid": "pg", "name": "pg", "members": [{"pool_ref": ref(p[1])}]}]
            d["objects"]["httppolicyset"].append({"uuid": "hp", "name": "hp", "http_request_policy": {"rules": [
                {"name": "a", "enable": True, "switching_action": {"pool_ref": ref(p[0])}},
                {"name": "b", "enable": enable, "switching_action": {"pool_group_ref": "/api/poolgroup/pg"}}]}})
            vs(d, SCM)["http_policies"] = [{"index": 1, "http_policy_set_ref": "/api/httppolicyset/hp"}]
        return inner
    assert "Unencrypted pools: x1;" in result(change(True), "BKD-01")[0]["evidence"]
    assert result(change(False), "BKD-01")[0] is None                           # a disabled rule sends no traffic


def test_address_rules_are_not_dos_protection():
    def change(action):
        def inner(d):
            d["objects"]["networksecuritypolicy"].append({"uuid": "n", "name": "n", "rules": [{"name": "r", "action": action}]})
            vs(d, "legacy-intranet")["network_security_policy_ref"] = "/api/networksecuritypolicy/n"
        return inner
    kind = "NETWORK_SECURITY_POLICY_ACTION_TYPE_"
    assert result(change(kind + "ALLOW"), "DOS-01", "legacy-intranet")[0]
    assert result(change(kind + "RATE_LIMIT"), "DOS-01", "legacy-intranet")[0] is None


def test_hsts_max_age():
    def change(days):
        return lambda d: obj(d, "applicationprofile", "ap-secure")["http_profile"].update(hsts_max_age=days)
    assert result(change(365), "TRN-02")[0] is None and result(change(None), "TRN-02")[0] is None
    f = result(change(30), "TRN-02")[0]
    assert f["severity"] == "Low" and "max-age 30 days" in f["evidence"]
    assert result(None, "TRN-02", "patient-portal")[0]["severity"] == "Medium"


def test_waf_warnings_are_not_scored():
    titles = lambda r, name: {x["title"] for x in r["advisories"] if (x["area"], x["vs"]) == ("waf", name)}  # noqa: E731
    base = result(None, "WAF-02")[1]
    assert titles(base, SCM) == {"WAF fails open", "Rules only log in an enforcing policy"}
    assert titles(base, "payments-api") == set() and titles(base, "patient-portal") == {"WAF fails open"}

    def fix(d):
        w = obj(d, "wafpolicy", "waf-scm")
        w.update(failure_mode="WAF_FAILURE_MODE_CLOSED", allow_mode_delegation=False)
    r = result(fix, "WAF-02")[1]
    assert titles(r, SCM) == set() and r["risk"] == base["risk"]


def test_needs_evidence_is_neither_pass_nor_fail():
    f, r = result(None, "WAF-02", "patient-portal")
    assert f["framework_results"]["PCI"] == "Needs evidence" and f["framework_results"]["HIPAA"] == "Recommended"
    on = result(lambda d: obj(d, "wafpolicy", "waf-portal").update(mode="WAF_MODE_ENFORCEMENT"), "WAF-02")[1]
    a, b = r["compliance_mapping"]["PCI"], on["compliance_mapping"]["PCI"]
    assert a["failed"] == b["failed"] and a["passed"] == b["passed"] - 1
    assert {x["check_id"] for x in a["needs_evidence"]} == {"WAF-02", "PQC-01"}
    assert not any(g["check_id"] in ("WAF-02", "PQC-01") for g in a["gaps"])
    for c, fws in core.NEEDS_EVIDENCE.items():
        assert set(fws) <= set(next(x for x in core.CHECKS if x.cid == c).frameworks)
    _, _, out = run(folder())
    for name in ("report.html", "report.md"):
        assert "investigated immediately" in open(glob.glob(out + "/*/*" + name)[0]).read(), name


def test_pci_version():
    assert core.FRAMEWORKS["PCI"] == "PCI-DSS 4.0.1" and core.resolve_frameworks(["pci"]) == ["PCI"]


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
    print("all check rule tests passed")
