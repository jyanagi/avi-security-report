"""Checks for ML-DSA levels, client compatibility warnings and project effort, using changed demo data.

Run from the repository root:  python3 tests/pqc_test.py
"""
import glob, logging, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from history_test import core, find, folder, run, vs


def pay(level="65", sig="mldsa65", certs=None, versions=None):
    """payments-api with this ML-DSA level and Signature Algorithm (demo default: ML-DSA-87 plus an EC certificate)."""
    def change(d):
        o = d["objects"]
        c = next(x for x in o["sslkeyandcertificate"] if x["uuid"] == "cert-pay-mldsa")
        c["key_params"]["mldsa_params"]["key_size"] = "MLDSA" + level
        c["certificate"]["signature_algorithm"] = "ML-DSA-" + level
        p = next(x for x in o["sslprofile"] if x["uuid"] == "sslprofile-cnsa2")
        p["signature_algorithm"] = sig
        if versions:
            p["accepted_versions"] = [{"type": v} for v in versions]
        if certs is not None:
            v = vs(d, "payments-api")
            v["ssl_key_and_certificate_refs"] = [r for r in v["ssl_key_and_certificate_refs"] if any(c in r for c in certs)]
    return run(folder(), 0, change, None, "--vs", "payments-api")[1]


def titles(r):
    return [x["title"] for x in r["advisories"]]


LOCKOUT = "Clients without ML-DSA cannot connect"


def test_mldsa87_is_a_cnsa2_requirement_only():
    r, base = pay(), pay("87", "MLDSA87:ECDSA+SHA384")
    f = find(r, "PQC-03", "payments-api")
    assert set(f["frameworks"]) == {"CNSA2"} and "requires ML-DSA-87" in f["evidence"]
    assert find(base, "PQC-03", "payments-api") is None
    assert r["compliance_mapping"]["CNSA2"]["failed"] == base["compliance_mapping"]["CNSA2"]["failed"] + 1
    assert base["cryptographic_posture"]["virtual_services"][0]["pqc"]["score"] == 4
    assert r["cryptographic_posture"]["virtual_services"][0]["pqc"]["score"] == 3
    assert set(find(pay("87", "ECDSA+SHA384", certs=["cert-pay-ec"]), "PQC-03", "payments-api")["frameworks"]) == {"CNSA2"}


def test_readiness_score_follows_the_target():
    score = lambda *a: run(folder(), 0, None, None, *a)[1]["executive_summary"]["pqc_score"]  # noqa: E731
    assert score("--vs", "acme-scm-web", "--profile", "dod") == 75
    assert score("--vs", "acme-scm-web", "--profile", "financial") == 100                   # any ML-KEM group
    assert score("--vs", "k3s-ingress-gw", "--profile", "financial") == 25                  # TLS 1.3 only
    assert score("--profile", "federal", "--report-type", "app") is None
    _, r, out = run(folder(), 0, None, None, "--profile", "healthcare")
    html = open(glob.glob(out + "/*/*report.html")[0]).read()
    assert "PQC Readiness Score" in html and "ML-DSA" not in html.split("Appendix A")[0] and "CNSA 2.0" not in html.split("Appendix A")[0]


def test_certificate_the_profile_does_not_allow_is_not_counted():
    r = pay("87", "ECDSA+SHA384")
    assert "not allowed by the profile" in find(r, "PQC-03", "payments-api")["evidence"]
    assert "ML-DSA certificate is not allowed by the profile" in titles(r) and LOCKOUT not in titles(r)


def test_missing_classical_fallback():
    x = next(x for x in pay()["advisories"] if x["title"] == LOCKOUT)       # EC certificate attached, mldsa65 only
    assert "payments-ec384-fallback is attached but the profile does not allow" in x["evidence"]
    assert LOCKOUT in titles(pay("87", "MLDSA87:RSA+SHA384"))               # RSA allowed, but the certificate is EC
    assert LOCKOUT in titles(pay("87", "MLDSA87:ECDSA+SHA384", certs=["cert-pay-mldsa"]))
    assert LOCKOUT in titles(pay("87", "auto", certs=["cert-pay-mldsa"]))
    for ok in ("MLDSA87:ECDSA+SHA384", "mldsa87:ecdsa+sha384", "auto"):
        assert LOCKOUT not in titles(pay("87", ok)), ok
    r = pay()
    assert any("accept only ML-DSA signatures" in m for m in core.build_exec_summary(r)["messages"])


def test_other_warnings():
    assert "ML-DSA certificate may never be used" in titles(pay("87", "auto"))
    assert "Profile lists ML-DSA without a matching certificate" in titles(pay("87", "MLDSA87:MLDSA44:ECDSA+SHA384"))
    assert "ML-DSA cannot be used without TLS 1.3" in titles(pay("87", "MLDSA87:ECDSA+SHA384", versions=["SSL_VERSION_TLS1_2"]))
    trust = [x for x in pay("87", "MLDSA87:ECDSA+SHA384")["advisories"]]
    assert len(trust) == 1 and "X25519MLKEM768" in trust[0]["action"] and "macOS" in trust[0]["action"]


def test_warnings_never_change_a_score():
    a, b = pay("87", "MLDSA87:ECDSA+SHA384"), pay("87", "MLDSA87")
    assert len(b["advisories"]) > len(a["advisories"])
    assert a["risk"] == b["risk"] and a["executive_summary"]["overall_score"] == b["executive_summary"]["overall_score"]


def test_effort():
    assert set(core.CHECK_EFFORT) == {c.cid for c in core.CHECKS}
    assert set(core.CHECK_EFFORT.values()) <= set(core.EFFORT_ORDER)
    _, r, out = run(folder())
    p = {x["id"]: x["effort"] for x in core.build_projects(r)}
    assert p["transport"] == {"effort": "Medium", "drivers": ["BKD-01"], "quick": ["TRN-01", "TRN-02", "TRN-03"]}
    assert p["waf"]["effort"] == "High" and p["waf"]["drivers"] == ["WAF-01"]
    assert "PLT-01" not in p["tls"]["drivers"]                              # controller setting, not a service fix
    assert core.project_effort([])["effort"] is None
    html = open(glob.glob(out + "/*/*report.html")[0]).read()
    assert html.count(">Effort: High</span>") == sum(x["effort"] == "High" for x in p.values()) > 0
    assert html.count(">Effort: Medium</span>") == sum(x["effort"] == "Medium" for x in p.values()) > 0


def test_effort_is_drawn_in_the_pdf():
    from reportlab.graphics.shapes import Drawing, String
    F = core._pdf_kit()[0]
    for level in core.EFFORT_ORDER:
        d = core._pdf_cell({"effort": level}, {}, F)
        assert isinstance(d, Drawing) and [x.text for x in d.contents if isinstance(x, String)] == [level]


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
    print("all PQC checks passed")
