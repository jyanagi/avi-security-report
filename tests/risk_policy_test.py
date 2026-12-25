"""Checks for risk policies and deployment profiles, using the demo data.

Run from the repository root:  python3 tests/risk_policy_test.py
"""
import contextlib, csv, glob, io, json, logging, os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from history_test import REPO, core, day, find, folder, run

YAML_EXAMPLE = os.path.join(REPO, "examples", "risk-policy.example.yaml")


def problems(text, ext="yaml"):
    path = os.path.join(tempfile.mkdtemp(), "p." + ext)
    with open(path, "w") as fh:
        fh.write(text if isinstance(text, str) else json.dumps(text))
    try:
        core.load_risk_policy(path)
    except core.PolicyError as e:
        return e.problems
    return []


def scores(r):
    return (r["executive_summary"]["overall_score"], r["executive_summary"]["severity_counts"],
            {k: (v["passed"], v["failed"], v["alignment_pct"]) for k, v in r["compliance_mapping"].items()})


def test_only_check_and_rating_are_required():
    assert not problems("not_applicable:\n  - check: LOG-01\nresidual_risk:\n  - {check: waf-02, set: low}\n")
    assert not problems({"residual_risk": [{"check": "CRY-01", "set": "Info"}]}, "json")
    for bad, text in ((["missing set"], "residual_risk:\n  - check: WAF-02\n"),
                      (["no such check ID"], "not_applicable:\n  - check: XYZ-9\n"),
                      (["set must be one of"], "residual_risk:\n  - {check: WAF-02, set: Tiny}\n"),
                      (["unknown field aprover"], "not_applicable:\n  - {check: WAF-02, aprover: x}\n"),
                      (["(use approver)"], "not_applicable:\n  - {check: WAF-02, approved_by: x}\n"),
                      (["review_by must be a date"], "not_applicable:\n  - {check: WAF-02, review_by: soon}\n"),
                      (["already covered by rule 1"], "not_applicable:\n  - check: WAF-02\n  - check: WAF-02\n"),
                      (["appears twice"], "not_applicable:\n  - check: WAF-02\nnot_applicable:\n  - check: WAF-01\n"),
                      (["unknown section"], "ignore:\n  - check: WAF-02\n")):
        got = problems(text)
        assert len(got) == len(bad) and all(b in g for b, g in zip(bad, got)), (text, got)


def test_sections_from_rc1_say_what_replaces_them():
    got = problems("version: 1\naccepted_risks: []\nexceptions: []\nmax_days: {High: 5}\n")
    assert len(got) == 3 and all("is no longer supported" in x for x in got)
    code, r, _ = run(folder(), 0, None, {"red_lines": []})
    assert code == 2 and r is None


def test_residual_risk_goes_both_ways_and_changes_no_result():
    base = run(folder())[1]
    _, r, out = run(folder(), 0, None, {"residual_risk": [
        {"check": "CRY-01", "set": "Low"},                                           # Critical, no reason or approver
        {"check": "PQC-01", "vs": "patient-portal", "set": "Critical", "reason": "Why", "approver": "Dana"}]})
    f, g = find(r, "CRY-01", "legacy-intranet"), find(r, "PQC-01", "patient-portal")
    assert (f["severity"], f["residual_risk"], f["decision"]) == ("Critical", "Low", {})
    assert (g["severity"], g["residual_risk"], g["decision"]) == ("Medium", "Critical", {"reason": "Why", "approver": "Dana"})
    assert (r["governance"]["lowered"], r["governance"]["raised"]) == (1, 1)
    assert scores(r) == scores(base)
    plan = {p["check_id"]: p["priority"][:2] for p in r["risk"]["remediation_plan"]}
    was = {p["check_id"]: p["priority"][:2] for p in base["risk"]["remediation_plan"]}
    assert (was["CRY-01"], plan["CRY-01"], plan["PQC-01"]) == ("P1", "P4", "P1")
    with open(glob.glob(out + "/*/*risk_register.csv")[0]) as fh:
        row = next(x for x in csv.DictReader(fh) if x["check_id"] == "CRY-01")
    assert (row["customer_decision"], row["reason"], row["approver"]) == ("Set to Low", "", "")


def test_not_applicable_leaves_the_score_and_stays_visible():
    base = run(folder())[1]
    _, r, out = run(folder(), 0, None, {"not_applicable": [{"check": "WAF-01"}]})    # Critical, nothing else given
    assert find(r, "WAF-01", "legacy-intranet") is None and len(r["governance"]["not_applicable"]) == 2
    assert r["executive_summary"]["overall_score"] > base["executive_summary"]["overall_score"]
    assert r["governance"]["score_with_not_applicable"] == base["executive_summary"]["overall_score"]
    for name in ("report.html", "report.md", "summary.html"):
        with open(glob.glob(out + "/*/*" + name)[0]) as fh:
            text = fh.read()
        assert "Marked Not Applicable" in text and "with them the score would be" in text, name


def test_named_service_wins():
    r = run(folder(), 0, None, {"residual_risk": [{"check": "LOG-02", "set": "Info"},
                                                  {"check": "LOG-02", "vs": "patient-portal", "set": "High"}]})[1]
    assert find(r, "LOG-02", "patient-portal")["residual_risk"] == "High"
    assert find(r, "LOG-02", "legacy-intranet")["residual_risk"] == "Info"


def test_optional_columns_show_only_when_used():
    rows = lambda rule: core.build_governance_view(run(folder(), 0, None, {"residual_risk": [rule]})[1])["tables"][0]  # noqa: E731
    assert rows({"check": "CRY-01", "set": "Low"})["header"] == \
        ["Finding", "Virtual service", "Technical severity", "Residual risk"]
    assert rows({"check": "CRY-01", "set": "Low", "approver": "Dana"})["header"][-1] == "Approver"


def test_review_date_is_a_reminder():
    _, r, out = run(folder(), 0, None, {"residual_risk": [{"check": "CRY-01", "set": "Low", "review_by": day(3)}],
                                        "not_applicable": [{"check": "LOG-01", "review_by": day(-30)}]})
    assert find(r, "CRY-01", "legacy-intranet")["residual_risk"] == "Low"
    assert [n["kind"] for n in r["governance"]["notes"]] == ["Review due"]
    with open(glob.glob(out + "/*/*review_dates.ics")[0], newline="") as fh:
        ics = fh.read()
    assert ics.count("BEGIN:VEVENT") == 3 and "stays in effect" in ics and all(len(x.encode()) <= 75 for x in ics.split("\r\n"))
    assert not glob.glob(run(folder(), 0, None, {"residual_risk": [{"check": "CRY-01", "set": "Low"}]})[2] + "/*/*.ics")


def test_rules_that_match_nothing_are_noted():
    r = run(folder(), 0, None, {"residual_risk": [{"check": "WAF-01", "vs": "nosuch", "set": "Low"}]})[1]
    assert [(n["kind"], n["vs"]) for n in r["governance"]["notes"]] == [("No match", "nosuch")]


def test_sanitizing_hides_policy_text():
    _, r, out = run(folder(), 0, None, {"name": "Secret Corp", "residual_risk": [
        {"check": "CRY-01", "vs": "legacy-intranet", "set": "Low", "reason": "SecretWhy", "approver": "PersonDana"}],
        "not_applicable": [{"check": "LOG-01", "reason": "SecretToo", "approver": "PersonDana"}]}, "--sanitize")
    assert find(r, "CRY-01", r["risk"]["findings"][0]["vs"]) or r["governance"]["lowered"] == 1
    for path in glob.glob(out + "/*/*"):
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        for word in ("Secret", "PersonDana", "legacy-intranet"):
            assert word not in text, (word, os.path.basename(path))


def test_example_file():
    p = core.load_risk_policy(YAML_EXAMPLE)
    base = run(folder())[1]
    r = run(folder(), 0, None, {k: [{f: str(v) for f, v in x.items() if f not in ("section", "rule")} for x in p[k]]
                                for k in core.POLICY_SECTIONS})[1]
    assert not r["governance"]["notes"] and (r["governance"]["lowered"], r["governance"]["raised"]) == (3, 1)
    assert base["governance"] is None


def test_profiles_select_frameworks():
    want = {"federal": {"FIPS3", "ZT", "N53"}, "dod": {"CNSA2", "FIPS3", "ZT", "DODZT", "N53"}, "financial": {"PCI", "GDPR"},
            "healthcare": {"HIPAA", "GDPR"}, "commercial": {"PCI", "GDPR", "ZT"}}
    assert set(core.PROFILES) == set(want) | {"custom"}
    for p, fws in want.items():
        r = run(folder(), 0, None, None, "--profile", p)[1]
        assert set(r["meta"]["framework_keys"]) == fws and r["meta"]["profile"] == p
        assert ("PQC-03" in r["meta"]["checks_in_scope"]) == (p == "dod"), p         # ML-DSA is scored for CNSA 2.0 only
        assert r["meta"]["pqc_target"] == ("CNSA 2.0" if p == "dod" else "Hybrid ML-KEM")
    r = run(folder(), 0, None, None, "--profile", "financial", "--framework", "hipaa")[1]
    assert set(r["meta"]["framework_keys"]) == {"PCI", "GDPR", "HIPAA"}
    r = run(folder(), 0, None, None, "--profile", "custom", "--framework", "cnsa1,pci")[1]
    assert set(r["meta"]["framework_keys"]) == {"PCI", "CNSA1"}
    assert run(folder(), 0, None, None, "--profile", "custom")[0] != 0


def test_profile_prompts():
    def ask(*answers, argv=()):
        it = iter(answers)
        real, core.input = getattr(core, "input", None), lambda *_: next(it)
        try:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                sel = core.run_selection(core.MockAviClient(), core.parse_args(
                    ["--demo", "--tenant", "all", "--cloud", "all", "--vs", "all", "--duration", "7d", *argv]), True)
        finally:
            del core.input
        assert next(it, None) is None, "a prompt was skipped"
        return sel, out.getvalue()
    sel, text = ask("4", "2", "")                                                   # web and application, DoD preset
    assert (sel["rtype"], sel["platform"]) == ("full", [])
    assert (sel["profile"], sel["fw_keys"]) == ("dod", ["CNSA2", "FIPS3", "ZT", "DODZT", "N53"]), sel["fw_keys"]
    assert all(core.PROFILES[p][0] in text for p in core.PROFILES)
    assert text.count("[x]") - 1 == 5 and text.count("[ ]") == 5, text               # one [x] explains the mark
    sel, _ = ask("4", "2", "6", "")                                                 # add HIPAA, keep the profile
    assert (sel["profile"], set(sel["fw_keys"])) == ("dod", {"CNSA2", "FIPS3", "HIPAA", "ZT", "DODZT", "N53"})
    sel, _ = ask("4", "2", "2", "")                                                 # remove CNSA 2.0: now custom
    assert (sel["profile"], sel["fw_keys"]) == ("custom", ["FIPS3", "ZT", "DODZT", "N53"])
    sel, _ = ask("4", "6", "", "1,7", "")                                           # custom starts empty, needs one
    assert (sel["profile"], sel["fw_keys"]) == ("custom", ["CNSA1", "PCI"])
    sel, _ = ask("4", "6", "b", "4", "")                                            # back to the profile menu
    assert (sel["profile"], sel["fw_keys"]) == ("healthcare", ["GDPR", "HIPAA"])
    sel, _ = ask("4", argv=("--profile", "federal"))
    assert sel["fw_keys"] == ["FIPS3", "ZT", "N53"]
    sel, _ = ask("4", "2,3", "", argv=("--profile", "custom"))
    assert sel["fw_keys"] == ["CNSA2", "FIPS3"]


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
    print("all risk policy checks passed")
