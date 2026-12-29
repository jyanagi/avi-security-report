"""Checks for run history (--history), using simulated earlier runs of the demo data.

Run from the repository root:  python3 tests/history_test.py
"""
import contextlib, copy, datetime as dt, glob, io, json, logging, os, shutil, sys, tempfile
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
import avi_security_report as core

REAL = (core.utcnow, core.demo_dataset)
NOW = core.utcnow()


def day(ago):
    return (NOW - dt.timedelta(days=ago)).date().isoformat()


def vs(data, name):
    return next(v for v in data["objects"]["virtualservice"] if v["name"] == name)


def run(base, ago=0, change=None, policy=None, *extra):
    """One assessment 'ago' days in the past, written below base. Returns (exit code, report, folder)."""
    when = NOW - dt.timedelta(days=ago)

    def data():
        d = REAL[1]()
        if change:
            change(d)
        return d

    core.utcnow, core.demo_dataset = (lambda: when), data
    out = tempfile.mkdtemp(dir=base)
    argv = ["--demo", "--no-progress", "--formats", "json,csv,md,html", "--output-dir", out, *extra]
    if policy:
        path = os.path.join(tempfile.mkdtemp(), "policy.json")
        with open(path, "w") as fh:
            json.dump({"version": 1, **policy}, fh)
        argv += ["--risk-policy", path]
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            code = core.main(argv)
    finally:
        core.utcnow, core.demo_dataset = REAL
    js = glob.glob(out + "/*/*.json")
    return code, json.load(open(js[0])) if js else None, out


def folder():
    return tempfile.mkdtemp()


def find(rep, cid, name):
    return next((f for f in rep["risk"]["findings"] if (f["check_id"], f["vs"]) == (cid, name)), None)


def drop_waf(name):
    return lambda d: vs(d, name).pop("waf_policy_ref")


def test_first_run_has_no_history():
    _, r, _ = run(folder())
    assert r["history"] is None and "open_since" not in r["risk"]["findings"][0]


def direct(out, *extra):
    """A run that writes to a fixed output folder, as a user would. Returns (exit code, newest report)."""
    before = set(glob.glob(out + "/*/*.json"))
    os.makedirs(out, exist_ok=True)
    with contextlib.redirect_stdout(io.StringIO()):
        code = core.main(["--demo", "--no-progress", "--formats", "json,csv,md", "--output-dir", out, *extra])
    new = set(glob.glob(out + "/*/*.json")) - before
    return code, json.load(open(new.pop())) if new else None


def test_history_is_automatic():
    out = folder() + "/avi_reports"
    old = run(folder(), 12)[2]
    _, r = direct(out)                                         # nothing there yet
    assert r["history"] is None and not glob.glob(out + "/*/*_changes.csv")
    shutil.copytree(old, out + "/earlier")
    for d in glob.glob(out + "/avi-*"):
        shutil.rmtree(d)
    _, r = direct(out)
    assert r["history"]["compared"] == 1 and find(r, "WAF-01", "legacy-intranet")["days_open"] == 12
    assert glob.glob(out + "/*/*_changes.csv")
    for d in glob.glob(out + "/avi-*"):
        shutil.rmtree(d)
    _, r = direct(out, "--no-history")
    assert r["history"] is None and "open_since" not in r["risk"]["findings"][0]
    for d in glob.glob(out + "/avi-*"):
        shutil.rmtree(d)
    _, r = direct(out, "--report-type", "web")                 # only reports that cannot be compared
    assert r["history"] is None and "open_since" not in r["risk"]["findings"][0]


def test_a_history_problem_never_costs_the_report():
    out = folder()
    shutil.copytree(run(folder(), 12)[2], out + "/earlier")
    real, core.compare_history = core.compare_history, lambda *a: 1 / 0
    try:
        code, r = direct(out)
    finally:
        core.compare_history = real
    assert code == 0 and r["history"] is None


def test_empty_folder_is_a_starting_point():
    h = folder()
    _, r, _ = run(folder(), 0, None, None, "--history", h)
    assert r["history"]["compared"] == 0 and find(r, "WAF-01", "legacy-intranet")["change"] == "First assessment"
    assert run(folder(), 0, None, None, "--history", h + "/missing")[0] == 2


def test_new_resolved_open_and_reopened():
    h = folder()
    run(h, 60, drop_waf("payments-api"))                       # fails
    run(h, 40)                                                 # passes
    run(h, 20, drop_waf("acme-scm-web"))                       # other service fails
    _, r, _ = run(h, 0, drop_waf("payments-api"), None, "--history", h)
    f = find(r, "WAF-01", "payments-api")
    assert (f["change"], f["first_seen"], f["open_since"], f["days_open"]) == ("Reopened", day(60), day(0), 0)
    f = find(r, "WAF-01", "legacy-intranet")
    assert (f["change"], f["open_since"], f["days_open"]) == ("Still open", day(60), 60)
    assert [(x["check_id"], x["vs"]) for x in r["history"]["resolved"] if x["check_id"] == "WAF-01"] == \
        [("WAF-01", "acme-scm-web")]
    _, r, _ = run(folder(), 0, drop_waf("acme-scm-web"), None, "--history", os.path.dirname(run(folder(), 5)[2]))
    assert find(r, "WAF-01", "acme-scm-web")["change"] == "New"


def test_unselected_service_is_not_resolved():
    h = folder()
    run(h, 10)
    _, r, _ = run(h, 0, None, None, "--history", h, "--vs", "payments-api,acme-scm-web")
    x = r["history"]
    assert not x["resolved"] and {g["vs"] for g in x["not_assessed"]} >= {"legacy-intranet", "patient-portal"}
    assert x["same_services"]["before"] == x["same_services"]["after"] and x["trend"][0]["score"] != x["trend"][1]["score"]
    run(h, 0, None, None, "--vs", "payments-api")
    _, r, _ = run(h, 0, None, None, "--history", h)            # skipping one run does not restart the clock
    assert find(r, "WAF-01", "legacy-intranet")["open_since"] == day(10)


def test_renamed_and_recreated_services_keep_their_history():
    h = folder()
    run(h, 30)
    _, r, _ = run(h, 0, lambda d: vs(d, "legacy-intranet").update(name="hr-intranet"), None, "--history", h)
    assert find(r, "WAF-01", "hr-intranet")["open_since"] == day(30) and not r["history"]["not_assessed"]

    def recreate(d):
        v = vs(d, "legacy-intranet")
        old, new = v["uuid"], "virtualservice-new"
        d["logs"][new] = d["logs"].get(old, {})
        v["uuid"] = new
    _, r, _ = run(folder(), 0, recreate, None, "--history", h)
    assert find(r, "WAF-01", "legacy-intranet")["open_since"] == day(30)


def test_only_comparable_reports_are_used():
    h = folder()
    run(h, 9, None, None, "--sanitize")
    run(h, 8, None, None, "--report-type", "web")
    run(h, 7, None, None, "--framework", "pci")
    run(h, -5)                                                 # dated after this run
    _, _, one = run(h, 6)
    src = glob.glob(one + "/*/*.json")[0]
    with open(src) as fh:
        base = json.load(fh)
    for name, text in (("copy", json.dumps(base)), ("broken", "{"), ("other", '{"a": 1}'), ("list", "[1]"),
                       ("cut", json.dumps({**base, "inventory": None, "meta": {**base["meta"], "report_id": "z"}})),
                       ("host", json.dumps({**base, "meta": {**base["meta"], "report_id": "y", "controller": "https://x"}}))):
        with open(os.path.join(h, name + ".json"), "w") as fh:
            fh.write(text)
    _, r, _ = run(folder(), 0, None, None, "--history", h)
    assert r["history"]["compared"] == 2                        # the PCI-only run scored the same checks
    assert r["history"]["skipped"] == {
        "copy of another report": 1, "dated after this run": 1, "different controller": 1,
        "different report type": 1, "incomplete report": 1, "sanitized report": 1, "unreadable JSON": 1}


def test_reports_from_before_this_feature_still_work():
    h = folder()
    _, old, out = run(h, 30)
    path = glob.glob(out + "/*/*.json")[0]
    for k in ("generated_ts", "rule_fingerprints", "profile", "profile_label", "pqc_target", "pqc_in_report"):
        del old["meta"][k]
    old["meta"]["script_version"] = "1.0.0"
    for e in old["evaluations"]:
        del e["vs_uuid"]
    for k in ("governance", "history"):
        del old[k]
    for f in old["risk"]["findings"]:
        for k in ("residual_risk", "control_effectiveness", "framework_results", "decision"):
            del f[k]
    with open(path, "w") as fh:
        json.dump(old, fh)
    _, r, _ = run(folder(), 0, None, None, "--history", h)
    assert find(r, "CRY-01", "legacy-intranet")["open_since"] == day(30)
    assert r["history"]["trend"][0]["pqc"] is not None


def test_old_pqc_scores_are_compared_only_on_the_same_scale():
    h = folder()
    _, old, out = run(h, 30, None, None, "--framework", "pci")
    path = glob.glob(out + "/*/*.json")[0]
    del old["meta"]["pqc_target"]                              # measured against CNSA 2.0 before profiles
    with open(path, "w") as fh:
        json.dump(old, fh)
    _, r, _ = run(folder(), 0, None, None, "--framework", "pci", "--history", h)
    assert [x["pqc"] is None for x in r["history"]["trend"]] == [True, False]


def test_reports_from_rc1_still_work():
    h = folder()
    _, old, out = run(h, 30)
    path = glob.glob(out + "/*/*.json")[0]
    for f in old["risk"]["findings"]:
        f.update(disposition="Accepted", red_line=None, decision={"approved_on": day(31), "expires": day(1), "approvals": {}})
    with open(path, "w") as fh:
        json.dump(old, fh)
    _, r, _ = run(folder(), 0, None, None, "--history", h)
    assert r["history"]["compared"] == 1 and find(r, "CRY-01", "legacy-intranet")["days_open"] == 30


def test_rule_changes_are_not_progress():
    h = folder()
    _, old, out = run(h, 10, drop_waf("payments-api"))
    path = glob.glob(out + "/*/*.json")[0]
    old["meta"]["rule_fingerprints"].update({"WAF-01": "older", "_scoring": "older"})
    with open(path, "w") as fh:
        json.dump(old, fh)
    _, r, _ = run(folder(), 0, drop_waf("acme-scm-web"), None, "--history", h)
    assert find(r, "WAF-01", "acme-scm-web")["change"] == "Rule changed"
    assert [x["vs"] for x in r["history"]["rule_changed_passing"]] == ["payments-api"]
    assert not any(x["check_id"] == "WAF-01" for x in r["history"]["resolved"])
    assert r["history"]["trend"][1]["notes"] == ["1 check rule(s) changed", "scoring changed"]
    _, r, _ = run(folder(), 0, None, None, "--history", h, "--cert-warn-days", "60")
    assert "2 check rule(s) changed" in r["history"]["trend"][1]["notes"]


def test_not_applicable_ruling_is_not_a_fix():
    h = folder()
    run(h, 10)
    na = {"check": "LOG-01"}
    _, r, _ = run(h, 0, None, {"not_applicable": [na]}, "--history", h)
    assert len(r["history"]["ruled_out"]) == 2 and not r["history"]["resolved"]
    assert "ruled not applicable" in r["history"]["trend"][1]["notes"][0]


def test_sanitized_history_hides_earlier_names():
    h = folder()
    run(h, 10, lambda d: vs(d, "legacy-intranet").update(name="secret-old-name"))
    run(h, 5, lambda d: d["objects"]["virtualservice"].append(
        {**copy.deepcopy(vs(d, "legacy-intranet")), "uuid": "virtualservice-gone", "name": "secret-gone"}))
    _, r, out = run(folder(), 0, None, {"residual_risk": [{"check": "CRY-01", "set": "Low", "approver": "PersonEve"}]},
                    "--history", h, "--sanitize")
    assert r["history"]["not_assessed"]
    for path in glob.glob(out + "/*/*"):
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        for word in ("secret-old-name", "secret-gone", "legacy-intranet", "PersonEve"):
            assert word not in text, (word, os.path.basename(path))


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
    print("all history checks passed")
