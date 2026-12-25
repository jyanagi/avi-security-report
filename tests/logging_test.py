"""Checks for LOG-01 and the logging warnings, using changed demo data.

Run from the repository root:  python3 tests/logging_test.py
"""
import glob, logging, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from history_test import core, find, folder, run, vs

NAME = "payments-api"


def pay(full, *extra):
    """One report where payments-api has this full_client_logs setting (None removes it)."""
    def change(d):
        ap = vs(d, NAME)["analytics_policy"]
        ap.pop("full_client_logs", None)
        if full is not None:
            ap["full_client_logs"] = full
    return run(folder(), 0, change, None, *extra)[1:]


def warnings(r):
    return {x["title"]: x for x in r["advisories"] if x["area"] == "logging" and x["vs"] == NAME}


def test_off_fails_without_a_warning():
    for full in (None, {"enabled": False, "throttle": 10, "duration": 30}):
        r, _ = pay(full)
        assert find(r, "LOG-01", NAME)["evidence"] == "Non-significant logs: off" and not warnings(r)


def test_unlimited_logging_passes_cleanly():
    r, _ = pay({"enabled": True, "throttle": 0, "duration": 0})
    assert find(r, "LOG-01", NAME) is None and not warnings(r)


def test_throttled_and_temporary_logging_pass_with_warnings():
    r, _ = pay({"enabled": True, "throttle": 25, "duration": 0})
    assert find(r, "LOG-01", NAME) is None and set(warnings(r)) == {"Logging is throttled"}
    assert "throttled to 25 per second on each Service Engine, no time limit" in warnings(r)["Logging is throttled"]["evidence"]
    r, _ = pay({"enabled": True, "throttle": 0, "duration": 45})
    assert set(warnings(r)) == {"Logging is temporary"}
    assert "no throttle, limited to 45 minutes" in warnings(r)["Logging is temporary"]["evidence"]


def test_missing_fields_use_the_avi_defaults():
    for full in ({"enabled": True}, {"enabled": True, "throttle": None, "duration": "?"}):
        x = warnings(pay(full)[0])
        assert set(x) == {"Logging is throttled", "Logging is temporary"}
        assert "throttled to 10 per second on each Service Engine, limited to 30 minutes" in x["Logging is throttled"]["evidence"]


def test_warnings_never_change_a_score():
    a, b = pay({"enabled": True, "throttle": 0, "duration": 0})[0], pay({"enabled": True})[0]
    assert a["risk"] == b["risk"] and a["compliance_mapping"] == b["compliance_mapping"]


def test_wording():
    _, out = pay({"enabled": True})
    for path in glob.glob(out + "/*/*report.html") + glob.glob(out + "/*/*report.md"):
        text = open(path, encoding="utf-8").read()
        assert "ogging warnings (not scored)" in text and "ull client log" not in text.replace("full_client_logs", "")
    assert "Services logging errors only (non-significant logs off)" in open(glob.glob(out + "/*/*report.html")[0]).read()
    fix = next(c.remediation for c in core.CHECKS if c.cid == "LOG-01")
    assert "Non-significant logs" in fix and "header" not in fix.lower()


def test_only_shown_when_logging_is_in_scope():
    r = run(folder(), 0, None, None, "--framework", "cnsa2")[1]
    assert not [x for x in r["advisories"] if x["area"] == "logging"]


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
    print("all logging checks passed")
