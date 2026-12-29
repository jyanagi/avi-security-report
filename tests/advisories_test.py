"""The advisory list: reading and checking the file, its age, and the comparison with Broadcom's list. No network is used."""
import contextlib
import datetime as dt
import io
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import avi_security_report as core  # noqa: E402
import requests  # noqa: E402

plat = core.platform_module()
SHIPPED = json.load(open(os.path.join(ROOT, plat.ADVISORY_FILE), encoding="utf-8"))
TMP = tempfile.mkdtemp()


def saved(change=None, name="list.json"):
    data = json.loads(json.dumps(SHIPPED))
    if change:
        change(data)
    path = os.path.join(TMP, name)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    return path


def problem(path):
    try:
        plat.load_advisories(path)
    except plat.AdvisoryError as e:
        return str(e)
    raise AssertionError("the list was accepted")


def aged(days):
    return saved(lambda d: d.update(updated=(dt.date.today() - dt.timedelta(days=days)).isoformat()))


def words(day):
    return f"{day.day:02d} {('January February March April May June July August September October November December').split()[day.month - 1]} {day.year}"


class Answer:
    def __init__(self, items=None, status=200, body=None):
        self.status_code, self.ok = status, status < 400
        self.body = body if body is not None else {"success": True, "data": {"list": items}}

    def json(self):
        if self.body == "html":
            raise ValueError("not JSON")
        return self.body


def check(answer, path=None, *extra):
    """Run --check-advisories as a user would. Returns (exit code, output, the request that was sent)."""
    sent, real, out = {}, requests.post, io.StringIO()

    def post(url, **kw):
        sent.update(url=url, **kw)
        if isinstance(answer, Exception):
            raise answer
        return answer
    requests.post = post
    try:
        with contextlib.redirect_stdout(out):
            code = core.main(["--check-advisories", "--advisories", path or aged(0), *extra])
    finally:
        requests.post = real
    return code, out.getvalue(), sent


def item(title, products="VMware Avi Load Balancer", days=0, **kw):
    day = words(dt.date.today() + dt.timedelta(days=days))
    return {"documentId": "VCDSA1", "notificationId": 1, "published": day, "updated": day, "title": title, "severity": "HIGH",
            "supportProducts": products, "affectedCve": "CVE-2027-0001", "notificationUrl": "https://support.broadcom.com/x/1", **kw}


def test_shipped_list_is_valid():
    plat.load_advisories()
    assert len(plat.advisory_list()["advisories"]) == 3


def test_a_new_file_changes_the_result_without_code():
    def add(d):
        d["advisories"].append({"id": "VMSA-2027-0001", "severity": "High", "url": "https://example.com", "summary": "a test",
                                "affected": [{"from": "32.1.1", "to": "32.1.5", "fixed": "32.1.6"}]})
    rules = {r.rid: r for r in plat.RULES}
    plat.load_advisories()
    assert not plat.advisories_for("32.1.5")[0]
    before = plat.fingerprints(core, rules)["HG-SYS-03"]
    plat.load_advisories(saved(add))
    assert [(a["id"], fixed) for a, fixed in plat.advisories_for("32.1.5")[0]] == [("VMSA-2027-0001", "32.1.6")]
    assert plat.fingerprints(core, rules)["HG-SYS-03"] != before
    plat.load_advisories()


def test_mistakes_are_refused():
    first = lambda d: d["advisories"][0]  # noqa: E731
    for change, text in (
            (lambda d: d.update(updated="last week"), "'updated' must be a date"),
            (lambda d: d.update(updated="2999-01-01"), "in the future"),
            (lambda d: d.update(advisories=[]), "is empty"),
            (lambda d: d.pop("advisories"), "needs 'updated'"),
            (lambda d: first(d).update(severity="Bad"), "'severity' must be"),
            (lambda d: first(d).update(affected=[]), "at least one version range"),
            (lambda d: first(d)["affected"][0].update(to="22.x"), "such as 32.1.1"),
            (lambda d: first(d)["affected"][0].update({"from": "", "to": "", "fixed": ""}), "such as 32.1.1"),
            (lambda d: first(d)["affected"][0].update({"from": "22.1.8"}), "is later than"),
            (lambda d: first(d)["affected"][0].update(fixed="22.1.5"), "inside the affected range"),
            (lambda d: d["advisories"].append(first(d)), "listed twice"),
            (lambda d: d["advisories"].append("x"), "not an object")):
        assert text in problem(saved(change)), text
    assert "cannot read" in problem(os.path.join(TMP, "missing.json"))
    with open(os.path.join(TMP, "bad.json"), "w") as fh:
        fh.write("{")
    assert "not valid JSON" in problem(os.path.join(TMP, "bad.json"))
    assert core.main(["--demo", "--non-interactive", "--advisories", os.path.join(TMP, "missing.json")]) == 2


def test_the_reports_warn_after_30_days():
    for days, warned in ((30, False), (31, True)):
        path = aged(days)
        for rtype in ("web", "platform"):
            out = tempfile.mkdtemp()
            with contextlib.redirect_stdout(io.StringIO()):
                assert core.main(["--demo", "--non-interactive", "--report-type", rtype, "--formats", "json,md,html", "--no-progress",
                                  "--advisories", path, "--output-dir", out]) == 0
            for root, _d, files in os.walk(out):
                for f in files:
                    if f.endswith((".html", ".md")) and "report" in f or f.endswith("summary.html"):
                        text = open(os.path.join(root, f), encoding="utf-8").read()
                        assert (f"list is {days} days old" in text) == warned, (days, rtype, f)
    plat.load_advisories()


def test_check_finds_what_to_review():
    today = dt.date.today()
    items = [item("VMSA-2027-0002: Avi Load Balancer update"),
             item("VMSA-2027-0003: several products", "VMware NSX, VMware Avi Load Balancer"),
             item("VMSA-2027-0004: ESX update", "VMware ESX"),
             item("VMSA-2027-0005: many products", "VMware ESX, VMware vCent..."),
             item("VMSA-2027-0006: older one that was missed", days=-100),
             item("VMSA-2020-0001: long before", days=-900),
             item("VMSA-2026-0005: Avi", published=words(today - dt.timedelta(days=200)), updated=words(today - dt.timedelta(days=90))),
             item("VMSA-2027-0007: Navigation and aviation", "Something else"),
             item("VMSA-2027-0008: Avi, not relevant", days=-5)]
    path = saved(lambda d: d.update(updated=today.isoformat(), reviewed=["VMSA-2027-0008"]))
    before = open(path).read()
    code, out, sent = check(Answer(items), path)
    assert code == 1 and sent["url"].startswith("https://support.broadcom.com/") and sent["timeout"]
    assert sent.get("verify", True) is True
    new, unclear = out.split("Product names are cut off")
    for n in ("0002", "0003", "0006"):
        assert f"VMSA-2027-{n}" in new, n
    assert "VMSA-2027-0005" in unclear and "VMSA-2027-0005" not in new
    for n in ("2027-0004", "2020-0001", "2026-0005", "2027-0007", "2027-0008"):
        assert f"VMSA-{n}" not in out, n
    assert open(path).read() == before  # the check never edits the list


def test_check_reports_a_changed_advisory():
    path = aged(20)
    code, out, _ = check(Answer([item("VMSA-2026-0005: Avi", days=-3)]), path)
    assert code == 1 and "changed at Broadcom" in out


def test_check_with_nothing_new():
    code, out, _ = check(Answer([item("VMSA-2027-0004: ESX update", "VMware ESX")]))
    assert code == 0 and "Nothing new for Avi" in out and "release notes" in out


def test_a_failed_check_never_looks_clean():
    for answer in (requests.ConnectionError("x"), requests.Timeout("x"), Answer(status=403), Answer(status=500), Answer([]),
                   Answer(body="html"), Answer(body=[]), Answer(body={"success": False}), Answer([{"name": "new format"}])):
        code, out, _ = check(answer)
        assert code == 2 and "could NOT be done" in out and "Nothing new" not in out, answer


if __name__ == "__main__":
    logging = __import__("logging")
    logging.disable(logging.CRITICAL)
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok ", name[5:].replace("_", " "))
    print("all advisory tests passed")
