"""Headless smoke test for the terminal UI (needs requirements-tui.txt).

Run from the repository root:  python3 tests/tui_smoke_test.py
Drives selection, filtering, a dry run, a full run, a cancelled run and a failed login with demo data.
"""
import asyncio, sys, os, glob, shutil, tempfile
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
import avi_security_report as core
import avi_report_tui as tui
from textual.widgets import Select, SelectionList, Input, Static

OUT = os.path.join(tempfile.gettempdir(), "avi-tui-smoke")

def mkargs(extra=()):
    return core.parse_args(["--demo", "--output-dir", OUT, "--tui", *extra])

async def wait_for(pred, timeout=30):
    t = 0
    while not pred():
        await asyncio.sleep(0.1); t += 0.1
        if t > timeout: raise TimeoutError

async def main():
    shutil.rmtree(OUT, ignore_errors=True)
    os.umask(0o077)
    core.setup_logging(False)
    app = tui.AssessmentApp(mkargs(), core)
    async with app.run_test(size=(150, 46)) as pilot:
        await wait_for(lambda: isinstance(app.screen, tui.ScopeScreen))
        await pilot.pause()
        scr = app.screen
        vs = scr.query_one("#vs", SelectionList)
        print("VS options:", vs.option_count, "selected:", len(scr.vs_selected))
        # deselect tenant 'admin' -> VS list shrinks
        tl = scr.query_one("#tenants", SelectionList)
        tl.deselect("admin"); await pilot.pause()
        print("after deselect admin:", vs.option_count)
        tl.select("admin"); await pilot.pause()
        # filter
        f = scr.query_one("#vs-filter", Input); f.value = "pay"; await pilot.pause()
        print("filtered:", vs.option_count, "still selected total:", len(scr.vs_selected))
        f.value = ""; await pilot.pause()
        # report type app -> frameworks shrink
        await pilot.click("#rt-app"); await pilot.pause()
        print("fw options (app):", scr.query_one("#frameworks", SelectionList).option_count)
        await pilot.click("#rt-full"); await pilot.pause()
        print("fw options (full):", scr.query_one("#frameworks", SelectionList).option_count)
        print("status:", str(scr.query_one("#scope-status", Static).render()).splitlines()[0])
        # profiles choose the frameworks; removing one makes the selection custom
        sel, fw = scr.query_one("#profile", Select), scr.query_one("#frameworks", SelectionList)
        assert sel.value == "custom" and len(fw.selected) == 10
        for name in ("dod", "federal", "dod", "commercial"):
            sel.value = name; await pilot.pause(); await pilot.pause()
            assert set(fw.selected) == set(core.PROFILES[name][1]), (name, fw.selected)
        fw.select("HIPAA"); await pilot.pause(); assert sel.value == "commercial"
        fw.deselect("PCI"); await pilot.pause(); await pilot.pause()
        assert sel.value == "custom" and set(fw.selected) == {"GDPR", "ZT", "HIPAA"}, (sel.value, fw.selected)
        sel.value = "financial"; await pilot.pause(); print("profiles OK")
        # platform security: no profile or frameworks; virtual services only for the STIG guide
        base, status = scr.query_one("#baseline", Select), lambda: str(scr.query_one("#scope-status", Static).render())
        assert base.disabled
        await pilot.click("#rt-platform"); await pilot.pause()
        assert not base.disabled and sel.disabled and fw.disabled and vs.disabled and fw.option_count == 0
        assert "Avi Hardening Guide" in status() and "framework" not in status()
        base.value = "stig"; await pilot.pause(); await pilot.pause()
        assert not vs.disabled and "STIG" in status() and "virtual service" in status(), status()
        await pilot.click("#rt-all"); await pilot.pause()
        assert not sel.disabled and set(fw.selected) == set(core.PROFILES["financial"][1]); print("platform OK")
        # dry run
        await pilot.press("ctrl+d"); await pilot.pause()
        assert isinstance(app.screen, tui.DryRunScreen)
        assert not glob.glob(OUT + "/*"), "dry run wrote files"; print("dry run wrote nothing")
        await pilot.click("#go"); await pilot.pause()
        assert isinstance(app.screen, tui.RunScreen)
        rs = app.screen
        await wait_for(lambda: getattr(rs, "_shown", False), 60); await pilot.pause()
        assert [r["report"]["meta"]["report_type"] for r in rs.results] == ["platform", "full"], rs.error
        print("result:", [(r["report"]["executive_summary"]["overall_score"], len(r["written"])) for r in rs.results])
        if os.environ.get("TUI_SHOTS"):
            app.save_screenshot(os.path.join(os.environ["TUI_SHOTS"], "result.svg"))
        # new report then cancel test
        await pilot.click("#new-btn"); await pilot.pause()
        assert isinstance(app.screen, tui.ScopeScreen)
    print("run 1 OK")

async def cancel_test():
    os.environ["AVI_DEMO_LATENCY"] = "0.15"
    app = tui.AssessmentApp(mkargs(["--workers", "2"]), core)
    async with app.run_test(size=(150, 46)) as pilot:
        await wait_for(lambda: isinstance(app.screen, tui.ScopeScreen)); await pilot.pause()
        await pilot.press("ctrl+r"); await pilot.pause()
        rs = app.screen
        await asyncio.sleep(1.2); await pilot.pause()
        await pilot.press("escape")
        await wait_for(lambda: getattr(rs, "_shown", False), 60); await pilot.pause()
        assert not rs.results; print("cancel:", rs.error)
    os.environ.pop("AVI_DEMO_LATENCY")

async def connect_screen_test():
    args = core.parse_args(["--tui", "--controller", "127.0.0.1:9", "--username", "admin", "--output-dir", OUT])
    app = tui.AssessmentApp(args, core)
    async with app.run_test(size=(150, 46)) as pilot:
        await pilot.pause()
        assert isinstance(app.screen, tui.ConnectScreen), app.screen
        app.screen.query_one("#secret", Input).value = "hunter2"
        await pilot.click("#connect-btn")
        await wait_for(lambda: str(app.screen.query_one("#connect-msg", Static).render()).startswith(("Cannot", "The", "HTTP", "Login")) or "refused" in str(app.screen.query_one("#connect-msg", Static).render()), 40)
        await pilot.pause()
        print("connect error:", str(app.screen.query_one("#connect-msg", Static).render())[:120])
        print("secret cleared:", app.screen.query_one("#secret", Input).value == "")

if __name__ == "__main__":
    asyncio.run(main()); asyncio.run(cancel_test()); asyncio.run(connect_screen_test())
    print("all terminal UI checks passed")
