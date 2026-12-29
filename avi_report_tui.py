"""Full-screen terminal interface for avi_security_report.py.

Optional: install with  pip install --require-hashes -r requirements-tui.txt  (Textual, pure Python).
Runs in any modern terminal on Linux, macOS and Windows (Windows Terminal, PowerShell, cmd), including
over SSH. Start it with  python avi_security_report.py --tui  (add --demo to try it without a controller).

The interface only gathers choices and shows progress. All controller access, analysis and report writing is
done by the same functions the command-line flow uses, so results are identical.
"""

from __future__ import annotations

import logging
import os
import threading
import time
import webbrowser
from collections import deque
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Center, Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen, Screen
from textual.theme import Theme
from textual.widgets import (Button, Checkbox, Footer, Input, Label, LoadingIndicator, ProgressBar,
                             RadioButton, RadioSet, RichLog, Select, SelectionList, Static)
from textual.widgets.selection_list import Selection

LOG = logging.getLogger("avi_security_report")

THEME = Theme(
    name="avi-assessment", primary="#0f8fc4", secondary="#6a4b91", accent="#60a210", warning="#ffa600",
    error="#e02200", success="#4f9a1a", foreground="#e6f2f8", background="#0b2a40", surface="#0f3552",
    panel="#134466", dark=True,
)
LEVEL_COLOR = {"High": "#7cc142", "Medium": "#ffb92e", "Low": "#f0543a"}

CSS = """
Screen { background: $background; }
#brand { height: 1; background: $panel; color: $text; padding: 0 2; text-style: bold; }
.title { text-style: bold; color: $text; padding: 0 0 1 0; }
.hint { color: $text-muted; }
.warn { color: $warning; }
.err { color: $error; text-style: bold; }
.panel { border: round $primary 60%; border-title-color: $text; border-title-style: bold; padding: 0 1;
         background: $surface; }
/* connect */
#connect { width: 74; height: auto; margin: 2 0; padding: 1 2; }
#connect Input { margin-bottom: 1; }
#connect RadioSet { margin-bottom: 1; width: 100%; layout: horizontal; }
#connect-buttons { height: 3; margin-top: 1; }
#connect-buttons Button { margin-right: 2; }
#connect LoadingIndicator { height: 1; display: none; }
/* scope */
#scope-body { height: 1fr; }
#col-scope { width: 1fr; }
#col-report { width: 1fr; }
#col-scope .panel { height: 1fr; }
#p-tenants, #p-clouds { max-height: 11; }
SelectionList { height: 1fr; border: none; background: $surface; padding: 0; }
#vs-filter { margin: 0 0 1 0; }
#p-report RadioSet { width: 100%; border: none; background: $surface; }
#p-report, #p-duration { height: auto; }
#p-frameworks { height: 1fr; min-height: 11; }
#profile, #baseline, #duration { height: 3; }
#p-options { height: auto; }
#p-options Checkbox { border: none; background: $surface; }
#formats { height: 5; }
#scope-status { height: 2; padding: 0 2; color: $text; background: $panel; }
#scope-buttons { height: 3; padding: 0 2; background: $panel; }
#scope-buttons Button { margin-right: 2; }
/* run */
#run-body { padding: 1 2; height: 1fr; }
.stage { height: 1; margin-bottom: 1; }
.stage Label { width: 22; }
.stage ProgressBar { width: 1fr; }
.stage ProgressBar Bar { width: 1fr; }
.stage ProgressBar #percentage { width: 6; }
#workers { height: auto; max-height: 10; margin: 0 0 1 0; padding: 0 1; }
#log { height: 1fr; border: round $primary 40%; background: $surface; }
#result { height: auto; padding: 1 2; display: none; }
#run-buttons { height: 3; padding: 0 2; background: $panel; }
#run-buttons Button { margin-right: 2; }
/* modal */
ModalScreen { align: center middle; background: $background 70%; }
#dialog { width: 100; max-width: 95%; height: 90%; padding: 1 2; }
#dialog-buttons { height: 3; dock: bottom; background: $surface; }
#dialog-buttons Button { margin-right: 2; }
"""


class TuiProgress:
    """ProgressReporter used by run_assessment. Called from worker threads; the run screen polls it."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.stages: Dict[str, Dict[str, Any]] = {}
        self.workers: Dict[str, str] = {}
        self.cancelled = False

    def start(self, key, label, total=None):
        with self.lock:
            self.stages[key] = {"label": label, "total": total, "done": 0, "t0": time.monotonic(), "end": None}

    def advance(self, key, n=1, label=None):
        with self.lock:
            st = self.stages.get(key)
            if st:
                st["done"] += n
                if label:
                    st["label"] = label

    def finish(self, key, label=None):
        with self.lock:
            st = self.stages.get(key)
            if st:
                st["done"] = st["total"] or st["done"]
                st["end"] = time.monotonic()
                if label:
                    st["label"] = label
            if key == "analyze":
                self.workers.clear()

    def status(self, text):
        with self.lock:
            self.workers[threading.current_thread().name] = text

    def close(self):
        pass

    def snapshot(self):
        with self.lock:
            return {k: dict(v) for k, v in self.stages.items()}, dict(self.workers)


class QueueLogHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.INFO)
        self.q: deque = deque(maxlen=2000)
        self.setFormatter(logging.Formatter("%(message)s"))

    def emit(self, record):
        try:
            self.q.append((record.levelno, self.format(record)))
        except Exception:  # never let logging break a run
            pass


def _fmt_secs(s: float) -> str:
    s = int(s)
    return f"{s // 60}m {s % 60:02d}s" if s >= 60 else f"{s}s"


# ------------------------------------------------------------------ connect


class ConnectScreen(Screen):
    BINDINGS = [Binding("escape", "app.quit", "Quit")]

    def compose(self) -> ComposeResult:
        a = self.app.args
        yield Static("VMware Avi Security Assessment", id="brand")
        with Center():
            with Vertical(id="connect", classes="panel") as box:
                box.border_title = "Connect to the Avi Controller"
                yield Label("Controller (FQDN, IP or URL)")
                yield Input(a.controller or "", placeholder="controller.example.com", id="controller")
                yield Label("Username")
                yield Input(a.username or "", placeholder="admin", id="username")
                with RadioSet(id="auth"):
                    yield RadioButton("Password", value=not a.token, id="auth-password")
                    yield RadioButton("API token", value=bool(a.token), id="auth-token")
                yield Label("Password" if not a.token else "API token", id="secret-label")
                yield Input(placeholder="hidden", password=True, id="secret")
                yield Static("SAML single sign-on accounts: choose API token and paste a token generated in the "
                             "Avi UI (user menu > Generate Token).", classes="hint")
                yield Label("CA bundle for the controller certificate (optional)")
                yield Input(a.ca_bundle or "", placeholder="/path/to/ca.pem", id="ca")
                yield Checkbox("Skip certificate verification (lab only)", value=bool(a.insecure), id="insecure")
                yield Static("", id="connect-msg")
                yield LoadingIndicator(id="busy")
                with Horizontal(id="connect-buttons"):
                    yield Button("Connect", variant="primary", id="connect-btn")
                    yield Button("Quit", id="quit-btn")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#secret" if self.app.args.controller and self.app.args.username else "#controller",
                       Input).focus()

    @on(RadioSet.Changed, "#auth")
    def _auth(self, ev: RadioSet.Changed) -> None:
        self.query_one("#secret-label", Label).update("API token" if ev.pressed.id == "auth-token" else "Password")

    @on(Checkbox.Changed, "#insecure")
    def _insecure(self, ev: Checkbox.Changed) -> None:
        self.query_one("#connect-msg", Static).update(
            Text("Certificate verification disabled: credentials go to a controller whose identity is not "
                 "checked. Use a CA bundle outside of a lab.", style="#ffa600") if ev.value else "")

    @on(Input.Submitted)
    def _submitted(self, ev: Input.Submitted) -> None:
        self._connect()

    @on(Button.Pressed, "#quit-btn")
    def _quit(self) -> None:
        self.app.exit(0)

    @on(Button.Pressed, "#connect-btn")
    def _connect(self) -> None:
        a = self.app.args
        ctrl = self.query_one("#controller", Input).value.strip()
        user = self.query_one("#username", Input).value.strip()
        secret_in = self.query_one("#secret", Input)
        secret = secret_in.value
        use_token = self.query_one("#auth-token", RadioButton).value
        msg = self.query_one("#connect-msg", Static)
        if not ctrl or not user or not (secret or a.password or a.token):
            msg.update(Text("Controller, username and a password or token are required.", style="bold #f0543a"))
            return
        a.controller, a.username = ctrl, user
        if secret:
            a.token, a.password = (secret, None) if use_token else (None, secret)
        a.ca_bundle = self.query_one("#ca", Input).value.strip() or None
        a.insecure = self.query_one("#insecure", Checkbox).value
        secret_in.value = ""  # do not keep the secret in the widget
        msg.update(Text(f"Connecting to {ctrl} ...", style="#9ec3d8"))
        self.query_one("#busy").display = True
        self.query_one("#connect-btn", Button).disabled = True
        self.app.start_connect(self)

    def connect_failed(self, err: str) -> None:
        self.query_one("#busy").display = False
        self.query_one("#connect-btn", Button).disabled = False
        self.query_one("#connect-msg", Static).update(Text(err, style="bold #f0543a"))
        self.query_one("#secret", Input).focus()


class LoadingScreen(Screen):
    def __init__(self, text: str) -> None:
        super().__init__()
        self.text = text

    def compose(self) -> ComposeResult:
        yield Static("VMware Avi Security Assessment", id="brand")
        with Center():
            yield Static(self.text, classes="title")
        yield LoadingIndicator()
        yield Footer()


# ------------------------------------------------------------------ scope and options


class ScopeScreen(Screen):
    BINDINGS = [
        Binding("ctrl+a", "select_all", "Select all"),
        Binding("ctrl+n", "select_none", "Clear"),
        Binding("ctrl+r", "run", "Run"),
        Binding("ctrl+d", "dry_run", "Dry run"),
        Binding("ctrl+f", "focus_filter", "Find VS"),
        Binding("escape", "app.quit", "Quit"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.vs_selected: set = set()
        self.vs_seen: set = set()
        self.fw_selected: Optional[set] = None
        self._rebuilding = False

    # -- layout
    def compose(self) -> ComposeResult:
        app = self.app
        core, a, d = app.core, app.args, app.data
        yield Static(f"Connected to {d['controller']}  |  Avi {d['ctx']['version']}  |  FIPS mode "
                     f"{'on' if d['ctx']['fips_mode'] else 'off'}" + ("  |  demo data" if a.demo else ""), id="brand")
        with Horizontal(id="scope-body"):
            with Vertical(id="col-scope"):
                with Vertical(id="p-tenants", classes="panel") as p:
                    p.border_title = f"Tenants ({len(d['tenants'])})"
                    yield SelectionList(*[Selection(t["name"], t["name"], t["name"] in app.pre_tenants)
                                          for t in d["tenants"]], id="tenants")
                with Vertical(id="p-clouds", classes="panel") as p:
                    p.border_title = f"Clouds ({len(d['clouds'])})"
                    yield SelectionList(*[Selection(f"{c['name']}  ({(c.get('vtype') or '').replace('CLOUD_', '')})"
                                                    .replace("  ()", ""), c["uuid"], c["uuid"] in app.pre_clouds)
                                          for c in d["clouds"]], id="clouds")
                with Vertical(id="p-vs", classes="panel") as p:
                    p.border_title = "Virtual services"
                    yield Input(placeholder="Filter by name, tenant or cloud (ctrl+f)", id="vs-filter")
                    yield SelectionList(id="vs")
            with VerticalScroll(id="col-report"):
                with Vertical(id="p-report", classes="panel") as p:
                    p.border_title = "Report type"
                    with RadioSet(id="rtype"):
                        for k, lbl in app.report_menu:
                            yield RadioButton(lbl, value=k == app.pre_rtype, id="rt-" + k.replace(",", "_"))
                    yield Label("Platform Security compares with", classes="hint")
                    yield Select([(lbl, k) for k, lbl in core.BASELINE_MENU], value=app.pre_baseline, allow_blank=False,
                                 id="baseline")
                with Vertical(id="p-frameworks", classes="panel") as p:
                    p.border_title = "Deployment profile and frameworks"
                    yield Select([(lbl, k) for k, (lbl, _) in core.PROFILES.items()], value=app.pre_profile,
                                 allow_blank=False, id="profile")
                    yield SelectionList(id="frameworks")
                    yield Static("", id="fw-note", classes="hint")
                with Vertical(id="p-duration", classes="panel") as p:
                    p.border_title = "Analytics window"
                    yield Select([(lbl, k) for k, (lbl, _) in core.DURATIONS.items()], value=app.pre_duration,
                                 allow_blank=False, id="duration")
                with Vertical(id="p-options", classes="panel") as p:
                    p.border_title = "Options"
                    yield Checkbox("Separate executive summary report", value=not a.no_exec_summary, id="opt-exec")
                    yield Checkbox("Sanitize (replace names, addresses and identifiers)", value=a.sanitize,
                                   id="opt-sanitize")
                    yield Checkbox("Analyze traffic logs and metrics", value=not a.no_traffic, id="opt-traffic")
                    yield Label("Report title", classes="hint")
                    yield Input(a.report_title or core.DEFAULT_REPORT_TITLE, id="opt-title")
                    fmts = {x.strip().lower() for x in a.formats.split(",")}
                    yield Label("Output formats", classes="hint")
                    yield SelectionList(*[Selection(lbl, k, k in fmts) for k, lbl in
                                          (("pdf", "PDF"), ("html", "HTML"), ("md", "Markdown"), ("csv", "CSV tables"),
                                           ("json", "JSON data"))], id="formats")
        yield Static("", id="scope-status")
        with Horizontal(id="scope-buttons"):
            yield Button("Run assessment", variant="primary", id="run-btn")
            yield Button("Dry run", id="dry-btn")
            yield Button("Quit", id="quit-btn")
        yield Footer()

    def on_mount(self) -> None:
        self.vs_selected = set(self.app.pre_vs)
        self.profile_now = self.app.pre_profile
        self.vs_seen = {v["uuid"] for v in self.app.data["vs"]} if self.app.pre_vs_given else set()
        self._rebuild_vs()
        self._rebuild_frameworks()
        self.query_one("#tenants", SelectionList).focus()

    # -- helpers
    def _reports(self) -> Tuple[List[str], Optional[str]]:
        """(platform baselines, web/application report type) of the current choice"""
        rs = self.query_one("#rtype", RadioSet)
        chosen = rs.pressed_button.id.split("-", 1)[1].replace("_", ",") if rs.pressed_button else "full"
        platform, rtype = self.app.core.split_report_type(chosen)
        b = self.query_one("#baseline", Select).value
        return ([] if not platform else ["hardening", "stig"] if b == "both" else [str(b)]), rtype

    def _needs_vs(self) -> bool:
        platform, rtype = self._reports()
        return bool(rtype) or "stig" in platform

    def _dkey(self) -> str:
        return str(self.query_one("#duration", Select).value)

    def _candidates(self) -> List[dict]:
        d = self.app.data
        tn = set(self.query_one("#tenants", SelectionList).selected)
        cu = set(self.query_one("#clouds", SelectionList).selected)
        return [v for v in d["vs"] if d["vs_tenant"](v) in tn and self.app.core.uuid_from_ref(v.get("cloud_ref")) in cu]

    def _vs_label(self, v: dict) -> str:
        d = self.app.data
        cloud = d["cloud_by_uuid"].get(self.app.core.uuid_from_ref(v.get("cloud_ref")), "?")
        return f"{v.get('name')}  [{d['vs_tenant'](v)} / {cloud}]"

    def _rebuild_vs(self) -> None:
        sl = self.query_one("#vs", SelectionList)
        cands = self._candidates()
        new = {v["uuid"] for v in cands} - self.vs_seen
        self.vs_selected |= new  # newly in-scope services start selected
        self.vs_seen |= new
        q = self.query_one("#vs-filter", Input).value.strip().lower()
        shown = [v for v in cands if not q or q in self._vs_label(v).lower()]
        self._rebuilding = True
        sl.clear_options()
        sl.add_options([Selection(self._vs_label(v), v["uuid"], v["uuid"] in self.vs_selected) for v in shown])
        self._rebuilding = False
        n_sel = len({v["uuid"] for v in cands} & self.vs_selected)
        self.query_one("#p-vs").border_title = (f"Virtual services ({n_sel} of {len(cands)} selected"
                                                 + (f", {len(shown)} shown)" if q else ")"))
        self._update_status()

    def _rebuild_frameworks(self) -> None:
        core = self.app.core
        platform, rtype = self._reports()
        self.query_one("#baseline", Select).disabled = not platform
        for w in ("#profile", "#frameworks", "#duration", "#opt-traffic"):  # not used by Platform Security
            self.query_one(w).disabled = not rtype
        for w in ("#tenants", "#clouds", "#vs-filter", "#vs"):
            self.query_one(w).disabled = not self._needs_vs()
        valid = core.applicable_frameworks(rtype) if rtype else []
        if self.fw_selected is None:
            self.fw_selected = set(self.app.pre_frameworks or core.PROFILES[self.app.pre_profile][1] or core.FRAMEWORKS)
        sl = self.query_one("#frameworks", SelectionList)
        self._rebuilding = True
        sl.clear_options()
        sl.add_options([Selection(f"{core.FRAMEWORKS[k]:<16} {len(core.checks_in_scope(core.REPORT_SCOPE[rtype], [k])):>2}"
                                  f" checks   {core.FRAMEWORK_DESCRIPTIONS[k]}", k, k in self.fw_selected)
                        for k in valid])
        self._rebuilding = False
        excluded = [core.FRAMEWORKS[k] for k in core.FRAMEWORKS if k not in valid]
        self.query_one("#fw-note", Static).update(
            "Platform Security has its own baseline and does not use a profile or frameworks." if not rtype else
            f"{', '.join(excluded)} cover only cryptographic controls: choose Web Security or Web & Application "
            f"Security to include them." if excluded else "")
        self._update_status()

    def _selection(self) -> Optional[Dict[str, Any]]:
        core, d = self.app.core, self.app.data
        tn = set(self.query_one("#tenants", SelectionList).selected)
        cu = set(self.query_one("#clouds", SelectionList).selected)
        cands = self._candidates()
        sel_vs = [v for v in cands if v["uuid"] in self.vs_selected]
        platform, rtype = self._reports()
        needs_vs = self._needs_vs()
        valid = core.applicable_frameworks(rtype) if rtype else []
        fw = [k for k in valid if k in (self.fw_selected or set())]
        fmts = self.query_one("#formats", SelectionList).selected
        problems = [m for ok, m in ((tn or not needs_vs, "a tenant"), (cu or not needs_vs, "a cloud"),
                                    (sel_vs or not needs_vs, "a virtual service"),
                                    (fw or not rtype, "a framework"), (fmts, "an output format")) if not ok]
        if problems:
            self.query_one("#scope-status", Static).update(
                Text("Select " + ", ".join(problems) + " to continue.", style="bold #f0543a"))
            return None
        sel_t = [t for t in d["tenants"] if t["name"] in tn or not needs_vs]
        return {"sel_t": sel_t, "sel_c": [c for c in d["clouds"] if c["uuid"] in cu],
                "sel_vs": sorted(sel_vs if needs_vs else [], key=lambda v: (d["vs_tenant"](v), v.get("name", ""))),
                "all_tenants": len(sel_t) == len(d["tenants"]), "rtype": rtype, "fw_keys": fw,
                "platform": platform, "profile": self.query_one("#profile", Select).value,
                "dkey": self._dkey(), "tenants": d["tenants"], "clouds": d["clouds"],
                "cloud_by_uuid": d["cloud_by_uuid"], "vs_tenant": d["vs_tenant"]}

    def _apply_options(self) -> None:
        a = self.app.args
        a.no_exec_summary = not self.query_one("#opt-exec", Checkbox).value
        a.sanitize = self.query_one("#opt-sanitize", Checkbox).value
        a.no_traffic = not self.query_one("#opt-traffic", Checkbox).value
        a.formats = ",".join(self.query_one("#formats", SelectionList).selected)
        a.report_title = self.query_one("#opt-title", Input).value.strip() or self.app.core.DEFAULT_REPORT_TITLE

    def _update_status(self) -> None:
        core = self.app.core
        try:
            cands = self._candidates()
        except Exception:
            return
        n_vs = len({v["uuid"] for v in cands} & self.vs_selected)
        platform, rtype = self._reports()
        t = Text(core.selection_label({"platform": platform, "rtype": rtype}), style="bold")
        t = Text().append_text(t)
        if self._needs_vs():
            t.append(f"  |  {n_vs} virtual service(s)")
        if rtype:
            fw = [k for k in core.applicable_frameworks(rtype) if k in (self.fw_selected or set())]
            checks = len(core.checks_in_scope(core.REPORT_SCOPE[rtype], fw)) if fw else 0
            t.append(f"  |  {len(fw)} framework(s), {checks} mapped checks  |  {core.DURATIONS[self._dkey()][0]}")
        if self.query_one("#opt-sanitize", Checkbox).value:
            t.append("  |  sanitized", style="#ffb92e")
        t.append("\nSpace toggles an item; ctrl+a / ctrl+n select all or none in the focused list.", style="#9ec3d8")
        self.query_one("#scope-status", Static).update(t)

    # -- events
    @on(SelectionList.SelectedChanged, "#tenants")
    @on(SelectionList.SelectedChanged, "#clouds")
    def _scope_changed(self) -> None:
        if not self._rebuilding:
            self._rebuild_vs()

    @on(SelectionList.SelectedChanged, "#vs")
    def _vs_changed(self, ev: SelectionList.SelectedChanged) -> None:
        if self._rebuilding:
            return
        sl = ev.selection_list
        shown = {sl.get_option_at_index(i).value for i in range(sl.option_count)}
        self.vs_selected = (self.vs_selected - shown) | set(sl.selected)
        cands = {v["uuid"] for v in self._candidates()}
        q = self.query_one("#vs-filter", Input).value.strip()
        self.query_one("#p-vs").border_title = (f"Virtual services ({len(cands & self.vs_selected)} of {len(cands)}"
                                                 f" selected" + (f", {len(shown)} shown)" if q else ")"))
        self._update_status()

    @on(Input.Changed, "#vs-filter")
    def _filter(self) -> None:
        self._rebuild_vs()

    @on(SelectionList.SelectedChanged, "#frameworks")
    def _fw_changed(self, ev: SelectionList.SelectedChanged) -> None:
        if self._rebuilding:
            return
        valid = set(self.app.core.applicable_frameworks(self._reports()[1] or "full"))
        self.fw_selected = (self.fw_selected - valid) | set(ev.selection_list.selected)
        preset = self.app.core.PROFILES[self.query_one("#profile", Select).value][1]
        if preset and not set(preset) & valid <= self.fw_selected:  # adding frameworks keeps the profile
            self.query_one("#profile", Select).value = "custom"
        self._update_status()

    @on(Select.Changed, "#profile")
    def _profile_changed(self, ev: Select.Changed) -> None:
        if ev.value == self.profile_now:  # also sent once when the screen opens
            return
        self.profile_now = ev.value
        preset = self.app.core.PROFILES[ev.value][1]
        if preset:  # Custom keeps the current selection as the starting point
            self.fw_selected = set(preset)
            self._rebuild_frameworks()

    @on(Select.Changed, "#baseline")
    @on(RadioSet.Changed, "#rtype")
    def _rtype_changed(self) -> None:
        self._rebuild_frameworks()

    @on(Select.Changed, "#duration")
    @on(Checkbox.Changed)
    def _opt_changed(self) -> None:
        self._update_status()

    @on(Button.Pressed, "#quit-btn")
    def _quit(self) -> None:
        self.app.exit(0)

    @on(Button.Pressed, "#run-btn")
    def action_run(self) -> None:
        sel = self._selection()
        if sel:
            self._apply_options()
            self.app.push_screen(RunScreen(sel))

    @on(Button.Pressed, "#dry-btn")
    def action_dry_run(self) -> None:
        sel = self._selection()
        if sel:
            self._apply_options()
            self.app.push_screen(DryRunScreen(sel), self._after_dry_run)

    def _after_dry_run(self, run: Optional[bool]) -> None:
        if run:
            self.action_run()

    def _focused_list(self) -> Optional[SelectionList]:
        f = self.focused
        return f if isinstance(f, SelectionList) else None

    def action_select_all(self) -> None:
        sl = self._focused_list()
        if sl:
            sl.select_all()

    def action_select_none(self) -> None:
        sl = self._focused_list()
        if sl:
            sl.deselect_all()

    def action_focus_filter(self) -> None:
        self.query_one("#vs-filter", Input).focus()


class DryRunScreen(ModalScreen):
    BINDINGS = [Binding("escape", "close", "Close")]

    def __init__(self, sel: Dict[str, Any]) -> None:
        super().__init__()
        self.sel = sel

    def compose(self) -> ComposeResult:
        app = self.app
        rows, names = app.core.dry_run_plan(app.client, app.args, self.sel, app.data["ctx"])
        t = Text()
        for k, v in rows:
            t.append(f"{k:<18}", style="bold")
            t.append(f"{v}\n")
        t.append("\nFiles\n", style="bold")
        t.append("  " + "\n  ".join(names), style="#9ec3d8")
        with VerticalScroll(id="dialog", classes="panel") as box:
            box.border_title = "Dry run: nothing has been queried for analysis and no files were written"
            yield Static(t)
            with Horizontal(id="dialog-buttons"):
                yield Button("Run now", variant="primary", id="go")
                yield Button("Back", id="back")

    @on(Button.Pressed, "#go")
    def _go(self) -> None:
        self.dismiss(True)

    @on(Button.Pressed, "#back")
    def action_close(self) -> None:
        self.dismiss(False)


# ------------------------------------------------------------------ run


class RunScreen(Screen):
    BINDINGS = [Binding("ctrl+c", "cancel", "Cancel run", priority=True),
                Binding("escape", "cancel", "Cancel run")]

    def __init__(self, sel: Dict[str, Any]) -> None:
        super().__init__()
        self.sel = sel
        self.progress = TuiProgress()
        self.loghandler = QueueLogHandler()
        self.results: List[Dict[str, Any]] = []
        self.done = False
        self.t0 = time.monotonic()

    def compose(self) -> ComposeResult:
        core = self.app.core
        n = len(self.sel["sel_vs"])
        yield Static(core.selection_label(self.sel) + (f"  |  {n} virtual service(s)" if n else "")
                     + (f"  |  {core.DURATIONS[self.sel['dkey']][0]}" if self.sel["rtype"] else "")
                     + ("" if self.sel["platform"] and self.sel["rtype"] else  # no room for it next to several reports
                        f"  |  {core.resolve_workers(self.app.args.workers, max(1, n))} worker(s)"), id="brand")
        with Vertical(id="run-body"):
            for key, label in (("analyze", "Analyzing services"), ("evaluate", "Evaluating checks"),
                               ("write", "Writing reports")):
                with Horizontal(classes="stage"):
                    yield Label(label, id=f"lbl-{key}")
                    yield ProgressBar(id=f"pb-{key}", show_eta=False)
            with Vertical(id="workers", classes="panel") as p:
                p.border_title = "Activity"
                yield Static("Starting...", id="worker-lines")
            yield RichLog(id="log", wrap=True, markup=False, max_lines=2000)
            yield Static("", id="result", classes="panel")
        with Horizontal(id="run-buttons"):
            yield Button("Cancel", variant="error", id="cancel-btn")
            yield Button("Open HTML report", variant="primary", id="open-btn", disabled=True)
            yield Button("Open folder", id="folder-btn", disabled=True)
            yield Button("New report", id="new-btn", disabled=True)
            yield Button("Quit", id="quit-btn", disabled=True)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#workers").border_title = "Activity"
        self.set_interval(0.2, self._refresh)
        self._run()

    @work(thread=True, exclusive=True)
    def _run(self) -> None:
        app = self.app
        args = app.args
        args._quiet_console = True
        args._extra_log_handlers = [self.loghandler]
        try:
            self.results = app.core.run_reports(app.client, args, self.sel, app.data["ctx"], self.progress)
            self.error = None
        except app.core.RunCancelled:
            self.error = "Run cancelled. The report in progress was not written."
        except Exception as e:  # report any failure in the UI rather than crashing the terminal
            LOG.debug("Run failed", exc_info=True)
            self.error = f"Run failed: {e}"
        finally:
            for h in [h for h in LOG.handlers if isinstance(h, logging.FileHandler)]:
                h.close()
                LOG.removeHandler(h)
            if self.loghandler in LOG.handlers:
                LOG.removeHandler(self.loghandler)
            self.done = True

    def _refresh(self) -> None:
        stages, workers = self.progress.snapshot()
        for key in ("analyze", "evaluate", "write"):
            st = stages.get(key)
            if not st:
                continue
            pb = self.query_one(f"#pb-{key}", ProgressBar)
            pb.update(total=st["total"] or 1, progress=st["done"])
            lbl = st["label"] if st["end"] is None else f"{st['label']} ({_fmt_secs(st['end'] - st['t0'])})"
            self.query_one(f"#lbl-{key}", Label).update(lbl[:21])
        lines = Text()
        if workers:
            for name, txt in sorted(workers.items()):
                lines.append(f"{name.replace('avi_', 'worker ')}: ", style="#9ec3d8")
                lines.append(f"{txt}\n")
        elif not self.done:
            lines.append("Waiting for the controller...\n", style="#9ec3d8")
        lines.append(f"Elapsed {_fmt_secs(time.monotonic() - self.t0)}", style="dim")
        self.query_one("#worker-lines", Static).update(lines)
        log = self.query_one("#log", RichLog)
        while self.loghandler.q:
            lvl, msg = self.loghandler.q.popleft()
            style = "#f0543a" if lvl >= logging.ERROR else "#ffb92e" if lvl >= logging.WARNING else None
            log.write(Text(msg, style=style) if style else Text(msg))
        if self.done and not getattr(self, "_shown", False):
            self._shown = True
            self._show_result()

    def check_action(self, action: str, parameters) -> Optional[bool]:
        if action == "cancel" and self.done:
            return False  # hide the cancel key once the run has finished
        return True

    def _show_result(self) -> None:
        self.refresh_bindings()
        self.app.last_results = self.results or self.app.last_results
        box = self.query_one("#result", Static)
        box.display = True
        self.query_one("#workers").display = False
        self.query_one("#cancel-btn", Button).display = False
        for b in ("#new-btn", "#quit-btn"):
            self.query_one(b, Button).disabled = False
        if not self.results:
            box.border_title = "Not completed"
            box.update(Text(self.error or "Run did not complete.", style="bold #f0543a"))
            self.query_one("#new-btn", Button).focus()
            return
        t = Text()
        self.html = []
        for res in self.results:
            self._describe(res, t)
            self.html += [os.path.join(res["outdir"], w) for w in res["written"]
                          if w.endswith(".html") and "executive" not in w]
        box.border_title = "Assessment complete"
        box.update(t)
        self.query_one("#open-btn", Button).disabled = not self.html
        self.query_one("#open-btn", Button).label = "Open HTML reports" if len(self.html) > 1 else "Open HTML report"
        self.query_one("#folder-btn", Button).disabled = False
        self.query_one("#open-btn" if self.html else "#folder-btn", Button).focus()

    def _describe(self, res: Dict[str, Any], t: Text) -> None:
        """Score, folder and files of one report."""
        report, brief = res["report"], len(self.results) > 1
        es, m = report["executive_summary"], report["meta"]
        if brief:
            guide = dict(self.app.core.BASELINE_MENU).get(m.get("baseline"))
            t.append(m["report_type_label"] + (f": {guide}" if guide else "") + "\n", style="bold underline")
        t.append("Platform score    " if res.get("platform") else "Security posture  ", style="bold")
        if es["overall_score"] is None:
            t.append(" no clear results\n")
        else:
            t.append(f" {es['overall_score']}/100 {es['overall_level']} ", style=f"bold #0b2a40 on "
                     f"{LEVEL_COLOR.get(es['overall_level'], '#9ec3d8')}")
            sev = es["severity_counts"]
            t.append(f"   Critical {sev['Critical']}  High {sev['High']}  Medium {sev['Medium']}  Low {sev['Low']}\n")
        if es.get("pqc_score") is not None:
            t.append("PQC readiness     ", style="bold")
            t.append(f" {es['pqc_score']}/100 {es['pqc_level']} ", style=f"bold #0b2a40 on "
                     f"{LEVEL_COLOR.get(es['pqc_level'], '#9ec3d8')}")
            t.append(f"   {es['pqc']['pqc_kex']}/{es['pqc']['tls_vs']} TLS services with ML-KEM\n")
        if not brief:
            t.append(f"\nCompleted in {res['elapsed']:.1f}s. Output folder:\n", style="dim")
        t.append(f"{os.path.abspath(res['outdir'])}\n", style="#9ec3d8")
        if brief:
            t.append(f"  {len(res['written'])} files, with its own executive summary\n"
                     if any("executive" in w for w in res["written"]) else f"  {len(res['written'])} files\n")
        else:
            for w in res["written"]:
                t.append(f"  {w}\n")
        gaps = report.get("data_gaps") or []
        if gaps:
            t.append(f"{len(gaps)} data gap(s): see the last appendix of the report and run.log\n", style="#ffb92e")
        if brief:
            t.append("\n")

    def action_cancel(self) -> None:
        if self.done:
            return
        self.progress.cancelled = True
        self.query_one("#cancel-btn", Button).disabled = True
        self.query_one("#log", RichLog).write(Text("Cancelling: finishing the requests in flight...",
                                                   style="#ffb92e"))

    @on(Button.Pressed, "#cancel-btn")
    def _cancel_btn(self) -> None:
        self.action_cancel()

    @on(Button.Pressed, "#open-btn")
    def _open(self) -> None:
        for path in self.html:
            webbrowser.open(Path(path).resolve().as_uri())

    @on(Button.Pressed, "#folder-btn")
    def _folder(self) -> None:
        if self.results:
            out = Path(self.results[0]["outdir"]).resolve()
            webbrowser.open((out if len(self.results) == 1 else out.parent).as_uri())

    @on(Button.Pressed, "#new-btn")
    def _new(self) -> None:
        self.app.pop_screen()

    @on(Button.Pressed, "#quit-btn")
    def _quit(self) -> None:
        self.app.exit(0 if self.results else 1)


# ------------------------------------------------------------------ app


class AssessmentApp(App):
    TITLE = "VMware Avi Security Assessment"
    CSS = CSS
    ENABLE_COMMAND_PALETTE = False

    def __init__(self, args, core) -> None:
        super().__init__()
        self.args, self.core = args, core
        self.client = None
        self.last_results: List[Dict[str, Any]] = []
        self.data: Dict[str, Any] = {}
        self.pre_tenants: set = set()
        self.pre_clouds: set = set()
        self.pre_vs: set = set()
        self.pre_vs_given = False
        self.report_menu = list(core.REPORT_MENU)
        self.pre_rtype = args.report_type or "full"
        platform, rtype = core.split_report_type(self.pre_rtype)
        if self.pre_rtype not in dict(self.report_menu):  # a combination from the command line, such as platform,web
            self.pre_rtype = rtype if not platform else "platform" if not rtype else "all" if rtype == "full" else \
                f"platform,{rtype}"
            if self.pre_rtype not in dict(self.report_menu):
                self.report_menu.append((self.pre_rtype, f"Platform Security, {core.REPORT_TYPES[rtype]}"))
        self.pre_baseline = args.platform_baseline or ("stig" if args.profile == "dod" else "hardening")
        self.pre_duration = args.duration or "7d"
        self.pre_profile = args.profile or "custom"
        self.pre_frameworks = core.profile_frameworks(args.profile, args.framework)

    def on_mount(self) -> None:
        self.register_theme(THEME)
        self.theme = THEME.name
        a = self.args
        if a.demo or (a.controller and a.username and (a.password or a.token)):
            self.push_screen(LoadingScreen("Connecting to the controller..."))
            self.start_connect(None)
        else:
            self.push_screen(ConnectScreen())

    def start_connect(self, screen: Optional[ConnectScreen]) -> None:
        self._connect_worker(screen)

    @work(thread=True, exclusive=True, group="connect")
    def _connect_worker(self, screen: Optional[ConnectScreen]) -> None:
        core, a = self.core, self.args
        try:
            if self.client:
                self.client.logout()
            client = core.connect(a)
            ctx = core.controller_context(client)
            tenants = sorted(client.paginate("/api/tenant", tenant="admin"), key=lambda t: t.get("name", ""))
            if not tenants:
                raise core.AviError("No tenants visible to this account")
            clouds = sorted({c["uuid"]: c for c in client.paginate("/api/cloud", tenant="*")}.values(),
                            key=lambda c: c.get("name", ""))
            vs = {v["uuid"]: v for v in client.paginate("/api/virtualservice", tenant="*")}
        except Exception as e:
            msg = str(e) or e.__class__.__name__
            if "CERTIFICATE_VERIFY_FAILED" in msg or "certificate verify failed" in msg:
                msg = ("The controller certificate could not be verified. Provide the issuing CA in the CA bundle "
                       "field (lab only: skip verification).")
            self.call_from_thread(self._connect_failed, screen, msg)
            return
        tenant_by_uuid = {t["uuid"]: t["name"] for t in tenants}

        def vs_tenant(v):
            return core.name_from_ref(v.get("tenant_ref")) or tenant_by_uuid.get(core.uuid_from_ref(v.get("tenant_ref")), "?")

        cloud_by_uuid = {c["uuid"]: c["name"] for c in clouds}
        vs_list = sorted(vs.values(), key=lambda v: (vs_tenant(v), v.get("name", "")))
        self.client = client
        self.data = {"controller": getattr(client, "base", a.controller or "demo"), "ctx": ctx, "tenants": tenants,
                     "clouds": clouds, "vs": vs_list, "cloud_by_uuid": cloud_by_uuid, "vs_tenant": vs_tenant}

        def pre(items, names, what, key):
            got = core.filter_by_names(items, names, what)
            return {i[key] for i in (got if got is not None else items)}

        self.pre_tenants = pre(tenants, a.tenant, "Tenant", "name")
        self.pre_clouds = pre(clouds, a.cloud, "Cloud", "uuid")
        self.pre_vs_given = bool(a.vs)
        self.pre_vs = pre(vs_list, a.vs, "Virtual service", "uuid")
        self.call_from_thread(self._show_scope)

    def _connect_failed(self, screen: Optional[ConnectScreen], msg: str) -> None:
        if screen is None:
            self.pop_screen()
            screen = ConnectScreen()
            self.push_screen(screen)
            self.call_after_refresh(screen.connect_failed, msg)
        else:
            screen.connect_failed(msg)

    def _show_scope(self) -> None:
        self.switch_screen(ScopeScreen())

    def on_unmount(self) -> None:
        if self.client:
            try:
                self.client.logout()
            except Exception:
                pass


def run_tui(args, core=None) -> int:
    """Entry point used by avi_security_report.py --tui. Returns the process exit code."""
    if core is None:
        import avi_security_report as core  # type: ignore[no-redef]
    if not args.demo:
        args.non_interactive = True  # never fall back to input() prompts underneath the full-screen UI
    # keep log lines off the terminal while the full-screen UI owns it; run.log still records everything
    console = [h for h in LOG.handlers if not isinstance(h, logging.FileHandler)]
    levels = [h.level for h in console]
    for h in console:
        h.setLevel(logging.CRITICAL + 1)
    app = AssessmentApp(args, core)
    try:
        code = app.run()
    finally:
        for h, lv in zip(console, levels):
            h.setLevel(lv)
    for res in app.last_results:  # leave the outcome in the terminal scrollback
        core.print_summary(res)
    return 0 if code is None else int(code)
