#!/usr/bin/env python3
"""
Offline mock Avi controller for testing avi_security_report.py without a lab.

Serves the script's built-in demo dataset over HTTP using Avi-style behavior:
  * POST /login (password or token) sets csrftoken/sessionid cookies
  * /api/* requires the session cookie and returns 401 otherwise
  * collection GETs paginate with page/page_size and an absolute "next" URL
  * GET /api/<type>/<uuid>, /api/initial-data, /api/systemconfiguration
  * GET /api/analytics/logs?groupby=...&filter=..., /api/analytics/metrics/virtualservice/<uuid>
  * the native API discovery endpoint returns 404 (forces probe + fallback path)

Usage:
  python3 tests/avi_mock_controller.py --port 8899 --page-size 2
  python3 avi_security_report.py --controller http://127.0.0.1:8899 --username admin \
      --password demo --non-interactive
"""
import argparse
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, urlencode

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import avi_security_report as asr  # noqa: E402

MOCK = asr.MockAviClient()
PAGE_SIZE = 2
SESSION = "mock-session-123"


LATENCY = {"config": 0.0, "analytics": 0.0}


def scale_dataset(mock, n):
    """Clone every demo virtual service n times (unique VIP, pool, certificate and logs per clone) to
    benchmark large controllers. Shared profiles and policies stay shared, as in real deployments."""
    import copy
    objs = mock.data["objects"]
    base_vs = list(objs["virtualservice"])
    by_uuid = {o["uuid"]: o for t in ("vsvip", "pool", "sslkeyandcertificate") for o in objs[t]}
    for i in range(1, n):
        for vs in base_vs:
            c = copy.deepcopy(vs)
            c["uuid"], c["name"] = f"{vs['uuid']}-{i:04d}", f"{vs['name']}-{i:04d}"
            for key, typ in (("vsvip_ref", "vsvip"), ("pool_ref", "pool")):
                if vs.get(key):
                    orig = by_uuid.get(asr.uuid_from_ref(vs[key]))
                    if orig:
                        o = copy.deepcopy(orig)
                        o["uuid"], o["name"] = f"{orig['uuid']}-{i:04d}", f"{orig['name']}-{i:04d}"
                        objs[typ].append(o)
                        c[key] = asr._ref(typ, o["uuid"], o["name"])
            refs = []
            for r in vs.get("ssl_key_and_certificate_refs", []) or []:
                orig = by_uuid.get(asr.uuid_from_ref(r))
                o = copy.deepcopy(orig)
                o["uuid"], o["name"] = f"{orig['uuid']}-{i:04d}", f"{orig['name']}-{i:04d}"
                objs["sslkeyandcertificate"].append(o)
                refs.append(asr._ref("sslkeyandcertificate", o["uuid"], o["name"]))
            if refs:
                c["ssl_key_and_certificate_refs"] = refs
            objs["virtualservice"].append(c)
            for store in ("logs", "metrics", "api_native"):
                if vs["uuid"] in mock.data[store]:
                    mock.data[store][c["uuid"]] = mock.data[store][vs["uuid"]]
    mock._index = {o["uuid"]: o for t in objs.values() for o in t}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *a):
        if os.environ.get("MOCK_VERBOSE"):
            super().log_message(fmt, *a)

    def _send(self, code, obj, cookies=None):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for c in cookies or []:
            self.send_header("Set-Cookie", c)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(n) or b"{}")
        if self.path == "/login":
            if body.get("username") == "admin" and (body.get("password") or body.get("token")):
                return self._send(200, {"user": {"username": "admin"}},
                                  [f"sessionid={SESSION}; Path=/", "csrftoken=mock-csrf; Path=/"])
            return self._send(401, {"error": "Invalid credentials"})
        if self.path == "/logout":
            return self._send(200, {})
        return self._send(404, {"error": "not found"})

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/api/initial-data":
            return self._send(200, {"version": {"Version": MOCK.get_version()}})
        if f"sessionid={SESSION}" not in (self.headers.get("Cookie") or ""):
            return self._send(401, {"error": "Authentication required"})
        if self.headers.get("X-Avi-Version") is None:
            return self._send(400, {"error": "missing X-Avi-Version"})
        parts = [p for p in u.path.split("/") if p]
        time.sleep(LATENCY["analytics" if "/analytics/" in u.path else "config"])
        if u.path == "/api/systemconfiguration":
            return self._send(200, MOCK.get_system_config())
        if u.path == "/api/analytics/logs":
            if "groupby" not in q:
                return self._send(200, {"count": 0, "results": []})
            try:
                res = MOCK.logs_groupby(q["virtualservice"], self.headers.get("X-Avi-Tenant"), int(q["duration"]),
                                        q["groupby"], q.get("filter"))
            except asr.AviApiError as e:
                return self._send(400, {"error": str(e)})
            return self._send(200, {"count": len(res), "results": [{q["groupby"]: k, "count": v}
                                                                   for k, v in res.items()]})
        if len(parts) == 5 and parts[:4] == ["api", "analytics", "metrics", "virtualservice"]:
            v = MOCK.metric_sum(parts[4], None, q.get("metric_id"), 7 * 86400)
            if v is None:
                return self._send(200, {"series": []})
            return self._send(200, {"series": [{"header": {"name": q.get("metric_id")},
                                                "data": [{"timestamp": "t", "value": v}]}]})
        if len(parts) == 2 and parts[0] == "api":
            objs = MOCK.data["objects"].get(parts[1])
            if objs is None:
                return self._send(404, {"error": f"unknown object {parts[1]}"})
            page, size = int(q.get("page", 1)), int(q.get("page_size", PAGE_SIZE))
            size = min(size, PAGE_SIZE)  # force multi-page responses
            chunk = objs[(page - 1) * size: page * size]
            nxt = None
            if page * size < len(objs):
                nq = dict(q, page=page + 1, page_size=size)
                # absolute URL on a different host name, like a real controller behind a VIP
                nxt = f"https://controller-internal.local{u.path}?{urlencode(nq)}"
            return self._send(200, {"count": len(objs), "results": chunk, "next": nxt})
        if len(parts) == 3 and parts[0] == "api":
            o = MOCK._index.get(parts[2])
            return self._send(200, o) if o else self._send(404, {"error": "not found"})
        return self._send(404, {"error": "not found"})


def main():
    global PAGE_SIZE
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8899)
    ap.add_argument("--page-size", type=int, default=2)
    ap.add_argument("--scale", type=int, default=1, help="Clone the demo virtual services N times")
    ap.add_argument("--latency-ms", type=int, default=0, help="Delay per configuration request")
    ap.add_argument("--analytics-latency-ms", type=int, default=0, help="Delay per analytics request")
    a = ap.parse_args()
    PAGE_SIZE = a.page_size
    LATENCY.update(config=a.latency_ms / 1000, analytics=a.analytics_latency_ms / 1000)
    if a.scale > 1:
        scale_dataset(MOCK, a.scale)
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    print(f"Mock Avi controller on http://127.0.0.1:{a.port} (page size {PAGE_SIZE}, "
          f"{len(MOCK.data['objects']['virtualservice'])} virtual services)", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
