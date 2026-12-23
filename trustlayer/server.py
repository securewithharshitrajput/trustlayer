"""A tiny HTTP server (standard library only) for the dashboard.

GET  /               dashboard
GET  /events         live state as Server-Sent Events (10 per second)
GET  /api/state      one snapshot as JSON
POST /api/...        controls (see do_POST)
"""
from __future__ import annotations

import json
import math
import mimetypes
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .director import Director
from .fleet import FleetLab
from .sim import AIR_PORT, LAYERS, PRESETS, World

STATIC = Path(__file__).resolve().parent.parent / "dashboard"

# The demo is a security project, so its own control panel is locked down too:
# loopback only, Host check (stops DNS rebinding), JSON-only POSTs from our own
# origin (stops cross-site requests from any other page), size limits, strict CSP.
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
MAX_BODY = 16 * 1024
MAX_SSE = 32
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                               "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
                               "base-uri 'none'; form-action 'none'",
}


def num(body: dict, key: str, default: float, lo: float, hi: float) -> float:
    """Read a number from a request, refusing NaN/inf and clamping it to a sane range."""
    x = float(body.get(key, default) if body.get(key) is not None else default)
    if not math.isfinite(x):
        raise ValueError(f"{key} must be a finite number")
    return min(hi, max(lo, x))


def car_of(body: dict) -> int | None:
    return None if body.get("car") is None else int(num(body, "car", 1, 1, 6))


class App:
    def __init__(self, world: World, director: Director, fleet: FleetLab):
        self.world, self.director, self.fleet = world, director, fleet
        self._sse_sem = threading.BoundedSemaphore(MAX_SSE)

    def state(self) -> dict:
        s = self.world.snapshot()
        s["busy"] = self.director.busy
        s["captured"] = self.director.sniffer.captured is not None
        s["fleet"] = self.fleet.snapshot()
        return s

    def post(self, path: str, body: dict) -> tuple[bool, str]:
        w, f = self.world, self.fleet
        if path == "/api/defenses":
            preset, layer = body.get("preset"), body.get("layer")
            if preset is not None and (not isinstance(preset, str) or preset not in PRESETS):
                raise ValueError(f"unknown preset {preset}")
            if layer is not None and (not isinstance(layer, str) or layer not in LAYERS):
                raise ValueError(f"unknown layer {layer}")
            on = body.get("on")
            w.set_defenses(preset=preset, layer=layer,
                           on=None if on is None else bool(on))
            return True, w.defenses_label()
        if path == "/api/attack":
            return self.director.launch(str(body.get("name", "")), car_of(body))
        if path == "/api/gnss":
            w.spoof_gnss(car_of(body) or 5, num(body, "offset", -30, -3600, 3600), num(body, "duration", 12, 0.5, 60))
            return True, "GNSS spoof applied"
        if path == "/api/score/begin":     # scoreboard hooks for attacker.py; they give the attacker nothing
            name = str(body.get("name", ""))[:40]
            w.begin_attack(name, None)
            return True, "scoring " + name
        if path == "/api/score/end":
            w.end_attack_in(num(body, "seconds", 3.0, 0.0, 30.0))
            return True, "ok"
        if path == "/api/health":            # read-only; POST so it shares the same checks as controls
            with w.lock:
                m = w.snapshot()["metrics"]
                rejected = sum(w.blocks.values())
            return True, {"errors": m["errors"], "tick_ms": m["tick_ms"], "rejected": rejected,
                          "air_dropped": m["air_dropped"]}
        if path == "/api/reset":
            self.director.reset_world()
            return True, "World reset"
        if path == "/api/clear-results":
            with w.lock:
                w.matrix.clear()
            return True, "Results cleared"
        if path == "/api/fleet/round":
            r = f.run_round()
            return True, f"{r['accepted']} accepted, {r['quarantined']} quarantined, {r['rejected']} rejected"
        if path == "/api/fleet/attack":
            name = body.get("name", "")
            if name not in ("poison", "delete", "inject", "tamper-store", "tamper-model", "rollback"):
                return False, f"unknown fleet attack {name}"
            return True, f.attack(name)
        if path == "/api/fleet/defended":
            f.set_defended(bool(body.get("on")))
            return True, "ok"
        if path == "/api/fleet/audit":
            return True, f.audit()
        if path == "/api/fleet/reset":
            f.reset()
            return True, "Fleet reset"
        return False, "unknown endpoint"


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 2

        def log_message(self, *args):  # keep the terminal clean for the demo
            pass

        def _headers(self, code: int, ctype: str, length: int | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            if length is not None:
                self.send_header("Content-Length", str(length))
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            # One request per connection. A refused request's body is never read, and on a
            # kept-alive connection it would be parsed as a second, smuggled request.
            self.send_header("Connection", "close")
            self.end_headers()

        def _json(self, code: int, obj) -> None:
            data = json.dumps(obj).encode()
            self._headers(code, "application/json", len(data))
            self.wfile.write(data)

        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            host = host[1:].split("]")[0] if host.startswith("[") else host.split(":")[0]
            return host in ALLOWED_HOSTS

        def _origin_ok(self) -> bool:
            origin = self.headers.get("Origin")
            if origin is None:              # not a browser (curl, attacker.py): Host check is enough
                return True
            try:
                u = urlsplit(origin)
                return u.hostname in ALLOWED_HOSTS and u.port == self.server.server_address[1]
            except ValueError:
                return False

        def _sfs_ok(self) -> bool:
            sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
            return not sfs or sfs in ("same-origin", "none")

        def do_GET(self):
            if not self._host_ok():
                return self._json(403, {"error": "bad Host header"})
            path = self.path.split("?")[0]
            if path == "/events":
                if not self._origin_ok() or not self._sfs_ok():
                    return self._json(403, {"error": "request not from this dashboard"})
                if not app._sse_sem.acquire(blocking=False):
                    return self._json(503, {"error": "too many event streams"})
                try:
                    self._headers(200, "text/event-stream")
                    while True:
                        self.wfile.write(b"data: " + json.dumps(app.state()).encode() + b"\n\n")
                        self.wfile.flush()
                        time.sleep(0.1)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return
                finally:
                    app._sse_sem.release()
            if path == "/api/state":
                return self._json(200, app.state())
            name = "index.html" if path in ("/", "") else path.lstrip("/")
            file = (STATIC / name).resolve()
            if STATIC not in file.parents or not file.is_file():
                return self._json(404, {"error": "not found"})
            data = file.read_bytes()
            self._headers(200, mimetypes.guess_type(file.name)[0] or "application/octet-stream", len(data))
            self.wfile.write(data)

        def do_POST(self):
            if not self._host_ok() or not self._origin_ok() or not self._sfs_ok():
                return self._json(403, {"ok": False, "message": "request not from this dashboard"})
            if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
                return self._json(415, {"ok": False, "message": "send JSON (Content-Type: application/json)"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if not 0 <= length <= MAX_BODY:
                return self._json(413, {"ok": False, "message": "body too large"})
            try:
                raw = self.rfile.read(length)
            except TimeoutError:
                self.close_connection = True
                return self._json(408, {"ok": False, "message": "request body timed out"})
            try:
                body = json.loads(raw or b"{}")
            except ValueError:                 # bad JSON or bad UTF-8
                return self._json(400, {"ok": False, "message": "body is not valid JSON"})
            if not isinstance(body, dict):
                return self._json(400, {"ok": False, "message": "body must be a JSON object"})
            try:
                ok, msg = app.post(self.path.split("?")[0], body)
            except (ValueError, TypeError, KeyError) as e:   # bad input: tell the dashboard, keep running
                ok, msg = False, f"bad request: {e}"
            except Exception as e:  # a bug: show it in the dashboard instead of crashing
                ok, msg = False, f"error: {e}"
            self._json(200 if ok else 400, {"ok": ok, "message": msg})

    return Handler


def serve(port: int = 8765, seed: int | None = None) -> None:
    what = f"the radio channel udp://127.0.0.1:{AIR_PORT}"
    try:
        world = World(seed=seed)
        what = "the attacker's listening port udp://127.0.0.1:47002"
        director = Director(world)
        what = f"the dashboard port http://127.0.0.1:{port}"
        httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(App(world, director, FleetLab())))
    except OSError as e:
        print(f"Could not open {what}: {e.strerror or e}.\n"
              f"TrustLayer is probably already running in another terminal. Open that one in your browser,\n"
              f"or stop it there with Ctrl+C and start again.", file=sys.stderr)
        sys.exit(1)
    httpd.daemon_threads = True
    world.start()
    print(f"TrustLayer is running:  http://127.0.0.1:{port}", flush=True)
    print("Radio channel (air):    udp://127.0.0.1:47000   sniffer copy: udp://127.0.0.1:47001")
    print("Attack from a second terminal with:  python attacker.py --help", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        world.stop()
