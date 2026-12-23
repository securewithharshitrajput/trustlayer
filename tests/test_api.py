"""API tests: every POST control, state fields, SSE, reset/clear, busy refusal, health."""
import http.client
import json
import os
import re
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer.director import Director  # noqa: E402
from trustlayer.fleet import FleetLab  # noqa: E402
from trustlayer.server import App, ThreadingHTTPServer, make_handler  # noqa: E402
from trustlayer.sim import World  # noqa: E402

POST_ENDPOINTS = [
    "/api/defenses", "/api/attack", "/api/gnss", "/api/score/begin", "/api/score/end",
    "/api/health", "/api/reset", "/api/clear-results", "/api/fleet/round",
    "/api/fleet/attack", "/api/fleet/defended", "/api/fleet/audit", "/api/fleet/reset",
]


class TestApi(unittest.TestCase):
    def setUp(self):
        self.world = World(seed=1, udp=False)
        self.director = Director(self.world, sniff_port=0)
        self.fleet = FleetLab()
        self.app = App(self.world, self.director, self.fleet)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.app))
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.director.sniffer.stop()
        self.director.sniffer.sock.close()

    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = {"Content-Type": "application/json"} if body is not None else {}
        h.update(headers or {})
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, r.headers, data

    def post(self, path, body=None):
        status, _, data = self.req("POST", path, json.dumps({} if body is None else body))
        return status, json.loads(data)

    def test_state_fields(self):
        status, headers, data = self.req("GET", "/api/state")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "application/json")
        s = json.loads(data)
        expected = {
            "t", "defenses", "label", "vehicles", "ring", "metrics", "blocks", "events",
            "matrix", "attacks", "layers", "window", "frame", "busy", "captured", "fleet",
        }
        self.assertTrue(expected <= set(s), set(s))
        self.assertEqual(len(s["vehicles"]), 6)
        self.assertEqual(len(s["attacks"]), 8)
        self.assertEqual(set(s["layers"]), {"sig", "fresh", "guard", "mbd", "flood", "time"})
        self.assertFalse(s["busy"])
        self.assertFalse(s["captured"])
        self.assertIsNone(s["window"])
        self.assertEqual(len(s["frame"]), 3)
        self.assertEqual({"hex", "fields", "len"}, set(s["frame"]))
        self.assertEqual(set(s["metrics"]), {
            "phantom", "near_miss", "genuine_warnings", "missed", "revocations", "innocent",
            "blocked", "worst_latency_ms", "load", "tick_ms", "errors", "air_dropped", "backlog",
        })
        self.assertEqual(set(s["vehicles"][0]), {
            "name", "s", "kmh", "a", "braking", "v2v", "phantom", "revoked", "compromised",
            "injected", "spoofed", "guard", "spoof_detected", "near_miss", "load", "backlog",
            "ghost_s", "distrusted",
        })
        self.assertEqual(set(s["fleet"]), {
            "defended", "vehicles", "history", "store", "quarantine", "quarantine_total",
            "rejected", "rejected_total", "events", "classes",
        })
        self.assertEqual(len(s["fleet"]["vehicles"]), 6)

    def test_events_first_sse_event(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            c.request("GET", "/events")
            r = c.getresponse()
            self.assertEqual(r.status, 200)
            self.assertIn("text/event-stream", r.getheader("Content-Type"))
            line = r.readline()
            while line in (b"\n", b"\r\n"):
                line = r.readline()
            self.assertTrue(line.startswith(b"data: "), line)
            snap = json.loads(line[len(b"data: "):])
            self.assertEqual(len(snap["vehicles"]), 6)
            self.assertIn("busy", snap)
            self.assertIn("fleet", snap)
        finally:
            c.close()

    def test_defenses_valid_and_bad(self):
        status, body = self.post("/api/defenses", {"preset": "trustlayer"})
        self.assertEqual((status, body["ok"], body["message"]), (200, True, "TrustLayer"))
        status, body = self.post("/api/defenses", {"preset": "none"})
        self.assertEqual((status, body["message"]), (200, "No security"))
        status, body = self.post("/api/defenses", {"layer": "sig", "on": True})
        self.assertEqual((status, body["message"]), (200, "Signatures only"))
        status, body = self.post("/api/defenses", {"preset": []})
        self.assertEqual((status, body["ok"]), (400, False))
        self.assertIn("bad request", body["message"])

    def test_attack_valid_bad_and_unknown(self):
        status, body = self.post("/api/attack", {"name": "real-brake", "car": 2})
        self.assertEqual((status, body["ok"]), (200, True))
        self.assertEqual(body["message"], "Car 2 brakes hard for real")
        self.assertGreater(self.world.vehicle(2).real_brake_until, time.time())

        status, body = self.post("/api/attack", {"name": "made-up"})
        self.assertEqual((status, body["ok"]), (400, False))
        self.assertIn("unknown attack made-up", body["message"])

        status, body = self.post("/api/attack", {})
        self.assertEqual((status, body["ok"]), (400, False))
        self.assertIn("unknown attack", body["message"])

        status, body = self.post("/api/attack", {"name": "real-brake", "car": "x"})
        self.assertEqual((status, body["ok"]), (400, False))
        self.assertIn("bad request", body["message"])

        status, body = self.post("/api/attack", {"name": "replay"})
        self.assertEqual((status, body["ok"]), (400, False))
        self.assertIn("Nothing recorded yet", body["message"])

    def test_attack_refused_while_busy(self):
        status, body = self.post("/api/attack", {"name": "can-inject", "car": 2})
        self.assertEqual((status, body["ok"]), (200, True))
        self.assertIn("Started:", body["message"])
        self.assertEqual(self.director.busy, "can-inject")
        status, body = self.post("/api/attack", {"name": "can-inject", "car": 3})
        self.assertEqual((status, body["ok"]), (400, False))
        self.assertIn("Wait:", body["message"])
        self.assertIn("still running", body["message"])
        _, _, data = self.req("GET", "/api/state")
        self.assertTrue(json.loads(data)["busy"])

    def test_gnss_valid_and_bad(self):
        status, body = self.post("/api/gnss", {"car": 5, "offset": -30, "duration": 2})
        self.assertEqual((status, body["ok"], body["message"]), (200, True, "GNSS spoof applied"))
        self.assertEqual(self.world.vehicle(5).module.gnss_offset, -30)

        status, body = self.post("/api/gnss", {"car": "x"})
        self.assertEqual((status, body["ok"]), (400, False))
        self.assertIn("bad request", body["message"])
        status, body = self.post("/api/gnss", {"offset": "nan"})
        self.assertEqual((status, body["ok"]), (400, False))
        self.assertIn("finite", body["message"])
        status, _, data = self.req("POST", "/api/gnss", '{"duration": Infinity}')
        self.assertEqual(status, 400)
        self.assertIn("finite", json.loads(data)["message"])

    def test_score_valid_and_bad(self):
        status, body = self.post("/api/score/begin", {"name": "forge"})
        self.assertEqual((status, body["ok"], body["message"]), (200, True, "scoring forge"))
        self.assertEqual(self.world.window["name"], "forge")
        status, body = self.post("/api/score/end", {"seconds": 2})
        self.assertEqual((status, body["ok"], body["message"]), (200, True, "ok"))
        self.assertIsNotNone(self.world.window["end"])

        status, body = self.post("/api/score/end", {"seconds": "nan"})
        self.assertEqual((status, body["ok"]), (400, False))
        self.assertIn("finite", body["message"])
        status, body = self.post("/api/score/end", {"seconds": "x"})
        self.assertEqual((status, body["ok"]), (400, False))

    def test_health_response(self):
        self.world.blocks["bad-signature"] = 2
        self.world.tick_ms["last"] = 1.5
        status, body = self.post("/api/health", {})
        self.assertEqual((status, body["ok"]), (200, True))
        msg = body["message"]
        self.assertEqual(set(msg), {"errors", "tick_ms", "rejected", "air_dropped"})
        snap = self.world.snapshot()["metrics"]
        self.assertEqual(msg["errors"], snap["errors"])
        self.assertEqual(msg["tick_ms"], snap["tick_ms"])
        self.assertEqual(msg["rejected"], sum(self.world.blocks.values()))
        self.assertEqual(msg["air_dropped"], snap["air_dropped"])

    def test_reset_clears_recording_and_rebuilds_world(self):
        old_vehicles = list(self.world.vehicles)
        sn = self.director.sniffer
        with sn.lock:
            sn.captured = b"recorded-frame"
            sn.captured_at = 123.0
            sn.latest[b"digest"] = (1.0, object())
        status, body = self.post("/api/reset", {})
        self.assertEqual((status, body["ok"], body["message"]), (200, True, "World reset"))
        self.assertIsNone(sn.captured)
        self.assertEqual(sn.captured_at, 0.0)
        self.assertEqual(sn.latest, {})
        self.assertIsNot(self.world.vehicles[0], old_vehicles[0])

    def test_clear_results(self):
        self.world.matrix["forge"] = {"No security": {"verdict": "harm", "summary": "x"}}
        status, body = self.post("/api/clear-results", {})
        self.assertEqual((status, body["ok"], body["message"]), (200, True, "Results cleared"))
        self.assertEqual(self.world.matrix, {})

    def test_fleet_round(self):
        status, body = self.post("/api/fleet/round", {})
        self.assertEqual((status, body["ok"]), (200, True))
        m = re.match(r"^(\d+) accepted, (\d+) quarantined, (\d+) rejected$", body["message"])
        self.assertIsNotNone(m, body["message"])
        self.assertEqual(int(m.group(1)), len(self.fleet.store))
        self.assertLessEqual(len(self.fleet.store), 240)

    def test_fleet_attack_valid_and_bad(self):
        status, body = self.post("/api/fleet/attack", {"name": "poison"})
        self.assertEqual((status, body["ok"]), (200, True))
        self.assertEqual(body["message"], "poison attack ran in a learning round")
        self.assertEqual(self.fleet.history[-1]["note"], "poison")

        status, body = self.post("/api/fleet/attack", {"name": "bogus"})
        self.assertEqual((status, body["ok"]), (400, False))
        self.assertIn("unknown fleet attack bogus", body["message"])
        status, body = self.post("/api/fleet/attack", {})
        self.assertEqual((status, body["ok"]), (400, False))
        self.assertIn("unknown fleet attack", body["message"])

    def test_fleet_defended(self):
        status, body = self.post("/api/fleet/defended", {"on": False})
        self.assertEqual((status, body["ok"], body["message"]), (200, True, "ok"))
        self.assertFalse(self.fleet.defended)
        status, body = self.post("/api/fleet/defended", {"on": True})
        self.assertEqual((status, body["ok"]), (200, True))
        self.assertTrue(self.fleet.defended)

    def test_fleet_audit_and_reset(self):
        status, body = self.post("/api/fleet/audit", {})
        self.assertEqual((status, body["ok"], body["message"]), (200, True, "clean"))
        self.post("/api/fleet/round", {})
        self.assertGreater(len(self.fleet.store), 0)
        status, body = self.post("/api/fleet/reset", {})
        self.assertEqual((status, body["ok"], body["message"]), (200, True, "Fleet reset"))
        self.assertEqual(self.fleet.store, [])
        self.assertEqual(len(self.fleet.history), 1)

    def test_every_post_endpoint_rejects_bad_json(self):
        for path in POST_ENDPOINTS:
            status, _, data = self.req("POST", path, "{nope")
            self.assertEqual(status, 400, path)
            self.assertFalse(json.loads(data)["ok"], path)
            status, _, data = self.req("POST", path, "[1]")
            self.assertEqual(status, 400, path)
            self.assertEqual(json.loads(data)["message"], "body must be a JSON object", path)

    def test_unknown_endpoint(self):
        status, body = self.post("/api/nope", {})
        self.assertEqual((status, body["ok"], body["message"]), (400, False, "unknown endpoint"))


if __name__ == "__main__":
    unittest.main()
