"""Harder tests: abuse of the reporting system, floods, fuzzing, a long soak run,
the attack matrix across several random seeds, and the dashboard server's own
security. Run with:  python -m unittest -v
"""
import http.client
import json
import os
import random
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer.attacks import junk_frame  # noqa: E402
from trustlayer.director import Director  # noqa: E402
from trustlayer.fleet import FleetLab  # noqa: E402
from trustlayer.mbd import report_body  # noqa: E402
from trustlayer.server import App, ThreadingHTTPServer, make_handler  # noqa: E402
from trustlayer.sim import World  # noqa: E402
from tools.fuzz import run as fuzz_run  # noqa: E402


def world(preset: str, seed: int = 11, extra: str | None = None):
    w = World(seed=seed, udp=False)
    w.set_defenses(preset)
    if extra:
        w.set_defenses(layer=extra, on=True)
    clock = [time.time()]
    w.clock = lambda: clock[0]
    drive(w, clock, 3)
    return w, clock


def drive(w: World, clock: list, seconds: float, each_tick=None) -> None:
    for _ in range(int(round(seconds / 0.1))):
        clock[0] += 0.1
        if each_tick:
            each_tick()
        w.step(clock[0])


def verdict(w: World, attack: str) -> dict:
    return w.matrix[attack][w.defenses_label()]


class TestReportAbuse(unittest.TestCase):
    """Misbehaviour reports must not become a way to blacklist honest cars."""

    def test_blind_authority_can_be_tricked_into_revoking_an_honest_car(self):
        for preset in ("none", "baseline"):
            w, clock = world(preset)
            w.scenario("false-report", 2)
            drive(w, clock, 5)
            self.assertIn("Car 2", w.authority.revoked, preset)
            self.assertEqual(verdict(w, "false-report")["verdict"], "harm", preset)

    def test_evidence_check_rejects_false_reports_and_revokes_the_liars(self):
        w, clock = world("trustlayer")
        w.scenario("false-report", 2)
        drive(w, clock, 5)
        self.assertNotIn("Car 2", w.authority.revoked)
        self.assertEqual(set(w.authority.revoked), {"Car 5", "Car 6"})
        self.assertEqual(w.counters["innocent_revoked"], 0)
        self.assertEqual(verdict(w, "false-report")["verdict"], "blocked")

    def test_honest_reports_reproduce_at_the_authority(self):
        for attack, car in (("compromise-fake", 3), ("compromise-ghost", 4)):
            w, clock = world("trustlayer")
            w.scenario(attack, car)
            drive(w, clock, 5)
            self.assertIn(f"Car {car}", w.authority.revoked, attack)
            self.assertEqual(w.authority.rejected_reports, 0, f"{attack}: an honest report was refused")

    def _report(self, w, reporter, accused, check, evidence, sign_with=None):
        m = (sign_with or reporter).module
        sig = m.keys.sign(report_body(reporter.module.digest, accused.module.digest, check, evidence))
        return w.authority.report(w.clock(), reporter.module.digest, accused.module.digest, check, evidence, sig)

    def test_cherry_picked_or_forged_evidence_is_refused(self):
        w, clock = world("trustlayer")
        victim, liar = w.vehicles[1], w.vehicles[5]
        frames = []
        for _ in range(6):
            drive(w, clock, 0.1)
            frames.append(victim.module.recent[-1])
        gap = [frames[0], frames[4]]                       # real frames, but not back to back
        self._report(w, liar, victim, "speed-vs-accel", gap)
        self._report(w, liar, victim, "teleport", [frames[0], b"\x11" + frames[1][1:-1] + b"\x00"])  # altered
        self.assertEqual(w.authority.rejected_reports, 2)
        self.assertEqual(w.authority.false_reports["Car 6"], 0, "unclear evidence must not count as a lie")
        self.assertEqual(w.authority.revoked, {})

    def test_report_with_a_bad_signature_is_ignored(self):
        w, clock = world("trustlayer")
        victim, liar, other = w.vehicles[1], w.vehicles[5], w.vehicles[4]
        ev = list(victim.module.recent)[-2:]
        self._report(w, liar, victim, "teleport", ev, sign_with=other)   # signed by someone else
        self.assertEqual(w.authority.rejected_reports, 1)
        self.assertEqual(w.authority.false_reports["Car 6"], 0)

    def test_one_reporter_is_never_enough(self):
        w, clock = world("baseline")              # even the blind authority needs two reporters
        victim, liar = w.vehicles[1], w.vehicles[5]
        for _ in range(5):
            self._report(w, liar, victim, "teleport", list(victim.module.recent)[-2:])
        self.assertEqual(w.authority.revoked, {})


class TestFlood(unittest.TestCase):
    def _flood(self, preset):
        w, clock = world(preset)
        rnd = random.Random(3)
        w.begin_attack("flood", None)
        junk = lambda: [w.inject(junk_frame(rnd, w.vehicles[0].s, clock[0])) for _ in range(250)]  # noqa: E731
        drive(w, clock, 2, junk)
        w.scenario("real-brake", 1)
        drive(w, clock, 4, junk)
        w.end_attack_in(1.5)
        drive(w, clock, 2)
        return w, verdict(w, "flood")

    def test_flood_delays_the_real_warning_with_signatures_only(self):
        w, r = self._flood("baseline")
        self.assertEqual(r["verdict"], "harm")
        self.assertTrue("late" in r["summary"] or "lost" in r["summary"], r["summary"])

    def test_flood_protection_keeps_the_real_warning_on_time(self):
        w, r = self._flood("trustlayer")
        self.assertEqual(r["verdict"], "blocked", r["summary"])
        self.assertEqual(w.counters["phantom"], 0)
        self.assertLess(w.worst_latency, 0.11)
        self.assertGreater(w.counters["genuine_warnings"], 0)


class TestAcrossSeeds(unittest.TestCase):
    """The demo must give the same verdicts whatever the random seed: no lucky runs."""

    def test_physical_attacks_are_stable(self):
        expect = {
            ("can-inject", "baseline", None): "harm",
            ("can-inject", "baseline", "mbd"): "harm",          # innocent car revoked
            ("can-inject", "trustlayer", None): "blocked",
            ("compromise-fake", "baseline", None): "harm",
            ("compromise-fake", "trustlayer", None): "blocked",
            ("compromise-ghost", "baseline", None): "harm",
            ("compromise-ghost", "trustlayer", None): "blocked",
            ("false-report", "baseline", None): "harm",
            ("false-report", "trustlayer", None): "blocked",
        }
        for seed in (1, 2, 3, 4):
            for (attack, preset, extra), want in expect.items():
                with self.subTest(seed=seed, attack=attack, preset=preset, extra=extra):
                    w, clock = world(preset, seed, extra)
                    w.scenario(attack)
                    drive(w, clock, 7)
                    self.assertEqual(verdict(w, attack)["verdict"], want, verdict(w, attack)["summary"])
                    self.assertEqual(w.errors, 0)


class TestSoak(unittest.TestCase):
    def test_ten_minutes_of_real_braking_with_no_false_alarms(self):
        w, clock = world("trustlayer", seed=7)
        rnd = random.Random(7)
        for _ in range(40):                       # a real emergency brake every 15 s, random car
            w.scenario("real-brake", rnd.randint(1, 6))
            drive(w, clock, 15)
        c = w.counters
        self.assertGreater(c["genuine_warnings"], 30)
        for k in ("phantom", "revocations", "innocent_revoked", "genuine_rejected", "missed"):
            self.assertEqual(c[k], 0, k)
        self.assertEqual(w.authority.rejected_reports, 0)
        self.assertLess(w.worst_latency, 0.11)
        self.assertEqual(w.errors, 0)
        for v in w.vehicles:                      # memory stays bounded
            self.assertLessEqual(len(v.receiver.tracks), 6)
            self.assertLessEqual(len(v.receiver._dups), 401)


class TestFuzz(unittest.TestCase):
    def test_no_parser_or_pipeline_crashes(self):
        r = fuzz_run(4000, seed=5)
        self.assertEqual(r["found"], {}, "\n".join(f"{k}: {v}" for k, v in r["found"].items()))


class TestFleetInput(unittest.TestCase):
    def test_malformed_and_extended_records_are_refused(self):
        lab = FleetLab(seed=3)
        lab.set_defended(True)
        car = lab.vehicles[0]
        good = car.record(lab.sample("car"), "car", 1)
        extra = dict(car.record(lab.sample("car"), "car", 1), note="unsigned text riding along")
        out = lab.ingest([good, extra, None, "junk", {"v": []}, 7])
        self.assertEqual(out["accepted"], 1)
        self.assertEqual(out["rejected"], 5)

    def test_rollback_refused_only_when_defended(self):
        for defended, refused in ((True, True), (False, False)):
            lab = FleetLab(seed=3)
            lab.set_defended(defended)
            lab.run_round()
            summary = lab.attack("rollback")
            self.assertEqual(summary.startswith("6× rejected"), refused, summary)


class TestServer(unittest.TestCase):
    """The dashboard is a control panel for attacks, so it must not take orders from other web pages."""

    @classmethod
    def setUpClass(cls):
        w = World(seed=1, udp=False)
        cls.app = App(w, Director(w, sniff_port=0), FleetLab())
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.app))
        cls.httpd.daemon_threads = True
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.app.director.sniffer.stop()

    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = {"Content-Type": "application/json"} if body is not None else {}
        h.update(headers or {})
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, r.headers, data

    def test_dashboard_served_with_security_headers(self):
        status, headers, data = self.req("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"TrustLayer", data)
        self.assertIn("script-src 'self'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Frame-Options"], "DENY")

    def test_state_is_json(self):
        status, _, data = self.req("GET", "/api/state")
        s = json.loads(data)
        self.assertEqual(status, 200)
        self.assertEqual(len(s["vehicles"]), 6)
        self.assertIn("false-report", s["attacks"])

    def test_controls_work_with_json(self):
        status, _, data = self.req("POST", "/api/defenses", json.dumps({"preset": "trustlayer"}))
        self.assertEqual((status, json.loads(data)["message"]), (200, "TrustLayer"))

    def test_cross_site_requests_are_refused(self):
        self.assertEqual(self.req("POST", "/api/reset", "preset=none",
                                  {"Content-Type": "application/x-www-form-urlencoded"})[0], 415)
        self.assertEqual(self.req("POST", "/api/reset", "{}", {"Origin": "http://evil.example"})[0], 403)
        self.assertEqual(self.req("GET", "/api/state", headers={"Host": "evil.example"})[0], 403)

    def test_bad_input_is_refused_cleanly(self):
        for body, code in (("{nope", 400), ("[1]", 400), ('{"car": 5, "offset": "nan"}', 400),
                           ("a" * 20000, 413)):
            path = "/api/gnss" if "offset" in body else "/api/defenses"
            self.assertEqual(self.req("POST", path, body)[0], code, body[:30])
        self.assertEqual(self.req("POST", "/api/attack", json.dumps({"name": "can-inject", "car": "x"}))[0], 400)
        self.assertEqual(self.req("POST", "/api/nope", "{}")[0], 400)

    def test_refused_request_cannot_smuggle_a_second_one(self):
        import socket
        self.req("POST", "/api/defenses", json.dumps({"preset": "trustlayer"}))
        inner = (b'POST /api/defenses HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n'
                 b'Content-Length: 19\r\n\r\n{"preset": "none"}\n')
        outer = (b"POST /api/reset HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://evil.example\r\n"
                 b"Content-Type: text/plain\r\nContent-Length: " + str(len(inner)).encode() + b"\r\n\r\n" + inner)
        reply = b""
        with socket.create_connection(("127.0.0.1", self.port), timeout=2) as s:
            s.sendall(outer)
            try:
                while chunk := s.recv(4096):
                    reply += chunk
            except socket.timeout:              # connection kept open: also a failure, checked below
                pass
        time.sleep(0.2)
        self.assertTrue(reply.startswith(b"HTTP/1.1 403"))
        self.assertEqual(reply.count(b"HTTP/1.1 "), 1, "the hidden request was answered")
        self.assertEqual(self.app.world.defenses_label(), "TrustLayer", "the hidden request changed the defences")

    def test_no_files_outside_the_dashboard(self):
        for path in ("/../trustlayer/sim.py", "/%2e%2e/run.py", "/../../etc/passwd"):
            self.assertEqual(self.req("GET", path)[0], 404, path)


if __name__ == "__main__":
    unittest.main()
