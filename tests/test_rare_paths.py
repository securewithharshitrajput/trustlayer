"""Tests for error handling and rarely taken paths in each module."""
import http.client
import json
import os
import socket
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer import attacks  # noqa: E402
from trustlayer.crypto import KeyPair  # noqa: E402
from trustlayer.director import Director  # noqa: E402
from trustlayer.fleet import FleetLab, h  # noqa: E402
from trustlayer.mbd import Track, plausibility, report_body, track_after  # noqa: E402
from trustlayer.message import (FLAG_EEBL, RING_M, Beacon, encode_cert_frame,  # noqa: E402
                                frame_type)
from trustlayer.receiver import COST_CERT, Item  # noqa: E402
from trustlayer.server import App, ThreadingHTTPServer, make_handler  # noqa: E402
from trustlayer.sim import World, layer_of  # noqa: E402


def world(preset: str = "trustlayer", seed: int = 11) -> tuple[World, list]:
    w = World(seed=seed, udp=False)
    w.set_defenses(preset)
    clock = [time.time()]
    w.clock = lambda: clock[0]
    return w, clock


def drive(w: World, clock: list, seconds: float) -> None:
    for _ in range(int(round(seconds / 0.1))):
        clock[0] += 0.1
        w.step(clock[0])


def signed_frame(module, seq: int, ts: float, s: float, speed: float = 20.0,
                 accel: float = 0.0, flags: int = 0) -> bytes:
    b = Beacon.build(module.digest, seq, ts, s, speed, accel, flags)
    b.sig = module.keys.sign(b.body())
    return b.encode()


class TestPhysicsRarePaths(unittest.TestCase):
    def test_impossible_values_are_flagged_as_limits(self):
        b = Beacon.build(b"\x01" * 8, 1, 1000.0, 100.0, 71.0, 0.0, 0)
        self.assertEqual(plausibility(None, b)[0], "limits")
        b = Beacon.build(b"\x01" * 8, 1, 1000.0, 100.0, 20.0, -12.5, 0)
        self.assertEqual(plausibility(None, b)[0], "limits")

    def test_hard_brake_warning_without_slowdown(self):
        b0 = Beacon.build(b"\x01" * 8, 1, 1000.0, 100.0, 20.0, -3.0, FLAG_EEBL)
        prev = track_after(None, b0, b"")
        b1 = Beacon.build(b"\x01" * 8, 2, 1001.0, 120.0, 20.0, -3.0, FLAG_EEBL)
        problem = plausibility(prev, b1)
        self.assertIsNotNone(problem)
        self.assertEqual(problem[0], "no-slowdown")

    def test_signed_impossible_speed_is_caught_reported_and_revoked(self):
        w, clock = world("trustlayer")
        car = w.vehicles[2]
        frame = signed_frame(car.module, car.module.seq + 2, clock[0] + 0.15, car.s + 3.0, speed=90.0)
        w.inject(frame)
        drive(w, clock, 0.3)
        self.assertGreater(w.blocks["mbd:limits"], 0)
        self.assertIn("Car 3", w.authority.revoked)
        self.assertEqual(w.authority.false_reports["Car 3"], 0)


class TestAuthorityRarePaths(unittest.TestCase):
    def test_unenrolled_reporter_is_rejected(self):
        w, _ = world("trustlayer")
        victim = w.vehicles[1]
        before = w.authority.rejected_reports
        result = w.authority.report(w.clock(), b"unknown!", victim.module.digest,
                                    "teleport", [b"x"], b"\x00" * 64)
        self.assertIsNone(result)
        self.assertEqual(w.authority.rejected_reports, before + 1)
        self.assertEqual(w.authority.revoked, {})

    def test_malformed_and_empty_evidence_are_rejected(self):
        w, _ = world("trustlayer")
        reporter, victim = w.vehicles[5], w.vehicles[1]
        before = w.authority.rejected_reports
        for evidence in ([b"not a beacon"], []):
            sig = reporter.module.keys.sign(report_body(reporter.module.digest, victim.module.digest,
                                                        "teleport", evidence))
            result = w.authority.report(w.clock(), reporter.module.digest, victim.module.digest,
                                        "teleport", evidence, sig)
            self.assertIsNone(result)
        self.assertEqual(w.authority.rejected_reports, before + 2)
        self.assertEqual(w.authority.revoked, {})
        self.assertEqual(w.authority.false_reports["Car 6"], 0)


class TestReceiverRarePaths(unittest.TestCase):
    def setUp(self):
        self.w, self.clock = world("baseline")
        self.w.set_defenses(layer="fresh", on=True)
        self.rx = self.w.vehicles[0].receiver
        self.sender = self.w.vehicles[1].module
        self.now = self.clock[0]

    def test_expired_certificate_refused(self):
        cert = self.rx.certs[self.sender.digest]
        late = cert.valid_to + 1.0
        frame = signed_frame(self.sender, 1, late, self.w.vehicles[1].s)
        self.rx._handle(Item(frame, late, "genuine", "Car 2"), late, late)
        self.assertEqual(self.w.blocks["expired-cert"], 1)
        self.assertNotIn(self.sender.digest, self.rx.tracks)

    def test_future_timestamp_refused(self):
        frame = signed_frame(self.sender, 1, self.now + 1.0, self.w.vehicles[1].s)
        self.rx._handle(Item(frame, self.now, "genuine", "Car 2"), self.now, self.now)
        self.assertEqual(self.w.blocks["future"], 1)
        self.assertNotIn(self.sender.digest, self.rx.tracks)

    def test_duplicate_fresh_frame_refused(self):
        frame = signed_frame(self.sender, 1, self.now, self.w.vehicles[1].s)
        item = Item(frame, self.now, "genuine", "Car 2")
        self.rx._handle(item, self.now, self.now)
        self.assertIn(self.sender.digest, self.rx.tracks)
        self.rx._handle(Item(frame, self.now, "genuine", "Car 2"), self.now, self.now)
        self.assertEqual(self.w.blocks["replay-duplicate"], 1)

    def test_per_sender_flood_rate_limit(self):
        w, clock = world("trustlayer")
        rx = w.vehicles[0].receiver
        sender = w.vehicles[1].module
        for seq in range(21):
            b = Beacon.build(sender.digest, seq, clock[0], w.vehicles[1].s, 20.0, 0.0, 0)
            b.sig = b"\x00" * 64
            rx.offer(Item(b.encode(), clock[0], "genuine", "Car 2"), clock[0])
        self.assertEqual(w.blocks["flood:rate-limit"], 1)
        self.assertEqual(len(rx.queue), 20)

    def test_valid_new_certificate_is_learned(self):
        w, _ = world("baseline")
        rx = w.vehicles[0].receiver
        key = KeyPair()
        cert = w.authority.ca.issue(key.public_bytes, now=time.time())
        item = Item(encode_cert_frame(cert), time.time(), "genuine", "new")
        cost = rx._handle_cert(item, time.time())
        self.assertEqual(cost, COST_CERT)
        self.assertIn(cert.digest, rx.certs)
        self.assertIn(cert.digest, rx._keys)

    def test_tracks_and_distrust_are_pruned(self):
        w, _ = world("baseline")
        rx = w.vehicles[0].receiver
        now = time.time()
        old_key = b"\xff" * 8
        rx.tracks = {old_key: Track(now - 20.0, 0, 0, 0, False)}
        rx.tracks.update({i.to_bytes(8, "big"): Track(now, 0, 0, 0, False) for i in range(64)})
        rx.distrust = {b"\xee" * 8: now - 1.0}
        rx.distrust.update({i.to_bytes(8, "big"): now + 5.0 for i in range(64)})
        rx.process(now, now, 0.1)
        self.assertEqual(len(rx.tracks), 64)
        self.assertNotIn(old_key, rx.tracks)
        self.assertEqual(len(rx.distrust), 64)
        self.assertNotIn(b"\xee" * 8, rx.distrust)


class TestFleetRarePaths(unittest.TestCase):
    def test_shape_check_rejects_non_string_vehicle_and_bool_sequence(self):
        lab = FleetLab(seed=7)
        lab.set_defended(False)
        good = lab.vehicles[0].record(list(lab.centers["car"]), "car", 1)
        batch = [{**good, "v": []}, {**good, "seq": True}]
        out = lab.ingest(batch)
        self.assertEqual(out, {"accepted": 0, "quarantined": 0, "rejected": 2})
        self.assertEqual(len(lab.store), 0)

    def test_unknown_attack_and_snapshot_of_untracked_model(self):
        lab = FleetLab(seed=7)
        self.assertEqual(lab.attack("made-up"), "unknown fleet attack made-up")
        lab.set_defended(False)
        self.assertEqual(lab.attack("tamper-model"), "6× installed v2")
        model = lab.vehicles[0].model
        self.assertNotIn(lab.vehicles[0].model_hash, lab._metrics)
        snap = lab.snapshot()
        self.assertEqual(len(snap["vehicles"]), 6)
        self.assertTrue(all(v["installed"] == 2 for v in snap["vehicles"]))
        self.assertIn(h(model.to_bytes()), lab._metrics)


class TestSimRarePaths(unittest.TestCase):
    def test_gnss_time_layer_and_offset_reset(self):
        self.assertEqual(layer_of("time:gnss-jump"), "time")
        w, clock = world("trustlayer")
        drive(w, clock, 0.5)
        w.spoof_gnss(5, -30.0, duration=0.3)
        drive(w, clock, 0.1)
        m = w.vehicle(5).module
        self.assertEqual(m.gnss_offset, -30.0)
        self.assertTrue(m.spoof_suspected)
        self.assertGreater(w.blocks["time:gnss-jump"], 0)
        drive(w, clock, 0.3)
        self.assertEqual(m.gnss_offset, 0.0)

    def test_new_attack_finishes_previous_window(self):
        w, clock = world("none")
        w.begin_attack("forge", 5.0)
        w.begin_attack("replay", 5.0)
        self.assertIn("forge", w.matrix)
        self.assertEqual(w.window["name"], "replay")

    def test_genuine_rejection_marks_missed_warning_and_near_miss(self):
        w, clock = world("none")
        w.begin_attack("can-inject", 2.0)
        receiver = w.vehicles[0].receiver
        owner = receiver.owner
        b = Beacon.build(b"\x02" * 8, 1, clock[0], (owner.s + 100.0) % RING_M, 20.0, -7.0, FLAG_EEBL)
        b.sig = KeyPair().sign(b.body())
        w.on_block(receiver, "future", Item(b.encode(), clock[0], "genuine", "Car 2"))
        self.assertEqual(w.counters["genuine_rejected"], 1)
        self.assertEqual(w.counters["missed"], 1)
        self.assertEqual(w.window["missed"], 1)
        w.end_attack_in(0.0)
        drive(w, clock, 0.1)
        result = w.matrix["can-inject"][w.defenses_label()]
        self.assertIn("real brake warning lost", result["summary"])

        w2, clock2 = world("none")
        w2.vehicles[0].s = 100.0
        w2.vehicles[1].s = 106.0
        for i, v in enumerate(w2.vehicles[2:]):
            v.s = 500.0 + i * 100.0
        w2.begin_attack("can-inject", 1.0)
        drive(w2, clock2, 0.1)
        self.assertEqual(w2.counters["near_miss"], 1)
        self.assertEqual(w2.window["near_miss"], 1)
        w2.end_attack_in(0.0)
        drive(w2, clock2, 0.1)
        result = w2.matrix["can-inject"][w2.defenses_label()]
        self.assertIn("near miss(es)", result["summary"])

    def test_air_dropped_when_channel_saturated(self):
        w, clock = world("none")
        for _ in range(610):
            w.inject(b"\x00")
        drive(w, clock, 0.1)
        self.assertEqual(w.counters["air_dropped"], 10)
        self.assertEqual(w.snapshot()["metrics"]["air_dropped"], 10)

    def test_unknown_scenario_and_early_false_report(self):
        w, _ = world("none")
        with self.assertRaises(ValueError):
            w.scenario("made-up")
        with self.assertRaises(ValueError):
            w.scenario("false-report", 2)


class TestMessageAndAttacksRarePaths(unittest.TestCase):
    def test_frame_type_for_empty_and_valid_data(self):
        self.assertEqual(frame_type(b""), -1)
        self.assertEqual(frame_type(b"\x11rest"), 0x11)

    def test_sniffer_collects_captures_and_picks_leader(self):
        sniffer = attacks.Sniffer(0).start()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            now = time.time()
            key = KeyPair()
            brake = Beacon.build(b"\x01" * 8, 1, now, 100.0, 20.0, -7.0, FLAG_EEBL)
            brake.sig = key.sign(brake.body())
            other = Beacon.build(b"\x02" * 8, 1, now, 400.0, 20.0, 0.0, 0)
            other.sig = key.sign(other.body())
            sock.sendto(brake.encode(), ("127.0.0.1", sniffer.port))
            sock.sendto(other.encode(), ("127.0.0.1", sniffer.port))
            deadline = time.time() + 2.0
            while time.time() < deadline and len(sniffer.vehicles()) < 2:
                time.sleep(0.01)
            self.assertEqual(len(sniffer.vehicles()), 2)
            self.assertEqual(sniffer.captured, brake.encode())
            self.assertEqual(sniffer.platoon_leader().digest, b"\x02" * 8)
            heard = []
            sniffer.on_frame = lambda data, b: heard.append(b.digest)
            sock.sendto(other.encode(), ("127.0.0.1", sniffer.port))
            deadline = time.time() + 2.0
            while time.time() < deadline and not heard:
                time.sleep(0.01)
            self.assertIn(b"\x02" * 8, heard)
            sniffer.clear()
            self.assertEqual(sniffer.vehicles(), [])
            self.assertIsNone(sniffer.captured)
        finally:
            sniffer.stop()
            sniffer.sock.close()
            sock.close()


class TestDirectorRarePaths(unittest.TestCase):
    def test_failed_attack_script_is_isolated_and_busy_cleared(self):
        w = World(seed=1, udp=False)
        director = Director(w, sniff_port=0)
        try:
            director._log("hello")
            self.assertTrue(any(e["text"] == "Attacker: hello" for e in w.events))

            def boom(name, car=None):
                raise RuntimeError("boom")

            w.scenario = boom
            with mock.patch("trustlayer.director.time.sleep", lambda _s: None), \
                    mock.patch("trustlayer.director.traceback.print_exc", lambda: None):
                director.run_blocking("false-report", 2)
                self.assertIsNone(director.busy)
                w.vehicle(2).module.recent.extend([b"x", b"x", b"x"])
                director.run_blocking("false-report", 2)
            self.assertIsNone(director.busy)
            failed = [e for e in w.events if e["level"] == "harm" and "Attack script failed: boom" in e["text"]]
            self.assertEqual(len(failed), 2)
        finally:
            director.sniffer.stop()
            director.sniffer.sock.close()


class TestServerRarePaths(unittest.TestCase):
    def setUp(self):
        self.world = World(seed=1, udp=False)
        self.director = Director(self.world, sniff_port=0)
        self.app = App(self.world, self.director, FleetLab())
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.app))
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.director.sniffer.stop()
        self.director.sniffer.sock.close()

    def test_malformed_origin_refused(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            c.request("POST", "/api/defenses", body='{"preset": "none"}',
                      headers={"Content-Type": "application/json", "Origin": "http://[invalid"})
            r = c.getresponse()
            data = json.loads(r.read())
            self.assertEqual(r.status, 403)
            self.assertFalse(data["ok"])
        finally:
            c.close()

    def test_invalid_content_length_refused(self):
        raw = (b"POST /api/defenses HTTP/1.1\r\nHost: 127.0.0.1\r\n"
               b"Content-Type: application/json\r\nContent-Length: nope\r\n\r\n{}")
        with socket.create_connection(("127.0.0.1", self.port), timeout=2) as s:
            s.sendall(raw)
            reply = s.recv(4096)
        self.assertTrue(reply.startswith(b"HTTP/1.1 413"), reply[:60])

    def test_unexpected_handler_exception_is_returned(self):
        class BoomApp:
            def post(self, path, body):
                raise RuntimeError("boom")

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(BoomApp()))
        httpd.daemon_threads = True
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                c.request("POST", "/api/defenses", body="{}",
                          headers={"Content-Type": "application/json"})
                r = c.getresponse()
                data = json.loads(r.read())
                self.assertEqual(r.status, 400)
                self.assertEqual(data, {"ok": False, "message": "error: boom"})
            finally:
                c.close()
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
