"""Tests for security behaviours at and around their thresholds.

Covers the flood filter's cheap checks, receiver CPU budget, certificate
validation, revocation and local distrust interactions, physics/evidence
boundaries, authority report thresholds, fleet record shape checks after a
valid signature, silenced/deaf scoring, and server error handling.
"""
import http.client
import io
import json
import os
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer import server as server_mod  # noqa: E402
from trustlayer.crypto import CertificateAuthority, KeyPair  # noqa: E402
from trustlayer.fleet import FleetLab  # noqa: E402
from trustlayer.mbd import (MAX_RUN, Beacon, evidence_problem, plausibility,  # noqa: E402
                            report_body, track_after)
from trustlayer.message import (CERT_FRAME_LEN, FLAG_EEBL, T_BEACON, T_CERT,  # noqa: E402
                                encode_cert_frame)
from trustlayer.receiver import COST_CERT, COST_LOOKUP, Item  # noqa: E402
from trustlayer.server import App, ThreadingHTTPServer, make_handler  # noqa: E402
from trustlayer.sim import World  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def world(preset: str = "trustlayer", seed: int = 11) -> tuple[World, list]:
    w = World(seed=seed, udp=False)
    w.set_defenses(preset)
    clock = [time.time()]
    w.clock = lambda: clock[0]
    w._last_t = clock[0]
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


def unsigned_frame(digest: bytes, seq: int, ts: float, s: float,
                   flags: int = 0) -> bytes:
    b = Beacon.build(digest, seq, ts, s, 20.0, 0.0, flags)
    b.sig = b"\x00" * 64
    return b.encode()


class TestFloodFilter(unittest.TestCase):
    def test_malformed_cert_is_rejected_cheaply_and_does_not_use_cert_quota(self):
        w, _ = world("trustlayer")
        rx = w.vehicles[0].receiver
        now = time.time()
        malformed = [
            Item(bytes([T_CERT]) + b"\x00", now, "forged", "attacker"),
            Item(bytes([T_BEACON]) + b"\x00" * 10, now, "forged", "attacker"),
        ]
        for item in malformed:
            rx.offer(item, now)
        self.assertEqual(w.blocks["malformed"], len(malformed))
        self.assertEqual(w.blocks["flood:cert-rate"], 0)
        self.assertEqual(len(rx.queue), 0)
        self.assertEqual(len(rx._new_certs), 0)

        for _ in range(3):
            cert = w.authority.ca.issue(KeyPair().public_bytes, now=now)
            rx.offer(Item(encode_cert_frame(cert), now, "genuine", "new"), now)
        self.assertEqual(w.blocks["flood:cert-rate"], 0)
        self.assertEqual(len(rx.queue), 3)

    def test_known_cert_is_free_and_new_certs_are_rate_limited(self):
        w, _ = world("trustlayer")
        rx = w.vehicles[0].receiver
        now = time.time()
        known = encode_cert_frame(w.vehicles[1].module.cert)
        self.assertEqual(len(known), CERT_FRAME_LEN)
        for _ in range(5):
            rx.offer(Item(known, now, "genuine", "Car 2"), now)
        self.assertEqual(len(rx.queue), 0)
        self.assertEqual(len(rx._new_certs), 0)

        fresh = []
        for _ in range(5):
            cert = w.authority.ca.issue(KeyPair().public_bytes, now=now)
            fresh.append(encode_cert_frame(cert))
        for frame in fresh[:3]:
            rx.offer(Item(frame, now, "genuine", "new"), now)
        self.assertEqual(len(rx.queue), 3)
        rx.offer(Item(fresh[3], now, "genuine", "new"), now)
        self.assertEqual(w.blocks["flood:cert-rate"], 1)
        self.assertEqual(len(rx.queue), 3)
        rx.offer(Item(fresh[4], now + 1.1, "genuine", "new"), now + 1.1)
        self.assertEqual(w.blocks["flood:cert-rate"], 1)
        self.assertEqual(len(rx.queue), 4)

    def test_unknown_sender_is_blocked_before_queueing(self):
        w, _ = world("trustlayer")
        rx = w.vehicles[0].receiver
        now = time.time()
        unknown = unsigned_frame(b"\x99" * 8, 1, now, 100.0)
        rx.offer(Item(unknown, now, "forged", "outsider"), now)
        self.assertEqual(w.blocks["flood:unknown-sender"], 1)
        self.assertEqual(len(rx.queue), 0)

        known = unsigned_frame(w.vehicles[1].module.digest, 1, now, 100.0)
        rx.offer(Item(known, now, "genuine", "Car 2"), now)
        self.assertEqual(len(rx.queue), 1)

    def test_hard_brake_frames_jump_ahead_of_normal_frames(self):
        w, _ = world("trustlayer")
        rx = w.vehicles[0].receiver
        now = time.time()
        digest = w.vehicles[1].module.digest
        normal1 = unsigned_frame(digest, 1, now, 100.0)
        normal2 = unsigned_frame(digest, 2, now, 100.0)
        brake = unsigned_frame(digest, 3, now, 100.0, FLAG_EEBL)
        for frame, seq in ((normal1, 1), (normal2, 2), (brake, 3)):
            rx.offer(Item(frame, now, "genuine", "Car 2"), now)
        self.assertEqual([item.data for item in rx.queue], [brake, normal1, normal2])

    def test_queue_overflow_and_own_echo_without_flood_layer(self):
        w, _ = world("baseline")
        rx = w.vehicles[0].receiver
        owner = rx.owner.module
        now = time.time()
        own = unsigned_frame(owner.digest, owner.seq + 1, now, 100.0)
        rx.offer(Item(own, now, "genuine", owner.name), now)
        self.assertEqual(len(rx.queue), 0)
        for _ in range(305):
            rx.offer(Item(b"\x00\x01", now, "forged", "attacker"), now)
        self.assertEqual(w.blocks["queue-overflow"], 5)
        self.assertEqual(len(rx.queue), 300)


class TestReceiverBudgetAndCertificates(unittest.TestCase):
    def test_process_budget_builds_backlog_then_recovers(self):
        w, _ = world("baseline")
        rx = w.vehicles[0].receiver
        sender = w.vehicles[1].module
        now = time.time()
        for seq in range(60):
            frame = signed_frame(sender, seq, now, 100.0 + seq * 0.01)
            rx.offer(Item(frame, now, "genuine", "Car 2"), now)
        self.assertEqual(len(rx.queue), 60)
        rx.process(now, now, 0.1)
        self.assertGreater(rx.backlog, 0)
        self.assertEqual(rx.load, 1.0)
        self.assertLess(rx.tracks[sender.digest].seq, 59)
        rx.process(now, now, 1.0)
        self.assertEqual(rx.backlog, 0)
        self.assertLess(rx.load, 1.0)
        self.assertEqual(rx.tracks[sender.digest].seq, 59)

    def test_rogue_future_and_malformed_certificates_are_refused(self):
        w, _ = world("baseline")
        rx = w.vehicles[0].receiver
        now = time.time()
        rogue = CertificateAuthority().issue(KeyPair().public_bytes, now=now)
        cost = rx._handle_cert(Item(encode_cert_frame(rogue), now, "forged", "rogue"), now)
        self.assertEqual(cost, COST_CERT)
        self.assertNotIn(rogue.digest, rx.certs)

        future = w.authority.ca.issue(KeyPair().public_bytes, now=now + 3600)
        cost = rx._handle_cert(Item(encode_cert_frame(future), now, "forged", "future"), now)
        self.assertEqual(cost, COST_CERT)
        self.assertNotIn(future.digest, rx.certs)

        malformed = Item(bytes([T_CERT]) + b"x", now, "forged", "bad")
        self.assertEqual(rx._handle_cert(malformed, now), COST_LOOKUP)
        self.assertEqual(w.blocks["bad-cert"], 2)
        self.assertEqual(w.blocks["malformed"], 1)

    def test_revoked_sender_is_dropped_without_counting_as_genuine_rejection(self):
        w, clock = world("trustlayer")
        car2 = w.vehicles[1].module
        w.authority.revoke("Car 2", "test revocation")
        drive(w, clock, 0.5)
        self.assertGreater(w.blocks["revoked"], 0)
        self.assertEqual(w.counters["genuine_rejected"], 0)
        self.assertEqual(w.counters["missed"], 0)
        for vehicle in w.vehicles:
            if vehicle is not w.vehicles[1]:
                self.assertNotIn(car2.digest, vehicle.receiver.tracks)

    def test_mbd_detection_cancels_brake_and_distrust_expires(self):
        w, _ = world("baseline")
        w.set_defenses(layer="mbd", on=True)
        rx = w.vehicles[0].receiver
        sender = w.vehicles[1].module
        digest = sender.digest
        now = time.time()
        rx.owner.brakes[digest] = (now + 1.0, "genuine")

        bad = Item(signed_frame(sender, 10, now, 100.0, speed=90.0), now, "genuine", "Car 2")
        rx._handle(bad, now, now)
        self.assertEqual(w.blocks["mbd:limits"], 1)
        self.assertNotIn(digest, rx.owner.brakes)
        self.assertGreater(rx.distrust[digest], now)
        self.assertNotIn(digest, rx.tracks)
        self.assertEqual(w.authority.rejected_reports, 0)

        later = now + 0.1
        normal = Item(signed_frame(sender, 11, later, 101.0), later, "genuine", "Car 2")
        rx._handle(normal, later, later)
        self.assertEqual(w.blocks["mbd:local-distrust"], 1)
        self.assertNotIn(digest, rx.tracks)

        recovered = now + 10.5
        okay = Item(signed_frame(sender, 12, recovered, 102.0), recovered, "genuine", "Car 2")
        rx._handle(okay, recovered, recovered)
        self.assertEqual(w.blocks["mbd:local-distrust"], 1)
        self.assertIn(digest, rx.tracks)


class TestPhysicsAndEvidence(unittest.TestCase):
    def test_limits_and_brake_flag_thresholds(self):
        d = b"\x01" * 8
        for speed, accel in ((70.0, 12.0), (70.0, -12.0), (20.0, 0.0)):
            b = Beacon.build(d, 1, 1000.0, 100.0, speed, accel, 0)
            self.assertIsNone(plausibility(None, b), (speed, accel))
        for speed, accel in ((70.01, 0.0), (20.0, 12.01), (20.0, -12.01)):
            b = Beacon.build(d, 1, 1000.0, 100.0, speed, accel, 0)
            self.assertEqual(plausibility(None, b)[0], "limits", (speed, accel))
        b = Beacon.build(d, 1, 1000.0, 100.0, 20.0, -2.5, FLAG_EEBL)
        self.assertIsNone(plausibility(None, b))
        b = Beacon.build(d, 1, 1000.0, 100.0, 20.0, -2.49, FLAG_EEBL)
        self.assertEqual(plausibility(None, b)[0], "brake-without-decel")

    def test_teleport_across_ring_seam_and_gap_skip_speed_check(self):
        d = b"\x01" * 8
        prev = Beacon.build(d, 100, 1000.0, 998.0, 20.0, 0.0, 0)
        track = track_after(None, prev, b"")
        across = Beacon.build(d, 101, 1000.1, 0.0, 20.0, 0.0, 0)
        self.assertIsNone(plausibility(track, across))
        jumped = Beacon.build(d, 101, 1000.1, 500.0, 20.0, 0.0, 0)
        self.assertEqual(plausibility(track, jumped)[0], "teleport")

        prev = Beacon.build(d, 100, 1000.0, 100.0, 20.0, 0.0, 0)
        track = track_after(None, prev, b"")
        gap_seq = Beacon.build(d, 102, 1000.1, 102.0, 30.0, 0.0, 0)
        self.assertIsNone(plausibility(track, gap_seq))
        back_to_back = Beacon.build(d, 101, 1000.1, 102.0, 30.0, 0.0, 0)
        self.assertEqual(plausibility(track, back_to_back)[0], "speed-vs-accel")
        slow_tick = Beacon.build(d, 101, 1000.5, 112.5, 30.0, 0.0, 0)
        self.assertIsNone(plausibility(track, slow_tick))

    def test_evidence_run_bounds_timing_and_sequence_wrap(self):
        d = b"\x01" * 8
        def b(seq, ts):
            return Beacon.build(d, seq, ts, 100.0, 20.0, 0.0, 0)

        self.assertEqual(evidence_problem([]), "wrong amount of evidence")
        long_run = [b(i, 1000.0 + i * 0.1) for i in range(MAX_RUN + 2)]
        self.assertEqual(evidence_problem(long_run), "wrong amount of evidence")
        self.assertIsNone(evidence_problem(long_run[:MAX_RUN + 1]))
        self.assertIsNone(evidence_problem([b(65535, 1000.0), b(0, 1000.1)]))
        self.assertIsNotNone(evidence_problem([b(1, 1000.0), b(3, 1000.1)]))
        self.assertIsNotNone(evidence_problem([b(1, 0.0), b(2, 0.02)]))
        self.assertIsNone(evidence_problem([b(1, 0.0), b(2, 0.05)]))
        self.assertIsNotNone(evidence_problem([b(1, 0.0), b(2, 0.35)]))
        self.assertIsNotNone(evidence_problem([b(2, 1000.1), b(1, 1000.0)]))


def _report(w: World, reporter, accused, t: float, check: str = "teleport",
            evidence: list | None = None, sig: bytes | None = None):
    evidence = [b"x"] if evidence is None else evidence
    if sig is None:
        sig = reporter.module.keys.sign(
            report_body(reporter.module.digest, accused.module.digest, check, evidence))
    return w.authority.report(t, reporter.module.digest, accused.module.digest,
                              check, evidence, sig)


class TestAuthorityThresholds(unittest.TestCase):
    def test_reports_need_two_distinct_reporters_inside_window(self):
        w, _ = world("baseline")
        car = w.vehicles
        self.assertIsNone(_report(w, car[4], car[1], 1000.0))
        self.assertIsNone(_report(w, car[4], car[1], 1000.1))
        self.assertNotIn("Car 2", w.authority.revoked)

        self.assertIsNone(_report(w, car[4], car[2], 2000.0))
        self.assertEqual(_report(w, car[5], car[2], 2006.0), "Car 3")
        self.assertIn("Car 3", w.authority.revoked)

        self.assertIsNone(_report(w, car[4], car[3], 3000.0))
        self.assertIsNone(_report(w, car[5], car[3], 3006.01))
        self.assertEqual(set(w.authority.revoked), {"Car 3"})

    def test_report_signature_binds_check_and_accused(self):
        w, _ = world("baseline")
        reporter, victim, other = w.vehicles[4], w.vehicles[1], w.vehicles[2]
        evidence = [b"x"]
        sig = reporter.module.keys.sign(
            report_body(reporter.module.digest, victim.module.digest, "teleport", evidence))
        self.assertIsNone(_report(w, reporter, victim, 10.0, "limits", evidence, sig))
        self.assertIsNone(_report(w, reporter, other, 11.0, "teleport", evidence, sig))
        self.assertEqual(w.authority.rejected_reports, 2)
        self.assertEqual(dict(w.authority.false_reports), {})
        self.assertEqual(w.authority.revoked, {})

    def test_false_reporter_revoked_after_two_provably_false_reports(self):
        w, clock = world("trustlayer")
        drive(w, clock, 0.3)
        victim, liar = w.vehicles[1], w.vehicles[5]
        evidence = list(victim.module.recent)[-2:]
        self.assertEqual(len(evidence), 2)
        sig = liar.module.keys.sign(
            report_body(liar.module.digest, victim.module.digest, "teleport", evidence))
        t = clock[0]
        self.assertIsNone(w.authority.report(t, liar.module.digest, victim.module.digest,
                                             "teleport", evidence, sig))
        self.assertEqual(w.authority.false_reports["Car 6"], 1)
        self.assertNotIn("Car 6", w.authority.revoked)
        self.assertIsNone(w.authority.report(t + 0.1, liar.module.digest, victim.module.digest,
                                             "teleport", evidence, sig))
        self.assertEqual(w.authority.false_reports["Car 6"], 2)
        self.assertIn("Car 6", w.authority.revoked)
        self.assertNotIn("Car 2", w.authority.revoked)

    def test_unverified_reporter_cannot_revoke_a_phantom_vehicle(self):
        w, _ = world("none")
        w.set_defenses(layer="mbd", on=True)
        victim = w.vehicles[1].module
        now = 1000.0
        evidence = [
            signed_frame(victim, 1, now, 100.0),
            signed_frame(victim, 2, now + 0.1, 102.0),
        ]
        for offset in (0.0, 0.1):
            self.assertIsNone(w.authority.report(
                now + offset, b"\x99" * 8, victim.digest, "teleport", evidence, b""))
        self.assertEqual(w.authority.revoked, {})
        self.assertEqual(dict(w.authority.false_reports), {})
        self.assertEqual(w.authority.rejected_reports, 2)


class TestFleetAndScoring(unittest.TestCase):
    def test_signed_out_of_range_records_are_rejected(self):
        lab = FleetLab(seed=7)
        lab.set_defended(True)
        cases = [
            ([float("nan")] * 8, "car"),
            ([1e4] * 8, "car"),
            ([0.0] * 7, "car"),
            ([0.0] * 8, "truck"),
        ]
        bad = [lab.vehicles[i].record(latent, label, 1)
               for i, (latent, label) in enumerate(cases)]
        out = lab.ingest(bad)
        self.assertEqual(out, {"accepted": 0, "quarantined": 0, "rejected": 4})
        self.assertEqual(len(lab.store), 0)
        self.assertEqual(len(lab.rejected), 4)
        for entry in lab.rejected:
            self.assertEqual(entry["why"], "malformed record: signed, but fields are out of range")

    def test_gnss_spoof_without_time_layer_silences_and_deafens_car(self):
        w, clock = world("baseline")
        w.set_defenses(layer="fresh", on=True)
        drive(w, clock, 1.0)
        w.begin_attack("gnss-replay", 6.0)
        w.spoof_gnss(5, -30.0, duration=3.0)
        drive(w, clock, 1.5)
        w.end_attack_in(0.0)
        drive(w, clock, 0.1)
        result = w.matrix["gnss-replay"]["Custom: sig, fresh"]
        self.assertEqual(result["verdict"], "harm")
        self.assertIn("Car 5 silenced", result["summary"])
        self.assertIn("Car 5 deaf", result["summary"])
        self.assertTrue(any("stale" in b for b in result["blocked_by"]))
        self.assertGreater(w.blocks["stale"], 0)
        self.assertGreater(w.blocks["future"], 0)


class TestServerErrors(unittest.TestCase):
    def test_unknown_preset_and_layer_are_refused_over_http(self):
        world_obj = World(seed=1, udp=False)
        app = App(world_obj, None, None)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        httpd.daemon_threads = True
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever,
                                  kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            for body, expected in (
                ({"preset": "bogus"}, "unknown preset bogus"),
                ({"layer": "bogus", "on": True}, "unknown layer bogus"),
            ):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    c.request("POST", "/api/defenses", body=json.dumps(body),
                              headers={"Content-Type": "application/json"})
                    r = c.getresponse()
                    data = json.loads(r.read())
                finally:
                    c.close()
                self.assertEqual(r.status, 400, body)
                self.assertFalse(data["ok"], body)
                self.assertIn(expected, data["message"], body)
            self.assertEqual(world_obj.defenses_label(), "No security")

            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                c.request("POST", "/api/defenses", body=json.dumps({"preset": "trustlayer"}),
                          headers={"Content-Type": "application/json"})
                r = c.getresponse()
                data = json.loads(r.read())
            finally:
                c.close()
            self.assertEqual((r.status, data["ok"], data["message"]), (200, True, "TrustLayer"))
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_serve_bind_error_reports_port_and_exits(self):
        err = io.StringIO()
        with mock.patch.object(server_mod, "World", side_effect=OSError(98, "Address already in use")), \
                mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                server_mod.serve(port=0)
        self.assertEqual(cm.exception.code, 1)
        text = err.getvalue()
        self.assertIn("Could not open the radio channel udp://127.0.0.1:47000", text)
        self.assertIn("Address already in use", text)

    def test_serve_keyboard_interrupt_stops_world(self):
        world_obj = mock.Mock()
        world_obj.start = mock.Mock()
        world_obj.stop = mock.Mock()
        httpd = mock.Mock()
        httpd.serve_forever.side_effect = KeyboardInterrupt
        out = io.StringIO()
        with mock.patch.object(server_mod, "World", return_value=world_obj), \
                mock.patch.object(server_mod, "Director", return_value=mock.Mock()), \
                mock.patch.object(server_mod, "FleetLab", return_value=mock.Mock()), \
                mock.patch.object(server_mod, "ThreadingHTTPServer", return_value=httpd), \
                mock.patch("sys.stdout", out):
            self.assertIsNone(server_mod.serve(port=0))
        world_obj.start.assert_called_once()
        world_obj.stop.assert_called_once()
        httpd.serve_forever.assert_called_once()
        self.assertTrue(httpd.daemon_threads)
        self.assertIn("TrustLayer is running:  http://127.0.0.1:0", out.getvalue())
        self.assertIn("Stopped.", out.getvalue())


if __name__ == "__main__":
    unittest.main()
