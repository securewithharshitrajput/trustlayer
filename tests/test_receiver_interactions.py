"""Tests for MBD thresholds, receiver layer interactions, authority rules, fleet-learning input/audit handling, attack
lifecycle state, and the dashboard server's origin/body-size boundaries.
"""
import http.client
import json
import os
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer.crypto import KeyPair  # noqa: E402
from trustlayer.fleet import FleetLab, Model  # noqa: E402
from trustlayer.mbd import (Beacon, Track, evidence_problem, plausibility,  # noqa: E402
                            report_body, track_after)
from trustlayer.message import FLAG_EEBL, encode_cert_frame  # noqa: E402
from trustlayer.receiver import Item  # noqa: E402
from trustlayer.server import App, MAX_BODY, ThreadingHTTPServer, make_handler  # noqa: E402
from trustlayer.sim import World  # noqa: E402


def world(preset: str = "trustlayer", seed: int = 7) -> tuple[World, list]:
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


def unsigned_frame(digest: bytes, seq: int, ts: float, s: float,
                   flags: int = 0) -> bytes:
    b = Beacon.build(digest, seq, ts, s, 20.0, 0.0, flags)
    b.sig = b"\x00" * 64
    return b.encode()


class TestMbdThresholds(unittest.TestCase):
    def test_teleport_and_speed_accel_thresholds(self):
        d = b"\x01" * 8
        prev = Beacon.build(d, 10, 1000.0, 100.0, 20.0, 0.0, 0)
        track = track_after(None, prev, b"")

        inside = Beacon.build(d, 11, 1000.1, 102.0 + 7.9, 20.0, 0.0, 0)
        self.assertIsNone(plausibility(track, inside))
        outside = Beacon.build(d, 11, 1000.1, 102.0 + 8.1, 20.0, 0.0, 0)
        self.assertEqual(plausibility(track, outside)[0], "teleport")

        for speed, expected in ((20.3, None), (20.31, "speed-vs-accel")):
            s = 100.0 + ((20.0 + speed) / 2) * 0.1
            b = Beacon.build(d, 11, 1000.1, s, speed, 0.0, 0)
            problem = plausibility(track, b)
            if expected is None:
                self.assertIsNone(problem)
            else:
                self.assertEqual(problem[0], expected)

    def test_no_slowdown_time_gate_and_threshold(self):
        d = b"\x01" * 8
        prev = Track(1000.0, 100.0, 20.0, -4.0, True, 10,
                     eebl_since=1000.0, eebl_v0=20.0)

        early = Beacon.build(d, 11, 1000.9, 118.0, 20.0, -4.0, FLAG_EEBL)
        self.assertIsNone(plausibility(prev, early))

        late = Beacon.build(d, 11, 1001.0, 119.3, 18.6, -4.0, FLAG_EEBL)
        self.assertEqual(plausibility(prev, late)[0], "no-slowdown")

        exactly = Beacon.build(d, 11, 1001.0, 119.25, 18.5, -4.0, FLAG_EEBL)
        self.assertIsNone(plausibility(prev, exactly))

    def test_evidence_run_timing_boundaries(self):
        d = b"\x01" * 8

        def at(seq, ms):
            b = Beacon.build(d, seq, 0.0, 100.0, 20.0, 0.0, 0)
            b.ts_ms = ms
            return b

        self.assertIsNone(evidence_problem([at(1, 1_000_000), at(2, 1_000_031)]))
        self.assertIsNone(evidence_problem([at(1, 1_000_000), at(2, 1_000_300)]))
        self.assertIsNotNone(evidence_problem([at(1, 1_000_000), at(2, 1_000_029)]))
        self.assertIsNotNone(evidence_problem([at(1, 1_000_000), at(2, 1_000_301)]))


class TestReceiverInteractions(unittest.TestCase):
    def test_flood_token_bucket_refills_with_time(self):
        w, _ = world("trustlayer")
        rx = w.vehicles[0].receiver
        sender = w.vehicles[1].module
        t0 = time.time()
        for seq in range(20):
            rx.offer(Item(unsigned_frame(sender.digest, seq, t0, 100.0),
                          t0, "genuine", "Car 2"), t0)
        self.assertEqual(len(rx.queue), 20)

        rx.offer(Item(unsigned_frame(sender.digest, 20, t0, 100.0),
                      t0, "genuine", "Car 2"), t0)
        self.assertEqual(w.blocks["flood:rate-limit"], 1)

        rx.offer(Item(unsigned_frame(sender.digest, 21, t0, 100.0),
                      t0 + 0.05, "genuine", "Car 2"), t0 + 0.05)
        self.assertEqual(w.blocks["flood:rate-limit"], 2)

        rx.offer(Item(unsigned_frame(sender.digest, 22, t0, 100.0),
                      t0 + 0.08, "genuine", "Car 2"), t0 + 0.08)
        self.assertEqual(len(rx.queue), 21)
        rx.offer(Item(unsigned_frame(sender.digest, 23, t0, 100.0),
                      t0 + 0.08, "genuine", "Car 2"), t0 + 0.08)
        self.assertEqual(w.blocks["flood:rate-limit"], 3)

    def test_new_cert_rate_window_boundary(self):
        w, _ = world("trustlayer")
        rx = w.vehicles[0].receiver
        t0 = time.time()
        frames = [encode_cert_frame(w.authority.ca.issue(KeyPair().public_bytes, now=t0))
                  for _ in range(4)]
        for frame in frames[:3]:
            rx.offer(Item(frame, t0, "genuine", "new"), t0)
        self.assertEqual(len(rx.queue), 3)

        rx.offer(Item(frames[3], t0 + 1.0, "genuine", "new"), t0 + 1.0)
        self.assertEqual(w.blocks["flood:cert-rate"], 1)
        rx.offer(Item(frames[3], t0 + 1.001, "genuine", "new"), t0 + 1.001)
        self.assertEqual(len(rx.queue), 4)
        self.assertEqual(w.blocks["flood:cert-rate"], 1)

    def test_certificate_verification_costs_four_budget_units(self):
        w, _ = world("baseline")
        rx = w.vehicles[0].receiver
        now = time.time()
        before = len(rx.certs)
        for _ in range(12):
            cert = w.authority.ca.issue(KeyPair().public_bytes, now=now)
            rx.offer(Item(encode_cert_frame(cert), now, "genuine", "new"), now)
        self.assertEqual(len(rx.queue), 12)

        rx.process(now, now, 0.1)
        self.assertEqual((rx.backlog, len(rx.certs)), (2, before + 10))
        self.assertEqual(rx.load, 1.0)

        rx.process(now, now, 0.1)
        self.assertEqual((rx.backlog, len(rx.certs)), (0, before + 12))
        self.assertAlmostEqual(rx.load, 0.2, places=6)

    def test_sig_off_drains_queue_beyond_budget(self):
        w, _ = world("none")
        rx = w.vehicles[0].receiver
        sender = w.vehicles[1].module
        now = time.time()
        for seq in range(60):
            rx.offer(Item(unsigned_frame(sender.digest, seq, now, 100.0),
                          now, "genuine", "Car 2"), now)
        rx.process(now, now, 0.1)
        self.assertEqual(rx.backlog, 0)
        self.assertEqual(rx.tracks[sender.digest].seq, 59)
        self.assertLess(rx.load, 0.1)

    def test_mbd_reason_not_counted_as_genuine_warning_loss(self):
        w, _ = world("none")
        rx = w.vehicles[0].receiver
        owner = rx.owner
        now = time.time()
        b = Beacon.build(b"\x02" * 8, 1, now, (owner.s + 100.0) % 1000.0,
                         20.0, -7.0, FLAG_EEBL)
        item = Item(b.encode(), now, "genuine", "Car 2")
        w.on_block(rx, "mbd:limits", item)
        self.assertEqual(w.blocks["mbd:limits"], 1)
        self.assertEqual(w.counters["genuine_rejected"], 0)
        self.assertEqual(w.counters["missed"], 0)

    def test_sig_off_forged_physics_report_is_rejected_by_authority(self):
        w, clock = world("none")
        w.set_defenses(layer="mbd", on=True)
        now = clock[0]
        rx = w.vehicles[0].receiver
        sender = w.vehicles[1].module
        forged = Beacon.build(sender.digest, sender.seq + 10, now,
                              w.vehicles[1].s, 90.0, 0.0, 0)
        forged.sig = KeyPair().sign(forged.body())
        rx._handle(Item(forged.encode(), now, "genuine", "Car 2"), now, now)

        self.assertEqual(w.blocks["mbd:limits"], 1)
        self.assertEqual(w.authority.rejected_reports, 1)
        self.assertEqual(w.authority.revoked, {})
        self.assertEqual(dict(w.authority.false_reports), {})
        self.assertNotIn(sender.digest, rx.tracks)
        self.assertTrue(any("Authority rejected a report" in e["text"]
                            for e in w.events))

    def test_revocation_cancels_active_brake_and_lists_digest(self):
        w, _ = world("trustlayer")
        now = time.time()
        digest = w.vehicles[1].module.digest
        w.vehicles[0].brakes[digest] = (now + 1.0, "genuine")
        seen = []
        w.authority.on_revoke.append(lambda name, digs: seen.append((name, set(digs))))

        w.authority.revoke("Car 2", "test revocation")
        self.assertNotIn(digest, w.vehicles[0].brakes)
        self.assertEqual(w.counters["revocations"], 1)
        self.assertIn(digest, w.authority.crl)
        self.assertTrue(w.snapshot()["vehicles"][1]["revoked"])
        self.assertEqual(seen, [("Car 2", {digest})])

    def test_compromise_states_reset_after_their_window(self):
        for name, car in (("compromise-fake", 3), ("compromise-ghost", 4)):
            with self.subTest(attack=name):
                w, clock = world("none")
                w.scenario(name, car)
                drive(w, clock, 0.5)
                module = w.vehicle(car).module
                if name == "compromise-fake":
                    self.assertEqual(module.compromise, "fake-brake")
                else:
                    self.assertEqual(module.compromise, "ghost")
                    self.assertIsNotNone(module.ghost_s)
                drive(w, clock, 4.0)
                self.assertIsNone(module.compromise)
                self.assertIsNone(module.ghost_s)

    def test_near_miss_counts_once_per_close_episode(self):
        w, clock = world("none")
        w.vehicles[0].s = 100.0
        w.vehicles[1].s = 106.0
        for i, v in enumerate(w.vehicles[2:]):
            v.s = 500.0 + i * 100.0
        drive(w, clock, 0.1)
        self.assertEqual(w.counters["near_miss"], 1)
        drive(w, clock, 0.2)
        self.assertEqual(w.counters["near_miss"], 1)

        w.vehicles[1].s = 400.0
        drive(w, clock, 0.1)
        self.assertFalse(w.vehicles[0].near_miss)
        self.assertEqual(w.counters["near_miss"], 1)

        w.vehicles[1].s = (w.vehicles[0].s + 6.0) % 1000.0
        drive(w, clock, 0.1)
        self.assertEqual(w.counters["near_miss"], 2)


class TestAuthorityRules(unittest.TestCase):
    def test_self_report_and_report_against_revoked_accused_ignored(self):
        w, _ = world("trustlayer")
        now = time.time()
        car = w.vehicles
        evidence = [b"x"]
        sig = car[5].module.keys.sign(
            report_body(car[5].module.digest, car[5].module.digest, "teleport", evidence))
        self.assertIsNone(w.authority.report(now, car[5].module.digest, car[5].module.digest,
                                             "teleport", evidence, sig))
        self.assertEqual(w.authority.rejected_reports, 0)

        w.authority.revoke("Car 2", "test")
        sig = car[4].module.keys.sign(
            report_body(car[4].module.digest, car[1].module.digest, "teleport", evidence))
        self.assertIsNone(w.authority.report(now, car[4].module.digest, car[1].module.digest,
                                             "teleport", evidence, sig))
        self.assertEqual(w.authority.rejected_reports, 0)
        self.assertEqual(set(w.authority.revoked), {"Car 2"})

    def test_revoked_reporter_report_is_rejected_without_false_report_count(self):
        w, _ = world("trustlayer")
        now = time.time()
        car = w.vehicles
        w.authority.revoke("Car 6", "test")
        evidence = [b"x"]
        sig = car[5].module.keys.sign(
            report_body(car[5].module.digest, car[2].module.digest, "teleport", evidence))
        self.assertIsNone(w.authority.report(now, car[5].module.digest, car[2].module.digest,
                                             "teleport", evidence, sig))
        self.assertEqual(w.authority.rejected_reports, 1)
        self.assertEqual(dict(w.authority.false_reports), {})
        self.assertNotIn("Car 3", w.authority.revoked)

    def test_provably_false_reports_accumulate_across_victims(self):
        w, clock = world("trustlayer")
        drive(w, clock, 0.3)
        liar = w.vehicles[5]
        victims = (w.vehicles[1], w.vehicles[2])
        for victim in victims:
            evidence = list(victim.module.recent)[-2:]
            self.assertEqual(len(evidence), 2)
            sig = liar.module.keys.sign(
                report_body(liar.module.digest, victim.module.digest, "teleport", evidence))
            self.assertIsNone(w.authority.report(
                clock[0], liar.module.digest, victim.module.digest, "teleport", evidence, sig))
            self.assertNotIn(victim.name, w.authority.revoked)
        self.assertEqual(w.authority.false_reports["Car 6"], 2)
        self.assertIn("Car 6", w.authority.revoked)


class TestFleetInputAndAudit(unittest.TestCase):
    def test_signed_huge_integer_latent_is_rejected(self):
        for defended in (True, False):
            with self.subTest(defended=defended):
                lab = FleetLab(seed=7)
                lab.set_defended(defended)
                rec = lab.vehicles[0].record([10 ** 400] * 8, "car", 1)
                out = lab.ingest([rec])
                self.assertEqual(out, {"accepted": 0, "quarantined": 0, "rejected": 1})
                self.assertEqual(lab.store, [])

    def test_audit_handles_missing_fields_and_non_dict_records(self):
        lab = FleetLab(seed=7)
        lab.run_round()
        lab.store[0].pop("seq", None)
        lab.store[1].pop("v", None)
        lab.store[2] = "not a record"
        self.assertEqual(lab.audit(), "4 tampered")
        self.assertTrue(any(e["level"] == "detect"
                            and "Audit found 4 tampered record(s)" in e["text"]
                            for e in lab.events))

    def test_record_signature_binds_every_signed_field(self):
        lab = FleetLab(seed=7)
        lab.set_defended(True)
        car = lab.vehicles[0]
        rec = car.record(list(lab.centers["car"]), "car", 1)
        changes = {
            "v": "Car 2",
            "seq": rec["seq"] + 1,
            "prev": "11" * 32,
            "t": rec["t"] + 1,
            "label": "empty-road",
            "latent": [x + 1 for x in rec["latent"]],
            "model": 2,
        }
        bad = [dict(rec, **{field: value}) for field, value in changes.items()]
        out = lab.ingest(bad)
        self.assertEqual(out, {"accepted": 0, "quarantined": 0, "rejected": 7})
        self.assertEqual(lab.store, [])
        self.assertEqual(lab.ingest([rec]),
                         {"accepted": 1, "quarantined": 0, "rejected": 0})

    def test_model_vote_confidence_and_serialisation(self):
        points = [([0.0] * 8, "car")] * 4 + [([0.01] * 8, "pedestrian")] * 3
        model = Model(3, points)
        self.assertEqual(model.predict([0.0] * 8), ("car", 4 / 7))
        restored = Model.from_bytes(model.to_bytes())
        self.assertEqual((restored.version, restored.points), (3, points))
        self.assertEqual(restored.predict([0.0] * 8), ("car", 4 / 7))

    def test_reset_restores_defences_and_clears_state(self):
        lab = FleetLab(seed=7)
        lab.set_defended(False)
        lab.attack("poison")
        self.assertFalse(lab.defended)
        self.assertGreater(len(lab.store), 0)
        self.assertEqual(len(lab.history), 2)

        lab.reset()
        self.assertTrue(lab.defended)
        self.assertEqual(lab.store, [])
        self.assertEqual(len(lab.quarantine), 0)
        self.assertEqual(len(lab.rejected), 0)
        self.assertEqual(lab.pending, set())
        self.assertEqual(len(lab.history), 1)
        self.assertEqual(lab.history[0]["version"], 1)
        self.assertEqual(set(lab.releases), {1})
        self.assertTrue(all(v.installed == 1 and v.seq == 0 for v in lab.vehicles))
        self.assertTrue(any("Fleet reset" in e["text"] for e in lab.events))


class TestServerBoundaries(unittest.TestCase):
    def setUp(self):
        from trustlayer.director import Director
        self.world = World(seed=1, udp=False)
        self.director = Director(self.world, sniff_port=0)
        self.app = App(self.world, self.director, FleetLab())
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.app))
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever,
                         kwargs={"poll_interval": 0.02}, daemon=True).start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.director.sniffer.stop()
        self.director.sniffer.sock.close()

    def post(self, body: str, headers: dict | None = None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            h = {"Content-Type": "application/json"}
            h.update(headers or {})
            c.request("POST", "/api/defenses", body=body, headers=h)
            r = c.getresponse()
            return r.status, json.loads(r.read())
        finally:
            c.close()

    def test_origin_port_must_match_dashboard_port(self):
        status, data = self.post('{"preset": "trustlayer"}',
                                 {"Origin": f"http://127.0.0.1:{self.port + 1}"})
        self.assertEqual((status, data["ok"]), (403, False))
        self.assertEqual(self.world.defenses_label(), "No security")

        for origin in (f"http://127.0.0.1:{self.port}", f"http://localhost:{self.port}"):
            status, data = self.post('{"preset": "trustlayer"}', {"Origin": origin})
            self.assertEqual((status, data["ok"], data["message"]),
                             (200, True, "TrustLayer"), origin)

    def test_max_body_boundary_and_over_limit(self):
        base = '{"preset": "none"}'
        exact = base + " " * (MAX_BODY - len(base))
        self.assertEqual(len(exact), MAX_BODY)
        status, data = self.post(exact)
        self.assertEqual((status, data["ok"]), (200, True))

        status, data = self.post(exact + " ")
        self.assertEqual((status, data["ok"]), (413, False))


if __name__ == "__main__":
    unittest.main()
