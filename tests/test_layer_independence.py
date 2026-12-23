"""Tests for defence-layer independence, priority ordering, reset state,
receiver rejection paths, authority evidence binding, and fleet/model edges.
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer.crypto import KeyPair  # noqa: E402
from trustlayer.fleet import CLASSES, FleetLab, Model, canonical, h  # noqa: E402
from trustlayer.mbd import Beacon, report_body  # noqa: E402
from trustlayer.message import FLAG_EEBL, encode_cert_frame  # noqa: E402
from trustlayer.receiver import COST_LOOKUP, COST_VERIFY, Item  # noqa: E402
from trustlayer.sim import World  # noqa: E402


def world(preset: str = "trustlayer", seed: int = 7) -> tuple[World, list]:
    w = World(seed=seed, udp=False)
    w.set_defenses(preset)
    clock = [time.time()]
    w.clock = lambda: clock[0]
    w._last_t = clock[0]
    return w, clock


def unsigned_frame(digest: bytes, seq: int, ts: float, s: float = 100.0,
                   flags: int = 0) -> bytes:
    b = Beacon.build(digest, seq, ts, s, 20.0, 0.0, flags)
    b.sig = b"\x00" * 64
    return b.encode()


def signed_frame(module, seq: int, ts: float, s: float) -> bytes:
    b = Beacon.build(module.digest, seq, ts, s, 20.0, 0.0, 0)
    b.sig = module.keys.sign(b.body())
    return b.encode()


class TestFloodLayerIndependence(unittest.TestCase):
    def test_flood_layer_alone_enforces_cheap_checks(self):
        w, _ = world("none")
        w.set_defenses(layer="flood", on=True)
        rx = w.vehicles[0].receiver
        sender = w.vehicles[1].module
        now = time.time()

        rx.offer(Item(b"\x00\x01", now, "forged", "attacker"), now)
        rx.offer(Item(unsigned_frame(b"\x99" * 8, 1, now), now, "forged", "outsider"), now)
        for seq in range(1, 21):
            rx.offer(Item(unsigned_frame(sender.digest, seq, now), now, "genuine", "Car 2"), now)
        rx.offer(Item(unsigned_frame(sender.digest, 21, now), now, "genuine", "Car 2"), now)

        self.assertEqual(w.blocks["malformed"], 1)
        self.assertEqual(w.blocks["flood:unknown-sender"], 1)
        self.assertEqual(w.blocks["flood:rate-limit"], 1)
        self.assertEqual(len(rx.queue), 20)

    def test_flood_layer_alone_rate_limits_new_certificates(self):
        w, _ = world("none")
        w.set_defenses(layer="flood", on=True)
        rx = w.vehicles[0].receiver
        now = time.time()
        frames = [encode_cert_frame(w.authority.ca.issue(KeyPair().public_bytes, now=now))
                  for _ in range(4)]

        for frame in frames[:3]:
            rx.offer(Item(frame, now, "genuine", "new"), now)
        rx.offer(Item(frames[3], now, "genuine", "new"), now)

        self.assertEqual(w.blocks["flood:cert-rate"], 1)
        self.assertEqual(len(rx.queue), 3)


class TestPriorityOrdering(unittest.TestCase):
    def test_hard_brake_frames_keep_fifo_order_ahead_of_normal(self):
        w, _ = world("trustlayer")
        rx = w.vehicles[0].receiver
        now = time.time()
        digest = w.vehicles[1].module.digest
        normal = unsigned_frame(digest, 1, now)
        brake1 = unsigned_frame(digest, 2, now, flags=FLAG_EEBL)
        brake2 = unsigned_frame(digest, 3, now, flags=FLAG_EEBL)

        for frame in (normal, brake1, brake2):
            rx.offer(Item(frame, now, "genuine", "Car 2"), now)

        self.assertEqual([item.data for item in rx.queue], [brake1, brake2, normal])


class TestLayerInteractions(unittest.TestCase):
    def test_mbd_layer_alone_enforces_revocation(self):
        w, clock = world("none")
        w.set_defenses(layer="mbd", on=True)
        now = clock[0]
        victim = w.vehicles[1]
        w.authority.revoke("Car 2", "test revocation")
        rx = w.vehicles[0].receiver
        frame = unsigned_frame(victim.module.digest, victim.module.seq + 1, now, victim.s)

        rx.offer(Item(frame, now, "genuine", "Car 2"), now)
        rx.process(now, now, 0.1)

        self.assertEqual(w.blocks["revoked"], 1)
        self.assertEqual(w.counters["genuine_rejected"], 0)
        self.assertNotIn(victim.module.digest, rx.tracks)


class TestWorldReset(unittest.TestCase):
    def test_build_clears_last_frame_shown_in_snapshot(self):
        w, clock = world("baseline")
        for _ in range(2):
            clock[0] += 0.1
            w.step(clock[0])
        before = w.snapshot()["frame"]
        self.assertGreater(before["len"], 0)

        w.build()
        after = w.snapshot()["frame"]
        self.assertEqual((after["hex"], after["len"]), ("", 0))


class TestReceiverRejectionPaths(unittest.TestCase):
    def test_unknown_cert_and_bad_signature_reasons_and_costs(self):
        w, _ = world("baseline")
        rx = w.vehicles[0].receiver
        now = time.time()

        unknown_digest = b"\x99" * 8
        unknown = Item(unsigned_frame(unknown_digest, 1, now), now, "genuine", "outsider")
        cost = rx._handle(unknown, now, now)
        self.assertAlmostEqual(cost, COST_LOOKUP)
        self.assertEqual(w.blocks["unknown-cert"], 1)
        self.assertNotIn(unknown_digest, rx.tracks)

        sender = w.vehicles[1].module
        b = Beacon.build(sender.digest, sender.seq + 1, now, w.vehicles[1].s, 20.0, 0.0, 0)
        b.sig = KeyPair().sign(b.body())
        bad = Item(b.encode(), now, "genuine", "Car 2")
        cost = rx._handle(bad, now, now)
        self.assertAlmostEqual(cost, COST_LOOKUP + COST_VERIFY)
        self.assertEqual(w.blocks["bad-signature"], 1)
        self.assertNotIn(sender.digest, rx.tracks)


class TestAuthorityEvidenceBinding(unittest.TestCase):
    def test_evidence_from_another_vehicle_is_rejected_without_false_report(self):
        w, _ = world("trustlayer")
        now = time.time()
        reporter = w.vehicles[2].module
        accused = w.vehicles[1].module
        other = w.vehicles[3].module
        evidence = [signed_frame(other, 1, now, w.vehicles[3].s),
                    signed_frame(other, 2, now + 0.1, w.vehicles[3].s)]
        sig = reporter.keys.sign(
            report_body(reporter.digest, accused.digest, "teleport", evidence))

        self.assertIsNone(w.authority.report(
            now, reporter.digest, accused.digest, "teleport", evidence, sig))
        self.assertEqual(w.authority.rejected_reports, 1)
        self.assertEqual(dict(w.authority.false_reports), {})
        self.assertNotIn("Car 2", w.authority.revoked)
        self.assertTrue(any("evidence is not signed by Car 2" in e["text"] for e in w.events))


class TestFleetShapeAndModelEdges(unittest.TestCase):
    @staticmethod
    def _signed(car, **overrides):
        body = {
            "v": car.name, "seq": car.seq + 1, "prev": car.head, "t": round(time.time(), 3),
            "label": "car", "latent": [0.0] * 8, "model": 1,
        }
        body.update(overrides)
        data = canonical(body)
        return dict(body, hash=h(data), sig=car.keys.sign(data).hex())

    def test_signed_bad_timestamp_and_model_are_rejected(self):
        cases = [
            ("t-nan", {"t": float("nan")}),
            ("t-text", {"t": "yesterday"}),
            ("t-negative", {"t": -1.0}),
            ("model-text", {"model": "v1"}),
            ("model-bool", {"model": True}),
            ("model-negative", {"model": -1}),
        ]
        for defended in (True, False):
            with self.subTest(defended=defended):
                lab = FleetLab(seed=7)
                lab.set_defended(defended)
                car = lab.vehicles[0]
                for name, overrides in cases:
                    with self.subTest(case=name):
                        rec = self._signed(car, **overrides)
                        out = lab.ingest([rec])
                        self.assertEqual(out, {"accepted": 0, "quarantined": 0, "rejected": 1})
                        self.assertEqual(lab.store, [])
                        if defended:
                            self.assertIn("out of range", lab.rejected[-1]["why"])
                good = car.record(list(lab.centers["car"]), "car", car.installed)
                self.assertEqual(lab.ingest([good]),
                                 {"accepted": 1, "quarantined": 0, "rejected": 0})

    def test_model_evaluate_handles_missing_classes_and_empty_test(self):
        model = Model(2, [([0.0] * 8, "car")] * 3)
        result = model.evaluate([([0.0] * 8, "car")])
        self.assertEqual(result["accuracy"], 100)
        self.assertEqual(set(result["recall"]), set(CLASSES))
        for label in CLASSES:
            self.assertEqual(result["recall"][label], 100 if label == "car" else 0)

        empty = model.evaluate([])
        self.assertEqual(empty["accuracy"], 0)
        self.assertEqual(empty["recall"], {label: 0 for label in CLASSES})


if __name__ == "__main__":
    unittest.main()
