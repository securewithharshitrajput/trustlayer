"""Tests for TrustLayer. Run with:  python -m unittest -v

The world is stepped with a synthetic clock (no UDP, no sleeping), so the whole
suite runs in a few seconds.
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer.crypto import CertificateAuthority, KeyPair, verify  # noqa: E402
from trustlayer.fleet import FleetLab  # noqa: E402
from trustlayer.message import (BEACON_LEN, FLAG_EEBL, RING_M, Beacon, latlon_to_ring,  # noqa: E402
                                ring_to_latlon)
from trustlayer.sim import PRESETS, World, layer_of  # noqa: E402


def drive(world: World, seconds: float, clock: list) -> None:
    for _ in range(int(seconds / 0.1)):
        clock[0] += 0.1
        world.step(clock[0])


def new_world(preset: str) -> tuple[World, list]:
    w = World(seed=11, udp=False)
    w.set_defenses(preset)
    clock = [time.time()]
    w.clock = lambda: clock[0]
    drive(w, 3, clock)
    return w, clock


def layer_blocks(w: World) -> int:
    return sum(n for r, n in w.blocks.items() if layer_of(r))


class TestMessages(unittest.TestCase):
    def test_beacon_is_96_bytes_and_round_trips(self):
        k = KeyPair()
        b = Beacon.build(b"12345678", 42, time.time(), 123.4, 22.2, -7.0, FLAG_EEBL)
        b.sig = k.sign(b.body())
        data = b.encode()
        self.assertEqual(len(data), BEACON_LEN)
        self.assertEqual(BEACON_LEN, 96)
        d = Beacon.decode(data)
        self.assertAlmostEqual(d.s, 123.4, delta=0.05)
        self.assertAlmostEqual(d.accel, -7.0)
        self.assertTrue(d.eebl)
        self.assertTrue(verify(k.public, d.body(), d.sig))

    def test_ring_position_survives_lat_lon(self):
        for s in (0.5, 250.0, 499.9, 999.0):
            lat, lon = ring_to_latlon(s)
            self.assertAlmostEqual(latlon_to_ring(lat, lon) % RING_M, s, delta=0.01)


class TestCrypto(unittest.TestCase):
    def test_tampered_message_fails(self):
        k = KeyPair()
        sig = k.sign(b"brake")
        self.assertTrue(verify(k.public, b"brake", sig))
        self.assertFalse(verify(k.public, b"brakf", sig))

    def test_only_ca_signed_certificates_pass(self):
        ca, rogue = CertificateAuthority(), CertificateAuthority()
        good = ca.issue(KeyPair().public_bytes)
        bad = rogue.issue(KeyPair().public_bytes)
        self.assertTrue(ca.check(good))
        self.assertFalse(ca.check(bad))


class TestV2V(unittest.TestCase):
    def test_no_false_alarms_with_everything_on(self):
        w, clock = new_world("trustlayer")
        drive(w, 20, clock)
        w.scenario("real-brake", 1)
        drive(w, 8, clock)
        self.assertEqual(layer_blocks(w), 0, dict(w.blocks))
        self.assertEqual(w.counters["phantom"], 0)
        self.assertGreaterEqual(w.counters["genuine_warnings"], 4)
        self.assertEqual(w.counters["revocations"], 0)

    def _forged(self, w):
        lead = w.vehicles[0]
        b = Beacon.build(lead.module.digest, lead.module.seq + 1, w.clock(), lead.s + 25, lead.v, -7.0, FLAG_EEBL)
        b.sig = KeyPair().sign(b.body())
        return b.encode()

    def test_forged_brake_needs_signatures(self):
        w, clock = new_world("none")
        frame = self._forged(w)
        w.inject(frame)
        drive(w, 0.3, clock)
        self.assertGreater(w.counters["phantom"], 0)

        w, clock = new_world("baseline")
        w.inject(self._forged(w))
        drive(w, 0.3, clock)
        self.assertEqual(w.counters["phantom"], 0)
        self.assertGreater(w.blocks["bad-signature"], 0)

    def test_replay_caught_by_freshness(self):
        w, clock = new_world("baseline")
        w.set_defenses(layer="fresh", on=True)
        w.scenario("real-brake", 1)
        drive(w, 0.5, clock)
        recorded = w.last_eebl_frame
        self.assertTrue(recorded)
        drive(w, 10, clock)
        w.inject(recorded)
        drive(w, 0.3, clock)
        self.assertGreater(w.blocks["stale"], 0)

    def test_can_injection_stopped_by_sender_guard(self):
        w, clock = new_world("baseline")
        w.scenario("can-inject", 2)
        drive(w, 2, clock)
        self.assertGreater(w.counters["phantom"], 0, "signatures alone do not stop a signed lie")

        w, clock = new_world("trustlayer")
        w.scenario("can-inject", 2)
        drive(w, 4, clock)
        self.assertEqual(w.counters["phantom"], 0)
        self.assertGreater(w.blocks["guard:can-imu-mismatch"], 0)
        self.assertNotIn("Car 2", w.authority.revoked, "the innocent car must not be revoked")

    def test_hacked_module_detected_and_revoked(self):
        for name, car, check in (("compromise-fake", 3, "mbd:speed-vs-accel"), ("compromise-ghost", 4, "mbd:teleport")):
            w, clock = new_world("trustlayer")
            w.scenario(name, car)
            drive(w, 2, clock)
            self.assertEqual(w.counters["phantom"], 0, name)
            self.assertGreater(w.blocks[check], 0, name)
            self.assertIn(f"Car {car}", w.authority.revoked, name)

    def test_gnss_time_jump_is_ignored(self):
        w, _ = new_world("trustlayer")
        m = w.vehicles[4].module
        m.gnss_offset = -30.0
        now = w.clock()
        self.assertAlmostEqual(m.local_time(now), now)
        self.assertTrue(m.spoof_suspected)
        w.set_defenses(layer="time", on=False)
        self.assertAlmostEqual(m.local_time(now), now - 30.0)


class TestFleet(unittest.TestCase):
    def test_poisoning(self):
        f = FleetLab(seed=7)
        f.set_defended(False)
        f.run_round()
        f.attack("poison")
        self.assertLess(f.history[-1]["recall"]["pedestrian"], 70)

        f = FleetLab(seed=7)
        f.run_round()
        f.attack("poison")
        self.assertGreaterEqual(f.history[-1]["recall"]["pedestrian"], 90)
        self.assertGreater(len(f.quarantine), 150)

    def test_audit_tamper_and_releases(self):
        f = FleetLab(seed=7)
        f.run_round()
        f.run_round()
        self.assertEqual(f.audit(), "clean")
        self.assertEqual(f.attack("tamper-store"), "1 tampered")
        self.assertIn("rejected", f.attack("tamper-model"))
        self.assertIn("rollback", f.attack("rollback"))
        self.assertTrue(all(v.installed == 3 for v in f.vehicles))

    def test_deleted_record_breaks_chain(self):
        f = FleetLab(seed=7)
        f.attack("delete")
        self.assertTrue(any("chain broken" in e["text"] for e in f.events))


if __name__ == "__main__":
    unittest.main()
