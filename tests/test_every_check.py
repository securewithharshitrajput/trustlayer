"""Tests for every block reason in TrustLayer: one test triggering each exact
reason and one test showing a genuine message just inside the threshold passes.

Run with:  .venv/bin/python -m unittest -v
"""
import os
import sys
import time
import unittest
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer.crypto import CertificateAuthority, KeyPair, load_public  # noqa: E402
from trustlayer.message import FLAG_EEBL, Beacon, encode_cert_frame  # noqa: E402
from trustlayer.receiver import NEW_CERTS_PER_S, QUEUE_CAP, RATE_BURST  # noqa: E402
from trustlayer.sim import World  # noqa: E402


def make_world(preset: str = "trustlayer", seed: int = 11, **overrides: bool) -> tuple[World, list[float]]:
    w = World(seed=seed, udp=False)
    w.set_defenses(preset)
    for layer, on in overrides.items():
        w.set_defenses(layer=layer, on=on)
    # Start on an exact integer second so millisecond timestamps and boundaries are drift-free.
    t0 = float(int(time.time()) + 1)
    clock = [t0]
    w.clock = lambda: clock[0]
    w._last_t = t0
    drive(w, clock, 1.0)
    return w, clock


def drive(w: World, clock: list[float], seconds: float) -> None:
    steps = int(round(seconds / 0.1))
    for _ in range(steps):
        clock[0] = round(clock[0] + 0.1, 3)
        w.step(clock[0])


def enrol_sender(w: World, clock: list[float], name: str = "Car 7",
                 lifetime_s: int = 7 * 24 * 3600, in_authority: bool = True):
    kp = KeyPair()
    cert = w.authority.ca.issue(kp.public_bytes, lifetime_s=lifetime_s, now=clock[0])
    if in_authority:
        w.authority.vehicle_of[cert.digest] = name
        w.authority._keys[cert.digest] = load_public(kp.public_bytes)
    for v in w.vehicles:
        v.receiver.learn_cert(cert)
    return kp, cert


def signed_beacon(kp: KeyPair, digest: bytes, seq: int, ts: float, s: float = 100.0,
                  speed: float = 20.0, accel: float = 0.0, flags: int = 0) -> bytes:
    # Beacon.build truncates int(ts * 1000); +0.0005 rounds to the nearest millisecond.
    b = Beacon.build(digest, seq, ts + 0.0005, s, speed, accel, flags)
    b.sig = kp.sign(b.body())
    return b.encode()


class TestSignatureAndCertChecks(unittest.TestCase):
    def test_bad_signature_blocked(self):
        w, clock = make_world("trustlayer")
        _, cert = enrol_sender(w, clock)
        wrong_kp = KeyPair()
        before = Counter(w.blocks)
        w.inject(signed_beacon(wrong_kp, cert.digest, 1, round(clock[0] + 0.1, 3)))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"bad-signature": 6}))

    def test_bad_signature_valid_passes(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock)
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 1, round(clock[0] + 0.1, 3)))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())
        self.assertIn(cert.digest, w.vehicles[0].receiver.tracks)

    def test_unknown_cert_blocked(self):
        w, clock = make_world("baseline")
        kp = KeyPair()
        cert = w.authority.ca.issue(kp.public_bytes, now=clock[0])
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 1, round(clock[0] + 0.1, 3)))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"unknown-cert": 6}))

    def test_unknown_cert_learned_passes(self):
        w, clock = make_world("baseline")
        kp = KeyPair()
        cert = w.authority.ca.issue(kp.public_bytes, now=clock[0])
        before = Counter(w.blocks)
        w.inject(encode_cert_frame(cert))
        drive(w, clock, 0.1)
        w.inject(signed_beacon(kp, cert.digest, 1, round(clock[0] + 0.1, 3)))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())
        self.assertIn(cert.digest, w.vehicles[0].receiver.tracks)

    def test_bad_cert_blocked(self):
        w, clock = make_world("trustlayer")
        rogue_cert = CertificateAuthority().issue(KeyPair().public_bytes, now=clock[0])
        before = Counter(w.blocks)
        w.inject(encode_cert_frame(rogue_cert))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"bad-cert": 6}))

    def test_bad_cert_just_inside_validity_passes(self):
        w, clock = make_world("trustlayer")
        # valid_at(t) is valid_from <= t <= valid_to; test exact t == valid_to without jumping the clock.
        drive(w, clock, 0.9)
        step_t = round(clock[0] + 0.1, 3)
        cert = w.authority.ca.issue(KeyPair().public_bytes, lifetime_s=1, now=step_t - 1.0)
        self.assertEqual(cert.valid_to, int(step_t))
        before = Counter(w.blocks)
        w.inject(encode_cert_frame(cert))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())
        self.assertIn(cert.digest, w.vehicles[0].receiver.certs)

    def test_expired_cert_blocked(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock, lifetime_s=2)
        while clock[0] <= cert.valid_to:
            drive(w, clock, 0.1)
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 1, round(clock[0] + 0.1, 3)))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"expired-cert": 6}))

    def test_expired_cert_at_valid_to_passes(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock, lifetime_s=2)
        while round(clock[0] + 0.1, 3) < cert.valid_to:
            drive(w, clock, 0.1)
        step_t = round(clock[0] + 0.1, 3)
        self.assertEqual(step_t, float(cert.valid_to))
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 1, step_t))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())
        self.assertIn(cert.digest, w.vehicles[0].receiver.tracks)

    def test_revoked_blocked(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock)
        w.authority.revoke("Car 7", "test revocation")
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 1, round(clock[0] + 0.1, 3)))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"revoked": 6}))

    def test_revoked_below_report_threshold_passes(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock)
        from trustlayer.mbd import report_body
        bad_frame = signed_beacon(kp, cert.digest, 1, clock[0], speed=80.0)
        reporter = w.vehicles[0].module
        sig = reporter.keys.sign(report_body(reporter.digest, cert.digest, "limits", [bad_frame]))
        w.authority.report(clock[0], reporter.digest, cert.digest, "limits", [bad_frame], sig)
        self.assertNotIn("Car 7", w.authority.revoked)
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 2, round(clock[0] + 0.1, 3)))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())
        self.assertIn(cert.digest, w.vehicles[0].receiver.tracks)


class TestFreshnessAndQueueChecks(unittest.TestCase):
    def test_stale_blocked(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock)
        step_t = round(clock[0] + 0.1, 3)
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 1, step_t - 0.501))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"stale": 6}))

    def test_stale_just_inside_window_passes(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock)
        step_t = round(clock[0] + 0.1, 3)
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 1, round(step_t - 0.500, 3)))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())
        self.assertIn(cert.digest, w.vehicles[0].receiver.tracks)

    def test_future_blocked(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock)
        step_t = round(clock[0] + 0.1, 3)
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 1, round(step_t + 0.251, 3)))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"future": 6}))

    def test_future_just_inside_window_passes(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock)
        step_t = round(clock[0] + 0.1, 3)
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 1, round(step_t + 0.250, 3)))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())
        self.assertIn(cert.digest, w.vehicles[0].receiver.tracks)

    def test_replay_duplicate_blocked(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock)
        frame = signed_beacon(kp, cert.digest, 10, round(clock[0] + 0.1, 3))
        w.inject(frame)
        drive(w, clock, 0.1)
        before = Counter(w.blocks)
        w.inject(frame)
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"replay-duplicate": 6}))

    def test_replay_duplicate_next_seq_passes(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock)
        t1 = round(clock[0] + 0.1, 3)
        w.inject(signed_beacon(kp, cert.digest, 10, t1, s=100.0))
        drive(w, clock, 0.1)
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 11, round(t1 + 0.1, 3), s=102.0))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())

    def test_malformed_blocked(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock)
        good = signed_beacon(kp, cert.digest, 1, round(clock[0] + 0.1, 3))
        before = Counter(w.blocks)
        w.inject(good[:20])
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"malformed": 6}))

    def test_malformed_valid_frame_passes(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock)
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 1, round(clock[0] + 0.1, 3)))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())

    def test_queue_overflow_blocked(self):
        w, clock = make_world("baseline")
        kp, cert = enrol_sender(w, clock)
        # Advance 1 tick so on the next tick (_tick = 12,15,18,21,24,27) no car sends a cert frame;
        # each receiver gets 5 vehicle beacons before external frames arrive.
        drive(w, clock, 0.1)
        step_t = round(clock[0] + 0.1, 3)
        filler_needed = QUEUE_CAP - (len(w.vehicles) - 1)
        before = Counter(w.blocks)
        for i in range(filler_needed + 1):
            w.inject(signed_beacon(kp, cert.digest, i + 1, step_t, s=100.0))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"queue-overflow": 6}))

    def test_queue_overflow_at_capacity_passes(self):
        w, clock = make_world("baseline")
        kp, cert = enrol_sender(w, clock)
        drive(w, clock, 0.1)
        step_t = round(clock[0] + 0.1, 3)
        filler_needed = QUEUE_CAP - (len(w.vehicles) - 1)
        before = Counter(w.blocks)
        for i in range(filler_needed):
            w.inject(signed_beacon(kp, cert.digest, i + 1, step_t, s=100.0))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())


class TestFloodChecks(unittest.TestCase):
    def test_flood_unknown_sender_blocked(self):
        w, clock = make_world("trustlayer")
        kp = KeyPair()
        cert = w.authority.ca.issue(kp.public_bytes, now=clock[0])
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 1, round(clock[0] + 0.1, 3)))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"flood:unknown-sender": 6}))

    def test_flood_unknown_sender_known_passes(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock)
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 1, round(clock[0] + 0.1, 3)))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())

    def test_flood_rate_limit_blocked(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock)
        step_t = round(clock[0] + 0.1, 3)
        before = Counter(w.blocks)
        for i in range(int(RATE_BURST) + 1):
            w.inject(signed_beacon(kp, cert.digest, i + 1, step_t))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"flood:rate-limit": 6}))

    def test_flood_rate_limit_at_burst_passes(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock)
        step_t = round(clock[0] + 0.1, 3)
        before = Counter(w.blocks)
        for i in range(int(RATE_BURST)):
            w.inject(signed_beacon(kp, cert.digest, i + 1, step_t))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())

    def test_flood_cert_rate_blocked(self):
        w, clock = make_world("trustlayer")
        before = Counter(w.blocks)
        for _ in range(NEW_CERTS_PER_S + 1):
            cert = w.authority.ca.issue(KeyPair().public_bytes, now=clock[0])
            w.inject(encode_cert_frame(cert))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"flood:cert-rate": 6}))

    def test_flood_cert_rate_at_limit_passes(self):
        w, clock = make_world("trustlayer")
        before = Counter(w.blocks)
        for _ in range(NEW_CERTS_PER_S):
            cert = w.authority.ca.issue(KeyPair().public_bytes, now=clock[0])
            w.inject(encode_cert_frame(cert))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())


class TestModuleGuardAndTimeChecks(unittest.TestCase):
    def test_guard_can_imu_mismatch_blocked(self):
        w, clock = make_world("trustlayer")
        w.vehicles[0].module.can_inject_until = clock[0] + 0.5
        before = Counter(w.blocks)
        drive(w, clock, 0.2)
        self.assertEqual(Counter(w.blocks) - before, Counter({"guard:can-imu-mismatch": 1}))

    def test_guard_real_brake_passes(self):
        w, clock = make_world("trustlayer")
        w.scenario("real-brake", 1)
        before = Counter(w.blocks)
        drive(w, clock, 0.5)
        self.assertEqual(Counter(w.blocks) - before, Counter())
        self.assertGreater(w.counters["genuine_warnings"], 0)

    def test_time_gnss_jump_blocked(self):
        w, clock = make_world("trustlayer", fresh=False, mbd=False)
        w.vehicles[0].module.gnss_offset = 1.01
        before = Counter(w.blocks)
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"time:gnss-jump": 1}))
        self.assertTrue(w.vehicles[0].module.spoof_suspected)

    def test_time_gnss_jump_inside_threshold_passes(self):
        w, clock = make_world("trustlayer", fresh=False, mbd=False)
        w.vehicles[0].module.gnss_offset = 0.99
        before = Counter(w.blocks)
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())
        self.assertFalse(w.vehicles[0].module.spoof_suspected)


class TestMbdChecks(unittest.TestCase):
    def test_mbd_limits_blocked(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock, in_authority=False)
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 1, round(clock[0] + 0.1, 3), speed=70.01, accel=0.0))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"mbd:limits": 6}))

    def test_mbd_limits_just_inside_passes(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock, in_authority=False)
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 1, round(clock[0] + 0.1, 3), speed=70.0, accel=12.0))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())

    def test_mbd_brake_without_decel_blocked(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock, in_authority=False)
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 1, round(clock[0] + 0.1, 3),
                               speed=20.0, accel=-2.49, flags=FLAG_EEBL))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"mbd:brake-without-decel": 6}))

    def test_mbd_brake_without_decel_at_threshold_passes(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock, in_authority=False)
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 1, round(clock[0] + 0.1, 3),
                               speed=20.0, accel=-2.50, flags=FLAG_EEBL))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())

    def test_mbd_teleport_blocked(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock, in_authority=False)
        t1 = round(clock[0] + 0.1, 3)
        w.inject(signed_beacon(kp, cert.digest, 1, t1, s=100.0, speed=20.0, accel=0.0))
        drive(w, clock, 0.1)
        before = Counter(w.blocks)
        # Expected displacement in 0.1 s is 2.0 m; 10.2 m is 8.2 m off (> 8.0 m)
        w.inject(signed_beacon(kp, cert.digest, 2, round(t1 + 0.1, 3), s=110.2, speed=20.0, accel=0.0))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"mbd:teleport": 6}))

    def test_mbd_teleport_just_inside_passes(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock, in_authority=False)
        t1 = round(clock[0] + 0.1, 3)
        w.inject(signed_beacon(kp, cert.digest, 1, t1, s=100.0, speed=20.0, accel=0.0))
        drive(w, clock, 0.1)
        before = Counter(w.blocks)
        # 9.8 m displacement is 7.8 m off (<= 8.0 m)
        w.inject(signed_beacon(kp, cert.digest, 2, round(t1 + 0.1, 3), s=109.8, speed=20.0, accel=0.0))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())

    def test_mbd_speed_vs_accel_blocked(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock, in_authority=False)
        t1 = round(clock[0] + 0.1, 3)
        w.inject(signed_beacon(kp, cert.digest, 1, t1, s=100.0, speed=20.0, accel=0.0))
        drive(w, clock, 0.1)
        before = Counter(w.blocks)
        # dv/dt = 0.0, claimed accel = -3.05 -> difference 3.05 (> 3.0)
        w.inject(signed_beacon(kp, cert.digest, 2, round(t1 + 0.1, 3), s=102.0, speed=20.0, accel=-3.05))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"mbd:speed-vs-accel": 6}))

    def test_mbd_speed_vs_accel_just_inside_passes(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock, in_authority=False)
        t1 = round(clock[0] + 0.1, 3)
        w.inject(signed_beacon(kp, cert.digest, 1, t1, s=100.0, speed=20.0, accel=0.0))
        drive(w, clock, 0.1)
        before = Counter(w.blocks)
        # dv/dt = 0.0, claimed accel = -2.95 -> difference 2.95 (<= 3.0)
        w.inject(signed_beacon(kp, cert.digest, 2, round(t1 + 0.1, 3), s=102.0, speed=20.0, accel=-2.95))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())

    def test_mbd_no_slowdown_blocked(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock, in_authority=False)
        t0 = round(clock[0] + 0.1, 3)
        s = 100.0
        for k in range(10):
            ts = round(t0 + k * 0.1, 3)
            w.inject(signed_beacon(kp, cert.digest, k + 1, ts, s=s, speed=20.0, accel=-2.5, flags=FLAG_EEBL))
            drive(w, clock, 0.1)
            s += 2.0
        before = Counter(w.blocks)
        # At t0 + 1.0 s, still at 20.0 m/s (needed <= 18.5 m/s)
        w.inject(signed_beacon(kp, cert.digest, 11, round(t0 + 1.0, 3), s=s, speed=20.0, accel=-2.5, flags=FLAG_EEBL))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"mbd:no-slowdown": 6}))

    def test_mbd_no_slowdown_just_inside_passes(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock, in_authority=False)
        t0 = round(clock[0] + 0.1, 3)
        s = 100.0
        v0 = 20.0
        before = Counter(w.blocks)
        # Slow by 0.155 m/s every 0.1 s (1.55 m/s in 1.0 s, dv/dt = -1.55, within 3.0 of -2.5)
        for k in range(12):
            ts = round(t0 + k * 0.1, 3)
            v = v0 - 0.155 * k
            w.inject(signed_beacon(kp, cert.digest, k + 1, ts, s=s, speed=v, accel=-2.5, flags=FLAG_EEBL))
            drive(w, clock, 0.1)
            s += (v + (v - 0.155)) / 2 * 0.1
        self.assertEqual(Counter(w.blocks) - before, Counter())

    def test_mbd_local_distrust_blocked(self):
        w, clock = make_world("trustlayer")
        # Not in authority.vehicle_of so authority cannot CRL-revoke it; distrust lasts 10.0 s.
        kp, cert = enrol_sender(w, clock, in_authority=False)
        t_fail = round(clock[0] + 0.1, 3)
        w.inject(signed_beacon(kp, cert.digest, 1, t_fail, speed=75.0))
        drive(w, clock, 0.1)
        self.assertEqual(w.blocks["mbd:limits"], 6)
        # Advance to t_fail + 9.9 s (just inside 10.0 s distrust window)
        clock[0] = round(t_fail + 9.8, 3)
        w._last_t = clock[0]
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 2, round(t_fail + 9.9, 3), speed=20.0))
        drive(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"mbd:local-distrust": 6}))

    def test_mbd_local_distrust_after_expiry_passes(self):
        w, clock = make_world("trustlayer")
        kp, cert = enrol_sender(w, clock, in_authority=False)
        t_fail = round(clock[0] + 0.1, 3)
        w.inject(signed_beacon(kp, cert.digest, 1, t_fail, speed=75.0))
        drive(w, clock, 0.1)
        self.assertEqual(w.blocks["mbd:limits"], 6)
        # Advance to exact expiry (t_fail + 10.0 s, where distrust > now is False)
        t_expire = round(t_fail + 10.0, 3)
        clock[0] = t_expire
        w._last_t = t_expire - 0.1
        before = Counter(w.blocks)
        w.inject(signed_beacon(kp, cert.digest, 2, t_expire, speed=20.0))
        w.step(t_expire)
        self.assertEqual(Counter(w.blocks) - before, Counter())
        self.assertIn(cert.digest, w.vehicles[0].receiver.tracks)


if __name__ == "__main__":
    unittest.main()
