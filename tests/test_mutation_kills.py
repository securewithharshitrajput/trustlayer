"""Tests that kill the mutants which survived mutation testing of mbd.py, authority.py,
receiver.py, module.py and fleet.py (see docs/MUTATION_TESTING.md).

Each test pins one exact boundary or branch, so a one-character change to the code fails it.

Run with:  .venv/bin/python -m unittest tests/test_mutation_kills.py -v
"""
from __future__ import annotations

import math
import os
import random
import sys
import time
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer.authority import Authority  # noqa: E402
from trustlayer.crypto import KeyPair  # noqa: E402
from trustlayer.fleet import canonical, CLASSES, FleetLab, FleetVehicle, h, Model  # noqa: E402
from trustlayer.mbd import evidence_problem, MAX_RUN, plausibility, report_body, Track, track_after  # noqa: E402
from trustlayer.message import Beacon, BEACON_LEN, BODY_LEN, encode_cert_frame, FLAG_EEBL, RING_M, T_BEACON  # noqa: E402
from trustlayer.module import Module  # noqa: E402
from trustlayer.receiver import Item, Receiver  # noqa: E402


def _beacon(kp: KeyPair, digest: bytes, seq: int, ts_ms: int, s: float = 100.0,
            speed: float = 20.0, accel: float = 0.0, flags: int = 0) -> tuple[Beacon, bytes]:
    b = Beacon.build(digest, seq, (ts_ms + 0.5) / 1000.0, s, speed, accel, flags)
    b.sig = kp.sign(b.body())
    raw = b.encode()
    return Beacon.decode(raw), raw


def _enrol(auth: Authority, name: str) -> tuple[KeyPair, bytes]:
    kp = KeyPair()
    cert = auth.enrol(name, kp.public_bytes)
    return kp, cert.digest


def _submit_report(auth: Authority, t: float, reporter_kp: KeyPair, reporter_digest: bytes,
                   accused_digest: bytes, check: str, evidence: list[bytes],
                   sign_kp: KeyPair | None = None) -> str | None:
    signer = sign_kp or reporter_kp
    sig = signer.sign(report_body(reporter_digest, accused_digest, check, evidence))
    return auth.report(t, reporter_digest, accused_digest, check, evidence, sig)


class TestMbdMutants(unittest.TestCase):
    def test_max_run_caps_track_frames_and_evidence_length(self):
        kp = KeyPair()
        digest = b"12345678"
        prev: Track | None = None
        beacons: list[Beacon] = []
        for i in range(MAX_RUN + 5):
            b, raw = _beacon(kp, digest, i + 1, (i + 1) * 100, s=100.0 + i * 2.0,
                             speed=20.0 - i * 0.25, accel=-2.5, flags=FLAG_EEBL)
            beacons.append(b)
            prev = track_after(prev, b, raw)
        self.assertIsNotNone(prev)
        self.assertEqual(len(prev.frames), 60)
        self.assertIsNone(evidence_problem(beacons[:MAX_RUN + 1]))
        self.assertEqual(evidence_problem(beacons[:MAX_RUN + 2]), "wrong amount of evidence")

    def test_limits_accel_boundary(self):
        kp = KeyPair()
        for accel in (12.01, -12.01):
            b, _ = _beacon(kp, b"12345678", 1, 100, speed=20.0, accel=accel)
            res = plausibility(None, b)
            self.assertIsNotNone(res, accel)
            self.assertEqual(res[0], "limits")

    def test_teleport_dt_window_boundaries(self):
        kp = KeyPair()
        digest = b"12345678"
        cases = (
            (19, None),
            (20, "teleport"),
            (1900, "teleport"),
            (2000, "teleport"),
            (2100, None),
        )
        for ts_ms, want in cases:
            b, _ = _beacon(kp, digest, 3, ts_ms, s=100.0, speed=0.0, accel=0.0)
            prev = Track(ts=0.0, s=b.s - 20.0, speed=0.0, accel=0.0, eebl=False, seq=1)
            res = plausibility(prev, b)
            if want is None:
                self.assertIsNone(res, ts_ms)
            else:
                self.assertIsNotNone(res, ts_ms)
                self.assertEqual(res[0], want)

    def test_teleport_exact_threshold_and_detail_ms(self):
        kp = KeyPair()
        b, _ = _beacon(kp, b"12345678", 3, 100, s=100.0, speed=0.0, accel=0.0)
        at_limit = Track(ts=0.0, s=b.s - 8.0, speed=0.0, accel=0.0, eebl=False, seq=1)
        self.assertIsNone(plausibility(at_limit, b))

        over_limit = Track(ts=0.0, s=b.s - 20.0, speed=0.0, accel=0.0, eebl=False, seq=1)
        res = plausibility(over_limit, b)
        self.assertIsNotNone(res)
        self.assertEqual(res[0], "teleport")
        self.assertIn("100 ms", res[1])

    def test_speed_vs_accel_dt_window_boundaries(self):
        kp = KeyPair()
        digest = b"12345678"
        cases = (
            (19, None),
            (20, "speed-vs-accel"),
            (340, "speed-vs-accel"),
            (350, "speed-vs-accel"),
            (360, None),
        )
        for ts_ms, want in cases:
            b, _ = _beacon(kp, digest, 2, ts_ms, s=100.0, speed=0.0, accel=5.0)
            prev = Track(ts=0.0, s=b.s, speed=0.0, accel=0.0, eebl=False, seq=1)
            res = plausibility(prev, b)
            if want is None:
                self.assertIsNone(res, ts_ms)
            else:
                self.assertIsNotNone(res, ts_ms)
                self.assertEqual(res[0], want)

    def test_speed_vs_accel_exact_threshold(self):
        kp = KeyPair()
        b, _ = _beacon(kp, b"12345678", 2, 100, s=100.0, speed=20.0, accel=3.0)
        prev = Track(ts=0.0, s=b.s, speed=20.0, accel=0.0, eebl=False, seq=1)
        self.assertIsNone(plausibility(prev, b))

    def test_no_slowdown_threshold_and_detail(self):
        kp = KeyPair()
        digest = b"12345678"
        b_ok, _ = _beacon(kp, digest, 2, 1000, s=100.0, speed=18.5, accel=-2.5, flags=FLAG_EEBL)
        prev_ok = Track(ts=0.9, s=b_ok.s, speed=18.6, accel=-2.5, eebl=True, seq=1, eebl_since=0.0, eebl_v0=20.0)
        self.assertIsNone(plausibility(prev_ok, b_ok))

        b_bad, _ = _beacon(kp, digest, 2, 1000, s=100.0, speed=18.6, accel=-2.5, flags=FLAG_EEBL)
        prev_bad = Track(ts=0.9, s=b_bad.s, speed=18.7, accel=-2.5, eebl=True, seq=1, eebl_since=0.0, eebl_v0=20.0)
        res_bad = plausibility(prev_bad, b_bad)
        self.assertIsNotNone(res_bad)
        self.assertEqual(res_bad[0], "no-slowdown")

        b_msg, _ = _beacon(kp, digest, 2, 101000, s=100.0, speed=19.5, accel=-2.5, flags=FLAG_EEBL)
        prev_msg = Track(ts=100.9, s=b_msg.s, speed=19.5, accel=-2.5, eebl=True, seq=1, eebl_since=100.0, eebl_v0=20.0)
        res_msg = plausibility(prev_msg, b_msg)
        self.assertIsNotNone(res_msg)
        self.assertEqual(res_msg[0], "no-slowdown")
        self.assertIn("for 1.0 s", res_msg[1])
        self.assertIn("fell only 0.5 m/s", res_msg[1])

    def test_evidence_problem_dt_window_boundaries(self):
        kp = KeyPair()
        digest = b"12345678"
        a, _ = _beacon(kp, digest, 1, 0)
        cases = (
            (29, "evidence is not an unbroken run of messages"),
            (30, None),
            (290, None),
            (300, None),
            (310, "evidence is not an unbroken run of messages"),
        )
        for ts_ms, want in cases:
            b, _ = _beacon(kp, digest, 2, ts_ms)
            self.assertEqual(evidence_problem([a, b]), want, ts_ms)

    def test_report_body_check_field_length_and_truncation(self):
        reporter = b"R" * 8
        accused = b"A" * 8
        short_body = report_body(reporter, accused, "y" * 30, [])
        self.assertEqual(len(short_body), 85)
        self.assertEqual(short_body[21:53], b"y" * 30 + b"\0\0")

        long_body = report_body(reporter, accused, "z" * 35, [])
        self.assertEqual(len(long_body), 85)
        self.assertEqual(long_body[21:53], b"z" * 32)


class TestAuthorityMutants(unittest.TestCase):
    def test_default_defenses_enforce_sig_and_mbd(self):
        auth = Authority()
        acc_kp, acc_d = _enrol(auth, "Car 1")
        rep_kp, rep_d = _enrol(auth, "Car 2")
        other_kp = KeyPair()
        _, clean_frame = _beacon(acc_kp, acc_d, 1, 1000, speed=20.0, accel=0.0)

        self.assertIsNone(_submit_report(auth, 1.0, rep_kp, rep_d, acc_d, "limits", [clean_frame], sign_kp=other_kp))
        self.assertEqual(auth.rejected_reports, 1)
        self.assertEqual(auth.false_reports["Car 2"], 0)

        self.assertIsNone(_submit_report(auth, 1.1, rep_kp, rep_d, acc_d, "limits", [clean_frame]))
        self.assertEqual(auth.rejected_reports, 2)
        self.assertEqual(auth.false_reports["Car 2"], 1)

    def test_callbacks_invoked_and_rejection_event_text(self):
        events: list[tuple[str, str]] = []
        rejects: list[str] = []
        auth = Authority(on_event=lambda lvl, txt: events.append((lvl, txt)), on_reject=rejects.append)
        acc_kp, acc_d = _enrol(auth, "Car 1")
        rep_kp, rep_d = _enrol(auth, "Car 2")
        _, clean_frame = _beacon(acc_kp, acc_d, 1, 1000, speed=20.0, accel=0.0)

        _submit_report(auth, 1.0, rep_kp, rep_d, acc_d, "limits", [clean_frame], sign_kp=KeyPair())
        self.assertEqual(rejects, ["mbd:report-rejected"])
        self.assertEqual(len(events), 1)
        self.assertIn("from an unverified sender against Car 1", events[-1][1])

        _submit_report(auth, 1.1, rep_kp, rep_d, acc_d, "limits", [b"not-a-beacon"])
        self.assertEqual(auth.rejected_reports, 2)
        self.assertEqual(auth.false_reports["Car 2"], 0)
        self.assertEqual(len(rejects), 2)
        self.assertEqual(len(events), 2)
        self.assertIn("from Car 2 against Car 1", events[-1][1])

    def test_unenrolled_and_revoked_reporters_rejected(self):
        auth = Authority()
        acc_kp, acc_d = _enrol(auth, "Car 1")
        rep1_kp, rep1_d = _enrol(auth, "Car 2")
        rep2_kp, rep2_d = _enrol(auth, "Car 3")
        _, bad_frame = _beacon(acc_kp, acc_d, 1, 1000, speed=80.0, accel=0.0)

        rogue_kp = KeyPair()
        self.assertIsNone(_submit_report(auth, 1.0, rogue_kp, b"unknown!", acc_d, "limits", [bad_frame]))
        self.assertEqual(auth.rejected_reports, 1)

        auth.revoke("Car 2", "previously revoked")
        self.assertIsNone(_submit_report(auth, 1.1, rep1_kp, rep1_d, acc_d, "limits", [bad_frame]))
        self.assertEqual(auth.rejected_reports, 2)
        self.assertIsNone(_submit_report(auth, 1.2, rep2_kp, rep2_d, acc_d, "limits", [bad_frame]))
        self.assertNotIn("Car 1", auth.revoked)

    def test_report_window_boundaries(self):
        for dt, should_revoke in ((5.8, True), (6.0, True), (6.2, False)):
            with self.subTest(dt=dt):
                auth = Authority()
                acc_kp, acc_d = _enrol(auth, "Car 1")
                r1_kp, r1_d = _enrol(auth, "Car 2")
                r2_kp, r2_d = _enrol(auth, "Car 3")
                _, bad_frame = _beacon(acc_kp, acc_d, 1, 1000, speed=80.0, accel=0.0)

                self.assertIsNone(_submit_report(auth, 10.0, r1_kp, r1_d, acc_d, "limits", [bad_frame]))
                res = _submit_report(auth, 10.0 + dt, r2_kp, r2_d, acc_d, "limits", [bad_frame])
                if should_revoke:
                    self.assertEqual(res, "Car 1")
                    self.assertIn("Car 1", auth.revoked)
                else:
                    self.assertIsNone(res)
                    self.assertNotIn("Car 1", auth.revoked)


def _make_beacon(kp: KeyPair, digest: bytes, seq: int, ts: float, s: float = 100.0,
                 speed: float = 20.0, accel: float = 0.0, flags: int = 0) -> bytes:
    b = Beacon.build(digest, seq, ts + 0.0005, s, speed, accel, flags)
    b.sig = kp.sign(b.body())
    return b.encode()


def _make_receiver(defenses: dict | None = None, owner_s: float = 50.0):
    auth = Authority()
    owner_mod = SimpleNamespace(digest=b"OWN00001", keys=KeyPair())
    owner = SimpleNamespace(name="Car 1", s=owner_s, module=owner_mod, cancel_brake=lambda d: None)
    blocks: list[str] = []
    reacts: list[bytes] = []
    events: list[tuple[str, str]] = []
    d = dict(defenses) if defenses is not None else {
        "sig": True, "fresh": True, "mbd": True, "flood": True, "guard": True, "time": True,
    }
    rec = Receiver(
        owner, auth, d,
        block=lambda r, reason, item: blocks.append(reason),
        react=lambda r, digest, item, now: reacts.append(digest),
        event=lambda lvl, txt: events.append((lvl, txt)),
    )
    return rec, auth, blocks, reacts, events


def _enrol_sender(auth: Authority, rec: Receiver | None = None, name: str = "Car 2") -> tuple[KeyPair, object]:
    kp = KeyPair()
    cert = auth.enrol(name, kp.public_bytes)
    if rec is not None:
        rec.learn_cert(cert)
    return kp, cert


def _make_module(defenses: dict | None = None, seed: int = 2, index: int = 0):
    auth = Authority()
    events: list[tuple[str, str]] = []
    blocks: list[str] = []
    d = dict(defenses) if defenses is not None else {"guard": True, "time": True}
    mod = Module("Car 1", index, auth, d,
                 event=lambda lvl, txt: events.append((lvl, txt)),
                 block=blocks.append,
                 rng=random.Random(seed))
    return mod, auth, events, blocks


class TestReceiverMutants(unittest.TestCase):
    def test_budget_and_cost_constants_reflected_in_load_and_backlog(self):
        # BUDGET_PER_S=400 -> budget=40.0 at dt=0.1; COST_LOOKUP=0.2, COST_VERIFY=1.0, COST_CERT=4.0
        rec, auth, blocks, _, _ = _make_receiver()
        kp, cert = _enrol_sender(auth, rec)
        t = float(int(time.time()))

        # 1 new cert -> cost 4.0 -> load 4.0 / 40.0 = 0.1
        new_kp = KeyPair()
        new_cert = auth.enrol("Car 3", new_kp.public_bytes)
        rec.offer(Item(encode_cert_frame(new_cert), t, "genuine", "Car 3"), t)
        rec.process(t, t, 0.1)
        self.assertAlmostEqual(rec.load, 0.1, places=6)

        # 1 unknown-cert beacon (with flood off so it reaches _handle) -> cost 0.2 -> load 0.005
        rec.defenses["flood"] = False
        rogue_kp = KeyPair()
        rogue_cert = auth.ca.issue(rogue_kp.public_bytes, now=t)
        rec.offer(Item(_make_beacon(rogue_kp, rogue_cert.digest, 1, t), t, "forge", "att"), t)
        rec.process(t, t, 0.1)
        self.assertAlmostEqual(rec.load, 0.005, places=6)
        self.assertEqual(blocks, ["unknown-cert"])

        # 1 valid beacon -> cost 0.2 + 1.0 = 1.2 -> load 1.2 / 40.0 = 0.03
        rec.offer(Item(_make_beacon(kp, cert.digest, 1, t), t, "genuine", "Car 2"), t)
        rec.process(t, t, 0.1)
        self.assertAlmostEqual(rec.load, 0.03, places=6)

        # 35 valid beacons at dt=0.1: budget=40.0 allows 34 (used=40.8 >= 40.0), leaving 1 in backlog
        for i in range(35):
            rec.offer(Item(_make_beacon(kp, cert.digest, 10 + i, t, s=100.0 + i * 0.2), t, "genuine", "Car 2"), t)
        rec.process(t, t, 0.1)
        self.assertEqual(rec.backlog, 1)
        self.assertEqual(rec.load, 1.0)

    def test_queue_cap_exact_boundary_300(self):
        rec, auth, blocks, _, _ = _make_receiver({"sig": True, "fresh": False, "mbd": False, "flood": False})
        kp, cert = _enrol_sender(auth, rec)
        t = float(int(time.time()))
        for i in range(300):
            rec.offer(Item(_make_beacon(kp, cert.digest, i + 1, t), t, "genuine", "Car 2"), t)
        self.assertEqual(len(rec.queue), 300)
        self.assertEqual(blocks, [])
        rec.offer(Item(_make_beacon(kp, cert.digest, 301, t), t, "genuine", "Car 2"), t)
        self.assertEqual(blocks, ["queue-overflow"])
        self.assertEqual(len(rec.queue), 300)

    def test_react_range_exact_250m(self):
        rec, auth, blocks, reacts, _ = _make_receiver({"sig": True, "fresh": True, "mbd": False, "flood": False},
                                                      owner_s=50.0)
        kp, cert = _enrol_sender(auth, rec)
        t = float(int(time.time()))
        # 250.2 m ahead (> 250.0, < 275.0) -> no reaction
        rec.offer(Item(_make_beacon(kp, cert.digest, 1, t, s=300.2, accel=-5.0, flags=FLAG_EEBL), t, "genuine", "C2"), t)
        rec.process(t, t, 0.1)
        self.assertEqual(reacts, [])
        # 249.9 m ahead (> 225.0, <= 250.0) -> reaction
        rec.offer(Item(_make_beacon(kp, cert.digest, 2, t + 0.1, s=299.9, accel=-5.0, flags=FLAG_EEBL),
                       t + 0.1, "genuine", "C2"), t + 0.1)
        rec.process(t + 0.1, t + 0.1, 0.1)
        self.assertEqual(reacts, [cert.digest])
        self.assertEqual(blocks, [])

    def test_self_echo_ignored_and_non_beacon_with_own_digest_blocked(self):
        rec, _, blocks, _, _ = _make_receiver()
        own_digest = rec.owner.module.digest
        own_frame = _make_beacon(rec.owner.module.keys, own_digest, 1, 100.0)
        rec.offer(Item(own_frame, 100.0, "genuine", "Car 1"), 100.0)
        self.assertEqual(len(rec.queue), 0)
        self.assertEqual(blocks, [])

        # Non-beacon frame whose bytes [1:9] happen to match own_digest must NOT be ignored
        bad_frame = bytes([99]) + own_digest + b"\x00" * (BEACON_LEN - 9)
        rec.offer(Item(bad_frame, 100.0, "forge", "att"), 100.0)
        self.assertEqual(blocks, ["malformed"])

    def test_rate_burst_rate_per_s_and_sub_unit_token_threshold(self):
        rec, auth, blocks, _, _ = _make_receiver()
        kp, cert = _enrol_sender(auth, rec)
        t = float(int(time.time()))
        for i in range(20):
            rec.offer(Item(_make_beacon(kp, cert.digest, i + 1, t), t, "genuine", "Car 2"), t)
        self.assertEqual(blocks, [])
        self.assertEqual(len(rec.queue), 20)

        # 21st frame exceeds RATE_BURST=20
        rec.offer(Item(_make_beacon(kp, cert.digest, 21, t), t, "genuine", "Car 2"), t)
        self.assertEqual(blocks, ["flood:rate-limit"])

        # Advance by dt giving 0.95 tokens (< 1.0, >= 0.9) -> still rate-limited
        t_sub = t + 0.95 / 15.0
        rec.offer(Item(_make_beacon(kp, cert.digest, 22, t_sub), t_sub, "genuine", "Car 2"), t_sub)
        self.assertEqual(blocks, ["flood:rate-limit", "flood:rate-limit"])

        # Advance by 1.0 s from t_sub -> refills 15.0 tokens (total 15.95 -> 15 frames pass, 16th blocked)
        t_refill = t_sub + 1.0
        rec.queue.clear()
        blocks.clear()
        for i in range(15):
            rec.offer(Item(_make_beacon(kp, cert.digest, 30 + i, t_refill), t_refill, "genuine", "Car 2"), t_refill)
        self.assertEqual(blocks, [])
        self.assertEqual(len(rec.queue), 15)
        rec.offer(Item(_make_beacon(kp, cert.digest, 50, t_refill), t_refill, "genuine", "Car 2"), t_refill)
        self.assertEqual(blocks, ["flood:rate-limit"])

    def test_hard_brake_priority_checks_flags_byte_not_sig(self):
        rec, auth, blocks, _, _ = _make_receiver()
        kp, cert = _enrol_sender(auth, rec)
        t = float(int(time.time()))
        # Find a normal beacon where sig[1] (index BODY_LEN+1) has bit 0 SET
        normal_frame = None
        for seq in range(1, 200):
            f = _make_beacon(kp, cert.digest, seq, t, flags=0)
            if f[BODY_LEN + 1] & 0x01:
                normal_frame = f
                break
        # Find an EEBL beacon where sig[1] (index BODY_LEN+1) has bit 0 CLEAR
        eebl_frame = None
        for seq in range(200, 400):
            f = _make_beacon(kp, cert.digest, seq, t, accel=-5.0, flags=FLAG_EEBL)
            if not (f[BODY_LEN + 1] & 0x01):
                eebl_frame = f
                break
        self.assertIsNotNone(normal_frame)
        self.assertIsNotNone(eebl_frame)

        rec.offer(Item(normal_frame, t, "genuine", "Car 2"), t)
        rec.offer(Item(eebl_frame, t, "genuine", "Car 2"), t)
        self.assertEqual(blocks, [])
        self.assertEqual(len(rec.queue), 2)
        self.assertEqual(rec.queue[0].data, eebl_frame)
        self.assertEqual(rec.queue[1].data, normal_frame)

    def test_cert_rate_window_strict_1s_expiry(self):
        rec, auth, blocks, _, _ = _make_receiver()
        t = float(int(time.time()))
        for i in range(3):
            c = auth.ca.issue(KeyPair().public_bytes, now=t)
            rec.offer(Item(encode_cert_frame(c), t, "genuine", f"C{i}"), t)
        self.assertEqual(blocks, [])

        # At exact t + 1.0 (now - t0 == 1.0, not > 1.0), old certs must NOT expire
        c_eq = auth.ca.issue(KeyPair().public_bytes, now=t + 1.0)
        rec.offer(Item(encode_cert_frame(c_eq), t + 1.0, "genuine", "Ceq"), t + 1.0)
        self.assertEqual(blocks, ["flood:cert-rate"])

        # At t + 1.05 (now - t0 == 1.05 > 1.0), old certs expire and new cert is queued
        c_ok = auth.ca.issue(KeyPair().public_bytes, now=t + 1.05)
        rec.offer(Item(encode_cert_frame(c_ok), t + 1.05, "genuine", "Cok"), t + 1.05)
        self.assertEqual(len(blocks), 1)
        self.assertEqual(rec.queue[-1].data, encode_cert_frame(c_ok))


class TestModuleMutants(unittest.TestCase):
    def test_init_seq_range_and_sensor_noise_exact(self):
        mod, _, _, _ = _make_module(seed=2, index=0)
        r_exp = random.Random(2)
        exp_seq = r_exp.randrange(0, 0xFFFF)
        self.assertGreaterEqual(exp_seq, 58982)
        self.assertEqual(mod.seq, exp_seq)

        exp_imu = r_exp.gauss(0, 0.15)
        exp_gnss = r_exp.gauss(0, 0.3)
        frames = mod.sense_and_emit(100.0, s=200.0, v=20.0, a=-1.0)
        self.assertEqual(len(frames), 1)
        b = Beacon.decode(frames[0][0])
        self.assertEqual(b.seq, (exp_seq + 1) & 0xFFFF)
        self.assertAlmostEqual(b.accel, round(-1.0 + exp_imu, 2), places=2)
        self.assertAlmostEqual(b.s, (200.0 + exp_gnss) % RING_M, delta=0.015)

    def test_tick_emits_cert_every_10_calls(self):
        mod, _, _, _ = _make_module(seed=2, index=0)
        counts = [len(mod.sense_and_emit(100.0 + i * 0.1, 100.0, 20.0, 0.0)) for i in range(10)]
        self.assertEqual(counts, [1] * 9 + [2])

    def test_time_jump_exact_1s_threshold_allowed(self):
        mod, _, events, blocks = _make_module(seed=2)
        self.assertFalse(mod.spoof_suspected)
        mod.gnss_offset = 1.0
        self.assertAlmostEqual(mod.local_time(100.0), 101.0)
        self.assertFalse(mod.spoof_suspected)
        self.assertEqual(events, [])
        self.assertEqual(blocks, [])

    def test_eebl_brake_pct_speed_and_injection_end_boundaries(self):
        mod, _, _, _ = _make_module(defenses={"guard": False, "time": True}, seed=0)
        # math.nextafter(-5.4, 0.0) gives can_brake == 60.0 exactly -> EEBL True
        frames_at = mod.sense_and_emit(100.0, 100.0, 20.0, math.nextafter(-5.4, 0.0))
        self.assertTrue(Beacon.decode(frames_at[-1][0]).eebl)

        # a = -5.0 -> can_brake = 55.56% < 60.0% -> EEBL False
        frames_below = mod.sense_and_emit(100.1, 102.0, 20.0, -5.0)
        self.assertFalse(Beacon.decode(frames_below[-1][0]).eebl)

        # can_speed == 3.0 -> EEBL False; can_speed == 3.1 -> EEBL True
        self.assertFalse(Beacon.decode(mod.sense_and_emit(100.2, 104.0, 3.0, -9.0)[-1][0]).eebl)
        self.assertTrue(Beacon.decode(mod.sense_and_emit(100.3, 105.0, 3.1, -9.0)[-1][0]).eebl)

        # wall == can_inject_until -> NOT injected
        mod.can_inject_until = 101.0
        self.assertFalse(Beacon.decode(mod.sense_and_emit(101.0, 106.0, 20.0, 0.0)[-1][0]).eebl)

        # injected=True, guard=False, a == -3.0 (not > -3.0) -> truth is "genuine"
        mod.can_inject_until = 102.0
        frames_truth = mod.sense_and_emit(101.5, 107.0, 20.0, -3.0)
        self.assertTrue(Beacon.decode(frames_truth[-1][0]).eebl)
        self.assertEqual(frames_truth[-1][1], "genuine")

    def test_sender_guard_imu_thresholds_alert_window_and_single_event(self):
        # seed=0: first gauss(0, 0.15) == g1 allows exact -3.0, -2.85, -3.15
        r_exp = random.Random(0)
        r_exp.randrange(0, 0xFFFF)
        g1 = r_exp.gauss(0, 0.15)

        mod0, _, _, _ = _make_module(seed=0)
        mod0.can_inject_until = 200.0
        # imu_accel == -3.0 (not > -3.0) -> guard does NOT suppress EEBL
        f0 = mod0.sense_and_emit(100.0, 100.0, 20.0, -3.0 - g1)
        self.assertTrue(Beacon.decode(f0[-1][0]).eebl)

        # imu_accel == -3.15 (not > -3.0, > -3.3) -> guard does NOT suppress EEBL
        mod1, _, _, _ = _make_module(seed=0)
        mod1.can_inject_until = 200.0
        f1 = mod1.sense_and_emit(100.0, 100.0, 20.0, -3.15 - g1)
        self.assertTrue(Beacon.decode(f1[-1][0]).eebl)

        # imu_accel == -2.85 (> -3.0, < -2.7) -> guard suppresses EEBL, sets alert +1.5s, logs once
        mod2, _, events, blocks = _make_module(seed=0)
        mod2.can_inject_until = 200.0
        f2 = mod2.sense_and_emit(100.0, 100.0, 20.0, -2.85 - g1)
        self.assertFalse(Beacon.decode(f2[-1][0]).eebl)
        self.assertAlmostEqual(mod2.guard_alert_until, 101.5)
        self.assertEqual(len(events), 1)
        self.assertEqual(blocks, ["guard:can-imu-mismatch"])

        # Second consecutive mismatch tick must NOT emit a second event/block
        mod2.sense_and_emit(100.1, 102.0, 20.0, 0.0)
        self.assertEqual(len(events), 1)
        self.assertEqual(blocks, ["guard:can-imu-mismatch"])

    def test_compromise_reported_accel_and_ghost_position(self):
        mod_fake, _, _, _ = _make_module(seed=2)
        mod_fake.compromise = "fake-brake"
        f_fake = mod_fake.sense_and_emit(100.0, 100.0, 20.0, 0.0)[-1][0]
        b_fake = Beacon.decode(f_fake)
        self.assertTrue(b_fake.eebl)
        self.assertAlmostEqual(b_fake.accel, -8.0, places=2)

        mod_ghost, _, _, _ = _make_module(seed=2)
        mod_ghost.compromise = "ghost"
        f_ghost = mod_ghost.sense_and_emit(100.0, 100.0, 20.0, 0.0)[-1][0]
        b_ghost = Beacon.decode(f_ghost)
        self.assertTrue(b_ghost.eebl)
        self.assertAlmostEqual(b_ghost.s, 160.0, delta=0.05)
        self.assertAlmostEqual(b_ghost.accel, -8.0, places=2)


class TestFleetMutants(unittest.TestCase):
    def test_defaults_canonical_and_genesis_and_dimensions(self):
        self.assertEqual(canonical({"b": 1, "a": 2}), b'{"a":2,"b":1}')

        f = FleetLab()
        self.assertEqual(f.seed, 7)
        self.assertEqual(f.centers, FleetLab(7).centers)
        r_exp = random.Random(7)
        self.assertAlmostEqual(f.centers["pedestrian"][0], r_exp.gauss(0, 1.2), places=9)

        self.assertEqual(len(f.test), 240)
        self.assertEqual(len(f.seed_points), 120)
        self.assertEqual(len(f.sample("car")), 8)
        self.assertEqual(f.quarantine.maxlen, 400)
        self.assertEqual(f.rejected.maxlen, 400)
        self.assertEqual(f.events.maxlen, 200)
        self.assertGreaterEqual(f.events[-1]["t"], 0.0)
        self.assertLess(f.events[-1]["t"], 60.0)

        f.rng = random.Random(123)
        got_sample = f.sample("car")
        r_s = random.Random(123)
        exp_sample = [c + r_s.gauss(0, 0.6) for c in f.centers["car"]]
        self.assertEqual(got_sample, exp_sample)

        fv = FleetVehicle("Car 1")
        rec = fv.record([0.0] * 8, "car", 1)
        self.assertEqual(rec["prev"], "00" * 32)

    def test_model_predict_k7_and_evaluate_exact_100(self):
        pts = [([0.1 * i] + [0.0] * 7, "car") for i in range(5)]
        pts += [([1.0 + 0.1 * i] + [0.0] * 7, "pedestrian") for i in range(2)]
        pts += [([2.0] + [0.0] * 7, "empty-road")]
        m = Model(1, pts)
        label, conf = m.predict([0.0] * 8)
        self.assertEqual(label, "car")
        self.assertAlmostEqual(conf, 5 / 7, places=9)

        sep_pts = []
        test_pts = []
        for idx, cls in enumerate(CLASSES):
            vec = [10.0 if j == idx else 0.0 for j in range(8)]
            sep_pts.extend([(vec, cls) for _ in range(7)])
            test_pts.append((vec, cls))
        ev = Model(1, sep_pts).evaluate(test_pts)
        self.assertEqual(ev["accuracy"], 100)
        self.assertEqual(ev["recall"], {c: 100 for c in CLASSES})

    def test_cap_share_and_flag_share_boundaries(self):
        # CAP_SHARE = 0.30: total=50 -> cap=15 (Car 1 sends 20, Car 2 sends 30 -> 15+15=30 accepted)
        f = FleetLab(seed=7)
        c1, c2 = f.vehicles[0], f.vehicles[1]
        batch = [c1.record(f.centers["car"], "car", 1) for _ in range(20)]
        batch += [c2.record(f.centers["pedestrian"], "pedestrian", 1) for _ in range(30)]
        res = f.ingest(batch)
        self.assertEqual(res["accepted"], 30)
        self.assertEqual(res["quarantined"], 20)

        # FLAG_SHARE = 0.25: 10/40 == 0.25 is NOT flagged (vs 0.225); 13/50 == 0.26 IS flagged (vs 0.275)
        f_ok = FleetLab(seed=7)
        v1, v2 = f_ok.vehicles[0], f_ok.vehicles[1]
        b_ok = [v1.record(f_ok.centers["pedestrian"], "empty-road", 1) for _ in range(10)]
        b_ok += [v1.record(f_ok.centers["car"], "car", 1) for _ in range(30)]
        b_ok += [v2.record(f_ok.centers["car"], "car", 1) for _ in range(40)]
        res_ok = f_ok.ingest(b_ok)
        self.assertEqual(res_ok["accepted"], 48)  # 24 from v1 + 24 from v2

        f_flag = FleetLab(seed=7)
        v1, v2 = f_flag.vehicles[0], f_flag.vehicles[1]
        b_flag = [v1.record(f_flag.centers["pedestrian"], "empty-road", 1) for _ in range(13)]
        b_flag += [v1.record(f_flag.centers["car"], "car", 1) for _ in range(37)]
        b_flag += [v2.record(f_flag.centers["car"], "car", 1) for _ in range(50)]
        res_flag = f_flag.ingest(b_flag)
        self.assertEqual(res_flag["accepted"], 30)  # v1 flagged (0 accepted), v2 capped at 30

    def test_deque_maxlen_caps_via_public_api(self):
        f = FleetLab(seed=7)
        f.ingest([{"v": "bad", "seq": 1} for _ in range(405)])
        self.assertEqual(len(f.rejected), 400)

        v1 = f.vehicles[0]
        # 600 records: 1st breaks chain, remaining 599 hit CAP_SHARE (30% -> 179 accepted, 421 quarantined > 400)
        v1.seq = 1
        batch = [v1.record(f.centers["car"], "car", 1) for _ in range(600)]
        f.ingest(batch)
        self.assertEqual(len(f.quarantine), 400)

        for i in range(205):
            f.event("info", f"e{i}")
        self.assertEqual(len(f.events), 200)

    def test_install_rejects_bad_sig_wrong_sha256_and_same_version_rollback(self):
        f = FleetLab(seed=7)
        m = Model(2, f.seed_points)
        data = m.to_bytes()

        # Valid sha256 and newer version, but signed with wrong key -> line 146 catches it
        bad_sig_manifest = {"version": 2, "sha256": h(data), "note": "wrong key"}
        bad_sig_manifest["sig"] = KeyPair().sign(
            canonical({k: bad_sig_manifest[k] for k in ("version", "sha256", "note")})
        ).hex()
        res_sig = f._push(data, bad_sig_manifest, "bad sig")
        self.assertIn("rejected: bad release signature", res_sig)
        self.assertTrue(all(v.installed == 1 for v in f.vehicles))

        # Validly signed manifest with mismatched sha256 -> line 148 catches it
        bad_hash_manifest = {"version": 2, "sha256": "00" * 32, "note": "wrong hash"}
        bad_hash_manifest["sig"] = f.release_key.sign(
            canonical({k: bad_hash_manifest[k] for k in ("version", "sha256", "note")})
        ).hex()
        res_hash = f._push(data, bad_hash_manifest, "bad hash")
        self.assertIn("rejected: model file hash does not match", res_hash)
        self.assertTrue(all(v.installed == 1 for v in f.vehicles))

        # Validly signed v1 re-pushed when v1 is already installed -> line 150 (<=) catches it
        v1_data, v1_manifest = f.releases[1]
        res_same = f._push(v1_data, v1_manifest, "same version")
        self.assertIn("rejected: v1 is older than installed v1", res_same)

    def test_well_formed_rejects_bad_types_bool_seq_bad_label_and_bad_dim(self):
        f = FleetLab(seed=7)
        f.set_defended(False)
        base = f.vehicles[0].record([0.0] * 8, "car", 1)

        bad_records = [
            dict(base, seq=True),
            dict(base, seq="1"),
            dict(base, v=123),
            dict(base, label="unknown-class"),
            dict(base, latent=[0.0] * 9),
        ]
        res = f.ingest(bad_records)
        self.assertEqual(res["accepted"], 0)
        self.assertEqual(res["rejected"], len(bad_records))


if __name__ == "__main__":
    unittest.main()
