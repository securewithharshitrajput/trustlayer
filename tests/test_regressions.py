"""Regression tests for MAX_RUN re-baselining/safety net and out-of-order replay checks."""
from __future__ import annotations

import os
import sys
import time
import unittest
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer.authority import Authority  # noqa: E402
from trustlayer.crypto import KeyPair  # noqa: E402
from trustlayer.mbd import (MAX_RUN, Track, evidence_for, plausibility,  # noqa: E402
                            replay_evidence, report_body, track_after)
from trustlayer.message import FLAG_EEBL, RING_M, Beacon  # noqa: E402
from trustlayer.sim import World  # noqa: E402
from tests.helpers import advance, make_world  # noqa: E402


def _signed(kp: KeyPair, digest: bytes, seq: int, ts: float, s: float = 100.0,
            speed: float = 20.0, accel: float = 0.0, flags: int = 0) -> tuple[Beacon, bytes]:
    b = Beacon.build(digest, seq & 0xFFFF, ts + 0.0005, s % RING_M, speed, accel, flags)
    b.sig = kp.sign(b.body())
    return b, b.encode()


class TestMaxRunTruncationFix(unittest.TestCase):
    def test_track_after_rebaselines_eebl_anchor_when_exceeding_max_run(self):
        kp = KeyPair()
        digest = b"12345678"
        prev: Track | None = None
        beacons: list[Beacon] = []
        frames: list[bytes] = []
        s = 100.0
        for i in range(MAX_RUN + 5):
            v = round(20.0 - i * 0.25 + (0.04 if i == 1 else 0.0), 2)
            b, raw = _signed(kp, digest, i + 1, 100.0 + i * 0.1, s=s, speed=v, accel=-2.5, flags=FLAG_EEBL)
            beacons.append(b)
            frames.append(raw)
            prev = track_after(prev, b, raw)
            s += v * 0.1
            if i >= MAX_RUN:
                expected_anchor = beacons[i - MAX_RUN + 1]
                self.assertEqual(len(prev.frames), MAX_RUN)
                self.assertEqual(prev.eebl_since, expected_anchor.ts)
                self.assertEqual(prev.eebl_v0, expected_anchor.speed)

        # Receiver check on next frame must match Authority replay on evidence_for(prev, next_raw).
        next_b, next_raw = _signed(
            kp, digest, MAX_RUN + 6, 100.0 + (MAX_RUN + 5) * 0.1,
            s=s, speed=beacons[5].speed - 1.4, accel=-2.5, flags=FLAG_EEBL,
        )
        ev_beacons = [Beacon.decode(f) for f in evidence_for(prev, next_raw)]
        self.assertEqual(plausibility(prev, next_b), replay_evidence(ev_beacons))

    def test_receiver_and_authority_agree_on_no_slowdown_past_max_run(self):
        w, clock = make_world()
        attacker = w.vehicles[5]
        attacker.module.compromise = "no-slowdown-past-max-run"
        attacker.module.compromise_until = clock[0] + 30.0
        state = {"step": -1, "v0": 0.0}

        def evil_emit(wall: float, s: float, v: float, a: float):
            m = attacker.module
            m.seq = (m.seq + 1) & 0xFFFF
            state["step"] += 1
            k = state["step"]
            if k == 0:
                state["v0"] = round(v, 2)
                v_rep = state["v0"]
            elif k == 1:
                v_rep = round(state["v0"] + 0.04, 2)
            elif k < 10:
                v_rep = round(state["v0"] + 0.04 - (k - 1) * 0.20, 2)
            elif k < 59:
                v_rep = round(state["v0"] - 1.56, 2)
            elif k == 59:
                v_rep = round(state["v0"] - 1.52, 2)
            elif k == 60:
                v_rep = round(state["v0"] - 1.48, 2)
            elif k == 61:
                # Fails no-slowdown against BOTH F2 (v0+0.04-1.50 = v0-1.46) and F1 (v0-1.50).
                v_rep = round(state["v0"] - 1.44, 2)
            else:
                v_rep = v
            _, raw = _signed(m.keys, m.digest, m.seq, wall, s, v_rep, -2.5, FLAG_EEBL)
            return [(raw, "compromised")]

        attacker.module.sense_and_emit = evil_emit
        advance(w, clock, 6.5)
        self.assertGreater(w.blocks["mbd:no-slowdown"], 0)
        self.assertEqual(w.authority.rejected_reports, 0)
        self.assertIn("Car 6", w.authority.revoked)
        self.assertEqual(w.counters["innocent_revoked"], 0)

    def test_authority_never_strikes_on_max_run_length_evidence(self):
        for ev_len in (MAX_RUN, MAX_RUN + 1):
            with self.subTest(ev_len=ev_len):
                auth = Authority()
                acc_kp = KeyPair()
                rep_kp = KeyPair()
                acc_d = auth.enrol("Car 1", acc_kp.public_bytes).digest
                rep_d = auth.enrol("Car 2", rep_kp.public_bytes).digest

                frames = []
                s = 100.0
                for i in range(ev_len):
                    v = max(0.0, 20.0 - i * 0.25)
                    _, raw = _signed(acc_kp, acc_d, i + 1, 100.0 + i * 0.1, s=s, speed=v, accel=-2.5, flags=FLAG_EEBL)
                    frames.append(raw)
                    s += v * 0.1

                sig = rep_kp.sign(report_body(rep_d, acc_d, "no-slowdown", frames))
                for k in range(3):
                    auth.report(200.0 + k * 0.1, rep_d, acc_d, "no-slowdown", frames, sig)

                self.assertEqual(auth.rejected_reports, 3)
                self.assertEqual(auth.false_reports["Car 2"], 0)
                self.assertNotIn("Car 2", auth.revoked)

        # Shorter clean evidence (< MAX_RUN) still counts as a provably false report.
        auth = Authority()
        acc_kp = KeyPair()
        rep_kp = KeyPair()
        acc_d = auth.enrol("Car 1", acc_kp.public_bytes).digest
        rep_d = auth.enrol("Car 2", rep_kp.public_bytes).digest
        _, f1 = _signed(acc_kp, acc_d, 1, 100.0, s=100.0, speed=20.0, accel=0.0)
        _, f2 = _signed(acc_kp, acc_d, 2, 100.1, s=102.0, speed=20.0, accel=0.0)
        sig = rep_kp.sign(report_body(rep_d, acc_d, "teleport", [f1, f2]))
        auth.report(101.0, rep_d, acc_d, "teleport", [f1, f2], sig)
        auth.report(101.1, rep_d, acc_d, "teleport", [f1, f2], sig)
        self.assertEqual(auth.false_reports["Car 2"], 2)
        self.assertIn("Car 2", auth.revoked)


class TestOutOfOrderReplayFix(unittest.TestCase):
    def _setup_sender(self, fresh: bool = True):
        w, clock = make_world()
        if not fresh:
            w.set_defenses(layer="fresh", on=False)
        kp = KeyPair()
        cert = w.authority.ca.issue(kp.public_bytes, now=clock[0])
        for v in w.vehicles:
            v.receiver.learn_cert(cert)
        return w, clock, kp, cert.digest

    def test_older_timestamp_with_newer_seq_blocked(self):
        w, clock, kp, digest = self._setup_sender()
        t1 = round(clock[0] + 0.1, 3)
        _, f1 = _signed(kp, digest, 10, t1, s=100.0)
        w.inject(f1)
        advance(w, clock, 0.1)

        # Newer seq (11), but timestamp is older than prev.ts (still inside FRESH_PAST_S=0.5).
        before = Counter(w.blocks)
        _, f_old_ts = _signed(kp, digest, 11, round(t1 - 0.05, 3), s=101.0)
        w.inject(f_old_ts)
        advance(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"replay-duplicate": 6}))

    def test_same_or_older_seq_with_newer_timestamp_blocked(self):
        w, clock, kp, digest = self._setup_sender()
        t1 = round(clock[0] + 0.1, 3)
        _, f1 = _signed(kp, digest, 10, t1, s=100.0)
        w.inject(f1)
        advance(w, clock, 0.1)

        for seq in (10, 9):
            before = Counter(w.blocks)
            _, f = _signed(kp, digest, seq, round(t1 + 0.1, 3), s=102.0)
            w.inject(f)
            advance(w, clock, 0.1)
            self.assertEqual(Counter(w.blocks) - before, Counter({"replay-duplicate": 6}), seq)

    def test_16bit_wrap_forward_accepted_and_backward_blocked(self):
        w, clock, kp, digest = self._setup_sender()
        t1 = round(clock[0] + 0.1, 3)
        _, f1 = _signed(kp, digest, 65534, t1, s=100.0)
        w.inject(f1)
        advance(w, clock, 0.1)

        # Forward wrap: 65534 -> 1 (delta = 3) must pass.
        before = Counter(w.blocks)
        t2 = round(t1 + 0.1, 3)
        _, f2 = _signed(kp, digest, 1, t2, s=102.0)
        w.inject(f2)
        advance(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())

        # Backward across wrap: 1 -> 65535 (delta = 65534 >= 0x8000) must be blocked.
        before = Counter(w.blocks)
        t3 = round(t2 + 0.1, 3)
        _, f_back = _signed(kp, digest, 65535, t3, s=104.0)
        w.inject(f_back)
        advance(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter({"replay-duplicate": 6}))

    def test_fresh_off_does_not_block_out_of_order(self):
        w, clock, kp, digest = self._setup_sender(fresh=False)
        t1 = round(clock[0] + 0.1, 3)
        _, f1 = _signed(kp, digest, 10, t1, s=100.0)
        w.inject(f1)
        advance(w, clock, 0.1)

        before = Counter(w.blocks)
        _, f_old = _signed(kp, digest, 9, round(t1 - 0.05, 3), s=99.0)
        w.inject(f_old)
        advance(w, clock, 0.1)
        self.assertEqual(Counter(w.blocks) - before, Counter())


if __name__ == "__main__":
    unittest.main()
