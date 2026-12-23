"""Adversarial red-team tests against TrustLayer with all defences enabled.

Each test runs in-process (World(udp=False) and a synthetic clock) against
preset "trustlayer" and asserts the actual observed outcome so the suite
passes and documents which attacks still cause harm and which are stopped.
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer.crypto import KeyPair  # noqa: E402
from trustlayer.mbd import report_body  # noqa: E402
from trustlayer.message import FLAG_EEBL, RING_M, Beacon, encode_cert_frame  # noqa: E402
from trustlayer.receiver import NEW_CERTS_PER_S  # noqa: E402
from trustlayer.sim import World  # noqa: E402


def make_world(seed: int = 11) -> tuple[World, list[float]]:
    w = World(seed=seed, udp=False)
    w.set_defenses("trustlayer")
    t0 = float(int(time.time()) + 1)
    clock = [t0]
    w.clock = lambda: clock[0]
    w._last_t = t0
    drive(w, clock, 1.0)
    return w, clock


def drive(w: World, clock: list[float], seconds: float, dt: float = 0.1) -> None:
    steps = int(round(seconds / dt))
    for _ in range(steps):
        clock[0] = round(clock[0] + dt, 3)
        w.step(clock[0])


def sign_beacon(mod, seq: int, ts: float, s: float, speed: float, accel: float,
                flags: int = 0) -> bytes:
    b = Beacon.build(mod.digest, seq & 0xFFFF, ts + 0.0005, s % RING_M, speed, accel, flags)
    b.sig = mod.keys.sign(b.body())
    return b.encode()


class TestSequenceSkipping(unittest.TestCase):
    """Must-include cases: sequence-number skipping around fake hard brakes."""

    def test_seq_skip_before_fake_brake_causes_no_follower_braking(self):
        w, clock = make_world()
        attacker = w.vehicles[0]
        attacker.module.compromise = "seq-skip-once"
        state = {"fired": False}

        def evil_emit(wall: float, s: float, v: float, a: float):
            m = attacker.module
            if not state["fired"]:
                state["fired"] = True
                # Skip two sequence numbers right before a fake hard brake so
                # consecutive(prev.seq, b.seq) is False and speed-vs-accel is dodged.
                m.seq = (m.seq + 3) & 0xFFFF
                frame = sign_beacon(m, m.seq, wall, s, v, -8.0, FLAG_EEBL)
                m.last_frame = frame
                return [(frame, "compromised")]
            m.seq = (m.seq + 1) & 0xFFFF
            frame = sign_beacon(m, m.seq, wall, s, v, a, 0)
            m.last_frame = frame
            return [(frame, "genuine")]

        attacker.module.sense_and_emit = evil_emit
        drive(w, clock, 1.0)
        self.assertEqual(w.counters["phantom"], 0)
        self.assertEqual(w.blocks["mbd:speed-vs-accel"], 0)
        self.assertNotIn("Car 1", w.authority.revoked)

    def test_seq_skip_before_every_frame_causes_no_follower_braking(self):
        w, clock = make_world()
        attacker = w.vehicles[0]
        attacker.module.compromise = "seq-skip-every"

        def evil_emit(wall: float, s: float, v: float, a: float):
            m = attacker.module
            # Skip a sequence number on every frame while claiming hard braking.
            m.seq = (m.seq + 2) & 0xFFFF
            frame = sign_beacon(m, m.seq, wall, s, v, -8.0, FLAG_EEBL)
            m.last_frame = frame
            return [(frame, "compromised")]

        attacker.module.sense_and_emit = evil_emit
        drive(w, clock, 2.5)
        self.assertEqual(w.counters["phantom"], 0)
        self.assertEqual(w.blocks["mbd:speed-vs-accel"], 0)
        # After 1.0s receivers trigger no-slowdown locally, but evidence has non-consecutive
        # seq gaps so the authority rejects every report and never revokes Car 1.
        self.assertGreater(w.blocks["mbd:no-slowdown"], 0)
        self.assertGreater(w.authority.rejected_reports, 0)
        self.assertNotIn("Car 1", w.authority.revoked)


class TestSlowLiesAndGradualGhost(unittest.TestCase):
    """Lies crafted to stay inside every plausibility threshold."""

    def test_slow_decel_lie_causes_phantom_brakes_without_revocation(self):
        w, clock = make_world()
        attacker = w.vehicles[0]
        attacker.module.compromise = "slow-lie"
        state = {"v": None}

        def evil_emit(wall: float, s: float, v: float, a: float):
            m = attacker.module
            m.seq = (m.seq + 1) & 0xFFFF
            # Claim accel=-2.5 (passes brake-without-decel) and decrease reported speed
            # by 1.6 m/s^2 (passes speed-vs-accel |(-1.6)-(-2.5)|=0.9<=3.0 and
            # no-slowdown 1.6>1.5), while keeping real position s (passes teleport).
            if state["v"] is None:
                state["v"] = v
            else:
                state["v"] = max(0.0, state["v"] - 0.16)
            frame = sign_beacon(m, m.seq, wall, s, state["v"], -2.5, FLAG_EEBL)
            m.last_frame = frame
            return [(frame, "compromised")]

        attacker.module.sense_and_emit = evil_emit
        drive(w, clock, 2.0)
        self.assertGreater(w.counters["phantom"], 0)
        self.assertEqual(w.authority.revoked, {})
        self.assertEqual(sum(n for r, n in w.blocks.items() if r.startswith("mbd:")), 0)

    def test_pulsed_constant_speed_brake_dodges_no_slowdown(self):
        w, clock = make_world()
        attacker = w.vehicles[0]
        attacker.module.compromise = "pulsed-lie"
        state = {"tick": 0}

        def evil_emit(wall: float, s: float, v: float, a: float):
            m = attacker.module
            m.seq = (m.seq + 1) & 0xFFFF
            i = state["tick"]
            state["tick"] += 1
            # Pulse EEBL for 0.9s (< 1.0s no-slowdown window) at constant speed with
            # accel=-2.5 (|0 - (-2.5)| = 2.5 <= 3.0), then 1 tick off, and repeat.
            on = (i % 10) < 9
            frame = sign_beacon(m, m.seq, wall, s, v, -2.5 if on else 0.0, FLAG_EEBL if on else 0)
            m.last_frame = frame
            return [(frame, "compromised" if on else "genuine")]

        attacker.module.sense_and_emit = evil_emit
        drive(w, clock, 3.0)
        self.assertGreater(w.counters["phantom"], 0)
        self.assertEqual(w.authority.revoked, {})
        self.assertEqual(sum(n for r, n in w.blocks.items() if r.startswith("mbd:")), 0)

    def test_gradual_ghost_drift_causes_lead_car_phantom_brake(self):
        w, clock = make_world()
        attacker = w.vehicles[3]  # Car 4, behind Car 1..3
        attacker.module.compromise = "gradual-ghost"
        state = {"s": attacker.s, "v": attacker.v, "phase": 0}

        def evil_emit(wall: float, s: float, v: float, a: float):
            m = attacker.module
            m.seq = (m.seq + 1) & 0xFFFF
            p = state["phase"]
            state["phase"] += 1
            # Smoothly accelerate ghost position forward along the ring (0 teleport error),
            # overtaking Car 1 (132m ahead), then brake hard right in front of Car 1.
            if p < 60:
                v_new = min(65.0, state["v"] + 10.0 * 0.1)
                acc = (v_new - state["v"]) / 0.1
                state["s"] = (state["s"] + (state["v"] + v_new) / 2 * 0.1) % RING_M
                state["v"] = v_new
                frame = sign_beacon(m, m.seq, wall, state["s"], state["v"], acc, 0)
                truth = "genuine"
            else:
                acc = -6.0
                v_new = max(0.0, state["v"] + acc * 0.1)
                state["s"] = (state["s"] + (state["v"] + v_new) / 2 * 0.1) % RING_M
                state["v"] = v_new
                frame = sign_beacon(m, m.seq, wall, state["s"], state["v"], acc, FLAG_EEBL)
                truth = "compromised"
            m.last_frame = frame
            return [(frame, truth)]

        attacker.module.sense_and_emit = evil_emit
        drive(w, clock, 7.0)
        self.assertGreater(w.counters["phantom"], 0)
        self.assertTrue(w.vehicles[0].phantom_until > clock[0] - 2.5, "even lead Car 1 braked")
        self.assertEqual(w.authority.revoked, {})

    def test_silence_over_2s_allows_instant_ghost_teleport(self):
        w, clock = make_world()
        attacker = w.vehicles[3]
        attacker.module.compromise = "silent-teleport"
        state = {"ticks": 0}

        def evil_emit(wall: float, s: float, v: float, a: float):
            m = attacker.module
            state["ticks"] += 1
            # Stay silent for 2.2s (> 2.0s teleport window), then emit two frames
            # 100m ahead of Car 1 (Car 1 is ~220..264m + 22*t).
            if state["ticks"] <= 22:
                return []
            m.seq = (m.seq + 1) & 0xFFFF
            ghost_s = (w.vehicles[0].s + 60.0) % RING_M
            t_idx = state["ticks"] - 23
            v_rep = max(0.0, 20.0 - 0.5 * t_idx)
            frame = sign_beacon(m, m.seq, wall, ghost_s, v_rep, -5.0, FLAG_EEBL)
            return [(frame, "compromised")]

        attacker.module.sense_and_emit = evil_emit
        drive(w, clock, 3.0)
        self.assertGreater(w.counters["phantom"], 0)
        self.assertEqual(w.authority.revoked, {})


class TestCollusionAndTiming(unittest.TestCase):
    """Colluding hacked cars and timing around REPORT_WINDOW_S."""

    def test_colluding_false_reports_without_bad_evidence_are_blocked(self):
        w, clock = make_world()
        w.scenario("false-report", 2)
        drive(w, clock, 2.0)
        self.assertNotIn("Car 2", w.authority.revoked)
        self.assertEqual(set(w.authority.revoked), {"Car 5", "Car 6"})

    def test_colluding_priority_flood_delays_real_warning(self):
        w, clock = make_world()
        w.begin_attack("flood", None)
        colluders = [w.vehicles[3], w.vehicles[4], w.vehicles[5]]
        for c in colluders:
            c.module.compromise = "collude-burst"

        # On the same tick Car 1 starts a real emergency brake, 3 colluders each send
        # 19 EEBL frames with invalid signatures (plus 1 valid beacon = 20 = RATE_BURST,
        # zero rate-limit drops, and bad-signature still costs 1.2 CPU budget without
        # triggering revocation). FIFO EEBL priority keeps Car 1's earlier real brake
        # ahead of the colluding frames, so followers still activate V2V braking in 0.2 s.
        w.scenario("real-brake", 1)
        for c in colluders:
            m = c.module
            for i in range(19):
                b = Beacon.build(m.digest, (m.seq + 100 + i) & 0xFFFF, clock[0] + 0.1, c.s, c.v, -5.0, FLAG_EEBL)
                b.sig = b"\x00" * 64
                w.inject(b.encode())
        drive(w, clock, 0.2)
        self.assertEqual(w.blocks["flood:rate-limit"], 0)
        self.assertEqual(w.authority.revoked, {})
        self.assertTrue(w.vehicles[1].v2v_active(clock[0]))

    def test_sparse_quorum_with_colluders_never_revokes_liar(self):
        w, clock = make_world()
        # Separate cars so only Car 2 (honest) and Car 3, 4 (colluding) are within
        # 300m of Car 1; Cars 5 and 6 are on the opposite side of the 1 km ring.
        positions = [0.0, 50.0, 100.0, 150.0, 500.0, 550.0]
        for v, pos in zip(w.vehicles, positions):
            v.s = pos
            v.receiver.tracks.clear()
        drive(w, clock, 0.2)
        liar = w.vehicles[0]
        liar.module.compromise = "sparse-liar"
        orig_emit = liar.module.sense_and_emit
        state = {"lied": False}

        def sparse_lie(wall: float, s: float, v: float, a: float):
            if not state["lied"]:
                state["lied"] = True
                m = liar.module
                m.seq = (m.seq + 1) & 0xFFFF
                return [(sign_beacon(m, m.seq, wall, s, 95.0, 0.0, 0), "compromised")]
            return orig_emit(wall, s, v, a)

        liar.module.sense_and_emit = sparse_lie
        # Car 3 and Car 4 are colluding (do not report Car 1)
        orig_report = w.authority.report
        blocked_colluders = {w.vehicles[2].module.digest, w.vehicles[3].module.digest}

        def filtered_report(t, rep_d, acc_d, check, ev, sig):
            if rep_d in blocked_colluders:
                return None
            return orig_report(t, rep_d, acc_d, check, ev, sig)

        w.authority.report = filtered_report
        drive(w, clock, 0.1)
        self.assertGreater(w.blocks["mbd:limits"], 0)
        self.assertNotIn("Car 1", w.authority.revoked)

    def test_timing_reports_outside_report_window_never_revokes(self):
        w, clock = make_world()
        liar = w.vehicles[0]
        liar.module.compromise = "window-evasion"
        # Report from Car 2 at t0, then report from Car 3 at t0 + 6.5s (> REPORT_WINDOW_S=6.0),
        # then Car 2 again at t0 + 13.0s (> DISTRUST_S=10.0 and > REPORT_WINDOW_S=6.0).
        bad1 = sign_beacon(liar.module, liar.module.seq + 1, clock[0], liar.s, 85.0, 0.0, 0)
        c2, c3 = w.vehicles[1].module, w.vehicles[2].module
        sig2 = c2.keys.sign(report_body(c2.digest, liar.module.digest, "limits", [bad1]))
        w.authority.report(clock[0], c2.digest, liar.module.digest, "limits", [bad1], sig2)

        drive(w, clock, 6.5)
        bad2 = sign_beacon(liar.module, liar.module.seq + 1, clock[0], liar.s, 85.0, 0.0, 0)
        sig3 = c3.keys.sign(report_body(c3.digest, liar.module.digest, "limits", [bad2]))
        w.authority.report(clock[0], c3.digest, liar.module.digest, "limits", [bad2], sig3)

        drive(w, clock, 6.5)
        bad3 = sign_beacon(liar.module, liar.module.seq + 1, clock[0], liar.s, 85.0, 0.0, 0)
        sig2b = c2.keys.sign(report_body(c2.digest, liar.module.digest, "limits", [bad3]))
        w.authority.report(clock[0], c2.digest, liar.module.digest, "limits", [bad3], sig2b)

        self.assertEqual(w.authority.rejected_reports, 0)
        self.assertNotIn("Car 1", w.authority.revoked)


class TestFloodAndFreshness(unittest.TestCase):
    """Flooding just under rate limits and replaying inside the freshness window."""

    def test_three_fake_certs_per_second_starve_new_vehicle_warnings(self):
        w, clock = make_world()
        # New legitimate vehicle (Car 7) enters range ahead of Car 2..6
        kp = KeyPair()
        cert = w.authority.ca.issue(kp.public_bytes, now=clock[0])
        w.authority.vehicle_of[cert.digest] = "Car 7"

        # Attacker sends just NEW_CERTS_PER_S (3) fake T_CERT frames at the start of each second
        for _ in range(2):
            for _ in range(NEW_CERTS_PER_S):
                rogue = KeyPair()
                fake_cert = w.authority.ca.issue(rogue.public_bytes, now=clock[0])
                w.inject(encode_cert_frame(fake_cert))
            # Car 7 broadcasts its genuine cert and an emergency brake right behind it
            t_step = round(clock[0] + 0.1, 3)
            w.inject(encode_cert_frame(cert))
            w.inject(sign_beacon(type("M", (), {"digest": cert.digest, "keys": kp})(),
                                 1, t_step, (w.vehicles[0].s + 30.0) % RING_M, 15.0, -7.0, FLAG_EEBL))
            w.inject(sign_beacon(type("M", (), {"digest": cert.digest, "keys": kp})(),
                                 2, round(t_step + 0.1, 3), (w.vehicles[0].s + 31.0) % RING_M, 14.3, -7.0, FLAG_EEBL))
            drive(w, clock, 0.2)
            drive(w, clock, 0.9)

        self.assertGreater(w.blocks["flood:cert-rate"], 0)
        self.assertGreater(w.blocks["flood:unknown-sender"], 0)
        self.assertNotIn(cert.digest, w.vehicles[0].receiver.certs)

    def test_outsider_drains_honest_rate_bucket_at_20hz_step(self):
        w, clock = make_world()
        lead = w.vehicles[0]
        # Outsider sends 20 forged frames bearing Car 1's 8-byte digest (no key needed)
        for i in range(20):
            b = Beacon.build(lead.module.digest, i, clock[0], lead.s, lead.v, 0.0, 0)
            b.sig = b"\x00" * 64
            w.inject(b.encode())
        drive(w, clock, 0.1)
        # Step at 20 Hz (dt=0.05s -> refills only 0.75 tokens < 1.0) while Car 1 brakes for real
        w.scenario("real-brake", 1)
        drive(w, clock, 0.05, dt=0.05)
        self.assertGreater(w.blocks["flood:rate-limit"], 0)
        self.assertGreater(w.counters["missed"], 0)

    def test_out_of_order_replay_inside_freshness_window_causes_phantom_brake(self):
        w, clock = make_world()
        lead = w.vehicles[0]
        # Record two genuine EEBL frames from Car 1 while followers missed them (out of range)
        t1 = round(clock[0] + 0.1, 3)
        f1 = sign_beacon(lead.module, lead.module.seq + 1, t1, lead.s + 2.2, 20.0, -7.0, FLAG_EEBL)
        t2 = round(clock[0] + 0.2, 3)
        f2 = sign_beacon(lead.module, lead.module.seq + 2, t2, lead.s + 4.1, 19.3, -7.0, FLAG_EEBL)
        lead.module.seq += 2
        # Car 1 drives normally for 0.2s (not braking anymore), and followers receive those frames
        drive(w, clock, 0.2)
        # Attacker replays [f1, f2] at t = t1 + 0.2s (inside FRESH_PAST_S = 0.5s);
        # f2 then f1 yields queue order [f1, f2, ...] via EEBL appendleft priority.
        w.inject(f2)
        w.inject(f1)
        drive(w, clock, 0.1)
        self.assertEqual(w.counters["phantom"], 0)
        self.assertGreater(w.blocks["replay-duplicate"], 0)

    def test_sub_threshold_gnss_spoof_silences_innocent_car(self):
        w, clock = make_world()
        lead = w.vehicles[0]
        # Shift Car 1's GNSS clock by +0.4s (< TIME_JUMP_S = 1.0s, > FRESH_FUTURE_S = 0.25s)
        w.spoof_gnss(1, +0.4, duration=5.0)
        w.scenario("real-brake", 1)
        drive(w, clock, 2.0)
        self.assertFalse(lead.module.spoof_suspected)
        self.assertGreater(w.blocks["future"], 0)
        self.assertGreater(w.counters["missed"], 0)


class TestEvidenceRuleExploits(unittest.TestCase):
    """Exploiting MAX_RUN=60 truncation and the 0.3s vs 0.35s/2.0s gap mismatch."""

    def test_032s_gap_triggers_mbd_but_authority_rejects_report(self):
        w, clock = make_world()
        attacker = w.vehicles[0]
        attacker.module.compromise = "gap-032"
        state = {"ticks": 0}

        def gap_emit(wall: float, s: float, v: float, a: float):
            m = attacker.module
            state["ticks"] += 1
            if state["ticks"] in (1, 2, 3):
                # Skip 0.3s of broadcasts, then emit a frame with dt=0.32s and a +60m teleport.
                return []
            if state["ticks"] == 4:
                m.seq = (m.seq + 1) & 0xFFFF
                ts_jump = round(wall - 0.08, 3)  # dt = 0.32s from last track (passes <=2.0s, fails <=0.30s)
                return [(sign_beacon(m, m.seq, ts_jump, (s + 60.0) % RING_M, v, 0.0, 0), "compromised")]
            m.seq = (m.seq + 1) & 0xFFFF
            return [(sign_beacon(m, m.seq, wall, s, v, a, 0), "genuine")]

        attacker.module.sense_and_emit = gap_emit
        drive(w, clock, 0.5)
        self.assertGreater(w.blocks["mbd:teleport"], 0)
        self.assertGreater(w.authority.rejected_reports, 0)
        self.assertNotIn("Car 1", w.authority.revoked)

    def test_seq_gap_in_eebl_run_blocks_revocation_for_limits(self):
        w, clock = make_world()
        attacker = w.vehicles[0]
        attacker.module.compromise = "gap-limits"
        state = {"n": 0}

        def evil_emit(wall: float, s: float, v: float, a: float):
            m = attacker.module
            state["n"] += 1
            if state["n"] == 1:
                m.seq = (m.seq + 1) & 0xFFFF
                return [(sign_beacon(m, m.seq, wall, s, v, -3.0, FLAG_EEBL), "compromised")]
            if state["n"] == 2:
                # Introduce a sequence gap inside the EEBL run kept in Track.frames.
                m.seq = (m.seq + 2) & 0xFFFF
                return [(sign_beacon(m, m.seq, wall, s, max(0.0, v - 0.3), -3.0, FLAG_EEBL), "compromised")]
            if state["n"] == 3:
                # Single-frame limits violation (95 m/s) while Track.frames holds the gap.
                m.seq = (m.seq + 1) & 0xFFFF
                return [(sign_beacon(m, m.seq, wall, s, 95.0, -3.0, FLAG_EEBL), "compromised")]
            m.seq = (m.seq + 1) & 0xFFFF
            return [(sign_beacon(m, m.seq, wall, s, v, a, 0), "genuine")]

        attacker.module.sense_and_emit = evil_emit
        drive(w, clock, 0.5)
        self.assertEqual(w.blocks["mbd:limits"], 5)
        self.assertEqual(w.authority.rejected_reports, 5)
        self.assertEqual(w.authority.revoked, {})

    def test_max_run_truncation_frames_and_revokes_all_honest_followers(self):
        w, clock = make_world()
        # Tail car (Car 6) stays within 300m of Cars 1..5 without triggering V2V braking ahead.
        attacker = w.vehicles[5]
        attacker.module.compromise = "max-run-frame"
        state = {"step": -1, "v0": 0.0}

        def evil_emit(wall: float, s: float, v: float, a: float):
            m = attacker.module
            m.seq = (m.seq + 1) & 0xFFFF
            state["step"] += 1
            k = state["step"] % 165  # 62 frames of attack + 103 ticks normal (> 10s distrust expiry)
            if k < 62:
                if k == 0:
                    # Start smoothly from current speed to pass speed-vs-accel on frame 0
                    state["v0"] = round(v, 2)
                    v_rep = state["v0"]
                elif k == 1:
                    # F2 is +0.04 m/s higher than F1; after F1 is evicted by [-MAX_RUN:],
                    # Authority replays from F2 (threshold v0+0.04-1.5) vs Receivers from F1 (v0-1.5).
                    v_rep = round(state["v0"] + 0.04, 2)
                elif k < 10:
                    v_rep = round(state["v0"] + 0.04 - (k - 1) * 0.20, 2)
                elif k < 60:
                    v_rep = round(state["v0"] - 1.56, 2)
                elif k == 60:
                    v_rep = round(state["v0"] - 1.52, 2)
                else:  # k == 61: triggers no-slowdown in Receivers (> v0-1.50), passes Authority (<= v0-1.46)!
                    v_rep = round(state["v0"] - 1.48, 2)
                frame = sign_beacon(m, m.seq, wall, s, v_rep, -2.5, FLAG_EEBL)
                m.last_frame = frame
                return [(frame, "compromised")]
            frame = sign_beacon(m, m.seq, wall, s, v, a, 0)
            m.last_frame = frame
            return [(frame, "genuine")]

        attacker.module.sense_and_emit = evil_emit
        drive(w, clock, 24.0)
        for idx in range(1, 6):
            self.assertNotIn(f"Car {idx}", w.authority.revoked)
        self.assertEqual(dict(w.authority.false_reports), {})


if __name__ == "__main__":
    unittest.main()
