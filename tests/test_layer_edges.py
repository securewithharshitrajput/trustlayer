"""Edge cases for the receiver and the simulated road: thresholds, combinations of defence
layers, timing and radio range.
"""
from __future__ import annotations

import os
import random
import sys
import threading
import time
import unittest
from collections import Counter
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.helpers import SimTestCase, advance, beacon_from, wall_clock_world  # noqa: E402
from trustlayer.authority import Authority  # noqa: E402
from trustlayer.crypto import (  # noqa: E402
    CERT_BODY,
    CertificateAuthority,
    hashed_id8,
    KeyPair,
    load_public,
    verify,
)
from trustlayer.mbd import consecutive  # noqa: E402
from trustlayer.message import (  # noqa: E402
    ahead_distance,
    Beacon,
    BEACON_LEN,
    encode_cert_frame,
    FLAG_EEBL,
    FLAG_HAZARD,
    RING_M,
    T_BEACON,
    T_CERT,
)
from trustlayer.module import GUARD_IMU_DECEL, TIME_JUMP_S  # noqa: E402
from trustlayer.receiver import (  # noqa: E402
    BUDGET_PER_S,
    COST_CERT,
    COST_LOOKUP,
    COST_VERIFY,
    DISTRUST_S,
    FRESH_FUTURE_S,
    FRESH_PAST_S,
    Item,
    NEW_CERTS_PER_S,
    QUEUE_CAP,
    RATE_BURST,
    REACT_RANGE_M,
)
from trustlayer.sim import (  # noqa: E402
    layer_of,
    MAX_EXTERNAL_PER_TICK,
    NEAR_MISS_GAP_M,
    RADIO_RANGE_M,
    TICK_S,
    V2V_HOLD_S,
    World,
)


class TestCorroborationAndChannelCap(unittest.TestCase):
    def test_receiver_corroboration_gating_depends_on_mbd(self):
        w, now = wall_clock_world("trustlayer")
        car1, car2 = w.vehicles[0], w.vehicles[1]  # car1 is 44m ahead of car2
        t = now[0]

        # First isolated EEBL frame with no prior consecutive track -> corroborated=False when mbd=True
        f1 = beacon_from(car1, 10, t, car1.s, 20.0, -7.0, FLAG_EEBL)
        car2.receiver.offer(Item(f1, t, "genuine", car1.name), t)
        car2.receiver.process(t, t, 0.1)
        self.assertFalse(car2.v2v_active(t))

        # Second consecutive frame 0.1s later -> corroborated=True -> brakes!
        f2 = beacon_from(car1, 11, t + 0.1, car1.s + 2.0, 19.3, -7.0, FLAG_EEBL)
        car2.receiver.offer(Item(f2, t + 0.1, "genuine", car1.name), t + 0.1)
        car2.receiver.process(t + 0.1, t + 0.1, 0.1)
        self.assertTrue(car2.v2v_active(t + 0.1))

        # With mbd=False, an isolated EEBL frame triggers immediate reaction
        w2, now2 = wall_clock_world("baseline")
        c1, c2 = w2.vehicles[0], w2.vehicles[1]
        t2 = now2[0]
        f_iso = beacon_from(c1, 10, t2, c1.s, 20.0, -7.0, FLAG_EEBL)
        c2.receiver.offer(Item(f_iso, t2, "genuine", c1.name), t2)
        c2.receiver.process(t2, t2, 0.1)
        self.assertTrue(c2.v2v_active(t2))

    def test_receiver_cancels_active_v2v_brake_when_sender_caught_lying(self):
        w, now = wall_clock_world("trustlayer")
        car1, car2 = w.vehicles[0], w.vehicles[1]
        t = now[0]

        # Establish consecutive genuine braking so car2 activates v2v brake (hold = 1.0s)
        f1 = beacon_from(car1, 1, t, car1.s, 20.0, -7.0, FLAG_EEBL)
        f2 = beacon_from(car1, 2, t + 0.1, car1.s + 1.96, 19.3, -7.0, FLAG_EEBL)
        for ts, frame in ((t, f1), (t + 0.1, f2)):
            car2.receiver.offer(Item(frame, ts, "genuine", car1.name), ts)
            car2.receiver.process(ts, ts, 0.1)
        self.assertTrue(car2.v2v_active(t + 0.1))

        # Next tick (0.2s < 1.0s hold): car1 sends a lying frame (brake-without-decel)
        lie = beacon_from(car1, 3, t + 0.2, car1.s + 3.89, 19.3, -0.5, FLAG_EEBL)
        car2.receiver.offer(Item(lie, t + 0.2, "compromised", car1.name), t + 0.2)
        car2.receiver.process(t + 0.2, t + 0.2, 0.1)
        self.assertIn(car1.module.digest, car2.receiver.distrust)
        self.assertFalse(car2.v2v_active(t + 0.2))

    def test_layer_interaction_flood_without_sig_and_revoked_sender_capped(self):
        # 1. flood=True with sig=False still enforces cheap unknown-sender checks at offer.
        w, now = wall_clock_world("none")
        w.set_defenses(layer="flood", on=True)
        rx = w.vehicles[1].receiver
        t = now[0]
        bogus_digest = b"unknown1"
        for i in range(QUEUE_CAP + 20):
            b = Beacon.build(bogus_digest, i, t, 100.0, 20.0, 0.0, 0)
            rx.offer(Item(b.body() + b"\x00" * 64, t, "forged", "attacker"), t)
        self.assertEqual(w.blocks["flood:unknown-sender"], QUEUE_CAP + 20)
        self.assertEqual(w.blocks["queue-overflow"], 0)
        self.assertEqual(w.blocks["flood:rate-limit"], 0)

        # 2. flood=True with sig=True blocks unknown senders at offer, and rate-limits revoked senders
        w2, now2 = wall_clock_world("trustlayer")
        rx2 = w2.vehicles[1].receiver
        car3 = w2.vehicles[2]
        t2 = now2[0]
        w2.authority.revoke(car3.name, "test revoke")

        rx2.offer(Item(beacon_from(car3, 1, t2, 100.0, 20.0, 0.0), t2, "forged", "attacker"), t2)
        unk = Beacon.build(b"unknown2", 1, t2, 100.0, 20.0, 0.0, 0).body() + b"\x00" * 64
        rx2.offer(Item(unk, t2, "forged", "attacker"), t2)
        self.assertEqual(w2.blocks["flood:unknown-sender"], 1)

        # Revoked sender gets capped at RATE_BURST (already spent 1 token above -> 19 more admitted)
        for seq in range(2, int(RATE_BURST) + 15):
            frame = beacon_from(car3, seq, t2, 100.0, 20.0, 0.0, FLAG_EEBL)
            rx2.offer(Item(frame, t2, "forged", "attacker"), t2)
        self.assertEqual(w2.blocks["flood:rate-limit"], 14)

        rx2.process(t2, t2, 0.1)
        self.assertEqual(w2.blocks["revoked"], int(RATE_BURST))
        self.assertAlmostEqual(rx2.load, (int(RATE_BURST) * COST_LOOKUP) / (400.0 * 0.1), places=4)

    def test_layer_interaction_mbd_without_sig_distrusts_locally_but_authority_refuses(self):
        w, now = wall_clock_world("none")
        w.set_defenses(layer="mbd", on=True)
        car1, car2 = w.vehicles[0], w.vehicles[1]
        t = now[0]

        # Forged frame impersonating Car 1 with impossible speed (bad signature)
        forged = beacon_from(car1, 1, t, car1.s, 95.0, 0.0, 0, keypair=KeyPair())
        w.inject(forged)
        now[0] += 0.1
        w.step(now[0])

        self.assertGreater(w.blocks["mbd:limits"], 0)
        self.assertIn(car1.module.digest, car2.receiver.distrust)
        # Authority always verifies evidence signatures even when defenses["sig"] is False
        self.assertGreater(w.authority.rejected_reports, 0)
        self.assertEqual(w.authority.revoked, {})
        self.assertEqual(dict(w.authority.false_reports), {})

    def test_world_external_channel_cap_drops_excess_above_600(self):
        w, now = wall_clock_world("trustlayer")
        t = now[0]
        junk = Beacon.build(b"outsider", 1, t, 50.0, 20.0, 0.0, 0).body() + b"\x00" * 64
        for _ in range(MAX_EXTERNAL_PER_TICK + 50):
            w.inject(junk)
        now[0] += 0.1
        w.step(now[0])

        self.assertEqual(w.counters["air_dropped"], 50)
        self.assertEqual(w.errors, 0)
        # All 6 vehicles still heard each other in the same tick
        for v in w.vehicles:
            self.assertEqual(len(v.receiver.tracks), 5)


class TestMissingLayers(SimTestCase):
    def test_can_inject_without_guard_revokes_innocent_car_via_mbd(self):
        # Without sender guard, Car 2 signs CAN-injected EEBL with ~0 IMU accel -> MBD revokes innocent Car 2.
        w, clock = self.make_world("trustlayer", guard=False)
        w.scenario("can-inject", 2)
        advance(w, clock, 3.0)
        self.assertGreater(w.blocks["mbd:brake-without-decel"], 0)
        self.assertIn("Car 2", w.authority.revoked)
        self.assertEqual(w.counters["innocent_revoked"], 1)
        self.assertEqual(w.counters["phantom"], 0)

        # With sender guard ON, Car 2 holds back the bogus EEBL and is never revoked.
        w2, clock2 = self.make_world("trustlayer")
        w2.scenario("can-inject", 2)
        advance(w2, clock2, 3.0)
        self.assertGreater(w2.blocks["guard:can-imu-mismatch"], 0)
        self.assertEqual(w2.authority.revoked, {})
        self.assertEqual(w2.counters["innocent_revoked"], 0)
        self.assertEqual(w2.counters["phantom"], 0)

    def test_gnss_spoof_without_time_layer_silences_and_deafens_and_expires_certs(self):
        # Negative shift (-10s) with time=False causes both silenced and deaf harm without any brake.
        w, clock = self.make_world("trustlayer", time=False)
        w.begin_attack("gnss-replay", 2.0)
        w.spoof_gnss(5, -10.0, duration=5.0)
        advance(w, clock, 2.5)
        res = w.matrix["gnss-replay"][w.defenses_label()]
        self.assertEqual(res["verdict"], "harm")
        self.assertIn("silenced", res["summary"])
        self.assertIn("deaf", res["summary"])
        self.assertGreater(w.blocks["stale"], 0)
        self.assertGreater(w.blocks["future"], 0)

        # Large negative shift (-120s) pushes local_now before cert.valid_from -> expired-cert & bad-cert.
        w2, clock2 = self.make_world("trustlayer", time=False)
        car5 = w2.vehicle(5)
        w2.spoof_gnss(5, -120.0, duration=2.0)
        kp_new = KeyPair()
        new_cert = w2.authority.ca.issue(kp_new.public_bytes, now=clock2[0])
        car5.receiver.offer(Item(encode_cert_frame(new_cert), clock2[0], "genuine", "Car 7"), clock2[0])
        advance(w2, clock2, 0.2)
        self.assertGreater(w2.blocks["expired-cert"], 0)
        self.assertGreater(w2.blocks["bad-cert"], 0)

        # With time=True, spoof_suspected activates holdover and clears when spoof duration ends.
        w3, clock3 = self.make_world("trustlayer")
        car5_ok = w3.vehicle(5)
        w3.spoof_gnss(5, -120.0, duration=1.0)
        advance(w3, clock3, 0.2)
        self.assertTrue(car5_ok.module.spoof_suspected)
        self.assertEqual(w3.blocks["time:gnss-jump"], 1)
        self.assertEqual(w3.blocks["expired-cert"], 0)
        advance(w3, clock3, 1.2)
        self.assertFalse(car5_ok.module.spoof_suspected)

    def test_background_cert_learning_crl_lookup_cost_and_bad_cert_rejection(self):
        w, clock = self.make_world("none")
        rx = w.vehicles[1].receiver
        kp7 = KeyPair()
        cert7 = w.authority.ca.issue(kp7.public_bytes, now=clock[0])

        # With sig=False, valid T_CERT is still learned in the background at minimal cost (0.02).
        cost = rx._handle(Item(encode_cert_frame(cert7), clock[0], "genuine", "Car 7"), clock[0], clock[0])
        self.assertAlmostEqual(cost, 0.02)
        self.assertIn(cert7.digest, rx.certs)

        # Turning sig=True later accepts Car 7 immediately without unknown-cert.
        w.set_defenses("trustlayer")
        w.authority.vehicle_of[cert7.digest] = "Car 7"
        w.authority._keys[cert7.digest] = load_public(kp7.public_bytes)
        t = round(clock[0] + 0.1, 3)
        rx.offer(Item(self.signed_beacon(kp7, cert7.digest, 1, t), t, "genuine", "Car 7"), t)
        rx.process(t, t, 0.1)
        self.assertIn(cert7.digest, rx.tracks)
        self.assertEqual(w.blocks["unknown-cert"], 0)

        # Untrusted CA and expired certs are rejected as bad-cert with COST_CERT when sig=True.
        rogue_ca = CertificateAuthority()
        rogue_cert = rogue_ca.issue(KeyPair().public_bytes, now=clock[0])
        expired_cert = w.authority.ca.issue(KeyPair().public_bytes, lifetime_s=10, now=clock[0] - 100)
        for bad_cert in (rogue_cert, expired_cert):
            c = rx._handle(Item(encode_cert_frame(bad_cert), t, "forged", "attacker"), t, t)
            self.assertEqual(c, COST_CERT)
            self.assertNotIn(bad_cert.digest, rx.certs)
        self.assertEqual(w.blocks["bad-cert"], 2)

        # Revoking Car 7 makes its beacons fail at CRL lookup cost (COST_LOOKUP), not ECDSA verify cost,
        # and does not increment genuine_rejected or missed even if truth == "genuine".
        w.authority.revoke("Car 7", "test")
        eebl = self.signed_beacon(kp7, cert7.digest, 2, t + 0.1, s=w.vehicles[1].s + 20.0, accel=-7.0, flags=FLAG_EEBL)
        c_rev = rx._handle(Item(eebl, t + 0.1, "genuine", "Car 7"), t + 0.1, t + 0.1)
        self.assertEqual(c_rev, COST_LOOKUP)
        self.assertEqual(w.blocks["revoked"], 1)
        self.assertEqual(w.counters["genuine_rejected"], 0)
        self.assertEqual(w.counters["missed"], 0)


class TestReplayWithoutFreshness(SimTestCase):
    seed = 13

    def test_fresh_off_allows_old_replay_past_sig_and_mbd_into_phantom_brake(self):
        # Shows why freshness is needed alongside sig + mbd: replaying an older valid EEBL
        # frame with fresh=False bypasses sig and dt<0.02 skips mbd kinematics.
        w, clock = self.make_world("trustlayer", fresh=False)
        car1, car2 = w.vehicles[0], w.vehicles[1]
        t = clock[0]

        # Replaying two consecutive old EEBL frames with fresh=False bypasses sig and dt<0.02
        # on the first frame, then corroborates on the second frame -> phantom brake.
        old_f1 = self.signed_beacon(car1.module.keys, car1.module.digest, car1.module.seq + 1, t - 10.0,
                                    s=car1.s, speed=20.0, accel=-7.0, flags=FLAG_EEBL)
        old_f2 = self.signed_beacon(car1.module.keys, car1.module.digest, car1.module.seq + 2, t - 9.9,
                                    s=car1.s + 1.965, speed=19.3, accel=-7.0, flags=FLAG_EEBL)
        car2.receiver.offer(Item(old_f1, t, "replay", car1.name), t)
        car2.receiver.process(t, t, 0.1)
        car2.receiver.offer(Item(old_f2, t + 0.1, "replay", car1.name), t + 0.1)
        car2.receiver.process(t + 0.1, t + 0.1, 0.1)

        self.assertEqual(w.blocks["stale"], 0)
        self.assertEqual(w.blocks["replay-duplicate"], 0)
        self.assertGreater(w.counters["phantom"], 0)
        self.assertTrue(car2.v2v_active(t + 0.1))

    def test_positive_gnss_spoof_silences_deafens_and_expires_certs(self):
        w, clock = self.make_world("trustlayer", time=False)
        w.begin_attack("gnss-replay", 2.0)
        w.spoof_gnss(5, +10.0, duration=5.0)
        advance(w, clock, 2.5)
        res = w.matrix["gnss-replay"][w.defenses_label()]
        self.assertEqual(res["verdict"], "harm")
        self.assertIn("silenced", res["summary"])
        self.assertIn("deaf", res["summary"])
        self.assertGreater(w.blocks["future"], 0)
        self.assertGreater(w.blocks["stale"], 0)

        # Positive shift beyond the 7-day cert lifetime triggers expired-cert on Car 5.
        w2, clock2 = self.make_world("trustlayer", time=False)
        w2.spoof_gnss(5, +8 * 86400.0, duration=5.0)
        advance(w2, clock2, 0.3)
        self.assertGreater(w2.blocks["expired-cert"], 0)

        # With time=True, holdover clock prevents future/stale/expired-cert blocks.
        w3, clock3 = self.make_world("trustlayer")
        w3.spoof_gnss(5, +8 * 86400.0, duration=5.0)
        advance(w3, clock3, 0.3)
        self.assertTrue(w3.vehicle(5).module.spoof_suspected)
        self.assertEqual(w3.blocks["time:gnss-jump"], 1)
        self.assertEqual(w3.blocks["expired-cert"], 0)
        self.assertEqual(w3.blocks["future"], 0)

    def test_world_finish_window_latency_near_miss_and_flood_exemption(self):
        # 1. Late genuine warning (> 100 ms budget) marks harm with latency message.
        w, clock = self.make_world("trustlayer")
        c1, c2 = w.vehicles[0], w.vehicles[1]
        w.begin_attack("forge", 1.0)
        t = clock[0]
        v1 = c1.v - 0.7
        s1 = (c1.s + (c1.v + v1) / 2 * 0.1) % RING_M
        v2 = v1 - 0.7
        s2 = (s1 + (v1 + v2) / 2 * 0.1) % RING_M
        f1 = self.signed_beacon(c1.module.keys, c1.module.digest, c1.module.seq + 1, t + 0.1,
                                s=s1, speed=v1, accel=-7.0, flags=FLAG_EEBL)
        f2 = self.signed_beacon(c1.module.keys, c1.module.digest, c1.module.seq + 2, t + 0.2,
                                s=s2, speed=v2, accel=-7.0, flags=FLAG_EEBL)
        c1.module.seq = (c1.module.seq + 2) & 0xFFFF
        c2.receiver.offer(Item(f1, t - 0.15, "genuine", c1.name), t + 0.1)
        c2.receiver.process(t + 0.1, t + 0.1, 0.1)
        c2.receiver.offer(Item(f2, t - 0.05, "genuine", c1.name), t + 0.2)
        c2.receiver.process(t + 0.2, t + 0.2, 0.1)
        clock[0] = round(t + 0.2, 3)
        w._last_t = clock[0]
        advance(w, clock, 1.0)
        late_res = w.matrix["forge"][w.defenses_label()]
        self.assertEqual(late_res["verdict"], "harm")
        self.assertIn("ms late", late_res["summary"])

        # 2. Near miss (< NEAR_MISS_GAP_M=6.0) triggers counter, harm summary, and clears when gap opens.
        w2, clock2 = self.make_world("trustlayer")
        w2.begin_attack("can-inject", 1.0)
        w2.vehicles[1].s = w2.vehicles[0].s - (4.5 + NEAR_MISS_GAP_M - 1.0)
        advance(w2, clock2, 0.2)
        self.assertGreaterEqual(w2.counters["near_miss"], 1)
        self.assertTrue(w2.vehicles[1].near_miss)
        w2.vehicles[1].s = (w2.vehicles[0].s - 30.0) % RING_M
        advance(w2, clock2, 1.0)
        self.assertFalse(w2.vehicles[1].near_miss)
        nm_res = w2.matrix["can-inject"][w2.defenses_label()]
        self.assertEqual(nm_res["verdict"], "harm")
        self.assertIn("near miss", nm_res["summary"])

        # 3. Flood window exempts rej_pairs from "silenced"/"deaf" classification.
        w3, clock3 = self.make_world("trustlayer")
        w3.begin_attack("flood", 1.0)
        rx_a, rx_b = w3.vehicles[2].receiver, w3.vehicles[3].receiver
        for i in range(4):
            item = Item(b"\x11" + b"\x00" * (BEACON_LEN - 1), clock3[0], "genuine", "Car 1")
            w3.on_block(rx_a, "stale", item)
            w3.on_block(rx_b, "stale", item)
        advance(w3, clock3, 1.1)
        fl_res = w3.matrix["flood"][w3.defenses_label()]
        self.assertNotIn("silenced", fl_res["summary"])
        self.assertNotIn("deaf", fl_res["summary"])

    def test_receiver_eebl_priority_under_budget_exhaustion(self):
        # With flood=True+sig=True, EEBL queued at front via appendleft beats backlog in same tick.
        w, clock = self.make_world("trustlayer")
        c1 = w.vehicles[0]
        rx = w.vehicles[1].receiver
        t = clock[0]

        # Prime first EEBL frame in prior tick so corroboration only needs the second frame.
        v1 = c1.v - 0.7
        s1 = (c1.s + (c1.v + v1) / 2 * 0.1) % RING_M
        eebl1 = self.signed_beacon(c1.module.keys, c1.module.digest, c1.module.seq + 1, t + 0.1,
                                   s=s1, speed=v1, accel=-7.0, flags=FLAG_EEBL)
        rx.offer(Item(eebl1, t + 0.1, "genuine", c1.name), t + 0.1)
        rx.process(t + 0.1, t + 0.1, 0.1)

        # Fill queue with 60 valid normal beacons across Cars 3..6 (cost 60*1.2 > 40 budget for dt=0.1).
        for sender in w.vehicles[2:]:
            for k in range(1, 16):
                frame = self.signed_beacon(sender.module.keys, sender.module.digest,
                                           sender.module.seq + k, t + 0.2, s=sender.s, speed=20.0, accel=0.0)
                rx.offer(Item(frame, t + 0.2, "genuine", sender.name), t + 0.2)

        # Send corroborating EEBL from Car 1 LAST; appendleft jumps it to the front within budget.
        v2 = v1 - 0.7
        s2 = (s1 + (v1 + v2) / 2 * 0.1) % RING_M
        eebl2 = self.signed_beacon(c1.module.keys, c1.module.digest, c1.module.seq + 2, t + 0.2,
                                   s=s2, speed=v2, accel=-7.0, flags=FLAG_EEBL)
        rx.offer(Item(eebl2, t + 0.2, "genuine", c1.name), t + 0.2)
        rx.process(t + 0.2, t + 0.2, 0.1)

        self.assertGreater(rx.backlog, 0)
        self.assertEqual(rx.load, 1.0)
        self.assertTrue(w.vehicles[1].v2v_active(t + 0.2))

        # Contrast with flood=False: 12 bad certs ahead of EEBL consume >40.0 budget (12*4=48), starving EEBL.
        w2, clock2 = self.make_world("trustlayer", flood=False)
        c1_2 = w2.vehicles[0]
        rx2 = w2.vehicles[1].receiver
        t2 = clock2[0]
        rogue_ca = CertificateAuthority()
        for _ in range(12):
            bad_c = rogue_ca.issue(KeyPair().public_bytes, now=t2)
            rx2.offer(Item(encode_cert_frame(bad_c), t2, "forged", "attacker"), t2)
        f1_2 = self.signed_beacon(c1_2.module.keys, c1_2.module.digest, c1_2.module.seq + 1, t2,
                                  s=c1_2.s, speed=20.0, accel=-7.0, flags=FLAG_EEBL)
        f2_2 = self.signed_beacon(c1_2.module.keys, c1_2.module.digest, c1_2.module.seq + 2, t2 + 0.05,
                                  s=c1_2.s + 1.0, speed=19.65, accel=-7.0, flags=FLAG_EEBL)
        rx2.offer(Item(f1_2, t2, "genuine", c1_2.name), t2)
        rx2.offer(Item(f2_2, t2 + 0.05, "genuine", c1_2.name), t2 + 0.05)
        rx2.process(t2 + 0.05, t2 + 0.05, 0.1)
        self.assertGreater(rx2.backlog, 0)
        self.assertFalse(w2.vehicles[1].v2v_active(t2 + 0.05))


class TestWorldThresholds(SimTestCase):
    seed = 19

    def test_world_dt_clamping_and_low_speed_eebl_cutoff(self):
        w, clock = self.make_world("trustlayer")
        s_before = [v.s for v in w.vehicles]
        # Huge forward jump (+5.0 s) is clamped to dt=0.25 s; backward step (-1.0 s) clamps to dt=0.02 s.
        clock[0] = round(clock[0] + 5.0, 3)
        w.step(clock[0])
        for old_s, v in zip(s_before, w.vehicles):
            disp = (v.s - old_s) % RING_M
            self.assertLessEqual(disp, 26.0 * 0.25 + 0.5)

        clock[0] = round(clock[0] - 1.0, 3)
        w.step(clock[0])
        self.assertEqual(w.errors, 0)

        # Module EEBL cutoff: can_speed > 3.0 is strict even under full hard braking (a = -7.0).
        mod = w.vehicles[0].module
        mod._rng = random.Random(1)
        frames_at_3 = mod.sense_and_emit(clock[0] + 0.1, 100.0, 3.0, -7.0)
        b_at_3 = Beacon.decode([f for f, _ in frames_at_3 if f[0] == T_BEACON][0])
        self.assertFalse(b_at_3.eebl)

        frames_above_3 = mod.sense_and_emit(clock[0] + 0.2, 100.3, 3.1, -7.0)
        b_above_3 = Beacon.decode([f for f, _ in frames_above_3 if f[0] == T_BEACON][0])
        self.assertTrue(b_above_3.eebl)

    def test_world_attack_window_preemption_and_silenced_deaf_thresholds(self):
        w, clock = self.make_world("trustlayer")
        label = w.defenses_label()

        # Starting a new attack window before the old one finishes records the first attack.
        w.begin_attack("forge", 5.0)
        w.begin_attack("replay", 1.0)
        self.assertIn("forge", w.matrix)
        self.assertIn(label, w.matrix["forge"])

        # Below threshold: 2 rejections per pair or only 1 partner does NOT mark silenced/deaf.
        rx2, rx3 = w.vehicles[1].receiver, w.vehicles[2].receiver
        from trustlayer.receiver import Item
        dummy = Item(b"\x11" + b"\x00" * (BEACON_LEN - 1), clock[0], "genuine", "Car 1")
        for _ in range(2):
            w.on_block(rx2, "stale", dummy)
            w.on_block(rx3, "stale", dummy)
        w._finish_window()
        self.assertEqual(w.matrix["replay"][label]["verdict"], "blocked")

        # At threshold: >=3 rejections across >=2 receivers -> silenced; >=2 origins -> deaf.
        w.begin_attack("gnss-replay", 1.0)
        for _ in range(3):
            w.on_block(rx2, "future", Item(b"\x11" + b"\x00" * (BEACON_LEN - 1), clock[0], "genuine", "Car 1"))
            w.on_block(rx3, "future", Item(b"\x11" + b"\x00" * (BEACON_LEN - 1), clock[0], "genuine", "Car 1"))
            w.on_block(rx2, "stale", Item(b"\x11" + b"\x00" * (BEACON_LEN - 1), clock[0], "genuine", "Car 4"))
        w._finish_window()
        summary = w.matrix["gnss-replay"][label]["summary"]
        self.assertIn("Car 1 silenced", summary)
        self.assertIn("Car 2 deaf", summary)


class TestGuardAndBrakeDynamics(SimTestCase):
    seed = 23

    def test_module_guard_during_real_brake_and_mismatch_reset_and_ghost_expiry(self):
        w, clock = self.make_world("trustlayer")
        car2 = w.vehicles[1]
        mod2 = car2.module
        mod2._rng = random.Random(3)
        t = round(clock[0] + 0.1, 3)

        # Simultaneous real hard brake (a=-7.0) and CAN injection: guard allows genuine EEBL.
        mod2.can_inject_until = t + 1.0
        frames = mod2.sense_and_emit(t, car2.s, 20.0, -7.0)
        beacons = [(f, truth) for f, truth in frames if f[0] == T_BEACON]
        self.assertEqual(len(beacons), 1)
        self.assertEqual(beacons[0][1], "genuine")
        self.assertTrue(Beacon.decode(beacons[0][0]).eebl)
        self.assertEqual(w.blocks["guard:can-imu-mismatch"], 0)
        self.assertEqual(mod2.guard_alert_until, 0.0)

        # Low speed (v=3.0) under CAN injection does not raise EEBL or trigger guard.
        frames_slow = mod2.sense_and_emit(t + 0.1, car2.s, 3.0, 0.0)
        self.assertFalse(Beacon.decode([f for f, _ in frames_slow if f[0] == T_BEACON][0]).eebl)
        self.assertEqual(w.blocks["guard:can-imu-mismatch"], 0)

        # Mismatch emits once per continuous injection episode, then resets when injection ends.
        mod2.sense_and_emit(t + 0.2, car2.s, 20.0, 0.0)
        mod2.sense_and_emit(t + 0.3, car2.s, 20.0, 0.0)
        self.assertEqual(w.blocks["guard:can-imu-mismatch"], 1)
        self.assertGreater(mod2.guard_alert_until, t)

        mod2.sense_and_emit(t + 1.1, car2.s, 20.0, 0.0)  # injection expired -> _mismatch_ticks resets
        mod2.can_inject_until = t + 2.0
        mod2.sense_and_emit(t + 1.2, car2.s, 20.0, 0.0)
        self.assertEqual(w.blocks["guard:can-imu-mismatch"], 2)

        # Ghost compromise pins ghost_s and resets cleanly after compromise_until; GNSS spoof resets too.
        w2, clock2 = self.make_world("trustlayer")
        w2.scenario("compromise-ghost", 4)
        advance(w2, clock2, 0.2)
        m4 = w2.vehicle(4).module
        pinned_ghost = m4.ghost_s
        self.assertIsNotNone(pinned_ghost)
        advance(w2, clock2, 0.2)
        self.assertEqual(m4.ghost_s, pinned_ghost)
        advance(w2, clock2, 4.0)
        self.assertIsNone(m4.compromise)
        self.assertIsNone(m4.ghost_s)

        w2.spoof_gnss(5, -25.0, duration=1.0)
        advance(w2, clock2, 0.2)
        self.assertTrue(w2.vehicle(5).module.spoof_suspected)
        advance(w2, clock2, 1.2)
        self.assertEqual(w2.vehicle(5).module.gnss_offset, 0.0)
        self.assertFalse(w2.vehicle(5).module.spoof_suspected)

    def test_world_eebl_non_cascading_and_vehicle_stop_and_near_miss_edge_trigger(self):
        w, clock = self.make_world("trustlayer")
        car1, car2 = w.vehicles[0], w.vehicles[1]
        # Car 1 brakes for real; Car 2 reacts with V2V_BRAKE (-5.0) which is < EEBL threshold (-5.4).
        w.scenario("real-brake", 1)
        advance(w, clock, 0.5)
        self.assertTrue(car2.v2v_active(clock[0]))
        b2 = Beacon.decode(car2.module.last_frame)
        self.assertFalse(b2.eebl)

        # Continue braking Car 1 until stopped (v == 0): accel becomes 0 and EEBL clears.
        car1.real_brake_until = clock[0] + 10.0
        advance(w, clock, 4.0)
        self.assertEqual(car1.v, 0.0)
        self.assertEqual(car1.a, 0.0)
        self.assertFalse(Beacon.decode(car1.module.last_frame).eebl)

        # Near-miss counter is edge-triggered: staying below NEAR_MISS_GAP_M across ticks counts once.
        w2, clock2 = self.make_world("trustlayer")
        c1, c2 = w2.vehicles[0], w2.vehicles[1]
        c1.s, c1.v = 200.0, 20.0
        c2.s, c2.v = 191.0, 20.0  # gap = 200 - 191 - 4.5 = 4.5 < 6.0
        w2.step(round(clock2[0] + 0.1, 3))
        clock2[0] = round(clock2[0] + 0.1, 3)
        self.assertEqual(w2.counters["near_miss"], 1)
        self.assertTrue(c2.near_miss)
        # Keep gap < 6.0 on the next tick -> no extra near_miss increment.
        c2.s = (c1.s - 9.0) % RING_M
        clock2[0] = round(clock2[0] + 0.1, 3)
        w2.step(clock2[0])
        self.assertEqual(w2.counters["near_miss"], 1)
        self.assertLess(c2.gap, NEAR_MISS_GAP_M)
        # Separate >= 6.0 m then close again -> increments to 2.
        c2.s = (c1.s - 15.0) % RING_M
        clock2[0] = round(clock2[0] + 0.1, 3)
        w2.step(clock2[0])
        self.assertFalse(c2.near_miss)
        c2.s = (c1.s - 9.0) % RING_M
        clock2[0] = round(clock2[0] + 0.1, 3)
        w2.step(clock2[0])
        self.assertEqual(w2.counters["near_miss"], 2)


class TestForgeGhostAndInjectMixes(SimTestCase):
    seed = 31

    def test_forge_with_sig_off_and_mbd_on_distrusts_leader_without_revoking(self):
        w, clock = self.make_world("none", fresh=True, mbd=True)
        lead = w.vehicles[0]
        attacker_kp = KeyPair()
        w.begin_attack("forge", 2.0)

        for i in range(3):
            clock[0] = round(clock[0] + 0.1, 3)
            # Car 1 emits seq+1 at clock[0] first inside step(); inject forged frame
            # with seq+2 and ts=clock[0]+0.05 (within FRESH_FUTURE_S=0.25) so dt=0.05s.
            forged = self.signed_beacon(
                attacker_kp, lead.module.digest, lead.module.seq + 2,
                clock[0] + 0.05, s=(lead.s + 25.0 + i) % RING_M, speed=20.0, accel=-7.0, flags=FLAG_EEBL,
            )
            w.inject(forged)
            w.step(clock[0])

        # MBD catches the teleporting forgery before any phantom brake,
        # and Authority rejects the evidence because it is not signed by Car 1.
        self.assertEqual(w.counters["phantom"], 0)
        self.assertGreater(w.blocks["mbd:teleport"], 0)
        self.assertGreater(w.authority.rejected_reports, 0)
        self.assertNotIn("Car 1", w.authority.revoked)
        self.assertEqual(sum(w.authority.false_reports.values()), 0)

        # However, local distrust now drops Car 1's genuine frames on followers
        # (and mbd:local-distrust is excluded from genuine_rejected / silenced).
        advance(w, clock, 2.0)
        self.assertGreater(w.blocks["mbd:local-distrust"], 0)
        self.assertEqual(w.counters["genuine_rejected"], 0)
        self.assertEqual(w.matrix["forge"]["Custom: fresh, mbd"]["verdict"], "blocked")

        # Contrast with sig=True: bad-signature blocks before MBD so Car 1 is never distrusted.
        w_sig, clock_sig = self.make_world("trustlayer")
        lead_sig = w_sig.vehicles[0]
        clock_sig[0] = round(clock_sig[0] + 0.1, 3)
        forged_sig = self.signed_beacon(
            attacker_kp, lead_sig.module.digest, lead_sig.module.seq + 2,
            clock_sig[0] + 0.05, s=(lead_sig.s + 25.0) % RING_M, speed=20.0, accel=-7.0, flags=FLAG_EEBL,
        )
        w_sig.inject(forged_sig)
        w_sig.step(clock_sig[0])
        self.assertGreater(w_sig.blocks["bad-signature"], 0)
        self.assertEqual(w_sig.blocks["mbd:teleport"], 0)
        self.assertEqual(w_sig.blocks["mbd:local-distrust"], 0)

    def test_compromise_ghost_spatial_reach_vs_mbd_teleport(self):
        # With sig+fresh on and mbd off, Car 4's ghost 60m ahead hits Car 3 (ahead of Car 4)
        # as well as trailing Car 5 and Car 6, but not Car 1 or Car 2 (>250m behind ghost).
        w, clock = self.make_world("baseline", fresh=True)
        w.scenario("compromise-ghost", 4)
        advance(w, clock, 0.5)
        self.assertIsNotNone(w.window)
        self.assertEqual(w.window["phantom_cars"], {"Car 3", "Car 5", "Car 6"})

        # With sig off and mbd on, the 60m jump is caught immediately by teleport.
        w_mbd, clock_mbd = self.make_world("none", fresh=True, mbd=True)
        w_mbd.scenario("compromise-ghost", 4)
        advance(w_mbd, clock_mbd, 0.5)
        self.assertEqual(w_mbd.counters["phantom"], 0)
        self.assertGreater(w_mbd.blocks["mbd:teleport"], 0)

    def test_can_inject_with_real_brake_overlap_and_gnss_recovery_replay_duplicate(self):
        # Part A: CAN injection + sender guard during an overlapping real brake.
        w, clock = self.make_world("trustlayer")
        w.scenario("can-inject", 2)
        advance(w, clock, 0.5)
        self.assertEqual(w.blocks["guard:can-imu-mismatch"], 1)
        self.assertEqual(w.counters["phantom"], 0)

        # While injection is still active, Car 2 slams the real pedal -> guard lets genuine EEBL through.
        w.scenario("real-brake", 2)
        advance(w, clock, 0.5)
        self.assertGreater(w.counters["genuine_warnings"], 0)
        self.assertTrue(w.vehicles[2].v2v_active(clock[0]))

        # Real brake ends after 2.0s while injection (3.0s) is still active -> guard blocks again without re-alerting.
        advance(w, clock, 1.8)
        self.assertEqual(w.blocks["guard:can-imu-mismatch"], 1)

        # Part B: Positive GNSS spoof (+15s) accepted while fresh=False leaves prev.ts in the future;
        # once fresh=True and spoof ends, Car 5 is rejected as replay-duplicate until wall time catches up.
        w2, clock2 = self.make_world("baseline", time=False, fresh=False)
        w2.spoof_gnss(5, +15.0, duration=1.0)
        advance(w2, clock2, 0.2)
        future_ts = w2.vehicles[0].receiver.tracks[w2.vehicles[4].module.digest].ts
        self.assertGreater(future_ts, clock2[0] + 10.0)

        w2.set_defenses(layer="fresh", on=True)
        advance(w2, clock2, 1.2)  # spoof expires at +1.0s; Car 5 emits at wall time < future_ts
        self.assertGreater(w2.blocks["replay-duplicate"], 0)

        # Advance clock past future_ts so Car 5's timestamps catch up.
        for _ in range(150):
            clock2[0] = round(clock2[0] + 0.1, 3)
            w2.step(clock2[0])
        before = w2.blocks["replay-duplicate"]
        advance(w2, clock2, 0.5)
        self.assertEqual(w2.blocks["replay-duplicate"], before)


class TestReceiverState(SimTestCase):
    seed = 31

    def test_receiver_cert_dedup_revoked_cert_learn_zero_dt_and_distrust_expiry(self):
        w, clock = self.make_world("trustlayer")
        rx = w.vehicles[1].receiver
        now = clock[0]

        # Own cert is not initially in rx.certs; once learned via T_CERT, duplicates consume 0 _new_certs slots.
        own_cert_frame = encode_cert_frame(w.vehicles[1].module.cert)
        self.assertNotIn(w.vehicles[1].module.digest, rx.certs)
        rx.offer(Item(own_cert_frame, now, "genuine", "Car 2"), now)
        self.assertEqual(len(rx._new_certs), 1)
        rx.process(now, now, 0.1)
        self.assertIn(w.vehicles[1].module.digest, rx.certs)

        # Sending duplicates of known cert does not consume any _new_certs slot.
        for _ in range(NEW_CERTS_PER_S + 2):
            rx.offer(Item(own_cert_frame, now, "genuine", "Car 2"), now)
        self.assertEqual(len(rx._new_certs), 1)

        # Revoked digest whose cert was not previously known to rx: _handle_cert still learns it,
        # while beacons from it are blocked as "revoked" at COST_LOOKUP.
        kp_rogue = KeyPair()
        cert_rogue = w.authority.enrol("Rogue", kp_rogue.public_bytes)
        w.authority.revoke("Rogue", "test")
        rx.offer(Item(encode_cert_frame(cert_rogue), now + 2.0, "genuine", "Rogue"), now + 2.0)
        rx.process(now + 2.0, now + 2.0, 0.1)
        self.assertIn(cert_rogue.digest, rx.certs)
        before_rev = w.blocks["revoked"]
        cost = rx._handle(Item(self.signed_beacon(kp_rogue, cert_rogue.digest, 1, now + 2.0), now + 2.0, "forged", "Rogue"),
                          now + 2.0, now + 2.0)
        self.assertEqual(cost, COST_LOOKUP)
        self.assertEqual(w.blocks["revoked"], before_rev + 1)

        # dt=0.0 with sig=True leaves queue untouched and load=0.0; with sig=False drains queue.
        b_valid = self.signed_beacon(kp_rogue, cert_rogue.digest, 2, now + 2.0)
        rx.queue.append(Item(b_valid, now + 2.0, "forged", "Rogue"))
        rx.process(now + 2.0, now + 2.0, 0.0)
        self.assertEqual(rx.load, 0.0)
        self.assertEqual(rx.backlog, 1)
        w.set_defenses(layer="sig", on=False)
        rx.process(now + 2.0, now + 2.0, 0.0)
        self.assertEqual(rx.load, 0.0)
        self.assertEqual(rx.backlog, 0)

        # Single-witness MBD catch does not overwrite tracks[sender]; after DISTRUST_S, honest beacon updates it.
        w3, clock3 = self.make_world("trustlayer")
        rx3 = w3.vehicles[1].receiver
        car3 = w3.vehicles[2]
        t_good = clock3[0]
        old_track = rx3.tracks[car3.module.digest]
        bad_frame = self.signed_beacon(car3.module.keys, car3.module.digest, car3.module.seq + 1,
                                       t_good + 0.1, s=car3.s, speed=85.0, accel=0.0)
        rx3.offer(Item(bad_frame, t_good + 0.1, "compromised", "Car 3"), t_good + 0.1)
        rx3.process(t_good + 0.1, t_good + 0.1, 0.1)
        self.assertEqual(rx3.tracks[car3.module.digest], old_track)
        self.assertNotIn("Car 3", w3.authority.revoked)

        t_after = t_good + DISTRUST_S + 0.2
        ok_frame = self.signed_beacon(car3.module.keys, car3.module.digest, car3.module.seq + 2,
                                      t_after, s=(car3.s + 20.0) % RING_M, speed=20.0, accel=0.0)
        rx3.offer(Item(ok_frame, t_after, "genuine", "Car 3"), t_after)
        rx3.process(t_after, t_after, 0.1)
        self.assertEqual(rx3.tracks[car3.module.digest].seq, (car3.module.seq + 2) & 0xFFFF)


class TestCheckOrderAndTickLoop(SimTestCase):
    seed = 41

    def test_receiver_sig_check_priority_and_budget_overflow_across_ticks(self):
        w, clock = self.make_world("trustlayer")
        rx = w.vehicles[1].receiver
        car3 = w.vehicles[2]
        now = clock[0]

        # 1. Revoke Car 3, expire its cert via local_now, corrupt sig, make ts stale, and set impossible speed:
        #    "revoked" must win first at COST_LOOKUP (0.2), before expired-cert / bad-signature / stale / mbd.
        w.authority.revoke("Car 3", "test")
        expired_local = float(rx.certs[car3.module.digest].valid_to + 10)
        bad = bytearray(self.signed_beacon(car3.module.keys, car3.module.digest, car3.module.seq + 1,
                                     now - 10.0, s=car3.s, speed=90.0))
        bad[-1] ^= 0xFF
        before = Counter(w.blocks)
        cost = rx._handle(Item(bytes(bad), now, "forged", "Car 3"), now, expired_local)
        self.assertEqual(cost, COST_LOOKUP)
        self.assertEqual(Counter(w.blocks) - before, Counter({"revoked": 1}))

        # 2. CPU budget exhaustion under flood=False, sig=True:
        #    dt=0.1 => budget=40.0; queue 35 valid beacons (35 * 1.2 = 42.0 > 40.0).
        w2, clock2 = self.make_world("baseline")
        rx2 = w2.vehicles[1].receiver
        car1 = w2.vehicles[0]
        rx2.queue.clear()
        t = round(clock2[0] + 0.1, 3)
        seq = car1.module.seq
        for i in range(1, 36):
            frm = self.signed_beacon(car1.module.keys, car1.module.digest, seq + i, t, s=car1.s)
            rx2.offer(Item(frm, t, "genuine", car1.name), t)

        rx2.process(t, t, 0.1)
        # 34 items * (COST_LOOKUP + COST_VERIFY = 1.2) = 40.8 >= 40.0 -> 1 remains in backlog.
        self.assertEqual(BUDGET_PER_S * 0.1, 40.0)
        self.assertEqual(COST_LOOKUP + COST_VERIFY, 1.2)
        self.assertEqual(COST_CERT, 4.0)
        self.assertEqual(rx2.load, 1.0)
        self.assertEqual(rx2.backlog, 1)

        rx2.process(t + 0.1, t + 0.1, 0.1)
        self.assertEqual(rx2.backlog, 0)
        self.assertLess(rx2.load, 0.1)

    def test_receiver_local_distrust_suppresses_eebl_and_revoked_witness_cannot_report(self):
        w, clock = self.make_world("trustlayer")
        car2, car3 = w.vehicles[1], w.vehicles[2]
        rx2 = car2.receiver
        t = round(clock[0] + 0.1, 3)

        # Car 3 triggers limits on Car 2 -> Car 2 distrusts Car 3 for DISTRUST_S (10s).
        bad1 = self.signed_beacon(car3.module.keys, car3.module.digest, car3.module.seq + 1, t,
                                  s=car3.s, speed=85.0, accel=0.0)
        rx2.offer(Item(bad1, t, "compromised", car3.name), t)
        rx2.process(t, t, 0.1)
        self.assertAlmostEqual(rx2.distrust[car3.module.digest], t + DISTRUST_S)

        # Subsequent valid-looking EEBL from Car 3 while distrusted is dropped before _react -> no braking.
        t2 = round(t + 0.1, 3)
        eebl = self.signed_beacon(car3.module.keys, car3.module.digest, car3.module.seq + 2, t2,
                                  s=(car2.s + 30.0) % RING_M, speed=20.0, accel=-7.0, flags=FLAG_EEBL)
        rx2.offer(Item(eebl, t2, "compromised", car3.name), t2)
        rx2.process(t2, t2, 0.1)
        self.assertGreater(w.blocks["mbd:local-distrust"], 0)
        self.assertFalse(car2.v2v_active(t2))

        # Revoke witness Car 2; when Car 2 sees a new violation from Car 3, Car 2 still distrusts
        # locally, while Authority rejects Car 2's report and does not count it toward revoking Car 3.
        w.authority.revoke("Car 2", "witness revoked")
        rx2.distrust.clear()
        rx2._reported.clear()
        t3 = round(t + 0.2, 3)
        rej_before = w.authority.rejected_reports
        bad2 = self.signed_beacon(car3.module.keys, car3.module.digest, car3.module.seq + 3, t3,
                                  s=car3.s, speed=88.0, accel=0.0)
        rx2.offer(Item(bad2, t3, "compromised", car3.name), t3)
        rx2.process(t3, t3, 0.1)
        self.assertGreater(rx2.distrust[car3.module.digest], t3)
        self.assertEqual(w.authority.rejected_reports, rej_before + 1)
        self.assertNotIn("Car 3", w.authority.revoked)

    def test_world_time_spoof_recovery_rearms_alert_and_idm_max_decel_clamp(self):
        w, clock = self.make_world("trustlayer")

        # First GNSS spoof raises time:gnss-jump once without harming V2V delivery.
        w.spoof_gnss(5, -20.0, duration=0.5)
        advance(w, clock, 0.3)
        self.assertEqual(w.blocks["time:gnss-jump"], 1)
        self.assertTrue(w.vehicle(5).module.spoof_suspected)

        # Let spoof expire and step so local_time clears spoof_suspected.
        advance(w, clock, 0.5)
        self.assertEqual(w.vehicle(5).module.gnss_offset, 0.0)
        self.assertFalse(w.vehicle(5).module.spoof_suspected)

        # Second GNSS spoof re-arms and emits a second time:gnss-jump block.
        w.spoof_gnss(5, +20.0, duration=0.5)
        advance(w, clock, 0.2)
        self.assertEqual(w.blocks["time:gnss-jump"], 2)
        self.assertEqual(w.counters["genuine_rejected"], 0)
        self.assertEqual(w.counters["missed"], 0)

        # Place Car 2 0.5 m behind Car 1 at high relative speed -> IDM decel clamps to >= -9.0,
        # speed clamps >= 0.0, near_miss triggers, and MBD limits (|a| <= 12) does not fire.
        c1, c2 = w.vehicles[0], w.vehicles[1]
        c1.v = 2.0
        c2.s = (c1.s - 5.0) % RING_M  # CAR_LEN=4.5 => gap=0.5 m
        c2.v = 20.0
        advance(w, clock, 0.1)
        self.assertGreaterEqual(c2.a, -9.0)
        self.assertGreaterEqual(c2.v, 0.0)
        self.assertTrue(c2.near_miss)
        self.assertEqual(w.blocks["mbd:limits"], 0)

    def test_world_start_stop_tick_loop_recovers_from_step_exception_and_caps_harm_events(self):
        w = World(seed=41, udp=False)
        w.set_defenses("trustlayer")
        orig_step = w.step
        calls = {"n": 0}
        recovered = threading.Event()

        def flaky_step(now: float) -> None:
            calls["n"] += 1
            if calls["n"] <= 5:
                raise RuntimeError("boom")
            orig_step(now)
            recovered.set()

        w.step = flaky_step
        with mock.patch("trustlayer.sim.traceback.print_exc"):
            w.start()
            try:
                self.assertTrue(recovered.wait(timeout=4.0))
            finally:
                w.stop()

        self.assertGreaterEqual(w.errors, 5)
        err_events = [e for e in w.events if "Internal simulator error" in e["text"]]
        self.assertEqual(len(err_events), 3)
        self.assertGreater(w.tick_ms["worst"], 0.0)


class TestBrakeRangeAndGuardToggle(SimTestCase):
    seed = 19

    def test_receiver_ahead_only_braking_range_and_corroboration_dt_bounds(self):
        w = World(seed=19, udp=False)
        w.set_defenses("trustlayer")
        t = float(int(time.time()) + 1)
        w.clock = lambda: t
        w._last_t = t
        # Place Car 1 at s=500, Car 2 at s=230 (270m behind: in radio range 300, outside react range 250),
        # Car 3 at s=550 (50m ahead of Car 1), Car 4 at s=499.0, Car 5 at s=498.8.
        c1, c2, c3, c4, c5 = w.vehicles[:5]
        c1.s, c1.v = 500.0, 20.0
        c2.s, c2.v = 230.0, 20.0
        c3.s, c3.v = 550.0, 20.0
        c4.s, c4.v = 499.0, 20.0
        c5.s, c5.v = 498.8, 20.0
        self.assertEqual(RADIO_RANGE_M, 300.0)
        self.assertEqual(REACT_RANGE_M, 250.0)
        self.assertAlmostEqual(ahead_distance(c2.s, c1.s), 270.0, places=2)

        # Deliver two back-to-back honest EEBL frames from Car 1 directly to c2..c5 receivers.
        f1 = self.signed_beacon(c1.module.keys, c1.module.digest, c1.module.seq + 1, t + 0.1, s=500.0, speed=20.0, accel=-6.0, flags=FLAG_EEBL)
        f2 = self.signed_beacon(c1.module.keys, c1.module.digest, c1.module.seq + 2, t + 0.2, s=501.95, speed=19.4, accel=-6.0, flags=FLAG_EEBL)
        for frame, ts in ((f1, t + 0.1), (f2, t + 0.2)):
            for rx_v in (c2, c3, c4, c5):
                rx_v.receiver.offer(Item(frame, ts, "genuine", "Car 1"), ts)
                rx_v.receiver.process(ts, ts, 0.1)

        # Car 5 (1.2 m behind after f2 at 501.95 -> actually 3.15 m behind) brakes; Car 3 (ahead) and
        # Car 2 (270 m behind) track Car 1 but do NOT brake.
        self.assertIn(c1.module.digest, c2.receiver.tracks)
        self.assertIn(c1.module.digest, c3.receiver.tracks)
        self.assertFalse(c2.v2v_active(t + 0.2))
        self.assertFalse(c3.v2v_active(t + 0.2))
        self.assertTrue(c5.v2v_active(t + 0.2))

        # Test exact 1.0 m boundary against decoded beacon position (lat/lon quantization).
        c4.brakes.clear()
        f3 = self.signed_beacon(c1.module.keys, c1.module.digest, c1.module.seq + 3, t + 0.3, s=503.85, speed=18.8, accel=-6.0, flags=FLAG_EEBL)
        b3_s = Beacon.decode(f3).s
        c4.s = (b3_s - 1.0) % RING_M  # ahead_distance <= 1.0 (not > 1.0)
        c4.receiver.offer(Item(f3, t + 0.3, "genuine", "Car 1"), t + 0.3)
        c4.receiver.process(t + 0.3, t + 0.3, 0.1)
        self.assertFalse(c4.v2v_active(t + 0.3))

        # Corroboration dt > 0.35 blocks V2V reaction when mbd=True, but reacts immediately when mbd=False.
        c6 = w.vehicles[5]
        c6.s = 400.0
        c6.brakes.clear()
        f4 = self.signed_beacon(c1.module.keys, c1.module.digest, c1.module.seq + 4, t + 0.4, s=505.7, speed=18.2, accel=-6.0, flags=FLAG_EEBL)
        c6.receiver.offer(Item(f4, t + 0.4, "genuine", "Car 1"), t + 0.4)
        c6.receiver.process(t + 0.4, t + 0.4, 0.1)
        c6.brakes.clear()
        f5 = self.signed_beacon(c1.module.keys, c1.module.digest, c1.module.seq + 5, t + 0.76, s=512.0, speed=16.0, accel=-6.0, flags=FLAG_EEBL)
        c6.receiver.offer(Item(f5, t + 0.76, "genuine", "Car 1"), t + 0.76)
        c6.receiver.process(t + 0.76, t + 0.76, 0.1)
        self.assertFalse(c6.v2v_active(t + 0.76))  # dt=0.36 > 0.35 -> uncorroborated

        w.set_defenses(layer="mbd", on=False)
        f6 = self.signed_beacon(c1.module.keys, c1.module.digest, c1.module.seq + 6, t + 1.15, s=518.0, speed=13.7, accel=-6.0, flags=FLAG_EEBL)
        c6.receiver.offer(Item(f6, t + 1.15, "genuine", "Car 1"), t + 1.15)
        c6.receiver.process(t + 1.15, t + 1.15, 0.1)
        self.assertTrue(c6.v2v_active(t + 1.15))

    def test_layer_interaction_can_inject_low_speed_gating_and_guard_toggle(self):
        w, clock = self.make_world("trustlayer")
        car2 = w.vehicle(2)
        m2 = car2.module
        self.assertEqual(GUARD_IMU_DECEL, -3.0)

        # At low speed (<= 3.0 m/s), CAN brake injection does not trigger EEBL or guard alert.
        m2.can_inject_until = clock[0] + 2.0
        frames_slow = m2.sense_and_emit(clock[0] + 0.1, car2.s, 3.0, 0.0)
        beacon_slow = Beacon.decode(frames_slow[-1][0])
        self.assertFalse(beacon_slow.eebl)
        self.assertEqual(w.blocks["guard:can-imu-mismatch"], 0)

        # At normal speed with guard=True, mismatch is held back and logged once until cleared.
        frames_fast = m2.sense_and_emit(clock[0] + 0.2, car2.s, 20.0, 0.0)
        self.assertFalse(Beacon.decode(frames_fast[-1][0]).eebl)
        self.assertEqual(frames_fast[-1][1], "genuine")
        self.assertEqual(w.blocks["guard:can-imu-mismatch"], 1)

        # Ending injection resets _mismatch_ticks; re-injecting logs a new guard block.
        m2.can_inject_until = 0.0
        m2.sense_and_emit(clock[0] + 0.3, car2.s, 20.0, 0.0)
        m2.can_inject_until = clock[0] + 3.0
        m2.sense_and_emit(clock[0] + 0.4, car2.s, 20.0, 0.0)
        self.assertEqual(w.blocks["guard:can-imu-mismatch"], 2)

        # Turning guard OFF mid-injection on an unbroken sender (Car 3) lets can-injection frames out;
        # MBD catches brake-without-decel and revokes innocent Car 3.
        car3 = w.vehicle(3)
        car3.module.can_inject_until = clock[0] + 3.0
        w.set_defenses(layer="guard", on=False)
        advance(w, clock, 0.5)
        self.assertIn("Car 3", w.authority.revoked)
        self.assertGreater(w.blocks["mbd:brake-without-decel"], 0)

    def test_layer_interaction_gnss_time_jump_boundary_and_expiry_recovery(self):
        w, clock = self.make_world("trustlayer")
        m5 = w.vehicle(5).module
        wall = clock[0]

        # Exact +-TIME_JUMP_S (1.0 s) does NOT trigger holdover fallback.
        for off in (TIME_JUMP_S, -TIME_JUMP_S):
            m5.gnss_offset = off
            lt = m5.local_time(wall)
            self.assertAlmostEqual(lt, wall + off, places=6)
            self.assertFalse(m5.spoof_suspected)
        self.assertEqual(w.blocks["time:gnss-jump"], 0)

        # Just outside (-1.05 s) triggers holdover fallback and time:gnss-jump block.
        w.spoof_gnss(5, -1.05, duration=0.5)
        self.assertAlmostEqual(m5.local_time(clock[0]), clock[0], places=6)
        self.assertTrue(m5.spoof_suspected)
        self.assertEqual(w.blocks["time:gnss-jump"], 1)

        # After duration elapses in World.step(), spoof clears and spoof_suspected resets to False.
        advance(w, clock, 0.7)
        self.assertEqual(m5.gnss_offset, 0.0)
        self.assertFalse(m5.spoof_suspected)

        # With time=False and +8 day GNSS offset, sig layer rejects incoming certs/beacons as expired.
        w.set_defenses(layer="time", on=False)
        w.spoof_gnss(5, 8 * 24 * 3600, duration=5.0)
        advance(w, clock, 0.3)
        self.assertGreater(w.blocks["expired-cert"], 0)

    def test_world_replay_seen_classification_revocation_cancels_brakes_and_existing_brake_no_phantom(self):
        w, clock = self.make_world("trustlayer")
        c1, c2 = w.vehicle(1), w.vehicle(2)

        # Trigger a genuine brake from Car 1 so Car 2 holds an active V2V brake.
        w.scenario("real-brake", 1)
        advance(w, clock, 0.3)
        self.assertTrue(c2.v2v_active(clock[0]))
        genuine_frame = w.last_eebl_frame
        self.assertTrue(genuine_frame in w._seen)

        # While Car 2 is already braking (was=True), injecting a second fake frame via on_react
        # extends Car 2's brakes without counting a fresh phantom brake.
        kp_evil = KeyPair()
        c_evil = w.authority.enrol("Evil", kp_evil.public_bytes)
        fake = self.signed_beacon(kp_evil, c_evil.digest, 1, clock[0], s=210.0, speed=20.0, accel=-7.0, flags=FLAG_EEBL)
        phantom_before = w.counters["phantom"]
        w.on_react(c2.receiver, c_evil.digest, Item(fake, clock[0], "forged", "attacker"), clock[0])
        self.assertEqual(w.counters["phantom"], phantom_before)
        self.assertIn(c_evil.digest, c2.brakes)

        # Revoking Evil immediately cancels Evil's brake entry across all followers.
        w.authority.revoke("Evil", "test cancel")
        self.assertNotIn(c_evil.digest, c2.brakes)

        # World.step() tags injected frames in _seen as "replay" and unseen mutations as "forged".
        w.set_defenses("baseline")  # sig=True, fresh=False, mbd=False
        c1.brakes.clear()
        c2.brakes.clear()
        c2.real_brake_until = 0.0
        c1.real_brake_until = 0.0
        advance(w, clock, V2V_HOLD_S + 0.2)
        self.assertFalse(c2.v2v_active(clock[0]))

        w.inject(genuine_frame)
        mutated = bytearray(genuine_frame)
        mutated[-1] ^= 0x01
        w.inject(bytes(mutated))
        advance(w, clock, 0.1)
        self.assertGreaterEqual(w.counters["phantom"], 1)
        self.assertGreater(w.blocks["bad-signature"], 0)


class TestFreshWindowAndTokenBucket(SimTestCase):
    seed = 23
    ts_pad = 0.0004

    def test_receiver_fresh_window_exact_boundaries_and_seq_half_range_wrap(self):
        kp = KeyPair()
        w2, clock2 = self.make_world("trustlayer", seed=24)
        cert2 = w2.authority.ca.issue(kp.public_bytes, now=clock2[0])
        for v in w2.vehicles:
            v.receiver.learn_cert(cert2)
        t_step = round(clock2[0] + 0.1, 3)

        # Test via Receiver.offer/process at exact local_now=t_step.
        rx = w2.vehicles[0].receiver
        before = Counter(w2.blocks)
        rx.offer(Item(self.signed_beacon(kp, cert2.digest, 10, t_step - FRESH_PAST_S, s=100.0), t_step, "forged", "x"), t_step)
        rx.process(t_step, t_step, 0.1)
        self.assertEqual(Counter(w2.blocks) - before, Counter())

        rx.offer(Item(self.signed_beacon(kp, cert2.digest, 11, t_step + FRESH_FUTURE_S, s=115.0), t_step, "forged", "x"), t_step)
        rx.process(t_step, t_step, 0.1)
        self.assertEqual(Counter(w2.blocks) - before, Counter())

        # Same timestamp as prev.ts with seq + 1 passes fresh, but dt=0.0 < 0.02 prevents EEBL corroboration.
        rx.offer(Item(self.signed_beacon(kp, cert2.digest, 12, t_step + FRESH_FUTURE_S,
                                         s=w2.vehicles[0].s + 20.0, accel=-5.0, flags=FLAG_EEBL), t_step, "forged", "x"), t_step)
        rx.process(t_step, t_step, 0.1)
        self.assertFalse(w2.vehicles[0].v2v_active(t_step))

        # 0.501s past -> stale; 0.251s future -> future.
        t_later = t_step + 0.3
        rx.offer(Item(self.signed_beacon(kp, cert2.digest, 13, t_later - FRESH_PAST_S - 0.001, s=121.0), t_later, "forged", "x"), t_later)
        rx.offer(Item(self.signed_beacon(kp, cert2.digest, 14, t_later + FRESH_FUTURE_S + 0.001, s=121.0), t_later, "forged", "x"), t_later)
        rx.process(t_later, t_later, 0.1)
        diff = Counter(w2.blocks) - before
        self.assertEqual(diff["stale"], 1)
        self.assertEqual(diff["future"], 1)

        # Half-range seq boundary: delta == 0x7FFF passes; delta == 0x8000 is blocked as replay-duplicate.
        rx.offer(Item(self.signed_beacon(kp, cert2.digest, (12 + 0x7FFF) & 0xFFFF, t_later, s=121.0), t_later, "forged", "x"), t_later)
        rx.process(t_later, t_later, 0.1)
        self.assertEqual((Counter(w2.blocks) - before)["replay-duplicate"], 0)
        rx.offer(Item(self.signed_beacon(kp, cert2.digest, (12 + 0x7FFF + 0x8000) & 0xFFFF, t_later + 0.05, s=122.0),
                      t_later + 0.05, "forged", "x"), t_later + 0.05)
        rx.process(t_later + 0.05, t_later + 0.05, 0.1)
        self.assertEqual((Counter(w2.blocks) - before)["replay-duplicate"], 1)

    def test_receiver_flood_token_bucket_fractional_refill_and_cert_rate_window(self):
        w, clock = self.make_world("trustlayer", seed=25)
        rx = w.vehicles[1].receiver
        car1 = w.vehicles[0]
        t0 = clock[0] + 1.0
        before = Counter(w.blocks)

        # Exhaust RATE_BURST (20) non-EEBL tokens for known sender Car 1 at t0.
        for i in range(int(RATE_BURST) + 2):
            f = self.signed_beacon(car1.module.keys, car1.module.digest, 1000 + i, t0, s=car1.s)
            rx.offer(Item(f, t0, "genuine", car1.name), t0)
        self.assertEqual((Counter(w.blocks) - before)["flood:rate-limit"], 2)
        rx.queue.clear()

        # +0.12s adds 1.8 tokens -> 1 passes (0.8 left), 2nd is rate-limited.
        t1 = t0 + 0.12
        for i in range(2):
            f = self.signed_beacon(car1.module.keys, car1.module.digest, 1100 + i, t1, s=car1.s)
            rx.offer(Item(f, t1, "genuine", car1.name), t1)
        self.assertEqual((Counter(w.blocks) - before)["flood:rate-limit"], 3)
        rx.queue.clear()

        # +0.12s more adds 1.8 tokens (0.8 + 1.8 = 2.6) -> 2 pass, 3rd blocked.
        t2 = t1 + 0.12
        for i in range(3):
            f = self.signed_beacon(car1.module.keys, car1.module.digest, 1200 + i, t2, s=car1.s)
            rx.offer(Item(f, t2, "genuine", car1.name), t2)
        self.assertEqual((Counter(w.blocks) - before)["flood:rate-limit"], 4)
        rx.queue.clear()

        # Cert rate window: NEW_CERTS_PER_S (3) uses strict (now - t0 > 1.0).
        bad_certs = []
        for _ in range(NEW_CERTS_PER_S + 1):
            kp = KeyPair()
            c = KeyPair()  # non-CA signer
            body = CERT_BODY.pack(1, kp.public_bytes, int(t0) - 60, int(t0) + 3600, hashed_id8(c.public_bytes))
            bad_certs.append(bytes([T_CERT]) + body + c.sign(body))
        for frame in bad_certs:
            rx.offer(Item(frame, t0, "forged", "attacker"), t0)
        self.assertEqual((Counter(w.blocks) - before)["flood:cert-rate"], 1)

        # At exact t0 + 1.0, window has NOT expired (1.0 > 1.0 is False).
        new_kp = KeyPair()
        good_cert = w.authority.ca.issue(new_kp.public_bytes, now=t0)
        good_frame = bytes([T_CERT]) + good_cert.encode()
        rx.offer(Item(good_frame, t0 + 1.0, "genuine", "new"), t0 + 1.0)
        self.assertEqual((Counter(w.blocks) - before)["flood:cert-rate"], 2)
        self.assertNotIn(good_cert.digest, rx.certs)

        # At t0 + 1.01 (> 1.0), slot opens and valid cert is queued and learned.
        rx.offer(Item(good_frame, t0 + 1.01, "genuine", "new"), t0 + 1.01)
        rx.process(t0 + 1.01, t0 + 1.01, 0.1)
        self.assertIn(good_cert.digest, rx.certs)

    def test_layer_interaction_forge_with_sig_off_fresh_on_poisons_seq_and_mbd_saves_leader(self):
        # 1. sig=False, fresh=True, mbd=False: forged frames cause phantom brake AND poison Car 1's seq track.
        w1, clock1 = self.make_world("none", seed=26, fresh=True)
        lead = w1.vehicles[0]
        evil_kp = KeyPair()
        t_next = round(clock1[0] + 0.1, 3)
        for i in range(4):
            forged = self.signed_beacon(evil_kp, lead.module.digest, lead.module.seq + 2 + i,
                                        t_next, s=(lead.s + 25.0) % RING_M, speed=20.0, accel=-7.0, flags=FLAG_EEBL)
            w1.inject(forged)
        advance(w1, clock1, 0.2)
        self.assertGreater(w1.counters["phantom"], 0)
        self.assertGreater(w1.blocks["replay-duplicate"], 0)
        self.assertGreater(w1.counters["genuine_rejected"], 0)

        # 2. Enabling mbd=True (sig=False, fresh=True): teleport catches forged frames before track update,
        #    blocks phantom brakes, preserves Car 1's seq, and Authority refuses forged evidence without revoking Car 1.
        w2, clock2 = self.make_world("none", seed=26, fresh=True, mbd=True)
        lead2 = w2.vehicles[0]
        t_next2 = round(clock2[0] + 0.1, 3)
        for i in range(4):
            forged = self.signed_beacon(evil_kp, lead2.module.digest, lead2.module.seq + 2 + i,
                                        t_next2 + 0.05 + i * 0.05, s=(lead2.s + 25.0) % RING_M,
                                        speed=20.0, accel=-7.0, flags=FLAG_EEBL)
            w2.inject(forged)
        advance(w2, clock2, 0.3)
        self.assertEqual(w2.counters["phantom"], 0)
        self.assertGreater(w2.blocks["mbd:teleport"], 0)
        self.assertNotIn("Car 1", w2.authority.revoked)
        self.assertEqual(w2.counters["genuine_rejected"], 0)

    def test_layer_interaction_hazard_flag_only_and_sig_off_crl_bypass_after_distrust(self):
        w, clock = self.make_world("trustlayer", seed=27)
        c1, c2 = w.vehicles[0], w.vehicles[1]
        # FLAG_HAZARD alone does not trigger appendleft priority or brake-without-decel or V2V reaction.
        before = Counter(w.blocks)
        haz = self.signed_beacon(c1.module.keys, c1.module.digest, c1.module.seq + 1, clock[0] + 0.05,
                                 s=c1.s + 1.0, speed=c1.v, accel=0.0, flags=FLAG_HAZARD)
        c2.receiver.offer(Item(haz, clock[0] + 0.05, "genuine", c1.name), clock[0] + 0.05)
        self.assertIs(c2.receiver.queue[-1].data, haz)
        c2.receiver.process(clock[0] + 0.05, clock[0] + 0.05, 0.1)
        self.assertEqual((Counter(w.blocks) - before)["mbd:brake-without-decel"], 0)
        self.assertFalse(c2.v2v_active(clock[0] + 0.05))

        # Disable sig (keep fresh+mbd) and revoke Car 3: CRL IS still enforced when mbd=True,
        # so revoked Car 3 remains blocked as "revoked" even after DISTRUST_S (10s) expires.
        w.set_defenses(layer="sig", on=False)
        c3 = w.vehicles[2]
        bad_f = self.signed_beacon(c3.module.keys, c3.module.digest, c3.module.seq + 2, clock[0] + 0.2,
                                   s=c3.s + 4.0, speed=85.0, accel=0.0, flags=0)
        w.inject(bad_f)
        advance(w, clock, 0.1)
        self.assertIn("Car 3", w.authority.revoked)
        self.assertGreater(w.blocks["mbd:limits"], 0)

        # Immediately after revocation, Car 3 is blocked via CRL ("revoked") rather than local-distrust.
        advance(w, clock, 0.3)
        self.assertGreater(w.blocks["revoked"], 0)
        self.assertEqual(w.blocks["mbd:local-distrust"], 0)

        # Advance past DISTRUST_S (10.0s); Car 3 stays blocked as "revoked" because mbd enforces CRL.
        advance(w, clock, DISTRUST_S + 0.2)
        before_after_expiry = Counter(w.blocks)
        advance(w, clock, 0.3)
        diff = Counter(w.blocks) - before_after_expiry
        self.assertEqual(diff["mbd:local-distrust"], 0)
        self.assertGreater(diff["revoked"], 0)


class TestNearMissAndSnapshot(SimTestCase):
    seed = 23
    ts_pad = 0.0004

    def test_world_near_miss_hysteresis_stopped_eebl_and_snapshot_metrics(self):
        w, clock = self.make_world("trustlayer", seed=28)
        lead, fol = w.vehicles[0], w.vehicles[1]
        # Force a close gap < NEAR_MISS_GAP_M (6.0m): edge-triggered counter increments once across ticks.
        fol.s = (lead.s - 9.0) % RING_M   # gap = 9.0 - CAR_LEN(4.5) = 4.5 < 6.0
        fol.v = lead.v
        advance(w, clock, 0.3)
        self.assertEqual(w.counters["near_miss"], 1)

        # Separate >= 6.0m, then close < 6.0m again -> counts a second near miss.
        fol.s = (lead.s - 15.0) % RING_M  # gap = 10.5 >= 6.0
        advance(w, clock, 0.2)
        fol.s = (lead.s - 9.5) % RING_M   # gap = 5.0 < 6.0
        advance(w, clock, 0.2)
        self.assertEqual(w.counters["near_miss"], 2)

        # Real-brake to complete stop (v == 0): EEBL clears once v <= 3.0 without MBD false alarms.
        w.vehicles[3].v = 2.0
        w.vehicles[3].real_brake_until = clock[0] + 2.0
        advance(w, clock, 1.5)
        self.assertEqual(w.vehicles[3].v, 0.0)
        self.assertFalse(Beacon.decode(w.vehicles[3].module.last_frame).eebl)
        self.assertEqual(w.counters["genuine_rejected"], 0)

        # Snapshot metrics["blocked"] only sums reasons mapped by layer_of().
        w.inject(b"\x99\x00\x01")
        advance(w, clock, 0.1)
        snap = w.snapshot()
        expected_blocked = sum(n for r, n in w.blocks.items() if layer_of(r))
        self.assertEqual(snap["metrics"]["blocked"], expected_blocked)
        self.assertGreater(w.blocks["malformed"], 0)
        self.assertIsNone(layer_of("malformed"))


class TestRadioRangeAndEviction(SimTestCase):
    seed = 31
    ts_pad = 0.0004

    def test_world_radio_range_300m_and_seen_30000_eviction_and_ghost_ring_wrap(self):
        # 1. RADIO_RANGE_M = 300.0 boundary across 0/1000 seam + external inject reaches beyond 300m.
        w, clock = self.make_world("baseline", seed=35, fresh=True)
        positions = [100.0, 900.0, 799.5, 650.0, 500.0, 350.0]
        for v, pos in zip(w.vehicles, positions):
            v.s = pos
            v.v = 20.0
            v.a = 0.0
            v.brakes.clear()
        advance(w, clock, 0.1)
        # Re-anchor positions around RADIO_RANGE_M (300.0m) just before one tick:
        w.vehicles[0].s = 100.0
        w.vehicles[1].s = 801.0   # ahead_distance ~ 299m <= RADIO_RANGE_M (won't react >250m, but updates track)
        w.vehicles[2].s = 798.0   # ahead_distance ~ 302m > RADIO_RANGE_M -> track stays stale!
        t_before_step = clock[0]
        advance(w, clock, 0.1)
        self.assertGreater(w.vehicles[1].receiver.tracks[w.vehicles[0].module.digest].ts, t_before_step)
        self.assertLessEqual(w.vehicles[2].receiver.tracks[w.vehicles[0].module.digest].ts, t_before_step)

        # World.inject (src is None) ignores RADIO_RANGE_M and reaches all 5 other vehicles.
        ext_f = self.signed_beacon(w.vehicles[0].module.keys, w.vehicles[0].module.digest,
                                   w.vehicles[0].module.seq + 50, clock[0] + 0.05, s=102.0, speed=20.0, accel=0.0)
        w.inject(ext_f)
        advance(w, clock, 0.1)
        self.assertEqual(w.vehicles[2].receiver.tracks[w.vehicles[0].module.digest].seq,
                         Beacon.decode(ext_f).seq)

        # 2. World._remember evicts oldest entry after 30,000 items.
        sentinel = b"S" * BEACON_LEN
        w._remember(sentinel)
        self.assertIn(sentinel, w._seen)
        for i in range(30005):
            w._remember(i.to_bytes(4, "big"))
        self.assertNotIn(sentinel, w._seen)

        # 3. compromise-ghost near 1000m seam: ghost_s wraps modulo 1000; mbd=False harms, mbd=True revokes.
        w_nom, clk_nom = self.make_world("baseline", seed=36, fresh=True)
        w_nom.vehicles[3].s = 970.0
        w_nom.vehicles[4].s = 926.0
        w_nom.scenario("compromise-ghost", 4)
        advance(w_nom, clk_nom, 0.5)
        self.assertLess(w_nom.vehicles[3].module.ghost_s, 100.0)
        self.assertGreater(w_nom.counters["phantom"], 0)

        w_mbd, clk_mbd = self.make_world("trustlayer", seed=36)
        w_mbd.vehicles[3].s = 970.0
        w_mbd.vehicles[4].s = 926.0
        w_mbd.scenario("compromise-ghost", 4)
        advance(w_mbd, clk_mbd, 0.5)
        self.assertEqual(w_mbd.counters["phantom"], 0)
        self.assertIn("Car 4", w_mbd.authority.revoked)

    def test_layer_interaction_sub_threshold_gnss_spoof_silences_and_deafens_and_replay_recovery(self):
        # Sub-threshold (-0.6s, |offset| <= TIME_JUMP_S=1.0) evades time layer -> silences AND deafens Car 2.
        w, clock = self.make_world("trustlayer", seed=37)
        w.begin_attack("gnss-replay", 3.0)
        w.spoof_gnss(2, -0.6, duration=5.0)
        advance(w, clock, 3.2)
        res = w.matrix["gnss-replay"][w.defenses_label()]
        self.assertFalse(w.vehicles[1].module.spoof_suspected)
        self.assertEqual(res["verdict"], "harm")
        self.assertIn("Car 2 silenced", res["summary"])
        self.assertIn("Car 2 deaf", res["summary"])

        # fresh=False with sig=True, mbd=True, flood=True: FIFO EEBL priority preserves arrival
        # order in queue, so injecting [f2, f1] processes f2 then f1 with no phantom brake.
        w2, clk2 = self.make_world("trustlayer", seed=38, fresh=False)
        w2.scenario("real-brake", 1)
        advance(w2, clk2, 0.5)
        car1 = w2.vehicles[0]
        rec_frames = list(car1.module.recent)[-2:]
        self.assertEqual(len(rec_frames), 2)
        w2.vehicles[0].real_brake_until = 0.0
        advance(w2, clk2, 3.0)
        ph_before = w2.counters["phantom"]
        for f in reversed(rec_frames):
            w2.inject(f)
        advance(w2, clk2, 0.1)
        self.assertEqual(w2.counters["phantom"], ph_before)
        advance(w2, clk2, 1.0)
        self.assertNotIn("Car 1", w2.authority.revoked)
        self.assertEqual(w2.counters["innocent_revoked"], 0)


class TestTimeToggleAndRadioRange(SimTestCase):
    ts_pad = 0.0
    wrap_s = False

    def test_layer_interaction_time_toggle_recovery_and_subthreshold_gnss_spoof(self):
        w = World(seed=3, udp=False)
        now = time.time()
        w.clock = lambda: now
        w._last_t = now - TICK_S
        w.set_defenses(preset="trustlayer")

        # Sub-threshold +0.4s spoof (< TIME_JUMP_S=1.0): time layer stays silent,
        # but Car 2's beacons arrive 0.4s in the future (> FRESH_FUTURE_S=0.25) at followers.
        w.spoof_gnss(2, 0.4, duration=1.0)
        for _ in range(4):
            now += TICK_S
            w.step(now)
        self.assertFalse(w.vehicle(2).module.spoof_suspected)
        self.assertEqual(w.blocks["time:gnss-jump"], 0)
        self.assertGreater(w.blocks["future"], 0)

        # Let sub-threshold spoof expire, then apply -30s spoof with time=False and recover mid-spoof.
        now += 1.2
        w.step(now)
        w.set_defenses(layer="time", on=False)
        w.spoof_gnss(5, -30.0, duration=3.0)
        for _ in range(3):
            now += TICK_S
            w.step(now)
        self.assertFalse(w.vehicle(5).module.spoof_suspected)
        self.assertGreater(w.blocks["stale"], 0)

        # Enable time layer while -30s spoof is still active: recovers immediately and counts only 1 block.
        w.set_defenses(layer="time", on=True)
        now += TICK_S
        w.step(now)
        self.assertTrue(w.vehicle(5).module.spoof_suspected)
        self.assertEqual(w.blocks["time:gnss-jump"], 1)

        # After spoof_until expires, gnss_offset resets to 0.0 and spoof_suspected clears.
        for _ in range(35):
            now += TICK_S
            w.step(now)
        self.assertEqual(w.vehicle(5).module.gnss_offset, 0.0)
        self.assertFalse(w.vehicle(5).module.spoof_suspected)

    def test_layer_interaction_asymmetric_radio_vs_react_range_and_v2v_expiry(self):
        w = World(seed=5, udp=False)
        now = time.time()
        w.clock = lambda: now
        w._last_t = now - TICK_S
        w.set_defenses(preset="trustlayer")

        # Arrange vehicles to test 300 m radio range vs 250 m ahead-only react range:
        # Car 2 at 500 m; Car 1 at 550 m (50 m ahead); Car 3 at 225 m (275 m behind);
        # Car 4 at 180 m (320 m behind, outside 300 m); Car 5/6 at 950/900 m (outside 300 m).
        positions = [550.0, 500.0, 225.0, 180.0, 950.0, 900.0]
        for v, pos in zip(w.vehicles, positions):
            v.s, v.v = pos, 20.0
        self.assertGreater(RADIO_RANGE_M, 275.0)

        # Warm up 1 tick, then have Car 2 lie with fake-brake.
        now += TICK_S
        w.step(now)
        c2 = w.vehicle(2)
        c2.module.compromise = "fake-brake"
        c2.module.compromise_until = now + 2.0

        for _ in range(4):
            now += TICK_S
            w.step(now)

        # Car 1 (ahead) and Car 3 (275 m behind) both heard Car 2 via 300 m radio range,
        # caught the lie (MBD), and together revoked Car 2, without any phantom braking.
        self.assertEqual(w.counters["phantom"], 0)
        self.assertIn("Car 2", w.authority.revoked)
        self.assertIn(c2.module.digest, w.vehicle(1).receiver.distrust)
        self.assertIn(c2.module.digest, w.vehicle(3).receiver.distrust)
        self.assertNotIn(c2.module.digest, w.vehicle(4).receiver.distrust)

        # Verify V2V brake hold expires cleanly after V2V_HOLD_S (1.0 s) on a real brake.
        w.vehicle(1).s, w.vehicle(3).s = 540.0, 500.0
        w.vehicle(3).brakes.clear()
        w.vehicle(1).real_brake_until = now + 0.3
        for _ in range(4):
            now += TICK_S
            w.step(now)
        self.assertTrue(w.vehicle(3).v2v_active(now))
        for _ in range(int(V2V_HOLD_S / TICK_S) + 3):
            now += TICK_S
            w.step(now)
        self.assertFalse(w.vehicle(3).v2v_active(now))

        # defenses_label formatting across presets and custom combinations.
        w.set_defenses(preset="none")
        self.assertEqual(w.defenses_label(), "No security")
        w.set_defenses(preset="baseline")
        self.assertEqual(w.defenses_label(), "Signatures only")
        w.set_defenses(layer="fresh", on=True)
        self.assertEqual(w.defenses_label(), "Custom: sig, fresh")

    def test_layer_interaction_flood_without_sig_vs_revoked_eebl_priority(self):
        w = World(seed=9, udp=False)
        now = time.time()
        w.clock = lambda: now
        w._last_t = now - TICK_S

        # 1. flood=True with sig=False: cheap flood checks activate in offer();
        # unknown senders are dropped before queueing and never hit queue-overflow.
        w.set_defenses(preset="none")
        w.set_defenses(layer="flood", on=True)
        rx = w.vehicle(2).receiver
        junk = bytes([T_BEACON]) + b"\x99" * (BEACON_LEN - 1)
        for _ in range(QUEUE_CAP + 10):
            rx.offer(Item(junk, now, "forged", "attacker"), now)
        self.assertEqual(len(rx.queue), 0)
        self.assertEqual(w.blocks["queue-overflow"], 0)
        self.assertEqual(w.blocks["flood:unknown-sender"], QUEUE_CAP + 10)
        rx.process(now, now, TICK_S)
        self.assertEqual(len(rx.queue), 0)

        # 2. With flood=True and sig=True, a revoked vehicle still uses rate buckets and
        # COST_LOOKUP=0.2, so flooding FLAG_EEBL cannot exhaust the 400/s budget.
        w.set_defenses(preset="trustlayer")
        c3 = w.vehicle(3)
        w.authority.revoke("Car 3", "test revocation")
        flood_count = int(RATE_BURST) + 10
        for i in range(flood_count):
            frame = self.signed_beacon(c3.module.keys, c3.module.digest, 500 + i, now, c3.s, 20.0, -7.0, FLAG_EEBL)
            rx.offer(Item(frame, now, "compromised", "Car 3"), now)
        self.assertEqual(w.blocks["flood:rate-limit"], 10)
        rx.process(now, now, TICK_S)
        self.assertEqual(w.blocks["revoked"], int(RATE_BURST))
        self.assertLess(rx.load, (int(RATE_BURST) * COST_LOOKUP) / (BUDGET_PER_S * TICK_S) + 0.05)

    def test_world_window_preemption_latency_harm_and_on_block_accounting(self):
        w = World(seed=17, udp=False)
        now = time.time()
        w.clock = lambda: now
        w._last_t = now - TICK_S
        w.set_defenses(preset="trustlayer")

        # Window 1 preempted by Window 2 writes Window 1 into world.matrix.
        w.begin_attack("forge", 5.0)
        w.begin_attack("replay", 5.0)
        self.assertIn("forge", w.matrix)

        # Genuine reaction arriving > 0.1s after t_air fails the window with latency harm.
        c1 = w.vehicle(1)
        c2 = w.vehicle(2)
        c2.s = (c1.s - 40.0) % RING_M
        late_frame = self.signed_beacon(c1.module.keys, c1.module.digest, 900, now, c1.s, 15.0, -7.0, FLAG_EEBL)
        w.on_react(c2.receiver, c1.module.digest, Item(late_frame, now - 0.15, "genuine", "Car 1"), now)
        w.end_attack_in(0.0)
        w.step(now)
        res = w.matrix["replay"][w.defenses_label()]
        self.assertEqual(res["verdict"], "harm")
        self.assertIn("budget 100 ms", res["summary"])

        # on_block ignores genuine items blocked for "revoked" or "mbd:*" but counts "stale".
        before_rej = w.counters["genuine_rejected"]
        before_missed = w.counters["missed"]
        w.on_block(c2.receiver, "revoked", Item(late_frame, now, "genuine", "Car 1"))
        w.on_block(c2.receiver, "mbd:teleport", Item(late_frame, now, "genuine", "Car 1"))
        self.assertEqual(w.counters["genuine_rejected"], before_rej)
        self.assertEqual(w.counters["missed"], before_missed)

        w.on_block(c2.receiver, "stale", Item(late_frame, now, "genuine", "Car 1"))
        self.assertEqual(w.counters["genuine_rejected"], before_rej + 1)
        self.assertEqual(w.counters["missed"], before_missed + 1)


if __name__ == "__main__":
    unittest.main()
