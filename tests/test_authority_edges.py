"""Edge cases for misbehaviour reports, evidence checks and revocation at the authority."""
from __future__ import annotations

import os
import socket
import sys
import time
import unittest
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.helpers import SimTestCase, advance  # noqa: E402
from trustlayer import attacks  # noqa: E402
from trustlayer.attacks import Sniffer  # noqa: E402
from trustlayer.authority import (  # noqa: E402
    Authority,
    FALSE_REPORTS_TO_REVOKE,
    REPORT_WINDOW_S,
    REPORTS_TO_REVOKE,
)
from trustlayer.crypto import Certificate, CertificateAuthority, KeyPair, verify  # noqa: E402
from trustlayer.fleet import FleetLab  # noqa: E402
from trustlayer.mbd import (  # noqa: E402
    consecutive,
    evidence_for,
    evidence_problem,
    MAX_RUN,
    plausibility,
    replay_evidence,
    report_body,
    Track,
    track_after,
)
from trustlayer.message import (  # noqa: E402
    Beacon,
    CERT_FRAME_LEN,
    encode_cert_frame,
    FLAG_EEBL,
    RING_M,
    T_BEACON,
    T_CERT,
)
from trustlayer.receiver import (  # noqa: E402
    BUDGET_PER_S,
    COST_CERT,
    COST_LOOKUP,
    DISTRUST_S,
    Item,
    NEW_CERTS_PER_S,
    QUEUE_CAP,
    REACT_RANGE_M,
)
from trustlayer.sim import RADIO_RANGE_M, World  # noqa: E402


class TestReportAbuseAndReenrolment(unittest.TestCase):
    def test_fleet_replay_old_record_does_not_corrupt_chain_head(self):
        f = FleetLab(seed=7)
        f.run_round()
        self.assertEqual(f.audit(), "clean")
        old_rec = next(r for r in f.store if r["v"] == "Car 1" and r["seq"] == 5)

        res = f.ingest([old_rec])
        self.assertEqual(res["accepted"], 0)
        self.assertEqual(res["quarantined"], 1)

        # Subsequent genuine records from Car 1 (#41..80) must still chain cleanly
        f.quarantine.clear()
        f.run_round()
        chain_breaks = [q for q in f.quarantine if q["v"] == "Car 1" and "chain break" in q["why"]]
        self.assertEqual(chain_breaks, [], f"replay corrupted head: {chain_breaks}")
        self.assertGreaterEqual(f.heads["Car 1"][0], 80)
        self.assertEqual(f.audit(), "clean")

    def test_authority_unenrolled_false_reporter_not_revoked_when_sig_off(self):
        revoked_calls = []
        auth = Authority(defenses={"sig": False, "mbd": True})
        auth.on_revoke.append(lambda v, d: revoked_calls.append(v))

        kp1 = KeyPair()
        cert1 = auth.enrol("Car 1", kp1.public_bytes)
        t = 1_700_000_000.0
        b1 = Beacon.build(cert1.digest, 1, t, 100.0, 20.0, 0.0, 0)
        b1.sig = kp1.sign(b1.body())
        b2 = Beacon.build(cert1.digest, 2, t + 0.1, 102.0, 20.0, 0.0, 0)
        b2.sig = kp1.sign(b2.body())
        evidence = [b1.encode(), b2.encode()]

        rogue_digest = b"rogue001"
        for i in range(3):
            out = auth.report(t + 0.2 + i * 0.1, rogue_digest, cert1.digest, "teleport", evidence, b"")
            self.assertIsNone(out)

        self.assertEqual(auth.rejected_reports, 3)
        self.assertEqual(dict(auth.false_reports), {})
        self.assertEqual(auth.revoked, {})
        self.assertEqual(revoked_calls, [])

    def test_authority_self_report_ignored_and_reenrol_revokes_all_digests(self):
        auth = Authority()
        kp1, kp2 = KeyPair(), KeyPair()
        cert1 = auth.enrol("Car 1", kp1.public_bytes)
        cert2 = auth.enrol("Car 1", kp2.public_bytes)

        # Self-report is silently ignored (not rejected, not counted)
        t = 1_700_000_000.0
        bad = Beacon.build(cert1.digest, 1, t, 100.0, 95.0, 0.0, 0)
        bad.sig = kp1.sign(bad.body())
        ev = [bad.encode()]
        sig = kp1.sign(report_body(cert1.digest, cert1.digest, "limits", ev))
        self.assertIsNone(auth.report(t, cert1.digest, cert1.digest, "limits", ev, sig))
        self.assertEqual(auth.rejected_reports, 0)
        self.assertEqual(auth.revoked, {})

        # Revoking Car 1 must add BOTH enrolled certificate digests to the CRL
        auth.revoke("Car 1", "test")
        self.assertIn(cert1.digest, auth.crl)
        self.assertIn(cert2.digest, auth.crl)


class TestReportStrikesAndPruning(SimTestCase):
    def test_authority_report_mismatched_check_duplicate_reporter_and_cross_victim_strikes(self):
        auth = Authority()
        kp1, kp2, kp3 = KeyPair(), KeyPair(), KeyPair()
        c1 = auth.enrol("Car 1", kp1.public_bytes)
        c2 = auth.enrol("Car 2", kp2.public_bytes)
        c3 = auth.enrol("Car 3", kp3.public_bytes)
        t = 1_700_000_000.0

        # Evidence fails brake-without-decel, but reporter names "limits" -> rejected, provably_false=False.
        bad_brake = self.signed_beacon(kp1, c1.digest, 1, t, speed=20.0, accel=-0.5, flags=FLAG_EEBL)
        sig_mismatch = kp2.sign(report_body(c2.digest, c1.digest, "limits", [bad_brake]))
        self.assertIsNone(auth.report(t, c2.digest, c1.digest, "limits", [bad_brake], sig_mismatch))
        self.assertEqual(auth.rejected_reports, 1)
        self.assertEqual(auth.false_reports["Car 2"], 0)

        # Empty, oversized, and non-beacon evidence rejected without false-report strikes.
        for ev in ([], [bad_brake] * (MAX_RUN + 2), [encode_cert_frame(c1)]):
            sig_bad_ev = kp2.sign(report_body(c2.digest, c1.digest, "limits", ev))
            auth.report(t, c2.digest, c1.digest, "limits", ev, sig_bad_ev)
        self.assertEqual(auth.false_reports["Car 2"], 0)

        # Same reporter reporting a real violation twice within REPORT_WINDOW_S never revokes.
        sig_ok1 = kp2.sign(report_body(c2.digest, c1.digest, "brake-without-decel", [bad_brake]))
        sig_ok2 = kp2.sign(report_body(c2.digest, c1.digest, "brake-without-decel", [bad_brake]))
        self.assertIsNone(auth.report(t, c2.digest, c1.digest, "brake-without-decel", [bad_brake], sig_ok1))
        self.assertIsNone(auth.report(t + REPORT_WINDOW_S - 1.0, c2.digest, c1.digest,
                                      "brake-without-decel", [bad_brake], sig_ok2))
        self.assertNotIn("Car 1", auth.revoked)

        # False reports against two DIFFERENT honest victims accumulate to FALSE_REPORTS_TO_REVOKE (2).
        honest1 = self.signed_beacon(kp1, c1.digest, 2, t + 1.0, speed=20.0, accel=0.0)
        honest3 = self.signed_beacon(kp3, c3.digest, 1, t + 1.0, speed=20.0, accel=0.0)
        s_f1 = kp2.sign(report_body(c2.digest, c1.digest, "limits", [honest1]))
        s_f3 = kp2.sign(report_body(c2.digest, c3.digest, "brake-without-decel", [honest3]))
        auth.report(t + 1.0, c2.digest, c1.digest, "limits", [honest1], s_f1)
        self.assertEqual(auth.false_reports["Car 2"], 1)
        self.assertNotIn("Car 2", auth.revoked)
        auth.report(t + 2.0, c2.digest, c3.digest, "brake-without-decel", [honest3], s_f3)
        self.assertEqual(auth.false_reports["Car 2"], FALSE_REPORTS_TO_REVOKE)
        self.assertIn("Car 2", auth.revoked)

    def test_receiver_prunes_tracks_distrust_and_dups_preserving_recent(self):
        w, clock = self.make_world("none")
        w.set_defenses(layer="fresh", on=True)
        w.set_defenses(layer="mbd", on=True)
        rx = w.vehicles[1].receiver
        t = clock[0]

        # Populate >64 old tracks and 1 recent track.
        for i in range(66):
            d = f"old{i:05d}".encode()
            b = Beacon.build(d, 1, t - 15.0, 100.0, 20.0, 0.0, 0)
            rx.tracks[d] = rx.tracks.get(d) or type(next(iter(rx.tracks.values())))(
                b.ts, b.s, b.speed, b.accel, False, 1
            )
            rx.distrust[d] = t - 1.0
        fresh_d = b"fresh001"
        rx.tracks[fresh_d] = type(next(iter(rx.tracks.values())))(t - 1.0, 100.0, 20.0, 0.0, False, 1)
        rx.distrust[fresh_d] = t + 5.0

        # Populate >400 _dups with a mix of old (>=5s) and recent (<5s).
        for i in range(405):
            rx._dups[(b"dup00001", i, int(t * 1000))] = t - 10.0 if i < 390 else t - 1.0
        recent_b = self.signed_beacon(w.vehicles[0].module.keys, w.vehicles[0].module.digest,
                                      w.vehicles[0].module.seq + 1, t, w.vehicles[0].s, 20.0, 0.0)
        rx.offer(Item(recent_b, t, "genuine", "Car 1"), t)
        rx.process(t, t, 0.1)

        self.assertIn(fresh_d, rx.tracks)
        self.assertLess(len(rx.tracks), 20)
        self.assertIn(fresh_d, rx.distrust)
        self.assertEqual(len(rx.distrust), 1)
        self.assertLess(len(rx._dups), 30)

    def test_ring_seam_propagation_range_bounds_and_selective_cancel_brake(self):
        w = World(seed=11, udp=False)
        w.set_defenses("trustlayer")
        t0 = float(int(time.time()) + 1)
        clock = [t0]
        w.clock = lambda: clock[0]
        w._last_t = t0
        # Place Car 2 at 950m and Car 1 at 50m (100m ahead across seam); others far out of range (>300m).
        w.vehicles[1].s = 950.0
        w.vehicles[0].s = 50.0
        for idx, pos in enumerate((450.0, 500.0, 550.0, 600.0), start=2):
            w.vehicles[idx].s = pos
        advance(w, clock, 1.0)
        t = clock[0]

        c1, c2 = w.vehicles[0], w.vehicles[1]
        # Car 3 at 450m is 500m from Car 2 (> RADIO_RANGE_M=300) -> never delivered in step().
        c1.real_brake_until = t + 2.0
        advance(w, clock, 0.4)
        self.assertTrue(c2.v2v_active(clock[0]))
        self.assertNotIn(w.vehicles[2].module.digest, c2.receiver.tracks)

        # Direct delivery checks for REACT_RANGE_M (250m) vs RADIO_RANGE_M (300m) & behind-car.
        w2, clock2 = self.make_world("baseline")  # mbd=False so single EEBL triggers immediately if in range
        rx = w2.vehicles[1].receiver
        rx.owner.s = 100.0
        t2 = round(clock2[0] + 0.1, 3)
        kp1, d1 = w2.vehicles[0].module.keys, w2.vehicles[0].module.digest
        kp3, d3 = w2.vehicles[2].module.keys, w2.vehicles[2].module.digest
        kp4, d4 = w2.vehicles[3].module.keys, w2.vehicles[3].module.digest

        # 270m ahead (within 300m radio, beyond 250m react), 50m behind (s=50), and <=1m ahead (s=100.5)
        for seq, (kp, dg, pos) in enumerate([(kp1, d1, 370.0), (kp3, d3, 50.0), (kp4, d4, 100.5)], start=500):
            rx.offer(Item(self.signed_beacon(kp, dg, seq, t2, s=pos, speed=20.0, accel=-7.0, flags=FLAG_EEBL),
                          t2, "genuine", "test"), t2)
        rx.process(t2, t2, 0.1)
        self.assertIn(d1, rx.tracks)
        self.assertIn(d3, rx.tracks)
        self.assertIn(d4, rx.tracks)
        self.assertFalse(rx.owner.v2v_active(t2))

        # Selective cancel_brake on revocation: revoking Car 3 cancels d3 brake while keeping d1 brake.
        rx.owner.brakes[d1] = (t2 + 5.0, "genuine")
        rx.owner.brakes[d3] = (t2 + 5.0, "compromised")
        w2.authority.revoke("Car 3", "test")
        self.assertNotIn(d3, rx.owner.brakes)
        self.assertIn(d1, rx.owner.brakes)

        # begin_attack auto-finishes previous open window into matrix.
        w2.begin_attack("forge", None)
        w2.begin_attack("replay", 1.0)
        self.assertIn("forge", w2.matrix)


class TestSigOffReportsAndSniffer(SimTestCase):
    seed = 13

    def test_authority_sig_off_mbd_on_does_not_frame_enrolled_reporter(self):
        auth = Authority(defenses={"sig": False, "mbd": True})
        kp1, kp2 = KeyPair(), KeyPair()
        c1 = auth.enrol("Car 1", kp1.public_bytes)
        c2 = auth.enrol("Car 2", kp2.public_bytes)
        t = 1_700_000_000.0

        b1 = self.signed_beacon(kp1, c1.digest, 1, t, s=100.0, speed=20.0, accel=0.0)
        b2 = self.signed_beacon(kp1, c1.digest, 2, t + 0.1, s=102.0, speed=20.0, accel=0.0)
        # Unauthenticated caller spoofs Car 2's digest without Car 2's signature.
        for i in range(3):
            out = auth.report(t + 0.2 + i * 0.1, c2.digest, c1.digest, "teleport", [b1, b2], b"\x00" * 64)
            self.assertIsNone(out)

        self.assertEqual(auth.rejected_reports, 3)
        self.assertNotIn("Car 1", auth.revoked)
        self.assertEqual(auth.false_reports["Car 2"], 0)
        self.assertNotIn("Car 2", auth.revoked)

        # When sig=True and Car 2 genuinely signs the false reports, Car 2 IS revoked.
        auth.defenses["sig"] = True
        sig = kp2.sign(report_body(c2.digest, c1.digest, "teleport", [b1, b2]))
        for i in range(FALSE_REPORTS_TO_REVOKE):
            auth.report(t + 1.0 + i * 0.1, c2.digest, c1.digest, "teleport", [b1, b2], sig)
        self.assertEqual(auth.false_reports["Car 2"], FALSE_REPORTS_TO_REVOKE)
        self.assertIn("Car 2", auth.revoked)

    def test_sniffer_platoon_leader_with_tied_positions(self):
        sn = Sniffer(0).start()
        kp = KeyPair()
        try:
            self.assertIsNone(sn.platoon_leader())
            now = time.time()
            # Two cars tied at s=110 (990 m clear ahead) and one trailing car at s=100 (10 m ahead).
            frames = [
                self.signed_beacon(kp, b"trail001", 1, now, s=100.0),
                self.signed_beacon(kp, b"tie00001", 1, now, s=110.0),
                self.signed_beacon(kp, b"tie00002", 1, now, s=110.0),
            ]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.settimeout(5.0)
                for f in frames:
                    udp.sendto(f, ("127.0.0.1", sn.port))
                deadline = time.time() + 2.0
                while len(sn.latest) < 3 and time.time() < deadline:
                    time.sleep(0.01)

            self.assertEqual(len(sn.latest), 3)
            leader = sn.platoon_leader()
            self.assertIsNotNone(leader)
            self.assertIn(leader.digest, (b"tie00001", b"tie00002"))

            # Single-vehicle fast path returns that vehicle.
            sn.clear()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.settimeout(5.0)
                udp.sendto(frames[0], ("127.0.0.1", sn.port))
                deadline = time.time() + 2.0
                while len(sn.latest) < 1 and time.time() < deadline:
                    time.sleep(0.01)
            self.assertEqual(sn.platoon_leader().digest, b"trail001")
        finally:
            sn.stop()


class TestQuorumWindowAndExpiry(SimTestCase):
    seed = 19

    def test_malformed_t_cert_does_not_exhaust_cert_rate_or_queue_under_flood(self):
        w, clock = self.make_world("trustlayer")
        before = Counter(w.blocks)

        # Send malformed T_CERT frames (too short and too long) before a valid new vehicle cert.
        for _ in range(NEW_CERTS_PER_S + 2):
            w.inject(bytes([T_CERT, 0x00]))
            w.inject(bytes([T_CERT]) + b"\x00" * (CERT_FRAME_LEN + 20))

        kp7 = KeyPair()
        cert7 = w.authority.ca.issue(kp7.public_bytes, now=clock[0])
        w.authority.vehicle_of[cert7.digest] = "Car 7"
        w.authority._keys[cert7.digest] = kp7.public
        w.inject(encode_cert_frame(cert7))
        advance(w, clock, 0.1)

        diff = Counter(w.blocks) - before
        self.assertEqual(diff["malformed"], (NEW_CERTS_PER_S + 2) * 2 * 6)
        self.assertEqual(diff["flood:cert-rate"], 0)
        for v in w.vehicles:
            self.assertIn(cert7.digest, v.receiver.certs)

        # Subsequent beacon from Car 7 is accepted without flood:unknown-sender.
        w.inject(self.signed_beacon(kp7, cert7.digest, 1, clock[0] + 0.1, s=w.vehicles[0].s + 20.0))
        advance(w, clock, 0.1)
        self.assertEqual(w.blocks["flood:unknown-sender"], 0)

    def test_revoked_reporter_and_expired_cert_boundaries(self):
        # 1. Revoked reporter is rejected when sig=True, but accepted when sig=False & mbd=False.
        auth = Authority(defenses={"sig": True, "mbd": True})
        kp1, kp2, kp3 = KeyPair(), KeyPair(), KeyPair()
        c1 = auth.enrol("Car 1", kp1.public_bytes)
        c2 = auth.enrol("Car 2", kp2.public_bytes)
        c3 = auth.enrol("Car 3", kp3.public_bytes)
        auth.revoke("Car 2", "test revocation")
        t = 1_700_000_000.0
        clean = [self.signed_beacon(kp1, c1.digest, 1, t), self.signed_beacon(kp1, c1.digest, 2, t + 0.1)]
        sig2 = kp2.sign(report_body(c2.digest, c1.digest, "teleport", clean))
        self.assertIsNone(auth.report(t + 0.2, c2.digest, c1.digest, "teleport", clean, sig2))
        self.assertEqual(auth.rejected_reports, 1)
        self.assertEqual(auth.false_reports["Car 2"], 0)

        auth.defenses["sig"] = False
        auth.defenses["mbd"] = False
        sig3 = kp3.sign(report_body(c3.digest, c1.digest, "teleport", clean))
        self.assertIsNone(auth.report(t + 0.3, c2.digest, c1.digest, "teleport", clean, sig2))
        self.assertEqual(auth.report(t + 0.4, c3.digest, c1.digest, "teleport", clean, sig3), "Car 1")

        # 2. Exact Certificate.valid_at boundaries and negative GNSS spoof below valid_from.
        ca = CertificateAuthority()
        cert = ca.issue(kp1.public_bytes, lifetime_s=3600, now=1000)
        self.assertFalse(cert.valid_at(cert.valid_from - 0.01))
        self.assertTrue(cert.valid_at(cert.valid_from))
        self.assertTrue(cert.valid_at(cert.valid_to))
        self.assertFalse(cert.valid_at(cert.valid_to + 0.01))

        w, clock = self.make_world("trustlayer", time=False)
        w.spoof_gnss(5, -65.0, duration=3.0)
        advance(w, clock, 0.2)
        self.assertGreater(w.blocks["expired-cert"], 0)

    def test_authority_multi_check_quorum_window_boundary_and_already_revoked_noop(self):
        auth = Authority(defenses={"sig": True, "mbd": True})
        revocations: list[tuple[str, set[bytes]]] = []
        auth.on_revoke.append(lambda v, d: revocations.append((v, d)))
        kp1, kp2, kp3, kp4 = KeyPair(), KeyPair(), KeyPair(), KeyPair()
        c1 = auth.enrol("Car 1", kp1.public_bytes)
        c2 = auth.enrol("Car 2", kp2.public_bytes)
        c3 = auth.enrol("Car 3", kp3.public_bytes)
        c4 = auth.enrol("Car 4", kp4.public_bytes)
        t = 1_700_000_000.0

        # Check 1: speed-vs-accel evidence.
        ev_sva = [
            self.signed_beacon(kp4, c4.digest, 1, t, s=100.0, speed=20.0, accel=0.0),
            self.signed_beacon(kp4, c4.digest, 2, t + 0.1, s=102.0, speed=20.0, accel=-8.0, flags=FLAG_EEBL),
        ]
        # Check 2: no-slowdown evidence (>= 1.0s EEBL with < 1.5 m/s slowdown, passing speed-vs-accel).
        ev_ns = []
        s = 200.0
        for i in range(12):
            v = 20.0 - i * 0.1
            ev_ns.append(self.signed_beacon(kp4, c4.digest, 10 + i, t + 2.0 + i * 0.1,
                                            s=s, speed=v, accel=-2.5, flags=FLAG_EEBL))
            s += v * 0.1

        sig1 = kp1.sign(report_body(c1.digest, c4.digest, "speed-vs-accel", ev_sva))
        sig2 = kp2.sign(report_body(c2.digest, c4.digest, "no-slowdown", ev_ns))
        sig3 = kp3.sign(report_body(c3.digest, c4.digest, "speed-vs-accel", ev_sva))

        # Report outside REPORT_WINDOW_S does not pair with an earlier report.
        self.assertIsNone(auth.report(t, c1.digest, c4.digest, "speed-vs-accel", ev_sva, sig1))
        self.assertIsNone(auth.report(t + REPORT_WINDOW_S + 0.01, c2.digest, c4.digest, "no-slowdown", ev_ns, sig2))
        self.assertNotIn("Car 4", auth.revoked)

        # Report at exact REPORT_WINDOW_S boundary pairs with the t+6.01 report and revokes Car 4.
        revoked = auth.report(t + 2 * REPORT_WINDOW_S + 0.01, c1.digest, c4.digest, "speed-vs-accel", ev_sva, sig1)
        self.assertEqual(revoked, "Car 4")
        self.assertIn("no-slowdown", auth.revoked["Car 4"])
        self.assertIn("speed-vs-accel", auth.revoked["Car 4"])
        self.assertEqual(len(revocations), 1)

        # Third report against an already-revoked vehicle is a clean no-op.
        self.assertIsNone(auth.report(t + 2 * REPORT_WINDOW_S + 0.2, c3.digest, c4.digest,
                                      "speed-vs-accel", ev_sva, sig3))
        self.assertEqual(len(revocations), 1)
        self.assertEqual(auth.rejected_reports, 0)


class TestEnrolmentAndDistrust(SimTestCase):
    seed = 23

    def test_authority_enrol_invalid_pubkey_does_not_corrupt_state(self):
        auth = Authority(defenses={"sig": True, "mbd": True})
        kp1, kp2 = KeyPair(), KeyPair()
        c1 = auth.enrol("Car 1", kp1.public_bytes)
        c2 = auth.enrol("Car 2", kp2.public_bytes)

        bad_pub = b"\x00" * 33
        bad_cert = auth.ca.issue(bad_pub)
        for key_bytes in (bad_pub, b"short"):
            with self.assertRaises(ValueError):
                auth.enrol("Car Bad", key_bytes)

        self.assertEqual(set(auth.vehicle_of), set(auth._keys))
        self.assertNotIn(bad_cert.digest, auth.vehicle_of)

        # Subsequent report using the rejected digest must not raise KeyError.
        t = 1_700_000_000.0
        ev = [self.signed_beacon(kp1, c1.digest, 1, t, speed=95.0)]
        sig2 = kp2.sign(report_body(c2.digest, bad_cert.digest, "limits", ev))
        self.assertIsNone(auth.report(t + 0.1, c2.digest, bad_cert.digest, "limits", ev, sig2))
        sig_bad = kp2.sign(report_body(bad_cert.digest, c1.digest, "limits", ev))
        self.assertIsNone(auth.report(t + 0.2, bad_cert.digest, c1.digest, "limits", ev, sig_bad))

    def test_receiver_ignores_own_beacon_echo_and_handles_same_ts_consecutive_seq(self):
        w, clock = self.make_world("trustlayer")
        car1, car2 = w.vehicles[0], w.vehicles[1]
        before = Counter(w.blocks)

        # Echoing Car 1's own valid beacon and a truncated frame bearing Car 1's digest back to Car 1.
        own_frame = car1.module.last_frame
        own_short = bytes([T_BEACON]) + car1.module.digest + b"\x00" * 10
        for frm in (own_frame, own_short):
            car1.receiver.offer(Item(frm, clock[0], "replay", "attacker"), clock[0])
        self.assertEqual(len(car1.receiver.queue), 0)
        self.assertEqual(Counter(w.blocks) - before, Counter())

        # Same-millisecond timestamp with consecutive seq passes fresh and skips dt-based checks;
        # same seq with newer timestamp is blocked as replay-duplicate.
        t = round(clock[0] + 0.1, 3)
        seq = (car1.module.seq + 10) & 0xFFFF
        f1 = self.signed_beacon(car1.module.keys, car1.module.digest, seq, t, s=car1.s, speed=20.0, accel=0.0)
        f2 = self.signed_beacon(car1.module.keys, car1.module.digest, seq + 1, t, s=(car1.s + 30.0) % RING_M,
                                speed=20.0, accel=-9.0)
        f_dup_seq = self.signed_beacon(car1.module.keys, car1.module.digest, seq + 1, t + 0.1, s=car1.s,
                                       speed=20.0, accel=0.0)

        rx2 = car2.receiver
        rx2.offer(Item(f1, t, "genuine", car1.name), t)
        rx2.offer(Item(f2, t, "genuine", car1.name), t)
        rx2.process(t, t, 0.1)
        self.assertEqual(rx2.tracks[car1.module.digest].seq, (seq + 1) & 0xFFFF)
        self.assertEqual(w.blocks["mbd:teleport"], 0)
        self.assertEqual(w.blocks["mbd:speed-vs-accel"], 0)

        rx2.offer(Item(f_dup_seq, t + 0.1, "forged", "attacker"), t + 0.1)
        rx2.process(t + 0.1, t + 0.1, 0.1)
        self.assertEqual((Counter(w.blocks) - before)["replay-duplicate"], 1)

    def test_receiver_local_distrust_expiry_and_report_throttle_across_checks(self):
        # With sig=False, mbd=True, Authority rejects forged-sender or clean reports without revoking,
        # allowing us to test Receiver._reported 2.0 s throttle and DISTRUST_S exact expiry.
        w, clock = self.make_world("none", mbd=True)
        car1, car2 = w.vehicles[0], w.vehicles[1]
        rx2 = car2.receiver
        t = round(clock[0] + 0.1, 3)

        # 1. Catch Car 1 with limits -> reported once, distrusted for DISTRUST_S (10.0 s).
        bad_limits = self.signed_beacon(car1.module.keys, car1.module.digest, car1.module.seq + 1, t,
                                        s=car1.s, speed=95.0, accel=0.0)
        rx2.offer(Item(bad_limits, t, "compromised", car1.name), t)
        rx2.process(t, t, 0.1)
        self.assertEqual(w.blocks["mbd:limits"], 1)
        # Authority rejects because evidence is only 1 clean/non-accused? Wait: limits IS real on Car 1's key,
        # so Authority accepts the single report from Car 2 (reports=1 < REPORTS_TO_REVOKE=2).
        self.assertEqual(len(w.authority._reports["Car 1"]), 1)
        self.assertAlmostEqual(rx2.distrust[car1.module.digest], t + DISTRUST_S)

        # Clear local distrust manually after 1.0 s to probe _reported 2.0 s throttle.
        rx2.distrust.clear()
        t1 = round(t + 1.0, 3)
        bad_limits_2 = self.signed_beacon(car1.module.keys, car1.module.digest, car1.module.seq + 2, t1,
                                          s=car1.s, speed=96.0, accel=0.0)
        rx2.offer(Item(bad_limits_2, t1, "compromised", car1.name), t1)
        rx2.process(t1, t1, 0.1)
        self.assertEqual(w.blocks["mbd:limits"], 2)
        self.assertEqual(len(w.authority._reports["Car 1"]), 1)  # throttled within 2.0 s

        # Different check ("brake-without-decel") within 2.0 s is NOT throttled.
        rx2.distrust.clear()
        prev = rx2.tracks[car1.module.digest]
        t_ok = round(t + 1.1, 3)
        s_ok = (prev.s + prev.speed * (t_ok - prev.ts)) % RING_M
        ok_frame = self.signed_beacon(car1.module.keys, car1.module.digest, car1.module.seq + 2, t_ok,
                                      s=s_ok, speed=prev.speed, accel=0.0)
        rx2.offer(Item(ok_frame, t_ok, "genuine", car1.name), t_ok)
        rx2.process(t_ok, t_ok, 0.1)

        t2 = round(t + 1.2, 3)
        s2 = (s_ok + prev.speed * 0.1) % RING_M
        bad_bwd = self.signed_beacon(car1.module.keys, car1.module.digest, car1.module.seq + 3, t2,
                                     s=s2, speed=prev.speed, accel=-1.0, flags=FLAG_EEBL)
        rx2.offer(Item(bad_bwd, t2, "compromised", car1.name), t2)
        rx2.process(t2, t2, 0.1)
        self.assertEqual(w.blocks["mbd:brake-without-decel"], 1)
        self.assertEqual(len(w.authority._reports["Car 1"]), 2)

        # At exact distrust expiry (now == until), until > now is False -> valid beacon is accepted.
        until = rx2.distrust[car1.module.digest]
        s_end = (s_ok + prev.speed * (until - t_ok)) % RING_M
        good = self.signed_beacon(car1.module.keys, car1.module.digest, car1.module.seq + 4, until,
                                  s=s_end, speed=prev.speed, accel=0.0)
        rx2.offer(Item(good, until, "genuine", car1.name), until)
        rx2.process(until, until, 0.1)
        self.assertEqual(rx2.tracks[car1.module.digest].seq, (car1.module.seq + 4) & 0xFFFF)

    def test_layer_interaction_sig_off_mbd_on_forged_report_and_unknown_reporter(self):
        auth = Authority(defenses={"sig": False, "mbd": True})
        kp1, kp2 = KeyPair(), KeyPair()
        c1 = auth.enrol("Car 1", kp1.public_bytes)
        c2 = auth.enrol("Car 2", kp2.public_bytes)
        t = 1_700_000_000.0

        # Forged inner beacon signature is still rejected by MBD even with sig=False, without false strike.
        forged_ev = [self.signed_beacon(kp2, c1.digest, 1, t, speed=95.0)]
        self.assertIsNone(auth.report(t, c2.digest, c1.digest, "limits", forged_ev, b""))
        self.assertEqual(auth.rejected_reports, 1)
        self.assertEqual(auth.false_reports["Car 2"], 0)

        # Two different unregistered reporter digests both map to "unknown reporter" (only 1 distinct reporter).
        valid_ev = [self.signed_beacon(kp1, c1.digest, 2, t + 0.1, speed=95.0)]
        self.assertIsNone(auth.report(t + 0.2, b"rogue001", c1.digest, "limits", valid_ev, b""))
        self.assertIsNone(auth.report(t + 0.3, b"rogue002", c1.digest, "limits", valid_ev, b""))
        self.assertNotIn("Car 1", auth.revoked)

        # One enrolled reporter + "unknown reporter" reaches REPORTS_TO_REVOKE=2 and revokes Car 1.
        self.assertEqual(auth.report(t + 0.4, c2.digest, c1.digest, "limits", valid_ev, b""), "Car 1")
        self.assertIn("Car 1", auth.revoked)


class TestReenrolmentAndWindowScoring(SimTestCase):
    seed = 31

    def test_world_window_blocked_by_priority_revoked_fallback_and_unattributed_blocks(self):
        # Part A: blocked_by prefers the check that caught the lie over mbd:local-distrust,
        # and falls back to (revoked) when an already-revoked car attacks again.
        w, clock = self.make_world("trustlayer")
        w.scenario("compromise-fake", 3)
        advance(w, clock, 6.2)
        res1 = w.matrix["compromise-fake"]["TrustLayer"]
        self.assertEqual(res1["verdict"], "blocked")
        self.assertTrue(any("speed-vs-accel" in b for b in res1["blocked_by"]), res1)
        self.assertNotIn("local-distrust", " ".join(res1["blocked_by"]))

        # Car 3 is now revoked; re-triggering compromise-fake hits only "revoked" in the MBD layer.
        w.scenario("compromise-fake", 3)
        advance(w, clock, 6.2)
        res2 = w.matrix["compromise-fake"]["TrustLayer"]
        self.assertEqual(res2["verdict"], "blocked")
        self.assertTrue(any("revoked" in b for b in res2["blocked_by"]), res2)

        # Part B: malformed and queue-overflow are not counted in metrics["blocked"],
        # and dropping a genuine EEBL on queue-overflow increments missed and yields verdict "harm".
        w2, clock2 = self.make_world("baseline", fresh=True)
        w2.begin_attack("flood", 1.5)
        w2.inject(b"\x99\x00")
        w2.step(clock2[0] + 0.1)
        clock2[0] = round(clock2[0] + 0.1, 3)
        self.assertGreater(w2.blocks["malformed"], 0)
        self.assertEqual(w2.snapshot()["metrics"]["blocked"], 0)

        # Fill every follower's queue to QUEUE_CAP before Car 1 emits a real-brake beacon.
        w2.scenario("real-brake", 1)
        c1_digest = w2.vehicles[0].module.digest
        filler = self.signed_beacon(KeyPair(), KeyPair().public_bytes[:8], 1, clock2[0])
        for v in w2.vehicles[1:]:
            v.receiver.queue.clear()
            for _ in range(QUEUE_CAP):
                v.receiver.offer(Item(filler, clock2[0], "forged", "attacker"), clock2[0])
        # Step once: Car 1 emits EEBL, which hits queue-overflow on followers;
        # and step forward to finish window.
        clock2[0] = round(clock2[0] + 0.1, 3)
        w2.step(clock2[0])
        self.assertGreater(w2.blocks["queue-overflow"], 0)
        self.assertGreater(w2.counters["missed"], 0)
        advance(w2, clock2, 1.5)
        self.assertEqual(w2.matrix["flood"]["Custom: sig, fresh"]["verdict"], "harm")
        self.assertIn("lost", w2.matrix["flood"]["Custom: sig, fresh"]["summary"])
        self.assertNotIn(c1_digest, w2.authority.crl)

    def test_authority_reenrol_mixed_digest_evidence_and_repeated_false_report(self):
        events: list[tuple[str, str]] = []
        revoked_cb: list[tuple[str, set[bytes]]] = []
        auth = Authority(on_event=lambda lvl, txt: events.append((lvl, txt)),
                         defenses={"sig": True, "mbd": True})
        auth.on_revoke.append(lambda name, digests: revoked_cb.append((name, set(digests))))

        kp1, kp1_new, kp2 = KeyPair(), KeyPair(), KeyPair()
        c1_old = auth.enrol("Car 1", kp1.public_bytes)
        c1_new = auth.enrol("Car 1", kp1_new.public_bytes)
        c2 = auth.enrol("Car 2", kp2.public_bytes)
        t = 1_700_000_000.0

        # Self-report across two digests belonging to the same vehicle name is ignored.
        ev_bad = [self.signed_beacon(kp1_new, c1_new.digest, 1, t, speed=95.0)]
        sig_self = kp1.sign(report_body(c1_old.digest, c1_new.digest, "limits", ev_bad))
        self.assertIsNone(auth.report(t, c1_old.digest, c1_new.digest, "limits", ev_bad, sig_self))
        self.assertEqual(auth.rejected_reports, 0)

        # Mixed-digest evidence for the same vehicle is rejected without a false-report strike.
        ev_mixed = [
            self.signed_beacon(kp1, c1_old.digest, 1, t, s=100.0, speed=20.0, accel=0.0),
            self.signed_beacon(kp1_new, c1_new.digest, 2, t + 0.1, s=102.0, speed=20.0, accel=0.0),
        ]
        sig_rep = kp2.sign(report_body(c2.digest, c1_new.digest, "limits", ev_mixed))
        self.assertIsNone(auth.report(t + 0.2, c2.digest, c1_new.digest, "limits", ev_mixed, sig_rep))
        self.assertEqual(auth.rejected_reports, 1)
        self.assertEqual(auth.false_reports["Car 2"], 0)

        # Revoking Car 1 places both digests into CRL and passes both to on_revoke.
        auth.revoke("Car 1", "test")
        self.assertEqual(revoked_cb, [("Car 1", {c1_old.digest, c1_new.digest})])
        self.assertIn(c1_old.digest, auth.crl)
        self.assertIn(c1_new.digest, auth.crl)

        # World false-report with sig=False, mbd=True: rejects reports without revoking victim or liars.
        w_nosig, clock_ns = self.make_world("none", mbd=True)
        w_nosig.scenario("false-report", 2)
        advance(w_nosig, clock_ns, 4.2)
        self.assertEqual(w_nosig.authority.revoked, {})
        self.assertGreater(w_nosig.authority.rejected_reports, 0)

        # World false-report with trustlayer revokes Car 5 & Car 6; repeating with mbd=False still blocks them.
        w, clock = self.make_world("trustlayer")
        w.scenario("false-report", 2)
        self.assertIn("Car 6", w.authority.revoked)
        self.assertIn("Car 5", w.authority.revoked)
        self.assertNotIn("Car 2", w.authority.revoked)
        w.set_defenses(layer="mbd", on=False)
        w.scenario("false-report", 2)
        self.assertNotIn("Car 2", w.authority.revoked)


class TestEvidenceSizeAndPhysicsOrder(SimTestCase):
    seed = 41

    def test_authority_oversized_evidence_frame_rejected_without_overflow_error(self):
        auth = Authority(defenses={"sig": True, "mbd": True})
        kp1, kp2 = KeyPair(), KeyPair()
        c1 = auth.enrol("Car 1", kp1.public_bytes)
        c2 = auth.enrol("Car 2", kp2.public_bytes)

        # Frame >= 65536 bytes previously raised OverflowError inside report_body()
        # before _check_evidence() could reject it.
        huge = b"\x00" * 65536
        out = auth.report(100.0, c2.digest, c1.digest, "limits", [huge], b"\x00" * 64)
        self.assertIsNone(out)
        self.assertEqual(auth.rejected_reports, 1)
        self.assertEqual(auth.false_reports["Car 2"], 0)
        self.assertEqual(auth.revoked, {})

        # With sig=False and mbd=True, oversized frame is also rejected cleanly.
        auth.defenses["sig"] = False
        out2 = auth.report(100.1, c2.digest, c1.digest, "limits", [huge], b"")
        self.assertIsNone(out2)
        self.assertEqual(auth.rejected_reports, 2)
        self.assertEqual(auth.revoked, {})

    def test_mbd_plausibility_priority_negative_accel_limit_and_non_eebl_reset(self):
        kp = KeyPair()
        digest = b"abcdefgh"
        t0 = 1000.0
        f0 = self.signed_beacon(kp, digest, 10, t0, s=100.0, speed=20.0, accel=-3.0, flags=FLAG_EEBL)
        b0 = Beacon.decode(f0)
        prev = Track(ts=b0.ts, s=b0.s, speed=20.0, accel=-3.0, eebl=True, seq=10,
                     eebl_since=b0.ts - 1.5, eebl_v0=20.0, frames=(f0,), eebl_run=((b0.ts - 1.5, 20.0),))

        # 1. Extreme negative accel limit (-12.01 vs -12.0 boundary).
        b_neg_fail = Beacon.decode(self.signed_beacon(kp, digest, 11, t0 + 0.1, s=102.0, speed=18.8, accel=-12.01))
        self.assertEqual(plausibility(prev, b_neg_fail)[0], "limits")
        b_neg_ok = Beacon.decode(self.signed_beacon(kp, digest, 11, t0 + 0.1, s=102.0, speed=19.0, accel=-12.0))
        self.assertIsNone(plausibility(prev, b_neg_ok))

        # 2. Priority order when one beacon violates all checks simultaneously:
        #    limits > brake-without-decel > teleport > speed-vs-accel > no-slowdown.
        b_all = Beacon.decode(self.signed_beacon(kp, digest, 11, t0 + 0.1, s=200.0, speed=75.0, accel=1.0, flags=FLAG_EEBL))
        self.assertEqual(plausibility(prev, b_all)[0], "limits")

        b_no_lim = Beacon.decode(self.signed_beacon(kp, digest, 11, t0 + 0.1, s=200.0, speed=20.0, accel=1.0, flags=FLAG_EEBL))
        self.assertEqual(plausibility(prev, b_no_lim)[0], "brake-without-decel")

        b_no_bwd = Beacon.decode(self.signed_beacon(kp, digest, 11, t0 + 0.1, s=200.0, speed=20.0, accel=-3.0, flags=FLAG_EEBL))
        self.assertEqual(plausibility(prev, b_no_bwd)[0], "teleport")

        b_no_tp = Beacon.decode(self.signed_beacon(kp, digest, 11, t0 + 0.1, s=102.0, speed=20.0, accel=-3.5, flags=FLAG_EEBL))
        self.assertEqual(plausibility(prev, b_no_tp)[0], "speed-vs-accel")

        b_no_sva = Beacon.decode(self.signed_beacon(kp, digest, 11, t0 + 0.1, s=102.0, speed=20.0, accel=-2.5, flags=FLAG_EEBL))
        self.assertEqual(plausibility(prev, b_no_sva)[0], "no-slowdown")

        # 3. A single non-EEBL frame resets eebl_since, eebl_run, and frames.
        f_off = self.signed_beacon(kp, digest, 11, t0 + 0.1, s=102.0, speed=20.0, accel=0.0, flags=0)
        tr_off = track_after(prev, Beacon.decode(f_off), f_off)
        self.assertIsNone(tr_off.eebl_since)
        self.assertEqual(tr_off.eebl_run, ())
        self.assertEqual(tr_off.frames, (f_off,))


class TestUnknownReportersAndMaxRun(SimTestCase):
    seed = 19

    def test_authority_unknown_reporters_dedup_when_sig_off_and_mixed_check_quorum(self):
        # 1. With sig=False and mbd=False, two distinct unenrolled digests both map to
        #    "unknown reporter", so they deduplicate to 1 reporter and cannot revoke.
        auth = Authority(defenses={"sig": False, "mbd": False})
        kp_v = KeyPair()
        cv = auth.enrol("Car 1", kp_v.public_bytes)
        t = 1_700_000_000.0
        self.assertIsNone(auth.report(t, b"unknown1", cv.digest, "limits", [], b""))
        self.assertIsNone(auth.report(t + 0.1, b"unknown2", cv.digest, "limits", [], b""))
        self.assertEqual(auth.revoked, {})

        # With sig=False, mbd=False, one enrolled reporter combines with the earlier "unknown reporter"
        # entry to reach REPORTS_TO_REVOKE=2 without checking signatures or evidence.
        c2 = auth.enrol("Car 2", KeyPair().public_bytes)
        self.assertEqual(auth.report(t + 0.2, c2.digest, cv.digest, "limits", [], b"bad"), "Car 1")
        self.assertIn("reports counted, evidence not checked", auth.revoked["Car 1"])

        # Two distinct enrolled reporters with invalid sigs/empty evidence also revoke when sig=False, mbd=False.
        c3 = auth.enrol("Car 3", KeyPair().public_bytes)
        cv2 = auth.enrol("Car 4", KeyPair().public_bytes)
        self.assertIsNone(auth.report(t + 0.3, c2.digest, cv2.digest, "limits", [], b"bad"))
        self.assertEqual(auth.report(t + 0.4, c3.digest, cv2.digest, "teleport", [], b"bad"), "Car 4")
        self.assertIn("reports counted, evidence not checked", auth.revoked["Car 4"])

        # 2. With sig=True and mbd=True, two reporters citing different valid checks combine
        #    within REPORT_WINDOW_S, and UTF-8 check names > 32 bytes are rejected without a strike.
        auth2 = Authority(defenses={"sig": True, "mbd": True})
        kp1, kp2, kp3 = KeyPair(), KeyPair(), KeyPair()
        d1 = auth2.enrol("Car 1", kp1.public_bytes).digest
        d2 = auth2.enrol("Car 2", kp2.public_bytes).digest
        d3 = auth2.enrol("Car 3", kp3.public_bytes).digest

        ev_lim = [self.signed_beacon(kp1, d1, 1, t, speed=75.0, accel=0.0)]
        ev_bwd = [self.signed_beacon(kp1, d1, 2, t + 0.1, speed=20.0, accel=-1.0, flags=FLAG_EEBL)]

        long_utf8_check = "é" * 17  # 34 UTF-8 bytes > 32
        sig_long = kp2.sign(report_body(d2, d1, long_utf8_check, ev_lim))
        self.assertIsNone(auth2.report(t + 0.2, d2, d1, long_utf8_check, ev_lim, sig_long))
        self.assertEqual(auth2.rejected_reports, 1)
        self.assertEqual(auth2.false_reports["Car 2"], 0)

        sig_r2 = kp2.sign(report_body(d2, d1, "limits", ev_lim))
        sig_r3 = kp3.sign(report_body(d3, d1, "brake-without-decel", ev_bwd))
        self.assertIsNone(auth2.report(t + 0.3, d2, d1, "limits", ev_lim, sig_r2))
        self.assertEqual(auth2.report(t + 0.4, d3, d1, "brake-without-decel", ev_bwd, sig_r3), "Car 1")
        self.assertIn("brake-without-decel", auth2.revoked["Car 1"])
        self.assertIn("limits", auth2.revoked["Car 1"])
        self.assertIn("evidence verified", auth2.revoked["Car 1"])

    def test_authority_max_run_truncation_no_strike_and_revoked_witness_report_history(self):
        auth = Authority(defenses={"sig": True, "mbd": True})
        kp_v, kp_r1, kp_r2, kp_r3 = KeyPair(), KeyPair(), KeyPair(), KeyPair()
        dv = auth.enrol("Car 1", kp_v.public_bytes).digest
        dr1 = auth.enrol("Car 2", kp_r1.public_bytes).digest
        dr2 = auth.enrol("Car 3", kp_r2.public_bytes).digest
        dr3 = auth.enrol("Car 4", kp_r3.public_bytes).digest
        t0 = 1_700_000_000.0

        def honest_run(n: int) -> list[bytes]:
            frames = []
            s, v = 100.0, 40.0
            for i in range(n):
                frames.append(self.signed_beacon(kp_v, dv, 100 + i, t0 + i * 0.1, s=s, speed=v, accel=-5.0, flags=FLAG_EEBL))
                v_next = v - 0.5
                s = (s + (v + v_next) / 2 * 0.1) % RING_M
                v = v_next
            return frames

        # 60 (MAX_RUN) and 61 (MAX_RUN + 1) honest frames are rejected WITHOUT false-report strike.
        for count in (MAX_RUN, MAX_RUN + 1):
            ev = honest_run(count)
            sig = kp_r1.sign(report_body(dr1, dv, "no-slowdown", ev))
            self.assertIsNone(auth.report(t0 + 7.0, dr1, dv, "no-slowdown", ev, sig))
        self.assertEqual(auth.rejected_reports, 2)
        self.assertEqual(auth.false_reports["Car 2"], 0)

        # 62 (> MAX_RUN + 1) frames rejected as "wrong amount of evidence", no strike.
        ev62 = honest_run(MAX_RUN + 2)
        sig62 = kp_r1.sign(report_body(dr1, dv, "no-slowdown", ev62))
        self.assertIsNone(auth.report(t0 + 7.1, dr1, dv, "no-slowdown", ev62, sig62))
        self.assertEqual(auth.rejected_reports, 3)
        self.assertEqual(auth.false_reports["Car 2"], 0)

        # 59 (< MAX_RUN) honest frames DO incur provably-false report strikes, revoking at 2.
        ev59 = honest_run(MAX_RUN - 1)
        sig59 = kp_r1.sign(report_body(dr1, dv, "no-slowdown", ev59))
        for k in range(FALSE_REPORTS_TO_REVOKE):
            auth.report(t0 + 7.2 + k * 0.1, dr1, dv, "no-slowdown", ev59, sig59)
        self.assertEqual(auth.false_reports["Car 2"], FALSE_REPORTS_TO_REVOKE)
        self.assertIn("Car 2", auth.revoked)

        # Valid report from dr2 before dr2 is revoked still counts toward REPORTS_TO_REVOKE when dr3 reports.
        ev_bad = [self.signed_beacon(kp_v, dv, 300, t0 + 10.0, speed=85.0)]
        self.assertIsNone(auth.report(t0 + 10.0, dr2, dv, "limits", ev_bad, kp_r2.sign(report_body(dr2, dv, "limits", ev_bad))))
        auth.revoke("Car 3", "revoked separately")
        # New report from revoked Car 3 is rejected, while Car 4's valid report completes the quorum.
        self.assertIsNone(auth.report(t0 + 10.5, dr2, dv, "limits", ev_bad, kp_r2.sign(report_body(dr2, dv, "limits", ev_bad))))
        self.assertEqual(REPORTS_TO_REVOKE, 2)
        self.assertEqual(auth.report(t0 + 11.0, dr3, dv, "limits", ev_bad, kp_r3.sign(report_body(dr3, dv, "limits", ev_bad))), "Car 1")


class TestReportWindowAndCheckBinding(SimTestCase):
    seed = 23
    ts_pad = 0.0004

    def test_authority_report_window_boundaries_and_dual_cert_self_quorum_blocked(self):
        auth = Authority(defenses={"sig": True, "mbd": True})
        kp1, kp2_a, kp2_b, kp3 = KeyPair(), KeyPair(), KeyPair(), KeyPair()
        d1 = auth.enrol("Car 1", kp1.public_bytes).digest
        d2_a = auth.enrol("Car 2", kp2_a.public_bytes).digest
        d2_b = auth.enrol("Car 2", kp2_b.public_bytes).digest
        d3 = auth.enrol("Car 3", kp3.public_bytes).digest
        t = 1_700_000_000.0

        ev_bad = [bytearray(self.signed_beacon(kp1, d1, 1, t, speed=80.0, accel=0.0))]
        # Car 2 reporting via two different enrolled digests still counts as 1 vehicle name.
        sig_2a = kp2_a.sign(report_body(d2_a, d1, "limits", ev_bad))
        sig_2b = kp2_b.sign(report_body(d2_b, d1, "limits", ev_bad))
        self.assertIsNone(auth.report(t, d2_a, d1, "limits", ev_bad, sig_2a))
        self.assertIsNone(auth.report(t + 1.0, d2_b, d1, "limits", ev_bad, sig_2b))
        self.assertNotIn("Car 1", auth.revoked)

        # Outside REPORT_WINDOW_S forward (+6.01s) and backward (-6.01s from previous): still not revoked.
        sig_3 = kp3.sign(report_body(d3, d1, "limits", ev_bad))
        self.assertIsNone(auth.report(t + 1.0 + REPORT_WINDOW_S + 0.01, d3, d1, "limits", ev_bad, sig_3))
        self.assertNotIn("Car 1", auth.revoked)
        self.assertIsNone(auth.report(t + 0.9, d2_a, d1, "limits", ev_bad, sig_2a))
        self.assertNotIn("Car 1", auth.revoked)

        # Exactly at REPORT_WINDOW_S (6.0s): two distinct vehicles revoke Car 1.
        self.assertEqual(auth.report(t + 0.9 + REPORT_WINDOW_S, d3, d1, "limits", ev_bad, sig_3), "Car 1")

        # Empty evidence is rejected without a false-report strike; 1 clean frame gets 1 strike.
        kp4 = KeyPair()
        d4 = auth.enrol("Car 4", kp4.public_bytes).digest
        sig_empty = kp3.sign(report_body(d3, d4, "limits", []))
        self.assertIsNone(auth.report(t, d3, d4, "limits", [], sig_empty))
        self.assertEqual(auth.false_reports["Car 3"], 0)
        ev_clean = [self.signed_beacon(kp4, d4, 1, t, speed=20.0, accel=0.0)]
        sig_clean = kp3.sign(report_body(d3, d4, "limits", ev_clean))
        self.assertIsNone(auth.report(t + 0.1, d3, d4, "limits", ev_clean, sig_clean))
        self.assertEqual(auth.false_reports["Car 3"], 1)

    def test_authority_dual_violation_check_binding_and_track_after_fallback_reset(self):
        auth = Authority(defenses={"sig": True, "mbd": True})
        kp1, kp2, kp3 = KeyPair(), KeyPair(), KeyPair()
        d1 = auth.enrol("Car 1", kp1.public_bytes).digest
        d2 = auth.enrol("Car 2", kp2.public_bytes).digest
        d3 = auth.enrol("Car 3", kp3.public_bytes).digest
        t = 1_700_000_000.0

        # Frame violates BOTH limits (speed=80>70) and brake-without-decel (eebl, accel=-1.0).
        dual_bad = [self.signed_beacon(kp1, d1, 1, t, speed=80.0, accel=-1.0, flags=FLAG_EEBL)]
        sig_wrong_chk = kp2.sign(report_body(d2, d1, "brake-without-decel", dual_bad))
        self.assertIsNone(auth.report(t, d2, d1, "brake-without-decel", dual_bad, sig_wrong_chk))
        self.assertEqual(auth.rejected_reports, 1)
        self.assertEqual(auth.false_reports["Car 2"], 0)

        # With sig=False, mbd=True: evidence signed by wrong key is rejected, clean evidence gives 0 strikes.
        auth_nosig = Authority(defenses={"sig": False, "mbd": True})
        a_d1 = auth_nosig.enrol("Car 1", kp1.public_bytes).digest
        a_d2 = auth_nosig.enrol("Car 2", kp2.public_bytes).digest
        forged_ev = [self.signed_beacon(kp2, a_d1, 1, t, speed=80.0)]
        self.assertIsNone(auth_nosig.report(t, a_d2, a_d1, "limits", forged_ev, b""))
        clean_ev = [self.signed_beacon(kp1, a_d1, 2, t + 0.1, speed=20.0)]
        self.assertIsNone(auth_nosig.report(t + 0.1, a_d2, a_d1, "limits", clean_ev, b""))
        self.assertEqual(auth_nosig.false_reports["Car 2"], 0)
        self.assertNotIn("Car 1", auth_nosig.revoked)

        # track_after fallback when prev.eebl_run is empty, and reset on non-EEBL frame.
        legacy_prev = Track(ts=t, s=100.0, speed=25.0, accel=-3.0, eebl=True, seq=1,
                            eebl_since=t, eebl_v0=25.0, frames=(b"f1",), eebl_run=())
        f2 = self.signed_beacon(kp3, d3, 2, t + 0.5, s=112.0, speed=23.5, accel=-3.0, flags=FLAG_EEBL)
        t2 = track_after(legacy_prev, Beacon.decode(f2), f2)
        self.assertEqual(t2.eebl_since, t)
        self.assertEqual(t2.eebl_v0, 25.0)
        f3 = self.signed_beacon(kp3, d3, 3, t + 0.6, s=114.3, speed=23.5, accel=0.0, flags=0)
        t3 = track_after(t2, Beacon.decode(f3), f3)
        self.assertIsNone(t3.eebl_since)
        self.assertEqual(t3.eebl_run, ())
        self.assertEqual(len(t3.frames), 1)
        self.assertIsNone(plausibility(t3, Beacon.decode(
            self.signed_beacon(kp3, d3, 4, t + 0.7, s=116.6, speed=23.0, accel=-3.0, flags=FLAG_EEBL))))


class TestCheckNamesAndBudgetDrain(SimTestCase):
    seed = 31
    ts_pad = 0.0004

    def test_authority_utf8_check_name_and_baseline_blind_revocation_and_gap_limits(self):
        auth = Authority(defenses={"sig": True, "mbd": True})
        kp1, kp2, kp3 = KeyPair(), KeyPair(), KeyPair()
        d1 = auth.enrol("Car 1", kp1.public_bytes).digest
        d2 = auth.enrol("Car 2", kp2.public_bytes).digest
        d3 = auth.enrol("Car 3", kp3.public_bytes).digest
        t = 1_700_000_000.0

        # Multi-byte UTF-8 check name: 17 chars <= 32 chars, but 34 bytes > 32 bytes.
        # Signature verifies against truncated 32-byte check, then Authority rejects "check name too long".
        utf8_check = "ü" * 17
        self.assertEqual(len(utf8_check), 17)
        self.assertGreater(len(utf8_check.encode()), 32)
        ev_bad = [self.signed_beacon(kp1, d1, 1, t, speed=85.0)]
        sig_utf8 = kp2.sign(report_body(d2, d1, utf8_check, ev_bad))
        self.assertIsNone(auth.report(t, d2, d1, utf8_check, ev_bad, sig_utf8))
        self.assertEqual(auth.rejected_reports, 1)
        self.assertEqual(auth.false_reports["Car 2"], 0)

        # Even if frame 2 breaks limits, a 0.4s gap after frame 1 fails unbroken-run check before replay_evidence.
        f1 = self.signed_beacon(kp1, d1, 1, t, s=100.0, speed=20.0)
        f2_gap = self.signed_beacon(kp1, d1, 2, t + 0.4, s=108.0, speed=90.0)
        sig_gap = kp2.sign(report_body(d2, d1, "limits", [f1, f2_gap]))
        self.assertIsNone(auth.report(t, d2, d1, "limits", [f1, f2_gap], sig_gap))
        self.assertEqual(auth.rejected_reports, 2)
        self.assertNotIn("Car 1", auth.revoked)

        # With sig=True, mbd=False (baseline): two signed reports with empty evidence revoke honest Car 1.
        auth_base = Authority(defenses={"sig": True, "mbd": False})
        b1 = auth_base.enrol("Car 1", kp1.public_bytes).digest
        b2 = auth_base.enrol("Car 2", kp2.public_bytes).digest
        b3 = auth_base.enrol("Car 3", kp3.public_bytes).digest
        self.assertIsNone(auth_base.report(t, b2, b1, "limits", [], kp2.sign(report_body(b2, b1, "limits", []))))
        self.assertEqual(auth_base.report(t, b3, b1, "limits", [], kp3.sign(report_body(b3, b1, "limits", []))), "Car 1")
        self.assertIn("evidence not checked", auth_base.revoked["Car 1"])
        self.assertEqual(auth_base.false_reports["Car 2"], 0)

    def test_receiver_budget_drain_sig_off_vs_on_and_revoked_expired_priority_cost(self):
        # 1. With sig=False, queue drains completely in one tick regardless of BUDGET_PER_S.
        w_off, clock_off = self.make_world("none", seed=33)
        rx_off = w_off.vehicles[1].receiver
        car1_off = w_off.vehicles[0]
        t = clock_off[0] + 0.1
        bad_ca = CertificateAuthority("Evil")
        bad_cert = bad_ca.issue(KeyPair().public_bytes, now=t)
        bad_cert_frame = encode_cert_frame(bad_cert)
        before_off = Counter(w_off.blocks)
        rx_off.offer(Item(bad_cert_frame, t, "forged", "attacker"), t)
        for i in range(150):
            rx_off.offer(Item(self.signed_beacon(car1_off.module.keys, car1_off.module.digest,
                                                 car1_off.module.seq + 1 + i, t, s=car1_off.s), t, "genuine", "Car 1"), t)
        rx_off.process(t, t, 0.1)
        self.assertEqual(rx_off.backlog, 0)
        self.assertAlmostEqual(rx_off.load, (151 * 0.02) / (BUDGET_PER_S * 0.1), places=6)
        self.assertNotIn(bad_cert.digest, rx_off.certs)
        self.assertEqual((Counter(w_off.blocks) - before_off)["bad-cert"], 0)

        # 2. With sig=True, flood=False: 15 bad certs (COST_CERT=4.0) exceed dt=0.1 budget (40.0) -> 10 + 5 across 2 ticks.
        w, clock = self.make_world("baseline", seed=34)
        rx = w.vehicles[1].receiver
        t2 = clock[0] + 0.1
        for _ in range(15):
            c = bad_ca.issue(KeyPair().public_bytes, now=t2)
            rx.offer(Item(encode_cert_frame(c), t2, "forged", "attacker"), t2)
        rx.process(t2, t2, 0.1)
        self.assertEqual(rx.load, 1.0)
        self.assertEqual(rx.backlog, 5)
        rx.process(t2 + 0.1, t2 + 0.1, 0.1)
        self.assertEqual(rx.backlog, 0)
        self.assertAlmostEqual(rx.load, (5 * COST_CERT) / (BUDGET_PER_S * 0.1), places=6)

        # 3. With sig=True, flood=True: revoked known sender's EEBL jumps queue via appendleft,
        #    blocked at COST_LOOKUP (0.2) before ECDSA verify.
        w.set_defenses("trustlayer")
        car3 = w.vehicles[2]
        w.authority.revoke("Car 3", "test")
        before = Counter(w.blocks)
        rx.offer(Item(self.signed_beacon(car3.module.keys, car3.module.digest, car3.module.seq + 1,
                                         t2 + 0.2, s=car3.s, accel=-7.0, flags=FLAG_EEBL), t2 + 0.2, "forged", "Car 3"), t2 + 0.2)
        self.assertEqual(rx.queue[0].origin, "Car 3")
        rx.process(t2 + 0.2, t2 + 0.2, 0.1)
        self.assertEqual((Counter(w.blocks) - before)["revoked"], 1)
        self.assertAlmostEqual(rx.load, COST_LOOKUP / (BUDGET_PER_S * 0.1), places=6)


class TestNoSlowdownAndCrossVictimStrikes(SimTestCase):
    ts_pad = 0.0
    wrap_s = False

    def test_mbd_no_slowdown_resets_on_gap_and_catches_reacceleration(self):
        kp = KeyPair()
        digest = b"\xaa" * 8
        t0 = 1000.0
        # Build a valid braking run that slows >= 1.5 m/s by t0+1.0, then creeps back above v0 - 1.5.
        # Every step uses accel = -2.6 (passes brake-without-decel <= -2.5) and small dvdt
        # within |dvdt - (-2.6)| <= 3.0 (so speed-vs-accel stays clean).
        specs = [
            (0.0, 25.0, -2.6, FLAG_EEBL),
            (0.2, 24.4, -2.6, FLAG_EEBL),
            (0.4, 23.9, -2.6, FLAG_EEBL),
            (0.6, 23.4, -2.6, FLAG_EEBL),   # slowed by 1.6 m/s
            (0.8, 23.3, -2.6, FLAG_EEBL),
            (1.0, 23.3, -2.6, FLAG_EEBL),   # at 1.0s: 23.3 <= 25.0 - 1.5 -> passes
            (1.2, 23.34, -2.6, FLAG_EEBL),
            (1.4, 23.38, -2.6, FLAG_EEBL),
            (1.6, 23.43, -2.6, FLAG_EEBL),
            (1.8, 23.48, -2.6, FLAG_EEBL),
            (2.0, 23.53, -2.6, FLAG_EEBL),  # 23.53 > 25.0 - 1.5 -> triggers no-slowdown!
        ]
        s = 100.0
        prev = None
        frames: list[bytes] = []
        beacons: list[Beacon] = []
        for idx, (dt_off, spd, acc, flg) in enumerate(specs):
            if idx > 0:
                prev_dt = dt_off - specs[idx - 1][0]
                s = (s + ((specs[idx - 1][1] + spd) / 2.0) * prev_dt) % RING_M
            raw = self.signed_beacon(kp, digest, 10 + idx, t0 + dt_off, s, spd, acc, flg)
            b = Beacon.decode(raw)
            res = plausibility(prev, b)
            if idx < len(specs) - 1:
                self.assertIsNone(res, f"unexpected failure at step {idx}: {res}")
                prev = track_after(prev, b, raw)
            else:
                self.assertIsNotNone(res)
                self.assertEqual(res[0], "no-slowdown")
            frames.append(raw)
            beacons.append(b)

        ev = evidence_for(prev, frames[-1])
        self.assertIsNone(evidence_problem(beacons))
        replayed = replay_evidence(ev_beacons := [Beacon.decode(f) for f in ev])
        self.assertIsNotNone(replayed)
        self.assertEqual(replayed[0], "no-slowdown")
        self.assertEqual(len(ev_beacons), len(specs))

        # Dropping FLAG_EEBL for one frame clears eebl_since / eebl_v0 baseline.
        gap_raw = self.signed_beacon(kp, digest, 21, t0 + 2.0, s + 4.7, 23.53, 0.0, 0)
        reset_track = track_after(prev, Beacon.decode(gap_raw), gap_raw)
        self.assertIsNone(reset_track.eebl_since)
        restart_raw = self.signed_beacon(kp, digest, 22, t0 + 2.2, s + 9.4, 23.53, -3.0, FLAG_EEBL)
        self.assertIsNone(plausibility(reset_track, Beacon.decode(restart_raw)))
        new_track = track_after(reset_track, Beacon.decode(restart_raw), restart_raw)
        self.assertAlmostEqual(new_track.eebl_v0, 23.53, places=2)

    def test_authority_cross_victim_false_report_strikes_and_sig_off_exemption(self):
        defenses = {"sig": False, "mbd": True}
        auth = Authority(defenses=defenses)
        r_kp, c2_kp, c3_kp = KeyPair(), KeyPair(), KeyPair()
        r_cert = auth.enrol("Car 1", r_kp.public_bytes)
        c2_cert = auth.enrol("Car 2", c2_kp.public_bytes)
        c3_cert = auth.enrol("Car 3", c3_kp.public_bytes)

        t0 = 2000.0
        c2_clean = [self.signed_beacon(c2_kp, c2_cert.digest, 1 + i, t0 + i * 0.1, 100 + i * 2.0, 20.0, 0.0) for i in range(3)]
        c3_clean = [self.signed_beacon(c3_kp, c3_cert.digest, 1 + i, t0 + i * 0.1, 200 + i * 2.0, 20.0, 0.0) for i in range(3)]
        self.assertLess(len(c2_clean), MAX_RUN)

        # With sig=False, provably false evidence is rejected, but must NOT assign a strike.
        sig_dummy = r_kp.sign(report_body(r_cert.digest, c2_cert.digest, "limits", c2_clean))
        auth.report(t0 + 0.5, r_cert.digest, c2_cert.digest, "limits", c2_clean, sig_dummy)
        self.assertEqual(auth.rejected_reports, 1)
        self.assertEqual(auth.false_reports["Car 1"], 0)

        # With sig=True, 1 false report vs Car 2 + 1 false report vs Car 3 revokes Car 1.
        defenses["sig"] = True
        auth.report(t0 + 0.6, r_cert.digest, c2_cert.digest, "limits", c2_clean,
                    r_kp.sign(report_body(r_cert.digest, c2_cert.digest, "limits", c2_clean)))
        self.assertEqual(auth.false_reports["Car 1"], 1)
        self.assertNotIn("Car 1", auth.revoked)

        auth.report(t0 + 0.7, r_cert.digest, c3_cert.digest, "teleport", c3_clean,
                    r_kp.sign(report_body(r_cert.digest, c3_cert.digest, "teleport", c3_clean)))
        self.assertEqual(auth.false_reports["Car 1"], FALSE_REPORTS_TO_REVOKE)
        self.assertIn("Car 1", auth.revoked)
        self.assertIn(r_cert.digest, auth.crl)

        # Revoked Car 1 cannot file even a real report afterwards, nor re-enrol.
        c2_bad = [self.signed_beacon(c2_kp, c2_cert.digest, 20, t0 + 2.0, 120.0, 95.0, 0.0)]
        before_rej = auth.rejected_reports
        auth.report(t0 + 2.1, r_cert.digest, c2_cert.digest, "limits", c2_bad,
                    r_kp.sign(report_body(r_cert.digest, c2_cert.digest, "limits", c2_bad)))
        self.assertEqual(auth.rejected_reports, before_rej + 1)
        self.assertNotIn("Car 2", auth.revoked)
        with self.assertRaises(ValueError):
            auth.enrol("Car 1", KeyPair().public_bytes)


if __name__ == "__main__":
    unittest.main()
