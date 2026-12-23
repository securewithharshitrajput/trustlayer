"""The research options: real-world conditions, alternative designs, the parameter
registry and the experiment runner. The demo's defaults must stay exactly as they were."""
from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

from trustlayer import params
from trustlayer.authority import QUARANTINE_S, Authority
from trustlayer.crypto import KeyPair
from trustlayer.experiments import EXPERIMENTS, _poison_run
from trustlayer.lab import SCENARIOS, run, run_many
from trustlayer.mbd import REFIX_MAX_M, Track, plausibility
from trustlayer.message import FLAG_EEBL, FLAG_GNSS_REFIX, FLAG_UNCONFIRMED, Beacon
from trustlayer.options import Options
from trustlayer.receiver import PENDING_PER_SENDER, PENDING_SENDERS, Item
from trustlayer.sim import World

ROOT = Path(__file__).resolve().parent.parent


def beacon(ts: float, s: float, speed: float, accel: float, flags: int = 0, seq: int = 2) -> Beacon:
    return Beacon.decode(Beacon.build(b"\x01" * 8, seq, ts, s, speed, accel, flags).encode() + bytes(64))


class TestOptionsAndDefaults(unittest.TestCase):
    def test_defaults_are_the_demo(self):
        self.assertTrue(Options().is_default)
        self.assertEqual(Options().changed(), {})
        w = World(seed=1, udp=False)
        self.assertTrue(w.options.is_default)
        self.assertEqual(len(w.vehicles), 6)
        self.assertEqual([round(v.s) for v in w.vehicles], [220, 176, 132, 88, 44, 0])

    def test_invalid_values_are_refused(self):
        for bad in ({"vehicles": 1}, {"vehicles": 101}, {"grip": 0.0}, {"guard_mode": "maybe"},
                    {"revocation": "never"}, {"unknown_eebl": "keep"}, {"gnss_refix_every_s": 2.0},
                    {"imu_bias": 9.0}, {"refix_tolerance": "yes"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                Options(**bad)
        with self.assertRaises(ValueError):
            Options.from_dict({"warp_drive": True})

    def test_parse_from_command_line_pairs(self):
        o = Options.parse(["grip=0.15", "guard_mode=downgrade", "refix_tolerance=on", "vehicles=20",
                           "gnss_noise_m=none"])
        self.assertEqual((o.grip, o.guard_mode, o.refix_tolerance, o.vehicles, o.gnss_noise_m),
                         (0.15, "downgrade", True, 20, None))
        with self.assertRaises(ValueError):
            Options.parse(["grip"])

    def test_vehicle_count_option_spreads_cars_round_the_ring(self):
        w = World(seed=1, udp=False, options=Options(vehicles=20))
        self.assertEqual(len(w.vehicles), 20)
        self.assertEqual(w.vehicle(20).name, "Car 20")
        gaps = sorted({round((a.s - b.s) % 1000.0) for a, b in zip(w.vehicles, w.vehicles[1:])})
        self.assertEqual(gaps, [44])


class TestLowGrip(unittest.TestCase):
    def test_ice_hold_suppresses_genuine_warning(self):
        m = run("real-brake", options=Options(grip=0.15))["metrics"]
        self.assertGreater(m["followers"], 0)
        self.assertEqual(m["warned"], 0)

    def test_ice_downgrade_warns_every_follower(self):
        m = run("real-brake", options=Options(grip=0.15, guard_mode="downgrade"))["metrics"]
        self.assertEqual(m["warned_share"], 1.0)
        self.assertEqual(m["auto_brakes"], 0)          # warn-only: no automatic braking on an unconfirmed brake
        self.assertEqual(m["innocent_revoked"], 0)

    def test_ice_without_guard_revokes_honest_car(self):
        m = run("real-brake", options=Options(grip=0.15), layers={"guard": False}, duration=10.0)["metrics"]
        self.assertGreater(m["mbd_false_alarms"], 0)
        self.assertEqual(m["innocent_revoked"], 1)

    def test_dry_road_brake_is_unchanged_by_downgrade(self):
        m = run("real-brake", options=Options(guard_mode="downgrade"))["metrics"]
        self.assertEqual(m["warned_share"], 1.0)
        self.assertEqual(m["warn_only"], 0)

    def test_downgraded_dongle_causes_no_phantom_braking(self):
        m = run("can-inject", options=Options(guard_mode="downgrade"))["metrics"]
        self.assertEqual(m["verdict"], "blocked")
        self.assertEqual(m["phantom_brakes"], 0)
        self.assertGreater(m["nuisance_warnings"], 0)
        self.assertEqual(m["innocent_revoked"], 0)

    def test_unconfirmed_flag_only_counts_in_downgrade_mode(self):
        b = beacon(10.0, 100.0, 20.0, -1.0, FLAG_EEBL | FLAG_UNCONFIRMED)
        self.assertEqual(plausibility(None, b)[0], "brake-without-decel")
        self.assertEqual(plausibility(None, b, Options())[0], "brake-without-decel")
        self.assertIsNone(plausibility(None, b, Options(guard_mode="downgrade")))

    def test_unconfirmed_flag_does_not_excuse_impossible_values(self):
        b = beacon(10.0, 100.0, 90.0, -1.0, FLAG_EEBL | FLAG_UNCONFIRMED)
        self.assertEqual(plausibility(None, b, Options(guard_mode="downgrade"))[0], "limits")


class TestGnssRefix(unittest.TestCase):
    def test_refix_without_tolerance_revokes_honest_cars(self):
        m = run("honest", options=Options(gnss_refix_every_s=20.0, gnss_refix_m=20.0))["metrics"]
        self.assertGreater(m["gnss_refixes"], 0)
        self.assertGreater(m["mbd_false_alarms"], 0)
        self.assertGreater(m["innocent_revoked"], 0)

    def test_refix_tolerance_prevents_false_alarms(self):
        m = run("honest", options=Options(gnss_refix_every_s=20.0, gnss_refix_m=20.0,
                                          refix_tolerance=True))["metrics"]
        self.assertGreater(m["gnss_refixes"], 0)
        self.assertEqual(m["mbd_false_alarms"], 0)
        self.assertEqual(m["innocent_revoked"], 0)

    def test_ghost_still_blocked_with_tolerance(self):
        m = run("compromise-ghost", options=Options(refix_tolerance=True))["metrics"]
        self.assertEqual(m["verdict"], "blocked")
        self.assertEqual(m["liars_removed"], 1)

    def test_tolerance_rules(self):
        tol = Options(refix_tolerance=True)
        prev = Track(ts=10.0, s=100.0, speed=20.0, accel=0.0, eebl=False, seq=1)
        jump = beacon(10.1, 122.0, 20.0, 0.0, FLAG_GNSS_REFIX)
        self.assertEqual(plausibility(prev, jump)[0], "teleport")                  # option off
        self.assertIsNone(plausibility(prev, jump, tol))                           # one marked re-fix: fine
        unmarked = beacon(10.1, 122.0, 20.0, 0.0)
        self.assertEqual(plausibility(prev, unmarked, tol)[0], "teleport")         # must be marked
        prev.refix_ts = 7.0
        self.assertEqual(plausibility(prev, jump, tol)[0], "teleport")             # second within 5 s
        prev.refix_ts = None
        far = beacon(10.1, 100.0 + REFIX_MAX_M + 15.0, 20.0, 0.0, FLAG_GNSS_REFIX)
        self.assertEqual(plausibility(prev, far, tol)[0], "teleport")              # too big

    def test_refix_evidence_never_gives_an_honest_reporter_a_strike(self):
        auth = Authority(options=Options(refix_tolerance=True))
        kp = KeyPair()
        cert = auth.enrol("Car 1", kp.public_bytes)

        def frame(seq, ts, s, flags=0):
            b = Beacon.build(cert.digest, seq, ts, s, 20.0, 0.0, flags)
            b.sig = kp.sign(b.body())
            return b

        beacons = [frame(1, 10.0, 100.0), frame(2, 10.1, 122.0, FLAG_GNSS_REFIX)]
        problem, provably_false = auth._check_evidence(cert.digest, "Car 1", [b.encode() for b in beacons],
                                                       "teleport")
        self.assertIn("inconclusive", problem)
        self.assertFalse(provably_false)


class TestStagedRevocation(unittest.TestCase):
    def test_permanent_is_the_default(self):
        auth = Authority()
        auth.enrol("Car 1", KeyPair().public_bytes)
        auth.revoke("Car 1", "test", t=100.0)
        auth.tick(100.0 + 10 * QUARANTINE_S)
        self.assertIn("Car 1", auth.revoked)

    def test_quarantine_lifts_after_its_time(self):
        auth = Authority(options=Options(revocation="staged"))
        cert = auth.enrol("Car 1", KeyPair().public_bytes)
        restored = []
        auth.on_restore.append(lambda v, d: restored.append(v))
        auth.revoke("Car 1", "test", t=100.0)
        self.assertIn(cert.digest, auth.crl)
        auth.tick(100.0 + QUARANTINE_S - 1.0)
        self.assertIn("Car 1", auth.quarantined)
        auth.tick(100.0 + QUARANTINE_S)
        self.assertNotIn(cert.digest, auth.crl)
        self.assertNotIn("Car 1", auth.revoked)
        self.assertEqual(restored, ["Car 1"])
        self.assertEqual(auth.history[-1]["end"], 100.0 + QUARANTINE_S)

    def test_second_strike_is_permanent(self):
        auth = Authority(options=Options(revocation="staged"))
        auth.enrol("Car 1", KeyPair().public_bytes)
        auth.revoke("Car 1", "first", t=100.0)
        auth.tick(100.0 + QUARANTINE_S)
        auth.revoke("Car 1", "second", t=200.0)
        self.assertNotIn("Car 1", auth.quarantined)
        auth.tick(10_000.0)
        self.assertIn("Car 1", auth.revoked)

    def test_review_can_confirm_or_clear(self):
        auth = Authority(options=Options(revocation="staged"))
        auth.enrol("Car 1", KeyPair().public_bytes)
        auth.enrol("Car 2", KeyPair().public_bytes)
        auth.revoke("Car 1", "x", t=1.0)
        auth.revoke("Car 2", "y", t=1.0)
        auth.confirm("Car 1")
        auth.clear("Car 2", 5.0)
        auth.tick(10_000.0)
        self.assertIn("Car 1", auth.revoked)
        self.assertNotIn("Car 2", auth.revoked)
        auth.revoke("Car 2", "again", t=20.0)          # cleared strikes don't count
        self.assertIn("Car 2", auth.quarantined)

    def test_staged_still_removes_liars(self):
        m = run("compromise-fake", options=Options(revocation="staged"))["metrics"]
        self.assertEqual(m["verdict"], "blocked")
        self.assertEqual(m["liars_removed"], 1)


class TestHoldForCert(unittest.TestCase):
    def test_hold_for_cert_cuts_new_neighbour_delay(self):
        drop = run("new-neighbour")["metrics"]
        hold = run("new-neighbour", options=Options(unknown_eebl="hold-for-cert"))["metrics"]
        self.assertGreater(drop["missed_frames"], 0)
        self.assertEqual(hold["missed_frames"], 0)
        self.assertLess(hold["brake_to_warning_s"], drop["brake_to_warning_s"])

    def test_held_frames_are_bounded_and_expire(self):
        w = World(seed=1, udp=False, options=Options(unknown_eebl="hold-for-cert"))
        w.set_defenses("trustlayer")
        rx = w.vehicles[0].receiver
        kp = KeyPair()
        for i in range(PENDING_SENDERS + 5):
            for seq in range(PENDING_PER_SENDER + 2):
                b = Beacon.build(i.to_bytes(8, "big"), seq, 1000.0, 50.0, 20.0, -7.0, FLAG_EEBL)
                b.sig = kp.sign(b.body())
                rx.offer(Item(b.encode(), 1000.0, "forged", "attacker"), 1000.0)
        self.assertEqual(len(rx._pending), PENDING_SENDERS)
        self.assertTrue(all(len(h) == PENDING_PER_SENDER for h in rx._pending.values()))
        rx.process(1001.0, 1001.0, 0.1)
        self.assertEqual(rx._pending, {})
        self.assertGreater(w.blocks["flood:unknown-sender"], PENDING_SENDERS * PENDING_PER_SENDER)


class TestDensity(unittest.TestCase):
    def test_dense_traffic_overloads_receiver_but_hard_brakes_get_through(self):
        m = run("real-brake", options=Options(vehicles=100, lanes=4))["metrics"]
        self.assertGreater(m["neighbours_in_range"], 50)
        self.assertEqual(m["max_receiver_load"], 1.0)
        self.assertGreater(m["max_backlog"], 1000)
        self.assertGreater(m["honest_frames_lost_share"], 0.3)    # neighbours' position updates go stale
        self.assertEqual(m["warned_share"], 1.0)                  # hard-brake frames jump the queue

    def test_one_lane_of_100_cars_is_a_jam(self):
        w = World(seed=1, udp=False, options=Options(vehicles=100))
        self.assertLess(w.vehicles[0].v, 3.0)                     # below the speed at which a hard brake is announced
        w = World(seed=1, udp=False, options=Options(vehicles=100, lanes=4))
        self.assertEqual(w.vehicles[0].v, 22.0)

    def test_lanes_keep_their_own_leader(self):
        w = World(seed=1, udp=False, options=Options(vehicles=8, lanes=2))
        self.assertEqual([v.lane for v in w.vehicles], [0, 1] * 4)
        w.step(w.clock())
        for v in w.vehicles:
            self.assertGreater(v.gap, 30.0)                        # 44 m per car in each lane, not 22 m
        with self.assertRaises(ValueError):
            Options(vehicles=6, lanes=4)


class TestParams(unittest.TestCase):
    def test_every_registered_parameter_exists(self):
        for p in params.table():
            self.assertIsInstance(p["value"], (int, float), p["name"])

    def test_override_applies_and_restores(self):
        from trustlayer import module
        before = module.GUARD_IMU_DECEL
        with params.override({"GUARD_IMU_DECEL": -1.5}):
            self.assertEqual(module.GUARD_IMU_DECEL, -1.5)
        self.assertEqual(module.GUARD_IMU_DECEL, before)
        with self.assertRaises(ValueError):
            with params.override({"GUARD_IMU_DECEL": -1.0, "NOT_A_PARAM": 1}):
                pass
        self.assertEqual(module.GUARD_IMU_DECEL, before)

    def test_parse_keeps_the_type(self):
        self.assertEqual(params.parse(["NEW_CERTS_PER_S=5", "TELEPORT_M=12"]), {"NEW_CERTS_PER_S": 5, "TELEPORT_M": 12.0})
        self.assertIsInstance(params.parse(["NEW_CERTS_PER_S=5"])["NEW_CERTS_PER_S"], int)


class TestLab(unittest.TestCase):
    def test_every_scenario_runs(self):
        for name in SCENARIOS:
            with self.subTest(name=name):
                m = run(name, duration=4.0 if name == "honest" else None)["metrics"]
                self.assertIn("phantom_brakes", m)

    def test_runs_repeat_exactly_for_a_seed(self):
        a = run("compromise-ghost", seed=4)["metrics"]
        b = run("compromise-ghost", seed=4)["metrics"]
        self.assertEqual(a, b)

    def test_presets_give_the_demo_headline(self):
        self.assertEqual(run("can-inject", preset="baseline")["metrics"]["verdict"], "harm")
        self.assertEqual(run("can-inject", preset="trustlayer")["metrics"]["verdict"], "blocked")

    def test_run_many_averages(self):
        r = run_many("real-brake", seeds=2)
        self.assertEqual(r["seeds"], [1, 2])
        self.assertEqual(r["metrics"]["runs"], 2)
        self.assertEqual(len(r["per_seed"]), 2)

    def test_bad_input_is_refused(self):
        with self.assertRaises(ValueError):
            run("teleport-everyone")
        with self.assertRaises(ValueError):
            run("real-brake", preset="maximum")
        with self.assertRaises(ValueError):
            run("real-brake", layers={"warp": True})

    def test_every_experiment_has_a_question(self):
        for e in EXPERIMENTS.values():
            self.assertTrue(e.question.endswith("?"), e.id)


class TestFleetBoundaryPoisoning(unittest.TestCase):
    def test_boundary_poison_hurts_hard_cases_only(self):
        clean = _poison_run("none", 0.0, True, seed=1, rounds=3)
        boundary = _poison_run("boundary", 0.2, True, seed=1, rounds=3)
        crude = _poison_run("crude", 0.2, True, seed=1, rounds=3)
        self.assertEqual(crude["accepted"], 0)
        self.assertGreater(boundary["accepted"], 0)
        self.assertGreaterEqual(boundary["rN"], clean["rN"] - 3)       # the ordinary test set barely moves
        self.assertLess(boundary["edge"], clean["edge"] - 20)           # hard-to-see pedestrians are lost


class TestTools(unittest.TestCase):
    def test_experiment_cli_lists_and_runs_a_scenario(self):
        out = subprocess.run([sys.executable, str(ROOT / "tools" / "experiment.py"), "list"],
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("low-grip", out.stdout)
        out = subprocess.run([sys.executable, str(ROOT / "tools" / "experiment.py"), "scenario", "real-brake",
                              "--set", "grip=0.15", "--set", "guard_mode=downgrade", "--json"],
                             capture_output=True, text=True, timeout=120)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn('"warn_only"', out.stdout)

    def test_tara_is_consistent_and_up_to_date(self):
        out = subprocess.run([sys.executable, str(ROOT / "tools" / "tara.py"), "--check"],
                             capture_output=True, text=True, timeout=120)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)


if __name__ == "__main__":
    unittest.main()
