"""Lossy radio channel tests for TrustLayer.

Run fast suite (< 20 s):  .venv/bin/python -m unittest tests/test_lossy_channel.py -v
Run full multi-seed soak: TL_SLOW=1 .venv/bin/python -m unittest tests/test_lossy_channel.py -v
"""
from __future__ import annotations

import os
import random
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer.attacks import junk_frame  # noqa: E402
from trustlayer.crypto import CERT_BODY, KeyPair  # noqa: E402
from trustlayer.message import FLAG_EEBL, RING_M, T_CERT, Beacon, ahead_distance  # noqa: E402
from trustlayer.sim import ATTACKS, World  # noqa: E402


def install_loss(world: World, loss: float, seed: int) -> None:
    """Monkeypatch inter-vehicle frame delivery to drop frames at random."""
    rng = random.Random(seed)
    for v in world.vehicles:
        orig_offer = v.receiver.offer

        def make_offer(fn):
            def wrapped(item, now):
                if item.origin != "attacker" and rng.random() < loss:
                    return
                return fn(item, now)
            return wrapped

        v.receiver.offer = make_offer(orig_offer)


def drive(world: World, clock: list[float], seconds: float, each_tick=None) -> None:
    for _ in range(int(round(seconds / 0.1))):
        clock[0] += 0.1
        if each_tick:
            each_tick()
        world.step(clock[0])


def new_lossy_world(loss: float, seed: int, warmup_s: float = 3.0) -> tuple[World, list[float]]:
    w = World(seed=seed, udp=False)
    w.set_defenses("trustlayer")
    clock = [time.time()]
    w.clock = lambda: clock[0]
    install_loss(w, loss, seed + 1000)
    if warmup_s > 0:
        drive(w, clock, warmup_s)
    return w, clock


class TestLossySoak(unittest.TestCase):
    def _run_five_min_soak(self, loss: float, seed: int) -> None:
        w, clock = new_lossy_world(loss, seed)
        rnd = random.Random(seed)
        for _ in range(20):               # 20 * 15 s = 5 simulated minutes
            w.scenario("real-brake", rnd.randint(1, 6))
            drive(w, clock, 15.0)
        c = w.counters
        self.assertEqual(c["phantom"], 0, f"loss={loss}, seed={seed}")
        self.assertEqual(c["revocations"], 0, f"loss={loss}, seed={seed}")
        self.assertEqual(c["innocent_revoked"], 0, f"loss={loss}, seed={seed}")
        self.assertEqual(w.authority.revoked, {}, f"loss={loss}, seed={seed}")
        self.assertEqual(dict(w.authority.false_reports), {}, f"loss={loss}, seed={seed}")
        self.assertEqual(w.authority.rejected_reports, 0, f"loss={loss}, seed={seed}")
        self.assertGreater(c["genuine_warnings"], 0, f"loss={loss}, seed={seed}")
        self.assertEqual(w.errors, 0, f"loss={loss}, seed={seed}")

    def test_five_minutes_at_10_30_50_percent_loss(self):
        for loss in (0.10, 0.30, 0.50):
            with self.subTest(loss=loss, seed=1):
                self._run_five_min_soak(loss, seed=1)

    @unittest.skipUnless(os.environ.get("TL_SLOW") == "1",
                         "additional seeds for 5-min soak exceed 20s; set TL_SLOW=1 to run")
    def test_five_minutes_extra_seeds(self):
        for loss in (0.10, 0.30, 0.50):
            for seed in (2, 3):
                with self.subTest(loss=loss, seed=seed):
                    self._run_five_min_soak(loss, seed=seed)


class TestLossyAttacks(unittest.TestCase):
    def _run_attack(self, name: str, seed: int, loss: float = 0.10) -> World:
        w, clock = new_lossy_world(loss, seed)
        if name == "forge":
            w.begin_attack("forge", 3.5)
            lead = w.vehicles[0]
            rogue = KeyPair()
            body = CERT_BODY.pack(1, rogue.public_bytes, int(clock[0]) - 60,
                                  int(clock[0]) + 86400, os.urandom(8))
            w.inject(bytes([T_CERT]) + body + rogue.sign(body))
            for i in range(6):
                b = Beacon.build(lead.module.digest, lead.module.seq + 1 + i, clock[0],
                                 (lead.s + 25.0 + i) % RING_M, max(lead.v - i * 0.7, 0.0),
                                 -7.0, FLAG_EEBL)
                b.sig = rogue.sign(b.body())
                w.inject(b.encode())
                drive(w, clock, 0.1)
            drive(w, clock, 3.0)
        elif name in ("replay", "gnss-replay"):
            w.scenario("real-brake", 1)
            drive(w, clock, 0.5)
            recorded = w.last_eebl_frame
            self.assertTrue(recorded)
            old = Beacon.decode(recorded)
            # Wait until recording is >= 8 s old and a target follower is in 40..200 m range.
            target = w.vehicles[4]
            for _ in range(700):
                drive(w, clock, 0.1)
                if clock[0] - old.ts < 8.0:
                    continue
                if name == "gnss-replay":
                    if 40.0 <= ahead_distance(target.s, old.s) <= 200.0:
                        break
                elif any(40.0 <= ahead_distance(v.s, old.s) <= 200.0
                         for v in w.vehicles if v.module.digest != old.digest):
                    break
            else:
                self.fail(f"timed out waiting for follower in range for {name}")
            w.begin_attack(name, 3.0)
            if name == "gnss-replay":
                w.spoof_gnss(5, old.ts - clock[0] - 0.1)
            for _ in range(4):
                w.inject(recorded)
                drive(w, clock, 0.1)
            drive(w, clock, 3.0)
        elif name == "flood":
            rnd = random.Random(seed)
            w.begin_attack("flood", None)
            junk = lambda: [w.inject(junk_frame(rnd, w.vehicles[0].s, clock[0]))  # noqa: E731
                            for _ in range(250)]
            drive(w, clock, 2.0, junk)
            w.scenario("real-brake", 1)
            drive(w, clock, 4.0, junk)
            w.end_attack_in(1.5)
            drive(w, clock, 2.0)
        else:
            w.scenario(name)
            drive(w, clock, 7.0)
        return w

    def test_every_attack_in_sim_attacks_blocked_at_10_percent_loss(self):
        tested = set()
        for seed in (1, 11, 14):
            for name in ATTACKS:
                tested.add(name)
                with self.subTest(attack=name, seed=seed):
                    w = self._run_attack(name, seed=seed, loss=0.10)
                    result = w.matrix[name]["TrustLayer"]
                    self.assertEqual(result["verdict"], "blocked",
                                     f"{name} seed={seed}: {result['summary']}")
                    self.assertEqual(w.counters["phantom"], 0, name)
                    self.assertEqual(w.counters["innocent_revoked"], 0, name)
                    self.assertEqual(w.errors, 0, name)
        self.assertEqual(tested, set(ATTACKS))

    def test_compromise_fake_after_dropped_frame_causes_no_phantom_brake(self):
        w, clock = new_lossy_world(loss=0.0, seed=1)
        car3_digest = w.vehicles[2].module.digest
        drop_next = True
        for v in w.vehicles:
            orig_offer = v.receiver.offer

            def make_offer(fn):
                def wrapped(item, now):
                    if drop_next and item.data[1:9] == car3_digest:
                        return
                    return fn(item, now)
                return wrapped

            v.receiver.offer = make_offer(orig_offer)

        drive(w, clock, 0.1)          # drop the single frame right before compromise-fake
        drop_next = False
        w.scenario("compromise-fake", 3)
        drive(w, clock, 7.0)
        self.assertEqual(w.counters["phantom"], 0)
        self.assertIn("Car 3", w.authority.revoked)
        self.assertEqual(w.matrix["compromise-fake"]["TrustLayer"]["verdict"], "blocked")


if __name__ == "__main__":
    unittest.main()
