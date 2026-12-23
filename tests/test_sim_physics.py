"""Ring-road physics: no collisions in honest traffic, speed limits, position
wrap-around, reaction to a real hard brake, near-miss thresholding, and reset."""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer.sim import CAR_LEN, NEAR_MISS_GAP_M, RING_M, TICK_S, World

TICK = 0.1
TEN_MINUTES = 600.0
SEEDS = (1, 2, 3)
SPEED_TOLERANCE = 0.5


def make_world(seed: int = 1, preset: str = "none"):
    w = World(seed=seed, udp=False)
    w.set_defenses(preset)
    clock = [1000.0]
    w.clock = lambda: clock[0]
    w._last_t = clock[0]
    return w, clock


def drive(w: World, clock: list, seconds: float, tick: float = TICK) -> None:
    for _ in range(int(round(seconds / tick))):
        clock[0] += tick
        w.step(clock[0])


class TestHonestTraffic(unittest.TestCase):
    def test_no_collisions_speed_limits_and_wrap_for_ten_minutes(self):
        for seed in SEEDS:
            with self.subTest(seed=seed):
                w, clock = make_world(seed=seed)
                drive(w, clock, TEN_MINUTES, tick=0.25)
                for v in w.vehicles:
                    self.assertGreaterEqual(v.v, 0.0)
                    self.assertLessEqual(v.v, v.v0 + SPEED_TOLERANCE)
                    self.assertGreaterEqual(v.s, 0.0)
                    self.assertLess(v.s, RING_M)
                self.assertEqual(w.counters.get("near_miss", 0), 0)
                self.assertEqual(sum(w.counters.values()), 0)

    def test_positions_wrap_around_the_ring(self):
        w, clock = make_world(seed=4)
        v = w.vehicles[0]
        v.s, v.v = 999.6, 8.0
        for other in w.vehicles[1:]:
            other.s, other.v = 100.0 + 40.0 * other.index, 20.0
        clock[0] += TICK
        w.step(clock[0])
        self.assertGreaterEqual(v.s, 0.0)
        self.assertLess(v.s, 1.0)
        self.assertLess(v.s, RING_M)

        # a long run never leaves the ring, whatever the seed
        w, clock = make_world(seed=9)
        drive(w, clock, 100.0)
        for v in w.vehicles:
            self.assertGreaterEqual(v.s, 0.0)
            self.assertLess(v.s, RING_M)

    def test_ahead_distance_wraps_across_origin(self):
        w, clock = make_world(seed=1)
        from trustlayer.message import ahead_distance
        self.assertAlmostEqual(ahead_distance(990.0, 10.0), 20.0)
        self.assertAlmostEqual(ahead_distance(10.0, 990.0), 980.0)
        self.assertAlmostEqual(ahead_distance(0.0, 0.0), 0.0)


class TestRealBrake(unittest.TestCase):
    def test_real_hard_brake_makes_followers_slow_down(self):
        w, clock = make_world(seed=5, preset="none")
        drive(w, clock, 2.0)
        w.scenario("real-brake", 2)
        leader = w.vehicles[1]
        follower = w.vehicles[2]
        leader_pre = leader.v
        follower_pre = follower.v
        brake_until = clock[0] + 2.0
        saw_hard_brake = False
        min_leader = leader_pre
        min_follower = follower_pre
        for _ in range(int(round(5.0 / TICK))):
            clock[0] += TICK
            w.step(clock[0])
            if clock[0] <= brake_until:
                if leader.a == -7.0:
                    saw_hard_brake = True
                min_leader = min(min_leader, leader.v)
            min_follower = min(min_follower, follower.v)
        self.assertTrue(saw_hard_brake)
        self.assertLess(min_leader, leader_pre - 10.0)
        self.assertLess(min_follower, follower_pre - 8.0)
        self.assertGreater(w.counters["genuine_warnings"], 0)


class TestNearMissThreshold(unittest.TestCase):
    def test_count_triggers_only_when_gap_drops_below_threshold(self):
        w, clock = make_world(seed=6)
        leader = w.vehicles[0]
        follower = w.vehicles[1]
        counter = w.counters

        def ride(gap: float) -> None:
            leader.s, leader.v = 500.0, 20.0
            follower.s, follower.v = 500.0 - gap - CAR_LEN, 20.0
            clock[0] += TICK
            w.step(clock[0])

        ride(20.0)
        self.assertEqual(counter["near_miss"], 0)
        self.assertFalse(follower.near_miss)

        ride(NEAR_MISS_GAP_M)  # gap == 6.0 m: exactly at threshold, not below
        self.assertEqual(counter["near_miss"], 0)
        self.assertFalse(follower.near_miss)

        ride(NEAR_MISS_GAP_M - 0.1)  # gap == 5.9 m: below threshold
        self.assertEqual(counter["near_miss"], 1)
        self.assertTrue(follower.near_miss)

        ride(NEAR_MISS_GAP_M - 0.1)  # sustained: still one count for this drop
        self.assertEqual(counter["near_miss"], 1)
        self.assertTrue(follower.near_miss)

        ride(20.0)  # gap recovers
        self.assertEqual(counter["near_miss"], 1)
        self.assertFalse(follower.near_miss)

        ride(NEAR_MISS_GAP_M - 0.1)  # a new drop counts again
        self.assertEqual(counter["near_miss"], 2)


class TestReset(unittest.TestCase):
    def test_reset_gives_fresh_keys_and_fresh_counters(self):
        w, clock = make_world(seed=8)
        drive(w, clock, 1.0)
        vs = w.vehicles
        vs[0].s, vs[0].v = 100.0, 20.0
        vs[1].s, vs[1].v = 100.0 - NEAR_MISS_GAP_M - CAR_LEN + 0.1, 20.0
        clock[0] += TICK
        w.step(clock[0])
        self.assertGreater(sum(w.counters.values()), 0)
        before = [v.module.digest for v in vs]

        w.build()

        self.assertEqual(sum(w.counters.values()), 0)
        self.assertEqual(sum(w.blocks.values()), 0)
        for v, digest in zip(w.vehicles, before):
            self.assertNotEqual(v.module.digest, digest)


if __name__ == "__main__":
    unittest.main()
