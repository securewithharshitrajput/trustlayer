"""Edge cases for GNSS time sanity (holdover) and the receiver freshness window."""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer.message import Beacon  # noqa: E402
from trustlayer.module import TIME_JUMP_S  # noqa: E402
from trustlayer.receiver import FRESH_FUTURE_S, FRESH_PAST_S, Item  # noqa: E402
from trustlayer.sim import World  # noqa: E402


def new_world(preset: str = "baseline") -> World:
    w = World(seed=11, udp=False)
    w.set_defenses(preset)
    return w


def signed_frame_ms(module, seq: int, ts_ms: int, s: float,
                    speed: float = 20.0, accel: float = 0.0, flags: int = 0) -> bytes:
    """Build a beacon whose generation time is exactly ts_ms milliseconds."""
    b = Beacon.build(module.digest, seq, 0.0, s, speed, accel, flags)
    b.ts_ms = ts_ms
    b.sig = module.keys.sign(b.body())
    return b.encode()


def deliver(rx, frame: bytes, local_now: float) -> None:
    rx._handle(Item(frame, local_now, "genuine", "Car 2"), local_now, local_now)


class TestGnssTimeEdges(unittest.TestCase):
    def setUp(self):
        self.w = new_world("trustlayer")
        self.m = self.w.vehicles[0].module
        self.wall = 1000.0

    def test_small_honest_gnss_drift_is_accepted(self):
        for offset in (0.0, 0.01, -0.01, 0.1, -0.1, 0.5, -0.5, 0.999, -0.999):
            self.m.gnss_offset = offset
            self.assertAlmostEqual(self.m.local_time(self.wall), self.wall + offset, places=9)
            self.assertFalse(self.m.spoof_suspected, offset)
        self.assertEqual(self.w.blocks["time:gnss-jump"], 0)

    def test_jump_just_under_threshold_accepted_and_just_over_held(self):
        under = TIME_JUMP_S - 0.001
        self.m.gnss_offset = under
        self.assertAlmostEqual(self.m.local_time(self.wall), self.wall + under, places=9)
        self.assertFalse(self.m.spoof_suspected)
        self.assertEqual(self.w.blocks["time:gnss-jump"], 0)

        over = TIME_JUMP_S + 0.001
        self.m.gnss_offset = over
        self.assertEqual(self.m.local_time(self.wall), self.wall)
        self.assertTrue(self.m.spoof_suspected)
        self.assertEqual(self.w.blocks["time:gnss-jump"], 1)

    def test_backwards_jump_falls_back_to_holdover(self):
        self.m.gnss_offset = -30.0
        self.assertEqual(self.m.local_time(self.wall), self.wall)
        self.assertTrue(self.m.spoof_suspected)
        self.assertEqual(self.w.blocks["time:gnss-jump"], 1)
        self.assertTrue(any("GNSS time jumped -30 s" in e["text"] for e in self.w.events))

    def test_jump_during_holdover_stays_on_holdover(self):
        self.m.gnss_offset = 30.0
        self.assertEqual(self.m.local_time(self.wall), self.wall)
        self.assertTrue(self.m.spoof_suspected)
        self.assertEqual(self.w.blocks["time:gnss-jump"], 1)

        for offset in (45.0, -30.0, 100.0):
            self.m.gnss_offset = offset
            self.assertEqual(self.m.local_time(self.wall), self.wall)
            self.assertTrue(self.m.spoof_suspected)
        self.assertEqual(self.w.blocks["time:gnss-jump"], 1)

    def test_recovery_after_holdover(self):
        self.m.gnss_offset = 30.0
        self.assertEqual(self.m.local_time(self.wall), self.wall)
        self.assertTrue(self.m.spoof_suspected)

        self.m.gnss_offset = 0.0
        self.assertEqual(self.m.local_time(self.wall), self.wall)
        self.assertFalse(self.m.spoof_suspected)

        self.m.gnss_offset = 0.1
        self.assertEqual(self.m.local_time(self.wall), self.wall + 0.1)
        self.assertFalse(self.m.spoof_suspected)

        self.m.gnss_offset = -30.0
        self.assertEqual(self.m.local_time(self.wall), self.wall)
        self.assertTrue(self.m.spoof_suspected)
        self.assertEqual(self.w.blocks["time:gnss-jump"], 2)


class TestFreshnessEdges(unittest.TestCase):
    def setUp(self):
        self.w = new_world("baseline")
        self.w.set_defenses(layer="fresh", on=True)
        self.rx = self.w.vehicles[0].receiver
        self.sender = self.w.vehicles[1].module
        # Multiple of 250 ms so 0.25 s and 0.5 s edges are exact binary fractions.
        self.base_ms = (int(time.time() * 1000) // 250) * 250
        self.now = self.base_ms / 1000.0

    def test_past_freshness_edge_inclusive_and_just_past_stale(self):
        seq = 1
        deliver(self.rx,
                signed_frame_ms(self.sender, seq, self.base_ms - int(FRESH_PAST_S * 1000), 0.0),
                self.now)
        self.assertNotIn("stale", self.w.blocks)
        self.assertEqual(self.rx.tracks[self.sender.digest].seq, seq)

        seq += 1
        deliver(self.rx,
                signed_frame_ms(self.sender, seq, self.base_ms - int(FRESH_PAST_S * 1000) - 1, 0.0),
                self.now)
        self.assertEqual(self.w.blocks["stale"], 1)
        self.assertEqual(self.rx.tracks[self.sender.digest].seq, seq - 1)

    def test_future_skew_edge_inclusive_and_beyond_rejected(self):
        seq = 1
        deliver(self.rx,
                signed_frame_ms(self.sender, seq, self.base_ms + int(FRESH_FUTURE_S * 1000), 0.0),
                self.now)
        self.assertNotIn("future", self.w.blocks)
        self.assertEqual(self.rx.tracks[self.sender.digest].seq, seq)

        seq += 1
        deliver(self.rx,
                signed_frame_ms(self.sender, seq, self.base_ms + int(FRESH_FUTURE_S * 1000) + 1, 0.0),
                self.now)
        self.assertEqual(self.w.blocks["future"], 1)
        self.assertEqual(self.rx.tracks[self.sender.digest].seq, seq - 1)


if __name__ == "__main__":
    unittest.main()
