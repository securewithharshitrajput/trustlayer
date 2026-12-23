"""Tests for the developer tools: the fuzz harness, the benchmark helpers, and
the attack frame generators they use. Everything here is offline and fast.
"""
import math
import os
import random
import subprocess
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tools import bench  # noqa: E402
from tools.fuzz import run as fuzz_run  # noqa: E402
from trustlayer.attacks import fuzz_frames, junk_frame  # noqa: E402
from trustlayer.message import (T_BEACON, T_CERT, Beacon, decode_cert_frame,  # noqa: E402
                                encode_cert_frame)
from trustlayer.receiver import Item  # noqa: E402
from trustlayer.sim import World  # noqa: E402


def seeds() -> list:
    b = Beacon.build(os.urandom(8), 1, time.time(), 10.0, 20.0, -7.0, 1)
    b.sig = os.urandom(64)
    w = World(seed=1, udp=False)
    return [b.encode()] + [encode_cert_frame(v.module.cert) for v in w.vehicles]


class TestFuzzRun(unittest.TestCase):
    def test_run_reports_counts_for_every_target(self):
        r = fuzz_run(200)
        self.assertEqual(r["found"], {})
        counts = r["counts"]
        for key in ("decode cases", "receiver cases", "authority cases", "fleet cases"):
            self.assertGreater(counts[key], 0, key)

    def test_run_is_deterministic_for_a_seed(self):
        a = fuzz_run(200, seed=7)
        b = fuzz_run(200, seed=7)
        self.assertEqual(a["found"], {})
        self.assertEqual(a["counts"], b["counts"])

    def test_cli_exits_zero(self):
        proc = subprocess.run(
            [sys.executable, "tools/fuzz.py", "--cases", "200"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("No crashes", proc.stdout)


class TestBenchHelpers(unittest.TestCase):
    def setUp(self):
        self.doc = ROOT / "docs" / "BENCHMARK.md"
        self.before = self.doc.read_bytes()
        self.mtime = self.doc.stat().st_mtime_ns

    def test_rate_returns_a_positive_rate(self):
        r = bench.rate(lambda: None, seconds=0.05)
        self.assertIsInstance(r, float)
        self.assertGreater(r, 0.0)
        self.assertTrue(math.isfinite(r))

    def test_cpu_name_is_nonempty(self):
        name = bench.cpu_name()
        self.assertIsInstance(name, str)
        self.assertTrue(name.strip())

    def test_tick_times_short_duration_are_sane(self):
        ts = bench.tick_times("none", 0, seconds=2.5)
        self.assertIsInstance(ts, list)
        self.assertGreaterEqual(len(ts), 1)
        for t in ts:
            self.assertIsInstance(t, float)
            self.assertTrue(math.isfinite(t))
            self.assertGreaterEqual(t, 0.0)

    def test_helpers_do_not_write_benchmark_doc(self):
        bench.rate(lambda: None, seconds=0.05)
        bench.cpu_name()
        bench.tick_times("none", 0, seconds=2.5)
        self.assertEqual(self.doc.read_bytes(), self.before)
        self.assertEqual(self.doc.stat().st_mtime_ns, self.mtime)


class TestAttackFrames(unittest.TestCase):
    EXPECTED = {"random", "truncated", "extended", "bit-flip", "wrong-type",
                "extreme-field", "empty-or-tiny", "type-confusion"}

    def test_fuzz_frames_yields_every_documented_kind(self):
        rnd = random.Random(1)
        got = set()
        for kind, frame in fuzz_frames(rnd, seeds(), 400):
            self.assertIsInstance(kind, str)
            self.assertIsInstance(frame, bytes)
            got.add(kind)
        self.assertEqual(got, self.EXPECTED)

    def test_junk_frame_makes_both_frame_types(self):
        rnd = random.Random(2)
        now = time.time()
        kinds = {junk_frame(rnd, 100.0, now)[0] for _ in range(100)}
        self.assertIn(T_CERT, kinds)
        self.assertIn(T_BEACON, kinds)

    def test_junk_frames_are_rejected_or_blocked(self):
        rnd = random.Random(3)
        now = time.time()
        w = World(seed=1, udp=False)
        w.set_defenses("trustlayer")
        rx = w.vehicles[2].receiver
        for _ in range(100):
            frame = junk_frame(rnd, 100.0, now)
            rejected = False
            try:
                if frame[0] == T_CERT:
                    decode_cert_frame(frame)
                else:
                    Beacon.decode(frame)
            except ValueError:
                rejected = True
            if rejected:
                continue
            before = sum(w.blocks.values())
            item = Item(frame, now, "forged", "test")
            rx.offer(item, now)
            rx._handle(item, now, now)
            rx.queue.clear()
            self.assertGreater(sum(w.blocks.values()), before,
                               f"junk frame was not blocked: {frame.hex()}")


if __name__ == "__main__":
    unittest.main()
