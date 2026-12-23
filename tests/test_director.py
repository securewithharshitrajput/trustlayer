"""End-to-end tests for the dashboard's attack Director.

Every attack is launched in-process against a World with UDP turned off and a
sniffer bound to port 0, as tests/test_hardening.py does.  The Director's real
multi-second waits are replaced by a synthetic clock that steps the world, so
each attack finishes in well under a second and no attack thread is left
behind.
"""
import os
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer import attacks  # noqa: E402
from trustlayer import director as director_mod  # noqa: E402
from trustlayer.director import Director  # noqa: E402
from trustlayer.message import FLAG_EEBL, Beacon  # noqa: E402
from trustlayer.sim import ATTACKS, World  # noqa: E402

PRESET = "baseline"
LABEL = "Signatures only"


class _DirectorClock:
    """Stand-in for the ``time`` module inside trustlayer.director.

    ``sleep`` advances a synthetic clock and steps the world, so the Director's
    multi-second waits cost nothing.  The first sleep can be gated so a test can
    observe ``busy`` while the attack thread is genuinely running.
    """

    def __init__(self, world, now):
        self.world = world
        self.now = now
        self.entered = threading.Event()
        self.release = threading.Event()
        self.release.set()

    def time(self):
        return self.now

    def sleep(self, seconds):
        if not self.release.is_set():
            self.entered.set()
            if not self.release.wait(5.0):
                raise RuntimeError("test gate was never released")
        remaining = float(seconds)
        while remaining > 1e-9:
            step = min(0.1, remaining)
            self.now += step
            self.world.step(self.now)
            remaining -= step


def _seed_recording(director, target=None):
    """Give the sniffer a recorded brake and a car that will drive past it."""
    now = time.time()
    old = Beacon.build(b"\xaa" * 8, 10, now - 10.0, 100.0, 20.0, -7.0, FLAG_EEBL)
    old.sig = b"\x00" * 64
    digest = target.module.digest if target is not None else b"\xbb" * 8
    passing = Beacon.build(digest, 5, now, 0.0, 20.0, 0.0, 0)
    passing.sig = b"\x00" * 64
    with director.sniffer.lock:
        director.sniffer.latest[digest] = (now, passing)
        director.sniffer.captured = old.encode()
        director.sniffer.captured_at = now


def _wait_for(predicate, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


class _DirectorEvent(threading.Event):
    def __init__(self, clock):
        super().__init__()
        self._clock = clock

    def wait(self, timeout=None):
        if self.is_set():
            return True
        if timeout is not None:
            self._clock.sleep(timeout)
        return self.is_set()


class _ThreadingProxy:
    def __init__(self, real_threading, clock):
        self._real = real_threading
        self._clock = clock

    def Event(self):
        return _DirectorEvent(self._clock)

    def __getattr__(self, name):
        return getattr(self._real, name)


class _DirectorCase(unittest.TestCase):
    def setUp(self):
        self.world = World(seed=1, udp=False)
        self.world.set_defenses(PRESET)
        self.director = Director(self.world, sniff_port=0)
        self._real_time = director_mod.time
        self._real_threading = director_mod.threading
        self.clock = _DirectorClock(self.world, time.time())
        self.world.clock = self.clock.time
        director_mod.time = self.clock
        director_mod.threading = _ThreadingProxy(self._real_threading, self.clock)
        # Wait for the sniffer thread so it is part of the "before" baseline.
        _wait_for(lambda: any(t.name == "sniffer" for t in threading.enumerate()), 2.0)
        self.baseline = set(threading.enumerate())

    def tearDown(self):
        self.clock.release.set()
        director_mod.time = self._real_time
        director_mod.threading = self._real_threading
        self.director.sniffer.stop()
        self.director.sniffer.sock.close()
        _wait_for(lambda: not any(t.name == "sniffer" for t in threading.enumerate()), 1.0)

    def run_attack(self, name, car=None):
        if name in ("replay", "gnss-replay"):
            target = self.world.vehicle(car or 5) if name == "gnss-replay" else None
            _seed_recording(self.director, target)
        self.clock.release.clear()
        ok, message = self.director.launch(name, car)
        self.assertTrue(ok, message)
        self.assertTrue(self.clock.entered.wait(5.0), f"{name} never reached a Director wait")
        self.assertEqual(self.director.busy, name)

        ok, message = self.director.launch(name, car)
        self.assertFalse(ok)
        self.assertIn("still running", message)

        self.clock.release.set()
        self.assertTrue(_wait_for(lambda: self.director.busy is None),
                        f"{name}: busy stuck at {self.director.busy!r}")
        self.assertTrue(_wait_for(lambda: set(threading.enumerate()) <= self.baseline),
                        f"{name}: a thread was left running: "
                        f"{set(threading.enumerate()) - self.baseline}")

        rows = self.world.matrix.get(name, {})
        self.assertEqual(list(rows), [LABEL], f"{name}: matrix rows {rows!r}")
        self.assertEqual(rows[LABEL]["defenses"], LABEL)
        self.assertEqual(rows[LABEL]["attack"], ATTACKS[name])
        self.assertIsNone(self.world.window)


class TestEveryAttack(_DirectorCase):
    def test_forge(self):
        self.run_attack("forge")

    def test_replay(self):
        self.run_attack("replay")

    def test_gnss_replay(self):
        self.run_attack("gnss-replay")

    def test_can_inject(self):
        self.run_attack("can-inject")

    def test_compromise_fake(self):
        self.run_attack("compromise-fake")

    def test_compromise_ghost(self):
        self.run_attack("compromise-ghost")

    def test_false_report(self):
        self.run_attack("false-report")

    def test_flood(self):
        real_flood = attacks.flood

        def short_flood(sniffer, rate=2500, seconds=6.0, log=print, stop=None):
            return real_flood(sniffer, rate=40, seconds=0.2, log=log)

        with mock.patch.object(director_mod.attacks, "flood", short_flood):
            self.run_attack("flood")


class TestFailureIsolation(_DirectorCase):
    def test_failing_attack_is_logged_and_clears_busy(self):
        def boom(sniffer, log=print, stop=None):
            raise RuntimeError("boom")

        with mock.patch.object(director_mod.attacks, "forge_brake", boom), \
                mock.patch.object(director_mod.traceback, "print_exc", lambda: None):
            ok, message = self.director.launch("forge")
            self.assertTrue(ok, message)
            self.assertTrue(_wait_for(lambda: self.director.busy is None),
                            f"busy stuck at {self.director.busy!r}")

        self.assertTrue(_wait_for(lambda: set(threading.enumerate()) <= self.baseline))
        failed = [e for e in self.world.events
                  if e["level"] == "harm" and e["text"] == "Attack script failed: boom"]
        self.assertEqual(len(failed), 1)
        self.assertNotIn("forge", self.world.matrix)


if __name__ == "__main__":
    unittest.main()
