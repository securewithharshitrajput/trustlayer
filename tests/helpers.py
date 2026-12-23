"""Shared test helpers: a simulated world on a manual clock, and hand-built signed beacons."""
from __future__ import annotations

import time
import unittest

from trustlayer.crypto import KeyPair
from trustlayer.message import RING_M, Beacon
from trustlayer.sim import World


def advance(w: World, clock: list[float], seconds: float, dt: float = 0.1) -> None:
    """Step the world forward on its manual clock."""
    steps = int(round(seconds / dt))
    for _ in range(steps):
        clock[0] = round(clock[0] + dt, 3)
        w.step(clock[0])


def make_world(preset: str = "trustlayer", seed: int = 11, **overrides: bool) -> tuple[World, list[float]]:
    """A world on a manual clock that starts on a whole second, after 1 s of warm-up traffic.

    Keyword overrides switch single defence layers on or off after the preset, e.g. fresh=False.
    """
    w = World(seed=seed, udp=False)
    w.set_defenses(preset)
    for layer, on in overrides.items():
        w.set_defenses(layer=layer, on=on)
    t0 = float(int(time.time()) + 1)
    clock = [t0]
    w.clock = lambda: clock[0]
    w._last_t = t0
    advance(w, clock, 1.0)
    return w, clock


def wall_clock_world(preset: str = "trustlayer") -> tuple[World, list[float]]:
    """A world on a manual clock set to the current wall-clock time, with no warm-up."""
    w = World(seed=7, udp=False)
    now = [time.time()]
    w.clock = lambda: now[0]
    w._last_t = now[0] - 0.1
    w.set_defenses(preset=preset)
    return w, now


def signed_beacon(kp: KeyPair, digest: bytes, seq: int, ts: float, s: float = 100.0,
                  speed: float = 20.0, accel: float = 0.0, flags: int = 0, *,
                  ts_pad: float = 0.0, wrap_s: bool = False) -> bytes:
    """Build and sign one beacon frame.

    ts_pad is added to the timestamp so that int(ts * 1000) can't round down to the
    previous millisecond. wrap_s folds the position back onto the ring.
    """
    b = Beacon.build(digest, seq, ts + ts_pad, s % RING_M if wrap_s else s, speed, accel, flags)
    b.sig = kp.sign(b.body())
    return b.encode()


def beacon_from(veh, seq: int, ts: float, s: float, speed: float, accel: float,
                flags: int = 0, keypair: KeyPair | None = None) -> bytes:
    """Build a beacon as a simulated vehicle would, signed with its key (or another one)."""
    b = Beacon.build(veh.module.digest, seq, ts, s, speed, accel, flags)
    b.sig = (keypair or veh.module.keys).sign(b.body())
    return b.encode()


class SimTestCase(unittest.TestCase):
    """Test case with world and beacon helpers.

    Each suite sets its own seed, so the background traffic differs between suites.
    """

    seed = 11
    ts_pad = 0.0005
    wrap_s = True

    def make_world(self, preset: str = "trustlayer", seed: int | None = None,
                   **overrides: bool) -> tuple[World, list[float]]:
        return make_world(preset, self.seed if seed is None else seed, **overrides)

    def signed_beacon(self, kp: KeyPair, digest: bytes, seq: int, ts: float, s: float = 100.0,
                      speed: float = 20.0, accel: float = 0.0, flags: int = 0) -> bytes:
        return signed_beacon(kp, digest, seq, ts, s, speed, accel, flags,
                             ts_pad=self.ts_pad, wrap_s=self.wrap_s)
