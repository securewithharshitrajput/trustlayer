"""Determinism tests.

The same seed must produce the same observable outcome for every defence preset
and every attack that can run in-process, while a different seed must produce
different traffic. Outcomes must also be independent of the wall clock, so the
world is driven with a synthetic clock starting at two different epochs.

Signatures are randomised (ECDSA nonces) and keys/certificates are freshly
generated, so these tests compare decoded outcomes and never raw frame bytes.
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer.message import Beacon  # noqa: E402
from trustlayer.sim import PRESETS, World  # noqa: E402

TICK = 0.1
WARMUP_S = 3.0
RUN_S = 8.0

# Scenarios that need no UDP, no sniffer and no background thread: they are
# driven straight through World.scenario(). "real-brake" is the honest baseline
# that exercises genuine warnings; the rest are the in-process attacks.
IN_PROCESS = ("real-brake", "can-inject", "compromise-fake", "compromise-ghost", "false-report")


def drive(world: World, clock: list, seconds: float) -> None:
    for _ in range(int(round(seconds / TICK))):
        clock[0] += TICK
        world.step(clock[0])


def run(seed: int, preset: str, scenario: str | None = None, epoch: float | None = None,
        warmup: float = WARMUP_S, seconds: float = RUN_S) -> World:
    w = World(seed=seed, udp=False)
    w.set_defenses(preset)
    clock = [time.time() if epoch is None else float(epoch)]
    w.clock = lambda: clock[0]
    # World.build() stamps _last_t with the wall clock. When driving with a
    # synthetic clock, anchor it to the chosen epoch so the first tick's dt does
    # not silently depend on when the object happened to be built.
    w._last_t = clock[0]
    drive(w, clock, warmup)
    if scenario:
        w.scenario(scenario)
    drive(w, clock, seconds)
    return w


def outcomes(w: World) -> dict:
    """Everything the task calls an outcome, with no signature or timestamp bytes."""
    matrix = {
        attack: {
            label: (r["verdict"], r["summary"], tuple(r["blocked_by"]), tuple(r["revoked"]))
            for label, r in labels.items()
        }
        for attack, labels in w.matrix.items()
    }
    return {
        "positions": tuple((v.name, v.s, v.v, v.a) for v in w.vehicles),
        "warnings": {k: w.counters[k] for k in ("genuine_warnings", "phantom", "missed", "near_miss")},
        "blocks": dict(w.blocks),
        "revoked": sorted(w.authority.revoked),
        "revocation_counters": {k: w.counters[k] for k in ("revocations", "innocent_revoked")},
        "verdicts": matrix,
    }


def traffic(w: World, clock: list, ticks: int) -> tuple:
    """The beacons actually sent, decoded: (car, seq, reported position) per tick."""
    seen = []
    for _ in range(ticks):
        clock[0] += TICK
        w.step(clock[0])
        row = []
        for v in w.vehicles:
            b = Beacon.decode(v.module.last_frame)
            row.append((v.name, b.seq, b.s))
        seen.append(tuple(row))
    return tuple(seen)


class TestSameSeedSameOutcome(unittest.TestCase):
    def test_every_preset_and_in_process_attack_reproduces(self):
        for preset in PRESETS:
            for scenario in IN_PROCESS:
                with self.subTest(preset=preset, scenario=scenario):
                    first = run(seed=11, preset=preset, scenario=scenario)
                    second = run(seed=11, preset=preset, scenario=scenario)
                    self.assertEqual(outcomes(first), outcomes(second))
                    self.assertEqual(first.errors, 0)
                    self.assertEqual(second.errors, 0)


class TestDifferentSeeds(unittest.TestCase):
    def test_traffic_reproduces_for_one_seed_and_differs_across_seeds(self):
        def run_traffic(seed: int) -> tuple:
            w = World(seed=seed, udp=False)
            w.set_defenses("trustlayer")
            clock = [time.time()]
            w.clock = lambda: clock[0]
            w._last_t = clock[0]
            return traffic(w, clock, ticks=25)

        a = run_traffic(11)
        b = run_traffic(11)
        c = run_traffic(12)
        self.assertEqual(a, b, "the same seed must reproduce the same traffic")
        self.assertNotEqual(a, c, "a different seed must produce different traffic")


class TestWallClockIndependence(unittest.TestCase):
    def test_outcomes_do_not_depend_on_the_starting_epoch(self):
        base = time.time()
        # Both epochs sit inside the certificates' validity window (issued for
        # build_time-60 .. build_time+7 days), so this isolates the decision
        # logic from certificate expiry rather than wall-clock leakage.
        epochs = (base - 30.0, base + 30.0)
        for preset in PRESETS:
            for scenario in IN_PROCESS:
                with self.subTest(preset=preset, scenario=scenario):
                    early = run(seed=11, preset=preset, scenario=scenario, epoch=epochs[0])
                    late = run(seed=11, preset=preset, scenario=scenario, epoch=epochs[1])
                    self.assertEqual(outcomes(early), outcomes(late))


if __name__ == "__main__":
    unittest.main()
