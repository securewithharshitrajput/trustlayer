"""Measure, on this machine, the numbers the demo otherwise only models.

    python tools/bench.py            print the results
    python tools/bench.py --write    also save them to docs/BENCHMARK.md

1. ECDSA P-256 sign and verify rate (OpenSSL through the `cryptography` package, one core).
2. The cost of the cheap pre-checks that run before any signature check.
3. Simulator tick time with normal traffic and during a 2500 frame/s flood, per defence preset.
"""
from __future__ import annotations

import argparse
import os
import platform
import random
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cryptography  # noqa: E402

from trustlayer.attacks import junk_frame  # noqa: E402
from trustlayer.crypto import KeyPair, load_public, verify  # noqa: E402
from trustlayer.message import FLAG_EEBL, Beacon  # noqa: E402
from trustlayer.receiver import BUDGET_PER_S, Item  # noqa: E402
from trustlayer.sim import PRESET_LABELS, World  # noqa: E402


def rate(fn, seconds: float = 1.0) -> float:
    n, t0 = 0, time.perf_counter()
    while time.perf_counter() - t0 < seconds:
        fn()
        n += 1
    return n / (time.perf_counter() - t0)


def cpu_name() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def tick_times(preset: str, flood_per_s: int, seconds: float = 15.0) -> list[float]:
    w = World(seed=5, udp=False)
    w.set_defenses(preset)
    clock = [time.time()]
    w.clock = lambda: clock[0]
    rnd = random.Random(5)
    out = []
    for i in range(int(seconds / 0.1)):
        clock[0] += 0.1
        if flood_per_s and i > 20:
            for _ in range(flood_per_s // 10):
                w.inject(junk_frame(rnd, w.vehicles[0].s, clock[0]))
        t0 = time.perf_counter()
        w.step(clock[0])
        out.append((time.perf_counter() - t0) * 1000)
    return out[20:]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()

    kp = KeyPair()
    body = os.urandom(32)
    sig = kp.sign(body)
    pub = load_public(kp.public_bytes)
    sign_rate = rate(lambda: kp.sign(body))
    verify_rate = rate(lambda: verify(pub, body, sig))

    w = World(seed=1, udp=False)
    w.set_defenses("trustlayer")
    rx = w.vehicles[0].receiver
    junk = Item(Beacon.build(os.urandom(8), 1, time.time(), 10.0, 20.0, -7.0, FLAG_EEBL).body() + os.urandom(64),
                0.0, "forged", "bench")
    pre_rate = rate(lambda: rx.offer(junk, 0.0))

    rows = []
    for preset in ("none", "baseline", "trustlayer"):
        for flood in (0, 2500):
            ts = tick_times(preset, flood)
            rows.append((PRESET_LABELS[preset], flood, statistics.mean(ts), sorted(ts)[int(len(ts) * 0.99) - 1], max(ts)))

    lines = [
        "# Benchmark",
        "",
        f"Measured on {cpu_name()}, Python {platform.python_version()}, cryptography {cryptography.__version__}, "
        f"{time.strftime('%Y-%m-%d')}. Run `python tools/bench.py --write` to measure your own machine.",
        "",
        "## Cryptography (one core)",
        "",
        "| Operation | Per second | Time each |",
        "|---|---:|---:|",
        f"| ECDSA P-256 sign | {sign_rate:,.0f} | {1e6 / sign_rate:,.0f} µs |",
        f"| ECDSA P-256 verify | {verify_rate:,.0f} | {1e6 / verify_rate:,.0f} µs |",
        f"| Cheap pre-check (unknown sender dropped before any crypto) | {pre_rate:,.0f} | {1e6 / pre_rate:,.1f} µs |",
        "",
        f"The pre-check is about **{pre_rate / verify_rate:,.0f}x cheaper** than one signature check. "
        "That ratio is why flood protection runs the cheap checks first.",
        "",
        f"The simulated receiver is given a budget of {BUDGET_PER_S:.0f} verifications per second. That stands in "
        "for a small embedded CPU that is also doing other work. This laptop is far faster, so the budget is a "
        "modelling choice, not a measurement of any real V2X module.",
        "",
        "## Simulator tick (target: under 100 ms, the tick length)",
        "",
        "| Defences | Flood (frames/s) | Mean | 99th percentile | Worst |",
        "|---|---:|---:|---:|---:|",
    ]
    for label, flood, mean, p99, worst in rows:
        lines.append(f"| {label} | {flood:,} | {mean:.1f} ms | {p99:.1f} ms | {worst:.1f} ms |")
    lines += ["", "Tick time is the CPU time to move six cars, sign and verify every frame and run all checks "
                  "for one 100 ms step, as measured by this script."]
    text = "\n".join(lines) + "\n"
    print(text)
    if a.write:
        out = Path(__file__).resolve().parent.parent / "docs" / "BENCHMARK.md"
        out.write_text(text)
        print(f"Saved to {out.relative_to(out.parent.parent)}")


if __name__ == "__main__":
    main()
