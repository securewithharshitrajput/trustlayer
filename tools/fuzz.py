"""Fuzz every parser and every entry point that takes outside input.

    python tools/fuzz.py                 # 30 000 cases per target, about a minute
    python tools/fuzz.py --cases 2000    # quick

Targets:
  decode       Beacon.decode, decode_cert_frame: may only raise ValueError
  receiver     the full receiver pipeline under each defence preset: may never raise
  authority    misbehaviour reports with junk evidence and signatures: may never raise
  fleet        uploads with mutated records: may never raise, never accept a mutated record

Any other exception is a bug. The first sample of each is saved as hex so it can be replayed.
"""
from __future__ import annotations

import argparse
import copy
import os
import random
import sys
import time
import traceback
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer.attacks import fuzz_frames  # noqa: E402
from trustlayer.fleet import FleetLab  # noqa: E402
from trustlayer.message import Beacon, decode_cert_frame, encode_cert_frame  # noqa: E402
from trustlayer.receiver import Item  # noqa: E402
from trustlayer.sim import PRESETS, World  # noqa: E402


def run(cases: int, seed: int = 1) -> dict:
    rnd = random.Random(seed)
    found: dict[tuple, str] = {}
    counts: Counter = Counter()

    def crash(target: str, kind: str, data, e: BaseException) -> None:
        key = (target, kind, type(e).__name__)
        counts[key] += 1
        if key not in found:
            found[key] = (data.hex() if isinstance(data, (bytes, bytearray)) else repr(data)[:300]) + \
                "\n" + "".join(traceback.format_exception_only(type(e), e)).strip()

    # a world to take real frames from
    clock = [time.time()]
    w = World(seed=seed, udp=False)
    w.clock = lambda: clock[0]
    for _ in range(30):
        clock[0] += 0.1
        w.step(clock[0])
    seeds = [v.module.last_frame for v in w.vehicles] + [encode_cert_frame(v.module.cert) for v in w.vehicles]

    # 1. decoders
    for kind, f in fuzz_frames(rnd, seeds, cases):
        for fn in (Beacon.decode, decode_cert_frame):
            try:
                fn(f)
            except ValueError:
                pass
            except Exception as e:
                crash("decode", kind, f, e)
        counts["decode cases"] += 1

    # 2. receiver pipeline, per preset (straight into the handler, no CPU budget)
    for preset in PRESETS:
        w.set_defenses(preset)
        rx = w.vehicles[2].receiver
        for kind, f in fuzz_frames(rnd, seeds, cases // len(PRESETS)):
            clock[0] += 0.001
            item = Item(f, clock[0], "forged", "fuzzer")
            try:
                rx.offer(item, clock[0])
                rx._handle(item, clock[0], clock[0])
                rx.queue.clear()
            except Exception as e:
                crash(f"receiver/{preset}", kind, f, e)
            counts["receiver cases"] += 1
        for _ in range(5):                  # and the world still steps afterwards
            clock[0] += 0.1
            try:
                w.step(clock[0])
            except Exception as e:
                crash(f"world/{preset}", "step", b"", e)

    # 3. authority: junk evidence, junk signatures, real reporter and accused
    w.set_defenses("trustlayer")
    a = w.authority
    accused, reporter = w.vehicles[1].module.digest, w.vehicles[4].module.digest
    real = list(w.vehicles[1].module.recent)
    for kind, f in fuzz_frames(rnd, real, cases // 3):
        ev = rnd.choice([[f], real[:1] + [f], [f] * rnd.randrange(0, 70), []])
        try:
            a.report(clock[0], reporter, rnd.choice([accused, os.urandom(8)]), rnd.choice(["teleport", "", "x" * 99]),
                     ev, os.urandom(rnd.choice([0, 63, 64, 65])))
        except Exception as e:
            crash("authority", kind, ev[:1], e)
        counts["authority cases"] += 1
    if a.revoked:
        crash("authority", "revocation", repr(a.revoked), AssertionError("junk reports revoked a vehicle"))

    # 4. fleet ingest: signed records with one field mutated must be refused, and never crash
    lab = FleetLab(seed=seed)
    lab.set_defended(True)
    car = lab.vehicles[0]
    junk_values = [None, -1, 2 ** 70, "x", "", [], {}, [0.0] * 8, [float("nan")] * 8, [1e308] * 8, "00" * 64, 3.5, True]
    for i in range(cases // 10):
        rec = car.record(lab.sample("car"), "car", car.installed)
        bad = copy.deepcopy(rec)
        field = rnd.choice(list(bad.keys()) + ["extra"])
        if rnd.random() < 0.2:
            bad.pop(field, None)
        else:
            bad[field] = rnd.choice(junk_values)
        try:
            before = len(lab.store)
            lab.ingest([bad, rnd.choice([bad, [], "junk", None, 7])])
            if len(lab.store) != before and bad != rec:
                crash("fleet", field, bad, AssertionError("a mutated record was accepted"))
        except Exception as e:
            crash("fleet", field, bad, e)
        counts["fleet cases"] += 1
    return {"counts": counts, "found": found}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cases", type=int, default=30000)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    t0 = time.time()
    r = run(a.cases, a.seed)
    for k, n in r["counts"].items():
        if isinstance(k, str):
            print(f"{k:18} {n}")
    if r["found"]:
        print(f"\n{len(r['found'])} distinct crash(es):")
        for (target, kind, exc), sample in r["found"].items():
            print(f"\n[{target}] {kind} -> {exc}  ({r['counts'][(target, kind, exc)]}x)\n  {sample}")
        return 1
    print(f"\nNo crashes, no accepted junk. {time.time() - t0:.0f} s.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
