"""Headless experiments: run one scenario on a simulated clock and measure it.

    from trustlayer.lab import run
    from trustlayer.options import Options
    r = run("real-brake", options=Options(grip=0.15, guard_mode="downgrade"), seed=3)
    r["metrics"]["warned_share"]

No dashboard, no UDP and no real-time waiting: a 10 s scenario runs in well
under a second with six cars. Radio attacks are injected straight onto the
simulated air, the same frames attacker.py would send.

Every run returns plain data (a dict), so results can go into tables, CSV or
tests. run_many() repeats a run over several seeds and averages the numbers.
"""
from __future__ import annotations

import random
import statistics
import time
from collections import Counter

from . import params
from .attacks import junk_frame
from .crypto import CERT_BODY, KeyPair
from .message import FLAG_EEBL, RING_M, T_CERT, Beacon, ahead_distance, ring_delta
from .options import Options
from .sim import ATTACKS, LAYERS, PRESETS, RADIO_RANGE_M, World

DT = 0.1
WARMUP_S = 3.0
REACTION_WINDOW_S = 1.0      # a follower counts as warned only if it reacts within 1 s (22 m at 80 km/h)

SCENARIOS = {
    "honest": "Normal traffic, no attacker. A random car brakes hard for real every 10 s. "
              "Measures false alarms and how many followers get each real warning.",
    "real-brake": "Car 1 brakes hard for real once. Measures who gets the warning and how fast.",
    "forge": ATTACKS["forge"] + ": an outsider impersonates Car 1 with its own key.",
    "replay": ATTACKS["replay"] + ": a recorded real warning is re-sent 8 s or more later.",
    "gnss-replay": ATTACKS["gnss-replay"] + ": Car 5's clock is pulled back, then the recording is replayed to it.",
    "flood": ATTACKS["flood"] + ": 2,500 junk frames a second for 6 s, Car 1 brakes for real 2 s in.",
    "can-inject": ATTACKS["can-inject"] + " on Car 2 for 3 s. Car 2 itself is innocent.",
    "compromise-fake": ATTACKS["compromise-fake"] + ": Car 3's firmware sends fake hard brakes with its real key.",
    "compromise-ghost": ATTACKS["compromise-ghost"] + ": Car 4's firmware invents a stopped car 60 m ahead.",
    "false-report": ATTACKS["false-report"] + ": two hacked cars report honest Car 2.",
    "new-neighbour": "Car 1 changes pseudonym, then brakes hard 0.3 s later, before anyone knows its new certificate.",
    "mass-rotation": "Every car changes pseudonym at the same moment; Car 1 brakes hard 0.3 s later.",
}

ATTACK_SCENARIOS = set(ATTACKS)


class _Run:
    """One scenario on a manual clock, with the bookkeeping experiments need."""

    def __init__(self, preset: str, layers: dict | None, options: Options, seed: int):
        self.world = w = World(seed=seed, udp=False, options=options)
        w.set_defenses(preset)
        for layer, on in (layers or {}).items():
            if layer not in LAYERS:
                raise ValueError(f"unknown layer {layer!r}; layers are {', '.join(LAYERS)}")
            w.set_defenses(layer=layer, on=bool(on))
        self.rng = random.Random(seed * 7919 + 17)
        t0 = float(int(time.time()) + 1)
        self.clock = [t0]
        w.clock = lambda: self.clock[0]
        w._last_t = t0
        self.brakes: list[dict] = []
        self.liars: set[str] = set()
        self.max_load = 0.0
        self.max_backlog = 0
        self.ticks = 0
        self.advance(WARMUP_S)
        self.t_start = self.clock[0]
        self.neighbours = statistics.mean(
            sum(1 for o in w.vehicles if o is not v and abs(ring_delta(o.s, v.s)) <= RADIO_RANGE_M)
            for v in w.vehicles)

    @property
    def now(self) -> float:
        return self.clock[0]

    def advance(self, seconds: float, inject=None) -> None:
        for _ in range(int(round(seconds / DT))):
            self.clock[0] = round(self.clock[0] + DT, 3)
            if inject is not None:
                inject()
            self.world.step(self.clock[0])
            self.ticks += 1
            vs = self.world.vehicles
            self.max_load = max(self.max_load, max(v.receiver.load for v in vs))
            self.max_backlog = max(self.max_backlog, max(v.receiver.backlog for v in vs))

    def until_window_closes(self, limit_s: float = 15.0) -> None:
        end = self.now + limit_s
        while self.world.window is not None and self.now < end:
            self.advance(DT)

    def real_brake(self, car: int) -> None:
        """Car `car` (1-based) brakes hard for real; remember who should hear about it."""
        w = self.world
        x = w.vehicle(car)
        followers = [v.name for v in w.vehicles
                     if v is not x and 1.0 < ahead_distance(v.s, x.s) <= 250.0]
        self.brakes.append({"car": x.name, "t": self.now, "followers": followers})
        w.scenario("real-brake", car)

    def capture_eebl(self, car: int, seconds: float = 2.0) -> bytes:
        """Let `car` brake for real and record its first hard-brake frame, as a sniffer would."""
        w = self.world
        digest = w.vehicle(car).module.digest
        self.real_brake(car)
        first = b""
        for _ in range(int(round(seconds / DT))):
            self.advance(DT)
            f = w.last_eebl_frame
            if not first and f and f[1:9] == digest:
                first = f
        return first


# ---------------------------------------------------------------- scenarios
def _honest(r: _Run, duration: float) -> None:
    t_end = r.now + duration
    next_brake = r.now + 2.0
    while r.now < t_end:
        if r.now >= next_brake:
            r.real_brake(r.rng.randrange(1, len(r.world.vehicles) + 1))
            next_brake += 10.0
        r.advance(DT)


def _real_brake(r: _Run, duration: float) -> None:
    r.real_brake(1)
    r.advance(duration)


def _physical(r: _Run, name: str) -> None:
    w = r.world
    if name == "compromise-fake":
        r.liars.add(w.vehicle(3).name)
    elif name == "compromise-ghost":
        r.liars.add(w.vehicle(4).name)
    elif name == "false-report":
        victim = w.vehicle(2)
        r.liars |= {v.name for v in [v for v in reversed(w.vehicles) if v is not victim][:2]}
    w.scenario(name)
    r.until_window_closes()
    r.advance(1.0)


def _forge(r: _Run) -> None:
    w = r.world
    lead = w.vehicle(1)
    me = KeyPair()
    now = int(r.now)
    body = CERT_BODY.pack(1, me.public_bytes, now - 60, now + 86400, bytes(8))
    w.begin_attack("forge", None)
    w.inject(bytes([T_CERT]) + body + me.sign(body))
    sent = [0]

    def inject():
        i = sent[0]
        if i < 6:
            m = lead.module
            b = Beacon.build(m.digest, m.seq + 1 + i, r.now, (lead.s + 25.0 + i) % RING_M,
                             max(lead.v - i * 0.7, 0.0), -7.0, FLAG_EEBL)
            b.sig = me.sign(b.body())
            w.inject(b.encode())
            sent[0] += 1

    r.advance(0.6, inject)
    w.end_attack_in(3.0)
    r.until_window_closes()


def _wait_behind(r: _Run, old: Beacon, target=None, limit_s: float = 70.0, min_age: float = 8.0) -> bool:
    end = r.now + limit_s
    while r.now < end:
        if r.now - old.ts >= min_age:
            vs = [target] if target is not None else r.world.vehicles
            if any(40.0 <= ahead_distance(v.s, old.s) <= 200.0 for v in vs if v.module.digest != old.digest):
                return True
        r.advance(DT)
    return False


def _replay(r: _Run, spoof: bool) -> None:
    w = r.world
    frame = r.capture_eebl(1)
    if not frame:
        raise RuntimeError("no hard-brake frame was recorded")
    old = Beacon.decode(frame)
    target = w.vehicle(5) if spoof else None
    if not _wait_behind(r, old, target):
        raise RuntimeError("traffic never came back round to the recorded spot")
    w.begin_attack("gnss-replay" if spoof else "replay", None)
    if spoof:
        w.spoof_gnss(5, old.ts - r.now - 0.1)
    n = [0]

    def inject():
        if n[0] < 4:
            w.inject(frame)
            n[0] += 1

    r.advance(0.4, inject)
    w.end_attack_in(3.0)
    r.until_window_closes()


def _flood(r: _Run) -> None:
    w = r.world
    rnd = random.Random(r.rng.random())
    base = w.vehicle(1).s
    w.begin_attack("flood", None)

    def inject():
        for _ in range(250):
            w.inject(junk_frame(rnd, base, r.now))

    r.advance(2.0, inject)
    r.real_brake(1)
    r.advance(4.0, inject)
    w.end_attack_in(1.5)
    r.until_window_closes()


def _rotation(r: _Run, everyone: bool) -> None:
    w = r.world
    for v in (w.vehicles if everyone else [w.vehicle(1)]):
        v.module.change_pseudonym()
    r.advance(0.3)
    r.real_brake(1)
    r.advance(4.0)


# ------------------------------------------------------------------ running
def run(scenario: str, preset: str = "trustlayer", options: Options | None = None,
        params_override: dict | None = None, seed: int = 1, duration: float | None = None,
        layers: dict | None = None) -> dict:
    """Run one scenario and return its configuration and metrics."""
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario {scenario!r}; choose from {', '.join(SCENARIOS)}")
    if preset not in PRESETS:
        raise ValueError(f"unknown preset {preset!r}; choose from {', '.join(PRESETS)}")
    options = options or Options()
    with params.override(params_override or {}):
        r = _Run(preset, layers, options, seed)
        if scenario == "honest":
            _honest(r, duration or 60.0)
        elif scenario == "real-brake":
            _real_brake(r, duration or 6.0)
        elif scenario in ("can-inject", "compromise-fake", "compromise-ghost", "false-report"):
            _physical(r, scenario)
        elif scenario == "forge":
            _forge(r)
        elif scenario in ("replay", "gnss-replay"):
            _replay(r, spoof=scenario == "gnss-replay")
        elif scenario == "flood":
            _flood(r)
        elif scenario == "new-neighbour":
            _rotation(r, everyone=False)
        elif scenario == "mass-rotation":
            _rotation(r, everyone=True)
        metrics = _metrics(r, scenario)
    return {"scenario": scenario, "preset": preset, "layers": layers or {}, "options": options.changed(),
            "params": dict(params_override or {}), "seed": seed, "metrics": metrics}


def _metrics(r: _Run, scenario: str) -> dict:
    w = r.world
    c = w.counters
    t_end = r.now
    followers = warned = 0
    latencies = []
    for b in r.brakes:
        for f in b["followers"]:
            followers += 1
            hits = [x for x in w.reactions
                    if x["rx"] == f and x["origin"] == b["car"] and x["truth"] == "genuine"
                    and b["t"] <= x["t"] <= b["t"] + REACTION_WINDOW_S]
            if hits:
                warned += 1
                latencies.append(min(x["t"] for x in hits) - b["t"])
    innocent_down = liar_down = 0.0
    innocent, liars_revoked = set(), set()
    for h in w.authority.history:
        start = h["start"] if h["start"] is not None else r.t_start
        span = (h["end"] if h["end"] is not None else t_end) - start
        if h["vehicle"] in r.liars:
            liar_down += span
            liars_revoked.add(h["vehicle"])
        else:
            innocent_down += span
            innocent.add(h["vehicle"])
    m = {
        "followers": followers,
        "warned": warned,
        "warned_share": round(warned / followers, 3) if followers else None,
        "auto_brakes": sum(1 for x in w.reactions if x["truth"] == "genuine" and x["kind"] == "brake"),
        "warn_only": sum(1 for x in w.reactions if x["truth"] == "genuine" and x["kind"] == "warn"),
        "brake_to_warning_s": round(statistics.median(latencies), 2) if latencies else None,
        "worst_frame_latency_ms": round(w.worst_latency * 1000),
        "phantom_brakes": c["phantom"],
        "nuisance_warnings": c["nuisance_warnings"],
        "missed_frames": c["missed"],
        "honest_frames_rejected": c["genuine_rejected"],
        "honest_frames_lost_share": round(c["genuine_rejected"] / w.frames_delivered, 3) if w.frames_delivered else 0.0,
        "mbd_false_alarms": c["mbd_false_alarm"],
        "innocent_revoked": len(innocent),
        "innocent_downtime_s": round(innocent_down, 1),
        "liars": len(r.liars),
        "liars_removed": len(liars_revoked),
        "liar_downtime_s": round(liar_down, 1),
        "near_misses": c["near_miss"],
        "gnss_refixes": sum(v.module.refixes for v in w.vehicles),
        "max_receiver_load": round(r.max_load, 2),
        "max_backlog": r.max_backlog,
        "neighbours_in_range": round(r.neighbours, 1),
        "sim_seconds": round(r.ticks * DT, 1),
    }
    if scenario in ATTACK_SCENARIOS:
        res = w.matrix.get(scenario, {})
        m["verdict"] = next(iter(res.values()))["verdict"] if res else "no result"
        m["summary"] = next(iter(res.values()))["summary"] if res else ""
    m["top_blocks"] = dict(Counter(w.blocks).most_common(5))
    return m


def run_many(scenario: str, seeds: int | list[int] = 3, **kwargs) -> dict:
    """Repeat run() over several seeds. Numbers are averaged; verdicts are counted."""
    seed_list = list(range(1, seeds + 1)) if isinstance(seeds, int) else list(seeds)
    runs = [run(scenario, seed=s, **kwargs) for s in seed_list]
    agg: dict = {}
    for key in runs[0]["metrics"]:
        vals = [x["metrics"][key] for x in runs]
        if all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in vals):
            agg[key] = round(statistics.mean(vals), 3)
        elif key == "verdict":
            agg["blocked_runs"] = sum(1 for v in vals if v == "blocked")
        elif key == "warned_share":
            nums = [v for v in vals if v is not None]
            agg[key] = round(statistics.mean(nums), 3) if nums else None
        elif key == "brake_to_warning_s":
            nums = [v for v in vals if v is not None]
            agg[key] = round(statistics.median(nums), 2) if nums else None
    agg["runs"] = len(runs)
    out = {k: v for k, v in runs[0].items() if k not in ("seed", "metrics")}
    out.update({"seeds": seed_list, "metrics": agg, "per_seed": [x["metrics"] for x in runs]})
    return out
