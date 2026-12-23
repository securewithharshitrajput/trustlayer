"""The V2V world: six vehicles on a 1 km ring road in Indore, a shared radio
channel, the authority, attacks and scoring.

The radio channel is real UDP on localhost:
  * port 47000 - the "air": anyone can transmit raw frames into it (attacker.py does)
  * port 47001 - a sniffer copy of every vehicle frame (for attacker.py sniff)
  * port 47002 - a sniffer copy for the dashboard's built-in attacker

World(options=Options(...)) switches on optional real-world conditions and
alternative defence designs (see trustlayer.options); the defaults are the demo.
"""
from __future__ import annotations

import math
import random
import socket
import threading
import time
import traceback
from collections import Counter, deque

from .authority import Authority
from .mbd import report_body
from .message import (BEACON_LEN, BODY_LEN, FIELDS, FLAG_EEBL, RING_M, T_BEACON, Beacon, ahead_distance,
                      ring_delta)
from .module import Module
from .options import Options
from .receiver import Item, Receiver

AIR_PORT = 47000
SNIFF_PORTS = (47001, 47002)
RADIO_RANGE_M = 300.0
TICK_S = 0.1
V2V_BRAKE = -5.0
V2V_HOLD_S = 1.0
NEAR_MISS_GAP_M = 6.0
CAR_LEN = 4.5
MAX_EXTERNAL_PER_TICK = 600   # channel capacity for outside frames (6000/s); beyond that it is jamming
G = 9.81

LAYERS = ["sig", "fresh", "guard", "mbd", "flood", "time"]
LAYER_NAMES = {
    "sig": "Signature & certificate check",
    "fresh": "Freshness & replay window",
    "guard": "Sender guard (CAN vs IMU)",
    "mbd": "Misbehaviour detection & revocation",
    "flood": "Flood protection",
    "time": "GNSS time sanity",
}
PRESETS = {
    "none": {k: False for k in LAYERS},
    "baseline": {**{k: False for k in LAYERS}, "sig": True},
    "trustlayer": {k: True for k in LAYERS},
}
PRESET_LABELS = {"none": "No security", "baseline": "Signatures only", "trustlayer": "TrustLayer"}

REASON_LAYER = {
    "bad-signature": "sig", "unknown-cert": "sig", "bad-cert": "sig", "expired-cert": "sig",
    "revoked": "mbd", "stale": "fresh", "future": "fresh", "replay-duplicate": "fresh",
    "flood:unknown-sender": "flood", "flood:rate-limit": "flood", "flood:cert-rate": "flood",
}

ATTACKS = {
    "forge": "Forged hard brake (outsider)",
    "replay": "Replay of a recorded brake",
    "gnss-replay": "GNSS time spoof + replay",
    "flood": "Junk-frame flood during a real brake",
    "can-inject": "CAN bus injection (OBD dongle)",
    "compromise-fake": "Hacked module: fake brake",
    "compromise-ghost": "Hacked module: ghost car",
    "false-report": "False misbehaviour reports (framing)",
}


def layer_of(reason: str) -> str | None:
    if reason.startswith("mbd:"):
        return "mbd"
    if reason.startswith("guard:"):
        return "guard"
    if reason.startswith("time:"):
        return "time"
    return REASON_LAYER.get(reason)


def idm(v: float, v0: float, gap: float, dv: float) -> float:
    a_max, b, s0, T = 1.2, 2.0, 3.0, 1.0
    s_star = s0 + max(0.0, v * T + v * dv / (2 * math.sqrt(a_max * b)))
    return a_max * (1 - (v / v0) ** 4 - (s_star / max(gap, 0.1)) ** 2)


class Vehicle:
    def __init__(self, world: "World", index: int, s: float, v: float):
        self.world = world
        self.index = index
        self.name = f"Car {index + 1}"
        self.s, self.v, self.a = s, v, 0.0
        self.a_demand = 0.0             # what the brakes ask for; differs from `a` only on low grip
        self.warnings: dict[bytes, tuple[float, str]] = {}   # UNCONFIRMED warnings shown to the driver
        self.v0 = 22.2 if index == 0 else 25.0
        self.real_brake_until = 0.0
        self.brakes: dict[bytes, tuple[float, str]] = {}
        self.phantom_until = 0.0
        self.near_miss = False
        self.gap = 999.0
        self.lane = 0
        self.module = Module(self.name, index, world.authority, world.defenses,
                             world.event, world.block_module, world.rng, options=world.options)
        self.receiver = Receiver(self, world.authority, world.defenses,
                                 world.on_block, world.on_react, world.event,
                                 warn=world.on_warn, options=world.options)

    def cancel_brake(self, digest: bytes) -> None:
        self.brakes.pop(digest, None)

    def v2v_active(self, now: float) -> bool:
        return any(until > now for until, _ in self.brakes.values())


class World:
    def __init__(self, seed: int | None = None, udp: bool = True, options: Options | None = None):
        self.options = options or Options()
        self.lock = threading.RLock()
        self.clock = time.time      # tests swap in a synthetic clock
        self.rng = random.Random(seed)
        self.defenses = dict(PRESETS["none"])
        self.events: deque[dict] = deque(maxlen=300)
        self.matrix: dict[str, dict] = {}
        self.udp = udp
        self._incoming: deque[bytes] = deque()
        self._running = False
        self._sock_in = self._sock_out = None
        if udp:
            self._sock_out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock_in = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock_in.bind(("127.0.0.1", AIR_PORT))   # no SO_REUSEADDR: a second copy must fail loudly
            self._sock_in.settimeout(0.2)
        self.build()

    # -------------------------------------------------------------- lifecycle
    def build(self) -> None:
        with self.lock:
            self.authority = Authority(on_event=self.event, defenses=self.defenses, on_reject=self.block_module,
                                       options=self.options)
            self.authority.on_revoke.append(self._on_revoke)
            self.vehicles: list[Vehicle] = []
            n, lanes = self.options.vehicles, self.options.lanes
            per_lane = -(-n // lanes)
            spacing = min(44.0, RING_M / per_lane)
            # dense traffic starts near its steady speed: the IDM keeps about (3 m + 1 s x speed) of gap
            speed = 22.0 if spacing >= 44.0 else max(2.0, min(22.0, spacing - CAR_LEN - 3.0))
            for i in range(n):
                lane, j = i % lanes, i // lanes
                s = (220.0 - j * spacing - lane * spacing / lanes) % RING_M
                self.vehicles.append(Vehicle(self, i, s, speed))
                self.vehicles[-1].lane = lane
            for v in self.vehicles:                       # they have been driving together
                for other in self.vehicles:
                    if other is not v:
                        v.receiver.learn_cert(other.module.cert)
            self.counters = Counter()
            self.blocks = Counter()
            self.frames_delivered = 0
            self.worst_latency = 0.0
            self.window: dict | None = None
            self._seen: set[bytes] = set()
            self._seen_order: deque[bytes] = deque()
            self._last_t = time.time()
            self.t0 = self._last_t
            self.last_frame = b""
            self.last_eebl_frame = b""
            self._incoming.clear()
            self.errors = 0
            self.tick_ms = {"last": 0.0, "avg": 0.0, "worst": 0.0}
            self.reactions: deque[dict] = deque(maxlen=20000)   # every warning a driver got, for experiments
            self.event("info", f"World reset: {n} vehicles enrolled with the authority, certificates issued.")

    def start(self) -> None:
        self._running = True
        threading.Thread(target=self._tick_loop, daemon=True, name="sim").start()
        if self.udp:
            threading.Thread(target=self._udp_loop, daemon=True, name="air").start()

    def stop(self) -> None:
        self._running = False

    def _tick_loop(self) -> None:
        nxt = time.time()
        while self._running:
            with self.lock:
                t0 = time.perf_counter()
                try:
                    self.step(time.time())
                except Exception:          # never let one bad tick freeze the demo
                    self.errors += 1
                    traceback.print_exc()
                    if self.errors <= 3:
                        self.event("harm", "Internal simulator error (details in the terminal). The simulation keeps running.")
                ms = (time.perf_counter() - t0) * 1000
                tm = self.tick_ms
                tm["last"], tm["worst"] = ms, max(tm["worst"], ms)
                tm["avg"] = ms if tm["avg"] == 0 else tm["avg"] * 0.98 + ms * 0.02
            nxt += TICK_S
            delay = nxt - time.time()
            if delay > 0:
                time.sleep(delay)
            else:
                nxt = time.time()

    def _udp_loop(self) -> None:
        while self._running:
            try:
                data, _ = self._sock_in.recvfrom(2048)
            except (socket.timeout, OSError):
                continue
            self._incoming.append(data)

    def inject(self, data: bytes) -> None:
        """Put a raw frame on the air without UDP (used by tests)."""
        self._incoming.append(data)

    # ------------------------------------------------------------- callbacks
    def event(self, level: str, text: str) -> None:
        self.events.append({"t": round(time.time() - getattr(self, "t0", time.time()), 1), "level": level, "text": text})

    def block_module(self, reason: str) -> None:
        self.blocks[reason] += 1
        if self.window:
            self.window["blocks"][reason] += 1

    def on_block(self, receiver: Receiver, reason: str, item: Item) -> None:
        self.blocks[reason] += 1
        w = self.window
        if w:
            w["blocks"][reason] += 1
        if (reason.startswith("mbd:") and reason != "mbd:local-distrust" and item.truth == "genuine"
                and item.origin != "attacker"):
            self.counters["mbd_false_alarm"] += 1     # a physics check flagged an honest car's real message
        if item.truth != "genuine" or reason == "revoked" or reason.startswith("mbd:"):
            return       # rejecting a caught or revoked liar is not silencing an honest car
        self.counters["genuine_rejected"] += 1
        if w:
            w["genuine_rejected"] += 1
            w["rej_pairs"][(receiver.owner.name, item.origin)] += 1
        data = item.data
        if len(data) == BEACON_LEN and data[0] == T_BEACON and data[BODY_LEN - 1] & 0x01:
            try:
                b = Beacon.decode(data)
            except ValueError:
                return
            if 1.0 < ahead_distance(receiver.owner.s, b.s) <= 250.0:
                self.counters["missed"] += 1
                if w:
                    w["missed"] += 1

    def on_warn(self, receiver: Receiver, digest: bytes, item: Item, now: float) -> None:
        """An UNCONFIRMED hard-brake warning: the driver is warned, the car doesn't brake by itself."""
        veh = receiver.owner
        was = any(until > now for until, _ in veh.warnings.values())
        veh.warnings[digest] = (now + V2V_HOLD_S, item.truth)
        if was:
            return
        self.reactions.append({"t": now, "rx": veh.name, "origin": item.origin, "truth": item.truth,
                               "kind": "warn", "latency": now - item.t_air})
        if item.truth == "genuine":
            self.counters["genuine_alerts"] += 1
        else:
            self.counters["nuisance_warnings"] += 1
            if self.window:
                self.window["nuisance"] = self.window.get("nuisance", 0) + 1

    def on_react(self, receiver: Receiver, digest: bytes, item: Item, now: float) -> None:
        veh = receiver.owner
        was = veh.v2v_active(now)
        veh.brakes[digest] = (now + V2V_HOLD_S, item.truth)
        if not was:
            self.reactions.append({"t": now, "rx": veh.name, "origin": item.origin, "truth": item.truth,
                                   "kind": "brake", "latency": now - item.t_air})
        if item.truth == "genuine":
            lat = now - item.t_air
            self.worst_latency = max(self.worst_latency, lat)
            if self.window:
                self.window["latency"] = max(self.window["latency"], lat)
            if not was:
                self.counters["genuine_warnings"] += 1
        elif not was:
            veh.phantom_until = now + 2.0
            self.counters["phantom"] += 1
            if self.window:
                self.window["phantom"] += 1
                self.window["phantom_cars"].add(veh.name)
            self.event("harm", f"{veh.name} braked hard for a fake warning ({item.truth}).")

    def _on_revoke(self, vehicle: str, digests: set[bytes]) -> None:
        self.counters["revocations"] += 1
        for v in self.vehicles:
            for d in digests:
                v.cancel_brake(d)
        victim = next((v for v in self.vehicles if v.name == vehicle), None)
        innocent = victim is not None and victim.module.compromise is None
        if self.window:
            self.window["revoked"].append(vehicle + (" (innocent)" if innocent else ""))
        if innocent:
            self.counters["innocent_revoked"] += 1
            framed = self.window is not None and self.window["name"] == "false-report"
            why = "it was framed by false reports" if framed else "a dongle on its OBD port fooled it"
            self.event("harm", f"{vehicle} was not hacked: {why}. It is now blacklisted and its owner has lost V2V.")

    # ------------------------------------------------------------------- tick
    @staticmethod
    def _leaders(cars: list) -> dict:
        """The car ahead of each car, round the ring."""
        order = sorted(cars, key=lambda x: x.s)
        return {v: order[(i + 1) % len(order)] for i, v in enumerate(order)}

    def step(self, now: float) -> None:
        dt = min(0.25, max(0.02, now - self._last_t))
        self._last_t = now
        vs = self.vehicles
        grip = self.options.grip
        if self.options.lanes == 1:
            lead_of = self._leaders(vs)
        else:
            lead_of = {}
            for lane in range(self.options.lanes):
                lead_of.update(self._leaders([v for v in vs if v.lane == lane]))
        # 1. physics (Intelligent Driver Model + V2V reactions)
        for v in sorted(vs, key=lambda x: x.s):
            lead = lead_of[v]
            gap = ahead_distance(v.s, lead.s) - CAR_LEN
            v.gap = gap
            a = idm(v.v, v.v0, gap, v.v - lead.v)
            if now < v.real_brake_until:
                a = -7.0
            if v.v2v_active(now):
                a = min(a, V2V_BRAKE)
            a = max(-9.0, min(a, 2.0))
            demand = a
            if grip is not None:                 # tyres can't deliver more than mu x g
                a = max(-grip * G, min(a, grip * G))
            v_new = max(0.0, v.v + a * dt)
            v._next = (v_new, (v_new - v.v) / dt, demand)
            close = gap < NEAR_MISS_GAP_M
            if close and not v.near_miss:
                self.counters["near_miss"] += 1
                if self.window:
                    self.window["near_miss"] += 1
                self.event("harm", f"Near miss: {v.name} came within {max(gap, 0):.1f} m of {lead.name}.")
            v.near_miss = close
        for v in vs:
            v.v, v.a, v.a_demand = v._next
            v.s = (v.s + v.v * dt) % RING_M
            for d in [d for d, (until, _) in v.brakes.items() if until <= now]:
                del v.brakes[d]
            if v.warnings:
                for d in [d for d, (until, _) in v.warnings.items() if until <= now]:
                    del v.warnings[d]

        # 2. every module senses, signs and transmits
        air: list[tuple[Item, Vehicle | None]] = []
        for v in vs:
            frames = (v.module.sense_and_emit(now, v.s, v.v, v.a) if grip is None
                      else v.module.sense_and_emit(now, v.s, v.v, v.a, v.a_demand))
            for data, truth in frames:
                air.append((Item(data, now, truth, v.name), v))
                self._remember(data)
                if v.index == 0 and data[0] == T_BEACON:
                    self.last_frame = data
                if data[0] == T_BEACON and data[BODY_LEN - 1] & 0x01:
                    self.last_eebl_frame = data
        # 3. frames from outside (attackers) arrive on the air
        n = 0
        while self._incoming and n < MAX_EXTERNAL_PER_TICK:
            data = self._incoming.popleft()
            air.append((Item(data, now, "replay" if data in self._seen else "forged", "attacker"), None))
            n += 1
        if self._incoming:              # channel saturated: the rest collide and never arrive
            self.counters["air_dropped"] += len(self._incoming)
            self._incoming.clear()

        # 4. deliver within radio range, 5. receivers process
        delivered = 0
        for item, src in air:
            for v in vs:
                if v is src:
                    continue
                if src is not None and abs(ring_delta(v.s, src.s)) > RADIO_RANGE_M:
                    continue
                v.receiver.offer(item, now)
                delivered += src is not None
        self.frames_delivered += delivered          # vehicle frames heard by another vehicle
        for v in vs:
            v.receiver.process(now, v.module.local_time(now), dt)
        if self.options.revocation == "staged":
            self.authority.tick(now)

        # 6. sniffer copies of vehicle frames
        if self.udp:
            for item, src in air:
                if src is not None:
                    for port in SNIFF_PORTS:
                        try:
                            self._sock_out.sendto(item.data, ("127.0.0.1", port))
                        except OSError:
                            pass

        # 7. scheduled resets of physical attacks, attack scoring window
        for v in vs:
            m = v.module
            if m.compromise and now > getattr(m, "compromise_until", 0):
                m.compromise, m.ghost_s = None, None
            if m.gnss_offset and now > getattr(m, "spoof_until", 0):
                m.gnss_offset = 0.0
        if self.window and self.window.get("end") and now >= self.window["end"]:
            self._finish_window()

    def _remember(self, data: bytes) -> None:
        self._seen.add(data)
        self._seen_order.append(data)
        if len(self._seen_order) > 30000:
            self._seen.discard(self._seen_order.popleft())

    # -------------------------------------------------------------- scenarios
    def vehicle(self, n: int) -> Vehicle:
        return self.vehicles[max(1, min(len(self.vehicles), n)) - 1]

    def set_defenses(self, preset: str | None = None, layer: str | None = None, on: bool | None = None) -> None:
        with self.lock:
            if preset in PRESETS:
                self.defenses.update(PRESETS[preset])
                self.event("info", f"Defences set to: {PRESET_LABELS[preset]}.")
            elif layer in LAYERS and on is not None:
                self.defenses[layer] = bool(on)
                self.event("info", f"{LAYER_NAMES[layer]}: {'ON' if on else 'OFF'}.")

    def defenses_label(self) -> str:
        for k, p in PRESETS.items():
            if p == self.defenses:
                return PRESET_LABELS[k]
        return "Custom: " + ", ".join(k for k in LAYERS if self.defenses[k])

    def begin_attack(self, name: str, duration: float | None) -> None:
        with self.lock:
            if self.window:
                self._finish_window()
            now = self.clock()
            self.window = {
                "name": name, "start": now, "end": now + duration if duration else None,
                "label": self.defenses_label(), "blocks": Counter(), "phantom": 0, "phantom_cars": set(),
                "near_miss": 0, "missed": 0, "genuine_rejected": 0, "rej_pairs": Counter(),
                "latency": 0.0, "revoked": [],
            }
            self.event("attack", f"ATTACK: {ATTACKS.get(name, name)} (defences: {self.window['label']}).")

    def end_attack_in(self, seconds: float) -> None:
        with self.lock:
            if self.window:
                self.window["end"] = self.clock() + seconds

    def _finish_window(self) -> None:
        w, self.window = self.window, None
        harms, blocked_by = [], []
        if w["phantom"]:
            cars = ", ".join(sorted(w["phantom_cars"]))
            harms.append(f"{len(w['phantom_cars'])} car(s) braked for nothing ({cars})")
        if w["missed"]:
            harms.append(f"real brake warning lost ({w['missed']} frames dropped)")
        elif w["latency"] > 0.1:
            harms.append(f"real warning {w['latency'] * 1000:.0f} ms late (budget 100 ms)")
        innocent = [r for r in w["revoked"] if "innocent" in r]
        if innocent:
            harms.append("innocent " + ", ".join(r.replace(" (innocent)", "") for r in innocent) + " revoked")
        if w["name"] != "flood":
            by_origin, by_receiver = Counter(), Counter()
            for (rx, origin), n in w["rej_pairs"].items():
                if n >= 3:
                    by_origin[origin] += 1
                    by_receiver[rx] += 1
            silenced = sorted(o for o, n in by_origin.items() if n >= 2)
            deaf = sorted(r for r, n in by_receiver.items() if n >= 2)
            if silenced:
                harms.append(f"{', '.join(silenced)} silenced (other cars reject its real messages)")
            if deaf:
                harms.append(f"{', '.join(deaf)} deaf (rejects real messages from others)")
        if w["near_miss"]:
            harms.append(f"{w['near_miss']} near miss(es)")
        by_layer: Counter = Counter()
        for reason, n in w["blocks"].items():
            layer = layer_of(reason)
            if layer:
                by_layer[layer] += n
        for layer, n in by_layer.most_common(3):
            reasons = [r for r in w["blocks"] if layer_of(r) == layer]
            if layer == "mbd":   # name the check that caught the lie, not the follow-up drops
                caught = [r for r in reasons if r.startswith("mbd:") and r != "mbd:local-distrust"]
                reasons = caught or reasons
            top = max(reasons, key=lambda r: w["blocks"][r])
            blocked_by.append(f"{LAYER_NAMES[layer]} ({top.split(':')[-1]})")
        revoked_ok = [r for r in w["revoked"] if "innocent" not in r]
        result = {
            "attack": ATTACKS.get(w["name"], w["name"]),
            "defenses": w["label"],
            "verdict": "harm" if harms else "blocked",
            "summary": "; ".join(harms) if harms else ("Blocked by " + "; ".join(blocked_by) if blocked_by else "No effect"),
            "blocked_by": blocked_by,
            "revoked": revoked_ok,
            "time": time.strftime("%H:%M:%S"),
        }
        if not harms and revoked_ok:
            result["summary"] += f". Revoked: {', '.join(revoked_ok)}"
        if w.get("nuisance"):
            result["summary"] += f". {w['nuisance']} unconfirmed warning(s) shown to drivers, no automatic braking"
            result["nuisance"] = w["nuisance"]
        self.matrix.setdefault(w["name"], {})[w["label"]] = result
        self.event("result", f"RESULT ({w['label']}): {result['attack']} → {result['summary']}")

    def scenario(self, name: str, car: int | None = None) -> str:
        now = self.clock()
        with self.lock:
            if name == "real-brake":
                v = self.vehicle(car or 1)
                v.real_brake_until = now + 2.0
                self.event("info", f"{v.name}: real emergency brake (driver slams the pedal).")
                return f"{v.name} brakes hard for real"
            if name == "can-inject":
                self.begin_attack("can-inject", 6.0)
                v = self.vehicle(car or 2)
                v.module.can_inject_until = now + 3.0
                self.event("attack", f"A cheap OBD-II dongle on {v.name} injects 'full brake pressure' CAN frames for 3 s.")
                return f"CAN injection on {v.name}"
            if name in ("compromise-fake", "compromise-ghost"):
                self.begin_attack(name, 6.0)
                v = self.vehicle(car or (3 if name == "compromise-fake" else 4))
                v.module.compromise = "fake-brake" if name == "compromise-fake" else "ghost"
                v.module.compromise_until = now + 4.0
                what = "broadcasts fake hard brakes" if name == "compromise-fake" else "invents a stopped ghost car 60 m ahead"
                self.event("attack", f"{v.name}'s module firmware is hacked (e.g. via its USB engineering port). "
                                     f"With its valid key it {what}.")
                return f"{v.name} compromised"
            if name == "false-report":
                return self._false_reports(self.vehicle(car or 2), now)
        raise ValueError(f"unknown scenario {name}")

    def _false_reports(self, victim: Vehicle, now: float) -> str:
        """Two hacked cars try to get an honest car blacklisted through the reporting system."""
        heard = list(victim.module.recent)
        if len(heard) < 3:
            raise ValueError("let the road run for a moment first")
        self.begin_attack("false-report", 4.0)
        liars = [v for v in reversed(self.vehicles) if v is not victim][:2]
        for liar in liars:
            liar.module.compromise, liar.module.compromise_until = "false-report", now + 4.0
        names = " and ".join(v.name for v in liars)
        self.event("attack", f"{names} run hacked firmware. They report honest {victim.name} for misbehaviour, "
                             f"attaching {victim.name}'s real signed messages as 'evidence'.")
        last = Beacon.decode(heard[-1])
        fake = Beacon.build(victim.module.digest, (last.seq + 1) & 0xFFFF, last.ts + 0.1, last.s, 90.0, -11.0, FLAG_EEBL)
        fake.sig = liars[-1].module.keys.sign(fake.body())          # can't sign as the victim
        plan = [(liar, "teleport", heard[-3:-1]) for liar in liars]
        plan.append((liars[-1], "limits", [fake.encode()]))
        plan += [(liar, "speed-vs-accel", heard[-2:]) for liar in liars]
        for liar, check, evidence in plan:
            m = liar.module
            sig = m.keys.sign(report_body(m.digest, victim.module.digest, check, evidence))
            self.authority.report(now, m.digest, victim.module.digest, check, evidence, sig)
        return f"{names} file false reports against {victim.name}"

    def spoof_gnss(self, car: int, offset_s: float, duration: float = 12.0) -> None:
        with self.lock:
            m = self.vehicle(car).module
            m.gnss_offset = offset_s
            m.spoof_until = self.clock() + duration
            self.event("attack", f"GNSS spoofer near {self.vehicle(car).name} shifts its clock by {offset_s:+.1f} s.")

    # --------------------------------------------------------------- snapshot
    def snapshot(self) -> dict:
        with self.lock:
            now = self.clock()
            veh = []
            for v in self.vehicles:
                m = v.module
                veh.append({
                    "name": v.name, "s": round(v.s, 2), "kmh": round(v.v * 3.6, 1), "a": round(v.a, 2),
                    "braking": v.a < -2.5, "v2v": v.v2v_active(now), "phantom": v.phantom_until > now,
                    "revoked": v.name in self.authority.revoked, "compromised": m.compromise,
                    "injected": now < m.can_inject_until, "spoofed": m.gnss_offset != 0.0,
                    "guard": now < m.guard_alert_until, "spoof_detected": m.spoof_suspected,
                    "near_miss": v.near_miss, "load": round(v.receiver.load, 2), "backlog": v.receiver.backlog,
                    "ghost_s": m.ghost_s if m.compromise == "ghost" else None,
                    "distrusted": sum(1 for o in self.vehicles if o.receiver.distrust.get(m.digest, 0) > now),
                })
            frame = getattr(self, "last_frame", b"")
            return {
                "t": round(now - self.t0, 1),
                "defenses": self.defenses, "label": self.defenses_label(),
                "vehicles": veh, "ring": RING_M,
                "metrics": {
                    "phantom": self.counters["phantom"], "near_miss": self.counters["near_miss"],
                    "genuine_warnings": self.counters["genuine_warnings"], "missed": self.counters["missed"],
                    "revocations": self.counters["revocations"], "innocent": self.counters["innocent_revoked"],
                    "blocked": sum(n for r, n in self.blocks.items() if layer_of(r)),
                    "worst_latency_ms": round(self.worst_latency * 1000),
                    "load": max(v.receiver.load for v in self.vehicles),
                    "tick_ms": {k: round(x, 1) for k, x in self.tick_ms.items()}, "errors": self.errors,
                    "air_dropped": self.counters["air_dropped"],
                    "backlog": max(v.receiver.backlog for v in self.vehicles),
                },
                "blocks": dict(self.blocks.most_common(12)),
                "events": list(self.events)[-40:],
                "matrix": self.matrix,
                "attacks": ATTACKS,
                "layers": LAYER_NAMES,
                "window": ({"name": self.window["name"], "label": self.window["label"]} if self.window else None),
                "frame": {"hex": frame.hex(), "fields": FIELDS, "len": len(frame)},
            }
