"""Fleet learning: trust for "collective learning" and model updates.

Each vehicle's ALICE-like encoder produces latent records (a small feature vector
plus an on-vehicle autolabel). Records are signed by the vehicle's device key and
hash-chained, then uploaded for training. A new model is released only with a
signed manifest, and vehicles refuse tampered or older (rollback) models.

The "model" is a k-nearest-neighbour classifier over latent records: a small,
honest stand-in for ALICE's real perception model, enough to show what
poisoned data does to pedestrian detection.
"""
from __future__ import annotations

import hashlib
import heapq
import json
import math
import random
import threading
import time
from collections import Counter, deque

from .crypto import KeyPair, verify

CLASSES = ["pedestrian", "two-wheeler", "car", "empty-road"]
DIM = 8
K = 7
GENESIS = "00" * 32
RECORD_FIELDS = {"v", "seq", "prev", "t", "label", "latent", "model", "hash", "sig"}
CAP_SHARE = 0.30          # max share of one round from one vehicle
FLAG_SHARE = 0.25         # vehicle flagged if this share of its records disagree


def canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Model:
    def __init__(self, version: int, points: list[tuple[list[float], str]]):
        self.version = version
        self.points = points

    def to_bytes(self) -> bytes:
        return canonical({"version": self.version, "k": K, "points": [[p, l] for p, l in self.points]})

    @classmethod
    def from_bytes(cls, data: bytes) -> "Model":
        try:
            obj = json.loads(data)
        except (ValueError, TypeError) as e:
            raise ValueError("invalid model json") from e
        if not isinstance(obj, dict):
            raise ValueError("model must be an object")
        ver = obj.get("version")
        pts_raw = obj.get("points")
        if (not isinstance(ver, int) or isinstance(ver, bool) or ver < 1
                or not isinstance(pts_raw, list) or len(pts_raw) < K):
            raise ValueError("invalid model metadata or points")
        points: list[tuple[list[float], str]] = []
        for item in pts_raw:
            if not isinstance(item, (list, tuple)) or len(item) != 2:
                raise ValueError("invalid model point")
            p, l = item
            if (l not in CLASSES or not isinstance(p, list) or len(p) != DIM
                    or not all(isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)
                               for x in p)):
                raise ValueError("invalid model point")
            points.append((p, l))
        return cls(ver, points)

    def predict(self, x: list[float]) -> tuple[str, float]:
        """Returns (label, share of the k nearest neighbours that agree)."""
        dists = heapq.nsmallest(K, ((sum((a - b) ** 2 for a, b in zip(x, p)), l) for p, l in self.points))
        votes = Counter(l for _, l in dists)
        label, n = votes.most_common(1)[0]
        return label, n / K

    def evaluate(self, test: list[tuple[list[float], str]]) -> dict:
        hit, per = Counter(), Counter()
        for x, l in test:
            per[l] += 1
            if self.predict(x)[0] == l:
                hit[l] += 1
        recall = {c: (round(100 * hit[c] / per[c]) if per[c] else 0) for c in CLASSES}
        accuracy = round(100 * sum(hit.values()) / len(test)) if test else 0
        return {"accuracy": accuracy, "recall": recall}


class FleetVehicle:
    def __init__(self, name: str):
        self.name = name
        self.keys = KeyPair()
        self.seq = 0
        self.head = GENESIS
        self.installed = 0
        self.install_log = "factory model"
        self.model: Model | None = None
        self.model_hash = ""

    def record(self, latent: list[float], label: str, model_version: int) -> dict:
        self.seq += 1
        body = {"v": self.name, "seq": self.seq, "prev": self.head, "t": round(time.time(), 3),
                "label": label, "latent": [round(x, 3) for x in latent], "model": model_version}
        data = canonical(body)
        rec = dict(body, hash=h(data), sig=self.keys.sign(data).hex())
        self.head = rec["hash"]
        return rec


class FleetLab:
    def __init__(self, seed: int = 7):
        self.lock = threading.RLock()
        self.seed = seed
        self.reset()

    # ------------------------------------------------------------------ setup
    def reset(self) -> None:
        with self.lock:
            self.rng = random.Random(self.seed)
            self.centers = {c: [self.rng.gauss(0, 1.2) for _ in range(DIM)] for c in CLASSES}
            self.release_key = KeyPair()     # BharatNex release key (kept offline in an HSM)
            self.vehicles = [FleetVehicle(f"Car {i + 1}") for i in range(6)]
            self.registry = {v.name: v.keys.public_bytes for v in self.vehicles}
            self.defended = True
            self.store: list[dict] = []
            self.heads = {v.name: (0, GENESIS) for v in self.vehicles}
            self._excluded: dict[tuple[str, int], str] = {}
            self.quarantine: deque[dict] = deque(maxlen=400)
            self.rejected: deque[dict] = deque(maxlen=400)
            self.events: deque[dict] = deque(maxlen=200)
            self.history: list[dict] = []
            self.pending: set[str] = set()
            self.test = [(self.sample(c), c) for c in CLASSES for _ in range(60)]
            seed_pts = [(self.sample(c), c) for c in CLASSES for _ in range(30)]
            self.seed_points = seed_pts
            self.releases: dict[int, tuple[bytes, dict]] = {}
            self._metrics: dict[str, dict] = {}
            self.server_model = Model(1, seed_pts)
            self._release(self.server_model, "factory model trained on curated data")
            self.t0 = time.time()
            self.event("info", "Fleet reset: 6 vehicles registered with device keys, model v1 installed fleet-wide.")

    def sample(self, label: str, spread: float = 0.6) -> list[float]:
        return [c + self.rng.gauss(0, spread) for c in self.centers[label]]

    def event(self, level: str, text: str) -> None:
        self.events.append({"t": round(time.time() - getattr(self, "t0", time.time()), 1), "level": level, "text": text})

    # --------------------------------------------------------------- releases
    def _release(self, model: Model, note: str) -> None:
        data = model.to_bytes()
        manifest = {"version": model.version, "sha256": h(data), "note": note}
        manifest["sig"] = self.release_key.sign(canonical({k: manifest[k] for k in ("version", "sha256", "note")})).hex()
        self.releases[model.version] = (data, manifest)
        metrics = model.evaluate(self.test)
        self._metrics[manifest["sha256"]] = metrics
        self.history.append({"version": model.version, "note": note, **metrics})
        for v in self.vehicles:
            self._install(v, data, manifest, quiet=True)

    def _install(self, v: FleetVehicle, data: bytes, manifest: dict, quiet: bool = False) -> str:
        if self.defended:
            if (not isinstance(manifest, dict)
                    or not isinstance(manifest.get("version"), int) or isinstance(manifest.get("version"), bool)
                    or not isinstance(manifest.get("sha256"), str)
                    or not isinstance(manifest.get("note"), str)
                    or not isinstance(manifest.get("sig"), str)):
                return "rejected: malformed release manifest"
            try:
                sig = bytes.fromhex(manifest["sig"])
            except ValueError:
                return "rejected: bad release signature"
            signed = canonical({k: manifest[k] for k in ("version", "sha256", "note")})
            if not verify(self.release_key.public, signed, sig):
                return f"rejected: bad release signature"
            if h(data) != manifest["sha256"]:
                return f"rejected: model file hash does not match the signed manifest"
            if manifest["version"] <= v.installed:
                return f"rejected: v{manifest['version']} is older than installed v{v.installed} (rollback)"
        try:
            model = Model.from_bytes(data)
        except (ValueError, TypeError, KeyError):
            return "rejected: invalid model payload"
        if self.defended and model.version != manifest["version"]:
            return f"rejected: model v{model.version} does not match signed manifest v{manifest['version']}"
        v.model = model
        v.model_hash = h(data)
        v.installed = v.model.version
        v.install_log = f"installed v{v.installed}"
        return v.install_log

    # ----------------------------------------------------------------- ingest
    @staticmethod
    def _well_formed(rec) -> bool:
        """Shape check only: fields exist and have sane types and ranges."""
        if not isinstance(rec, dict) or set(rec) != RECORD_FIELDS:      # nothing unsigned rides along
            return False
        if not isinstance(rec.get("v"), str) or not isinstance(rec.get("seq"), int) or isinstance(rec.get("seq"), bool):
            return False
        if not all(isinstance(rec.get(f), str) for f in ("prev", "hash", "sig")):
            return False
        t = rec.get("t")
        if not isinstance(t, (int, float)) or isinstance(t, bool) or not 0 <= t < 1e12:
            return False
        model = rec.get("model")
        if not isinstance(model, int) or isinstance(model, bool) or model < 0:
            return False
        lat = rec.get("latent")
        return (rec.get("label") in CLASSES and isinstance(lat, list) and len(lat) == DIM
                and all(isinstance(x, (int, float)) and not isinstance(x, bool) and abs(x) < 1e3 and math.isfinite(x)
                        for x in lat))

    def _verify_record(self, rec: dict) -> str | None:
        if not isinstance(rec, dict) or not isinstance(rec.get("v"), str):
            return "malformed record"
        key = self.registry.get(rec.get("v"))
        if key is None:
            return "unknown device: not registered with the fleet"
        try:
            body = {k: rec[k] for k in ("v", "seq", "prev", "t", "label", "latent", "model")}
            data = canonical(body)
            sig = bytes.fromhex(rec.get("sig", ""))
        except (KeyError, TypeError, ValueError):
            return "malformed record"
        if h(data) != rec.get("hash") or not verify(key, data, sig):
            return "bad signature: record changed after the vehicle signed it"
        # A valid signature proves who sent it, not that it is well-formed: check the content too.
        if not self._well_formed(rec):
            return "malformed record: signed, but fields are out of range"
        return None

    def ingest(self, batch: list[dict]) -> dict:
        accepted, quarantined, rejected = [], [], []
        if not self.defended:           # no trust checks, only a format check so training can't crash
            ok = [r for r in batch if self._well_formed(r)]
            self.store.extend(ok)
            return {"accepted": len(ok), "quarantined": 0, "rejected": len(batch) - len(ok)}
        by_vehicle: dict[str, list[dict]] = {}
        for rec in batch:
            err = self._verify_record(rec)
            if err:
                rejected.append((rec, err))
                continue
            seq, head = self.heads[rec["v"]]
            if rec["seq"] != seq + 1 or rec["prev"] != head:
                missing = rec["seq"] - seq - 1
                quarantined.append((rec, f"chain break: {missing} record(s) missing before #{rec['seq']}"
                                    if missing > 0 else f"chain break at #{rec['seq']}"))
                self.event("detect", f"{rec['v']}: hash chain broken at record #{rec['seq']} "
                                     f"({missing} missing). Someone deleted data in transit.")
            if rec["seq"] > seq:
                self.heads[rec["v"]] = (rec["seq"], rec["hash"])
            if quarantined and quarantined[-1][0] is rec:
                continue
            by_vehicle.setdefault(rec["v"], []).append(rec)
        model = self.server_model
        counts = sorted(len(r) for r in by_vehicle.values())
        med = counts[(len(counts) - 1) // 2] if counts else 0
        total = sum(min(len(r), 2 * med) for r in by_vehicle.values())
        for name, recs in by_vehicle.items():
            disagree = []
            for rec in recs:
                pred, conf = model.predict(rec["latent"])
                if pred != rec["label"] and conf >= 0.7:
                    disagree.append((rec, f"label '{rec['label']}' disagrees with fleet model ('{pred}', {conf:.0%})"))
            if recs and len(disagree) / len(recs) > FLAG_SHARE:
                self.event("detect", f"{name} flagged: {len(disagree)} of {len(recs)} labels disagree with the fleet model. "
                                     f"Whole upload quarantined for human review.")
                quarantined += [(r, f"vehicle flagged: {len(disagree)}/{len(recs)} labels disagree") for r in recs]
                for r in recs:
                    self._excluded[(r["v"], r["seq"])] = r["hash"]
                continue
            bad = {id(r) for r, _ in disagree}
            quarantined += disagree
            for r, _ in disagree:
                self._excluded[(r["v"], r["seq"])] = r["hash"]
            keep = [r for r in recs if id(r) not in bad]
            cap = max(1, int(CAP_SHARE * total))
            if len(keep) > cap:
                quarantined += [(r, "contribution cap: one vehicle cannot dominate a round") for r in keep[cap:]]
                for r in keep[cap:]:
                    self._excluded[(r["v"], r["seq"])] = r["hash"]
                keep = keep[:cap]
            accepted += keep
        self.store.extend(accepted)
        for rec, why in quarantined:
            self.quarantine.append({"v": rec["v"], "seq": rec["seq"], "label": rec["label"], "why": why})
        for rec, why in rejected:
            ok = isinstance(rec, dict)
            self.rejected.append({"v": str(rec.get("v"))[:40] if ok else "?", "seq": rec.get("seq") if ok else "?", "why": why})
        return {"accepted": len(accepted), "quarantined": len(quarantined), "rejected": len(rejected)}

    # ----------------------------------------------------------------- rounds
    def run_round(self) -> dict:
        with self.lock:
            attacks = set(self.pending)
            self.pending.clear()
            batch: list[dict] = []
            for v in self.vehicles:
                recs = [v.record(self.sample(c), c, v.installed) for c in CLASSES for _ in range(10)]
                if v.name == "Car 3" and "poison" in attacks:
                    # compromised vehicle: pedestrian scenes autolabelled as empty road
                    recs += [v.record(self.sample("pedestrian", 0.3), "empty-road", v.installed) for _ in range(200)]
                if v.name == "Car 5" and "delete" in attacks:
                    gone = recs.pop(17)
                    self.event("attack", f"Attacker deleted Car 5's record #{gone['seq']} in transit "
                                         f"(e.g. to hide a near-miss scene).")
                batch += recs
            if "inject" in attacks:
                rogue = FleetVehicle("Car 9 (unregistered)")
                batch += [rogue.record(self.sample("pedestrian"), "empty-road", 1) for _ in range(40)]
                self.event("attack", "An unregistered device uploads 40 records pretending to be part of the fleet.")
            if "poison" in attacks:
                self.event("attack", "Car 3 is compromised: it uploads 200 pedestrian scenes labelled 'empty road', "
                                     "all validly signed with its own key.")
            result = self.ingest(batch)
            points = self.seed_points + [(r["latent"], r["label"]) for r in self.store[-1500:]]
            self.server_model = Model(self.server_model.version + 1, points)
            note = ", ".join(sorted(attacks)) if attacks else "normal round"
            self._release(self.server_model, note)
            m = self.history[-1]
            self.event("round", f"Round → model v{self.server_model.version}: {result['accepted']} accepted, "
                                f"{result['quarantined']} quarantined, {result['rejected']} rejected. "
                                f"Pedestrian detection {m['recall']['pedestrian']}%, accuracy {m['accuracy']}%.")
            return result

    def attack(self, name: str) -> str:
        with self.lock:
            if name in ("poison", "delete", "inject"):
                self.pending.add(name)
                self.run_round()
                return f"{name} attack ran in a learning round"
            if name == "tamper-store":
                target = next((r for r in reversed(self.store) if r["label"] == "pedestrian"), None)
                if target is None:
                    return "run a learning round first"
                target["label"] = "empty-road"
                self.event("attack", f"Insider edits stored record {target['v']} #{target['seq']} in the data lake: "
                                     f"label 'pedestrian' → 'empty-road'.")
                return self.audit()
            if name == "tamper-model":
                data, manifest = self.releases[max(self.releases)]
                model = Model.from_bytes(data)
                model.points = [(p, "empty-road" if l == "pedestrian" else l) for p, l in model.points]
                model.version += 1
                evil = model.to_bytes()
                fake = dict(manifest, version=model.version, sha256=manifest["sha256"])
                self.event("attack", f"Attacker on the update server pushes a modified model v{model.version} "
                                     f"(pedestrians relabelled) without the release key.")
                return self._push(evil, fake, "tampered model")
            if name == "rollback":
                if len(self.releases) < 2:
                    return "run a learning round first"
                data, manifest = self.releases[1]
                self.event("attack", "Attacker replays the old, validly signed model v1 to roll vehicles back "
                                     "(imagine v1 had a known flaw).")
                return self._push(data, manifest, "rollback")
        return f"unknown fleet attack {name}"

    def _push(self, data: bytes, manifest: dict, what: str) -> str:
        results = Counter()
        for v in self.vehicles:
            results[self._install(v, data, manifest)] += 1
        summary = "; ".join(f"{n}× {r}" for r, n in results.items())
        level = "detect" if all(r.startswith("rejected") for r in results) else "harm"
        self.event(level, f"{what.capitalize()} pushed to 6 vehicles → {summary}.")
        return summary

    def audit(self) -> str:
        with self.lock:
            if not self.defended:
                self.event("harm", "No audit trail: the edited record goes unnoticed and will be trained on.")
                return "no audit (defences off)"
            problems = []
            heads: dict[str, tuple[int, str]] = {}
            for rec in self.store:
                err = self._verify_record(rec)
                if err:
                    who = rec.get("v", "?") if isinstance(rec, dict) else "?"
                    seq = rec.get("seq", "?") if isinstance(rec, dict) else "?"
                    problems.append(f"{who} #{seq}: {err}")
                if isinstance(rec, dict) and isinstance(rec.get("v"), str) and isinstance(rec.get("seq"), int):
                    vname = rec["v"]
                    seq, head = heads.get(vname, (0, GENESIS))
                    while (vname, seq + 1) in self._excluded:
                        seq += 1
                        head = self._excluded[(vname, seq)]
                    if not err and (rec["seq"] != seq + 1 or rec.get("prev") != head):
                        problems.append(f"{vname} #{rec['seq']}: hash chain break")
                    if isinstance(rec.get("hash"), str):
                        heads[vname] = (rec["seq"], rec["hash"])
            if problems:
                self.event("detect", f"Audit found {len(problems)} tampered record(s): {problems[0]}.")
            else:
                self.event("info", f"Audit: all {len(self.store)} stored records verify against their signatures.")
            return f"{len(problems)} tampered" if problems else "clean"

    # --------------------------------------------------------------- snapshot
    def set_defended(self, on: bool) -> None:
        with self.lock:
            self.defended = bool(on)
            self.event("info", f"Fleet trust checks: {'ON' if on else 'OFF'}.")

    def snapshot(self) -> dict:
        with self.lock:
            veh = []
            for v in self.vehicles:
                if v.model_hash not in self._metrics:
                    self._metrics[v.model_hash] = v.model.evaluate(self.test)
                m = self._metrics[v.model_hash]
                veh.append({"name": v.name, "installed": v.installed, "log": v.install_log,
                            "pedestrian": m["recall"].get("pedestrian", 0), "accuracy": m["accuracy"],
                            "records": v.seq})
            return {
                "defended": self.defended, "vehicles": veh, "history": self.history[-8:],
                "store": len(self.store), "quarantine": list(self.quarantine)[-12:],
                "quarantine_total": len(self.quarantine), "rejected": list(self.rejected)[-8:],
                "rejected_total": len(self.rejected), "events": list(self.events)[-30:],
                "classes": CLASSES,
            }
