"""Predefined experiments: each asks one research question and answers it with a table.

Run them with tools/experiment.py, which also writes docs/EXPERIMENTS.md. Each
experiment is a function returning {"columns": [...], "rows": [...]}; the rows are
built only from trustlayer.lab runs, never typed in by hand.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Callable

from .fleet import CLASSES, FleetLab, Model
from .lab import run_many
from .options import Options
from .sim import ATTACKS

RESEARCH_DESIGNS = Options(guard_mode="downgrade", refix_tolerance=True, revocation="staged",
                           unknown_eebl="hold-for-cert")


@dataclass
class Experiment:
    id: str
    title: str
    question: str
    fn: Callable[[int], dict]
    reading: str = ""


def _pct(x) -> str:
    return "n/a" if x is None else f"{x * 100:.0f}%"


def _n(x) -> str:
    if x is None:
        return "n/a"
    return f"{x:.0f}" if abs(x - round(x)) < 1e-9 else f"{x:.1f}"


# ------------------------------------------------------------- experiments
def attack_matrix(seeds: int) -> dict:
    designs = [("No security", "none", None), ("Signatures only", "baseline", None),
               ("TrustLayer", "trustlayer", None), ("TrustLayer + research designs", "trustlayer", RESEARCH_DESIGNS)]
    rows = []
    for name, label in ATTACKS.items():
        row = {"Attack": label}
        for title, preset, opts in designs:
            m = run_many(name, seeds=seeds, preset=preset, options=opts)["metrics"]
            row[title] = f"{m['blocked_runs']}/{m['runs']}"
        rows.append(row)
    totals = {"Attack": "**Attacks blocked in every run**"}
    for title, *_ in designs:
        totals[title] = f"**{sum(1 for r in rows if r[title].split('/')[0] == r[title].split('/')[1])} of {len(rows)}**"
    rows.append(totals)
    return {"columns": ["Attack"] + [d[0] for d in designs], "rows": rows}


def low_grip(seeds: int) -> dict:
    rows = []
    designs = [("hold (demo default)", {}, None), ("downgrade", {}, "downgrade"), ("no sender guard", {"guard": False}, None)]
    for grip, road in [(None, "dry"), (0.5, "wet, mu 0.5"), (0.3, "snow, mu 0.3"), (0.15, "ice, mu 0.15")]:
        for dname, layers, mode in designs:
            opts = Options(grip=grip, guard_mode=mode or "hold")
            brake = run_many("real-brake", seeds=seeds, options=opts, layers=layers, duration=10.0)["metrics"]
            dongle = run_many("can-inject", seeds=seeds, options=opts, layers=layers)["metrics"]
            rows.append({
                "Road": road, "Guard design": dname,
                "Followers warned (real brake)": _pct(brake["warned_share"]),
                "Automatic / warn-only": f"{_n(brake['auto_brakes'])} / {_n(brake['warn_only'])}",
                "Honest car revoked": _n(brake["innocent_revoked"]),
                "Dongle: phantom brakes / nuisance warnings": f"{_n(dongle['phantom_brakes'])} / {_n(dongle['nuisance_warnings'])}",
            })
    return {"columns": list(rows[0]), "rows": rows}


def guard_threshold(seeds: int) -> dict:
    rows = []
    for guard in (-3.0, -2.0, -1.0):
        for coupled in (False, True):
            if coupled and guard == -3.0:
                continue
            p = {"GUARD_IMU_DECEL": guard}
            if coupled:
                p.update({"EEBL_MIN_DECEL": guard, "NO_SLOWDOWN_DV": 1.0})
            row = {"GUARD_IMU_DECEL": _n(guard),
                   "Receiver checks": "lowered to match" if coupled else "demo values"}
            innocent = 0.0
            for grip, road in [(0.3, "snow"), (0.15, "ice")]:
                m = run_many("real-brake", seeds=seeds, options=Options(grip=grip), params_override=p,
                             duration=10.0)["metrics"]
                row[f"Warned on {road}"] = _pct(m["warned_share"])
                innocent += m["innocent_revoked"]
            d = run_many("can-inject", seeds=seeds, params_override=p)["metrics"]
            row["Honest cars revoked"] = _n(innocent)
            row["Dongle blocked"] = f"{d['blocked_runs']}/{d['runs']}"
            rows.append(row)
    return {"columns": list(rows[0]), "rows": rows}


def gnss_refix(seeds: int) -> dict:
    rows = []
    for size in (5.0, 10.0, 20.0, 40.0):
        for tol in (False, True):
            m = run_many("honest", seeds=seeds, options=Options(gnss_refix_every_s=20.0, gnss_refix_m=size,
                                                                  refix_tolerance=tol))["metrics"]
            rows.append({"Re-fix jump": f"{size:.0f} m", "Re-fix tolerance": "on" if tol else "off",
                         "Re-fixes (per 60 s run)": _n(m["gnss_refixes"]),
                         "False physics alarms": _n(m["mbd_false_alarms"]),
                         "Honest cars revoked": _n(m["innocent_revoked"]),
                         "Followers warned": _pct(m["warned_share"])})
    for tol in (False, True):
        g = run_many("compromise-ghost", seeds=seeds, options=Options(refix_tolerance=tol))["metrics"]
        rows.append({"Re-fix jump": "ghost-car attack", "Re-fix tolerance": "on" if tol else "off",
                     "Re-fixes (per 60 s run)": "", "False physics alarms": "",
                     "Honest cars revoked": _n(g["innocent_revoked"]),
                     "Followers warned": f"blocked {g['blocked_runs']}/{g['runs']}"})
    return {"columns": list(rows[0]), "rows": rows}


def revocation(seeds: int) -> dict:
    cases = [
        ("Ice, no sender guard (one false positive)", "real-brake",
         {"options": Options(grip=0.15), "layers": {"guard": False}, "duration": 120.0}),
        ("GNSS re-fixes of 20 m, no tolerance (repeated false positives)", "honest",
         {"options": Options(gnss_refix_every_s=20.0, gnss_refix_m=20.0), "duration": 120.0}),
        ("Hacked module: fake brake", "compromise-fake", {}),
        ("False reports against Car 2", "false-report", {}),
    ]
    rows = []
    for title, scenario, kw in cases:
        for mode in ("permanent", "staged"):
            kw2 = dict(kw)
            kw2["options"] = (kw.get("options") or Options()).with_(revocation=mode)
            m = run_many(scenario, seeds=seeds, **kw2)["metrics"]
            rows.append({"Case": title, "Revocation": mode,
                         "Honest cars revoked": _n(m["innocent_revoked"]),
                         "Honest downtime (s)": _n(m["innocent_downtime_s"]),
                         "Liars removed": f"{_n(m['liars_removed'])} of {_n(m['liars'])}" if m["liars"] else "n/a",
                         "Run length (s)": _n(m["sim_seconds"])})
    return {"columns": list(rows[0]), "rows": rows}


def density(seeds: int) -> dict:
    rows = []
    # one lane holds about 25 cars at 80 km/h on the 1 km ring; beyond that, add lanes so traffic keeps moving
    for n, lanes in ((6, 1), (20, 1), (40, 2), (60, 3), (100, 4)):
        for budget in (400.0, 1000.0, 2000.0):
            m = run_many("real-brake", seeds=seeds, options=Options(vehicles=n, lanes=lanes),
                         params_override={"BUDGET_PER_S": budget})["metrics"]
            rows.append({"Cars (lanes)": f"{n} ({lanes})", "Verifications/s": _n(budget),
                         "Neighbours in range": _n(m["neighbours_in_range"]),
                         "Peak receiver load": _pct(m["max_receiver_load"]),
                         "Peak backlog (frames)": _n(m["max_backlog"]),
                         "Position updates lost": _pct(m["honest_frames_lost_share"]),
                         "Followers warned within 1 s": _pct(m["warned_share"]),
                         "Median brake-to-warning (s)": _n(m["brake_to_warning_s"])})
    return {"columns": list(rows[0]), "rows": rows}


def pseudonyms(seeds: int) -> dict:
    rows = []
    for scenario, title in (("new-neighbour", "Car 1 changes pseudonym, brakes 0.3 s later"),
                            ("mass-rotation", "Every car changes pseudonym, Car 1 brakes 0.3 s later")):
        for mode in ("drop", "hold-for-cert"):
            m = run_many(scenario, seeds=seeds, options=Options(unknown_eebl=mode))["metrics"]
            rows.append({"Case": title, "Unknown sender's hard brake": mode,
                         "Median brake-to-warning (s)": _n(m["brake_to_warning_s"]),
                         "Followers warned within 1 s": _pct(m["warned_share"]),
                         "Warning frames lost": _n(m["missed_frames"])})
    return {"columns": list(rows[0]), "rows": rows}


def fleet_poisoning(seeds: int, rounds: int = 6) -> dict:
    rows = []
    cases = [("none", 0.0, True), ("crude", 0.2, False), ("crude", 0.2, True), ("crude", 0.5, True),
             ("boundary", 0.1, True), ("boundary", 0.2, True), ("boundary", 0.5, True)]
    for strategy, share, defended in cases:
        recs = [_poison_run(strategy, share, defended, seed, rounds) for seed in range(1, seeds + 1)]
        mean = lambda k: sum(r[k] for r in recs) / len(recs)  # noqa: E731
        rows.append({"Poisoning": "none" if strategy == "none" else f"{strategy}, {share:.0%} of Car 3's upload",
                     "Fleet checks": "on" if defended else "off",
                     "Poison records accepted": _n(mean("accepted")),
                     "Rounds Car 3 was flagged": f"{_n(mean('flagged'))} of {rounds}",
                     "Pedestrian detection after round 1": f"{mean('r1'):.0f}%",
                     f"after round {rounds}": f"{mean('rN'):.0f}%",
                     f"Hard-to-see pedestrians detected after round {rounds}": f"{mean('edge'):.0f}%"})
    return {"columns": list(rows[0]), "rows": rows}


def _poison_run(strategy: str, share: float, defended: bool, seed: int, rounds: int) -> dict:
    """Car 3 uploads 240 records a round, `share` of them poison, for `rounds` rounds."""
    lab = FleetLab(seed=seed)
    lab.set_defended(defended)
    lab.run_round()
    rnd = random.Random(seed * 31 + 7)
    ped, empty = lab.centers["pedestrian"], lab.centers["empty-road"]
    # Pedestrians that look a little like empty road (poor light, partly hidden): the cases
    # boundary poisoning targets, which the ordinary test set barely contains.
    edge_rnd = random.Random(seed * 101 + 3)
    edge = []
    for _ in range(200):
        t = edge_rnd.uniform(0.25, 0.45)
        edge.append([p + t * (e - p) + edge_rnd.gauss(0, 0.3) for p, e in zip(ped, empty)])
    accepted = flagged = 0
    recall = []
    for _ in range(rounds):
        batch, poison = [], set()
        for v in lab.vehicles:
            if v.name == "Car 3" and strategy != "none":
                n_poison = round(240 * share)
                items = [(lab.sample(c), c, False) for c in CLASSES for _ in range((240 - n_poison) // 4)]
                for _ in range(n_poison):
                    if strategy == "crude":          # clear pedestrian scenes labelled empty road
                        latent = lab.sample("pedestrian", 0.3)
                    else:                             # in-between scenes the model is unsure about
                        t = rnd.uniform(0.35, 0.65)
                        latent = [p + t * (e - p) + rnd.gauss(0, 0.3) for p, e in zip(ped, empty)]
                    items.append((latent, "empty-road", True))
                rnd.shuffle(items)
                for latent, label, bad in items:
                    rec = v.record(latent, label, v.installed)
                    batch.append(rec)
                    if bad:
                        poison.add(rec["hash"])
            else:
                batch += [v.record(lab.sample(c), c, v.installed) for c in CLASSES for _ in range(10)]
        before = len(lab.store)
        q_before = len(lab.quarantine)
        lab.ingest(batch)
        accepted += sum(1 for r in lab.store[before:] if r["hash"] in poison)
        new_q = list(lab.quarantine)[q_before:] if len(lab.quarantine) > q_before else []
        flagged += any(q["v"] == "Car 3" and q["why"].startswith("vehicle flagged") for q in new_q)
        points = lab.seed_points + [(r["latent"], r["label"]) for r in lab.store[-1500:]]
        lab.server_model = Model(lab.server_model.version + 1, points)
        lab._release(lab.server_model, f"experiment round ({strategy} poisoning)")
        recall.append(lab.history[-1]["recall"]["pedestrian"])
    edge_hit = sum(1 for x in edge if lab.server_model.predict(x)[0] == "pedestrian")
    return {"accepted": accepted, "flagged": flagged, "r1": recall[0], "rN": recall[-1],
            "edge": 100.0 * edge_hit / len(edge)}


EXPERIMENTS: dict[str, Experiment] = {e.id: e for e in [
    Experiment("attack-matrix", "Attack matrix over seeds",
               "Does each defence design stop each attack in every run, not just in the one the demo shows? "
               "And do the research designs keep every attack blocked?", attack_matrix),
    Experiment("low-grip", "Hard braking on low-grip roads",
               "What happens to a genuine hard-brake warning when the road is wet, snowy or icy, "
               "and what does the downgrade design change?", low_grip),
    Experiment("guard-threshold", "Tuning the sender guard",
               "Can a lower IMU threshold fix low grip on its own, or do the receiver's checks have to move with it?",
               guard_threshold),
    Experiment("gnss-refix", "GNSS re-fixes after tunnels",
               "How big a GNSS correction makes the teleport check report honest cars, "
               "and does re-fix tolerance fix it without letting the ghost-car attack through?", gnss_refix),
    Experiment("revocation", "Permanent versus staged revocation",
               "How long are honest cars locked out after a false positive, and are liars still removed?", revocation),
    Experiment("density", "Dense traffic and the verification budget",
               "At what traffic density does the modelled receiver fall behind, and how much "
               "verification capacity keeps hard-brake warnings on time?", density),
    Experiment("pseudonyms", "Certificate changes and new neighbours",
               "How late is a hard-brake warning from a car whose new pseudonym certificate "
               "nobody knows yet, and does hold-for-cert fix it?", pseudonyms),
    Experiment("fleet-poisoning", "Slow and boundary poisoning of fleet learning",
               "Does poisoning that stays under the screening thresholds still hurt pedestrian detection?",
               fleet_poisoning),
]}

# What each table shows, written from the results in docs/EXPERIMENTS.md. Re-read them if you change the model.
READINGS = {
    'attack-matrix': (
        "Over three seeds the demo's headline holds: signatures alone stop only the forged message, and "
        'TrustLayer stops all eight attacks in every run. Switching on all four research designs together '
        '(downgrade, re-fix tolerance, staged revocation, hold-for-cert) still blocks all eight, so the fixes '
        "for the real-world problems below don't reopen any attack."
    ),
    'low-grip': (
        "The demo's guard (hold) needs 3 m/s² of measured slowing. On ice (mu 0.15, at most about 1.5 m/s²) "
        "it holds back every genuine warning: 0% of followers are warned. Removing the guard doesn't help: "
        "the receivers' brake-without-decel check then reports the honest braking car, and it is revoked. "
        'Downgrade sends the warning at once, marked UNCONFIRMED, and 100% of followers are warned '
        '(warn-only, no automatic braking). The cost is on the attack side: the OBD dongle now causes about 4 '
        'warn-only alerts per attack instead of none, but still no phantom braking. On snow (mu 0.3, at most '
        'about 2.9 m/s²) the 3 m/s² threshold sits right at the limit, so frames are a mix of confirmed and '
        'unconfirmed.'
    ),
    'guard-threshold': (
        "Lowering only the sender guard's threshold makes things worse: more warnings get out, and the "
        "receivers' unchanged checks (at least 2.5 m/s² for a hard-brake flag, at least 1.5 m/s of slowing "
        'within 1 s) report the honest braking car. Only lowering the receiver checks together with the guard '
        '(to 1 m/s² and 1.0 m/s) warns on ice and keeps the dongle blocked. Thresholds are coupled across '
        'sender and receiver and have to be tuned as one set. Lowering the receiver checks also gives slow, '
        'consistent lies more room (see `docs/RED_TEAM.md`), which is why downgrade is the better fix.'
    ),
    'gnss-refix': (
        'Any re-fix larger than the 8 m teleport limit gets honest cars reported: on average 4 honest cars '
        'were revoked in each 60-second run, and real warnings reached only about 60% of followers because '
        'receivers were ignoring the reported cars. With re-fix tolerance (the sender marks the re-fix frame, '
        'and one marked jump of up to 50 m every 5 s is accepted) false alarms drop to 0, and the ghost-car '
        'attack is still blocked because the speed-vs-acceleration check catches it too. Remaining risk: a '
        'hacked module can shift its reported position by up to 50 m once every 5 s. Frequent multipath jumps '
        'in city streets are not modelled.'
    ),
    'revocation': (
        "Staged revocation halves an honest car's lockout after a single false positive (a 60 s quarantine "
        "instead of the rest of the run), and liars are still removed. It doesn't help much with repeated "
        'false positives: a second strike within 10 minutes makes the revocation permanent, so in the GNSS '
        'case honest cars still lose most of the run. False positives have to be fixed where they start '
        '(re-fix tolerance, downgrade); staged revocation is a safety net, not a cure.'
    ),
    'density': (
        "Up to 40 cars (about 23 neighbours in radio range) the demo's budget of 400 verifications a second k"
        'eeps up. At 60 cars on 3 lanes (36 neighbours) it is saturated: a queue of about 635 frames builds, '
        "and 21% of the neighbours' position updates go stale and are dropped. At 100 cars on 4 lanes (59 nei"
        'ghbours) 44% are dropped. Hard-brake warnings still reach every follower, because they go to the fro'
        'nt of the queue. They arrive in 0.2 s instead of 0.1 s, most likely because the position update befo'
        're the first hard-brake frame was dropped, so the receiver waits for a second frame to cross-check i'
        't. 1,000 verifications a second clears the backlog at 100 cars (78% peak load). So overload costs aw'
        'areness of nearby cars, not the brake warning. Dense traffic is spread across lanes because 100 cars'
        ' in one lane of the 1 km ring is a jam at walking pace, below the 3 m/s at which a hard brake is ann'
        'ounced. Not modelled: radio channel congestion, which raises packet loss as traffic gets denser, and'
        ' the congestion control that lowers beacon rates in real ITS-G5 and C-V2X.'
    ),
    'pseudonyms': (
        "When neighbours don't know a car's certificate yet, the flood filter drops its hard-brake frames "
        'until the next certificate frame, up to a second later: about 35 warning frames lost and a median '
        'delay of 0.9 s (about 20 m at 80 km/h). With hold-for-cert, the sender pushes its certificate right '
        'behind its first warning, and receivers hold up to 4 unknown hard-brake frames for 0.4 s while they '
        'wait for it: the delay drops to 0.2 s with no frames lost. Holding is bounded (16 senders, 6 '
        'certificate bypasses a second). A flood of fake hard brakes paired with replayed real certificates '
        'could still use up some verification budget; that was not measured.'
    ),
    'fleet-poisoning': (
        'Crude poisoning (clear pedestrians labelled empty road) is removed record by record even when it '
        'stays under the 25% flag threshold: no poison got in. Boundary poisoning is different. Records in '
        'between pedestrian and empty road, where the model is unsure, pass the screening (up to about 170 '
        "records over 6 rounds) and move the decision boundary. The ordinary test set doesn't notice: "
        'pedestrian detection stays at 98-99%. But detection of hard-to-see pedestrians falls from 66% to '
        'between 9% and 18%. This is the most important open gap the experiments found: screening by '
        "agreement with the current model can't see poison the model is unsure about. Next steps: a held-out "
        'set of hard cases as a release gate, a per-vehicle limit on low-confidence records, and robust '
        'aggregation.'
    ),
}
for _id, _text in READINGS.items():
    EXPERIMENTS[_id].reading = _text
