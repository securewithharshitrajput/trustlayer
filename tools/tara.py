"""Machine-readable TARA: validate it, rate it, and trace it to code, tests and experiments.

    .venv/bin/python tools/tara.py            # regenerate docs/TARA.md and docs/tara.csv from docs/tara.json
    .venv/bin/python tools/tara.py --check    # fail if a link is broken or the generated files are stale

docs/tara.json is the source. Each threat gives its impact ratings and the five
attack-potential factors; this tool works out feasibility and risk from the method
section, so changing a rating or the risk matrix re-rates everything consistently.

What --check verifies for every threat:
  * the ratings use the method's levels,
  * each control points at a file that exists and contains the named code,
  * each test exists in the test suite,
  * each experiment exists in trustlayer.experiments,
  * any threat at or above the treatment threshold has a control or is marked open / discussed,
  * docs/TARA.md and docs/tara.csv match what this tool would write now.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

SRC = os.path.join(ROOT, "docs", "tara.json")
MD = os.path.join(ROOT, "docs", "TARA.md")
CSV = os.path.join(ROOT, "docs", "tara.csv")
STATUSES = {"in demo": "Control in the demo, on by default",
            "option": "Control available as an option (trustlayer/options.py)",
            "discussed": "Control discussed, not modelled",
            "open": "No adequate control yet"}
R155 = {"4.3.1", "4.3.2", "4.3.3", "4.3.4", "4.3.5", "4.3.6", "4.3.7"}


def load() -> dict:
    with open(SRC, encoding="utf-8") as f:
        return json.load(f)


def rate(doc: dict) -> list[dict]:
    m = doc["method"]
    levels = m["impact_levels"]
    out = []
    for t in doc["threats"]:
        worst = max(t["impact"].values(), key=levels.index)
        if t.get("attack_potential") is None:
            ap_sum, feas = None, m["no_attacker_feasibility"]
        else:
            ap_sum = sum(m["attack_potential"][k][v] for k, v in t["attack_potential"].items())
            feas = next(name for lo, hi, name in m["feasibility_bands"] if lo <= ap_sum <= hi)
        risk = m["risk_matrix"][worst][feas]
        out.append({**t, "worst_impact": worst, "ap_sum": ap_sum, "feasibility": feas, "risk": risk})
    return out


def test_ids() -> set[str]:
    ids: set[str] = set()

    def walk(s):
        for x in s:
            if isinstance(x, unittest.TestSuite):
                walk(x)
            else:
                ids.add(x.id())
    walk(unittest.defaultTestLoader.discover(os.path.join(ROOT, "tests"), top_level_dir=os.path.join(ROOT, "tests")))
    return ids


def validate(doc: dict) -> list[str]:
    from trustlayer.experiments import EXPERIMENTS
    m = doc["method"]
    problems = []
    seen = set()
    tests = test_ids()
    for t in doc["threats"]:
        tid = t.get("id", "?")
        if tid in seen:
            problems.append(f"{tid}: duplicate id")
        seen.add(tid)
        for key in ("group", "asset", "property", "stride", "threat", "damage", "impact", "attack_path", "status", "residual", "r155"):
            if not t.get(key):
                problems.append(f"{tid}: missing {key}")
        for cat, level in t.get("impact", {}).items():
            if cat not in m["impact_categories"] or level not in m["impact_levels"]:
                problems.append(f"{tid}: bad impact {cat}={level}")
        ap = t.get("attack_potential")
        if ap is not None:
            if set(ap) != set(m["attack_potential"]):
                problems.append(f"{tid}: attack potential needs exactly {sorted(m['attack_potential'])}")
            for k, v in ap.items():
                if v not in m["attack_potential"].get(k, {}):
                    problems.append(f"{tid}: bad {k} value {v!r}")
        if t.get("status") not in STATUSES:
            problems.append(f"{tid}: status must be one of {sorted(STATUSES)}")
        if t.get("r155") not in R155:
            problems.append(f"{tid}: r155 must be one of {sorted(R155)}")
        for c in t.get("controls", []):
            path, _, needle = c.get("where", "").partition(":")
            full = os.path.join(ROOT, path)
            if not os.path.isfile(full):
                problems.append(f"{tid}: control file {path} not found")
            elif needle and needle not in open(full, encoding="utf-8").read():
                problems.append(f"{tid}: {needle!r} not found in {path}")
            if c.get("status") not in ("default", "option"):
                problems.append(f"{tid}: control status must be default or option")
        for x in t.get("tests", []):
            if x not in tests:
                problems.append(f"{tid}: test {x} not found")
        for e in t.get("experiments", []):
            if e not in EXPERIMENTS:
                problems.append(f"{tid}: experiment {e} not found")
    if not problems:
        for t in rate(doc):
            if t["risk"] >= m["treat_from_risk"] and not t.get("controls") and t["status"] not in ("open", "discussed"):
                problems.append(f"{t['id']}: risk {t['risk']} needs a control or status open/discussed")
    return problems


def _impact(t: dict) -> str:
    return ", ".join(f"{k} {v}" for k, v in t["impact"].items())


def _feas(t: dict) -> str:
    return f"{t['feasibility']} (no attacker)" if t["ap_sum"] is None else f"{t['feasibility']} ({t['ap_sum']})"


def render_md(doc: dict) -> str:
    rated = rate(doc)
    m = doc["method"]
    order = sorted(rated, key=lambda t: (-t["risk"], int(t["id"][1:])))
    L = [f"# {doc['title']}", "",
         "Generated from `docs/tara.json` by `tools/tara.py`. Edit the JSON, not this file, then run "
         "`.venv/bin/python tools/tara.py`. The test suite runs `tools/tara.py --check`, so a broken link to "
         "code, a test or an experiment fails the build.", "",
         f"**Scope:** {doc['scope']}", "",
         "**How to read it:** impact is S safety, F financial, O operational, P privacy. Feasibility comes from "
         "the attack-potential sum in brackets (lower sum = easier attack). Risk is 1 (lowest) to 5 (highest) "
         "from the risk matrix at the end. Threats T21 to T25 were found by the experiments in "
         "`docs/EXPERIMENTS.md`.", ""]
    counts = {r: sum(1 for t in rated if t["risk"] == r) for r in range(5, 0, -1)}
    L += ["**Risk profile:** " + ", ".join(f"risk {r}: {n}" for r, n in counts.items() if n) +
          f". Status: " + ", ".join(f"{s}: {sum(1 for t in rated if t['status'] == s)}" for s in STATUSES) + ".", ""]
    L += ["## Risk register", "",
          "| ID | Threat | Impact | Feasibility | Risk | Status | Tests | Experiments |",
          "|---|---|---|---|---|---|---|---|"]
    for t in order:
        L.append(f"| {t['id']} | {t['threat']} | {_impact(t)} | {_feas(t)} | **{t['risk']}** | {t['status']} | "
                 f"{len(t.get('tests', []))} | {', '.join(t.get('experiments', [])) or '-'} |")
    for group in dict.fromkeys(t["group"] for t in rated):
        L += ["", f"## {group}", ""]
        for t in [x for x in rated if x["group"] == group]:
            L += [f"### {t['id']}: {t['asset']}", "",
                  f"- **Threat ({t['stride']}, {t['property']}):** {t['threat']}",
                  f"- **Damage:** {t['damage']} ({_impact(t)})",
                  f"- **Attack path:** {t['attack_path']}"]
            if t["ap_sum"] is not None:
                ap = t["attack_potential"]
                L.append(f"- **Attack potential:** elapsed time {ap['elapsed_time']}, expertise {ap['expertise']}, "
                         f"knowledge {ap['knowledge']}, window {ap['window']}, equipment {ap['equipment']}: "
                         f"sum {t['ap_sum']}, feasibility **{t['feasibility']}**")
            else:
                L.append("- **Attack potential:** no attacker needed: feasibility **high**")
            L.append(f"- **Risk:** **{t['risk']}** ({t['worst_impact']} impact, {t['feasibility']} feasibility). "
                     f"UN R155 Annex 5 category {t['r155']}.")
            if t.get("controls"):
                L.append("- **Controls:** " + "; ".join(
                    f"{c['name']} (`{c['where']}`, {'on by default' if c['status'] == 'default' else 'option'})"
                    for c in t["controls"]))
            L.append(f"- **Status:** {STATUSES[t['status']]}")
            if t.get("tests"):
                L.append("- **Tests:** " + ", ".join(f"`{x}`" for x in t["tests"]))
            if t.get("experiments"):
                L.append("- **Experiments:** " + ", ".join(f"`{x}`" for x in t["experiments"]))
            L += [f"- **Residual risk:** {t['residual']}", ""]
    L += ["## Method", "", "Attack potential (sum of the five factors):", ""]
    for k, vals in m["attack_potential"].items():
        L.append(f"- **{k.replace('_', ' ')}:** " + ", ".join(f"{name} {v}" for name, v in vals.items()))
    L += ["", "Feasibility from the sum: " + ", ".join(f"{lo}-{hi if hi < 999 else ''} {name}".replace("- ", "+ ")
                                                       for lo, hi, name in m["feasibility_bands"]) + ".", "",
          "Risk matrix:", "", "| Impact | very low | low | medium | high |", "|---|---|---|---|---|"]
    for level in reversed(m["impact_levels"]):
        row = m["risk_matrix"][level]
        L.append(f"| {level} | {row['very low']} | {row['low']} | {row['medium']} | {row['high']} |")
    L += ["", f"Risk {m['treat_from_risk']} and above must be treated (a control, or marked open or discussed).", ""]
    L += [f"- {n}" for n in m["notes"]]
    return "\n".join(L) + "\n"


def render_csv(doc: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["id", "group", "asset", "property", "stride", "threat", "damage", "impact", "attack_path",
                "elapsed_time", "expertise", "knowledge", "window", "equipment", "attack_potential", "feasibility",
                "risk", "status", "controls", "tests", "experiments", "r155", "residual"])
    for t in rate(doc):
        ap = t.get("attack_potential") or {}
        w.writerow([t["id"], t["group"], t["asset"], t["property"], t["stride"], t["threat"], t["damage"], _impact(t),
                    t["attack_path"], ap.get("elapsed_time", ""), ap.get("expertise", ""), ap.get("knowledge", ""),
                    ap.get("window", ""), ap.get("equipment", ""), "" if t["ap_sum"] is None else t["ap_sum"],
                    t["feasibility"], t["risk"], t["status"], " | ".join(c["name"] for c in t.get("controls", [])),
                    " | ".join(t.get("tests", [])), " | ".join(t.get("experiments", [])), t["r155"], t["residual"]])
    return buf.getvalue()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    doc = load()
    problems = validate(doc)
    if problems:
        print("TARA problems:")
        for p in problems:
            print("  -", p)
        return 1
    md, csv_text = render_md(doc), render_csv(doc)
    if args.check:
        stale = [p for p, text in ((MD, md), (CSV, csv_text))
                 if not os.path.exists(p) or open(p, encoding="utf-8").read() != text]
        if stale:
            print("Generated files are out of date; run tools/tara.py:", ", ".join(os.path.relpath(p, ROOT) for p in stale))
            return 1
        print(f"TARA OK: {len(doc['threats'])} threats, every control, test and experiment link resolves.")
        return 0
    with open(MD, "w", encoding="utf-8") as f:
        f.write(md)
    with open(CSV, "w", encoding="utf-8") as f:
        f.write(csv_text)
    print(f"wrote {os.path.relpath(MD, ROOT)} and {os.path.relpath(CSV, ROOT)} ({len(doc['threats'])} threats)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
