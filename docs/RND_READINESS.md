# R&D readiness checklist

How useful is TrustLayer to an automotive team for prototyping, research and threat
modelling? "Usefulness" can't be measured directly, so this file turns it into 20 things
such a team needs from a prototype, and scores the project against them: before version
0.2.0 and now. A full point means the thing exists and is checked by a test or a tool;
half a point means it exists in part.

| # | What an R&D or threat-modelling team needs | Before (0.1) | Now (0.2) | Evidence |
|---|---|---|---|---|
| 1 | Runs with one command, offline | 1 | 1 | `start.sh` |
| 2 | A test suite with evidence of its quality | 1 | 1 | [TEST_REPORT.md](TEST_REPORT.md): mutation score, coverage, fuzzing |
| 3 | Reproducible runs from a seed | 1 | 1 | `tests/test_determinism.py`, `test_runs_repeat_exactly_for_a_seed` |
| 4 | Honest scope: limits, real versus modelled | 1 | 1 | README, [ARCHITECTURE.md](ARCHITECTURE.md) |
| 5 | Architecture and extension documentation | 0.5 | 1 | [ARCHITECTURE.md](ARCHITECTURE.md), [EXTENDING.md](EXTENDING.md) |
| 6 | Every threshold in one place, with units | 0 | 1 | `trustlayer/params.py`: 33 parameters, `tools/experiment.py params` |
| 7 | A headless experiment runner with metrics | 0 | 1 | `trustlayer/lab.py`, `tools/experiment.py` |
| 8 | Results over several seeds, published as tables | 0 | 1 | [EXPERIMENTS.md](EXPERIMENTS.md) |
| 9 | Real-world condition: road grip | 0 | 1 | `Options.grip`; low-grip experiment |
| 10 | Real-world condition: GNSS errors beyond small noise | 0.5 | 1 | `Options.gnss_refix_*`; gnss-refix experiment |
| 11 | Real-world condition: dense traffic | 0 | 1 | `Options.vehicles` up to 100 on up to 8 `lanes`; density experiment |
| 12 | Safety-aware design: degrade instead of drop | 0 | 1 | `guard_mode="downgrade"` |
| 13 | A revocation lifecycle: quarantine, expiry, review | 0 | 1 | `revocation="staged"`, `Authority.confirm()` / `clear()` |
| 14 | Pseudonym changes and new neighbours | 0 | 1 | `Module.change_pseudonym()`, `unknown_eebl="hold-for-cert"` |
| 15 | Fleet poisoning beyond crude label flips | 0.5 | 1 | Boundary poisoning in the fleet-poisoning experiment |
| 16 | A TARA with method-based ratings (ISO/SAE 21434 style) | 0.5 | 1 | `docs/tara.json`, [TARA.md](TARA.md) |
| 17 | Automatic traceability: threat to control to test to experiment | 0 | 1 | `tools/tara.py --check`, run by the test suite |
| 18 | Continuous integration and packaging | 0 | 0.5 | `.github/workflows/tests.yml`, `pyproject.toml`. A full point once the first GitHub run passes and the package build is tested |
| 19 | A licence that lets others reuse the code | 0 | 0 | Not chosen yet: the author's decision |
| 20 | Validation on target hardware or with real road data | 0 | 0 | Can't be done in software; see below |
| | **Total** | **6.5 of 20 (33%)** | **17.5 of 20 (88%)**; 18 (90%) once CI has passed | |

A quick estimate before the work put version 0.1 at about 45%. Scored item by item it was
lower, at 33%.

## What the remaining 10% needs

- **A first CI run (item 18, half a point).** The workflow runs the full suite on Python 3.10 to
  3.14 on every push. Locally the suite passes on 3.12 and 3.14.

- **A licence (item 19).** Without one, nobody else may legally reuse the code, whatever its
  quality. Choosing one is the author's decision.
- **Hardware and field data (item 20).** No simulation can supply these:
  - signature throughput and latency on the target module and its secure element, to replace
    the modelled `BUDGET_PER_S`;
  - low-grip braking traces, to calibrate the sender guard and the downgrade design;
  - GNSS logs from tunnels and city streets, to size the re-fix tolerance;
  - a shadow-mode run on a test fleet, measuring false alarms per 1,000 km before any check is
    allowed to act.

## Also outside this checklist

These matter for a product rather than a prototype:
- the IEEE 1609.2 / ETSI TS 103 097 ASN.1 message encoding instead of the compact demo format;
- a C or Rust port with crypto in the secure element;
- ISO 26262 and SOTIF analysis of the downgrade design.

The checklist is a judgement, not a standard. Its value is that each point is concrete
and checkable, so anyone can disagree with a specific line rather than with a percentage.
