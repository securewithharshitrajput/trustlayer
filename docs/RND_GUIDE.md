# Using TrustLayer for research and threat modelling

TrustLayer started as a demo. Version 0.2 adds what a research team needs to use it as a
testbed: real-world conditions, alternative designs, a parameter registry, a headless
experiment runner and a traceable TARA. The demo itself is unchanged.

## What it's good for

- **Exploring a design before building it.** Try a defence change in an afternoon and see its
  effect on attacks *and* on honest traffic, over many seeds.
- **Finding where assumptions break.** Ice, GNSS re-fixes, dense traffic and pseudonym changes
  each exposed a problem the demo hides (see [EXPERIMENTS.md](EXPERIMENTS.md)).
- **Threat modelling with evidence.** The TARA links every threat to the code that counters it,
  the tests that prove it and the experiments that measure it, and the build fails if a link
  breaks.
- **A test specification.** The 500-plus tests describe the behaviour a production
  implementation should match, in any language.

## What it is not

A product, a certified implementation or a road measurement. Results are relative
comparisons in a simulation with modelled physics, sensors, radio and CPU (see
[ARCHITECTURE.md](ARCHITECTURE.md#real-versus-modelled)).

## Five workflows

### 1. Reproduce the headline

```bash
.venv/bin/python tools/experiment.py run attack-matrix --seeds 5
```

All eight attacks against four defence designs, five seeds each.

### 2. Explore one condition

```bash
.venv/bin/python tools/experiment.py scenario real-brake --set grip=0.15
.venv/bin/python tools/experiment.py scenario real-brake --set grip=0.15 --set guard_mode=downgrade
```

`tools/experiment.py list` shows every scenario, option and preset. Add `--json` for
machine-readable output and `--seeds N` to average.

### 3. Tune a threshold

```bash
.venv/bin/python tools/experiment.py params
.venv/bin/python tools/experiment.py scenario real-brake --set grip=0.15 \
    --param GUARD_IMU_DECEL=-1.0 --param EEBL_MIN_DECEL=-1.0 --param NO_SLOWDOWN_DV=1.0 --seeds 3
.venv/bin/python tools/experiment.py scenario can-inject \
    --param GUARD_IMU_DECEL=-1.0 --param EEBL_MIN_DECEL=-1.0 --param NO_SLOWDOWN_DV=1.0 --seeds 3
```

Always check a threshold change against an attack *and* against honest traffic
(`scenario honest`). Thresholds are coupled: the guard-threshold experiment shows that moving
one alone can get honest cars revoked.

### 4. Evaluate a new design

Add it as an option (see [EXTENDING.md](EXTENDING.md)), then compare:

```python
from trustlayer.lab import run_many
from trustlayer.options import Options

before = run_many("honest", seeds=5, options=Options(gnss_refix_every_s=20))
after = run_many("honest", seeds=5, options=Options(gnss_refix_every_s=20, refix_tolerance=True))
print(before["metrics"]["innocent_revoked"], after["metrics"]["innocent_revoked"])
```

Then run the attack matrix with the option on, to make sure the fix doesn't open an attack.

### 5. Threat modelling

Edit `docs/tara.json` (impact ratings, attack-potential factors, controls, tests,
experiments) and run `.venv/bin/python tools/tara.py`. The tool rates every threat with the
same method and writes [TARA.md](TARA.md) and `tara.csv` (for a spreadsheet). Replace the
example risk matrix and attack-potential values with your organisation's, and the whole
register re-rates consistently.

## Metrics the runner reports

| Metric | Meaning |
|---|---|
| `warned_share` | Followers within 250 m behind a real brake that reacted within 1 s |
| `auto_brakes`, `warn_only` | Genuine warnings acted on by automatic braking, or shown to the driver only |
| `brake_to_warning_s` | Median time from the real brake to a follower's reaction |
| `phantom_brakes` | Cars that braked hard for a fake warning |
| `nuisance_warnings` | Fake warnings shown to drivers without braking (downgrade design) |
| `mbd_false_alarms` | Physics checks that fired on an honest car's real message |
| `innocent_revoked`, `innocent_downtime_s` | Honest cars revoked or quarantined, and for how long |
| `liars_removed`, `liar_downtime_s` | Attacking cars revoked, and for how long |
| `max_receiver_load`, `max_backlog` | Peak share of the verification budget used, and the longest queue |
| `honest_frames_lost_share` | Share of honest cars' frames that receivers dropped, for example as stale under overload |
| `verdict`, `summary` | For attack scenarios: blocked or harm, as the dashboard would score it |

## How this maps to an automotive security process

| ISO/SAE 21434 activity | Where TrustLayer helps |
|---|---|
| Threat analysis and risk assessment (clause 15) | `docs/tara.json`, `tools/tara.py`, [TARA.md](TARA.md) |
| Cybersecurity goals and concept (clause 9) | The controls and their options, with measured side effects |
| Verification and validation (clauses 10 and 11) | The test suite, fuzzing, mutation testing, the attack matrix |
| Vulnerability analysis (clause 8) | [RED_TEAM.md](RED_TEAM.md), [SECURITY_REVIEW.md](SECURITY_REVIEW.md), open threats T23 and T25 |

Clause numbers are given for orientation; check them against your copy of the standard.

## From prototype to product

[RND_READINESS.md](RND_READINESS.md) lists what remains: a licence, target-hardware timing,
field data (low-grip braking, GNSS logs, shadow-mode false-alarm rates), the standard ASN.1
encoding, a C or Rust port, and ISO 26262 / SOTIF analysis of the downgrade design.
