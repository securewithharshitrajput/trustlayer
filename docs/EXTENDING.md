# Extending TrustLayer

Recipes for the changes a research team makes most often. Each one ends with how to
check it. Run the whole suite before and after: `.venv/bin/python -m unittest`.

## Add a physics check

1. Add the threshold as a named constant at the top of `trustlayer/mbd.py`, and register it in
   `trustlayer/params.py` with its unit and meaning, so experiments can sweep it.
2. Add the check to `plausibility()` and return `("your-check", "detail for the event log")`.
   The same function runs in every receiver and at the authority, so an honest report always
   reproduces.
3. If the check needs history, add a field to `Track` and fill it in `track_after()`. Make sure
   the evidence a receiver attaches (`evidence_for()`) contains everything the authority needs
   to reproduce the result, or the authority will refuse honest reports.
4. Check: a unit test calling `plausibility()` directly, a scenario test showing the attack it
   catches, and the honest-traffic run:
   `.venv/bin/python tools/experiment.py scenario honest --seeds 3` must still show
   `mbd_false_alarms 0`.

## Add an attack scenario

1. For the dashboard: add it to `ATTACKS` in `sim.py` and drive it from `director.py`
   (radio attacks use `attacks.py`; physical ones change the simulated hardware in
   `World.scenario`).
2. For experiments: add a function in `trustlayer/lab.py`, register it in `SCENARIOS`, and call
   it from `run()`. Use `World.inject()` for radio frames and `r.advance(seconds, inject)` to
   send them tick by tick. Wrap the attack in `begin_attack()` / `end_attack_in()` so the
   scoring window produces a verdict.
3. If the attacker controls a car, add it to `r.liars` so revocations are scored correctly.
4. Check: `.venv/bin/python tools/experiment.py scenario your-attack --preset baseline` and
   `--preset trustlayer`, then add the attack to a threat in `docs/tara.json`.

## Add a real-world condition or an alternative design

1. Add a field to `Options` in `trustlayer/options.py` with a default that reproduces today's
   behaviour, and validate it in `__post_init__`.
2. Read it where it matters (`self.options` exists on `Module`, `Receiver` and `Authority`, and
   on `World`). Keep the default code path identical: the original tests are the proof.
3. If a sender and its receivers must agree on something new, use a spare bit in the beacon's
   flags byte (`message.py`); bits `0x10` and up are free.
4. Check: the full suite passes unchanged, a new test shows the option's effect, and the
   attack matrix with the option on still blocks everything:
   `.venv/bin/python tools/experiment.py run attack-matrix --seeds 3`.

## Add an experiment

1. Write a function in `trustlayer/experiments.py` that takes `seeds` and returns
   `{"columns": [...], "rows": [...]}`, built only from `lab.run_many()` results.
2. Register it in `EXPERIMENTS` with a one-sentence question, and add a reading to `READINGS`
   once you've seen the results.
3. Regenerate the report: `.venv/bin/python tools/experiment.py run all --seeds 3 --write`.

## Add or change a threat in the TARA

1. Edit `docs/tara.json`. Give impact ratings and the five attack-potential factors (or
   `null` for a problem that needs no attacker); `tools/tara.py` works out feasibility and risk.
2. Point `controls[].where` at `path:text-in-that-file`, and list the test IDs
   (`test_module.TestClass.test_name`) and experiment IDs that cover it.
3. Regenerate and check: `.venv/bin/python tools/tara.py` then `tools/tara.py --check`. The
   check is part of the test suite, so a renamed test or a deleted control breaks the build
   instead of leaving the TARA silently wrong.

## Change a threshold for good

Change the constant in its module, then run the suite, `tools/experiment.py run all`, and
`tools/tara.py --check`. Several thresholds are coupled across sender and receiver (see the
guard-threshold experiment in `docs/EXPERIMENTS.md`), so sweep them together first.
