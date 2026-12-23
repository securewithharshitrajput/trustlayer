# Line coverage

Command (standard library `trace` only):

```bash
.venv/bin/python -m trace --count --missing --summary --coverdir=/tmp/tl-cover -m unittest
```

Note: `python -m trace` in this environment requires `--module unittest` rather than
`-m unittest` (`trace` treated `unittest` as a script path otherwise). `trace` also
counts multiline function-signature continuation lines and `if TYPE_CHECKING:`
imports as executable; those show up below as line-23/26/31/34/53/62-64 artifacts.

## Baseline (existing 91 tests, before `tests/test_rare_paths.py`)

Total: **1555 / 1823 executable lines covered = 85.3%**.

| File | Covered / Total | Coverage |
|---|---:|---:|
| `trustlayer/attacks.py` | 81 / 178 | 45.5% |
| `trustlayer/authority.py` | 84 / 89 | 94.4% |
| `trustlayer/crypto.py` | 78 / 78 | 100.0% |
| `trustlayer/director.py` | 37 / 77 | 48.1% |
| `trustlayer/fleet.py` | 296 / 299 | 99.0% |
| `trustlayer/mbd.py` | 64 / 67 | 95.5% |
| `trustlayer/message.py` | 99 / 100 | 99.0% |
| `trustlayer/module.py` | 84 / 86 | 97.7% |
| `trustlayer/receiver.py` | 179 / 195 | 91.8% |
| `trustlayer/server.py` | 159 / 186 | 85.5% |
| `trustlayer/sim.py` | 394 / 468 | 84.2% |

### `trustlayer/attacks.py`: 45.5%

Uncovered lines `54-64, 67-69, 73-82, 86, 93-98, 100-111, 117-146, 164-176, 213-223`.

- `54-64`: `Sniffer._loop` receive/decode path: stores latest beacon, records a real-looking hard-brake frame in `captured`, calls optional `on_frame`.
- `67-69`: `Sniffer.vehicles` returns beacons younger than `max_age`.
- `73-82`: `Sniffer.platoon_leader` picks the vehicle with the largest empty gap ahead.
- `86`: `_send` UDP helper to the air port.
- `93-98`: `forge_brake` no-vehicles early return, socket/key setup.
- `100-111`: `forge_brake` sends a self-signed fake certificate and six signed forged hard-brake beacons.
- `117-146`: `replay` no-recording early return, waits for minimum age and a following car, optional `before_send` callback, retransmits four times or times out.
- `164-176`: `flood` loop sending `junk_frame` bursts at a configured rate and duration.
- `213-223`: `fuzz` loop sending generated malformed frames at a configured rate.

### `trustlayer/authority.py`: 94.4%

Uncovered lines `31, 53, 61, 85-86`.

- `31, 53`: multiline `__init__` / `report` signature continuation lines (trace artifact).
- `61`: rejects a report whose reporter digest is not an enrolled vehicle.
- `85-86`: rejects evidence containing a frame that is not a valid beacon (`ValueError` path).

### `trustlayer/crypto.py`: 100.0%

No uncovered lines.

### `trustlayer/director.py`: 48.1%

Uncovered lines `27, 44-46, 53-57, 60-64, 65-69, 70-72, 74-75, 77-79, 80-89, 90-92`.

- `27`: `_log` forwards attacker log text to the world event stream.
- `44-46`: `run_blocking` sets `busy`, then runs the attack synchronously.
- `53-57`: `false-report` branch waits up to 3 s for the victim to have three recent messages.
- `60-64`: `forge` branch starts attack window, sends forged brake, sleeps 3.2 s, ends window.
- `65-69`: `replay` branch starts window, waits for traffic, sleeps 3.2 s.
- `70-72, 74-75, 77-79`: `gnss-replay` branch selects target, defines spoof callback, replays with callback, sleeps 3.2 s.
- `80-89`: `flood` branch starts flood thread, triggers real brake, joins, sleeps 1.7 s.
- `90-92`: exception isolation when an attack script fails: prints traceback and reports a harm event.

### `trustlayer/fleet.py`: 99.0%

Uncovered lines `165, 308, 347`.

- `165`: `_well_formed` returns `False` when `v` is not a string or `seq` is not an int (or is a bool).
- `308`: `attack` returns `unknown fleet attack <name>` for an unknown name.
- `347`: `snapshot` lazily evaluates a vehicle model hash not yet present in `_metrics`.

### `trustlayer/mbd.py`: 95.5%

Uncovered lines `47, 64, 88`.

- `47`: `plausibility` rejects impossible speed/acceleration limits.
- `64`: `plausibility` detects a hard-brake warning after ≥1 s without the required speed drop (`no-slowdown`).
- `88`: `evidence_problem` rejects an empty or too-long evidence run (`wrong amount of evidence`).

### `trustlayer/message.py`: 99.0%

Uncovered line `167`.

- `167`: `frame_type` returns the first byte, or `-1` for empty data.

### `trustlayer/module.py`: 97.7%

Uncovered lines `23, 34`.

- `23`: `TYPE_CHECKING` import of `Authority` (not executed at runtime).
- `34`: multiline `Module.__init__` signature continuation line (trace artifact).

### `trustlayer/receiver.py`: 91.8%

Uncovered lines `26, 62-64, 97-98, 131-132, 158-159, 170-171, 174-175, 230-231`.

- `26`: `TYPE_CHECKING` import of `Authority` (not executed at runtime).
- `62-64`: multiline `Receiver.__init__` signature continuation lines (trace artifact).
- `97-98`: flood per-sender token bucket rejects with `flood:rate-limit`.
- `131-132`: `process` prunes old tracks and expired distrust entries when either map exceeds 64 entries.
- `158-159`: rejects a beacon whose known certificate is expired at `local_now`.
- `170-171`: rejects a beacon with generation time too far in the future (`future`).
- `174-175`: rejects a duplicate fresh `(digest, seq, ts_ms)` frame (`replay-duplicate`).
- `230-231`: `_handle_cert` learns a new CA-valid, in-date certificate and returns certificate cost.

### `trustlayer/server.py`: 85.5%

Uncovered lines `150-151, 183-184, 197-198, 205-213, 215-225, 227`.

- `150-151`: `_origin_ok` catches invalid `Origin` URL (`urlsplit` `ValueError`) and returns `False`.
- `183-184`: POST handler treats non-integer `Content-Length` as invalid (`length = -1`).
- `197-198`: POST handler catches unexpected `Exception` and returns `ok: false` with error text.
- `205-213, 215-225, 227`: `serve()` startup/bind error reporting, daemon/thread startup, startup prints, `serve_forever`, `KeyboardInterrupt`, and `world.stop()` in finally.

### `trustlayer/sim.py`: 84.2%

Uncovered lines `76, 123-126, 156-159, 162, 165-183, 185, 188-193, 215-228, 285-288, 313-314, 329-335, 343, 375, 397, 406-408, 412, 414, 416, 469, 475`.

- `76`: `layer_of` maps `time:` reasons to the `time` layer.
- `123-126`: `World.__init__` opens/binds UDP air socket when `udp=True`.
- `156-159`: `start` launches simulator tick and UDP receiver threads.
- `162`: `stop` clears running flag.
- `165-183, 185`: `_tick_loop` runs steps, tracks tick timing/errors, sleeps to the next tick or resets when behind.
- `188-193`: `_udp_loop` receives UDP frames into `_incoming`.
- `215-228`: `on_block` counts genuine rejected frames and `missed` hard-brake warnings when an honest frame is rejected.
- `285-288`: near-miss detection increments counters/window and emits harm event.
- `313-314`: drops excess `_incoming` frames when external channel capacity per tick is exceeded (`air_dropped`).
- `329-335`: UDP sniffer copies `sendto` vehicle frames to sniffer ports.
- `343`: resets `gnss_offset` after `spoof_until` expires.
- `375`: `begin_attack` finishes an existing open scoring window first.
- `397`: `_finish_window` reports lost real brake warnings when `missed > 0`.
- `406-408`: accumulates per-origin/per-receiver rejection pairs above threshold.
- `412`: reports origins silenced because other cars reject their real messages.
- `414`: reports deaf receivers that reject real messages from others.
- `416`: reports near-miss count in attack verdict summary.
- `469`: `scenario` raises `ValueError` for an unknown scenario name.
- `475`: `_false_reports` raises `ValueError` when victim has fewer than three recent frames.

## After `tests/test_rare_paths.py` (115 tests)

Total: **1642 / 1823 executable lines covered = 90.1%**.

| File | Covered / Total | Coverage | Remaining uncovered lines | Status |
|---|---:|---:|---|---|
| `trustlayer/attacks.py` | 102 / 178 | 57.3% | 57-58, 75, 86, 93-98, 100-111, 117-146, 164-176, 213-223 | By design (live UDP send loops on demo ports; later exercised on port 0 by `test_director.py` and `test_server_edges.py`) |
| `trustlayer/authority.py` | 87 / 89 | 97.8% | 31, 53 (signature artifacts) | By design (`trace` multiline-signature artifact) |
| `trustlayer/crypto.py` | 78 / 78 | 100.0% | none | Fixed (100% covered) |
| `trustlayer/director.py` | 49 / 77 | 63.6% | 60-72, 74-75, 77-89 (live radio/sleep branches) | By design (live radio/sleep branches; later exercised via mocked clock in `test_director.py`) |
| `trustlayer/fleet.py` | 299 / 299 | 100.0% | none | Fixed (100% covered) |
| `trustlayer/mbd.py` | 67 / 67 | 100.0% | none | Fixed (100% covered) |
| `trustlayer/message.py` | 100 / 100 | 100.0% | none | Fixed (100% covered) |
| `trustlayer/module.py` | 84 / 86 | 97.7% | 23, 34 (artifacts) | By design (`TYPE_CHECKING` and `trace` signature artifact) |
| `trustlayer/receiver.py` | 191 / 195 | 97.9% | 26, 62-64 (artifacts) | By design (`TYPE_CHECKING` and `trace` signature artifacts) |
| `trustlayer/server.py` | 165 / 186 | 88.7% | 205-213, 215-225, 227 (`serve()` startup) | By design (`serve()` binds port 8765 / 47002 and loops `serve_forever`) |
| `trustlayer/sim.py` | 420 / 468 | 89.7% | 123-126, 156-159, 162, 165-183, 185, 188-193, 223-224, 329-335, 407-408, 412, 414 | By design (live UDP/tick-loop threads, unreachable `ValueError` guard at 223-224) / Known limit (407-408, 412, 414 later covered by the edge-case suites (`test_*_edges.py`) and `test_thresholds.py`) |

The remaining gaps are mostly live UDP/network send loops and sleep/serve branches that
would bind or transmit on the demo ports, plus `TYPE_CHECKING` and multiline-signature
trace artifacts. `sim.py:223-224` is the unreachable `ValueError` guard inside `on_block`
after the length/type check above it already passed.
