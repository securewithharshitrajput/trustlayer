# Test report

Tested on 2026-12-20 and 2026-12-21 on an AMD Ryzen 5 5600H laptop, Python 3.14.10, cryptography 51.0.1.
The research additions of version 0.2 (38 tests in `tests/test_research_options.py`) were added on 2026-12-23.

## Summary

| What | How | Result |
|---|---|---|
| Unit, scenario and abuse tests | `.venv/bin/python -m unittest -v` | **504 pass** (1 slow soak skipped unless `TL_SLOW=1`) in about 2 minutes: the original 466 unchanged, plus 38 for the research options |
| Research options | `tests/test_research_options.py`: every option's effect, the defaults being the demo, the parameter registry, the experiment runner, and `tools/tara.py --check` | Pass; results in `EXPERIMENTS.md` |
| Every attack, live | Each attack under each defence level, real UDP packets, through the dashboard's own API | Table below |
| Same result whatever the seed | `tests/test_determinism.py`: 3 presets × 5 scenarios, plus clock independence | Identical verdicts |
| Fuzzing | `.venv/bin/python tools/fuzz.py`: 30,000 decoder, 30,000 receiver-pipeline, 10,000 authority and 3,000 fleet-upload cases | **0 crashes, 0 junk fleet records or revocations accepted** |
| Live fuzzing | `.venv/bin/python attacker.py fuzz --count 5000` against the running server | Server kept running, 0 simulator errors |
| Mutation testing | `.venv/bin/python tools/mutate.py` on `mbd.py` and `authority.py` (see `MUTATION_TESTING.md`) | **117 / 119 mutants killed (98.3%)**; remaining 2 are equivalent |
| Line coverage | `.venv/bin/python -m trace` across `trustlayer/` (see `COVERAGE.md`) | **90.1%** (1,642 / 1,823 lines; baseline 85.3%) |
| Red team | 17 adversarial attacks against all defences ON (`tests/test_red_team.py`, see `RED_TEAM.md`) | 2 bugs fixed (`MAX_RUN` framing, out-of-order replay); remaining limits in `THREAT_MODEL.md` |
| Packet loss | `tests/test_lossy_channel.py`: 10%–50% drop soak (5 min) and all attacks at 10% loss | 0 phantom brakes and 0 innocent revocations in soak; uncorroborated braking bug fixed |
| Server stress | `tests/test_server_stress.py`: 50 concurrent GETs, 20 abrupt SSE disconnects, slow client, attack/reset race, 200 bad POSTs | **All 5 pass**; 0 hangs or crashes |
| Long runs | A 10-minute test (`test_hardening.py`), plus three manual 30-minute runs (seeds 1–3), TrustLayer on, a real emergency brake every 15 s from a random car: 360 brakes in the 30-minute runs | **0 phantom brakes, 0 revocations, 0 refused honest messages or reports, 0 ms queue delay on the triggering beacon (after the ~100 ms MBD wait), 0 errors.** One run had 2 near misses caused by genuine hard braking in close traffic, not by any defence |
| The dashboard's own security | Tests and `curl` probes: wrong Host, foreign Origin, cross-site `Sec-Fetch-Site`, form posts, bad JSON, NaN, 20,000-byte bodies (over the 16 KB limit), path traversal, request smuggling | All refused cleanly |
| Fresh install | Clean copy, new virtual environment, `./start.sh` | Starts; attacker console, fuzz and tests work |
| Small screens | 1366×768 and 1280×720, all three tabs, guided demo open | Road and counters fit |
| Python versions | The full suite (466 tests) run on Python 3.10, 3.11, 3.12, 3.13 and 3.14 | **All pass** |
| Speed | `.venv/bin/python tools/bench.py` | See `BENCHMARK.md` |

## Bugs testing found, and the fixes

All 39 are fixed. Numbers 1–6 and 13–39 are covered by automated tests (the smuggling test was confirmed to fail without its fix). Numbers 7–12 were checked by hand.

| # | Found by | Problem | Fix |
|---|---|---|---|
| 1 | Design review | The authority revoked any car after 2 reports and never checked them, so **two hacked cars could blacklist an honest car** | Reports carry the accused car's own signed messages; the authority re-runs the checks and revokes provably false reporters |
| 2 | Design review | Evidence with gaps would let a liar cherry-pick two real messages around a change from braking to accelerating | Evidence must be an unbroken run; speed-vs-acceleration is only checked across back-to-back messages |
| 3 | A stray server error during testing | **Request smuggling:** a refused request's body was read as a second request on the same connection, bypassing the Origin and content-type checks | One request per connection. A test sends the attack and checks it fails |
| 4 | Security review | Any web page open in the same browser could send the dashboard commands (CSRF, DNS rebinding) | Host check, JSON only, Origin check, strict Content-Security-Policy, size limits |
| 5 | Fuzzer | Malformed fleet uploads crashed the ingest code (11 crash types, 2 root causes) | Records are shape-checked; junk is rejected, never crashes |
| 6 | Fuzzer | A signed record with an **extra, unsigned field** was accepted, so unsigned data could ride inside a trusted record | Records must have exactly the signed fields |
| 7 | Review | A second copy of the server silently shared the radio port | It now fails with a message naming the busy port |
| 8 | Review | After **Reset road**, the attacker still held a recording signed with the old keys, so replays failed for the wrong reason | Recordings are cleared on reset |
| 9 | Review | One error inside the simulator would have frozen the dashboard mid-demo | Errors are caught, shown on the dashboard and logged; the simulation keeps running |
| 10 | Fresh-install test | The README's test command ran **zero** tests | The tests folder is now a package; the command runs all 33 |
| 11 | Browser test | The framing attack failed right after a road reset (no messages to misuse yet) | The attack waits for messages; the guided demo pauses after each reset |
| 12 | Fresh-install test | The sniffer printed a traceback when its output was piped into `head` | It exits quietly |
| 13 | Packet-loss test | With MBD on, dropping one frame bypassed `speed-vs-accel`, yet the receiver still braked on the uncorroborated hard-brake frame | Gate EEBL braking when MBD is on so a back-to-back frame must pass `speed-vs-accel` first |
| 14 | Red team | Evicting frame 1 from a 60-frame hard-brake run kept its old baseline speed while the authority replayed from frame 2, revoking honest reporters | Re-baseline start time and speed as the 60-frame window slides, and never strike reports with length `>= MAX_RUN` |
| 15 | Red team | Unseen older beacons replayed inside the 500 ms freshness window bypassed duplicate and physics checks and caused phantom braking | Reject beacons with backward timestamps or non-advancing 16-bit sequence numbers as `replay-duplicate` |
| 16 | Security review / Fleet tests | Out-of-order or replayed old fleet records rewound `self.heads[v]`, allowing duplicate ingestion and breaking future uploads | Advance `self.heads[v]` only when `rec["seq"] > seq` |
| 17 | Security review | One vehicle uploading an oversized fleet batch inflated `total` and raised its own contribution cap | Cap each vehicle's weight in `total` at `2 × median` of batch sizes |
| 18 | Security review | `FleetLab.audit()` never checked per-vehicle hash chains, so deleted stored records went unnoticed | Verify per-vehicle `seq` and `prev` hash chains across `store` (accounting for recorded exclusions) |
| 19 | Security review | `Authority._check_evidence()` ran ECDSA verification on arbitrarily large evidence lists before checking the length limit (`<= 61`) | Check `1 <= len(evidence) <= MAX_RUN + 1` before decoding or verifying signatures |
| 20 | Security review | `Authority` allowed re-enrolling revoked cars, ignored mismatched or >32-byte `check` names, and failed to prune smaller timestamps | Block re-enrolment of revoked cars, verify `check` matches within 32 bytes, and prune with `abs(t - r[0])` |
| 21 | Security review | `Authority` had no internal lock across `enrol`, `report`, and `revoke`, risking dropped reports or double revocations | Guard `Authority` methods with `threading.RLock` and make `revoke()` idempotent |
| 22 | Security review | `/events` SSE streams lacked `Origin` / `Sec-Fetch-Site` checks and a concurrency cap, allowing thread exhaustion | Enforce `Origin` / `Sec-Fetch-Site` (HTTP 403) and cap concurrent SSE streams at 32 (HTTP 503) |
| 23 | Security review | Partial HTTP POST bodies blocked a server worker thread indefinitely | Set `timeout = 2` s on `Handler` and return HTTP 408 on timeout |
| 24 | Security review | `/api/health` read `w.blocks` outside `w.lock`, risking a dictionary-mutation race | Read `w.blocks` inside `with w.lock:` |
| 25 | Security review | `Director.run_blocking()` skipped busy/name checks and `_run()` cleared `busy` unlocked; `/api/reset` rebuilt `World` mid-attack | Validate and lock `busy` in `run_blocking()`, and cancel/join any active attack in `Director.reset_world()` |
| 26 | Security review | `Sniffer.latest` grew without bound on distinct digests and `platoon_leader()` was quadratic | Cap `Sniffer.latest` at 128 entries (pruning stale ones) and sort in `O(N log N)` |
| 27 | Security review | `FleetLab._install()` crashed on bad manifests and ignored model/manifest version mismatches; `Model.from_bytes()` accepted empty point lists | Validate manifest fields, enforce `model.version == manifest["version"]`, and require `>= K` finite points |
| 28 | Security review | `attacks.flood(..., seconds=0)` raised `ZeroDivisionError`, and UDP sockets leaked | Guard `seconds > 0` and close UDP sockets with `with` and `Sniffer.stop()` |
| 29 | Security review | `attacker.py` raised `KeyError` on HTTP 403/404 responses lacking `"message"` and leaked `HTTPError` | Close `HTTPError` with `with` and fall back to `"error"` |
| 30 | Extra unit tests | With `sig` off and `mbd` on, false reports could revoke `"unknown reporter"` or frame an enrolled car without verifying its signature | Count false-report strikes only when `sig` is on and the reporter is a real enrolled vehicle |
| 31 | Extra unit tests | Under `flood`, short malformed `T_CERT` frames spent the 3/s new-certificate quota before length checking | Require exact `CERT_FRAME_LEN` (115 bytes) before counting `NEW_CERTS_PER_S` |
| 32 | Extra unit tests | `Authority.enrol()` updated `vehicle_of` before validating `load_public()`, leaving broken state on invalid keys | Validate `load_public(public_key)` before issuing a certificate or updating `vehicle_of` |
| 33 | Extra unit tests | `Authority.report()` crashed with `OverflowError` on evidence frames `>= 65,536` bytes or non-bytes before `_check_evidence()` ran | Validate `bytes`/`bytearray` and `len(f) <= 65535` at the start of `report()` |
| 34 | Extra unit tests | `Sniffer.platoon_leader()` skipped the leading car when two vehicles had tied ring positions | Measure `ahead_distance` to the next vehicle in sorted ring order |
| 35 | Extra unit tests | `do_POST` checked `Host` and `Origin` but not `Sec-Fetch-Site`, allowing cross-site POSTs without an `Origin` header | Enforce `_sfs_ok()` on `do_POST` (HTTP 403) |
| 36 | Extra unit tests | `cached_verify()` keyed `_verify_cache` only by frame bytes, ignoring the public key | Key `_verify_cache` by `(compressed_public_bytes, frame)` |
| 37 | API & extra tests | `/api/fleet/attack` and `/api/defenses` returned HTTP 200 `ok: true` for unknown attack, preset, or layer names | Validate attack, preset, and layer names and return HTTP 400 on invalid input |
| 38 | Extra unit tests | `FleetLab._well_formed()` crashed on `10**400` and skipped several fields, `audit()` crashed on missing fields, and `Model.evaluate()` divided by zero on empty classes | Check range before `isfinite()`, validate all signed fields, guard `audit()` with `.get()`, and return 0 on empty classes |
| 39 | Extra unit tests | Flood protection silently turned off without `sig`, `appendleft` reversed hard-brake order, and MBD-only mode skipped the revocation list | Gate flood checks on `flood` alone, insert hard brakes after existing priority frames, and enforce `crl` in MBD-only mode |

## Every attack, live

| Attack | No security | Signatures only | TrustLayer | Custom |
|---|---|---|---|---|
| Forged hard brake (outsider) | **✕ harm**: 5 car(s) braked for nothing (Car 2, Car 3, Car 4, Car 5, Car 6) | **✓ blocked**: Signature & certificate check (bad-signature) | **✓ blocked**: Signature & certificate check (bad-signature) |  |
| Replay of a recorded brake | **✕ harm**: 3 car(s) braked for nothing (Car 4, Car 5, Car 6) | **✕ harm**: 3 car(s) braked for nothing (Car 4, Car 5, Car 6) | **✓ blocked**: Freshness & replay window (stale) |  |
| GNSS time spoof + replay | **✕ harm**: 3 car(s) braked for nothing (Car 4, Car 5, Car 6) | **✕ harm**: 3 car(s) braked for nothing (Car 4, Car 5, Car 6) | **✓ blocked**: Freshness & replay window (stale); GNSS time sanity (gnss-jump) | **✕ harm**: (sig, fresh) Car 5 silenced (other cars reject its real messages); Car 5 deaf (rejects real messages from others) |
| Junk flood during a real brake | **✕ harm**: 6 car(s) braked for nothing (Car 1, Car 2, Car 3, Car 4, Car 5, Car 6) | **✕ harm**: real warning 1400 ms late (budget 100 ms) | **✓ blocked**: Flood protection (cert-rate); Signature & certificate check (bad-cert) |  |
| OBD dongle fakes a brake (CAN injection) | **✕ harm**: 4 car(s) braked for nothing (Car 3, Car 4, Car 5, Car 6) | **✕ harm**: 4 car(s) braked for nothing (Car 3, Car 4, Car 5, Car 6) | **✓ blocked**: Sender guard (CAN vs IMU) (can-imu-mismatch) | **✕ harm**: (sig, mbd) innocent Car 2 revoked |
| Hacked module: fake brake | **✕ harm**: 3 car(s) braked for nothing (Car 4, Car 5, Car 6) | **✕ harm**: 3 car(s) braked for nothing (Car 4, Car 5, Car 6) | **✓ blocked**: Misbehaviour detection & revocation (speed-vs-accel). Revoked: Car 3 |  |
| Hacked module: ghost car | **✕ harm**: 3 car(s) braked for nothing (Car 3, Car 5, Car 6); 1 near miss(es) | **✕ harm**: 3 car(s) braked for nothing (Car 3, Car 5, Car 6); 1 near miss(es) | **✓ blocked**: Misbehaviour detection & revocation (teleport). Revoked: Car 4 |  |
| Hacked cars frame an honest car (false reports) | **✕ harm**: innocent Car 2 revoked | **✕ harm**: innocent Car 2 revoked | **✓ blocked**: Misbehaviour detection & revocation (report-rejected). Revoked: Car 6, Car 5 |  |

"Custom" columns are the two partial defences the demo script uses: signatures plus misbehaviour
detection (no sender guard), and signatures plus freshness (no GNSS time sanity).

## Not tested

- Real radio, CAN bus or GNSS hardware. Vehicles, sensors and radio range are simulated.
- A real V2X module's CPU. The receiver's verification budget is modelled.
- `tools/fuzz.py` does not fuzz `server.py`, `Model.from_bytes`, `FleetLab._install`, `Receiver.process()`, or `Module.local_time()` (covered instead by unit and server stress tests).
- Browsers other than Chromium-based ones.
- Pseudonym certificate rotation (not implemented).
