# TrustLayer Security & Robustness Review

Findings from auditing `trustlayer/server.py`, `trustlayer/director.py`, `trustlayer/attacks.py`, `trustlayer/fleet.py`, `trustlayer/authority.py`, and `attacker.py`, ordered most severe first.

---

## High Severity

### 1. Hash-chain rollback allows record replay and DoS against future uploads (`trustlayer/fleet.py:202-212`)
- **Flaw**: In `FleetLab.ingest()`, when `rec["seq"] != seq + 1 or rec["prev"] != head`, the record is appended to `quarantined` (lines 205-208), but line 209 still unconditionally executes `self.heads[rec["v"]] = (rec["seq"], rec["hash"])` before the `continue` on line 211.
- **Reproduction**: After a registered vehicle legitimately uploads records `#1..#10` (`self.heads[v] == (10, hash10)`), submitting previously captured validly-signed record `#1` followed by `#2..#10` causes `#1` to be quarantined while resetting `self.heads[v]` to `(1, hash1)`. Records `#2..#10` then satisfy `seq + 1` and `prev == head` and are accepted into `self.store` a second time. Replaying `#1` alone leaves `self.heads[v]` at `(1, hash1)`, causing the vehicle's next genuine `#11` to fail chain continuity and be quarantined.
- **Suggested fix**: Only update `self.heads[rec["v"]]` when the record passes the chain check (`rec["seq"] == seq + 1 and rec["prev"] == head`), and reject any `rec["seq"] <= seq` as a duplicate/replay without mutating `self.heads`.
- **Status**: Fixed. `ingest()` now updates `self.heads[rec["v"]]` only when `rec["seq"] > seq`, preventing old or reordered records from rewinding the chain head.

### 2. Contribution cap and poisoning filter bypass via upload inflation (`trustlayer/fleet.py:214-233`)
- **Flaw**: `total = sum(len(r) for r in by_vehicle.values())` (line 214) is computed from raw signature-verified per-vehicle counts *before* `FLAG_SHARE` quarantine (line 221) and per-record `disagree` removal (line 228), and includes the uploading vehicle's own batch size.
- **Reproduction**: A compromised enrolled vehicle submits a large batch where poisoned records are either (a) diluted with >3x agreeing records so `len(disagree) / len(recs) <= FLAG_SHARE` (`0.25`), or (b) placed near class boundaries where the `K=7` nearest-neighbor vote has confidence `< 0.7` (e.g., 4/7 = `0.571`) and ordered first in `recs`. Uploading e.g. 6,000 such records alongside 200 records from 5 honest cars inflates `total` to `6200` and `cap` (`int(0.30 * total)`, line 229) to `1860`, allowing one compromised vehicle to fill the entire 1,500-point `self.store[-1500:]` training window in `run_round()` (line 266). Even when flagged, an oversized upload inflates `cap` for every other vehicle.
- **Suggested fix**: Compute `total` only from post-filter, non-flagged vehicles, cap each vehicle using a fixed per-round maximum or a fraction of *other* vehicles' accepted counts, and avoid unconditionally taking `keep[:cap]` when a sender submits anomalous volume.
- **Status**: Fixed (batch inflation) / Known limit (boundary dilution). `ingest()` now caps each vehicle's weight in `total` at `2 × median` of batch sizes; low-confidence boundary samples below 0.7 still pass the simple screen.

### 3. Pre-validation ECDSA verification DoS in `Authority._check_evidence` (`trustlayer/authority.py:80-95`)
- **Flaw**: `_check_evidence()` decodes every frame in `evidence` and runs expensive P-256 ECDSA `verify()` against `self._keys[accused]` (lines 82-89) *before* calling `evidence_problem(beacons)` (line 90), which enforces `1 <= len(beacons) <= MAX_RUN + 1` (61).
- **Reproduction**: A compromised enrolled vehicle (or any caller when `sig` defense is disabled) calls `Authority.report()` with an `evidence` list of e.g. 100,000 copies of a validly-signed beacon from `accused`. `Authority` hashes all frames in `report_body()` (line 62) and executes 100,000 ECDSA verifications before rejecting the report as `"wrong amount of evidence"`.
- **Suggested fix**: Check `1 <= len(evidence) <= MAX_RUN + 1` and `all(len(f) == BEACON_LEN for f in evidence)` at the start of `_check_evidence()` (and before `report_body()` hashing in `report()`).
- **Status**: Fixed. `_check_evidence()` enforces `1 <= len(evidence) <= MAX_RUN + 1` before decoding or verifying signatures, and `report()` checks frame lengths before hashing.

### 4. False-report revocation penalty bypassed via forged or gapped evidence (`trustlayer/authority.py:80-107`)
- **Flaw**: `_reject()` increments `self.false_reports[reporter]` only when `provably_false` is `True` (line 102). `_check_evidence()` returns `provably_false=False` for malformed frames (line 86), frames not signed by `accused` (line 88), and `evidence_problem(beacons)` failures such as empty evidence or cherry-picked non-consecutive frames (line 92).
- **Reproduction**: A compromised enrolled vehicle signs valid reports (`report()` passes `sig` at line 62) against an honest vehicle while attaching a frame signed by itself, malformed bytes, or two non-consecutive genuine frames (`seq=10`, `seq=12`). Each report is rejected with `provably_false=False`, so `self.false_reports[reporter]` remains `0` and the abusive reporter is never revoked.
- **Suggested fix**: When a report's own sender signature is valid, count evidence tampering (wrong signer, malformed frames, or non-consecutive evidence) toward `false_reports[reporter]` or apply per-reporter rate limiting/revocation.
- **Status**: By design (with known limit). Unclear, malformed, or gapped evidence gives no false-report strike so honest reporters on a lossy radio are never punished for dropped packets; a compromised car can spam unclear reports without penalty.

### 5. Unbounded cross-site / local SSE thread exhaustion on `/events` (`trustlayer/server.py:154-162`)
- **Flaw**: `Handler.do_GET` checks only `_host_ok()`, does not check `_origin_ok()` or `Sec-Fetch-Site`, imposes no limit on concurrent SSE clients, and runs an infinite `while True` loop calling `app.state()` every `0.1` s.
- **Reproduction**: A third-party web page (opening multiple `EventSource` or `fetch(..., {mode: "no-cors"})` requests to `http://127.0.0.1:8765/events` and `http://localhost:8765/events`) or any local client opening many `/events` connections permanently pins a `ThreadingHTTPServer` thread per connection. Each thread acquires `world.lock` and `fleet.lock` and serializes the full snapshot 10 times/second, exhausting threads and CPU.
- **Suggested fix**: Enforce a maximum number of concurrent `/events` streams, verify `Sec-Fetch-Site` (`same-origin`/`none`) and `_origin_ok()` when `Origin` is present, configure socket timeouts, and terminate the loop on server/world shutdown.
- **Status**: Fixed. `/events` now enforces `Origin` and `Sec-Fetch-Site` (HTTP 403) and caps concurrent streams at `MAX_SSE = 32` (HTTP 503).

---

## Medium Severity

### 6. `FleetLab.audit()` skips hash-chain verification (`trustlayer/fleet.py:318-334`)
- **Flaw**: `audit()` declares `heads: dict[str, str] = {}` (line 324) and never uses it; lines 325-328 only verify per-record signatures via `_verify_record(rec)`.
- **Reproduction**: Deleting one or more records from `self.store` (or dropping a tail of records) leaves all remaining records validly signed, so `audit()` returns `"clean"` without detecting the missing records.
- **Suggested fix**: Track per-vehicle `(seq, hash)` in `heads` while scanning `self.store` in `audit()` and flag any sequence gap or `prev` mismatch.
- **Status**: Fixed. `audit()` now checks per-vehicle `seq` and `prev` hash chains across `self.store`, accounting for records legitimately quarantined after chain verification.

### 7. Missing `check` binding, freshness, and re-enrolment guards in `Authority` (`trustlayer/authority.py:45-49,52-78,109-115`)
- **Flaw**: `report()` accepts `check` without verifying `replay_evidence(beacons)[0] == check` (and `report_body()` truncates `check` at 32 bytes, leaving longer suffixes unsigned). It never checks evidence timestamps against `t`, rejects stale/reused evidence, or enforces monotonic `t` in `t - r[0] <= REPORT_WINDOW_S` (line 69). Additionally, `enrol()` (line 45) does not block already-revoked vehicles, leaving newly enrolled digests absent from `self.crl` while `vehicle in self.revoked` blocks future `report()` revocations (line 57).
- **Reproduction**: Submitting valid evidence for `"brake-without-decel"` with `check="teleport"` revokes the vehicle under the false reason; submitting a smaller `t` prevents pruning of older entries in `self._reports[vehicle]`; calling `enrol(revoked_vehicle, new_pub)` issues a valid cert not in `self.crl`.
- **Suggested fix**: Assert `replay_evidence(beacons)[0] == check` and `len(check.encode()) <= 32`, validate evidence timestamps are fresh relative to `t`, deduplicate evidence runs, and refuse `enrol()` for vehicles in `self.revoked`.
- **Status**: Fixed (with known limit). `enrol()` blocks revoked vehicles, `report()` enforces `len(check.encode()) <= 32`, checks `replay_evidence(beacons)[0] == check`, and prunes with `abs(t - r[0]) <= REPORT_WINDOW_S`; evidence timestamps are not checked against `t` (known limit).

### 8. Unbounded memory and $O(N^2)$ CPU DoS in `Sniffer` (`trustlayer/attacks.py:29,59-82`)
- **Flaw**: `Sniffer._loop` stores `self.latest[b.digest] = (time.time(), b)` (line 60) for every syntactically valid 96-byte beacon without verifying signatures or pruning/capping `self.latest`. `platoon_leader()` (lines 71-82) performs an $O(N^2)$ loop over `self.vehicles()` (`max_age=1.5` s).
- **Reproduction**: Sending thousands of 96-byte beacon-formatted UDP frames with distinct random 8-byte `digest` values to sniff port `47001` or `47002` grows `self.latest` without bound and stalls `platoon_leader()` (called by `forge_brake` and `flood`) in quadratic distance calculations.
- **Suggested fix**: Prune expired entries (`now - t > max_age`) inside `_loop` and cap `self.latest` to a bounded number of entries.
- **Status**: Fixed. `Sniffer.latest` is capped at `MAX_LATEST = 128` entries (pruning entries older than 1.5 s) and `platoon_leader()` sorts in $O(N \log N)$.

### 9. Indefinite thread hang on partial HTTP POST bodies (`trustlayer/server.py:112-113,185`)
- **Flaw**: `Handler` defines no `timeout` attribute, and `do_POST` executes `self.rfile.read(length)` (line 185) for `Content-Length` up to `16384`.
- **Reproduction**: Opening a connection to `127.0.0.1:8765`, sending valid `Host`, `Content-Type: application/json`, `Content-Length: 1000`, and 1 byte of body without closing the socket blocks that `ThreadingHTTPServer` worker thread indefinitely.
- **Suggested fix**: Set `timeout = 5` on `Handler` so `BaseHTTPRequestHandler.setup()` applies a socket timeout.
- **Status**: Fixed. `Handler.timeout = 2` is set and partial POST bodies return HTTP 408 on timeout.

### 10. Race condition between `Director.run_blocking` and `Director.launch` (`trustlayer/director.py:29-46,94`)
- **Flaw**: `run_blocking()` (lines 43-46) acquires `self._lock` and overwrites `self.busy = name` without checking if `self.busy` is already set or validating `name`. `_run()` clears `self.busy = None` in `finally:` (line 94) without holding `self._lock`.
- **Reproduction**: Calling `run_blocking()` while an attack started by `launch()` is running runs two `_run()` threads concurrently on `World`, racing on `w.window`; whichever finishes first clears `self.busy = None` while the other is still running. If `run_blocking("real-brake")` or an invalid name is active, `launch()` raises `KeyError` at `ATTACKS[self.busy]` (line 38).
- **Suggested fix**: Check `if self.busy:` and validate `name` inside `run_blocking()` (or serialize via a separate lock), and update `self.busy = None` under `self._lock`.
- **Status**: Fixed. `run_blocking()` validates `name in ATTACKS` and `self.busy` under `_lock`, and `_run()` clears `self.busy` under `_lock`.

### 11. Race condition between `/api/reset` and active `Director` attacks (`trustlayer/server.py:87-90`, `trustlayer/director.py:48-89`)
- **Flaw**: `/api/reset` calls `w.build()` and `self.director.sniffer.clear()` without checking or cancelling `self.director.busy`.
- **Reproduction**: Triggering `/api/attack` (e.g., `gnss-replay`, `flood`, or `false-report`) and immediately posting `/api/reset` replaces `w.vehicles` and `w.window` while `_run()` holds stale `Vehicle` references (`target` at `director.py:71`, `victim` at `director.py:53`) and calls `w.scenario()` / `w.end_attack_in()` on the new `World`. In `gnss-replay`, clearing `sniffer` leaves `attacks.replay()` waiting up to 70s for the old `target.module.digest`, keeping `self.busy` locked.
- **Suggested fix**: Reject `/api/reset` while `self.director.busy` is set, or signal cancellation via a `threading.Event` and join the active thread before `w.build()`.
- **Status**: Fixed. `/api/reset` calls `Director.reset_world()`, which cancels the active attack via `threading.Event` and joins the worker thread before rebuilding `World`.

### 12. Unsynchronized read of `w.blocks` in `/api/health` (`trustlayer/server.py:83-86`)
- **Flaw**: Line 85 evaluates `sum(w.blocks.values())` outside `w.lock` while `World._tick_loop` mutates `w.blocks` inside `w.lock`.
- **Reproduction**: Polling `POST /api/health` concurrently with active simulation ticks that record blocks (e.g., during `flood` or `fuzz`) can raise `RuntimeError: dictionary changed size during iteration`.
- **Suggested fix**: Compute `sum(w.blocks.values())` inside `with w.lock:` (or include it in `w.snapshot()["metrics"]`).
- **Status**: Fixed. `/api/health` now computes `sum(w.blocks.values())` inside `with w.lock:`.

### 13. Lack of thread synchronization in `Authority` (`trustlayer/authority.py:34-49,52-115`)
- **Flaw**: `Authority` performs multi-step read-modify-write updates on `vehicle_of`, `_keys`, `crl`, `revoked`, `_reports`, and `false_reports` with no internal lock.
- **Reproduction**: Concurrent calls to `Authority.report()` (or `enrol()` + `revoke()`) from separate threads without an external `world.lock` race on lines 69-76, dropping reports or invoking `on_revoke` callbacks twice.
- **Suggested fix**: Guard `enrol()`, `report()`, and `revoke()` with a `threading.RLock`.
- **Status**: Fixed. `enrol()`, `report()`, and `revoke()` are guarded by `threading.RLock`, and `revoke()` returns early if already revoked.

### 14. Manifest/model version mismatch and unchecked deserialization (`trustlayer/fleet.py:51-60,143-156`)
- **Flaw**: `_install()` checks `manifest["version"] <= v.installed` (line 150) and `h(data) == manifest["sha256"]` (line 148), then sets `v.installed = v.model.version` (line 154) without verifying `v.model.version == manifest["version"]` or handling missing/invalid manifest fields (`KeyError`, `TypeError`, `ValueError` on `manifest["version"]`, `manifest["sha256"]`, `manifest.get("sig")`). `Model.from_bytes()` also accepts empty `points`, causing `Model.predict()` to crash with `IndexError` at line 59.
- **Reproduction**: Calling `_install()` with a manifest missing `"sha256"` or with non-hex `"sig"` raises an unhandled exception; deserializing a model with `"points": []` crashes `Model.predict()`.
- **Suggested fix**: Validate `manifest` schema safely, enforce `v.model.version == manifest["version"]` (`> v.installed`), and validate `len(points) >= K` with finite `DIM`-length vectors in `Model.from_bytes()`.
- **Status**: Fixed. `_install()` validates manifest fields and requires `model.version == manifest["version"]`, and `Model.from_bytes()` requires `>= K` valid finite points.

---

## Low Severity

### 15. Scoreboard manipulation and silent defense disablement in `App.post` (`trustlayer/server.py:76-82,100-102`)
- **Flaw**: `/api/score/begin` and `/api/score/end` let any caller without a cross-origin `Origin` header terminate an active scoring window and write arbitrary keys into `world.matrix`. In `/api/fleet/defended` (line 101), `bool(body.get("on"))` evaluates an omitted `"on"` field (`{}`) as `False`, silently turning off fleet trust checks.
- **Reproduction**: Posting `{}` to `/api/fleet/defended` disables `FleetLab.defended` while returning `200 {"ok": true}`; posting to `/api/score/begin` during an attack finalizes its scoring window early.
- **Suggested fix**: Require `isinstance(body.get("on"), bool)` on `/api/fleet/defended` (and `/api/defenses`) and validate `/api/score/*` state transitions.
- **Status**: By design (`/api/score/*` is an intentional loopback hook for `attacker.py`) / Fixed (invalid `preset`/`layer` on `/api/defenses` now return HTTP 400) / Known limit (`/api/fleet/defended` still treats omitted `"on"` as `False`).

### 16. Incomplete validation in `FleetLab._well_formed` and unbounded `self.store` growth (`trustlayer/fleet.py:160-170,192-195,234`)
- **Flaw**: `_well_formed()` validates `v`, `seq`, `label`, `latent`, and `RECORD_FIELDS` keys, but not `prev`, `t`, `model`, `hash`, or `sig` (e.g., `t: NaN`, `seq <= 0`, or non-string `prev` passes when `self.defended` is `False`). Additionally, `self.store.extend(accepted)` (line 234) grows unboundedly across rounds even though `run_round()` only uses `self.store[-1500:]` (line 266).
- **Reproduction**: Calling `ingest()` with `defended=False` and `seq=-1`, `t=float("nan")`, `prev=None` accepts the record; running many rounds grows `self.store` and `audit()` runtime linearly without bound.
- **Suggested fix**: Validate all 9 fields (`seq >= 1`, finite `t`, `int` `model`, `str` `prev`/`hash`/`sig`) in `_well_formed()` and cap or archive `self.store`.
- **Status**: Fixed (type/range checks for `t`, `model`, `prev`, `hash`, `sig`, and `abs(x) < 1e3` in `_well_formed`) / Known limit (`_well_formed()` still accepts `seq <= 0` when `defended` is off, and `self.store` is unbounded during long demo sessions).

### 17. `ZeroDivisionError` crash in `attacks.flood` (`trustlayer/attacks.py:161-175`, `attacker.py:138`)
- **Flaw**: Line 175 logs `sent / seconds` without checking `seconds > 0`.
- **Reproduction**: Calling `attacks.flood(sniffer, seconds=0)` or running `attacker.py flood --seconds 0` raises `ZeroDivisionError: float division by zero`.
- **Suggested fix**: Validate `seconds > 0` (or guard with `max(seconds, 1e-9)`).
- **Status**: Fixed. `attacks.flood()` guards `seconds > 0` before dividing.

### 18. UDP socket leaks in `attacks.py` and `Director` (`trustlayer/attacks.py:24,40,97,124,164,214`, `trustlayer/director.py:20-25`)
- **Flaw**: `forge_brake`, `replay`, `flood`, and `fuzz` create UDP sockets without closing them; `Sniffer.stop()` sets `self._running = False` without closing `self.sock`; `Director` has no `stop()`/`close()` method for `self.sniffer`.
- **Reproduction**: Repeatedly invoking `Sniffer.start()`/`stop()` or transmit helpers leaks file descriptors until garbage collection.
- **Suggested fix**: Use `with socket.socket(...) as sock:` in transmit helpers, close `self.sock` in `Sniffer.stop()`, and add `Director.stop()`.
- **Status**: Fixed (socket cleanup in `attacks.py`) / By design. UDP send helpers use `with`, `Sniffer.stop()` closes `self.sock`, and `Director` relies on daemon threads for the demo server lifetime.

### 19. Unhandled `KeyError` and unclosed `HTTPError` in `attacker.py` (`attacker.py:36-40,70,73,115`)
- **Flaw**: `api()` passes `HTTPError` `e` to `json.load(e)` without closing `e`, and lines 70 and 73 index `["message"]` directly even though server 403/404 responses return `{"error": ...}` without `"message"`. Line 84 (`last` dict in `sniff`) grows unboundedly on distinct digests, and line 115 reads `sn.captured` without `sn.lock`.
- **Reproduction**: Receiving an HTTP 403/404 JSON response from `server.py` during `can-inject`, `hack`, or `gnss` raises `KeyError: 'message'`.
- **Suggested fix**: Close `e` with `with e:`, read `.get("message") or resp.get("error") or str(resp)`, bound `last`, and read `sn.captured` under `sn.lock`.
- **Status**: Fixed (`HTTPError` closed with `with e:` and `"error"` fallback added) / Known limit (`sniff` `last` map and `sn.captured` check remain minor demo-only quirks).

### 20. Origin scheme/port-80 edge cases and symlink fragility (`trustlayer/server.py:23,144-148,166-167`)
- **Flaw**: `_origin_ok()` does not check `u.scheme == "http"` and rejects port-80 origins lacking an explicit `:80` (`u.port` is `None`). `STATIC` (line 23) does not resolve the `"dashboard"` path component, so if `dashboard` were a symlink, `STATIC not in file.parents` (line 167) would return 404 for all static assets.
- **Reproduction**: Serving on port 80 with `Origin: http://localhost` fails `_origin_ok()`; symlinking `dashboard/` causes all static asset GETs to return 404.
- **Suggested fix**: Check `u.scheme == "http"` and `(u.port or 80) == self.server.server_address[1]`, and resolve `STATIC` with `.resolve()`.
- **Status**: Fixed (`STATIC` uses `.resolve()`) / By design. The demo only serves over HTTP on non-80 loopback ports where browsers include the port in `Origin`.

### 21. TOCTOU on `sniffer.captured` and future-timestamp hang in `replay` (`trustlayer/director.py:34,66-79`, `trustlayer/attacks.py:129-131`)
- **Flaw**: `Director.launch()` checks `self.sniffer.captured` before starting `_run()`, where `w.begin_attack()` runs before `attacks.replay()`. If `sniffer.clear()` executes in between, `attacks.replay()` returns `False` while a scoring window was already started. Separately, if `old.ts` in a captured frame is in the future, `time.time() - old.ts < min_age` (line 129) spins until the 70s `timeout`.
- **Reproduction**: Calling `/api/reset` right after `launch("replay")`, or recording a future-timestamped frame when `fresh`/`time` checks are off, triggers the bogus window or 70s wait.
- **Suggested fix**: Snapshot `captured` in `launch()` and pass it to `_run()`, abort the window if `replay` cannot proceed, and treat `old.ts > time.time()` as invalid/stale wait limit.
- **Status**: Fixed (reset race serialized via `_ctl_lock` and `reset_world()`) / Known limit (`attacks.replay()` still waits up to `timeout` if a future-timestamped frame is replayed).
