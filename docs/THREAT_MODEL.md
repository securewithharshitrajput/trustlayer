# Threat analysis (TARA) for a V2X module and fleet-learning pipeline

> **Newer version:** [TARA.md](TARA.md) is generated from the machine-readable `tara.json`. It rates
> every threat with the attack-potential method, adds five threats found by the experiments
> (T21 to T25), and is checked against the code and tests on every build. This file is kept for its
> regulatory mapping and the detailed list of known limits below.

Written in the style of an ISO/SAE 21434 threat analysis and risk assessment, from public
information only. The ratings are **indicative, for discussion**. A real TARA needs the
item definition, architecture and data flows from the engineering team.

**Impact:** S = safety, F = financial, O = operational, P = privacy. Severe / Major / Moderate.
**Feasibility:** High = cheap kit and public knowledge; Medium = specialist skill or access; Low = insider or lab.

## V2V link and module

| ID | Asset | Threat scenario | Attack path | Impact | Feasibility | Risk | Control | In demo |
|---|---|---|---|---|---|---|---|---|
| T1 | Hard-brake warning (EEBL) authenticity | Outsider broadcasts a fake hard brake: phantom braking | Software radio near the road | S Severe | High | **High** | Signature + certificate check | Forged hard brake |
| T2 | Warning freshness | Recorded genuine warning replayed later | Record and re-transmit | S Severe | High | **High** | Generation-time window + duplicate detection | Replay |
| T3 | Module time (from GNSS) | GNSS spoofing shifts the clock: a replay looks fresh, and the victim's own messages look stale | GNSS spoofer plus replay | S Major, O Major | Medium | **High** | GNSS time sanity against a holdover clock; prefer network time as a second source | GNSS spoof + replay |
| T4 | Receiver availability | Junk flood exhausts signature verification and delays real warnings past 100 ms | Radio flood of fake certificates | S Major | High | **High** | Cheap checks before crypto, per-sender rate limits, safety frames first. RF jamming remains: detect it and degrade safely | Flood |
| T5 | CAN input integrity | OBD-II dongle injects brake-pressure frames; the module **validly signs** a fake warning | Aftermarket dongle, compromised ECU | S Severe | High | **High** | Sender guard: confirm with the module's own IMU before signing | OBD dongle |
| T6 | Message truth | Compromised module lies with a valid key (fake brake, ghost car) | Firmware compromise | S Severe | Medium | **High** | Misbehaviour detection, reports, revocation list | Hacked module ×2 |
| T7 | Signing key | Key or firmware extraction through the USB engineering port | Physical access to a parked or pilot vehicle | S Severe, F Major | Medium | **High** | Keys stay in the secure element, port disabled or authenticated in production, signed firmware, secure debug | Discussed |
| T8 | Module firmware | Malformed radio frame triggers a parser bug and remote code execution | Over the air, from strangers | S Severe | Medium | **High** | Fuzz the parser, verify the signature before deep parsing (the demo unpacks fixed-size Python structs first), memory-safe parsing, sandboxing | Fuzzed: `attacker.py fuzz`, `tools/fuzz.py` |
| T9 | Vehicle CAN bus | Compromised firmware turns off "listen-only" and writes frames: a radio-to-brakes path | T7 or T8, then CAN TX | S Severe | Low–Medium | **High** | Hardware-enforced silent mode (TX not wired, or silent pin strapped) and a CAN TX gate | Discussed |
| T10 | Driver privacy | Fixed certificate ID lets anyone with a radio track a vehicle | Passive listening | P Major | High | **Medium** | Pseudonym certificates that rotate, unlinkable to the VIN (SCMS/ETSI model) | Discussed |
| T20 | Misbehaviour reporting | Hacked vehicles file false reports so the authority revokes an **honest** vehicle (framing). The defence becomes the weapon | Two compromised modules with valid keys | O Major, S Moderate | Medium | **High** | Evidence-based reports: signed by the reporter, carrying the accused vehicle's own signed messages as an unbroken run. The authority re-runs the same checks; a reporter whose evidence shows no lie gets a strike, and after 2 provably false reports is itself revoked | False reports (framing) |
| T11 | Cloud hazard relay (V2C) | One fake hazard relayed to a whole route | Compromised vehicle or forged upload | O Major, S Moderate | Medium | **Medium** | Relay only on corroboration from several independent, unrevoked vehicles | Discussed |

## Fleet learning and model deployment

| ID | Asset | Threat scenario | Attack path | Impact | Feasibility | Risk | Control | In demo |
|---|---|---|---|---|---|---|---|---|
| T12 | Training data | A compromised vehicle uploads mislabelled records (pedestrians labelled "empty road"), and the fleet learns it | Compromised edge device with a valid key | S Severe | Medium | **High** | Signed records, label-consistency screen against the trusted model, per-vehicle caps, quarantine (shown in the dashboard for review) | Poisoning |
| T13 | Data provenance | Records deleted or reordered in transit, e.g. to hide a near-miss | Network or ingest compromise | O Major | Medium | **Medium** | Per-vehicle hash chain detects gaps and reordering | Delete in transit |
| T14 | Data lake integrity | Insider edits a stored record | Insider with storage access | S Major | Low–Medium | **Medium** | Signatures stay with records; on-demand audit checks signatures and per-vehicle hash chains (scheduled audit is the next step) | Insider edit |
| T15 | Device identity | Unregistered device joins collective learning | Fake client | S Major | High | **High** | Device registry + per-record signature | Unregistered upload |
| T16 | Model integrity | Tampered model pushed to the fleet | Update-server compromise | S Severe | Medium | **High** | Signed release manifest (key held offline), hash check on the vehicle | Tampered model |
| T17 | Model version | Old, validly signed model with a known flaw replayed | Replay of an old release | S Major | Medium | **High** | Anti-rollback: version must increase (Uptane idea) | Rollback |
| T18 | Sidecar isolation | Compromised ALICE sidecar (it has an uplink) reaches the driving stack | Lateral movement on the edge computer | S Severe | Low–Medium | **Medium** | Enforced isolation: separate hardware, a VM or container, a one-way data path | Discussed |
| T19 | Workshop rover | Any laptop on the workshop Wi-Fi publishes ROS 2 brake or steer topics | Default ROS 2 (no SROS2) | S Moderate | High | **Medium** | SROS2, network isolation. Teach it as a workshop module | Discussed |

## Regulatory mapping (drafts, subject to change)

| Requirement area | Where it comes from | Controls above |
|---|---|---|
| V2V cybersecurity: authentication, certificates, misbehaviour detection | AIS-230 (draft), expert comments to TRAI | T1–T6, T10, T20 |
| Cybersecurity management system and TARA | AIS-189 (draft; aligned with UN R155), ISO/SAE 21434 | This document |
| Software-update management, integrity and rollback | AIS-190 (draft; aligned with UN R156) | T16, T17 |
| Personal data (location, camera) | DPDP Act 2023 | T10, plus face and plate blurring before upload |

## Known limits of the controls (say these before you're asked)

- **Consistent slow lies and pulsed fake brakes (`RED_TEAM.md` #3, #4):** Physics checks catch
  inconsistent lies, not a gentle fake brake (e.g. `-1.6 m/s²` real deceleration while claiming
  `-2.5 m/s²`) or a constant-speed brake pulsed for `0.9 s` (resetting the `1.0 s` `no-slowdown`
  timer for one tick). *Realistic fix:* track cumulative speed drop and position change over a
  multi-second sliding window regardless of 1-tick flag resets, and fuse V2V claims with onboard
  sensors (radar/lidar headway) and neighbour consensus before braking hard.
- **Gradual ghost drift and teleport after >2 s silence (`RED_TEAM.md` #5, #6):** A ghost car
  accelerating smoothly along the ring passes all kinematic checks, and `teleport` only checks gaps
  up to `2.0 s` so a silent sender can reappear anywhere ahead. *Realistic fix:* keep track state
  past `2.0 s` (bounding displacement by `v_max × dt`), require a newly reappearing sender to build
  a corroborated track before braking, and cross-check positions with onboard sensors or neighbours.
- **Colluding EEBL priority burst flood (`RED_TEAM.md` #8):** Hard-brake priority is read from the
  frame flag before signature verification, so three colluding enrolled senders staying under the
  20-frame rate burst can fill the 400/s verification budget with invalid-signature `FLAG_EEBL`
  frames and delay a real warning past `100 ms`. *Realistic fix:* enforce a small per-sender EEBL
  priority limit (2–3 priority frames/s before falling back to FIFO) and penalise senders after
  repeated bad signatures.
- **Global new-certificate starvation and unauthenticated rate buckets (`RED_TEAM.md` #11, #12):**
  Three fake `T_CERT` frames/s fill the global `NEW_CERTS_PER_S = 3` quota and block real new cars;
  and per-sender token buckets are keyed by unverified `digest` before signature checking, so an
  outsider can drain an honest car's burst at 20 Hz. *Realistic fix:* rate-limit new certificates
  per source/issuer or reserve capacity for valid CA-signed certs, and separate pre-auth from
  post-auth rate buckets.
- **Sub-threshold GNSS spoofing (`RED_TEAM.md` #14):** GNSS time sanity catches clock offsets over
  `1.0 s`. Because `1.0 s` is wider than the `0.5 s` past and `0.25 s` future windows, a smaller shift
  such as `+0.4 s` slips past the holdover clock and causes followers to drop the victim's real
  brake warnings as `future` (or widens replay acceptance up to `1.5 s`). *Realistic fix:* align
  the GNSS jump limit with the freshness window (`<= 0.25 s`) and enforce oscillator drift-rate
  bounds.
- **Sparse witness quorum, report-window evasion, and evidence gaps (`RED_TEAM.md` #2, #9, #10, #15, #16):**
  A liar stays unrevoked if fewer than 2 honest witnesses are within `300 m`, if reports arrive
  `> 6.0 s` apart, if `seq` gaps sit in an EEBL run (even for single-frame checks like `limits`), or
  if a `0.32 s` gap triggers receiver MBD (`<= 0.35 s` / `2.0 s`) while `evidence_problem` rejects
  `dt > 0.30 s` (and `0.02–0.03 s` jitter). *Realistic fix:* align receiver and authority `dt`
  bounds, attach only the frames each check needs (1 for single-frame checks, 2 for pairwise),
  reset stale gapped frames before `no-slowdown`, and allow single-report revocation or a longer
  retention window when self-signed evidence proves the lie deterministically.
- **Unclear-evidence spam:** Malformed, wrong-signer, or gapped evidence gives no false-report
  strike so honest reporters on a lossy radio are never punished for dropped packets. *Realistic
  fix:* per-reporter rate limits on unclear reports.
- **RF jamming:** Flood protection cannot beat RF jamming. *Realistic fix:* detect high noise floor
  / link loss and degrade safely.
- **Pseudonym rotation and privacy:** Local trust and revocation are keyed to fixed certificates in
  the demo. *Realistic fix:* rotating pseudonym certificates where only the authority can link
  pseudonyms to revoke them all.
- **Slow fleet poisoning and backdoor triggers:** The label-consistency screen catches crude label
  flips, not low-confidence boundary dilution or hidden triggers. *Realistic fix:* robust
  aggregation (trimmed mean / median), trigger testing, and human review of quarantined rounds.
- **Modelled receiver CPU budget:** The receiver CPU budget (400 verifications/s) is a model;
  signature speed on this laptop is measured in `BENCHMARK.md`, and the real module's own timing
  would replace the model.
