# TrustLayer threat analysis and risk assessment (TARA)

Generated from `docs/tara.json` by `tools/tara.py`. Edit the JSON, not this file, then run `.venv/bin/python tools/tara.py`. The test suite runs `tools/tara.py --check`, so a broken link to code, a test or an experiment fails the build.

**Scope:** A V2X module that signs safety messages in a secure element, its receivers, the misbehaviour authority, and a fleet-learning pipeline. Built from public information; ratings are indicative and meant to be edited by the engineering team that owns the real item.

**How to read it:** impact is S safety, F financial, O operational, P privacy. Feasibility comes from the attack-potential sum in brackets (lower sum = easier attack). Risk is 1 (lowest) to 5 (highest) from the risk matrix at the end. Threats T21 to T25 were found by the experiments in `docs/EXPERIMENTS.md`.

**Risk profile:** risk 5: 4, risk 4: 7, risk 3: 8, risk 2: 5, risk 1: 1. Status: in demo: 15, option: 3, discussed: 6, open: 1.

## Risk register

| ID | Threat | Impact | Feasibility | Risk | Status | Tests | Experiments |
|---|---|---|---|---|---|---|---|
| T1 | An outsider broadcasts a fake hard brake | S severe | high (9) | **5** | in demo | 1 | attack-matrix |
| T2 | A recorded genuine warning is replayed later | S severe | high (8) | **5** | in demo | 2 | attack-matrix |
| T5 | An OBD-II dongle injects brake-pressure frames and the module validly signs a fake warning | S severe, O major | high (5) | **5** | in demo | 3 | attack-matrix, low-grip |
| T21 | On a low-grip road the sender guard holds back a genuine hard brake (or, without the guard, receivers report the honest car) | S severe | high (no attacker) | **5** | option | 3 | low-grip, guard-threshold |
| T4 | A junk flood exhausts signature verification and delays real warnings past 100 ms | S major | high (8) | **4** | in demo | 2 | attack-matrix |
| T6 | A compromised module lies with a valid key (fake brake, ghost car) | S severe | medium (11) | **4** | in demo | 2 | attack-matrix |
| T10 | A fixed certificate ID lets anyone with a radio track a vehicle | P major | high (7) | **4** | discussed | 0 | pseudonyms |
| T15 | An unregistered device joins collective learning | S major | high (7) | **4** | in demo | 1 | - |
| T22 | A GNSS re-fix after a tunnel looks like a teleport, so honest cars are reported and revoked | O major, S major | high (no attacker) | **4** | option | 4 | gnss-refix, revocation |
| T23 | Dense traffic needs more signature checks than the receiver can do, so frames queue up and go stale | O major, S moderate | high (no attacker) | **4** | in demo | 1 | density |
| T24 | After a pseudonym change, neighbours drop the car's hard brakes until they learn its new certificate | S major | high (no attacker) | **4** | option | 2 | pseudonyms |
| T3 | GNSS spoofing shifts the clock, so a replay looks fresh and the victim's own messages look stale | S major, O major | medium (12) | **3** | in demo | 2 | attack-matrix |
| T7 | Key or firmware extraction through the USB engineering port | S severe, F major | low (18) | **3** | discussed | 0 | - |
| T8 | A malformed radio frame triggers a parser bug and remote code execution | S severe | low (17) | **3** | in demo | 2 | - |
| T11 | One fake hazard is relayed to a whole route | O major, S moderate | medium (11) | **3** | discussed | 0 | - |
| T12 | A compromised vehicle uploads mislabelled records (pedestrians labelled empty road) | S severe | low (18) | **3** | in demo | 1 | fleet-poisoning |
| T14 | An insider edits a stored record | S major | medium (11) | **3** | in demo | 1 | - |
| T19 | Any laptop on the workshop Wi-Fi publishes ROS 2 brake or steer topics | S moderate | high (4) | **3** | discussed | 0 | - |
| T25 | Boundary poisoning: records the model is unsure about, labelled to pull the decision boundary, pass the screening | S severe | low (18) | **3** | open | 1 | fleet-poisoning |
| T9 | Compromised firmware turns off listen-only mode and writes frames: a radio-to-brakes path | S severe | very low (25) | **2** | discussed | 0 | - |
| T16 | A tampered model is pushed to the fleet | S severe | very low (21) | **2** | in demo | 1 | - |
| T17 | An old, validly signed model with a known flaw is replayed | S major | low (18) | **2** | in demo | 1 | - |
| T18 | A compromised learning sidecar (it has an uplink) reaches the driving stack | S severe | very low (25) | **2** | discussed | 0 | - |
| T20 | Hacked vehicles file false reports so the authority revokes an honest vehicle (framing) | O major, S moderate | low (18) | **2** | in demo | 1 | attack-matrix, revocation |
| T13 | Records deleted or reordered in transit, e.g. to hide a near miss | O major | very low (21) | **1** | in demo | 2 | - |

## V2V link and module

### T1: Hard-brake warning (EEBL)

- **Threat (Spoofing, authenticity):** An outsider broadcasts a fake hard brake
- **Damage:** Phantom braking; rear-end collisions behind the braking car (S severe)
- **Attack path:** Software radio near the road
- **Attack potential:** elapsed time <=1 week, expertise proficient, knowledge public, window easy, equipment specialized: sum 9, feasibility **high**
- **Risk:** **5** (severe impact, high feasibility). UN R155 Annex 5 category 4.3.2.
- **Controls:** ECDSA P-256 signature and CA certificate check (`trustlayer/receiver.py:cached_verify`, on by default)
- **Status:** Control in the demo, on by default
- **Tests:** `test_director.TestEveryAttack.test_forge`
- **Experiments:** `attack-matrix`
- **Residual risk:** None known for outsiders without a key.

### T2: Warning freshness

- **Threat (Spoofing, freshness):** A recorded genuine warning is replayed later
- **Damage:** Phantom braking at the recorded spot (S severe)
- **Attack path:** Record and re-transmit
- **Attack potential:** elapsed time <=1 day, expertise proficient, knowledge public, window easy, equipment specialized: sum 8, feasibility **high**
- **Risk:** **5** (severe impact, high feasibility). UN R155 Annex 5 category 4.3.2.
- **Controls:** Generation-time window and duplicate / out-of-order detection (`trustlayer/receiver.py:FRESH_PAST_S`, on by default)
- **Status:** Control in the demo, on by default
- **Tests:** `test_director.TestEveryAttack.test_replay`, `test_every_check.TestFreshnessAndQueueChecks.test_replay_duplicate_blocked`
- **Experiments:** `attack-matrix`
- **Residual risk:** Replays inside the 0.5 s window to receivers that missed the original.

### T3: Module time (from GNSS)

- **Threat (Tampering, integrity):** GNSS spoofing shifts the clock, so a replay looks fresh and the victim's own messages look stale
- **Damage:** Phantom braking for the victim; the victim's real warnings are rejected by others (S major, O major)
- **Attack path:** GNSS spoofer plus replay
- **Attack potential:** elapsed time <=1 week, expertise proficient, knowledge public, window moderate, equipment specialized: sum 12, feasibility **medium**
- **Risk:** **3** (major impact, medium feasibility). UN R155 Annex 5 category 4.3.2.
- **Controls:** GNSS time compared with a holdover clock (`trustlayer/module.py:TIME_JUMP_S`, on by default)
- **Status:** Control in the demo, on by default
- **Tests:** `test_director.TestEveryAttack.test_gnss_replay`, `test_every_check.TestModuleGuardAndTimeChecks.test_time_gnss_jump_blocked`
- **Experiments:** `attack-matrix`
- **Residual risk:** Shifts under 1 s pass the holdover check (RED_TEAM.md #14).

### T4: Receiver availability

- **Threat (Denial of service, availability):** A junk flood exhausts signature verification and delays real warnings past 100 ms
- **Damage:** Late or lost hard-brake warnings (S major)
- **Attack path:** Radio flood of fake certificates and beacons
- **Attack potential:** elapsed time <=1 day, expertise proficient, knowledge public, window easy, equipment specialized: sum 8, feasibility **high**
- **Risk:** **4** (major impact, high feasibility). UN R155 Annex 5 category 4.3.2.
- **Controls:** Cheap checks before crypto, per-sender rate limits, hard-brake frames first (`trustlayer/receiver.py:RATE_PER_S`, on by default)
- **Status:** Control in the demo, on by default
- **Tests:** `test_director.TestEveryAttack.test_flood`, `test_every_check.TestFloodChecks.test_flood_cert_rate_blocked`
- **Experiments:** `attack-matrix`
- **Residual risk:** RF jamming; colluding enrolled senders abusing hard-brake priority (RED_TEAM.md #8).

### T5: CAN input integrity

- **Threat (Tampering, integrity):** An OBD-II dongle injects brake-pressure frames and the module validly signs a fake warning
- **Damage:** Phantom braking by followers; the innocent owner's car can be revoked (S severe, O major)
- **Attack path:** Aftermarket dongle or a compromised ECU on the vehicle bus
- **Attack potential:** elapsed time <=1 week, expertise proficient, knowledge public, window easy, equipment standard: sum 5, feasibility **high**
- **Risk:** **5** (severe impact, high feasibility). UN R155 Annex 5 category 4.3.5.
- **Controls:** Sender guard: the module's own IMU must confirm a hard brake (`trustlayer/module.py:GUARD_IMU_DECEL`, on by default); Guard downgrade: unconfirmed brakes go out warn-only (`trustlayer/options.py:guard_mode`, option)
- **Status:** Control in the demo, on by default
- **Tests:** `test_director.TestEveryAttack.test_can_inject`, `test_every_check.TestModuleGuardAndTimeChecks.test_guard_can_imu_mismatch_blocked`, `test_research_options.TestLowGrip.test_downgraded_dongle_causes_no_phantom_braking`
- **Experiments:** `attack-matrix`, `low-grip`
- **Residual risk:** With downgrade on, a dongle causes warn-only alerts (no automatic braking).

### T6: Message truth

- **Threat (Tampering, integrity):** A compromised module lies with a valid key (fake brake, ghost car)
- **Damage:** Phantom braking (S severe)
- **Attack path:** Firmware compromise, e.g. through an engineering port
- **Attack potential:** elapsed time <=1 week, expertise expert, knowledge restricted, window easy, equipment standard: sum 11, feasibility **medium**
- **Risk:** **4** (severe impact, medium feasibility). UN R155 Annex 5 category 4.3.6.
- **Controls:** Physics checks, evidence-based reports and revocation (`trustlayer/mbd.py:plausibility`, on by default)
- **Status:** Control in the demo, on by default
- **Tests:** `test_director.TestEveryAttack.test_compromise_fake`, `test_director.TestEveryAttack.test_compromise_ghost`
- **Experiments:** `attack-matrix`
- **Residual risk:** Consistent slow lies, pulsed brakes and gradual ghost drift (RED_TEAM.md #3-#6).

### T7: Signing key

- **Threat (Information disclosure, confidentiality):** Key or firmware extraction through the USB engineering port
- **Damage:** Unlimited validly signed lies; fleet-wide clone risk (S severe, F major)
- **Attack path:** Physical access to a parked or pilot vehicle
- **Attack potential:** elapsed time <=1 month, expertise expert, knowledge restricted, window easy, equipment specialized: sum 18, feasibility **low**
- **Risk:** **3** (severe impact, low feasibility). UN R155 Annex 5 category 4.3.6.
- **Controls:** Keys stay in the secure element (modelled: the key object never leaves the module) (`trustlayer/module.py:self.keys`, on by default)
- **Status:** Control discussed, not modelled
- **Residual risk:** Production needs the port disabled or authenticated, signed firmware and secure debug.

### T8: Module firmware

- **Threat (Elevation of privilege, integrity):** A malformed radio frame triggers a parser bug and remote code execution
- **Damage:** Full module compromise from strangers (S severe)
- **Attack path:** Over the air
- **Attack potential:** elapsed time <=1 month, expertise expert, knowledge restricted, window unlimited, equipment specialized: sum 17, feasibility **low**
- **Risk:** **3** (severe impact, low feasibility). UN R155 Annex 5 category 4.3.2.
- **Controls:** Fixed-size decoding, length checks before parsing, fuzzing (`trustlayer/message.py:def decode`, on by default)
- **Status:** Control in the demo, on by default
- **Tests:** `test_every_check.TestFreshnessAndQueueChecks.test_malformed_blocked`, `test_tools.TestFuzzRun.test_run_reports_counts_for_every_target`
- **Residual risk:** Memory-safe parsing and sandboxing in the real firmware.

### T9: Vehicle CAN bus

- **Threat (Elevation of privilege, integrity):** Compromised firmware turns off listen-only mode and writes frames: a radio-to-brakes path
- **Damage:** Direct control of vehicle functions (S severe)
- **Attack path:** T7 or T8, then CAN transmit
- **Attack potential:** elapsed time <=1 month, expertise expert, knowledge confidential, window moderate, equipment specialized: sum 25, feasibility **very low**
- **Risk:** **2** (severe impact, very low feasibility). UN R155 Annex 5 category 4.3.6.
- **Status:** Control discussed, not modelled
- **Residual risk:** Needs hardware-enforced silent mode and a CAN transmit gate; not modelled.

### T10: Driver privacy

- **Threat (Information disclosure, confidentiality):** A fixed certificate ID lets anyone with a radio track a vehicle
- **Damage:** Location tracking of a person (P major)
- **Attack path:** Passive listening
- **Attack potential:** elapsed time <=1 day, expertise proficient, knowledge public, window unlimited, equipment specialized: sum 7, feasibility **high**
- **Risk:** **4** (major impact, high feasibility). UN R155 Annex 5 category 4.3.6.
- **Controls:** Pseudonym change (modelled for experiments) (`trustlayer/module.py:def change_pseudonym`, option)
- **Status:** Control discussed, not modelled
- **Experiments:** `pseudonyms`
- **Residual risk:** Rotation policy and linkability by the authority only are not modelled.

### T11: Cloud hazard relay (V2C)

- **Threat (Spoofing, integrity):** One fake hazard is relayed to a whole route
- **Damage:** Mass false alerts, loss of trust in warnings (O major, S moderate)
- **Attack path:** Compromised vehicle or forged upload
- **Attack potential:** elapsed time <=1 week, expertise proficient, knowledge restricted, window moderate, equipment standard: sum 11, feasibility **medium**
- **Risk:** **3** (major impact, medium feasibility). UN R155 Annex 5 category 4.3.1.
- **Status:** Control discussed, not modelled
- **Residual risk:** Relay only on corroboration from several independent vehicles; not modelled.

### T20: Misbehaviour reporting

- **Threat (Repudiation, integrity):** Hacked vehicles file false reports so the authority revokes an honest vehicle (framing)
- **Damage:** Honest car loses V2V; the defence becomes the weapon (O major, S moderate)
- **Attack path:** Two compromised modules with valid keys
- **Attack potential:** elapsed time <=1 month, expertise expert, knowledge restricted, window easy, equipment specialized: sum 18, feasibility **low**
- **Risk:** **2** (major impact, low feasibility). UN R155 Annex 5 category 4.3.1.
- **Controls:** Evidence-checked reports; false reporters are revoked (`trustlayer/authority.py:def _check_evidence`, on by default)
- **Status:** Control in the demo, on by default
- **Tests:** `test_director.TestEveryAttack.test_false_report`
- **Experiments:** `attack-matrix`, `revocation`
- **Residual risk:** Sparse witnesses and evidence gaps can leave a liar unrevoked (RED_TEAM.md).


## Side effects of the controls (found by experiments)

### T21: Genuine hard-brake warning

- **Threat (Denial of service, availability):** On a low-grip road the sender guard holds back a genuine hard brake (or, without the guard, receivers report the honest car)
- **Damage:** Followers get no warning in exactly the situation where they can't stop (S severe)
- **Attack path:** No attacker: ice, snow or a wet road
- **Attack potential:** no attacker needed: feasibility **high**
- **Risk:** **5** (severe impact, high feasibility). UN R155 Annex 5 category 4.3.7.
- **Controls:** Guard downgrade: send at once as UNCONFIRMED, warn-only (`trustlayer/module.py:FLAG_UNCONFIRMED`, option); Receivers skip deceleration checks on UNCONFIRMED brakes (`trustlayer/mbd.py:unconfirmed`, option)
- **Status:** Control available as an option (trustlayer/options.py)
- **Tests:** `test_research_options.TestLowGrip.test_ice_hold_suppresses_genuine_warning`, `test_research_options.TestLowGrip.test_ice_downgrade_warns_every_follower`, `test_research_options.TestLowGrip.test_ice_without_guard_revokes_honest_car`
- **Experiments:** `low-grip`, `guard-threshold`
- **Residual risk:** With the demo default (hold) the gap remains. Downgrade needs ISO 26262 / SOTIF analysis and low-grip test data; ABS/ESC activity as extra evidence is not modelled.

### T22: Honest vehicle's V2V service

- **Threat (Denial of service, availability):** A GNSS re-fix after a tunnel looks like a teleport, so honest cars are reported and revoked
- **Damage:** Honest cars lose V2V; their real warnings are ignored (O major, S major)
- **Attack path:** No attacker: tunnels, urban canyons
- **Attack potential:** no attacker needed: feasibility **high**
- **Risk:** **4** (major impact, high feasibility). UN R155 Annex 5 category 4.3.7.
- **Controls:** Re-fix tolerance: marked re-fix frames, one jump per 5 s (`trustlayer/mbd.py:def refix_accepted`, option); Staged revocation: quarantine first, permanent on a second decision (`trustlayer/authority.py:QUARANTINE_S`, option)
- **Status:** Control available as an option (trustlayer/options.py)
- **Tests:** `test_research_options.TestGnssRefix.test_refix_without_tolerance_revokes_honest_cars`, `test_research_options.TestGnssRefix.test_refix_tolerance_prevents_false_alarms`, `test_research_options.TestGnssRefix.test_ghost_still_blocked_with_tolerance`, `test_research_options.TestStagedRevocation.test_quarantine_lifts_after_its_time`
- **Experiments:** `gnss-refix`, `revocation`
- **Residual risk:** A hacked module may shift its position by up to 50 m every 5 s. Frequent multipath jumps are not modelled.

### T23: Receiver verification capacity

- **Threat (Denial of service, availability):** Dense traffic needs more signature checks than the receiver can do, so frames queue up and go stale
- **Damage:** Neighbours' position updates are lost (45% with 100 cars in range at 400 checks/s), so awareness of nearby cars degrades; hard-brake warnings still arrive because they jump the queue, one frame later than normal (O major, S moderate)
- **Attack path:** No attacker: about 60 neighbours in range on a busy multi-lane road
- **Attack potential:** no attacker needed: feasibility **high**
- **Risk:** **4** (major impact, high feasibility). UN R155 Annex 5 category 4.3.7.
- **Controls:** Hard-brake frames first in the queue (`trustlayer/receiver.py:hard-brake frames go first`, on by default)
- **Status:** Control in the demo, on by default
- **Tests:** `test_research_options.TestDensity.test_dense_traffic_overloads_receiver_but_hard_brakes_get_through`
- **Experiments:** `density`
- **Residual risk:** Applications that rely on position awareness would suffer under overload. Needs measured crypto throughput on the target hardware, and verify-on-demand (check nearby and closing cars first).

### T24: Warning from a new neighbour

- **Threat (Denial of service, availability):** After a pseudonym change, neighbours drop the car's hard brakes until they learn its new certificate
- **Damage:** Warning delayed by up to a second (about 20 m at 80 km/h) (S major)
- **Attack path:** No attacker: normal pseudonym rotation
- **Attack potential:** no attacker needed: feasibility **high**
- **Risk:** **4** (major impact, high feasibility). UN R155 Annex 5 category 4.3.7.
- **Controls:** Hold-for-cert: sender pushes its certificate on a hard brake; receivers hold briefly (`trustlayer/receiver.py:def _hold`, option)
- **Status:** Control available as an option (trustlayer/options.py)
- **Tests:** `test_research_options.TestHoldForCert.test_hold_for_cert_cuts_new_neighbour_delay`, `test_research_options.TestHoldForCert.test_held_frames_are_bounded_and_expire`
- **Experiments:** `pseudonyms`
- **Residual risk:** Fake hard brakes paired with replayed real certificates may use some verification budget (bounded, not measured).


## Fleet learning and model deployment

### T12: Training data

- **Threat (Tampering, integrity):** A compromised vehicle uploads mislabelled records (pedestrians labelled empty road)
- **Damage:** The fleet model stops seeing pedestrians (S severe)
- **Attack path:** Compromised edge device with a valid key
- **Attack potential:** elapsed time <=1 month, expertise expert, knowledge restricted, window easy, equipment specialized: sum 18, feasibility **low**
- **Risk:** **3** (severe impact, low feasibility). UN R155 Annex 5 category 4.3.6.
- **Controls:** Signed records, label screen against the trusted model, per-vehicle caps, quarantine (`trustlayer/fleet.py:FLAG_SHARE`, on by default)
- **Status:** Control in the demo, on by default
- **Tests:** `test_fleet.TestFleetAttacks.test_poison_with_checks_on`
- **Experiments:** `fleet-poisoning`
- **Residual risk:** See T25.

### T25: Training data

- **Threat (Tampering, integrity):** Boundary poisoning: records the model is unsure about, labelled to pull the decision boundary, pass the screening
- **Damage:** Hard-to-see pedestrians are missed while the ordinary test set still looks fine (S severe)
- **Attack path:** Compromised edge device with a valid key, uploading in-between scenes
- **Attack potential:** elapsed time <=1 month, expertise expert, knowledge restricted, window easy, equipment specialized: sum 18, feasibility **low**
- **Risk:** **3** (severe impact, low feasibility). UN R155 Annex 5 category 4.3.6.
- **Status:** No adequate control yet
- **Tests:** `test_research_options.TestFleetBoundaryPoisoning.test_boundary_poison_hurts_hard_cases_only`
- **Experiments:** `fleet-poisoning`
- **Residual risk:** Open: needs a held-out set of hard cases as a release gate, per-vehicle limits on low-confidence records, robust aggregation.

### T13: Data provenance

- **Threat (Tampering, integrity):** Records deleted or reordered in transit, e.g. to hide a near miss
- **Damage:** Lost safety evidence; biased training (O major)
- **Attack path:** Network or ingest compromise
- **Attack potential:** elapsed time <=1 month, expertise expert, knowledge confidential, window moderate, equipment standard: sum 21, feasibility **very low**
- **Risk:** **1** (major impact, very low feasibility). UN R155 Annex 5 category 4.3.1.
- **Controls:** Per-vehicle hash chains (`trustlayer/fleet.py:GENESIS`, on by default)
- **Status:** Control in the demo, on by default
- **Tests:** `test_fleet.TestFleetAttacks.test_delete_with_checks_on`, `test_fleet.TestHashChain.test_gap_is_quarantined_and_chain_resyncs`
- **Residual risk:** None known in the model.

### T14: Data lake integrity

- **Threat (Tampering, integrity):** An insider edits a stored record
- **Damage:** Poisoned training data from inside (S major)
- **Attack path:** Insider with storage access
- **Attack potential:** elapsed time <=1 day, expertise proficient, knowledge confidential, window easy, equipment standard: sum 11, feasibility **medium**
- **Risk:** **3** (major impact, medium feasibility). UN R155 Annex 5 category 4.3.1.
- **Controls:** Signatures stay with records; on-demand audit (`trustlayer/fleet.py:def audit`, on by default)
- **Status:** Control in the demo, on by default
- **Tests:** `test_fleet.TestAudit.test_audit_before_and_after_insider_edit`
- **Residual risk:** Audit is on demand; a scheduled audit is the next step.

### T15: Device identity

- **Threat (Spoofing, authenticity):** An unregistered device joins collective learning
- **Damage:** Untrusted data in training (S major)
- **Attack path:** Fake client
- **Attack potential:** elapsed time <=1 week, expertise proficient, knowledge restricted, window unlimited, equipment standard: sum 7, feasibility **high**
- **Risk:** **4** (major impact, high feasibility). UN R155 Annex 5 category 4.3.1.
- **Controls:** Device registry and per-record signatures (`trustlayer/fleet.py:def _verify_record`, on by default)
- **Status:** Control in the demo, on by default
- **Tests:** `test_fleet.TestFleetAttacks.test_inject_with_checks_on`
- **Residual risk:** None known in the model.

### T16: Model integrity

- **Threat (Tampering, integrity):** A tampered model is pushed to the fleet
- **Damage:** Every vehicle runs a broken perception model (S severe)
- **Attack path:** Update-server compromise
- **Attack potential:** elapsed time <=1 month, expertise expert, knowledge confidential, window moderate, equipment standard: sum 21, feasibility **very low**
- **Risk:** **2** (severe impact, very low feasibility). UN R155 Annex 5 category 4.3.3.
- **Controls:** Signed release manifest, hash check on the vehicle (`trustlayer/fleet.py:def _install`, on by default)
- **Status:** Control in the demo, on by default
- **Tests:** `test_fleet.TestFleetAttacks.test_tamper_model_with_checks_on`
- **Residual risk:** Release key held offline (not modelled).

### T17: Model version

- **Threat (Tampering, integrity):** An old, validly signed model with a known flaw is replayed
- **Damage:** Known flaw reintroduced fleet-wide (S major)
- **Attack path:** Replay of an old release
- **Attack potential:** elapsed time <=1 week, expertise expert, knowledge confidential, window moderate, equipment standard: sum 18, feasibility **low**
- **Risk:** **2** (major impact, low feasibility). UN R155 Annex 5 category 4.3.3.
- **Controls:** Anti-rollback: version must increase (`trustlayer/fleet.py:def _install`, on by default)
- **Status:** Control in the demo, on by default
- **Tests:** `test_fleet.TestFleetAttacks.test_rollback_with_checks_on`
- **Residual risk:** None known in the model.

### T18: Sidecar isolation

- **Threat (Elevation of privilege, integrity):** A compromised learning sidecar (it has an uplink) reaches the driving stack
- **Damage:** Remote path into vehicle control (S severe)
- **Attack path:** Lateral movement on the edge computer
- **Attack potential:** elapsed time <=1 month, expertise expert, knowledge confidential, window moderate, equipment specialized: sum 25, feasibility **very low**
- **Risk:** **2** (severe impact, very low feasibility). UN R155 Annex 5 category 4.3.5.
- **Status:** Control discussed, not modelled
- **Residual risk:** Needs enforced isolation (separate hardware, VM, one-way data path); not modelled.

### T19: Workshop rover

- **Threat (Spoofing, integrity):** Any laptop on the workshop Wi-Fi publishes ROS 2 brake or steer topics
- **Damage:** Unexpected rover motion (S moderate)
- **Attack path:** Default ROS 2 without SROS2
- **Attack potential:** elapsed time <=1 day, expertise proficient, knowledge public, window easy, equipment standard: sum 4, feasibility **high**
- **Risk:** **3** (moderate impact, high feasibility). UN R155 Annex 5 category 4.3.5.
- **Status:** Control discussed, not modelled
- **Residual risk:** SROS2 and network isolation; not modelled.

## Method

Attack potential (sum of the five factors):

- **elapsed time:** <=1 day 0, <=1 week 1, <=1 month 4, <=6 months 17, >6 months 19
- **expertise:** layman 0, proficient 3, expert 6, multiple experts 8
- **knowledge:** public 0, restricted 3, confidential 7, strictly confidential 11
- **window:** unlimited 0, easy 1, moderate 4, difficult 10
- **equipment:** standard 0, specialized 4, bespoke 7, multiple bespoke 9

Feasibility from the sum: 0-9 high, 10-13 medium, 14-19 low, 20+ very low.

Risk matrix:

| Impact | very low | low | medium | high |
|---|---|---|---|---|
| severe | 2 | 3 | 4 | 5 |
| major | 1 | 2 | 3 | 4 |
| moderate | 1 | 2 | 2 | 3 |
| negligible | 1 | 1 | 1 | 1 |

Risk 3 and above must be treated (a control, or marked open or discussed).

- Attack potential factors and values follow the attack-potential approach in ISO/SAE 21434 Annex G (derived from ISO/IEC 18045). Check them against your copy of the standard.
- The risk matrix is an example in the style of ISO/SAE 21434 Annex H. Replace it with your organisation's matrix.
- Threats with no attacker (side effects of the controls) are rated at 'high' feasibility: they happen on their own.
- UN R155 references are to the threat categories of Annex 5 Part A (4.3.1 back-end servers, 4.3.2 communication channels, 4.3.3 update procedures, 4.3.4 unintended human actions, 4.3.5 external connectivity, 4.3.6 data and code, 4.3.7 other vulnerabilities). Category-level only; check the sub-items against the regulation text.
