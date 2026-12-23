# Architecture

How the code is put together, where each defence lives, and which parts are real
and which are modelled. For running it, see the README. For research use, see
[RND_GUIDE.md](RND_GUIDE.md).

## Components

```mermaid
flowchart TB
    subgraph Core["trustlayer/ (the model)"]
        crypto["crypto.py<br/>keys, ECDSA P-256, certificates, HashedId8"]
        message["message.py<br/>96-byte beacon, certificate frame, ring geometry"]
        module["module.py<br/>sender: CAN, IMU, GNSS, secure element,<br/>sender guard, time sanity"]
        receiver["receiver.py<br/>flood filter, signature, freshness,<br/>misbehaviour detection"]
        mbd["mbd.py<br/>physics checks, evidence, report signing"]
        authority["authority.py<br/>CA, report checking, revocation list"]
        sim["sim.py<br/>world, physics, radio, scoring"]
        fleet["fleet.py<br/>signed record chains, screening, signed releases"]
        options["options.py<br/>real-world conditions, alternative designs"]
        params["params.py<br/>registry of every threshold"]
    end
    subgraph Research["research layer"]
        lab["lab.py<br/>headless scenarios + metrics"]
        experiments["experiments.py<br/>8 predefined experiments"]
        exptool["tools/experiment.py"]
        tara["tools/tara.py + docs/tara.json"]
    end
    subgraph Demo["demo layer"]
        server["server.py<br/>HTTP + SSE, locked to 127.0.0.1"]
        director["director.py<br/>runs attacks for the buttons"]
        attacks["attacks.py + attacker.py<br/>real UDP radio attacks"]
        dash["dashboard/"]
    end
    sim --> module & receiver & authority
    receiver --> mbd
    authority --> mbd
    module & receiver & mbd --> message --> crypto
    options -.-> sim & module & receiver & mbd & authority
    lab --> sim & params & options
    experiments --> lab & fleet
    exptool --> experiments
    tara -.checks links to.-> Core & experiments
    server --> sim & fleet & director
    director --> attacks
    dash --> server
```

The model (`trustlayer/`) has no dependency on the demo layer. The research layer
drives the same `World` the dashboard shows, on a simulated clock and without UDP.

## One tick (100 ms)

`World.step(now)` in `sim.py`:

1. **Physics.** Each car follows the Intelligent Driver Model; a real emergency brake asks
   for -7 m/s², an accepted V2V warning for -5 m/s². With `Options.grip` set, tyres deliver at
   most `grip x 9.81` m/s², and the brake demand (what CAN reports) can differ from the real
   deceleration (what the IMU measures).
2. **Senders.** Every `Module.sense_and_emit` reads CAN brake pressure, its own IMU and GNSS,
   runs the **sender guard** (CAN hard brake needs IMU deceleration of at least
   `GUARD_IMU_DECEL`) and **time sanity** (GNSS time against a holdover clock), then signs a
   96-byte beacon. A certificate frame goes out about once a second.
3. **Attackers.** Frames from outside (UDP port 47000, or `World.inject` in tests and
   experiments) join the air, up to the channel capacity.
4. **Delivery.** Frames reach every car within `RADIO_RANGE_M`. `Receiver.offer` runs the
   **flood filter** before any crypto: unknown senders, per-sender token buckets, the global
   new-certificate rate, hard-brake frames to the front of the queue.
5. **Processing.** `Receiver.process` spends a modelled budget of `BUDGET_PER_S` verifications
   a second: revocation list, certificate, **ECDSA signature**, **freshness** and replay
   window, then **misbehaviour detection** (`mbd.plausibility`). A caught liar is distrusted
   locally for `DISTRUST_S` and reported, with its own signed frames as evidence.
6. **Authority.** `Authority.report` checks the reporter's signature, re-runs the same physics
   check on the evidence, and revokes after reports from two distinct cars within 6 s. A
   reporter whose evidence passes every check has provably lied and collects a strike.
7. **Scoring.** Every frame carries a ground-truth label (`Item.truth`) that only the scoring
   code reads, never the defences. That is how the simulator knows a phantom brake from a real
   one, and an innocent revocation from a deserved one.

## Where each defence lives

| Defence | Code | Thresholds (see `trustlayer/params.py`) |
|---|---|---|
| Sender guard | `module.py` `Module.sense_and_emit` | `EEBL_BRAKE_PCT`, `GUARD_IMU_DECEL` |
| GNSS time sanity | `module.py` `Module.local_time` | `TIME_JUMP_S` |
| Flood filter | `receiver.py` `Receiver.offer` | `RATE_PER_S`, `RATE_BURST`, `NEW_CERTS_PER_S` |
| Signature and certificate | `receiver.py` `Receiver._handle`, `crypto.py` | `BUDGET_PER_S` (modelled CPU) |
| Freshness and replay | `receiver.py` `Receiver._handle` | `FRESH_PAST_S`, `FRESH_FUTURE_S` |
| Physics checks | `mbd.py` `plausibility` | `MAX_SPEED`, `MAX_ACCEL`, `EEBL_MIN_DECEL`, `TELEPORT_M`, `SPEED_ACCEL_TOL`, `NO_SLOWDOWN_S`, `NO_SLOWDOWN_DV` |
| Evidence-checked reports | `authority.py` `Authority.report`, `mbd.py` `replay_evidence` | `REPORTS_TO_REVOKE`, `REPORT_WINDOW_S`, `FALSE_REPORTS_TO_REVOKE` |
| Fleet ingest screening | `fleet.py` `FleetLab.ingest` | `FLAG_SHARE`, `CAP_SHARE` |
| Signed releases, anti-rollback | `fleet.py` `FleetLab._install` | |

## Optional designs (off by default)

| Option | What changes | Where |
|---|---|---|
| `guard_mode="downgrade"` | An unconfirmed hard brake is sent with `FLAG_UNCONFIRMED`; receivers warn the driver without braking, and skip the two deceleration checks for it | `module.py`, `receiver.py`, `mbd.py` |
| `refix_tolerance=True` | The sender marks a GNSS re-fix frame with `FLAG_GNSS_REFIX`; one marked jump up to `REFIX_MAX_M` per `REFIX_MIN_GAP_S` passes the teleport check, and the authority treats such evidence as inconclusive | `module.py`, `mbd.py`, `authority.py` |
| `revocation="staged"` | First decision is a `QUARANTINE_S` quarantine that lifts on its own; a second within `STRIKE_WINDOW_S`, or `confirm()`, makes it permanent | `authority.py` |
| `unknown_eebl="hold-for-cert"` | A sender pushes its certificate behind its first hard-brake frame; receivers hold a few unknown hard-brake frames for `PENDING_TTL_S` | `module.py`, `receiver.py` |

Conditions (`vehicles`, `lanes`, `grip`, `imu_bias`, `gnss_noise_m`, `gnss_refix_every_s`,
`gnss_refix_m`) change the world, not the defences. With more than one lane, each car follows
the car ahead in its own lane, and the radio reaches every lane. With `Options()` the code paths are
the demo's: the 466 original tests pass unchanged.

## Real versus modelled

| Real | Modelled |
|---|---|
| ECDSA P-256 signing and verification (OpenSSL via `cryptography`) | Vehicle dynamics, sensors, CAN bus, tyre grip |
| Binary frame formats, certificate digests, hash chains, signed manifests | Radio: a fixed range, no fading or packet loss unless a test adds it |
| UDP radio attacks from a second terminal | Receiver CPU: a budget of verifications per second |
| Every decision the defences make | The perception model (k-nearest neighbours) |

The message format is the demo's own compact layout, sized like IEEE 1609.2 / ETSI TS 103 097
messages but not encoded in their ASN.1 form. Porting to the standard encoding is listed as
future work in [RND_READINESS.md](RND_READINESS.md).

## Threads and determinism

The dashboard runs the world in a 10 Hz thread and a UDP thread; one re-entrant lock guards
the world. Tests and experiments call `World.step` directly on a manual clock, so a seed gives
the same run every time (`tests/test_determinism.py`, `tests/test_research_options.py`).
Parameter overrides (`params.override`) change module constants process-wide while they are
active, so run parallel experiments in separate processes.
