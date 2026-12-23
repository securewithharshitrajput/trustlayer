# TrustLayer

By Harshit Rajput, December 2026.

**A signature proves who sent a message. TrustLayer checks whether the message is true.**

TrustLayer is a working demo of a trust layer for connected vehicles. It has two parts:

- **V2V:** six vehicles on a 1 km ring road broadcast signed 96-byte beacons ten times a second.
  You attack them from a "radio" and watch which defence layer stops each attack.
- **Fleet learning:** vehicles upload signed, hash-chained latent records to train a shared model.
  You poison, delete, tamper with and roll back data and models, and watch the checks catch it.

It was built as an interview proposal for a company whose V2X module already signs messages in a
secure element. That's the baseline the demo starts from. See [docs/FINDINGS.md](docs/FINDINGS.md)
for the gaps, drawn only from public information.

![Guided demo: the dashboard with the step-by-step talk track open](docs/screenshots/guided-demo.jpg)

## Contents

- [The problem](#the-problem)
- [Results at a glance](#results-at-a-glance)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Defence layers](#defence-layers)
- [The eight attacks](#the-eight-attacks)
- [Fleet learning](#fleet-learning)
- [What's real and what's simulated](#whats-real-and-whats-simulated)
- [Testing](#testing)
- [Layout](#layout)
- [The demo's own security](#the-demos-own-security)
- [Standards it maps to](#standards-it-maps-to)
- [Honest limits](#honest-limits)
- [Roadmap: from demo to product](#roadmap-from-demo-to-product)
- [Author](#author)

## The problem

V2X safety messages ("I'm here, at this speed, braking hard") are signed so that receivers know
who sent them and that nobody changed them on the way. That stops outsiders from forging
messages. It doesn't stop a message that is signed correctly but is false:

- an aftermarket OBD-II dongle injects fake "full brake" frames on the CAN bus, and the module
  signs them, because CAN has no sender authentication;
- a hacked module holds a real key and can sign any lie;
- an old, genuinely signed message is replayed;
- a GNSS spoofer moves the clock so that old messages look fresh;
- a flood of junk makes a genuine warning arrive too late;
- in fleet learning, a compromised car uploads validly signed but poisoned training data.

TrustLayer adds the checks that a signature can't do: is the message true, is it fresh, and is it
physically possible?

## Results at a glance

| Measure | Signatures only | TrustLayer |
|---|---|---|
| Attacks stopped (of 8) | 1 | 8 |
| Worst delay of a genuine hard-brake warning during a junk flood | 1.3 s | 0 ms |
| Pedestrian detection after one poisoned car uploads data | 35% (from 95%) | 97% |
| Tampered model or rollback installed | n/a | refused by all 6 vehicles |

![Results matrix: every attack against every defence level](docs/screenshots/results.jpg)

## Quick start

Needs Python 3.10+ and a browser. Works offline after installing one package (`cryptography`).

```bash
./start.sh
```

This sets up a virtual environment on first run and opens the dashboard. The manual equivalent is:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python run.py --open
```

The dashboard is at http://127.0.0.1:8765. Press **Guided demo** (or `G`) for a step-by-step run with
a talk track: `→` / `←` move between steps, `R` runs the current step. A presentation clicker works too.

For live attacks from a second terminal:

```bash
.venv/bin/python attacker.py sniff        # decode every broadcast
.venv/bin/python attacker.py forge        # fake hard brake
.venv/bin/python attacker.py replay       # record a real brake, replay it later
.venv/bin/python attacker.py flood
.venv/bin/python attacker.py can-inject --car 2
.venv/bin/python attacker.py hack --car 3 --mode ghost
.venv/bin/python attacker.py gnss --car 5 --offset -30
.venv/bin/python attacker.py fuzz --count 20000   # malformed frames; reports server health, errors and rejected frames
```

## How it works

```mermaid
flowchart LR
    subgraph Sender["Sending vehicle (V2X module)"]
        CAN["CAN bus<br/>speed, brake pressure"] --> Guard{"Sender guard<br/>CAN vs own IMU"}
        GNSS["GNSS time"] --> Time{"Time sanity<br/>vs holdover clock"}
        Guard --> SE["Secure element<br/>ECDSA P-256 sign"]
        Time --> SE
    end
    SE -- "96-byte beacon, 10 Hz" --> Air(("Radio"))
    Air --> Flood
    subgraph Receiver["Receiving vehicle"]
        Flood{"Flood filter<br/>cheap checks first"} --> Sig{"Signature and<br/>certificate"}
        Sig --> Fresh{"Freshness and<br/>replay window"}
        Fresh --> MBD{"Physics checks<br/>(misbehaviour detection)"}
        MBD --> Act["Warn driver / brake"]
    end
    MBD -- "signed report with evidence" --> Auth["Authority<br/>re-checks evidence,<br/>revokes liars"]
    Auth -- "revocation list" --> Sig
```

Two checks run on the sending module, before anything is signed. Four run on every receiver.
The authority re-runs the same physics checks on the evidence attached to each report, so a
report is trusted for what it proves, not for how many cars sent it.

The beacon is 96 bytes: a 17-byte header (type, 8-byte certificate digest, sequence number,
timestamp), 15 bytes of motion data (position, speed, heading, acceleration, event flags) and a
64-byte ECDSA P-256 signature. The full certificate travels in its own frame about once a second,
the way IEEE 1609.2 sends a digest in most messages.

## Defence layers

| Layer | What it checks | Stops |
|---|---|---|
| Signature & certificate check | ECDSA P-256 signature, CA-issued certificate, revocation list | Forged messages from outsiders |
| Freshness & replay window | Generated within 500 ms past to 250 ms future; not a duplicate or out-of-order replay | Replays |
| **Sender guard** | The module confirms a CAN "hard brake" with its own IMU before signing: brake pressure ≥ 60% at more than 3 m/s needs at least 3 m/s² of measured slowing | OBD-dongle / CAN injection: the *signed lie* |
| **Misbehaviour detection** | Physics: limits, brake flag without deceleration, teleporting, speed vs acceleration, no slowdown. Reports from 2 distinct cars within 6 s, **with evidence**, lead to revocation | Hacked modules lying with valid keys |
| **Evidence-checked reports** (part of misbehaviour detection) | Each report is signed and carries the accused car's own signed messages. The authority re-runs the same checks; after 2 provably false reports, the reporter is revoked | Hacked cars framing an honest car with false reports |
| Flood protection | Cheap checks before crypto, per-sender rate limits, new-certificate rate limit, hard-brake frames first (priority bit read before signature check) | Verification-exhaustion floods |
| GNSS time sanity | GNSS time vs a holdover clock; a jump of more than 1 s means GNSS is distrusted | GNSS time spoofing (replay looks fresh, victim gets silenced) |

![Sender guard holding back a fake brake warning from an OBD dongle](docs/screenshots/sender-guard.jpg)

## The eight attacks

| # | Attack | Attacker | Signatures only | TrustLayer |
|---|---|---|---|---|
| 1 | Forged hard brake | Outsider with a radio | Blocked (bad signature) | Blocked: signature |
| 2 | Replay of a recorded brake | Outsider | Harm: cars brake for nothing | Blocked: freshness |
| 3 | GNSS time spoof + replay | Outsider with a GNSS spoofer | Harm: victim silenced and deaf | Blocked: GNSS time sanity |
| 4 | Junk flood during a real brake | Outsider | Harm: real warning 1.3 s late | Blocked: flood filter, 0 ms delay |
| 5 | OBD dongle fakes a brake | Device inside Car 2 | Harm: 4 cars brake | Blocked: sender guard |
| 6 | Hacked module: fake brake | Car 3's firmware, real key | Harm | Blocked: physics, Car 3 revoked |
| 7 | Hacked module: ghost car | Car 4's firmware, real key | Harm | Blocked: teleport check, Car 4 revoked |
| 8 | False reports against an honest car | Hacked Cars 5 and 6 | Harm: innocent Car 2 revoked | Blocked: evidence re-checked, liars revoked |

Attack 5 also shows why detection alone isn't enough: with signatures plus misbehaviour detection
but no sender guard, the fake brakes stop, but the innocent owner of Car 2 gets revoked.

![False reports refused: the authority re-checks the evidence and revokes the liars](docs/screenshots/framing-blocked.png)

## Fleet learning

The same trust problem applies to collective learning: a record can be validly signed and still be
poison. The fleet side has a device registry, per-record signatures, per-vehicle hash chains,
label-consistency screening against the trusted model, per-vehicle contribution caps, quarantine,
an on-demand stored-record audit, signed release manifests and anti-rollback.

In the demo, one compromised car uploads 200 pedestrian scenes labelled "empty road". Without checks,
pedestrian detection in the next model falls from 95% to 35%. With checks, the upload is quarantined
(199 of 240 labels disagree with the fleet model) and detection stays at 97%. A model pushed without
the release key, and an older validly signed model, are both refused by every vehicle.

![Fleet poisoning caught: the upload is quarantined and detection holds](docs/screenshots/fleet-poisoning.jpg)

## What's real and what's simulated

| Real | Simulated |
|---|---|
| ECDSA P-256 signing and verification (`cryptography` / OpenSSL) | Vehicle physics (Intelligent Driver Model), sensors, CAN bus |
| 96-byte binary frames with lat/lon in Indore, 114-byte certificates (115-byte cert frames on the air) | Radio range and propagation |
| UDP packets: the air is `127.0.0.1:47000`, sniffer copies go to `:47001` (console) and `:47002` (director) | Receiver CPU budget (modelled at 400 verifications/s; real crypto cost measured in `docs/BENCHMARK.md`) |
| Attacks: sniffing, impersonation, replay, flood | Physical attacks (OBD dongle, firmware compromise, GNSS spoofer) applied to the sim |
| Detection, reporting, revocation, quarantine, release checks | The perception model (k-nearest-neighbours stand-in for ALICE) |

Measured on a laptop (AMD Ryzen 5 5600H): ECDSA P-256 sign 29 µs, verify 76 µs, and the cheap
pre-check 0.9 µs, about 88 times cheaper than one signature check. See
[docs/BENCHMARK.md](docs/BENCHMARK.md).

## Testing

```bash
.venv/bin/python -m unittest -v      # 466 tests across 29 files, about 2–3 minutes
.venv/bin/python tools/fuzz.py       # 73,000 malformed inputs against the decoders, receiver, authority and fleet ingest
.venv/bin/python tools/mutate.py     # AST mutation testing against trustlayer/
.venv/bin/python tools/bench.py      # crypto speed and simulator tick time on this machine
```

| Check | Result |
|---|---|
| Unit, scenario, abuse, determinism, packet-loss and server stress tests | 466 pass on Python 3.10 to 3.14 (one long soak runs only with `TL_SLOW=1`) |
| Fuzzing | 73,000 malformed inputs, 0 crashes |
| Mutation testing (`mbd.py`, `authority.py`) | 117 of 119 mutants killed (98.3%); the other 2 are equivalent |
| Line coverage across `trustlayer/` | 90.1% |
| Red team, all defences on | 17 attacks; 2 bugs found and fixed, the rest documented as limits |
| Packet loss, 10% to 50% | 0 phantom brakes and 0 innocent revocations in the soak run |
| Bugs found by testing | 39, all fixed |

What was tested and what it found: [docs/TEST_REPORT.md](docs/TEST_REPORT.md).

## Layout

```
run.py                  start the server and dashboard
attacker.py             attacker console (second terminal)
start.sh                one-command setup and start
trustlayer/
  crypto.py             keys, raw signatures, certificates, HashedId8
  message.py            96-byte beacon and certificate frame formats, ring-road geometry
  module.py             sender: CAN + IMU + GNSS + secure element, sender guard, time sanity
  receiver.py           receiver pipeline: flood filter, signature, freshness, misbehaviour detection
  mbd.py                physics checks, evidence for reports, report signing
  authority.py          certificate authority, evidence-checked reports, revocation list
  sim.py                world, physics, radio channel, scoring
  attacks.py            radio attacker: sniffer, forge, replay, flood, fuzz
  director.py           runs attacks for the dashboard buttons
  fleet.py              signed record chains, ingest screening, training, signed releases
  server.py             HTTP + Server-Sent Events (standard library only)
dashboard/              index.html, style.css, app.js (no frameworks, works offline)
docs/
  FINDINGS.md           gaps found from public information, and questions to ask
  THREAT_MODEL.md       TARA in ISO/SAE 21434 style, with regulatory mapping and known limits
  DEMO_SCRIPT.md        8-minute talk track and likely questions
  TEST_REPORT.md        what was tested, how, and the 39 bugs testing found
  BENCHMARK.md          measured crypto speed and simulator tick time
  SECURITY_REVIEW.md    code security & robustness review with fix status
  RED_TEAM.md           adversarial red-team report against all defences ON
  MUTATION_TESTING.md   AST mutation testing results
  COVERAGE.md           line coverage summary across trustlayer/
  screenshots/          images used in this README
tests/
  helpers.py            shared helpers: a world on a manual clock, signed beacons
  test_*.py             unit, scenario, edge-case, abuse, fuzz, soak, packet-loss, red-team,
                        mutation, regression and server stress tests
tools/
  fuzz.py               fuzzer for decoders, receiver, authority and fleet ingest
  mutate.py             AST mutation tester using the Python standard library
  bench.py              benchmark
```

## The demo's own security

The dashboard can launch attacks, so it is locked down like any control panel:

- Listens on 127.0.0.1 only, and checks the `Host` header (`127.0.0.1` or `localhost`, stops DNS rebinding).
- Rejects cross-origin browser requests (`Origin` and `Sec-Fetch-Site`), accepts POST commands only as JSON (allowing local CLI tools with no `Origin`), and caps concurrent `/events` streams at 32.
- One request per connection, so a refused request's body can't be read as a second request.
- Size limits, range checks on every number, a Content-Security-Policy (`script-src 'self'`, no framing).
- Uploaded fleet records are checked for shape **after** their signature (when fleet checks are on): a valid signature
  doesn't make a record well-formed.

## Standards it maps to

| Standard | How it relates |
|---|---|
| AIS-230 (draft) | India's V2X standard, including cybersecurity; the target market's rules |
| ISO/SAE 21434 | Vehicle cybersecurity engineering; [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) follows its TARA method |
| UN R155 / R156 | Cybersecurity and software-update management systems |
| IEEE 1609.2 / ETSI TS 103 097 | V2X message security: signatures, certificates, 8-byte certificate digests |
| ETSI TS 103 759 | Misbehaviour reporting |
| Uptane | Signed release metadata and rollback protection, used for model releases |
| DPDP Act 2023 | India's data protection law, relevant to location data and fleet uploads |

## Honest limits

- Physics checks catch inconsistent lies. Consistent slow lies, 0.9 s pulsed fake brakes, gradual
  ghost drifts, and teleports after >2 s of radio silence need multi-second speed checks, onboard
  sensor fusion, and neighbour consensus.
- Report evidence must be an unbroken run of messages (`0.03–0.3 s` apart), so packet loss, `seq`
  gaps, sparse traffic (<2 witnesses in 300 m), or reports spaced >6 s apart can leave a liar
  unrevoked (honest reports with gaps are refused, never held against the reporter).
- Pre-auth hard-brake priority, the global 3/s new-cert quota, and unverified per-sender rate buckets
  can be abused by colluding senders or outsiders; the next step is post-auth rate buckets and a
  per-sender EEBL priority quota.
- GNSS time sanity catches clock offsets over 1 s, not smaller shifts up to 1 s (which slip past
  holdover and widen the replay/future window, e.g. +0.4 s triggers `future` drops).
- Flood protection doesn't beat RF jamming. Detect it and degrade safely.
- The poisoning screen catches crude label flips. Slow poisoning below confidence/share thresholds
  and backdoor triggers need robust aggregation and trigger testing.
- No real product was tested. The findings are hypotheses from public pages.

Safety and real-world gaps found in a review of the code:

- **Low-grip roads.** On ice or a wet road a genuine hard brake may slow the car by only 1–2 m/s².
  The sender guard needs 3 m/s², so it holds back a real warning. In a test with full brake pressure
  and −2.0 m/s² of slowing, 0 of 30 warnings were sent. The simulation can't show this on its own,
  because it derives brake pressure from deceleration (`trustlayer/module.py`).
- **GNSS jumps.** The teleport check flags position jumps over 8 m, and the simulation models only
  0.3 m of GNSS noise. Real jumps after tunnels or between tall buildings can be larger and would
  cause false reports.
- **Permanent revocation.** A revoked car stays revoked; there is no expiry, review or appeal.
- **Dense traffic.** The receiver budget is 400 verifications a second; 100 neighbours at 10 Hz
  need 1,000.
- **New neighbours.** Beacons from senders whose certificate hasn't been learned yet are dropped,
  hard-brake warnings included, and only 3 new certificates are learned per second in total.

## Roadmap: from demo to product

1. **Downgrade, don't drop.** The sender guard marks an unconfirmed hard brake instead of holding it,
   uses ABS/ESC activity and wheel slip as extra evidence, and gates only automatic braking. Thresholds
   calibrated on low-grip test data, with ISO 26262 and SOTIF analysis.
2. **Staged revocation.** Local distrust, then a time-limited quarantine at the misbehaviour authority,
   human review, and a re-enrolment path.
3. **Real-world inputs.** GNSS quality flags and IMU dead-reckoning around tunnels; checks that need
   repeated violations before reporting.
4. **Throughput.** Verify-on-demand (hard brakes and cars ahead first), full certificates in hard-brake
   frames, and limits sized to the measured hardware.
5. **Pseudonym certificates** that rotate, with only the authority able to link them for revocation.
6. **Field validation.** Shadow mode (log only) on a test fleet, false alarms per 1,000 km, then enforcement.
7. **Port** the rules and tests to C or Rust in the module firmware, with crypto in the secure element.

## Author

Harshit Rajput, cybersecurity engineer. GitHub: [@securewithharshitrajput](https://github.com/securewithharshitrajput).
