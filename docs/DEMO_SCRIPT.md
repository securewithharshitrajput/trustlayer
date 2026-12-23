# Demo script (about 8 minutes)

Before the interview: run `.venv/bin/python run.py`, open http://127.0.0.1:8765, press **Reset road**,
and clear the **Results** tab. Keep a second terminal open in the project folder for `attacker.py`.

**Easiest way to run it:** press **Guided demo** (or `G`). It walks through every step below in order,
shows what to say, and runs each step for you: `R` (or the button) runs it, `→` moves on, `←` goes
back. A presentation clicker works too. Each step waits for the previous attack to finish.

## 0. Opening (30 s)

> "Your V2X module already signs messages in a secure element, which is the right foundation.
> But a signature proves **who** sent a message, not that it is **true**. I built TrustLayer to show
> the gap and how to close it, for both V2V and collective learning."

## 1. Baseline (30 s)

Preset **No security**. Press **Real emergency brake · Car 1**.

> "Car 1 brakes hard. Every car behind gets the warning in under 100 ms. That's V2V working.
> The attacker's radio, top right, has just recorded that warning."

## 2. Outsider attacks (90 s)

- **No security → Forged hard brake.** Five cars (Cars 2–6) brake for nothing.
- **Signatures only → Forged hard brake.** Blocked: bad signature. "This is what your secure element gives you."
- **Signatures only → Replay recorded brake.** Cars brake again: the signature is valid because it's a real message.
- **TrustLayer → Replay.** Blocked: stale.

*Optional, from the terminal:* `.venv/bin/python attacker.py forge`, with `.venv/bin/python attacker.py sniff` in another window.
Real packets on the air.

## 3. The signed lie (2 min): the key scene

- **Signatures only → OBD dongle fakes brake · Car 2.** Four cars brake for nothing, **with valid signatures**.
  > "A cheap OBD dongle injects brake-pressure frames. Your module reads the bus and signs what it reads.
  > The secure element can't help: the key is fine, the input is a lie."
- Turn on **Signatures + misbehaviour detection only**, run it again. No phantom brakes, **but innocent Car 2 is revoked**.
  > "Detecting it at the receiver works, but your customer loses V2V because of a dongle."
- **TrustLayer → same attack.** Car 2 shows **GUARD HELD**: its own IMU says it isn't braking, so it never signs the warning.
  > "Your module already has a 6-axis IMU. This check is almost free."
- **TrustLayer → Hacked module: fake brake · Car 3**, then **ghost car · Car 4**. Caught by physics
  (speed vs acceleration, teleport), reported by two cars, revoked fleet-wide.

## 3b. Abusing the defence (45 s)

- **Signatures only → Hacked cars frame Car 2.** Car 5 and Car 6 run hacked firmware and report
  honest Car 2, attaching Car 2's real signed messages as "evidence". Car 2 is revoked.
  > "Reporting is itself a weapon. If the authority just counts reports, two hacked cars can
  > blacklist anyone."
- **TrustLayer → same.** The authority re-runs the physics checks on Car 2's own signed messages.
  They pass, so the reports are provably false, and **Car 5 and Car 6 are revoked instead** (each sends two provably false reports).
  > "A signature proves who sent the report, not that it's true. Same idea, one level up."

## 4. Time and floods (60 s)

- **Signatures only + Freshness only → GNSS spoof + replay · Car 5.** Car 5 is silenced and deaf: its own messages look stale to everyone, and it rejects theirs. The replayed warning itself is refused, because it is older than the last message Car 5 heard from that car.
  > "Freshness depends on time, and your module gets UTC from GNSS."
- **TrustLayer → same.** **SPOOF CAUGHT**: the holdover clock disagrees.
- **Signatures only → Junk flood during real brake.** The real warning arrives far too late (over a second in testing) against a 100 ms budget.
  **TrustLayer → same.** On time.

## 5. Fleet learning (90 s)

Fleet tab. Turn **Fleet trust checks** off, then **Run learning round**, then **Hacked Car 3 uploads mislabelled data**.
Pedestrian detection falls from about 95% to under 50% (35% in testing) **across the whole fleet**.
Reset fleet, turn the checks on, and repeat: Car 3 is flagged and quarantined, and detection stays healthy (about 95%–97%).
Then **Push a tampered model** and **Roll back to old model**: both are refused by all six vehicles.

> "One compromised vehicle shouldn't be able to teach the whole fleet. With collective learning,
> data provenance is a safety feature."

## 6. Close (30 s)

Results tab: the matrix of attacks by defence level. Then open `docs/FINDINGS.md`.

> "Everything here is from your public pages. I haven't touched your systems. These are the
> questions I'd want to answer in my first month."

---

## Likely questions, and short answers

**Why ECDSA P-256?** It's the curve IEEE 1609.2 uses for V2X, and secure elements accelerate it.

**Why not HMAC? It's smaller and faster.** A shared key means anyone who extracts it from one vehicle
can impersonate all of them. Signatures give per-vehicle identity and allow revocation. If bandwidth is
tight, TESLA-style delayed-key MACs are a middle ground.

**Does 96 bytes matter?** The signature alone is 64 bytes. Sending an 8-byte certificate digest in each
message and the full certificate about once a second (as 1609.2 does) keeps beacons small on a busy sidelink.

**Why not just check per-sender timestamps are increasing instead of GNSS time sanity?** It helps, but
pseudonym changes reset per-sender state, and the spoof still makes the victim's own messages look stale
to everyone else. The clock itself has to be trusted.

**Couldn't a smart liar fake a consistent story?** Yes. Physics checks catch inconsistent lies. Consistent
liars need neighbour consensus, which is the next step. Revocation limits the damage to one vehicle.

**What's real and what's simulated?** Real: the cryptography, the 96-byte frames, the UDP packets, the
attacks and the detection logic. Simulated: the vehicles, sensors and radio physics. The receiver CPU
budget is modelled, not measured.

**Couldn't an attacker abuse misbehaviour reports to get honest cars revoked?** Yes, if the authority
counts votes. Here every report is signed by the reporter and carries the accused car's own signed
messages, as an unbroken run so nobody can cherry-pick frames. The authority re-runs the same checks.
If the evidence shows no lie, the report is provably false and, after two such reports, the reporter
is revoked.

**How did you test it?** 504 automated tests across 30 files (unit, scenario, abuse, determinism,
packet-loss soak, server stress, red-team and research tests); the original 466 run on Python 3.10–3.14; mutation testing
(`tools/mutate.py`) killing 98.3% of mutants in `mbd.py` and `authority.py`; 90.1% line coverage; a
fuzzer throwing 73,000 malformed inputs at the frame decoders, receiver, authority, and fleet ingest;
long soak runs with zero false alarms; every attack run live over UDP; and a benchmark. The details
are in `docs/TEST_REPORT.md`.

**What can still beat TrustLayer?** Six main limits remain, all documented in `docs/THREAT_MODEL.md`:
(1) consistent slow lies or 0.9 s pulsed fake brakes (needs multi-second speed checks and sensor
fusion / neighbour consensus); (2) gradual ghost drifts or teleports after >2 s of radio silence;
(3) colluding senders exploiting pre-auth hard-brake priority, the global 3/s new-cert quota, or
unverified per-sender rate buckets; (4) small GNSS clock shifts under 1 s (like +0.4 s) that slip
past holdover and cause real warnings to be dropped; (5) sparse traffic or packet gaps that prevent
a 2-car witness quorum or unbroken evidence; and (6) RF jamming or slow fleet poisoning below the
screen's thresholds.

**What bugs did testing find?** Testing and review found 39 real bugs that were fixed, all listed
in `docs/TEST_REPORT.md`. Highlights include an HTTP request-smuggling bug on refused POSTs,
hash-chain rollback in fleet ingest and missing hash-chain checks in `audit()`, a 60-frame window
bug (`MAX_RUN`) that let a liar frame honest followers, out-of-order replays inside the 500 ms
window, uncorroborated braking under packet loss, a verification cache key ignoring the public key,
and flood checks silently disabled when signatures were turned off.

**Is the demo itself secure?** It listens on 127.0.0.1 only, checks the Host header, rejects
cross-site browser requests via `Origin` and `Sec-Fetch-Site`, accepts POST commands only as JSON
(allowing local CLI tools with no `Origin`), enforces size and range limits, uses one request per
connection, and sets a strict script Content-Security-Policy (`script-src 'self'`, no framing). A
test caught a request-smuggling bug in an earlier version.

**What would you do in your first 90 days?** A formal TARA; the sender guard in firmware; misbehaviour
detection and revocation for AIS-230; GNSS time sanity; lock the engineering port; fuzz the radio
parser; signed, chained records and a release-signing process for ALICE; a privacy review under the DPDP Act.
