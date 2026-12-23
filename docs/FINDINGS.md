# BharatNex: security gaps from public information

Read on 20 December 2026 from bharatnex.com and its product pages (BNEX V2X, ADAS Data
Training System, ADAS Workshop). No BharatNex system was scanned, probed or tested.
Every gap below is a **hypothesis** drawn from what the site says or leaves out.
Present them as questions, not as findings of a breach.

## What they have already got right

Say this first in the interview. It shows you read carefully.

- The V2X module has a **secure element** for "message signing and key storage, as AIS-230 requires".
- The vehicle-bus integration is **listen-only by default** ("zero frames written to any ECU").
- **No VIN** is placed in any V2X message.
- ALICE is a **read-only sidecar** that never sits in the control path.
- They model against ETSI CAM/DENM and SAE J2945/1 message semantics.

## The core insight

> A signature proves **who** sent a message. It does not prove the message is **true**.

Their secure element answers "who". TrustLayer answers "is it true, is it fresh, and should
I act on it?" That is the gap the whole demo is built on.

## Gaps, ranked by impact

| # | What the site says | The gap (hypothesis) | Attack | Fix | In demo |
|---|---|---|---|---|---|
| 1 | Hard-brake warnings are "raised from vehicle data, with no driver action" | The module signs whatever the CAN bus says | A cheap OBD-II dongle injects fake brake-pressure frames. The module raises and **validly signs** an emergency-brake warning | **Sender guard**: cross-check CAN brake data against the module's own IMU before raising a warning | Yes |
| 2 | Signing in the secure element | No public mention of misbehaviour detection or revocation (TRAI expert comments call it essential) | A compromised module lies with a valid signature: fake brake, ghost position. And once reporting exists, hacked cars can file false reports to get honest cars revoked | **Receiver plausibility checks + evidence-based misbehaviour reports + revocation list** | Yes |
| 3 | GNSS supplies "position, heading, UTC time" | Freshness and certificate validity depend on time from GNSS | GNSS spoofing moves a receiver's clock back so an old recorded warning looks fresh. It also makes the victim's own messages look stale to everyone else | **Time sanity**: compare GNSS time with a local holdover clock and distrust jumps | Yes |
| 4 | Density logic for "a hundred nearby vehicles" | About 1,000 signature checks a second must fit a 100 ms safety budget | A junk-frame flood burns the verification CPU so real warnings arrive late | **Cheap checks before crypto**, rate limits, safety-critical frames first | Yes |
| 5 | "Live collective learning"; ALICE trains on the vehicle, models return to the fleet | No public mention of record provenance or poisoning defence | One compromised vehicle uploads mislabelled records and the whole fleet learns it | **Signed, hash-chained latent records**, label-consistency screening, quarantine, per-vehicle caps | Yes |
| 6 | "Validated in simulation before it returns to the fleet" | No public mention of signed releases or rollback protection | Tampered model pushed to vehicles, or an old vulnerable signed model replayed | **Signed release manifest + anti-rollback** (Uptane idea) | Yes |
| 7 | V2C: a hazard is "relayed to vehicles on that route far beyond radio range" | The cloud multiplies one lie to a whole route | One fake hazard report reroutes traffic city-wide | Relay only after corroboration from several independent, unrevoked vehicles | Discussed |
| 8 | CAN is "listen-only **by default**" | Is listen-only enforced in hardware, or is it a firmware setting? | Module firmware compromised over radio, LTE or USB starts writing to the CAN bus: a radio-to-brakes path | Hardware-enforced silent mode (TX not wired, or silent pin strapped), CAN TX gate | Discussed |
| 9 | Engineering port: "USB · analyser, live display and data logger" | Debug interface on a safety device | Firmware dump, key extraction attempts, config change on a parked vehicle or pilot unit | Disable or authenticate in production, signed firmware only, secure debug | Discussed |
| 10 | "The stack is ours top to bottom" | A custom parser reads radio frames from strangers | One malformed frame triggers a memory bug and remote code execution on a device wired to CAN and LTE | Fuzz the parser, verify the signature before deep parsing, memory-safe parsing | Discussed |
| 11 | No VIN in messages | A fixed certificate ID still lets anyone with a radio track a vehicle | Location tracking of a person; DPDP Act exposure | Pseudonym certificates that rotate (the SCMS/ETSI model) | Discussed |
| 12 | Workshop rover: Jetson Orin, ROS 2, drive-by-wire | Default ROS 2 has no authentication | Any laptop on the workshop Wi-Fi can publish brake or steer commands | SROS2, network isolation. **Business idea: add a cybersecurity module to the workshop** | Discussed |

Also worth raising: ALICE is "read-only" by design. The question is whether that is **enforced**
(separate hardware, a VM or a one-way data path), because ALICE has an uplink and runs on an
edge computer near the driving stack.

## Questions to ask them

1. When the module raises a hard-brake warning from CAN data, does it cross-check it with the IMU first?
2. Is listen-only on the CAN transceiver enforced in hardware or in firmware?
3. What is your plan for misbehaviour detection and revocation under AIS-230?
4. How do you handle GNSS time spoofing, given freshness depends on GNSS time?
5. How many signature verifications per second can the module do, and what happens under a flood?
6. In collective learning, do vehicles share latent records or model updates? How are they authenticated?
7. How are models signed before they return to the fleet, and is rollback blocked?
8. Is the USB engineering port disabled or locked on production units?
9. If vehicles report misbehaviour, how does the back end check a report before revoking anyone?
   Counting reports lets two hacked cars blacklist an honest one.

## Regulatory context

- AIS-230 (draft): minimum technical, functional, performance, environmental and **cybersecurity**
  requirements for C-V2X on-board units. Compliance proposed from 1 Oct 2027; fitment mandatory on new
  L, M and N vehicles from 1 Oct 2028. Final notification awaited.
- AIS-189 / AIS-190 (draft): vehicle cybersecurity management and software-update management.
- ISO/SAE 21434: the automotive cybersecurity engineering standard the TARA in `THREAT_MODEL.md` follows.
