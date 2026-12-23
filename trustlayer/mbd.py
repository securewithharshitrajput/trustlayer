"""Misbehaviour detection (MBD): physics checks on validly signed messages, and
the evidence a receiver attaches when it reports a liar.

The same checks run in two places:
  * in every receiver, on each message it hears, and
  * at the authority, on the evidence attached to a report.
Because the checks are deterministic, an honest report always reproduces at the
authority. A false report cannot: the accused vehicle's own signed messages
either show the lie or they don't, and nobody can forge those signatures.

Evidence must be an unbroken run (consecutive sequence numbers, ~100 ms apart).
Otherwise a lying reporter could cherry-pick two real messages a few frames
apart, around a moment the car changed from braking to accelerating, and make
an honest car look inconsistent.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from typing import TYPE_CHECKING

from .message import FLAG_GNSS_REFIX, FLAG_UNCONFIRMED, Beacon, ring_delta

if TYPE_CHECKING:
    from .options import Options

MAX_RUN = 60                # longest hard-brake run kept as evidence (6 s)

# Physics check thresholds. trustlayer.params lists them with units for experiments.
MAX_SPEED = 70.0            # m/s, above any road vehicle
MAX_ACCEL = 12.0            # m/s^2, above what tyres can deliver
EEBL_MIN_DECEL = -2.5       # a hard-brake flag needs at least this much reported deceleration
TELEPORT_M = 8.0            # allowed error between reported and expected displacement
TELEPORT_DT = (0.02, 2.0)   # only compare positions across this gap between messages (s)
SPEED_ACCEL_TOL = 3.0       # allowed gap between claimed acceleration and its own speed change (m/s^2)
B2B_DT = (0.02, 0.35)       # "back-to-back" messages for the speed-vs-accel check (s)
NO_SLOWDOWN_S = 1.0         # after this long of hard braking...
NO_SLOWDOWN_DV = 1.5        # ...speed must have dropped by at least this much (m/s)
REFIX_MAX_M = 50.0          # largest GNSS re-fix jump accepted with refix_tolerance on
REFIX_MIN_GAP_S = 5.0       # at most one accepted re-fix per sender in this time


@dataclass
class Track:
    """What a receiver remembers about one sender."""
    ts: float
    s: float
    speed: float
    accel: float
    eebl: bool
    seq: int = -1
    eebl_since: float | None = None
    eebl_v0: float = 0.0
    frames: tuple[bytes, ...] = ()   # signed frames kept as evidence: the current hard-brake run, or the last frame
    eebl_run: tuple[tuple[float, float], ...] = ()  # (ts, speed) aligned with frames during an eebl run
    refix_ts: float | None = None    # time of the sender's last accepted GNSS re-fix frame


def consecutive(a: int, b: int) -> bool:
    return (b - a) & 0xFFFF == 1


def plausibility(prev: Track | None, b: Beacon, opts: "Options | None" = None) -> tuple[str, str] | None:
    """Physics checks on a validly signed message. Returns (check, detail) on failure.

    `opts` switches on the optional designs in trustlayer.options; None means the demo defaults.
    """
    # A sender that marks its hard brake UNCONFIRMED has said it may not be decelerating
    # much (low grip, or a CAN frame it couldn't verify), so the two checks that assume
    # hard deceleration don't apply. Receivers only warn on such frames, never brake.
    unconfirmed = bool(opts is not None and opts.guard_mode == "downgrade" and b.flags & FLAG_UNCONFIRMED)
    if b.speed > MAX_SPEED or abs(b.accel) > MAX_ACCEL:
        return "limits", f"impossible values: {b.speed:.1f} m/s, {b.accel:+.1f} m/s²"
    if b.eebl and not unconfirmed and b.accel > EEBL_MIN_DECEL:
        return "brake-without-decel", f"hard-brake flag set but reported deceleration is only {b.accel:+.1f} m/s²"
    if prev is None:
        return None
    dt = b.ts - prev.ts
    if TELEPORT_DT[0] <= dt <= TELEPORT_DT[1]:
        disp = ring_delta(b.s, prev.s)
        expected = (b.speed + prev.speed) / 2 * dt
        if abs(disp - expected) > TELEPORT_M and not refix_accepted(prev, b, disp - expected, opts):
            return "teleport", f"position jumped {disp:+.0f} m in {dt * 1000:.0f} ms (expected {expected:+.0f} m)"
    # only on back-to-back messages: across a gap the car may have changed from braking to accelerating
    if B2B_DT[0] <= dt <= B2B_DT[1] and consecutive(prev.seq, b.seq):
        dvdt = (b.speed - prev.speed) / dt
        if abs(dvdt - b.accel) > SPEED_ACCEL_TOL:
            return "speed-vs-accel", f"claims {b.accel:+.1f} m/s² but its own speed changed {dvdt:+.1f} m/s²"
    if (b.eebl and not unconfirmed and prev.eebl_since is not None and b.ts - prev.eebl_since >= NO_SLOWDOWN_S
            and b.speed > prev.eebl_v0 - NO_SLOWDOWN_DV):
        return "no-slowdown", f"hard-brake warning for {b.ts - prev.eebl_since:.1f} s but speed fell only {prev.eebl_v0 - b.speed:.1f} m/s"
    return None


def refix_accepted(prev: Track, b: Beacon, error_m: float, opts: "Options | None") -> bool:
    """With refix_tolerance on, one marked GNSS re-fix jump per sender per REFIX_MIN_GAP_S is allowed."""
    if opts is None or not opts.refix_tolerance or not b.flags & FLAG_GNSS_REFIX:
        return False
    if abs(error_m) > REFIX_MAX_M:
        return False
    return prev.refix_ts is None or b.ts - prev.refix_ts >= REFIX_MIN_GAP_S


def track_after(prev: Track | None, b: Beacon, frame: bytes) -> Track:
    """The track a receiver keeps after accepting frame `b`."""
    t = Track(b.ts, b.s, b.speed, b.accel, b.eebl, b.seq, frames=(frame,))
    t.refix_ts = b.ts if b.flags & FLAG_GNSS_REFIX else (prev.refix_ts if prev is not None else None)
    if b.eebl:
        if prev is not None and prev.eebl and prev.eebl_since is not None:
            t.frames = (prev.frames + (frame,))[-MAX_RUN:]
            if prev.eebl_run:
                t.eebl_run = (prev.eebl_run + ((b.ts, b.speed),))[-MAX_RUN:]
                t.eebl_since, t.eebl_v0 = t.eebl_run[0]
            else:
                t.eebl_since, t.eebl_v0 = prev.eebl_since, prev.eebl_v0
        else:
            t.eebl_since, t.eebl_v0 = b.ts, b.speed
            t.eebl_run = ((b.ts, b.speed),)
    return t


def evidence_for(prev: Track | None, frame: bytes) -> list[bytes]:
    """The signed frames a receiver attaches to a report: everything the check used."""
    return (list(prev.frames) if prev is not None else []) + [frame]


def evidence_problem(beacons: list[Beacon]) -> str | None:
    """Integrity of decoded, signature-checked evidence: an unbroken run, oldest first."""
    if not 1 <= len(beacons) <= MAX_RUN + 1:
        return "wrong amount of evidence"
    for a, b in zip(beacons, beacons[1:]):
        if not consecutive(a.seq, b.seq) or not 0.03 <= b.ts - a.ts <= 0.3:
            return "evidence is not an unbroken run of messages"
    return None


def replay_evidence(beacons: list[Beacon], opts: "Options | None" = None) -> tuple[str, str] | None:
    """Re-run the receiver's checks on the evidence, rebuilding its track exactly."""
    prev: Track | None = None
    for b in beacons[:-1]:
        prev = track_after(prev, b, b"")
    return plausibility(prev, beacons[-1], opts)


def report_body(reporter: bytes, accused: bytes, check: str, evidence: list[bytes]) -> bytes:
    """What a reporter signs: who, whom, which check, and a hash of the evidence."""
    h = hashlib.sha256()
    for f in evidence:
        h.update(len(f).to_bytes(2, "big") + f)
    return b"TLMR1" + reporter + accused + check.encode()[:32].ljust(32, b"\0") + h.digest()
