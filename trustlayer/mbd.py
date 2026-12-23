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

from .message import Beacon, ring_delta

MAX_RUN = 60                # longest hard-brake run kept as evidence (6 s)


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


def consecutive(a: int, b: int) -> bool:
    return (b - a) & 0xFFFF == 1


def plausibility(prev: Track | None, b: Beacon) -> tuple[str, str] | None:
    """Physics checks on a validly signed message. Returns (check, detail) on failure."""
    if b.speed > 70 or abs(b.accel) > 12:
        return "limits", f"impossible values: {b.speed:.1f} m/s, {b.accel:+.1f} m/s²"
    if b.eebl and b.accel > -2.5:
        return "brake-without-decel", f"hard-brake flag set but reported deceleration is only {b.accel:+.1f} m/s²"
    if prev is None:
        return None
    dt = b.ts - prev.ts
    if 0.02 <= dt <= 2.0:
        disp = ring_delta(b.s, prev.s)
        expected = (b.speed + prev.speed) / 2 * dt
        if abs(disp - expected) > 8.0:
            return "teleport", f"position jumped {disp:+.0f} m in {dt * 1000:.0f} ms (expected {expected:+.0f} m)"
    # only on back-to-back messages: across a gap the car may have changed from braking to accelerating
    if 0.02 <= dt <= 0.35 and consecutive(prev.seq, b.seq):
        dvdt = (b.speed - prev.speed) / dt
        if abs(dvdt - b.accel) > 3.0:
            return "speed-vs-accel", f"claims {b.accel:+.1f} m/s² but its own speed changed {dvdt:+.1f} m/s²"
    if b.eebl and prev.eebl_since is not None and b.ts - prev.eebl_since >= 1.0 and b.speed > prev.eebl_v0 - 1.5:
        return "no-slowdown", f"hard-brake warning for {b.ts - prev.eebl_since:.1f} s but speed fell only {prev.eebl_v0 - b.speed:.1f} m/s"
    return None


def track_after(prev: Track | None, b: Beacon, frame: bytes) -> Track:
    """The track a receiver keeps after accepting frame `b`."""
    t = Track(b.ts, b.s, b.speed, b.accel, b.eebl, b.seq, frames=(frame,))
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


def replay_evidence(beacons: list[Beacon]) -> tuple[str, str] | None:
    """Re-run the receiver's checks on the evidence, rebuilding its track exactly."""
    prev: Track | None = None
    for b in beacons[:-1]:
        prev = track_after(prev, b, b"")
    return plausibility(prev, beacons[-1])


def report_body(reporter: bytes, accused: bytes, check: str, evidence: list[bytes]) -> bytes:
    """What a reporter signs: who, whom, which check, and a hash of the evidence."""
    h = hashlib.sha256()
    for f in evidence:
        h.update(len(f).to_bytes(2, "big") + f)
    return b"TLMR1" + reporter + accused + check.encode()[:32].ljust(32, b"\0") + h.digest()
