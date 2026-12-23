"""The sender side: a V2X module fitted to one vehicle.

Like the BNEX V2X module it reads the vehicle bus (CAN), carries its own 6-axis IMU
and GNSS receiver, keeps its signing key in a "secure element" and broadcasts a
signed beacon ten times a second.

Two TrustLayer defences live here:
  * Sender guard  - a hard-brake warning raised from CAN data must be confirmed by
                    the module's own IMU before it is signed and sent.
  * Time sanity   - GNSS time is compared with a local holdover clock, so a GNSS
                    spoofer cannot silently move the module's clock.
"""
from __future__ import annotations

import random
from collections import deque
from typing import TYPE_CHECKING, Callable

from .crypto import KeyPair
from .message import FLAG_EEBL, RING_M, Beacon, encode_cert_frame

if TYPE_CHECKING:
    from .authority import Authority

EEBL_BRAKE_PCT = 60.0         # brake pressure that counts as a hard brake
GUARD_IMU_DECEL = -3.0        # IMU must show at least this deceleration (m/s^2)
TIME_JUMP_S = 1.0             # GNSS vs holdover disagreement that counts as spoofing
IMU_NOISE = 0.15
GNSS_NOISE_M = 0.3            # GNSS+IMU fused position noise


class Module:
    def __init__(self, name: str, index: int, authority: "Authority", defenses: dict,
                 event: Callable[[str, str], None], block: Callable[[str], None], rng: random.Random):
        self.name = name
        self.keys = KeyPair()                 # stays inside the secure element
        self.cert = authority.enrol(name, self.keys.public_bytes)
        self.digest = self.cert.digest
        self.defenses = defenses
        self._event = event
        self._block = block
        self._rng = rng
        self.seq = rng.randrange(0, 0xFFFF)
        self._tick = index * 3                # stagger certificate frames

        # attack state, set by the simulator
        self.gnss_offset = 0.0                # GNSS spoofing moves the clock
        self.can_inject_until = 0.0           # a dongle on the OBD port injecting brake frames
        self.compromise: str | None = None    # firmware owned: "fake-brake" or "ghost"
        self.ghost_s: float | None = None

        # status for the dashboard
        self.spoof_suspected = False
        self.guard_alert_until = 0.0
        self._mismatch_ticks = 0
        self.last_frame: bytes = b""
        self.recent: deque[bytes] = deque(maxlen=4)   # last beacons, as anyone listening heard them

    # ------------------------------------------------------------------ clock
    def local_time(self, wall: float) -> float:
        gnss_time = wall + self.gnss_offset
        holdover = wall  # local oscillator, disciplined by GNSS before any attack
        if self.defenses.get("time") and abs(gnss_time - holdover) > TIME_JUMP_S:
            if not self.spoof_suspected:
                self._event("defend", f"{self.name}: GNSS time jumped {self.gnss_offset:+.0f} s against the holdover clock. "
                                      f"GNSS spoofing suspected, using holdover time.")
                self._block("time:gnss-jump")
            self.spoof_suspected = True
            return holdover
        self.spoof_suspected = False
        return gnss_time

    # --------------------------------------------------------------- sending
    def sense_and_emit(self, wall: float, s: float, v: float, a: float) -> list[tuple[bytes, str]]:
        """Read the bus and sensors, decide on a hard-brake warning, sign, return frames."""
        frames: list[tuple[bytes, str]] = []
        self._tick += 1
        if self._tick % 10 == 0:
            frames.append((encode_cert_frame(self.cert), "genuine"))

        # vehicle bus (CAN): wheel speed and brake pressure
        can_speed = v
        can_brake = min(100.0, max(0.0, -a / 9.0 * 100.0))
        injected = wall < self.can_inject_until
        if injected:
            can_brake = 100.0
        # module's own sensors
        imu_accel = a + self._rng.gauss(0, IMU_NOISE)
        gnss_s = (s + self._rng.gauss(0, GNSS_NOISE_M)) % RING_M

        eebl = can_brake >= EEBL_BRAKE_PCT and can_speed > 3.0
        truth = "can-injection" if (eebl and injected and a > GUARD_IMU_DECEL) else "genuine"

        if eebl and self.defenses.get("guard") and imu_accel > GUARD_IMU_DECEL:
            eebl = False
            self._mismatch_ticks += 1
            self.guard_alert_until = wall + 1.5
            if self._mismatch_ticks == 1:
                self._event("defend", f"{self.name}: sender guard held back a hard-brake warning. CAN says full braking, "
                                      f"own IMU says {imu_accel:+.1f} m/s². Possible CAN bus injection.")
                self._block("guard:can-imu-mismatch")
        elif not eebl:
            self._mismatch_ticks = 0

        rep_s, rep_v, rep_a = gnss_s, can_speed, imu_accel
        if self.compromise == "fake-brake":
            eebl, rep_a, truth = True, -8.0, "compromised"
        elif self.compromise == "ghost":
            if self.ghost_s is None:
                self.ghost_s = (s + 60.0) % RING_M
            eebl, rep_s, rep_v, rep_a, truth = True, self.ghost_s, 0.0, -8.0, "compromised"

        self.seq = (self.seq + 1) & 0xFFFF
        b = Beacon.build(self.digest, self.seq, self.local_time(wall), rep_s, rep_v, rep_a,
                         FLAG_EEBL if eebl else 0)
        b.sig = self.keys.sign(b.body())
        self.last_frame = b.encode()
        self.recent.append(self.last_frame)
        frames.append((self.last_frame, truth if eebl else "genuine"))
        return frames
