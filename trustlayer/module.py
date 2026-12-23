"""The sender side: a V2X module fitted to one vehicle.

Like the BNEX V2X module it reads the vehicle bus (CAN), carries its own 6-axis IMU
and GNSS receiver, keeps its signing key in a "secure element" and broadcasts a
signed beacon ten times a second.

Real-world conditions and alternative guard designs from trustlayer.options can be
switched on for experiments; the defaults reproduce the demo.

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
from .message import FLAG_EEBL, FLAG_GNSS_REFIX, FLAG_UNCONFIRMED, RING_M, Beacon, encode_cert_frame
from .options import Options

if TYPE_CHECKING:
    from .authority import Authority

EEBL_BRAKE_PCT = 60.0         # brake pressure that counts as a hard brake
GUARD_IMU_DECEL = -3.0        # IMU must show at least this deceleration (m/s^2)
TIME_JUMP_S = 1.0             # GNSS vs holdover disagreement that counts as spoofing
IMU_NOISE = 0.15
GNSS_NOISE_M = 0.3            # GNSS+IMU fused position noise


class Module:
    def __init__(self, name: str, index: int, authority: "Authority", defenses: dict,
                 event: Callable[[str, str], None], block: Callable[[str], None], rng: random.Random,
                 options: Options | None = None):
        self.name = name
        self.options = options or Options()
        self._authority = authority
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

        # optional real-world conditions (see trustlayer.options)
        self._eebl_prev = False
        self.refixes = 0
        self._dr_error = 0.0                  # dead-reckoning drift since the last GNSS re-fix
        self._drift_rate = 0.0
        self._next_refix: float | None = None
        if self.options.gnss_refix_every_s is not None:
            self._crng = random.Random(rng.random())

    # -------------------------------------------------------------- privacy
    def change_pseudonym(self) -> None:
        """Switch to a fresh key pair and certificate, as pseudonym rotation does.

        Neighbours don't know the new certificate until they hear it."""
        self.keys = KeyPair()
        self.cert = self._authority.enrol(self.name, self.keys.public_bytes)
        self.digest = self.cert.digest
        self.seq = self._rng.randrange(0, 0xFFFF)
        self.recent.clear()
        self._tick = 0                        # the next scheduled certificate frame is a second away

    def _gnss_error(self, wall: float) -> tuple[float, bool]:
        """Position error from tunnel-exit style re-fixes. Returns (error_m, refixed_this_frame)."""
        o = self.options
        if o.gnss_refix_every_s is None:
            return 0.0, False
        if self._next_refix is None:
            self._schedule_refix(wall)
        if wall >= self._next_refix:
            self._dr_error = 0.0              # GNSS is back: the accumulated drift snaps away at once
            self.refixes += 1
            self._schedule_refix(wall)
            return 0.0, True
        self._dr_error += self._drift_rate
        return self._dr_error, False

    def _schedule_refix(self, wall: float) -> None:
        o = self.options
        # A drift big enough to matter builds up over a long dead-reckoning stretch, so re-fixes are
        # at least 10 s apart. Frequent small multipath jumps in city streets are not modelled.
        gap = max(10.0, self._crng.expovariate(1.0 / o.gnss_refix_every_s))
        self._next_refix = wall + gap
        frames = max(1.0, gap / 0.1)
        self._drift_rate = self._crng.choice((-1.0, 1.0)) * o.gnss_refix_m / frames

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
    def sense_and_emit(self, wall: float, s: float, v: float, a: float,
                       a_demand: float | None = None) -> list[tuple[bytes, str]]:
        """Read the bus and sensors, decide on a hard-brake warning, sign, return frames.

        `a` is the car's real acceleration. `a_demand` is what the brakes ask for; it only
        differs from `a` when low grip limits braking (Options.grip), and it is what the
        brake-pressure signal on CAN reflects.
        """
        o = self.options
        frames: list[tuple[bytes, str]] = []
        self._tick += 1
        if self._tick % 10 == 0:
            frames.append((encode_cert_frame(self.cert), "genuine"))

        # vehicle bus (CAN): wheel speed and brake pressure
        can_speed = v
        demand = a if a_demand is None else a_demand
        can_brake = min(100.0, max(0.0, -demand / 9.0 * 100.0))
        injected = wall < self.can_inject_until
        if injected:
            can_brake = 100.0
        # module's own sensors
        imu_accel = a + self._rng.gauss(0, IMU_NOISE)
        if o.imu_bias:
            imu_accel += o.imu_bias
        noise_m = GNSS_NOISE_M if o.gnss_noise_m is None else o.gnss_noise_m
        gnss_s = (s + self._rng.gauss(0, noise_m)) % RING_M
        drift, refixed = self._gnss_error(wall)
        if drift:
            gnss_s = (gnss_s + drift) % RING_M

        eebl = can_brake >= EEBL_BRAKE_PCT and can_speed > 3.0
        truth = "can-injection" if (eebl and injected and a > GUARD_IMU_DECEL) else "genuine"

        unconfirmed = False
        if eebl and self.defenses.get("guard") and imu_accel > GUARD_IMU_DECEL:
            self._mismatch_ticks += 1
            self.guard_alert_until = wall + 1.5
            if o.guard_mode == "downgrade":
                unconfirmed = True               # send it, but say it isn't confirmed
                if self._mismatch_ticks == 1:
                    self._event("defend", f"{self.name}: sender guard marked a hard-brake warning UNCONFIRMED. CAN says "
                                          f"full braking, own IMU says {imu_accel:+.1f} m/s² (low grip or CAN injection). "
                                          f"Neighbours warn their drivers but don't brake automatically.")
                    self._block("guard:downgraded")
            else:
                eebl = False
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

        flags = FLAG_EEBL if eebl else 0
        if unconfirmed and eebl and truth != "compromised":
            flags |= FLAG_UNCONFIRMED
        if refixed and o.refix_tolerance:
            flags |= FLAG_GNSS_REFIX
        self.seq = (self.seq + 1) & 0xFFFF
        b = Beacon.build(self.digest, self.seq, self.local_time(wall), rep_s, rep_v, rep_a, flags)
        b.sig = self.keys.sign(b.body())
        self.last_frame = b.encode()
        self.recent.append(self.last_frame)
        frames.append((self.last_frame, truth if eebl else "genuine"))
        if o.unknown_eebl == "hold-for-cert" and eebl and not self._eebl_prev:
            # Starting a hard brake: push the full certificate right behind the first warning, so a
            # neighbour that doesn't know this pseudonym yet can check it at once (IEEE 1609.2 lets a
            # sender include its certificate instead of the 8-byte digest when that matters).
            frames.append((encode_cert_frame(self.cert), "genuine"))
        self._eebl_prev = eebl
        return frames
