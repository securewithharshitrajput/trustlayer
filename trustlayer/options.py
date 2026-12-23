"""Optional real-world conditions and alternative defence designs.

The defaults reproduce the demo exactly: a dry road, near-perfect GNSS, six cars,
and the defence behaviour shown on the dashboard. Everything here exists for
research: to see where the demo's assumptions break, and to compare a different
design against the default one with numbers instead of opinions.

Conditions (what the world is like):
  vehicles            how many cars share the 1 km ring (2 to 100)
  lanes               lanes on the ring (1 to 8). Cars are spread across them and follow
                      the car ahead in their own lane; radio reaches every lane. More lanes
                      let dense traffic keep moving: 100 cars in one lane is a jam at
                      walking pace, below the 3 m/s at which a hard brake is announced.
  grip                road friction coefficient mu. None means braking is never limited
                      by grip. Ice is about 0.1-0.2, wet asphalt about 0.5, dry about 0.9.
  imu_bias            constant error on the module's accelerometer, m/s^2
  gnss_noise_m        GNSS+IMU position noise in metres (None keeps module.GNSS_NOISE_M)
  gnss_refix_every_s  mean time between GNSS re-fixes per car, e.g. leaving a tunnel.
                      Between re-fixes the dead-reckoned position drifts; at a re-fix
                      it snaps back by about gnss_refix_m in one frame. Re-fixes are at
                      least 10 s apart; frequent small multipath jumps are not modelled.
  gnss_refix_m        size of that correction in metres

Designs (how the defences behave):
  guard_mode       "hold": an unconfirmed hard brake is not sent (demo default).
                   "downgrade": it is sent at once, marked UNCONFIRMED. Receivers warn the
                   driver but don't brake automatically, and skip the two checks that
                   assume a car can always decelerate hard.
  refix_tolerance  senders mark a GNSS re-fix frame, and receivers accept one marked jump
                   of up to REFIX_MAX_M per sender every REFIX_MIN_GAP_S.
  revocation       "permanent": the first decision is final (demo default).
                   "staged": a time-limited quarantine first; a second decision within
                   the strike window, or a human review, makes it permanent.
  unknown_eebl     "drop": hard-brake frames from senders whose certificate isn't known
                   yet are dropped (demo default). "hold-for-cert": they wait briefly for
                   the certificate, which the sender pushes as soon as it starts braking.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, fields, replace

GUARD_MODES = ("hold", "downgrade")
REVOCATION_MODES = ("permanent", "staged")
UNKNOWN_EEBL_MODES = ("drop", "hold-for-cert")


@dataclass(frozen=True)
class Options:
    # conditions
    vehicles: int = 6
    lanes: int = 1
    grip: float | None = None
    imu_bias: float = 0.0
    gnss_noise_m: float | None = None
    gnss_refix_every_s: float | None = None
    gnss_refix_m: float = 20.0
    # designs
    guard_mode: str = "hold"
    refix_tolerance: bool = False
    revocation: str = "permanent"
    unknown_eebl: str = "drop"

    def __post_init__(self) -> None:
        if not isinstance(self.vehicles, int) or not 2 <= self.vehicles <= 100:
            raise ValueError("vehicles must be a whole number from 2 to 100")
        if not isinstance(self.lanes, int) or not 1 <= self.lanes <= 8 or 2 * self.lanes > self.vehicles:
            raise ValueError("lanes must be a whole number from 1 to 8, with at least 2 cars per lane")
        if self.grip is not None and not 0.05 <= self.grip <= 1.2:
            raise ValueError("grip must be None or between 0.05 and 1.2")
        if not -3.0 <= self.imu_bias <= 3.0:
            raise ValueError("imu_bias must be between -3 and 3 m/s^2")
        if self.gnss_noise_m is not None and not 0.0 <= self.gnss_noise_m <= 50.0:
            raise ValueError("gnss_noise_m must be None or between 0 and 50 m")
        if self.gnss_refix_every_s is not None and not 10.0 <= self.gnss_refix_every_s <= 3600.0:
            raise ValueError("gnss_refix_every_s must be None or between 10 and 3600 s")
        if not 0.0 <= self.gnss_refix_m <= 200.0:
            raise ValueError("gnss_refix_m must be between 0 and 200 m")
        if self.guard_mode not in GUARD_MODES:
            raise ValueError(f"guard_mode must be one of {GUARD_MODES}")
        if self.revocation not in REVOCATION_MODES:
            raise ValueError(f"revocation must be one of {REVOCATION_MODES}")
        if self.unknown_eebl not in UNKNOWN_EEBL_MODES:
            raise ValueError(f"unknown_eebl must be one of {UNKNOWN_EEBL_MODES}")
        if not isinstance(self.refix_tolerance, bool):
            raise ValueError("refix_tolerance must be true or false")

    @property
    def is_default(self) -> bool:
        return self == Options()

    def to_dict(self) -> dict:
        return asdict(self)

    def changed(self) -> dict:
        """Only the settings that differ from the demo defaults."""
        base = Options()
        return {f.name: getattr(self, f.name) for f in fields(self) if getattr(self, f.name) != getattr(base, f.name)}

    def with_(self, **changes) -> "Options":
        return replace(self, **changes)

    @classmethod
    def from_dict(cls, data: dict) -> "Options":
        known = {f.name for f in fields(cls)}
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"unknown option(s): {', '.join(sorted(unknown))}")
        return cls(**data)

    @classmethod
    def parse(cls, pairs: list[str]) -> "Options":
        """Build options from command-line style "name=value" strings."""
        types = {f.name: f.type for f in fields(cls)}
        data: dict = {}
        for pair in pairs:
            name, sep, raw = pair.partition("=")
            name = name.strip()
            if not sep or name not in types:
                raise ValueError(f"expected name=value with a known option name, got {pair!r}")
            data[name] = _convert(raw.strip(), types[name])
        return cls.from_dict(data)


def _convert(raw: str, type_name: str):
    if raw.lower() in ("none", "null", ""):
        return None
    if "bool" in type_name:
        if raw.lower() in ("1", "true", "yes", "on"):
            return True
        if raw.lower() in ("0", "false", "no", "off"):
            return False
        raise ValueError(f"expected true or false, got {raw!r}")
    if type_name.startswith("int"):
        return int(raw)
    if "float" in type_name:
        return float(raw)
    return raw
