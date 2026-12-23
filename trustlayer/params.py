"""Every tunable threshold in one place, with its unit and meaning.

The values live as named constants in their own modules, where the code reads
them. This registry says where each one is, and override() changes them for the
length of a `with` block, which is how experiments sweep a threshold:

    from trustlayer import params
    with params.override({"GUARD_IMU_DECEL": -2.0}):
        ...run a scenario...

Overrides apply process-wide while the block runs, so don't run two experiments
with different overrides in parallel threads of one process.
"""
from __future__ import annotations

import importlib
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator


@dataclass(frozen=True)
class Param:
    name: str
    module: str
    unit: str
    layer: str
    meaning: str

    @property
    def value(self):
        return getattr(importlib.import_module(self.module), self.name)


_P = Param
REGISTRY: dict[str, Param] = {p.name: p for p in [
    _P("EEBL_BRAKE_PCT", "trustlayer.module", "%", "sender", "CAN brake pressure that counts as a hard brake"),
    _P("GUARD_IMU_DECEL", "trustlayer.module", "m/s²", "guard", "the module's own IMU must show at least this deceleration"),
    _P("TIME_JUMP_S", "trustlayer.module", "s", "time", "GNSS vs holdover clock disagreement treated as spoofing"),
    _P("IMU_NOISE", "trustlayer.module", "m/s²", "sensor", "IMU noise (standard deviation)"),
    _P("GNSS_NOISE_M", "trustlayer.module", "m", "sensor", "GNSS+IMU fused position noise (standard deviation)"),
    _P("BUDGET_PER_S", "trustlayer.receiver", "verifications/s", "receiver", "modelled signature checks per second"),
    _P("FRESH_PAST_S", "trustlayer.receiver", "s", "fresh", "oldest generation time accepted"),
    _P("FRESH_FUTURE_S", "trustlayer.receiver", "s", "fresh", "furthest-future generation time accepted"),
    _P("REACT_RANGE_M", "trustlayer.receiver", "m", "receiver", "hard brakes further ahead than this are ignored"),
    _P("NEW_CERTS_PER_S", "trustlayer.receiver", "certificates/s", "flood", "new certificates learned per second, all senders together"),
    _P("RATE_PER_S", "trustlayer.receiver", "frames/s", "flood", "per-sender token-bucket refill rate"),
    _P("RATE_BURST", "trustlayer.receiver", "frames", "flood", "per-sender token-bucket size"),
    _P("DISTRUST_S", "trustlayer.receiver", "s", "mbd", "how long a receiver ignores a sender it caught lying"),
    _P("PENDING_TTL_S", "trustlayer.receiver", "s", "flood", "hold-for-cert: how long a new sender's hard brake waits"),
    _P("CERT_BYPASS_PER_S", "trustlayer.receiver", "certificates/s", "flood", "hold-for-cert: certificates allowed past the limit"),
    _P("MAX_SPEED", "trustlayer.mbd", "m/s", "mbd", "highest plausible speed"),
    _P("MAX_ACCEL", "trustlayer.mbd", "m/s²", "mbd", "highest plausible acceleration or deceleration"),
    _P("EEBL_MIN_DECEL", "trustlayer.mbd", "m/s²", "mbd", "a hard-brake flag needs at least this much reported deceleration"),
    _P("TELEPORT_M", "trustlayer.mbd", "m", "mbd", "allowed error between reported and expected displacement"),
    _P("SPEED_ACCEL_TOL", "trustlayer.mbd", "m/s²", "mbd", "allowed gap between claimed acceleration and own speed change"),
    _P("NO_SLOWDOWN_S", "trustlayer.mbd", "s", "mbd", "hard braking this long must show a speed drop"),
    _P("NO_SLOWDOWN_DV", "trustlayer.mbd", "m/s", "mbd", "the speed drop required after NO_SLOWDOWN_S"),
    _P("REFIX_MAX_M", "trustlayer.mbd", "m", "mbd", "refix_tolerance: largest accepted GNSS re-fix jump"),
    _P("REFIX_MIN_GAP_S", "trustlayer.mbd", "s", "mbd", "refix_tolerance: at most one accepted re-fix per sender in this time"),
    _P("REPORTS_TO_REVOKE", "trustlayer.authority", "reporters", "mbd", "distinct reporters needed to revoke"),
    _P("REPORT_WINDOW_S", "trustlayer.authority", "s", "mbd", "reports must fall within this window"),
    _P("FALSE_REPORTS_TO_REVOKE", "trustlayer.authority", "reports", "mbd", "provably false reports before a reporter is revoked"),
    _P("QUARANTINE_S", "trustlayer.authority", "s", "mbd", "staged revocation: length of a first quarantine"),
    _P("STRIKE_WINDOW_S", "trustlayer.authority", "s", "mbd", "staged revocation: a second decision within this is permanent"),
    _P("RADIO_RANGE_M", "trustlayer.sim", "m", "world", "radio range between vehicles"),
    _P("V2V_BRAKE", "trustlayer.sim", "m/s²", "world", "automatic braking applied on a confirmed V2V warning"),
    _P("CAP_SHARE", "trustlayer.fleet", "share", "fleet", "most of a training round one vehicle may supply"),
    _P("FLAG_SHARE", "trustlayer.fleet", "share", "fleet", "share of disagreeing records that quarantines a whole upload"),
]}


def get(name: str):
    return _lookup(name).value


def table() -> list[dict]:
    """All parameters with their current values, for docs and the experiment tool."""
    return [{"name": p.name, "value": p.value, "unit": p.unit, "layer": p.layer, "module": p.module,
             "meaning": p.meaning} for p in REGISTRY.values()]


def parse(pairs: list[str]) -> dict:
    """Turn command-line style "NAME=value" strings into an override dict."""
    out = {}
    for pair in pairs:
        name, sep, raw = pair.partition("=")
        name = name.strip()
        if not sep:
            raise ValueError(f"expected NAME=value, got {pair!r}")
        current = _lookup(name).value
        out[name] = type(current)(float(raw)) if isinstance(current, (int, float)) else raw
    return out


@contextmanager
def override(values: dict) -> Iterator[None]:
    """Set parameters for the duration of the block, then restore them."""
    saved = []
    try:
        for name, value in values.items():
            p = _lookup(name)
            current = p.value
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                raise ValueError(f"{name} must be a number")
            mod = importlib.import_module(p.module)
            saved.append((mod, name, current))
            setattr(mod, name, type(current)(value))
        yield
    finally:
        for mod, name, current in reversed(saved):
            setattr(mod, name, current)


def _lookup(name: str) -> Param:
    try:
        return REGISTRY[name]
    except KeyError:
        raise ValueError(f"unknown parameter {name!r}; see trustlayer.params.REGISTRY") from None
