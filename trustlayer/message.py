"""On-air frame formats.

A signed V2V beacon is 96 bytes, sized to leave room inside one 127-byte
802.15.4-class frame and to stay small on a congested PC5 sidelink:

    field                      bytes
    type/version                   1
    sender cert digest (HashedId8) 8
    sequence number                2
    generation time (ms, UTC)      6
    latitude, longitude (1e-7 deg) 8
    speed (0.01 m/s)               2
    heading (0.01 deg)             2
    longitudinal accel (0.01 m/s2) 2
    event flags                    1
    ECDSA P-256 signature         64
                                 ---
                                  96

The full 114-byte certificate travels in its own CERT frame about once a second,
the way IEEE 1609.2 sends a digest in most messages and the full certificate only
occasionally.
"""
from __future__ import annotations

import math
import struct
from dataclasses import dataclass

from .crypto import CERT_LEN, SIG_LEN, Certificate

T_BEACON = 0x11
T_CERT = 0x12

FLAG_EEBL = 0x01      # emergency electronic brake light (hard brake warning)
FLAG_HAZARD = 0x02
FLAG_UNCONFIRMED = 0x04   # hard brake the sender's own IMU could not confirm (guard_mode="downgrade")
FLAG_GNSS_REFIX = 0x08    # this frame's position follows a GNSS re-fix (refix_tolerance option)

_HEAD = struct.Struct(">B8sH")
_TAIL = struct.Struct(">iiHHhB")
BODY_LEN = _HEAD.size + 6 + _TAIL.size   # 32
BEACON_LEN = BODY_LEN + SIG_LEN          # 96
CERT_FRAME_LEN = 1 + CERT_LEN            # 115

FIELDS = [  # for the dashboard's byte-budget view
    ("type", 1), ("cert digest", 8), ("seq", 2), ("time", 6), ("lat/lon", 8),
    ("speed", 2), ("heading", 2), ("accel", 2), ("flags", 1), ("signature", 64),
]

# ------------------------------------------------------------------ geometry
# The demo road is a 1 km ring in Indore. Positions on it are sent as real lat/lon.
RING_M = 1000.0
RADIUS_M = RING_M / (2 * math.pi)
LAT0, LON0 = 22.7196, 75.8577
_M_PER_DEG_LAT = 111_320.0
_M_PER_DEG_LON = 111_320.0 * math.cos(math.radians(LAT0))


def ring_to_latlon(s: float) -> tuple[float, float]:
    th = (s % RING_M) / RADIUS_M
    return (LAT0 + RADIUS_M * math.sin(th) / _M_PER_DEG_LAT,
            LON0 + RADIUS_M * math.cos(th) / _M_PER_DEG_LON)


def latlon_to_ring(lat: float, lon: float) -> float:
    north = (lat - LAT0) * _M_PER_DEG_LAT
    east = (lon - LON0) * _M_PER_DEG_LON
    th = math.atan2(north, east) % (2 * math.pi)
    return th * RADIUS_M


def ring_heading(s: float) -> float:
    """Compass heading (deg) of a vehicle driving anticlockwise round the ring."""
    th = (s % RING_M) / RADIUS_M
    return math.degrees(math.atan2(-math.sin(th), math.cos(th))) % 360


def ahead_distance(s_from: float, s_to: float) -> float:
    """How far s_to is ahead of s_from along the direction of travel (0..RING_M)."""
    return (s_to - s_from) % RING_M


def ring_delta(s_new: float, s_old: float) -> float:
    """Signed shortest displacement along the ring."""
    d = (s_new - s_old) % RING_M
    return d - RING_M if d > RING_M / 2 else d


# ------------------------------------------------------------------- beacon
@dataclass
class Beacon:
    digest: bytes
    seq: int
    ts_ms: int
    lat_e7: int
    lon_e7: int
    speed_cms: int
    heading_cdeg: int
    accel_cms2: int
    flags: int
    sig: bytes = b""

    @classmethod
    def build(cls, digest: bytes, seq: int, ts: float, s: float, speed: float, accel: float, flags: int) -> "Beacon":
        lat, lon = ring_to_latlon(s)
        return cls(
            digest=digest,
            seq=seq & 0xFFFF,
            ts_ms=int(ts * 1000) & 0xFFFFFFFFFFFF,
            lat_e7=int(round(lat * 1e7)),
            lon_e7=int(round(lon * 1e7)),
            speed_cms=max(0, min(65535, int(round(speed * 100)))),
            heading_cdeg=int(round(ring_heading(s) * 100)) % 36000,
            accel_cms2=max(-32768, min(32767, int(round(accel * 100)))),
            flags=flags & 0xFF,
        )

    def body(self) -> bytes:
        return (_HEAD.pack(T_BEACON, self.digest, self.seq)
                + self.ts_ms.to_bytes(6, "big")
                + _TAIL.pack(self.lat_e7, self.lon_e7, self.speed_cms, self.heading_cdeg, self.accel_cms2, self.flags))

    def encode(self) -> bytes:
        return self.body() + self.sig

    @classmethod
    def decode(cls, data: bytes) -> "Beacon":
        if len(data) != BEACON_LEN or data[0] != T_BEACON:
            raise ValueError("not a beacon")
        _, digest, seq = _HEAD.unpack_from(data, 0)
        ts_ms = int.from_bytes(data[_HEAD.size:_HEAD.size + 6], "big")
        lat, lon, spd, hdg, acc, flags = _TAIL.unpack_from(data, _HEAD.size + 6)
        return cls(digest, seq, ts_ms, lat, lon, spd, hdg, acc, flags, data[BODY_LEN:])

    # convenient views
    @property
    def ts(self) -> float:
        return self.ts_ms / 1000.0

    @property
    def s(self) -> float:
        return latlon_to_ring(self.lat_e7 / 1e7, self.lon_e7 / 1e7)

    @property
    def speed(self) -> float:
        return self.speed_cms / 100.0

    @property
    def accel(self) -> float:
        return self.accel_cms2 / 100.0

    @property
    def eebl(self) -> bool:
        return bool(self.flags & FLAG_EEBL)


def encode_cert_frame(cert: Certificate) -> bytes:
    return bytes([T_CERT]) + cert.encode()


def decode_cert_frame(data: bytes) -> Certificate:
    if len(data) != CERT_FRAME_LEN or data[0] != T_CERT:
        raise ValueError("not a cert frame")
    return Certificate.decode(data[1:])


def frame_type(data: bytes) -> int:
    return data[0] if data else -1
