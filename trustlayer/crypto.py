"""Real cryptography for TrustLayer: ECDSA P-256 keys, raw 64-byte signatures,
compact certificates and IEEE 1609.2-style 8-byte certificate digests (HashedId8).

P-256 is used because it is the curve IEEE 1609.2 (the V2X security standard) uses.
"""
from __future__ import annotations

import hashlib
import struct
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

CURVE = ec.SECP256R1()
SIG_LEN = 64
PUB_LEN = 33  # compressed point


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hashed_id8(data: bytes) -> bytes:
    """Low-order 8 bytes of SHA-256, as IEEE 1609.2 uses to name a certificate."""
    return sha256(data)[-8:]


class KeyPair:
    def __init__(self, private_key: ec.EllipticCurvePrivateKey | None = None):
        self._priv = private_key or ec.generate_private_key(CURVE)
        self.public = self._priv.public_key()

    @property
    def public_bytes(self) -> bytes:
        return self.public.public_bytes(Encoding.X962, PublicFormat.CompressedPoint)

    def sign(self, data: bytes) -> bytes:
        r, s = decode_dss_signature(self._priv.sign(data, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def load_public(pub: bytes) -> ec.EllipticCurvePublicKey:
    return ec.EllipticCurvePublicKey.from_encoded_point(CURVE, pub)


def verify(public, data: bytes, sig: bytes) -> bool:
    """Verify a raw r||s signature. `public` is a key object or compressed bytes."""
    if len(sig) != SIG_LEN:
        return False
    try:
        if isinstance(public, (bytes, bytearray)):
            public = load_public(bytes(public))
        der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
        public.verify(der, data, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------------------------------------------------------------- certificates
# Layout (114 bytes):
#   version u8 | public key 33 | valid_from u32 | valid_to u32 | issuer HashedId8 8 | CA signature 64
CERT_BODY = struct.Struct(">B33sII8s")
CERT_LEN = CERT_BODY.size + SIG_LEN


@dataclass(frozen=True)
class Certificate:
    public_key: bytes
    valid_from: int
    valid_to: int
    issuer: bytes
    signature: bytes
    version: int = 1

    def body(self) -> bytes:
        return CERT_BODY.pack(self.version, self.public_key, self.valid_from, self.valid_to, self.issuer)

    def encode(self) -> bytes:
        return self.body() + self.signature

    @property
    def digest(self) -> bytes:
        return hashed_id8(self.encode())

    @classmethod
    def decode(cls, data: bytes) -> "Certificate":
        if len(data) != CERT_LEN:
            raise ValueError("bad certificate length")
        version, pub, vf, vt, issuer = CERT_BODY.unpack(data[: CERT_BODY.size])
        return cls(pub, vf, vt, issuer, data[CERT_BODY.size:], version)

    def valid_at(self, t: float) -> bool:
        return self.valid_from <= t <= self.valid_to


class CertificateAuthority:
    """A minimal enrolment authority that issues vehicle certificates."""

    def __init__(self, name: str = "TrustLayer Demo CA"):
        self.name = name
        self.keys = KeyPair()
        self.id = hashed_id8(self.keys.public_bytes)

    def issue(self, public_key: bytes, lifetime_s: int = 7 * 24 * 3600, now: float | None = None) -> Certificate:
        now = int(now if now is not None else time.time())
        body = CERT_BODY.pack(1, public_key, now - 60, now + lifetime_s, self.id)
        return Certificate(public_key, now - 60, now + lifetime_s, self.id, self.keys.sign(body))

    def check(self, cert: Certificate) -> bool:
        return cert.issuer == self.id and verify(self.keys.public, cert.body(), cert.signature)
