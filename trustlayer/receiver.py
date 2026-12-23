"""The receiver side: what a vehicle does with every frame it hears.

Defence layers, each switchable from the dashboard:
  sig    Signature and certificate check (what a secure element already enables)
  fresh  Freshness window on generation time + duplicate detection (stops replays)
  mbd    Misbehaviour detection: physics plausibility, local distrust,
         reports to the authority and the revocation list
  flood  Cheap checks before expensive crypto, per-sender rate limits,
         safety-critical frames first

Optional designs from trustlayer.options (UNCONFIRMED warnings, GNSS re-fix
tolerance, holding a new neighbour's hard brakes until its certificate arrives)
are off unless the world is built with them.

Signature checks are real ECDSA. The receiver's CPU is *modelled*: an embedded
V2X receiver can only verify so many signatures a second, and the budget below
makes that limit visible.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .crypto import Certificate, hashed_id8, load_public, verify
from .mbd import Track, consecutive, evidence_for, plausibility, report_body, track_after
from .message import (BEACON_LEN, BODY_LEN, CERT_FRAME_LEN, FLAG_UNCONFIRMED, T_BEACON, T_CERT, Beacon,
                      ahead_distance, decode_cert_frame)
from .options import Options

if TYPE_CHECKING:
    from .authority import Authority

BUDGET_PER_S = 400.0          # modelled signature verifications per second
COST_VERIFY = 1.0
COST_CERT = 4.0               # checking a CA signature and parsing a certificate
COST_LOOKUP = 0.2
QUEUE_CAP = 300
FRESH_PAST_S = 0.5
FRESH_FUTURE_S = 0.25
REACT_RANGE_M = 250.0
NEW_CERTS_PER_S = 3
RATE_PER_S, RATE_BURST = 15.0, 20.0
DISTRUST_S = 10.0
PENDING_TTL_S = 0.4           # hold-for-cert: how long a new sender's hard brake may wait for its certificate
PENDING_SENDERS = 16          # hold-for-cert: unknown senders held at once
PENDING_PER_SENDER = 4
CERT_BYPASS_PER_S = 6         # hold-for-cert: certificates allowed past the new-certificate limit each second

_verify_cache: dict[tuple[bytes, bytes], bool] = {}


def cached_verify(key_obj, body: bytes, sig: bytes, frame: bytes) -> bool:
    pub = bytes(key_obj) if isinstance(key_obj, (bytes, bytearray)) else key_obj.public_bytes(
        Encoding.X962, PublicFormat.CompressedPoint
    )
    ck = (pub, frame)
    hit = _verify_cache.get(ck)
    if hit is None:
        if len(_verify_cache) > 20000:
            _verify_cache.clear()
        hit = _verify_cache[ck] = verify(key_obj, body, sig)
    return hit


@dataclass
class Item:
    data: bytes
    t_air: float
    truth: str          # ground truth for scoring only, never seen by the receiver logic
    origin: str


class Receiver:
    def __init__(self, owner, authority: "Authority", defenses: dict,
                 block: Callable[["Receiver", str, Item], None],
                 react: Callable[["Receiver", bytes, Item, float], None],
                 event: Callable[[str, str], None],
                 warn: Callable[["Receiver", bytes, Item, float], None] | None = None,
                 options: Options | None = None):
        self.owner = owner                  # the Vehicle this receiver belongs to
        self.options = options or Options()
        self._warn = warn
        self.authority = authority
        self.defenses = defenses
        self._block = block
        self._react = react
        self._event = event
        self.queue: deque[Item] = deque()
        self.certs: dict[bytes, Certificate] = {}
        self._keys: dict[bytes, object] = {}
        self.tracks: dict[bytes, Track] = {}
        self._dups: dict[tuple, float] = {}       # recently accepted (sender, seq, time)
        self.distrust: dict[bytes, float] = {}
        self._reported: dict[tuple[bytes, str], float] = {}
        self._buckets: dict[bytes, tuple[float, float]] = {}
        self._new_certs: deque[float] = deque()
        self._pending: dict[bytes, list[Item]] = {}     # hold-for-cert: unknown sender -> its held hard brakes
        self._bypass: deque[float] = deque()
        self.load = 0.0
        self.backlog = 0

    # --------------------------------------------------------------- intake
    def offer(self, item: Item, now: float) -> None:
        d = self.defenses
        if item.data[:1] == bytes([T_BEACON]) and item.data[1:9] == self.owner.module.digest:
            return                                       # our own message echoed back: ignore
        if d.get("flood"):
            kind = item.data[0] if item.data else -1
            if kind == T_BEACON and len(item.data) == BEACON_LEN:
                digest = item.data[1:9]
                if digest not in self.certs:
                    if self.options.unknown_eebl == "hold-for-cert" and item.data[BODY_LEN - 1] & 0x01:
                        return self._hold(item, digest, now)
                    return self._block(self, "flood:unknown-sender", item)
                tokens, t0 = self._buckets.get(digest, (RATE_BURST, now))
                tokens = min(RATE_BURST, tokens + (now - t0) * RATE_PER_S)
                if tokens < 1.0:
                    self._buckets[digest] = (tokens, now)
                    return self._block(self, "flood:rate-limit", item)
                self._buckets[digest] = (tokens - 1.0, now)
                if item.data[BODY_LEN - 1] & 0x01:      # hard-brake frames go first, in arrival order
                    at = 0
                    while at < len(self.queue):
                        head = self.queue[at].data
                        if not (len(head) == BEACON_LEN and head[0] == T_BEACON
                                and head[BODY_LEN - 1] & 0x01):
                            break
                        at += 1
                    self.queue.insert(at, item)
                else:
                    self.queue.append(item)
                return
            if kind == T_CERT and len(item.data) == CERT_FRAME_LEN:
                cert_digest = hashed_id8(item.data[1:])
                if cert_digest in self.certs:
                    return                               # already known, costs nothing
                if cert_digest in self._pending and self._may_bypass(now):
                    self.queue.append(item)              # learn it now, then the hard brakes it was holding
                    self.queue.extend(self._pending.pop(cert_digest))
                    return
                while self._new_certs and now - self._new_certs[0] > 1.0:
                    self._new_certs.popleft()
                if len(self._new_certs) >= NEW_CERTS_PER_S:
                    return self._block(self, "flood:cert-rate", item)
                self._new_certs.append(now)
                self.queue.append(item)
                return
            return self._block(self, "malformed", item)
        if len(self.queue) >= QUEUE_CAP:
            return self._block(self, "queue-overflow", item)
        self.queue.append(item)

    def _hold(self, item: Item, digest: bytes, now: float) -> None:
        """hold-for-cert: keep a new sender's hard-brake frame briefly instead of dropping it.

        Costs no crypto. Bounded per sender and in total, so junk senders can't fill memory."""
        held = self._pending.get(digest)
        if held is None:
            if len(self._pending) >= PENDING_SENDERS:
                return self._block(self, "flood:unknown-sender", item)
            held = self._pending[digest] = []
        if len(held) >= PENDING_PER_SENDER:
            return self._block(self, "flood:unknown-sender", item)
        held.append(item)

    def _may_bypass(self, now: float) -> bool:
        while self._bypass and now - self._bypass[0] > 1.0:
            self._bypass.popleft()
        if len(self._bypass) >= CERT_BYPASS_PER_S:
            return False
        self._bypass.append(now)
        return True

    def _expire_pending(self, now: float) -> None:
        for digest in [d for d, held in self._pending.items() if now - held[0].t_air > PENDING_TTL_S]:
            for item in self._pending.pop(digest):
                self._block(self, "flood:unknown-sender", item)

    # ----------------------------------------------------------- processing
    def process(self, now: float, local_now: float, dt: float) -> None:
        if self._pending:
            self._expire_pending(now)
        budget = BUDGET_PER_S * dt
        used = 0.0
        sig_on = self.defenses.get("sig")
        while self.queue and (used < budget or not sig_on):
            item = self.queue.popleft()
            used += self._handle(item, now, local_now)
        self.load = min(1.0, used / budget) if budget else 0.0
        self.backlog = len(self.queue)
        if len(self.tracks) > 64 or len(self.distrust) > 64:     # junk senders from a flood: forget them
            self.tracks = {d: tr for d, tr in self.tracks.items() if local_now - tr.ts < 10.0}
            self.distrust = {d: until for d, until in self.distrust.items() if until > now}

    def _handle(self, item: Item, now: float, local_now: float) -> float:
        kind = item.data[0] if item.data else -1
        if kind == T_CERT:
            return self._handle_cert(item, local_now)
        if kind != T_BEACON:
            self._block(self, "malformed", item)
            return COST_LOOKUP
        try:
            b = Beacon.decode(item.data)
        except ValueError:
            self._block(self, "malformed", item)
            return COST_LOOKUP
        d = self.defenses
        cost = 0.02
        if d.get("sig"):
            cost = COST_LOOKUP
            if b.digest in self.authority.crl:
                self._block(self, "revoked", item)
                return cost
            cert = self.certs.get(b.digest)
            if cert is None:
                self._block(self, "unknown-cert", item)
                return cost
            if not cert.valid_at(local_now):
                self._block(self, "expired-cert", item)
                return cost
            cost += COST_VERIFY
            if not cached_verify(self._keys[b.digest], b.body(), b.sig, item.data):
                self._block(self, "bad-signature", item)
                return cost
        elif d.get("mbd") and b.digest in self.authority.crl:
            self._block(self, "revoked", item)
            return cost
        prev = self.tracks.get(b.digest)
        if d.get("fresh"):
            age = local_now - b.ts
            if age > FRESH_PAST_S:
                self._block(self, "stale", item)
                return cost
            if age < -FRESH_FUTURE_S:
                self._block(self, "future", item)
                return cost
            key = (b.digest, b.seq, b.ts_ms)
            if key in self._dups or (
                prev is not None and (b.ts < prev.ts or not 0 < ((b.seq - prev.seq) & 0xFFFF) < 0x8000)
            ):
                self._block(self, "replay-duplicate", item)
                return cost
        if d.get("mbd"):
            if self.distrust.get(b.digest, 0.0) > now:
                self._block(self, "mbd:local-distrust", item)
                return cost
            bad = plausibility(prev, b, self.options)
            if bad:
                check, detail = bad
                self.distrust[b.digest] = now + DISTRUST_S
                self.owner.cancel_brake(b.digest)
                self._block(self, "mbd:" + check, item)
                key = (b.digest, check)
                if now - self._reported.get(key, -99.0) > 2.0:
                    self._reported[key] = now
                    sender = self.authority.vehicle_of.get(b.digest, "unknown sender")
                    self._event("detect", f"{self.owner.name} caught {sender} lying ({check}): {detail}. "
                                          f"Reported to authority with its signed messages as evidence.")
                    me = self.owner.module
                    evidence = evidence_for(prev, item.data)
                    sig = me.keys.sign(report_body(me.digest, b.digest, check, evidence))
                    self.authority.report(now, me.digest, b.digest, check, evidence, sig)
                return cost
        # accepted
        if d.get("fresh"):
            self._dups[(b.digest, b.seq, b.ts_ms)] = now
            if len(self._dups) > 400:
                self._dups = {k: t for k, t in self._dups.items() if now - t < 5.0}
        self.tracks[b.digest] = track_after(prev, b, item.data)
        if b.eebl:
            # Wait for a back-to-back frame when MBD is on so speed-vs-accel has run before braking.
            corroborated = (not d.get("mbd")) or (
                prev is not None and 0.02 <= b.ts - prev.ts <= 0.35 and consecutive(prev.seq, b.seq)
            )
            if corroborated:
                gap = ahead_distance(self.owner.s, b.s)
                if 1.0 < gap <= REACT_RANGE_M:
                    if (b.flags & FLAG_UNCONFIRMED and self.options.guard_mode == "downgrade"
                            and self._warn is not None):
                        self._warn(self, b.digest, item, now)     # warn the driver, no automatic braking
                    else:
                        self._react(self, b.digest, item, now)
        return cost

    def learn_cert(self, cert: Certificate) -> None:
        self.certs[cert.digest] = cert
        self._keys[cert.digest] = load_public(cert.public_key)

    def _handle_cert(self, item: Item, local_now: float) -> float:
        # Certificates are always learned in the background; they only cost
        # CPU budget, and only count as blocks, when signature checking is on.
        sig_on = bool(self.defenses.get("sig"))
        try:
            cert = decode_cert_frame(item.data)
        except ValueError:
            if sig_on:
                self._block(self, "malformed", item)
            return COST_LOOKUP if sig_on else 0.02
        if cert.digest in self.certs:
            return COST_LOOKUP if sig_on else 0.02
        if not self.authority.ca.check(cert) or not cert.valid_at(local_now):
            if sig_on:
                self._block(self, "bad-cert", item)
            return COST_CERT if sig_on else 0.02
        self.learn_cert(cert)
        return COST_CERT if sig_on else 0.02
