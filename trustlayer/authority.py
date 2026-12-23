"""The back-office side of V2X trust: enrolment (certificate authority),
misbehaviour reports and the certificate revocation list (CRL).

In a real deployment these are separate services (an SCMS / ETSI PKI).
Here they are one object so the demo stays small.

Reports are a weapon if the authority believes them blindly: two hacked cars
could get any honest car blacklisted. With misbehaviour detection on, the
authority checks the evidence instead of counting votes:
  * the report is signed by an enrolled, unrevoked vehicle (signature layer),
  * the evidence is the accused vehicle's own signed messages, an unbroken run,
  * re-running the same physics checks on that evidence shows the lie.
A reporter whose validly signed evidence shows no lie has provably lied itself.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import threading
from typing import Callable

from .crypto import Certificate, CertificateAuthority, load_public, verify
from .mbd import MAX_RUN, evidence_problem, replay_evidence, report_body
from .message import Beacon

REPORTS_TO_REVOKE = 2      # distinct reporters needed
REPORT_WINDOW_S = 6.0
FALSE_REPORTS_TO_REVOKE = 2


class Authority:
    def __init__(self, on_event: Callable[[str, str], None] | None = None, defenses: dict | None = None,
                 on_reject: Callable[[str], None] | None = None):
        self.ca = CertificateAuthority()
        self.defenses = defenses if defenses is not None else {"sig": True, "mbd": True}
        self.vehicle_of: dict[bytes, str] = {}
        self._keys: dict[bytes, object] = {}
        self.crl: set[bytes] = set()
        self.revoked: dict[str, str] = {}
        self._reports: dict[str, list[tuple[float, str, str]]] = defaultdict(list)
        self.false_reports: Counter = Counter()
        self.rejected_reports = 0
        self._on_event = on_event or (lambda level, text: None)
        self._on_reject = on_reject or (lambda reason: None)
        self.on_revoke: list[Callable[[str, set[bytes]], None]] = []
        self._lock = threading.RLock()

    def enrol(self, vehicle: str, public_key: bytes) -> Certificate:
        with self._lock:
            if vehicle in self.revoked:
                raise ValueError(f"{vehicle} is revoked")
            key = load_public(public_key)
            cert = self.ca.issue(public_key)
            self.vehicle_of[cert.digest] = vehicle
            self._keys[cert.digest] = key
            return cert

    # ------------------------------------------------------------- reports
    def report(self, t: float, reporter_digest: bytes, accused: bytes, check: str,
               evidence: list[bytes], sig: bytes) -> str | None:
        """Receive a signed misbehaviour report. Returns the vehicle name if it was revoked."""
        with self._lock:
            reporter = self.vehicle_of.get(reporter_digest)
            vehicle = self.vehicle_of.get(accused)
            if vehicle is None or vehicle in self.revoked or vehicle == reporter:
                return None
            if self.defenses.get("sig"):
                if reporter is None or reporter in self.revoked:
                    return self._reject(None, vehicle, "reporter is not an enrolled vehicle")
                if any(not isinstance(f, (bytes, bytearray)) or len(f) > 65535 for f in evidence):
                    return self._reject(None, vehicle, "evidence is not a valid message")
                if not verify(self._keys[reporter_digest], report_body(reporter_digest, accused, check, evidence), sig):
                    return self._reject(None, vehicle, "report signature invalid")
            if len(check.encode()) > 32:
                return self._reject(reporter, vehicle, "check name too long")
            if self.defenses.get("mbd"):
                problem, provably_false = self._check_evidence(accused, vehicle, evidence, check)
                if problem:
                    return self._reject(reporter, vehicle, problem, provably_false and bool(self.defenses.get("sig")))
            reports = [r for r in self._reports[vehicle] if abs(t - r[0]) <= REPORT_WINDOW_S]
            reports.append((t, reporter or "unknown reporter", check))
            self._reports[vehicle] = reports
            reporters = sorted({r[1] for r in reports})
            if len(reporters) >= REPORTS_TO_REVOKE:
                checks = sorted({r[2] for r in reports})
                how = "evidence verified" if self.defenses.get("mbd") else "reports counted, evidence not checked"
                self.revoke(vehicle, f"reports from {', '.join(reporters)} ({', '.join(checks)}; {how})")
                return vehicle
            return None

    def _check_evidence(self, accused: bytes, vehicle: str, evidence: list[bytes],
                        check: str | None = None) -> tuple[str | None, bool]:
        if not 1 <= len(evidence) <= MAX_RUN + 1:
            return "wrong amount of evidence", False
        beacons = []
        for f in evidence:
            try:
                b = Beacon.decode(f)
            except ValueError:
                return "evidence is not a valid message", False
            if b.digest != accused or not verify(self._keys[accused], b.body(), b.sig):
                return f"evidence is not signed by {vehicle}", False
            beacons.append(b)
        problem = evidence_problem(beacons)
        if problem:
            return problem, False
        res = replay_evidence(beacons)
        if res is None:
            # Never count a false-report strike when evidence may have been truncated at MAX_RUN.
            return f"{vehicle}'s own signed messages pass every physics check", len(beacons) < MAX_RUN
        if check is not None and res[0] != check:
            return f"evidence shows {res[0]}, not {check}", False
        return None, False

    def _reject(self, reporter: str | None, vehicle: str, why: str, provably_false: bool = False) -> None:
        self.rejected_reports += 1
        self._on_reject("mbd:report-rejected")
        who = reporter or "an unverified sender"
        self._on_event("defend", f"Authority rejected a report from {who} against {vehicle}: {why}.")
        if (provably_false and reporter and reporter not in self.revoked
                and reporter in self.vehicle_of.values()):
            self.false_reports[reporter] += 1
            if self.false_reports[reporter] >= FALSE_REPORTS_TO_REVOKE:
                self.revoke(reporter, f"filed {self.false_reports[reporter]} provably false misbehaviour reports, "
                                      f"signed with its own key")
        return None

    def revoke(self, vehicle: str, reason: str) -> None:
        with self._lock:
            if vehicle in self.revoked:
                return
            digests = {d for d, v in self.vehicle_of.items() if v == vehicle}
            self.crl |= digests
            self.revoked[vehicle] = reason
            self._on_event("revoke", f"Authority revoked {vehicle}: {reason}. Revocation list pushed to all vehicles.")
            for cb in self.on_revoke:
                cb(vehicle, digests)
