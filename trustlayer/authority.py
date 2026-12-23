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

Revocation is permanent by default. With Options(revocation="staged") the first
decision is a quarantine of QUARANTINE_S that lifts on its own; a second decision
within STRIKE_WINDOW_S, or confirm() after a human review, makes it permanent,
and clear() ends a quarantine early. Call tick(now) regularly to lift quarantines.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import threading
from typing import Callable

from .crypto import Certificate, CertificateAuthority, load_public, verify
from .mbd import MAX_RUN, evidence_problem, replay_evidence, report_body
from .message import FLAG_GNSS_REFIX, Beacon
from .options import Options

REPORTS_TO_REVOKE = 2      # distinct reporters needed
REPORT_WINDOW_S = 6.0
FALSE_REPORTS_TO_REVOKE = 2
QUARANTINE_S = 60.0        # staged revocation: length of a first quarantine
STRIKE_WINDOW_S = 600.0    # staged revocation: a second decision within this time is permanent


class Authority:
    def __init__(self, on_event: Callable[[str, str], None] | None = None, defenses: dict | None = None,
                 on_reject: Callable[[str], None] | None = None, options: Options | None = None):
        self.options = options or Options()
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
        self.on_restore: list[Callable[[str, set[bytes]], None]] = []
        self.quarantined: dict[str, float] = {}       # staged: vehicle -> quarantine end
        self._strikes: dict[str, list[float]] = defaultdict(list)
        self.history: list[dict] = []                 # every revocation and quarantine, for experiments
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
                    return self._reject(reporter, vehicle, problem, provably_false and bool(self.defenses.get("sig")), t)
            reports = [r for r in self._reports[vehicle] if abs(t - r[0]) <= REPORT_WINDOW_S]
            reports.append((t, reporter or "unknown reporter", check))
            self._reports[vehicle] = reports
            reporters = sorted({r[1] for r in reports})
            if len(reporters) >= REPORTS_TO_REVOKE:
                checks = sorted({r[2] for r in reports})
                how = "evidence verified" if self.defenses.get("mbd") else "reports counted, evidence not checked"
                self.revoke(vehicle, f"reports from {', '.join(reporters)} ({', '.join(checks)}; {how})", t)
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
        res = replay_evidence(beacons, self.options)
        if res is None and self.options.refix_tolerance and any(b.flags & FLAG_GNSS_REFIX for b in beacons):
            # The receiver may have seen an earlier re-fix that isn't in this evidence, so the
            # evidence can't prove the report false either way. Refuse it without a strike.
            return "evidence inconclusive: it contains a GNSS re-fix", False
        if res is None:
            # Never count a false-report strike when evidence may have been truncated at MAX_RUN.
            return f"{vehicle}'s own signed messages pass every physics check", len(beacons) < MAX_RUN
        if check is not None and res[0] != check:
            return f"evidence shows {res[0]}, not {check}", False
        return None, False

    def _reject(self, reporter: str | None, vehicle: str, why: str, provably_false: bool = False,
                t: float | None = None) -> None:
        self.rejected_reports += 1
        self._on_reject("mbd:report-rejected")
        who = reporter or "an unverified sender"
        self._on_event("defend", f"Authority rejected a report from {who} against {vehicle}: {why}.")
        if (provably_false and reporter and reporter not in self.revoked
                and reporter in self.vehicle_of.values()):
            self.false_reports[reporter] += 1
            if self.false_reports[reporter] >= FALSE_REPORTS_TO_REVOKE:
                self.revoke(reporter, f"filed {self.false_reports[reporter]} provably false misbehaviour reports, "
                                      f"signed with its own key", t)
        return None

    def revoke(self, vehicle: str, reason: str, t: float | None = None) -> None:
        with self._lock:
            if vehicle in self.revoked:
                return
            digests = {d for d, v in self.vehicle_of.items() if v == vehicle}
            self.crl |= digests
            staged = self.options.revocation == "staged" and t is not None
            if staged:
                strikes = [x for x in self._strikes[vehicle] if t - x <= STRIKE_WINDOW_S]
                strikes.append(t)
                self._strikes[vehicle] = strikes
                staged = len(strikes) < 2
            if staged:
                self.quarantined[vehicle] = t + QUARANTINE_S
                self.revoked[vehicle] = "quarantined: " + reason
                self.history.append({"vehicle": vehicle, "kind": "quarantine", "start": t, "end": None})
                self._on_event("revoke", f"Authority quarantined {vehicle} for {QUARANTINE_S:.0f} s: {reason}. "
                                         f"Pending review; a second decision makes it permanent.")
            else:
                self.quarantined.pop(vehicle, None)
                self.revoked[vehicle] = reason
                self.history.append({"vehicle": vehicle, "kind": "revocation", "start": t, "end": None})
                self._on_event("revoke", f"Authority revoked {vehicle}: {reason}. Revocation list pushed to all vehicles.")
            for cb in self.on_revoke:
                cb(vehicle, digests)

    # ------------------------------------------------- staged revocation
    def tick(self, now: float) -> None:
        """Lift quarantines that have run their time (staged revocation only)."""
        with self._lock:
            for vehicle in [v for v, until in self.quarantined.items() if until <= now]:
                self._restore(vehicle, now, "quarantine ended without a second decision")

    def confirm(self, vehicle: str, t: float | None = None) -> None:
        """A human review upholds a quarantine: make it permanent."""
        with self._lock:
            if vehicle in self.quarantined:
                del self.quarantined[vehicle]
                self.revoked[vehicle] = self.revoked[vehicle].replace("quarantined: ", "", 1) + " (confirmed by review)"
                for h in reversed(self.history):
                    if h["vehicle"] == vehicle and h["end"] is None:
                        h["kind"] = "revocation"
                        break
                self._on_event("revoke", f"Review confirmed the quarantine of {vehicle}: now permanently revoked.")

    def clear(self, vehicle: str, now: float) -> None:
        """A human review finds a quarantined vehicle innocent: restore it and forget its strikes."""
        with self._lock:
            if vehicle in self.quarantined:
                self._strikes.pop(vehicle, None)
                self._restore(vehicle, now, "cleared by review")

    def _restore(self, vehicle: str, now: float, why: str) -> None:
        del self.quarantined[vehicle]
        self.revoked.pop(vehicle, None)
        digests = {d for d, v in self.vehicle_of.items() if v == vehicle}
        self.crl -= digests
        for h in reversed(self.history):
            if h["vehicle"] == vehicle and h["end"] is None:
                h["end"] = now
                break
        self._on_event("info", f"Authority restored {vehicle}: {why}.")
        for cb in self.on_restore:
            cb(vehicle, digests)
