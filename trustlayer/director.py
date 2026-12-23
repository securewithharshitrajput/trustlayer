"""Runs one attack end to end and scores it. Used by the dashboard buttons.

Radio attacks (forge, replay, flood) send real UDP frames into the air port,
exactly like attacker.py does from a second terminal. Physical attacks (CAN
injection, hacked module, GNSS spoofing) are applied to the simulated hardware.
"""
from __future__ import annotations

import threading
import time
import traceback

from . import attacks
from .sim import ATTACKS, World

PHYSICAL = {"can-inject", "compromise-fake", "compromise-ghost", "false-report"}


class Director:
    def __init__(self, world: World, sniff_port: int = 47002):
        self.world = world
        self.sniffer = attacks.Sniffer(sniff_port).start()
        self.busy: str | None = None
        self._lock = threading.Lock()
        self._ctl_lock = threading.Lock()
        self._cancel = threading.Event()
        self._thread: threading.Thread | None = None

    def _log(self, text: str) -> None:
        self.world.event("attacker", "Attacker: " + text)

    def launch(self, name: str, car: int | None = None) -> tuple[bool, str]:
        if name not in ATTACKS and name != "real-brake":
            return False, f"unknown attack {name}"
        if name == "real-brake":
            return True, self.world.scenario("real-brake", car)
        with self._ctl_lock:
            if name in ("replay", "gnss-replay") and not self.sniffer.captured:
                return False, "Nothing recorded yet: press 'Real emergency brake' first so the attacker can record it."
            with self._lock:
                if self.busy:
                    return False, f"Wait: '{ATTACKS[self.busy]}' is still running."
                self.busy = name
                cancel = threading.Event()
                self._cancel = cancel
                t = threading.Thread(target=self._run, args=(name, car, cancel), daemon=True)
                self._thread = t
                t.start()
        return True, f"Started: {ATTACKS[name]}"

    def run_blocking(self, name: str, car: int | None = None) -> None:
        if name not in ATTACKS:
            raise ValueError(f"unknown attack {name}")
        with self._lock:
            if self.busy:
                raise RuntimeError(f"Wait: '{ATTACKS[self.busy]}' is still running.")
            self.busy = name
            cancel = threading.Event()
            self._cancel = cancel
            self._thread = None
        self._run(name, car, cancel)

    def cancel(self) -> None:
        with self._lock:
            self._cancel.set()
            t = self._thread
        if t is not None and t.is_alive():
            t.join(timeout=5.0)

    def reset_world(self) -> None:
        with self._ctl_lock:
            self.cancel()
            self.world.build()
            self.sniffer.clear()

    def _run(self, name: str, car: int | None, cancel: threading.Event | None = None) -> None:
        w = self.world
        cancel = cancel or self._cancel
        try:
            if name in PHYSICAL:
                if name == "false-report":          # the liars need a few real messages to misuse
                    victim = w.vehicle(car or 2)
                    for _ in range(30):
                        if len(victim.module.recent) >= 3 or cancel.is_set():
                            break
                        if cancel.wait(0.1):
                            return
                if cancel.is_set():
                    return
                w.scenario(name, car)
                cancel.wait(6.2)
            elif name == "forge":
                w.begin_attack("forge", None)
                attacks.forge_brake(self.sniffer, log=self._log, stop=cancel)
                if not cancel.is_set():
                    w.end_attack_in(3.0)
                    cancel.wait(3.2)
            elif name == "replay":
                w.begin_attack("replay", None)
                attacks.replay(self.sniffer, log=self._log, stop=cancel)
                if not cancel.is_set():
                    w.end_attack_in(3.0)
                    cancel.wait(3.2)
            elif name == "gnss-replay":
                target = w.vehicle(car or 5)
                w.begin_attack("gnss-replay", None)

                def spoof(old):
                    w.spoof_gnss(target.index + 1, old.ts - time.time() - 0.1)

                attacks.replay(self.sniffer, target_digest=target.module.digest, before_send=spoof,
                               log=self._log, stop=cancel)
                if not cancel.is_set():
                    w.end_attack_in(3.0)
                    cancel.wait(3.2)
            elif name == "flood":
                w.begin_attack("flood", None)
                t = threading.Thread(target=attacks.flood, args=(self.sniffer, 2500, 6.0),
                                     kwargs={"log": self._log, "stop": cancel}, daemon=True)
                t.start()
                if cancel.wait(2.0):
                    t.join(timeout=1.0)
                    return
                w.scenario("real-brake", 1)
                t.join(timeout=5.0)
                if not cancel.is_set():
                    w.end_attack_in(1.5)
                    cancel.wait(1.7)
        except Exception as e:      # report it on the dashboard; the server keeps running
            traceback.print_exc()
            w.event("harm", f"Attack script failed: {e}")
        finally:
            with self._lock:
                self.busy = None
                self._thread = None
