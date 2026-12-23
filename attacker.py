"""TrustLayer attacker console: run this in a second terminal during the demo.

Radio attacks use only the air (UDP), like a person with a cheap radio:
    python attacker.py sniff                      watch and decode every broadcast
    python attacker.py forge                      fake hard brake, impersonating the platoon leader
    python attacker.py replay                     record a real hard brake, replay it later
    python attacker.py flood --rate 2500          junk-frame flood
    python attacker.py fuzz --count 20000         malformed frames: does any receiver crash?

Physical attacks are applied to the simulated hardware through the demo server:
    python attacker.py can-inject --car 2         OBD-II dongle injects brake-pressure frames
    python attacker.py hack --car 3 --mode fake-brake|ghost
    python attacker.py gnss --car 5 --offset -30  GNSS spoofer shifts a car's clock
"""
import argparse
import json
import os
import time
import urllib.request

from trustlayer import attacks
from trustlayer.message import BEACON_LEN

SERVER = "http://127.0.0.1:8765"
SNIFF_PORT = 47001


def api(path: str, body: dict | None = None) -> dict:
    """Talk to the demo server. Used only for physical attacks and to tell the
    scoreboard an attack has started; it gives the radio attacks no help."""
    req = urllib.request.Request(SERVER + path, data=json.dumps(body or {}).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=3) as r:
            data = json.load(r)
    except Exception as e:
        try:
            with e:
                data = json.load(e)  # HTTPError carries the JSON body
        except Exception:
            return {"ok": False, "message": f"demo server not reachable ({e})"}
    if isinstance(data, dict) and "message" not in data:
        data["message"] = data.get("error") or str(data)
    return data


def say(text: str) -> None:
    print(f"\033[33m[attacker]\033[0m {text}", flush=True)


def wait_for_traffic(sn: attacks.Sniffer, timeout: float = 5.0) -> bool:
    t_end = time.time() + timeout
    while time.time() < t_end:
        if sn.vehicles():
            return True
        time.sleep(0.1)
    say("No broadcasts heard. Is run.py running?")
    return False


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["sniff", "forge", "replay", "flood", "fuzz", "can-inject", "hack", "gnss"])
    ap.add_argument("--car", type=int, default=None)
    ap.add_argument("--mode", choices=["fake-brake", "ghost"], default="fake-brake")
    ap.add_argument("--rate", type=int, default=2500)
    ap.add_argument("--seconds", type=float, default=6.0)
    ap.add_argument("--offset", type=float, default=-30.0)
    ap.add_argument("--count", type=int, default=20000)
    a = ap.parse_args()

    if a.command in ("can-inject", "hack"):
        name = "can-inject" if a.command == "can-inject" else ("compromise-fake" if a.mode == "fake-brake" else "compromise-ghost")
        say(api("/api/attack", {"name": name, "car": a.car})["message"])
        return
    if a.command == "gnss":
        say(api("/api/gnss", {"car": a.car or 5, "offset": a.offset})["message"])
        return

    try:
        sn = attacks.Sniffer(SNIFF_PORT)
    except OSError as e:
        say(f"Can't listen on udp://127.0.0.1:{SNIFF_PORT} ({e.strerror}). "
            f"Is another attacker.py already running? Stop it with Ctrl+C first.")
        return
    if a.command == "sniff":
        say("Listening to the air. Ctrl+C to stop.")
        last: dict[bytes, float] = {}

        def show(data, b):
            now = time.time()
            if b.eebl or now - last.get(b.digest, 0) > 1.0:   # one line per car per second, every hard brake
                last[b.digest] = now
                tag = "\033[31mHARD BRAKE\033[0m" if b.eebl else "beacon    "
                try:
                    print(f"{tag} from {b.digest.hex()}  seq={b.seq:5d}  s={b.s:6.1f} m  {b.speed * 3.6:5.1f} km/h  "
                          f"accel={b.accel:+5.1f}  {BEACON_LEN} bytes, sig {b.sig[:6].hex()}…", flush=True)
                except BrokenPipeError:          # output piped into head/grep that has exited
                    os._exit(0)
        sn.on_frame = show
        sn.start()
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            return

    sn.start()
    if not wait_for_traffic(sn):
        return
    time.sleep(0.5)
    if a.command == "forge":
        api("/api/score/begin", {"name": "forge"})
        attacks.forge_brake(sn, log=say)
        api("/api/score/end", {"seconds": 3})
    elif a.command == "replay":
        say("Recording: waiting for a real hard brake (press 'Real emergency brake' in the dashboard)...")
        t_end = time.time() + 180
        while not sn.captured and time.time() < t_end:
            time.sleep(0.1)
        if not sn.captured:
            say("No hard brake heard.")
            return
        say("Got one. Holding the recording until it is old and traffic comes back round.")
        api("/api/score/begin", {"name": "replay"})
        attacks.replay(sn, log=say)
        api("/api/score/end", {"seconds": 3})
    elif a.command == "fuzz":
        before = api("/api/health").get("message")
        attacks.fuzz(sn, a.count, log=say)
        time.sleep(1.0)
        after = api("/api/health").get("message")
        if isinstance(before, dict) and isinstance(after, dict):
            say(f"Server still running. Simulator errors: {after['errors'] - before['errors']}; "
                f"frames rejected: {after['rejected'] - before['rejected']}; "
                f"worst tick {after['tick_ms']['worst']} ms.")
        else:
            say(f"Server did not answer after the fuzz: {after}")
    elif a.command == "flood":
        api("/api/score/begin", {"name": "flood"})
        say("Flooding. Press 'Real emergency brake' in the dashboard now to see if the warning still gets through.")
        attacks.flood(sn, a.rate, a.seconds, log=say)
        api("/api/score/end", {"seconds": 2})


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print()
        say("Stopped.")
