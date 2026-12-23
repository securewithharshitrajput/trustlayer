"""Regression tests for the findings in docs/SECURITY_REVIEW.md.

"Finding N" in a comment is the number of the finding in that review.

Run with:  .venv/bin/python -m unittest tests/test_security_regressions.py -v
"""
from __future__ import annotations

import http.client
import json
import os
import socket
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import attacker  # noqa: E402
from trustlayer import attacks, authority as authority_mod  # noqa: E402
from trustlayer.authority import Authority  # noqa: E402
from trustlayer.crypto import KeyPair  # noqa: E402
from trustlayer.director import Director  # noqa: E402
from trustlayer.fleet import FleetLab, Model, canonical, h  # noqa: E402
from trustlayer.mbd import MAX_RUN, report_body  # noqa: E402
from trustlayer.message import FLAG_EEBL, Beacon  # noqa: E402
from trustlayer.server import App, ThreadingHTTPServer, make_handler  # noqa: E402
from trustlayer.sim import World  # noqa: E402
from tests.helpers import signed_beacon  # noqa: E402


def _start_server():
    w = World(seed=1, udp=False)
    w.start()
    app = App(w, Director(w, sniff_port=0), FleetLab(seed=7))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
    httpd.daemon_threads = True
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return w, app, httpd, httpd.server_address[1]


def _stop_server(w, app, httpd):
    httpd.shutdown()
    httpd.server_close()
    app.director.sniffer.stop()
    w.stop()


class TestFleetRegressions(unittest.TestCase):
    def test_02_upload_inflation_does_not_bypass_contribution_cap(self):
        # Finding 2: one compromised car uploading 1500 diluted/boundary records must not
        # inflate total and dominate the round over 5 honest cars (40 records each).
        f = FleetLab(seed=7)
        batch = []
        for v in f.vehicles:
            if v.name == "Car 3":
                # 250 disagreeing + 1250 agreeing (16.7% <= FLAG_SHARE 25%, so not flagged)
                batch += [v.record(f.centers["pedestrian"], "empty-road", 1) for _ in range(250)]
                batch += [v.record(f.centers["car"], "car", 1) for _ in range(1250)]
            else:
                batch += [v.record(f.centers["car"], "car", 1) for _ in range(40)]
        res = f.ingest(batch)
        car3_accepted = sum(1 for r in f.store if r["v"] == "Car 3")
        # Honest cars sent 200 total; Car 3 must not capture > 100 (or dominate self.store)
        self.assertLessEqual(car3_accepted, 100, f"Car 3 dominated round: {car3_accepted}/{res['accepted']}")

        # Even when Car 3 IS flagged, its oversized upload must not inflate cap for others
        f2 = FleetLab(seed=7)
        b2 = []
        for v in f2.vehicles:
            if v.name == "Car 3":
                b2 += [v.record(f2.centers["pedestrian"], "empty-road", 1) for _ in range(1000)]
                b2 += [v.record(f2.centers["car"], "car", 1) for _ in range(1000)]
            elif v.name == "Car 1":
                b2 += [v.record(f2.centers["car"], "car", 1) for _ in range(200)]
            else:
                b2 += [v.record(f2.centers["car"], "car", 1) for _ in range(40)]
        f2.ingest(b2)
        car1_accepted = sum(1 for r in f2.store if r["v"] == "Car 1")
        self.assertLess(car1_accepted, 150, f"Flagged Car 3 inflated Car 1 cap to {car1_accepted}")

    def test_06_audit_detects_deleted_records_via_hash_chain(self):
        # Finding 6: deleting a record from store leaves remaining records validly signed;
        # audit() must catch the hash-chain break.
        f = FleetLab(seed=7)
        f.run_round()
        self.assertEqual(f.audit(), "clean")
        # Delete a middle record belonging to Car 1
        idx = next(i for i, r in enumerate(f.store) if r["v"] == "Car 1" and r["seq"] == 5)
        del f.store[idx]
        res = f.audit()
        self.assertNotEqual(res, "clean")
        self.assertIn("tampered", res)

    def test_14_install_and_model_from_bytes_validate_inputs(self):
        # Finding 14: malformed manifest, mismatched model.version, or empty points must not crash or bypass.
        f = FleetLab(seed=7)
        v = f.vehicles[0]
        m2 = Model(2, f.seed_points)
        data2 = m2.to_bytes()

        # Missing fields or non-hex sig -> rejected cleanly, no KeyError/ValueError
        for bad_manifest in (
            {},
            {"version": 2, "sha256": h(data2), "note": "n", "sig": "not-hex"},
            {"version": True, "sha256": h(data2), "note": "n", "sig": "00" * 64},
        ):
            out = f._install(v, data2, bad_manifest)
            self.assertTrue(out.startswith("rejected:"), out)
            self.assertEqual(v.installed, 1)

        # Model payload version (0) differs from signed manifest version (2)
        evil = Model(0, f.seed_points).to_bytes()
        manifest = {"version": 2, "sha256": h(evil), "note": "downgrade"}
        manifest["sig"] = f.release_key.sign(
            canonical({k: manifest[k] for k in ("version", "sha256", "note")})
        ).hex()
        out = f._install(v, evil, manifest)
        self.assertTrue(out.startswith("rejected:"), out)
        self.assertEqual(v.installed, 1)

        # Empty or too-small points must raise ValueError in Model.from_bytes (not IndexError in predict)
        bad_model_bytes = canonical({"version": 2, "k": 7, "points": []})
        with self.assertRaises(ValueError):
            Model.from_bytes(bad_model_bytes)


class TestAuthorityRegressions(unittest.TestCase):
    def test_03_oversized_evidence_rejected_without_ecdsa_verify_loop(self):
        # Finding 3: > MAX_RUN + 1 frames must be rejected before running ECDSA verify on each frame.
        auth = Authority()
        acc_kp = KeyPair()
        rep_kp = KeyPair()
        acc_d = auth.enrol("Car 1", acc_kp.public_bytes).digest
        rep_d = auth.enrol("Car 2", rep_kp.public_bytes).digest
        frame = signed_beacon(acc_kp, acc_d, 1, 100.0, speed=80.0)
        evidence = [frame] * (MAX_RUN + 50)
        sig = rep_kp.sign(report_body(rep_d, acc_d, "limits", evidence))

        calls = 0
        orig_verify = authority_mod.verify

        def counting_verify(key, body, s):
            nonlocal calls
            calls += 1
            return orig_verify(key, body, s)

        with mock.patch.object(authority_mod, "verify", side_effect=counting_verify):
            auth.report(100.0, rep_d, acc_d, "limits", evidence, sig)

        # At most 1 verify (for the reporter's signature), never len(evidence) verifies
        self.assertLessEqual(calls, 1)
        self.assertEqual(auth.rejected_reports, 1)

    def test_07_check_binding_length_window_and_revoked_reenrol(self):
        # Finding 7a: check name must match replay_evidence result
        auth = Authority()
        acc_kp = KeyPair()
        r1_kp, r2_kp = KeyPair(), KeyPair()
        acc_d = auth.enrol("Car 1", acc_kp.public_bytes).digest
        r1_d = auth.enrol("Car 2", r1_kp.public_bytes).digest
        r2_d = auth.enrol("Car 3", r2_kp.public_bytes).digest
        # Frame triggers "brake-without-decel", NOT "teleport"
        bad = signed_beacon(acc_kp, acc_d, 1, 10.0, speed=20.0, accel=0.0, flags=FLAG_EEBL)
        for kp, d in ((r1_kp, r1_d), (r2_kp, r2_d)):
            sig = kp.sign(report_body(d, acc_d, "teleport", [bad]))
            auth.report(10.0, d, acc_d, "teleport", [bad], sig)
        self.assertNotIn("Car 1", auth.revoked)

        # Finding 7b: > 32-byte check string must be rejected (cannot smuggle unsigned suffix)
        long_check = "brake-without-decel" + "x" * 30
        sig_long = r1_kp.sign(report_body(r1_d, acc_d, long_check, [bad]))
        before_rej = auth.rejected_reports
        auth.report(10.0, r1_d, acc_d, long_check, [bad], sig_long)
        self.assertEqual(auth.rejected_reports, before_rej + 1)

        # Finding 7c: non-monotonic t (t < r[0] - REPORT_WINDOW_S) must not match stale future report
        sig1 = r1_kp.sign(report_body(r1_d, acc_d, "brake-without-decel", [bad]))
        sig2 = r2_kp.sign(report_body(r2_d, acc_d, "brake-without-decel", [bad]))
        auth.report(100.0, r1_d, acc_d, "brake-without-decel", [bad], sig1)
        auth.report(10.0, r2_d, acc_d, "brake-without-decel", [bad], sig2)
        self.assertNotIn("Car 1", auth.revoked)

        # Finding 7d: already-revoked vehicle must not be re-enrolled
        auth.revoke("Car 1", "confirmed liar")
        with self.assertRaises(ValueError):
            auth.enrol("Car 1", KeyPair().public_bytes)

    def test_13_authority_thread_safety(self):
        # Finding 13: concurrent reports must not drop reports or invoke on_revoke twice.
        for _ in range(10):
            auth = Authority()
            revokes = []
            auth.on_revoke.append(lambda v, d, out=revokes: out.append(v))
            acc_kp = KeyPair()
            acc_d = auth.enrol("Car 1", acc_kp.public_bytes).digest
            reporters = []
            for i in range(4):
                kp = KeyPair()
                d = auth.enrol(f"Car {i + 2}", kp.public_bytes).digest
                reporters.append((kp, d))
            bad = signed_beacon(acc_kp, acc_d, 1, 10.0, speed=80.0)
            barrier = threading.Barrier(4)
            errs = []

            def worker(kp, d):
                try:
                    sig = kp.sign(report_body(d, acc_d, "limits", [bad]))
                    barrier.wait(timeout=5)
                    auth.report(10.0, d, acc_d, "limits", [bad], sig)
                except Exception as exc:
                    errs.append(repr(exc))

            ts = [threading.Thread(target=worker, args=(kp, d)) for kp, d in reporters]
            for t in ts:
                t.start()
            for t in ts:
                t.join(timeout=5)
            self.assertEqual(errs, [])
            self.assertEqual(revokes, ["Car 1"])


class TestServerAndDirectorRegressions(unittest.TestCase):
    def test_05_sse_rejects_cross_origin_and_caps_concurrent_streams(self):
        w, app, httpd, port = _start_server()
        sockets = []
        try:
            # Cross-origin or cross-site SSE must be rejected with 403
            for hdrs in ({"Origin": "http://evil.example"}, {"Sec-Fetch-Site": "cross-site"}):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    c.request("GET", "/events", headers=hdrs)
                    r = c.getresponse()
                    r.read(256)
                    self.assertEqual(r.status, 403, hdrs)
                finally:
                    c.close()

            # Exhaust concurrent SSE cap (must allow >= 20 for existing stress tests, and reject excess)
            for _ in range(40):
                s = socket.create_connection(("127.0.0.1", port), timeout=5)
                s.sendall(b"GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                buf = b""
                deadline = time.monotonic() + 3.0
                while b"\r\n\r\n" not in buf and time.monotonic() < deadline:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                if buf.startswith(b"HTTP/1.1 503"):
                    s.close()
                    break
                self.assertTrue(buf.startswith(b"HTTP/1.1 200"), buf[:80])
                sockets.append(s)
            else:
                self.fail("Server allowed 40+ concurrent /events streams without cap")
        finally:
            for s in sockets:
                s.close()
            _stop_server(w, app, httpd)

    def test_09_partial_post_body_times_out_cleanly(self):
        # Finding 9: partial POST body must not hang the handler thread or httpd.shutdown().
        w, app, httpd, port = _start_server()
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(
                    b"POST /api/defenses HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Content-Length: 1000\r\n\r\n{"
                )
                # Server must time out and close/respond within 5 s
                s.settimeout(5.0)
                buf = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                    if b"\r\n\r\n" in buf:
                        break
            # Server still responsive after timed-out partial POST
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                c.request("GET", "/api/state")
                self.assertEqual(c.getresponse().status, 200)
            finally:
                c.close()
        finally:
            _stop_server(w, app, httpd)

    def test_10_director_run_blocking_checks_busy_and_validates_name(self):
        # Finding 10: run_blocking must reject unknown names and refuse to run when busy.
        w = World(seed=1, udp=False)
        d = Director(w, sniff_port=0)
        try:
            with self.assertRaises(ValueError):
                d.run_blocking("not-an-attack")
            self.assertIsNone(d.busy)

            ok, _ = d.launch("can-inject", 2)
            self.assertTrue(ok)
            with self.assertRaises(RuntimeError):
                d.run_blocking("can-inject", 2)
            # Cleanly cancel so thread doesn't linger
            d.cancel()
            self.assertIsNone(d.busy)
        finally:
            d.sniffer.stop()

    def test_11_reset_cancels_active_director_attack_before_rebuild(self):
        # Finding 11: /api/reset during an active attack must cancel/join the attack thread
        # so the old attack never mutates the freshly reset World.
        w, app, httpd, port = _start_server()
        try:
            ok, _ = app.post("/api/attack", {"name": "can-inject", "car": 2})
            self.assertTrue(ok)
            old_car2 = w.vehicles[1]

            t0 = time.monotonic()
            ok_reset, msg = app.post("/api/reset", {})
            elapsed = time.monotonic() - t0
            self.assertTrue(ok_reset, msg)
            self.assertLess(elapsed, 3.0)
            self.assertIsNone(app.director.busy)
            self.assertIsNot(w.vehicles[1], old_car2)
            self.assertIsNone(w.window)
        finally:
            _stop_server(w, app, httpd)

    def test_12_health_endpoint_thread_safe_against_blocks_mutation(self):
        # Finding 12: polling /api/health while w.blocks mutates under w.lock must not raise RuntimeError.
        w = World(seed=1, udp=False)
        d = Director(w, sniff_port=0)
        app = App(w, d, FleetLab(seed=7))
        stop = threading.Event()
        errs = []

        def mutator():
            i = 0
            while not stop.is_set():
                with w.lock:
                    w.blocks[f"dyn:{i % 200}"] += 1
                    if i % 200 == 199:
                        w.blocks.clear()
                i += 1

        mt = threading.Thread(target=mutator, daemon=True)
        mt.start()
        try:
            for _ in range(300):
                ok, res = app.post("/api/health", {})
                self.assertTrue(ok, res)
                self.assertIn("rejected", res)
        except Exception as exc:
            errs.append(repr(exc))
        finally:
            stop.set()
            mt.join(timeout=5)
            d.sniffer.stop()
        self.assertEqual(errs, [])


class TestAttackCrashRegressions(unittest.TestCase):
    def test_08_sniffer_bounds_latest_and_platoon_leader_fast(self):
        # Finding 8: flood of distinct digests must keep Sniffer.latest bounded and platoon_leader fast.
        sn = attacks.Sniffer(0).start()
        kp = KeyPair()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                now = time.time()
                for i in range(300):
                    digest = i.to_bytes(8, "big")
                    frame = signed_beacon(kp, digest, 1, now, s=(i * 3.0) % 1000.0)
                    s.sendto(frame, ("127.0.0.1", sn.port))
            # Wait briefly for sniffer thread to drain UDP buffer
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and len(sn.latest) < 50:
                time.sleep(0.02)
            self.assertLessEqual(len(sn.latest), 128)
            t0 = time.monotonic()
            leader = sn.platoon_leader()
            self.assertIsNotNone(leader)
            self.assertLess(time.monotonic() - t0, 0.5)
        finally:
            sn.stop()

    def test_17_flood_zero_seconds_no_zerodivision(self):
        # Finding 17 (Low crash): seconds=0 must not raise ZeroDivisionError.
        sn = attacks.Sniffer(0)
        try:
            sent = attacks.flood(sn, rate=100, seconds=0, log=lambda *_: None)
            self.assertEqual(sent, 0)
        finally:
            sn.stop()

    def test_19_attacker_api_handles_403_json_without_keyerror(self):
        # Finding 19 (Low crash): 403/404 JSON {"error": ...} without "message" must not raise KeyError.
        from http.server import BaseHTTPRequestHandler

        class ErrorHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = json.dumps({"error": "bad Host header"}).encode()
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), ErrorHandler)
        srv.daemon_threads = True
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            with mock.patch.object(attacker, "SERVER", url):
                res = attacker.api("/api/attack", {"name": "can-inject"})
                self.assertIn("message", res)
                self.assertIn("bad Host header", res["message"])

                with mock.patch.object(sys, "argv", ["attacker.py", "can-inject"]), \
                     mock.patch.object(attacker, "say") as mocked_say:
                    attacker.main()
                    mocked_say.assert_called_once()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
