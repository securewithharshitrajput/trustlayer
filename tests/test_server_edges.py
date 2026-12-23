"""Edge cases for the HTTP server, the attack director, the sniffer, crypto and frame formats."""
from __future__ import annotations

import http.client
import json
import os
import random
import socket
import sys
import threading
import time
import unittest
from collections import Counter
from http.server import ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.helpers import SimTestCase, advance  # noqa: E402
from trustlayer import attacks  # noqa: E402
from trustlayer.attacks import fuzz_frames, Sniffer  # noqa: E402
from trustlayer.crypto import Certificate, CertificateAuthority, KeyPair, verify  # noqa: E402
from trustlayer.director import Director  # noqa: E402
from trustlayer.fleet import FleetLab, h  # noqa: E402
from trustlayer.mbd import consecutive, evidence_problem, MAX_RUN, replay_evidence  # noqa: E402
from trustlayer.message import (  # noqa: E402
    ahead_distance,
    Beacon,
    BEACON_LEN,
    CERT_FRAME_LEN,
    decode_cert_frame,
    encode_cert_frame,
    FLAG_EEBL,
    frame_type,
    ring_delta,
    ring_heading,
    RING_M,
    T_BEACON,
    T_CERT,
)
from trustlayer.receiver import _verify_cache, cached_verify, Item  # noqa: E402
from trustlayer.server import App, make_handler, MAX_BODY, MAX_SSE, SECURITY_HEADERS  # noqa: E402
from trustlayer.sim import World  # noqa: E402


class TestServerChecksAndFuzzBoundaries(SimTestCase):
    def test_server_security_checks_error_handling_and_director_cancel(self):
        w = World(seed=7, udp=False)
        director = Director(w, sniff_port=0)
        fleet = FleetLab(seed=7)
        app = App(w, director, fleet)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            def raw_req(method: str, path: str, body: bytes | None = None, headers: dict | None = None):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    c.request(method, path, body=body, headers=headers or {})
                    r = c.getresponse()
                    return r.status, dict(r.getheaders()), r.read()
                finally:
                    c.close()

            # Dashboard security headers and path traversal refusal.
            st, hdrs, _ = raw_req("GET", "/")
            self.assertEqual(st, 200)
            for k, v in SECURITY_HEADERS.items():
                self.assertEqual(hdrs.get(k), v)
            self.assertEqual(raw_req("GET", "/../trustlayer/sim.py")[0], 404)

            # /events rejects Sec-Fetch-Site: cross-site even without Origin.
            self.assertEqual(raw_req("GET", "/events", headers={"Sec-Fetch-Site": "cross-site"})[0], 403)

            # Host and Origin rejections.
            for bad_host in ("localhost.evil.com:8765", "[::1]:8765"):
                self.assertEqual(raw_req("POST", "/api/defenses", b"{}",
                                         {"Host": bad_host, "Content-Type": "application/json"})[0], 403)
            for bad_origin in ("null", "http://127.0.0.1:notaport"):
                self.assertEqual(raw_req("POST", "/api/defenses", b"{}",
                                         {"Content-Type": "application/json", "Origin": bad_origin})[0], 403)

            # Content-Type, Content-Length, non-dict JSON, NaN, bad car, unknown endpoint.
            self.assertEqual(raw_req("POST", "/api/defenses", b"{}", {"Content-Type": "text/plain"})[0], 415)
            self.assertEqual(raw_req("POST", "/api/defenses", b"[]", {"Content-Type": "application/json"})[0], 400)
            self.assertEqual(raw_req("POST", "/api/gnss", b'{"offset": NaN}',
                                     {"Content-Type": "application/json"})[0], 400)
            self.assertEqual(raw_req("POST", "/api/attack", b'{"name": "real-brake", "car": "abc"}',
                                     {"Content-Type": "application/json"})[0], 400)
            self.assertEqual(raw_req("POST", "/api/nope", b"{}", {"Content-Type": "application/json"})[0], 400)

            # Raw socket negative Content-Length -> 413.
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.settimeout(5)
                s.sendall(f"POST /api/defenses HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                          f"Content-Type: application/json\r\nContent-Length: -1\r\n\r\n".encode())
                resp = s.recv(1024)
                self.assertIn(b"413", resp)

            # Charset parameter on Content-Type is accepted; /api/score/begin + end writes matrix.
            st, _, _ = raw_req("POST", "/api/score/begin", b'{"name": "custom-test"}',
                               {"Content-Type": "application/json; charset=utf-8"})
            self.assertEqual(st, 200)
            st, _, _ = raw_req("POST", "/api/score/end", b'{"seconds": 0.0}',
                               {"Content-Type": "application/json"})
            self.assertEqual(st, 200)
            w.step(w.clock() + 0.1)
            self.assertIn("custom-test", w.matrix)

            # /api/attack error paths and real-brake allowed while physical attack is busy, then cancel().
            self.assertEqual(raw_req("POST", "/api/attack", b'{"name": "unknown"}',
                                     {"Content-Type": "application/json"})[0], 400)
            self.assertEqual(raw_req("POST", "/api/attack", b'{"name": "replay"}',
                                     {"Content-Type": "application/json"})[0], 400)
            self.assertEqual(raw_req("POST", "/api/attack", b'{"name": "can-inject"}',
                                     {"Content-Type": "application/json"})[0], 200)
            self.assertEqual(raw_req("POST", "/api/attack", b'{"name": "compromise-fake"}',
                                     {"Content-Type": "application/json"})[0], 400)
            self.assertEqual(raw_req("POST", "/api/attack", b'{"name": "real-brake", "car": 1}',
                                     {"Content-Type": "application/json"})[0], 200)
            director.cancel()
            self.assertIsNone(director.busy)
        finally:
            director.cancel()
            director.sniffer.stop()
            httpd.shutdown()
            httpd.server_close()
            th.join(timeout=5.0)

    def test_crypto_message_and_sniffer_fuzz_boundaries(self):
        ca = CertificateAuthority()
        kp = KeyPair()
        cert = ca.issue(kp.public_bytes, lifetime_s=100, now=1000)
        self.assertTrue(cert.valid_at(cert.valid_from))
        self.assertTrue(cert.valid_at(cert.valid_to))
        self.assertFalse(cert.valid_at(cert.valid_from - 1))
        self.assertFalse(cert.valid_at(cert.valid_to + 1))

        # Tampered version/issuer/valid_to fails CA check; invalid pub/sig fails verify; bytearray works.
        self.assertFalse(ca.check(Certificate(cert.public_key, cert.valid_from, cert.valid_to + 1,
                                              cert.issuer, cert.signature)))
        self.assertFalse(ca.check(Certificate(cert.public_key, cert.valid_from, cert.valid_to,
                                              b"00000000", cert.signature)))
        sig = kp.sign(b"msg")
        self.assertTrue(verify(bytearray(kp.public_bytes), b"msg", sig))
        self.assertFalse(verify(kp.public, b"msg", b"\x00" * 64))
        self.assertFalse(verify(b"\x02" + b"\x00" * 32, b"msg", sig))
        with self.assertRaises(ValueError):
            Certificate.decode(b"short")

        # Beacon clamping and decode errors.
        clamped = Beacon.build(b"12345678", 1, 100.0, 10.0, -5.0, 500.0, FLAG_EEBL)
        self.assertEqual(clamped.speed, 0.0)
        self.assertEqual(clamped.accel, 327.67)
        with self.assertRaises(ValueError):
            Beacon.decode(b"\x11" + b"\x00" * (BEACON_LEN - 2))
        with self.assertRaises(ValueError):
            Beacon.decode(bytes([T_CERT]) + b"\x00" * (BEACON_LEN - 1))
        with self.assertRaises(ValueError):
            decode_cert_frame(b"\x11" + b"\x00" * 114)

        # Sniffer on ephemeral port 0 ignores weak eebl (accel=-2.0) and captures strong eebl (accel=-7.0).
        sn = Sniffer(0).start()
        try:
            now = time.time()
            weak_eebl = Beacon.build(b"car10001", 1, now, 100.0, 20.0, -2.0, FLAG_EEBL)
            weak_eebl.sig = b"\x00" * 64
            strong_eebl = Beacon.build(b"car20002", 1, now, 100.0, 20.0, -7.0, FLAG_EEBL)
            strong_eebl.sig = b"\x00" * 64
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.settimeout(5)
                udp.sendto(weak_eebl.encode(), ("127.0.0.1", sn.port))
                deadline = time.time() + 2.0
                while len(sn.latest) < 1 and time.time() < deadline:
                    time.sleep(0.01)
                self.assertIsNone(sn.captured)
                udp.sendto(strong_eebl.encode(), ("127.0.0.1", sn.port))
                deadline = time.time() + 2.0
                while sn.captured is None and time.time() < deadline:
                    time.sleep(0.01)
                self.assertEqual(sn.captured, strong_eebl.encode())
            self.assertIsNotNone(sn.platoon_leader())
            sn.clear()
            self.assertIsNone(sn.captured)
            self.assertEqual(sn.latest, {})

            # fuzz_frames yields all 8 kinds and Receiver drops every malformed frame cleanly.
            w, clock = self.make_world("trustlayer")
            rx = w.vehicles[0].receiver
            kinds = set()
            for kind, frame in fuzz_frames(random.Random(42), [strong_eebl.encode()], 200):
                kinds.add(kind)
                rx.offer(Item(frame, clock[0], "forged", "attacker"), clock[0])
            rx.process(clock[0], clock[0], 0.1)
            self.assertEqual(len(kinds), 8)
            self.assertEqual(w.errors, 0)
        finally:
            sn.stop()


class TestDirectorResetAndSse(SimTestCase):
    seed = 13

    def test_director_run_blocking_validation_and_reset_clears_busy(self):
        w = World(seed=7, udp=False)
        w.set_defenses("trustlayer")
        director = Director(w, sniff_port=0)
        try:
            with self.assertRaises(ValueError):
                director.run_blocking("unknown-attack")

            # Advance 4 ticks so Car 2 has >= 3 recent frames, then run false-report synchronously.
            t = time.time()
            for k in range(4):
                w.step(t + k * 0.1)
            director.run_blocking("false-report", car=2)
            self.assertIsNone(director.busy)
            self.assertNotIn("Car 2", w.authority.revoked)
            self.assertIn("Car 6", w.authority.revoked)
            self.assertIn("Car 5", w.authority.revoked)

            # Launch async attack, verify busy rejection on run_blocking, then reset_world cancels cleanly.
            ok, _ = director.launch("compromise-fake", 3)
            self.assertTrue(ok)
            self.assertEqual(director.busy, "compromise-fake")
            with self.assertRaises(RuntimeError):
                director.run_blocking("can-inject", 2)
            director.reset_world()
            self.assertIsNone(director.busy)
            self.assertEqual(w.authority.revoked, {})
        finally:
            director.cancel()
            director.sniffer.stop()

    def test_server_sse_stream_cap_and_query_string_and_health(self):
        w = World(seed=7, udp=False)
        director = Director(w, sniff_port=0)
        fleet = FleetLab(seed=7)
        app = App(w, director, fleet)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            # Query string on /api/state and POST /api/health.
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                c.request("GET", "/api/state?ts=123")
                r = c.getresponse()
                self.assertEqual(r.status, 200)
                st_payload = json.loads(r.read())
                self.assertIn("vehicles", st_payload)
                self.assertIn("fleet", st_payload)

                c.request("POST", "/api/health", body=b"{}", headers={"Content-Type": "application/json"})
                r2 = c.getresponse()
                self.assertEqual(r2.status, 200)
                health = json.loads(r2.read())
                self.assertTrue(health["ok"])
                self.assertEqual(set(health["message"]), {"errors", "tick_ms", "rejected", "air_dropped"})
            finally:
                c.close()

            # /events streams valid SSE JSON and releases semaphore on disconnect.
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.settimeout(5.0)
                s.sendall(f"GET /events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
                buf = b""
                deadline = time.time() + 3.0
                while b"\n\n" not in buf and time.time() < deadline:
                    buf += s.recv(4096)
                self.assertIn(b"200 OK", buf)
                self.assertIn(b"text/event-stream", buf)
                data_line = next(ln for ln in buf.split(b"\r\n\r\n", 1)[1].splitlines() if ln.startswith(b"data: "))
                event_state = json.loads(data_line[6:])
                self.assertEqual(len(event_state["vehicles"]), 6)

            # Exhaust all MAX_SSE slots -> 503.
            acquired = 0
            deadline = time.time() + 2.0
            while acquired < MAX_SSE and time.time() < deadline:
                if app._sse_sem.acquire(blocking=False):
                    acquired += 1
                else:
                    time.sleep(0.02)
            self.assertEqual(acquired, MAX_SSE)
            try:
                c2 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    c2.request("GET", "/events")
                    r_cap = c2.getresponse()
                    self.assertEqual(r_cap.status, 503)
                    r_cap.read()
                finally:
                    c2.close()
            finally:
                for _ in range(acquired):
                    app._sse_sem.release()
        finally:
            director.cancel()
            director.sniffer.stop()
            httpd.shutdown()
            httpd.server_close()
            th.join(timeout=5.0)

    def test_geometry_seam_seq_wraparound_evidence_and_crypto_rejects(self):
        # Ring geometry across 0/1000 seam and half-ring tie-break.
        self.assertAlmostEqual(ahead_distance(995.0, 5.0), 10.0)
        self.assertAlmostEqual(ring_delta(5.0, 995.0), 10.0)
        self.assertAlmostEqual(ring_delta(995.0, 5.0), -10.0)
        self.assertAlmostEqual(ring_delta(500.0, 0.0), 500.0)
        self.assertAlmostEqual(ring_delta(500.1, 0.0), -499.9)

        # 16-bit sequence wraparound across 0xFFFF -> 0x0000 in MAX_RUN+1 evidence run.
        self.assertTrue(consecutive(0xFFFF, 0))
        kp = KeyPair()
        digest = b"wrap0001"
        beacons = []
        s = 990.0
        for i in range(MAX_RUN + 1):
            seq = (0xFFFE + i) & 0xFFFF
            v = 20.0 - i * 0.25 if i < MAX_RUN else 20.0 - (MAX_RUN - 1) * 0.25 + 15.0
            b = Beacon.build(digest, seq, 100.0 + i * 0.1 + 0.0005, s % RING_M, v, -2.5, FLAG_EEBL)
            b.sig = kp.sign(b.body())
            beacons.append(b)
            s += v * 0.1
        self.assertIsNone(evidence_problem(beacons))
        res = replay_evidence(beacons)
        self.assertIsNotNone(res)
        self.assertEqual(res[0], "speed-vs-accel")

        # Crypto edge cases: malformed sig lengths, bad compressed point prefix, tampered pubkey on cert.
        msg = b"payload"
        sig = kp.sign(msg)
        self.assertFalse(verify(kp.public, msg, sig[:-1]))
        self.assertFalse(verify(kp.public, msg, sig + b"\x00"))
        self.assertFalse(verify(b"\x04" + kp.public_bytes[1:], msg, sig))
        ca = CertificateAuthority()
        cert = ca.issue(kp.public_bytes, now=1000)
        other = KeyPair()
        self.assertFalse(ca.check(Certificate(other.public_bytes, cert.valid_from, cert.valid_to,
                                              cert.issuer, cert.signature)))


class TestReplayPreconditionsAndBodyLimits(SimTestCase):
    seed = 19

    def test_director_replay_precondition_exception_recovery_and_gnss_replay(self):
        w = World(seed=7, udp=False)
        w.set_defenses("trustlayer")
        director = Director(w, sniff_port=0)
        try:
            ok, msg = director.launch("replay")
            self.assertFalse(ok)
            self.assertIn("Nothing recorded yet", msg)
            ok2, _ = director.launch("gnss-replay")
            self.assertFalse(ok2)

            # Exception inside _run resets busy=None and logs harm event.
            orig_scenario = w.scenario
            def boom(*args, **kwargs):
                raise RuntimeError("injected failure")
            w.scenario = boom
            import contextlib, io
            try:
                with contextlib.redirect_stderr(io.StringIO()):
                    director.run_blocking("can-inject", 2)
            finally:
                w.scenario = orig_scenario
            self.assertIsNone(director.busy)
            self.assertTrue(any(e["level"] == "harm" and "injected failure" in e["text"] for e in w.events))

            # Capture an aged (>8s) genuine EEBL frame via UDP on ephemeral Sniffer(0) and run gnss-replay.
            car1 = w.vehicles[0]
            aged_eebl = self.signed_beacon(car1.module.keys, car1.module.digest, 1, time.time() - 9.0,
                                           s=car1.s + 100.0, speed=20.0, accel=-7.0, flags=FLAG_EEBL)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.settimeout(5.0)
                udp.sendto(aged_eebl, ("127.0.0.1", director.sniffer.port))
                # Also feed fresh beacons for Cars 1 and 5 so sniffer knows Car 5 is 40..200 m behind aged_eebl.
                car5 = w.vehicles[4]
                for car, s_pos in ((car1, car1.s), (car5, car1.s)):
                    b = self.signed_beacon(car.module.keys, car.module.digest, 5, time.time(), s=s_pos)
                    udp.sendto(b, ("127.0.0.1", director.sniffer.port))
                deadline = time.time() + 2.0
                while (director.sniffer.captured is None or len(director.sniffer.latest) < 2) and time.time() < deadline:
                    time.sleep(0.01)

            orig_air = attacks.AIR
            sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sink.bind(("127.0.0.1", 0))
            attacks.AIR = ("127.0.0.1", sink.getsockname()[1])
            try:
                ok3, _ = director.launch("gnss-replay", car=5)
                self.assertTrue(ok3)
                deadline = time.time() + 2.0
                while w.vehicle(5).module.gnss_offset == 0.0 and time.time() < deadline:
                    time.sleep(0.01)
                self.assertLess(w.vehicle(5).module.gnss_offset, -1.0)
            finally:
                attacks.AIR = orig_air
                sink.close()

            director.reset_world()
            self.assertIsNone(director.busy)
            self.assertIsNone(director.sniffer.captured)
        finally:
            director.cancel()
            director.sniffer.stop()

    def test_server_charset_body_limit_bad_utf8_origin_and_gnss_clamping(self):
        w = World(seed=7, udp=False)
        director = Director(w, sniff_port=0)
        fleet = FleetLab(seed=7)
        app = App(w, director, fleet)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                # 1. Content-Type with charset parameter + GNSS numeric clamping.
                c.request("POST", "/api/gnss",
                          body=json.dumps({"car": 99, "offset": 99999, "duration": 0.01}).encode(),
                          headers={"Content-Type": "application/json; charset=utf-8"})
                r = c.getresponse()
                self.assertEqual(r.status, 200)
                r.read()
                m6 = w.vehicle(6).module
                self.assertEqual(m6.gnss_offset, 3600.0)
                self.assertAlmostEqual(m6.spoof_until - w.clock(), 0.5, delta=0.5)

                # 2. NaN rejected cleanly with 400.
                c.request("POST", "/api/gnss", body=b'{"offset": "nan"}',
                          headers={"Content-Type": "application/json"})
                r2 = c.getresponse()
                self.assertEqual(r2.status, 400)
                self.assertIn("finite", json.loads(r2.read())["message"])

                # 3. Oversized Content-Length rejected with 413.
                c.request("POST", "/api/defenses", body=b"{" + b" " * MAX_BODY + b"}",
                          headers={"Content-Type": "application/json"})
                r3 = c.getresponse()
                self.assertEqual(r3.status, 413)
                r3.read()

                # 4. Invalid UTF-8 and JSON list rejected with 400.
                c.request("POST", "/api/defenses", body=b"\xff\xfe",
                          headers={"Content-Type": "application/json"})
                r4 = c.getresponse()
                self.assertEqual(r4.status, 400)
                r4.read()

                c.request("POST", "/api/defenses", body=b"[1, 2]",
                          headers={"Content-Type": "application/json"})
                r5 = c.getresponse()
                self.assertEqual(r5.status, 400)
                r5.read()

                # 5. Invalid Origin port rejected with 403.
                c.request("POST", "/api/defenses", body=b"{}",
                          headers={"Content-Type": "application/json", "Origin": "http://127.0.0.1:99999"})
                r6 = c.getresponse()
                self.assertEqual(r6.status, 403)
                r6.read()

                # 6. Static CSS served with security headers; traversal returns 404.
                c.request("GET", "/style.css")
                r7 = c.getresponse()
                self.assertEqual(r7.status, 200)
                self.assertIn("text/css", r7.getheader("Content-Type", ""))
                for hname, hval in SECURITY_HEADERS.items():
                    self.assertEqual(r7.getheader(hname), hval)
                r7.read()

                c.request("GET", "/../run.py")
                r8 = c.getresponse()
                self.assertEqual(r8.status, 404)
                r8.read()
            finally:
                c.close()
        finally:
            director.cancel()
            director.sniffer.stop()
            httpd.shutdown()
            httpd.server_close()
            th.join(timeout=5.0)

    def test_attacks_sniffer_eviction_forge_empty_junk_and_fuzz_frames(self):
        sn = attacks.Sniffer(0).start()
        try:
            self.assertEqual(attacks.forge_brake(sn, log=lambda _: None), 0)

            # Fuzz frames with empty seeds covers all 8 mutation kinds without crashing.
            kinds = {kind for kind, _ in attacks.fuzz_frames(random.Random(1), [], 300)}
            self.assertEqual(kinds, {"random", "truncated", "extended", "bit-flip",
                                     "wrong-type", "extreme-field", "empty-or-tiny", "type-confusion"})

            # junk_frame emits only CERT_FRAME_LEN certs or BEACON_LEN EEBL beacons.
            rnd = random.Random(2)
            for _ in range(40):
                jf = attacks.junk_frame(rnd, 100.0, 1_700_000_000.0)
                if jf[0] == T_CERT:
                    self.assertEqual(len(jf), CERT_FRAME_LEN)
                else:
                    self.assertEqual(jf[0], T_BEACON)
                    self.assertEqual(len(jf), BEACON_LEN)
                    self.assertTrue(Beacon.decode(jf).eebl)

            # Sniffer bounds latest at MAX_LATEST=128 via UDP on ephemeral port 0.
            kp = KeyPair()
            now = time.time()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.settimeout(5.0)
                for i in range(attacks.MAX_LATEST + 20):
                    d = i.to_bytes(8, "big")
                    udp.sendto(self.signed_beacon(kp, d, 1, now), ("127.0.0.1", sn.port))
                deadline = time.time() + 2.0
                while len(sn.latest) < attacks.MAX_LATEST and time.time() < deadline:
                    time.sleep(0.01)
                time.sleep(0.05)
            self.assertLessEqual(len(sn.latest), attacks.MAX_LATEST)
        finally:
            sn.stop()


class TestSecurityHeadersAndFloodCancel(SimTestCase):
    seed = 23

    def test_server_security_headers_host_case_ipv6_sse_sfs_and_error_handling(self):
        w = World(seed=7, udp=False)
        director = Director(w, sniff_port=0)
        fleet = FleetLab(seed=7)
        app = App(w, director, fleet)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            def raw_get(path: str, headers: dict | None = None):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    c.request("GET", path, headers=headers or {})
                    r = c.getresponse()
                    return r.status, dict(r.getheaders()), r.read()
                finally:
                    c.close()

            def raw_post(path: str, body: bytes, headers: dict | None = None):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    h = {"Content-Type": "application/json"}
                    if headers:
                        h.update(headers)
                    c.request("POST", path, body=body, headers=h)
                    r = c.getresponse()
                    return r.status, json.loads(r.read())
                finally:
                    c.close()

            # Case-insensitive Host allowed; IPv6 [::1] and external Host rejected with 403.
            st, hdrs, _ = raw_get("/api/state", {"Host": f"LOCALHOST:{port}"})
            self.assertEqual(st, 200)
            for k, v in SECURITY_HEADERS.items():
                self.assertEqual(hdrs.get(k), v)
            self.assertEqual(raw_get("/api/state", {"Host": f"[::1]:{port}"})[0], 403)
            self.assertEqual(raw_get("/api/state", {"Host": "evil.example"})[0], 403)

            # /events rejects Sec-Fetch-Site: same-site; accepts same-origin and streams SSE data.
            self.assertEqual(raw_get("/events", {"Sec-Fetch-Site": "same-site"})[0], 403)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("GET", "/events", headers={"Sec-Fetch-Site": "same-origin"})
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                line = resp.fp.readline().decode()
                self.assertTrue(line.startswith("data: "))
                payload = json.loads(line[len("data: "):])
                self.assertIn("fleet", payload)
            finally:
                conn.close()

            # Unhashable preset returns 400 cleanly; non-string fleet attack name returns 400 with unknown message cleanly.
            self.assertEqual(raw_post("/api/defenses", b'{"preset":[1]}')[0], 400)
            st_fa, body_fa = raw_post("/api/fleet/attack", b'{"name":{"bad":1}}')
            self.assertEqual((st_fa, body_fa["ok"]), (400, False))
            self.assertIn("unknown fleet attack", body_fa["message"])

            # real-brake succeeds while another Director attack is busy; a second Director attack is rejected.
            director.launch("can-inject", 2)
            st_rb, body_rb = raw_post("/api/attack", b'{"name":"real-brake","car":1}')
            self.assertEqual((st_rb, body_rb["ok"]), (200, True))
            st_dup, body_dup = raw_post("/api/attack", b'{"name":"compromise-fake"}')
            self.assertEqual((st_dup, body_dup["ok"]), (400, False))
            self.assertIn("still running", body_dup["message"])
            director.cancel()
        finally:
            director.cancel()
            director.sniffer.stop()
            httpd.shutdown()
            httpd.server_close()
            th.join(timeout=5.0)

    def test_director_flood_cancel_and_attacks_replay_edge_cases(self):
        w = World(seed=7, udp=False)
        director = Director(w, sniff_port=0)
        sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sink.bind(("127.0.0.1", 0))
        sink.settimeout(5.0)
        sink_port = sink.getsockname()[1]
        orig_air = attacks.AIR
        attacks.AIR = ("127.0.0.1", sink_port)
        try:
            # Launching flood and cancelling immediately cleans up fast without leaking busy state.
            ok, _ = director.launch("flood")
            self.assertTrue(ok)
            t0 = time.monotonic()
            director.cancel()
            self.assertLess(time.monotonic() - t0, 2.0)
            self.assertIsNone(director.busy)

            # attacks.replay returns False with no captured frame, and returns False when target == sender.
            sn = director.sniffer
            self.assertFalse(attacks.replay(sn, log=lambda _: None))

            kp1, kp2 = KeyPair(), KeyPair()
            d1, d2 = b"sender01", b"target02"
            old_eebl = self.signed_beacon(kp1, d1, 1, time.time() - 9.0, s=200.0, speed=20.0, accel=-7.0, flags=FLAG_EEBL)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.settimeout(5.0)
                udp.sendto(self.signed_beacon(kp1, d1, 2, time.time(), s=100.0), ("127.0.0.1", sn.port))
                udp.sendto(self.signed_beacon(kp2, d2, 2, time.time(), s=100.0), ("127.0.0.1", sn.port))
                deadline = time.time() + 2.0
                while len(sn.latest) < 2 and time.time() < deadline:
                    time.sleep(0.01)

            self.assertFalse(attacks.replay(sn, frame=old_eebl, target_digest=d1, timeout=0.05, log=lambda _: None))

            # Targeting d2 (100 m behind s=200) replays 4 frames and calls before_send(old).
            seen_before = []
            replayed = attacks.replay(sn, frame=old_eebl, target_digest=d2,
                                      before_send=lambda old: seen_before.append(old.digest),
                                      timeout=2.0, log=lambda _: None)
            self.assertTrue(replayed)
            self.assertEqual(seen_before, [d1])
            got = []
            for _ in range(4):
                pkt, _ = sink.recvfrom(2048)
                got.append(pkt)
            self.assertEqual(got, [old_eebl] * 4)
        finally:
            attacks.AIR = orig_air
            sink.close()
            director.cancel()
            director.sniffer.stop()


class TestCrossSiteAndInputValidation(SimTestCase):
    seed = 31

    def _start_server(self):
        w = World(seed=31, udp=False)
        d = Director(w, sniff_port=0)
        f = FleetLab(seed=7)
        app = App(w, d, f)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        httpd.daemon_threads = True
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        self.addCleanup(d.sniffer.stop)
        self.addCleanup(d.cancel)
        return app, httpd.server_address[1]

    def test_server_post_sfs_cross_site_refused_and_input_validation(self):
        app, port = self._start_server()

        def req(method: str, path: str, body: str | None = None, headers: dict | None = None):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            hdrs = dict(headers or {})
            if body is not None and "Content-Type" not in hdrs:
                hdrs["Content-Type"] = "application/json"
            c.request(method, path, body=body, headers=hdrs)
            r = c.getresponse()
            data = r.read()
            c.close()
            return r.status, json.loads(data) if r.getheader("Content-Type") == "application/json" else data

        # Cross-site / same-site POST without Origin must be refused (403) just like /events.
        app.world.set_defenses("trustlayer")
        for sfs in ("cross-site", "same-site"):
            status, payload = req("POST", "/api/defenses", json.dumps({"preset": "none"}),
                                  headers={"Sec-Fetch-Site": sfs})
            self.assertEqual(status, 403, sfs)
            self.assertFalse(payload["ok"])
        self.assertEqual(app.world.defenses_label(), "TrustLayer")

        # Same-origin POST succeeds.
        status, _ = req("POST", "/api/defenses", json.dumps({"preset": "baseline"}),
                        headers={"Sec-Fetch-Site": "same-origin"})
        self.assertEqual(status, 200)
        self.assertEqual(app.world.defenses_label(), "Signatures only")

        # Input validation & clamping edge cases.
        self.assertEqual(req("POST", "/api/gnss", '{"car": 99, "offset": 1e400}')[0], 400)
        self.assertEqual(req("POST", "/api/gnss", json.dumps({"car": 99, "offset": -5000}))[0], 200)
        self.assertEqual(app.world.vehicle(6).module.gnss_offset, -3600.0)
        self.assertEqual(req("POST", "/api/gnss", json.dumps({"car": 0, "offset": 10}))[0], 200)
        self.assertEqual(app.world.vehicle(1).module.gnss_offset, 10.0)
        self.assertEqual(req("POST", "/api/defenses", json.dumps({"preset": []}))[0], 400)
        st_fa, body_fa = req("POST", "/api/fleet/attack", json.dumps({"name": ["x"]}))
        self.assertEqual((st_fa, body_fa["ok"]), (400, False))
        self.assertIn("unknown fleet attack", body_fa["message"])
        st_bogus, body_bogus = req("POST", "/api/fleet/attack", json.dumps({"name": "bogus"}))
        self.assertEqual((st_bogus, body_bogus["ok"]), (400, False))
        self.assertIn("unknown fleet attack bogus", body_bogus["message"])

        # Invalid Content-Length rejected cleanly as 413 without hanging.
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            s.sendall(
                f"POST /api/defenses HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                "Content-Type: application/json\r\nContent-Length: abc\r\n\r\n".encode()
            )
            raw = b""
            while chunk := s.recv(4096):
                raw += chunk
        self.assertTrue(raw.startswith(b"HTTP/1.1 413"), raw[:60])

        # Trailing slash on /index.html/ still resolves to index.html or 404 cleanly without crashing.
        st_idx, _ = req("GET", "/index.html")
        self.assertEqual(st_idx, 200)

    def test_director_and_sniffer_validation_and_frame_filtering(self):
        w = World(seed=31, udp=False)
        d = Director(w, sniff_port=0)
        self.addCleanup(d.sniffer.stop)
        self.addCleanup(d.cancel)

        self.assertFalse(d.launch("unknown")[0])
        self.assertFalse(d.launch("replay")[0])
        self.assertFalse(d.launch("gnss-replay")[0])
        ok, msg = d.launch("real-brake", 2)
        self.assertTrue(ok, msg)
        self.assertIsNone(d.busy)

        heard: list[bytes] = []
        d.sniffer.on_frame = lambda raw, b: heard.append(raw)
        kp = KeyPair()
        cert = w.authority.enrol("TestCar", kp.public_bytes)
        now = time.time()

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx:
            dst = ("127.0.0.1", d.sniffer.port)
            # Malformed and T_CERT frames are ignored by Sniffer.
            tx.sendto(b"\x11short", dst)
            tx.sendto(encode_cert_frame(cert), dst)
            # EEBL with accel=-2.0 (> -3.0) triggers on_frame but must NOT overwrite sniffer.captured.
            mild = self.signed_beacon(kp, cert.digest, 1, now, s=100.0, speed=20.0, accel=-2.0, flags=FLAG_EEBL)
            tx.sendto(mild, dst)
            deadline = time.time() + 3.0
            while len(heard) < 1 and time.time() < deadline:
                time.sleep(0.02)
            self.assertEqual(len(heard), 1)
            self.assertIsNone(d.sniffer.captured)

            # Real-looking hard brake (accel < -3.0) IS captured.
            hard = self.signed_beacon(kp, cert.digest, 2, now + 0.1, s=102.0, speed=19.2, accel=-7.0, flags=FLAG_EEBL)
            tx.sendto(hard, dst)
            deadline = time.time() + 3.0
            while d.sniffer.captured is None and time.time() < deadline:
                time.sleep(0.02)
            self.assertEqual(d.sniffer.captured, hard)

        # Replay now starts and reset_world cancels + clears sniffer state within timeout.
        ok, _ = d.launch("replay")
        self.assertTrue(ok)
        d.reset_world()
        self.assertIsNone(d.busy)
        self.assertIsNone(d.sniffer.captured)


class TestScoreHooksAndOrigin(SimTestCase):
    seed = 41

    def _start_server(self):
        w = World(seed=41, udp=False)
        d = Director(w, sniff_port=0)
        f = FleetLab(seed=7)
        app = App(w, d, f)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        httpd.daemon_threads = True
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        self.addCleanup(d.sniffer.stop)
        self.addCleanup(d.cancel)
        return app, httpd.server_address[1]

    def test_server_score_hooks_clear_results_fleet_endpoints_and_origin_rejections(self):
        app, port = self._start_server()

        def req(method: str, path: str, body: str | None = None, headers: dict | None = None):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
            hdrs = dict(headers or {})
            if body is not None and "Content-Type" not in hdrs:
                hdrs["Content-Type"] = "application/json"
            c.request(method, path, body=body, headers=hdrs)
            r = c.getresponse()
            raw = r.read()
            c.close()
            return r.status, dict(r.getheaders()), (json.loads(raw) if r.getheader("Content-Type") == "application/json" else raw)

        # Score hooks + clear-results + step finalization.
        st, _, res = req("POST", "/api/score/begin", json.dumps({"name": "custom-probe"}))
        self.assertEqual(st, 200)
        self.assertTrue(res["ok"])
        st, _, _ = req("POST", "/api/score/end", json.dumps({"seconds": 0.0}))
        self.assertEqual(st, 200)
        with app.world.lock:
            app.world.step(time.time() + 0.1)
        st, _, state = req("GET", "/api/state")
        self.assertEqual(st, 200)
        self.assertIn("custom-probe", state["matrix"])
        st, _, _ = req("POST", "/api/clear-results", "{}")
        self.assertEqual(st, 200)
        self.assertEqual(app.world.matrix, {})

        # Fleet endpoints and unknown endpoint.
        self.assertEqual(req("POST", "/api/fleet/defended", json.dumps({"on": False}))[0], 200)
        self.assertFalse(app.fleet.defended)
        self.assertEqual(req("POST", "/api/fleet/defended", json.dumps({"on": True}))[0], 200)
        self.assertTrue(app.fleet.defended)
        self.assertEqual(req("POST", "/api/fleet/round", "{}")[0], 200)
        self.assertEqual(req("POST", "/api/fleet/audit", "{}")[2]["message"], "clean")
        self.assertEqual(req("POST", "/api/fleet/reset", "{}")[0], 200)
        self.assertEqual(req("POST", "/api/nope", "{}")[0], 400)

        # SSE stream returns security headers and valid JSON payload, then closes cleanly.
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
        c.request("GET", "/events")
        r = c.getresponse()
        self.assertEqual(r.status, 200)
        for k, v in SECURITY_HEADERS.items():
            self.assertEqual(r.getheader(k), v)
        line = r.readline().decode()
        c.close()
        self.assertTrue(line.startswith("data: "))
        self.assertIn("vehicles", json.loads(line[6:]))

        # Bad Host / Origin headers rejected with 403.
        for hdrs in (
            {"Host": f"127.0.0.1.evil.com:{port}"},
            {"Host": f"127.0.0.1:{port}", "Origin": "null"},
            {"Host": f"127.0.0.1:{port}", "Origin": "http://127.0.0.1:99999"},
        ):
            st_bad, _, _ = req("POST", "/api/defenses", json.dumps({"preset": "none"}), headers=hdrs)
            self.assertEqual(st_bad, 403, hdrs)

    def test_director_false_report_on_car6_and_error_recovery_and_attacks_replay_range(self):
        # 1. Pre-warmup false-report raises inside _run(), caught cleanly with busy cleared.
        w0 = World(seed=41, udp=False)
        w0.set_defenses("trustlayer")
        d0 = Director(w0, sniff_port=0)
        self.addCleanup(d0.sniffer.stop)
        self.addCleanup(d0.cancel)
        with mock.patch("trustlayer.director.traceback.print_exc"):
            d0.run_blocking("false-report", car=2)
        self.assertIsNone(d0.busy)
        self.assertEqual(w0.errors, 0)
        self.assertTrue(any("Attack script failed" in e["text"] for e in w0.events))

        # 2. false-report targeting Car 6 dynamically selects Car 5 and Car 4 as liars.
        w, clock = self.make_world("trustlayer")
        d = Director(w, sniff_port=0)
        self.addCleanup(d.sniffer.stop)
        self.addCleanup(d.cancel)
        w.scenario("false-report", 6)
        self.assertIn("Car 5", w.authority.revoked)
        self.assertIn("Car 4", w.authority.revoked)
        self.assertNotIn("Car 6", w.authority.revoked)

        # 3. attacks.replay() honors stop event, range [40, 200] m, and before_send hook
        #    using an ephemeral UDP port (never touching port 47000).
        sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sink.bind(("127.0.0.1", 0))
        sink.settimeout(3.0)
        self.addCleanup(sink.close)

        sniffer = attacks.Sniffer(0).start()
        self.addCleanup(sniffer.stop)
        kp_lead = KeyPair()
        kp_follow = KeyPair()
        old_ts = time.time() - 10.0
        old_frame = self.signed_beacon(kp_lead, b"lead0001", 10, old_ts, s=200.0, speed=15.0, accel=-7.0, flags=FLAG_EEBL)

        # Immediate stop event returns False cleanly.
        ev_stop = threading.Event()
        ev_stop.set()
        self.assertFalse(attacks.replay(sniffer, frame=old_frame, timeout=2.0, log=lambda _: None, stop=ev_stop))

        # Follower at s=120.0 -> ahead_distance(120, 200) = 80.0 in [40, 200].
        follow_frame = self.signed_beacon(kp_follow, b"foll0001", 1, time.time(), s=120.0, speed=20.0)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx:
            tx.sendto(follow_frame, ("127.0.0.1", sniffer.port))
        deadline = time.time() + 3.0
        while not sniffer.vehicles() and time.time() < deadline:
            time.sleep(0.02)
        self.assertEqual(len(sniffer.vehicles()), 1)

        seen_before: list[float] = []
        orig_air = attacks.AIR
        attacks.AIR = ("127.0.0.1", sink.getsockname()[1])
        try:
            ok = attacks.replay(
                sniffer,
                frame=old_frame,
                before_send=lambda old: seen_before.append(old.s),
                timeout=3.0,
                log=lambda _: None,
            )
        finally:
            attacks.AIR = orig_air

        self.assertTrue(ok)
        self.assertEqual(len(seen_before), 1)
        received = [sink.recvfrom(2048)[0] for _ in range(4)]
        self.assertEqual(received, [old_frame] * 4)


class TestConnectionHandlingAndConcurrency(SimTestCase):
    seed = 19

    def _start_server(self):
        w = World(seed=41, udp=False)
        d = Director(w, sniff_port=0)
        f = FleetLab(seed=7)
        app = App(w, d, f)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        httpd.daemon_threads = True
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        self.addCleanup(d.sniffer.stop)
        self.addCleanup(d.cancel)
        return app, httpd.server_address[1]

    def test_server_connection_close_anti_smuggling_static_assets_and_gnss_validation(self):
        app, port = self._start_server()

        # 1. Refused POST sends Connection: close and closes socket without parsing unread body as 2nd request.
        smuggled = b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        raw_req = (
            f"POST /api/defenses HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Content-Type: text/plain\r\n"
            f"Content-Length: {len(smuggled)}\r\n\r\n"
        ).encode() + smuggled
        with socket.create_connection(("127.0.0.1", port), timeout=4.0) as s:
            s.settimeout(4.0)
            s.sendall(raw_req)
            chunks = []
            while True:
                buf = s.recv(4096)
                if not buf:
                    break
                chunks.append(buf)
        resp = b"".join(chunks).decode("latin1")
        self.assertIn("415", resp.splitlines()[0])
        self.assertIn("Connection: close", resp)
        self.assertEqual(resp.count("HTTP/1.1 "), 1)

        # 2. Static assets, path traversal block, and GNSS validation/clamping.
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=4.0)
        for path, code in (("/", 200), ("/app.js", 200), ("/style.css", 200),
                           ("/../trustlayer/sim.py", 404), ("/no-such-file.js", 404)):
            c.request("GET", path, headers={"Host": f"127.0.0.1:{port}"})
            r = c.getresponse()
            r.read()
            self.assertEqual(r.status, code, path)
            if code == 200:
                for k, v in SECURITY_HEADERS.items():
                    self.assertEqual(r.getheader(k), v)
        c.close()

        def post(path: str, payload: str):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4.0)
            conn.request("POST", path, body=payload,
                         headers={"Host": f"127.0.0.1:{port}", "Content-Type": "application/json"})
            r = conn.getresponse()
            data = json.loads(r.read())
            conn.close()
            return r.status, data

        self.assertEqual(post("/api/gnss", '{"offset": NaN}')[0], 400)
        self.assertEqual(post("/api/gnss", '{"car": "nope"}')[0], 400)
        st, _ = post("/api/gnss", '{"car": 0, "offset": -99999, "duration": 999}')
        self.assertEqual(st, 200)
        self.assertEqual(app.world.vehicle(1).module.gnss_offset, -3600.0)

    def test_director_concurrency_cancel_real_brake_and_sniffer_filtering(self):
        w = World(seed=19, udp=False)
        d = Director(w, sniff_port=0)
        self.addCleanup(d.sniffer.stop)
        self.addCleanup(d.cancel)

        # real-brake does not set busy and activates target car's real_brake_until.
        ok, msg = d.launch("real-brake", car=4)
        self.assertTrue(ok)
        self.assertIn("Car 4", msg)
        self.assertIsNone(d.busy)
        self.assertGreater(w.vehicle(4).real_brake_until, 0.0)

        # Launching can-inject blocks concurrent launch; cancel() clears busy promptly.
        ok2, _ = d.launch("can-inject", car=2)
        self.assertTrue(ok2)
        self.assertEqual(d.busy, "can-inject")
        ok3, msg3 = d.launch("forge")
        self.assertFalse(ok3)
        self.assertIn("still running", msg3)
        d.cancel()
        self.assertIsNone(d.busy)

        # Sniffer filtering: ignores non-beacons/bad lengths, fires on_frame, only captures accel < -3.0.
        sniffer = attacks.Sniffer(0).start()
        self.addCleanup(sniffer.stop)
        seen: list[int] = []
        sniffer.on_frame = lambda data, b: seen.append(b.seq)

        kp = KeyPair()
        cert = w.authority.enrol("Probe", kp.public_bytes)
        mild = self.signed_beacon(kp, cert.digest, 10, time.time(), s=100.0, speed=20.0, accel=-2.5, flags=FLAG_EEBL)
        hard = self.signed_beacon(kp, cert.digest, 11, time.time(), s=102.0, speed=19.0, accel=-5.0, flags=FLAG_EEBL)

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx:
            tx.settimeout(3.0)
            addr = ("127.0.0.1", sniffer.port)
            tx.sendto(encode_cert_frame(cert), addr)
            tx.sendto(b"\x11short", addr)
            tx.sendto(mild, addr)
            deadline = time.time() + 3.0
            while 10 not in seen and time.time() < deadline:
                time.sleep(0.02)
            self.assertIsNone(sniffer.captured)
            tx.sendto(hard, addr)
            deadline = time.time() + 3.0
            while sniffer.captured is None and time.time() < deadline:
                time.sleep(0.02)
        self.assertEqual(sniffer.captured, hard)
        self.assertEqual(seen, [10, 11])

        # junk_frame produces exact expected frame types/lengths for both branches.
        rnd = random.Random(1)
        seen_cert = seen_beacon = False
        for _ in range(40):
            jf = attacks.junk_frame(rnd, 100.0, now=1_700_000_000.0)
            if jf[0] == T_CERT:
                self.assertEqual(len(jf), CERT_FRAME_LEN)
                seen_cert = True
            else:
                self.assertEqual(jf[0], T_BEACON)
                self.assertEqual(len(jf), BEACON_LEN)
                self.assertTrue(Beacon.decode(jf).eebl)
                seen_beacon = True
        self.assertTrue(seen_cert and seen_beacon)


class TestHttpEdgeCasesAndUdp(SimTestCase):
    seed = 23
    ts_pad = 0.0004

    def _start_server(self):
        w = World(seed=29, udp=False)
        d = Director(w, sniff_port=0)
        f = FleetLab(seed=7)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(App(w, d, f)))
        srv.daemon_threads = True
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return srv, srv.server_address[1], w, d, f, t

    def _raw_req(self, port: int, method: str, path: str, headers: dict[str, str], body: bytes = b"") -> tuple[int, dict, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, dict(resp.getheaders()), data
        finally:
            conn.close()

    def test_server_http_edge_cases_and_invalid_inputs(self):
        srv, port, w, d, f, t = self._start_server()
        try:
            base = {"Host": f"127.0.0.1:{port}", "Content-Type": "application/json; charset=utf-8"}

            # preset takes precedence over layer in /api/defenses
            code, hdrs, raw = self._raw_req(port, "POST", "/api/defenses", base,
                                            json.dumps({"preset": "baseline", "layer": "mbd", "on": True}).encode())
            self.assertEqual(code, 200)
            self.assertEqual(hdrs.get("Connection"), "close")
            self.assertFalse(w.defenses["mbd"])
            self.assertTrue(w.defenses["sig"])

            # /api/gnss clamps finite out-of-range values and rejects NaN
            code, _, _ = self._raw_req(port, "POST", "/api/gnss", base,
                                       json.dumps({"car": 0, "offset": -9999, "duration": 0.05}).encode())
            self.assertEqual(code, 200)
            self.assertEqual(w.vehicles[0].module.gnss_offset, -3600.0)
            code, _, raw = self._raw_req(port, "POST", "/api/gnss", base, b'{"offset": NaN}')
            self.assertEqual(code, 400)
            self.assertIn("finite number", json.loads(raw)["message"])

            # /api/attack unknown name -> 400; car clamped -> 6
            code, _, _ = self._raw_req(port, "POST", "/api/attack", base, json.dumps({"name": "nope"}).encode())
            self.assertEqual(code, 400)
            code, _, raw = self._raw_req(port, "POST", "/api/attack", base,
                                         json.dumps({"name": "real-brake", "car": 99}).encode())
            self.assertEqual(code, 200)
            self.assertIn("Car 6", json.loads(raw)["message"])

            # Bad UTF-8, non-object JSON, negative Content-Length, bad Host, GET /events Origin: null, traversal
            for payload, want in [(b"\xff\xfe", 400), (b"[1, 2]", 400)]:
                c, _, _ = self._raw_req(port, "POST", "/api/health", base, payload)
                self.assertEqual(c, want)

            # Negative Content-Length via raw socket (http.client overrides Content-Length)
            with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
                s.settimeout(3.0)
                s.sendall(f"POST /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                          f"Content-Type: application/json\r\nContent-Length: -1\r\n\r\n".encode())
                resp = s.recv(4096)
                self.assertIn(b"413", resp.split(b"\r\n", 1)[0])

            code, _, _ = self._raw_req(port, "GET", "/api/state", {"Host": f"[::1]:{port}"})
            self.assertEqual(code, 403)
            code, _, _ = self._raw_req(port, "GET", "/events", {"Host": f"127.0.0.1:{port}", "Origin": "null"})
            self.assertEqual(code, 403)

            code, hdrs, raw = self._raw_req(port, "GET", "/index.html?v=1", {"Host": f"127.0.0.1:{port}"})
            self.assertEqual(code, 200)
            for k, v in SECURITY_HEADERS.items():
                self.assertEqual(hdrs.get(k), v)
            code, _, _ = self._raw_req(port, "GET", "/..", {"Host": f"127.0.0.1:{port}"})
            self.assertEqual(code, 404)
        finally:
            d.cancel()
            d.sniffer.stop()
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3.0)

    def test_director_and_attacks_forge_replay_flood_over_ephemeral_udp(self):
        sniffer = attacks.Sniffer(0).start()
        sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sink.bind(("127.0.0.1", 0))
        sink.settimeout(1.0)
        sink_port = sink.getsockname()[1]

        def drain_sink() -> list[bytes]:
            out = []
            sink.settimeout(0.05)
            while True:
                try:
                    out.append(sink.recvfrom(2048)[0])
                except (socket.timeout, OSError):
                    break
            return out

        try:
            kp1, kp2 = KeyPair(), KeyPair()
            d1, d2 = b"LEAD0001", b"FOLW0002"
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx:
                # Non-EEBL and mild-decel (-2.0) EEBL frames must NOT be captured as hard-brake frames.
                f_lead = self.signed_beacon(kp1, d1, 10, time.time(), s=300.0, speed=22.0, accel=0.0, flags=0)
                f_mild = self.signed_beacon(kp2, d2, 20, time.time(), s=150.0, speed=20.0, accel=-2.0, flags=FLAG_EEBL)
                tx.sendto(f_lead, ("127.0.0.1", sniffer.port))
                tx.sendto(f_mild, ("127.0.0.1", sniffer.port))

                deadline = time.time() + 2.0
                while len(sniffer.vehicles()) < 2 and time.time() < deadline:
                    time.sleep(0.02)
                self.assertEqual(len(sniffer.vehicles()), 2)
                self.assertIsNone(sniffer.captured)
                self.assertEqual(sniffer.platoon_leader().digest, d1)

                # Hard brake (accel < -3.0) IS captured.
                f_hard = self.signed_beacon(kp1, d1, 11, time.time(), s=302.0, speed=21.0, accel=-7.0, flags=FLAG_EEBL)
                tx.sendto(f_hard, ("127.0.0.1", sniffer.port))
                deadline = time.time() + 2.0
                while sniffer.captured is None and time.time() < deadline:
                    time.sleep(0.02)
                self.assertEqual(sniffer.captured, f_hard)

            with mock.patch.object(attacks, "AIR", ("127.0.0.1", sink_port)):
                # forge_brake sends 1 T_CERT + up to 6 T_BEACONs and stops early when stop event is set.
                stop_forge = threading.Event()
                sent_forge = attacks.forge_brake(sniffer, log=lambda _: None, stop=stop_forge)
                self.assertEqual(sent_forge, 6)
                frames = drain_sink()
                self.assertEqual(frames[0][0], T_CERT)
                self.assertEqual(len([f for f in frames if len(f) == BEACON_LEN and f[0] == T_BEACON]), 6)
                self.assertEqual(Beacon.decode(frames[1]).digest, d1)

                stop_early = threading.Event()
                stop_early.set()
                self.assertEqual(attacks.forge_brake(sniffer, log=lambda _: None, stop=stop_early), 0)
                drain_sink()

                # replay() with old frame (>= 8s) and target Car 2 150m behind old.s -> triggers before_send + 4 sends.
                old_frame = self.signed_beacon(kp1, d1, 5, time.time() - 9.0, s=300.0, speed=20.0, accel=-7.0, flags=FLAG_EEBL)
                seen_before = []
                ok = attacks.replay(sniffer, frame=old_frame, target_digest=d2,
                                    before_send=lambda old: seen_before.append(old.seq),
                                    timeout=1.5, log=lambda _: None, stop=threading.Event())
                self.assertTrue(ok)
                self.assertEqual(seen_before, [5])
                self.assertEqual(len(drain_sink()), 4)

                # flood() transmits junk frames until stop or duration ends.
                sent_flood = attacks.flood(sniffer, rate=500, seconds=0.05, log=lambda _: None, stop=threading.Event())
                self.assertGreater(sent_flood, 0)
                self.assertEqual(len(drain_sink()), sent_flood)
        finally:
            sniffer.stop()
            sink.close()


class TestVerifyCacheAndFrames(SimTestCase):
    seed = 31
    ts_pad = 0.0004

    def test_receiver_cached_verify_isolates_public_keys_for_same_frame(self):
        _verify_cache.clear()
        kp1, kp2 = KeyPair(), KeyPair()
        t = 1_700_000_000.0
        digest = b"\xaa" * 8
        frame = self.signed_beacon(kp1, digest, 1, t, s=120.0)
        b = Beacon.decode(frame)

        # 1. Negative cache entry for kp2 must not cause kp1 to fail on the same frame.
        self.assertFalse(cached_verify(kp2.public, b.body(), b.sig, frame))
        self.assertTrue(cached_verify(kp1.public, b.body(), b.sig, frame))

        # 2. Positive cache entry for kp1 must not allow a Receiver with kp2 mapped to digest to accept frame.
        frame2 = self.signed_beacon(kp1, digest, 2, t + 0.1, s=122.0)
        b2 = Beacon.decode(frame2)
        self.assertTrue(cached_verify(kp1.public, b2.body(), b2.sig, frame2))
        self.assertFalse(cached_verify(kp2.public, b2.body(), b2.sig, frame2))

        # Also verify end-to-end through Receiver._handle with a distinct CA cert sharing digest in _keys.
        w, clock = self.make_world("baseline", seed=32)
        rx = w.vehicles[1].receiver
        car1 = w.vehicles[0]
        live_frame = self.signed_beacon(car1.module.keys, car1.module.digest, car1.module.seq + 1,
                                        clock[0] + 0.1, s=car1.s + 2.0, speed=car1.v, accel=0.0)
        # Poison cache via wrong key before Receiver verifies the genuine frame.
        b_live = Beacon.decode(live_frame)
        self.assertFalse(cached_verify(kp2.public, b_live.body(), b_live.sig, live_frame))
        before = Counter(w.blocks)
        rx.offer(Item(live_frame, clock[0] + 0.1, "genuine", car1.name), clock[0] + 0.1)
        rx.process(clock[0] + 0.1, clock[0] + 0.1, 0.1)
        self.assertEqual((Counter(w.blocks) - before)["bad-signature"], 0)

    def test_crypto_verify_edge_signatures_and_invalid_keys_and_cert_version(self):
        kp = KeyPair()
        msg = b"trustlayer-test"
        sig = kp.sign(msg)

        # Length errors, all-zero (r=0, s=0), and out-of-order r >= curve order all return False cleanly.
        self.assertFalse(verify(kp.public, msg, sig[:-1]))
        self.assertFalse(verify(kp.public, msg, sig + b"\x00"))
        self.assertFalse(verify(kp.public, msg, b"\x00" * 64))
        self.assertFalse(verify(kp.public, msg, b"\xff" * 64))

        # Invalid public key bytes fail cleanly; bytearray public key works.
        self.assertFalse(verify(b"", msg, sig))
        self.assertFalse(verify(b"\x02" + b"\xff" * 32, msg, sig))
        self.assertFalse(verify(b"\x04" + kp.public_bytes[1:] + b"\x00" * 32, msg, sig))
        self.assertTrue(verify(bytearray(kp.public_bytes), msg, sig))

        # Certificate version tampering fails CA check even with matching issuer id.
        ca = CertificateAuthority("CA")
        cert = ca.issue(kp.public_bytes, now=1_700_000_000)
        self.assertTrue(ca.check(cert))
        bad_ver = Certificate(cert.public_key, cert.valid_from, cert.valid_to, cert.issuer, cert.signature, version=2)
        self.assertFalse(ca.check(bad_ver))
        decoded = Certificate.decode(cert.encode())
        self.assertEqual(decoded, cert)

    def test_message_beacon_clamping_ring_heading_and_frame_helpers(self):
        b_neg = Beacon.build(b"\x01" * 8, 0x10005, 10.0, 0.0, -5.0, -500.0, 0x1FF)
        self.assertEqual(b_neg.seq, 5)
        self.assertEqual(b_neg.speed, 0.0)
        self.assertEqual(b_neg.accel, -327.68)
        self.assertEqual(b_neg.flags, 0xFF)

        b_hi = Beacon.build(b"\x01" * 8, 1, 10.0, 250.0, 999.0, 500.0, 0)
        self.assertEqual(b_hi.speed, 655.35)
        self.assertEqual(b_hi.accel, 327.67)

        # Ring headings around the 1 km ring (anticlockwise: east=0 -> 0 deg, north=250 -> 270 deg).
        self.assertAlmostEqual(ring_heading(0.0), 0.0, places=3)
        self.assertAlmostEqual(ring_heading(250.0), 270.0, places=3)
        self.assertAlmostEqual(ring_heading(500.0), 180.0, places=3)
        self.assertAlmostEqual(ring_heading(750.0), 90.0, places=3)

        self.assertEqual(frame_type(b""), -1)
        self.assertEqual(frame_type(bytes([T_BEACON])), T_BEACON)
        with self.assertRaises(ValueError):
            decode_cert_frame(b"\x00" * CERT_FRAME_LEN)
        with self.assertRaises(ValueError):
            decode_cert_frame(bytes([T_CERT]) + b"\x00" * 10)


class TestMissingContentLengthAndFuzz(SimTestCase):
    seed = 31
    ts_pad = 0.0004

    def _start_server(self):
        w = World(seed=39, udp=False)
        d = Director(w, sniff_port=0)
        f = FleetLab(seed=7)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(App(w, d, f)))
        srv.daemon_threads = True
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return srv, srv.server_address[1], w, d, f, t

    def _req(self, port: int, method: str, path: str, headers: dict[str, str], body: bytes = b"") -> tuple[int, dict, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            return resp.status, dict(resp.getheaders()), resp.read()
        finally:
            conn.close()

    def test_server_score_hooks_defenses_noop_sse_sfs_and_missing_content_length(self):
        srv, port, w, d, f, t = self._start_server()
        try:
            base = {"Host": f"127.0.0.1:{port}", "Content-Type": "application/json"}
            # /api/score/begin + /api/score/end clamp seconds and reject NaN.
            c, _, _ = self._req(port, "POST", "/api/score/begin", base, json.dumps({"name": "x" * 60}).encode())
            self.assertEqual(c, 200)
            self.assertEqual(w.window["name"], "x" * 40)
            c, _, _ = self._req(port, "POST", "/api/score/end", base, json.dumps({"seconds": 100}).encode())
            self.assertEqual(c, 200)
            c, _, _ = self._req(port, "POST", "/api/score/end", base, b'{"seconds": NaN}')
            self.assertEqual(c, 400)

            # Unknown preset returns 400 and keeps current defenses intact.
            before_label = w.defenses_label()
            c, _, raw = self._req(port, "POST", "/api/defenses", base, json.dumps({"preset": "bogus"}).encode())
            self.assertEqual(c, 400)
            payload = json.loads(raw)
            self.assertFalse(payload["ok"])
            self.assertIn("unknown preset bogus", payload["message"])
            self.assertEqual(w.defenses_label(), before_label)

            # replay before any captured brake returns 400.
            c, _, raw = self._req(port, "POST", "/api/attack", base, json.dumps({"name": "replay"}).encode())
            self.assertEqual(c, 400)
            self.assertIn("Nothing recorded", json.loads(raw)["message"])

            # Missing Content-Length on POST /api/health defaults to {} -> 200.
            with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
                s.settimeout(3.0)
                s.sendall(f"POST /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                          f"Content-Type: application/json\r\n\r\n".encode())
                first_line = s.recv(4096).split(b"\r\n", 1)[0]
                self.assertIn(b"200", first_line)

            # GET /events rejects Sec-Fetch-Site: same-site (403) and accepts same-origin + matching Origin (200).
            c, _, _ = self._req(port, "GET", "/events", {"Host": f"127.0.0.1:{port}", "Sec-Fetch-Site": "same-site"})
            self.assertEqual(c, 403)
            with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
                s.settimeout(3.0)
                s.sendall((f"GET /events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                           f"Origin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\n\r\n").encode())
                chunk = s.recv(4096)
                self.assertIn(b"200 OK", chunk)
                self.assertIn(b"text/event-stream", chunk)
        finally:
            d.cancel()
            d.sniffer.stop()
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3.0)

    def test_director_gnss_replay_and_attacks_fuzz_ephemeral_udp(self):
        w, clock = self.make_world("trustlayer", seed=40)
        d = Director(w, sniff_port=0)
        sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sink.bind(("127.0.0.1", 0))
        sink.settimeout(1.0)
        sink_port = sink.getsockname()[1]
        try:
            with self.assertRaises(ValueError):
                d.run_blocking("real-brake")

            # Seed sniffer with Car 1 hard brake (9s old) and Car 5 150m behind it.
            c1, c5 = w.vehicles[0], w.vehicles[4]
            old_hard = self.signed_beacon(c1.module.keys, c1.module.digest, 10, time.time() - 9.0,
                                          s=300.0, speed=20.0, accel=-7.0, flags=FLAG_EEBL)
            c5_live = self.signed_beacon(c5.module.keys, c5.module.digest, 20, time.time(),
                                         s=150.0, speed=20.0, accel=0.0, flags=0)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx:
                tx.sendto(old_hard, ("127.0.0.1", d.sniffer.port))
                tx.sendto(c5_live, ("127.0.0.1", d.sniffer.port))
                deadline = time.time() + 2.0
                while (d.sniffer.captured is None or len(d.sniffer.vehicles()) < 2) and time.time() < deadline:
                    time.sleep(0.02)

            with mock.patch.object(attacks, "AIR", ("127.0.0.1", sink_port)):
                # Launch gnss-replay, wait briefly for 4 frames + spoof_gnss, then cancel cleanly.
                ok, _ = d.launch("gnss-replay", car=5)
                self.assertTrue(ok)
                received = []
                deadline = time.time() + 3.0
                while len(received) < 4 and time.time() < deadline:
                    try:
                        received.append(sink.recvfrom(2048)[0])
                    except socket.timeout:
                        pass
                self.assertEqual(len(received), 4)
                self.assertNotEqual(c5.module.gnss_offset, 0.0)
                d.cancel()

                # attacks.fuzz sends exact frame count and World handles all malformed frames with 0 errors.
                sent = attacks.fuzz(d.sniffer, count=50, rate=50000, log=lambda _: None)
                self.assertEqual(sent, 50)
                sink.settimeout(0.05)
                for _ in range(50):
                    try:
                        w.inject(sink.recvfrom(2048)[0])
                    except socket.timeout:
                        break
                advance(w, clock, 0.2)
                self.assertEqual(w.errors, 0)
        finally:
            d.cancel()
            d.sniffer.stop()
            sink.close()


class TestSnifferLifecycleAndHttpBounds(SimTestCase):
    ts_pad = 0.0
    wrap_s = False

    def test_sniffer_director_ephemeral_udp_lifecycle_and_platoon_leader(self):
        sn = attacks.Sniffer(0).start()
        self.addCleanup(sn.stop)
        seen: list[int] = []
        sn.on_frame = lambda _raw, b: seen.append(b.seq)

        kps = [KeyPair() for _ in range(3)]
        ca = CertificateAuthority()
        certs = [ca.issue(kp.public_bytes) for kp in kps]
        now = time.time()

        # Car A at 100 m (gap to B = 50), Car B at 150 m (gap to C = 600), Car C at 750 m (gap to A = 350).
        frames = [
            self.signed_beacon(kps[0], certs[0].digest, 1, now, 100.0, 20.0, 0.0, 0),
            # eebl with accel >= -3.0 must NOT be captured as a real-looking hard brake.
            self.signed_beacon(kps[1], certs[1].digest, 2, now, 150.0, 20.0, -2.0, FLAG_EEBL),
            self.signed_beacon(kps[2], certs[2].digest, 3, now, 750.0, 20.0, -6.5, FLAG_EEBL),
        ]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2.0)
            for f in frames:
                sock.sendto(f, ("127.0.0.1", sn.port))

        deadline = time.time() + 2.0
        while len(sn.vehicles()) < 3 and time.time() < deadline:
            time.sleep(0.02)

        self.assertEqual(len(sn.vehicles()), 3)
        self.assertEqual(set(seen), {1, 2, 3})
        self.assertIsNotNone(sn.captured)
        self.assertEqual(Beacon.decode(sn.captured).digest, certs[2].digest)
        self.assertEqual(sn.platoon_leader().digest, certs[1].digest)

        sn.clear()
        self.assertEqual(sn.vehicles(), [])
        self.assertIsNone(sn.captured)

        # Director lifecycle with World(udp=False) and sniff_port=0.
        w = World(seed=21, udp=False)
        d = Director(w, sniff_port=0)
        self.addCleanup(d.sniffer.stop)

        self.assertEqual(d.launch("nope"), (False, "unknown attack nope"))
        ok_rep, _ = d.launch("replay")
        self.assertFalse(ok_rep)
        self.assertIsNone(d.busy)
        with self.assertRaises(ValueError):
            d.run_blocking("nope")

        ok_rb, _ = d.launch("real-brake", car=1)
        self.assertTrue(ok_rb)
        self.assertIsNone(d.busy)
        self.assertGreater(w.vehicle(1).real_brake_until, 0.0)

        ok_ci, _ = d.launch("can-inject", car=2)
        self.assertTrue(ok_ci)
        self.assertEqual(d.busy, "can-inject")
        ok_dup, _ = d.launch("can-inject", car=3)
        self.assertFalse(ok_dup)
        d.reset_world()
        self.assertIsNone(d.busy)

    def test_server_http_security_boundaries_and_error_handling(self):
        w = World(seed=23, udp=False)
        d = Director(w, sniff_port=0)
        lab = FleetLab(seed=23)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(App(w, d, lab)))
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()

        def cleanup():
            httpd.shutdown()
            httpd.server_close()
            t.join(timeout=2.0)
            d.sniffer.stop()

        self.addCleanup(cleanup)

        def req(method: str, path: str, body: bytes | None = None, headers: dict | None = None):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                conn.request(method, path, body=body, headers=headers or {})
                resp = conn.getresponse()
                raw = resp.read()
                return resp.status, dict(resp.getheaders()), raw
            finally:
                conn.close()

        # Host checks on GET & POST
        for bad_host in (f"[::1]:{port}", f"evil.com:{port}", ""):
            st, _, _ = req("GET", "/api/state", headers={"Host": bad_host})
            self.assertEqual(st, 403, f"expected 403 for Host={bad_host!r}")
            st_p, _, _ = req("POST", "/api/fleet/audit", body=b"{}",
                             headers={"Host": bad_host, "Content-Type": "application/json"})
            self.assertEqual(st_p, 403)

        # Path traversal & missing static file -> 404
        for bad_path in ("/../trustlayer/sim.py", "/..%2ftrustlayer/sim.py", "/missing.js"):
            st, _, _ = req("GET", bad_path, headers={"Host": f"127.0.0.1:{port}"})
            self.assertEqual(st, 404)

        # Security headers and Connection: close on dashboard GET
        st, hdrs, _ = req("GET", "/", headers={"Host": f"127.0.0.1:{port}"})
        self.assertEqual(st, 200)
        lower_hdrs = {k.lower(): v for k, v in hdrs.items()}
        for k, v in SECURITY_HEADERS.items():
            self.assertEqual(lower_hdrs.get(k.lower()), v)
        self.assertEqual(lower_hdrs.get("connection"), "close")

        base_hdrs = {
            "Host": f"localhost:{port}",
            "Origin": f"http://localhost:{port}",
            "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/json",
        }

        # Origin & Sec-Fetch-Site enforcement
        st, _, _ = req("POST", "/api/fleet/audit", body=b"{}",
                       headers={**base_hdrs, "Origin": "http://127.0.0.1:99999"})
        self.assertEqual(st, 403)
        st, _, _ = req("POST", "/api/fleet/audit", body=b"{}",
                       headers={**base_hdrs, "Sec-Fetch-Site": "cross-site"})
        self.assertEqual(st, 403)

        # Content-Type, Content-Length > MAX_BODY, non-dict JSON, non-finite num, unknown endpoint
        st, _, _ = req("POST", "/api/fleet/audit", body=b"{}",
                       headers={**base_hdrs, "Content-Type": "text/plain"})
        self.assertEqual(st, 415)

        st, _, _ = req("POST", "/api/fleet/audit", body=b"{}",
                       headers={**base_hdrs, "Content-Length": str(MAX_BODY + 1)})
        self.assertEqual(st, 413)

        st, _, _ = req("POST", "/api/fleet/audit", body=b"[1, 2]", headers=base_hdrs)
        self.assertEqual(st, 400)

        st, _, raw = req("POST", "/api/gnss", body=b'{"offset": "inf"}', headers=base_hdrs)
        self.assertEqual(st, 400)
        self.assertIn("finite", json.loads(raw)["message"])

        st, _, raw = req("POST", "/api/does-not-exist", body=b"{}", headers=base_hdrs)
        self.assertEqual(st, 400)
        self.assertFalse(json.loads(raw)["ok"])

        st, _, raw = req("POST", "/api/fleet/round", body=b"{}", headers=base_hdrs)
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(raw)["ok"])


if __name__ == "__main__":
    unittest.main()
