"""Stress and concurrency tests for trustlayer/server.py.

Run with:  .venv/bin/python -m unittest tests/test_server_stress.py
"""
import http.client
import json
import os
import socket
import struct
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer.director import Director  # noqa: E402
from trustlayer.fleet import FleetLab  # noqa: E402
from trustlayer.server import App, ThreadingHTTPServer, make_handler  # noqa: E402
from trustlayer.sim import World  # noqa: E402


class TestServerStress(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.world = World(seed=1, udp=False)
        cls.world.start()
        cls.app = App(cls.world, Director(cls.world, sniff_port=0), FleetLab())
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.app))
        cls.httpd.daemon_threads = True
        cls.port = cls.httpd.server_address[1]
        cls._srv_thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls._srv_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.app.director.sniffer.stop()
        cls.world.stop()

    def req(self, method, path, body=None, headers=None, timeout=5):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            h = {"Content-Type": "application/json"} if body is not None else {}
            h.update(headers or {})
            c.request(method, path, body=body, headers=h)
            r = c.getresponse()
            data = r.read()
            return r.status, r.headers, data
        finally:
            c.close()

    def test_01_fifty_concurrent_get_state(self):
        n = 50
        barrier = threading.Barrier(n)
        results = [None] * n
        errors = []

        def worker(idx):
            try:
                barrier.wait(timeout=5)
                status, _, data = self.req("GET", "/api/state", timeout=10)
                payload = json.loads(data)
                results[idx] = (status, len(payload.get("vehicles", [])))
            except Exception as exc:
                errors.append((idx, repr(exc)))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)

        self.assertEqual(errors, [], f"Concurrent GET /api/state errors: {errors}")
        for idx, res in enumerate(results):
            self.assertEqual(res, (200, 6), f"worker {idx} got {res}")

    def test_02_twenty_sse_abrupt_disconnects(self):
        n = 20
        sockets = []
        try:
            for i in range(n):
                s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
                sockets.append(s)
                s.sendall(b"GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                buf = b""
                deadline = time.monotonic() + 5.0
                while b"data:" not in buf and time.monotonic() < deadline:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                self.assertIn(b"200", buf, f"SSE client {i} did not get 200")
                self.assertIn(b"data:", buf, f"SSE client {i} did not receive SSE data")

            # Abruptly disconnect all 20 clients mid-stream (mix of RST and close)
            for i, s in enumerate(sockets):
                if i % 2 == 0:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                s.close()
            sockets.clear()
        finally:
            for s in sockets:
                s.close()

        time.sleep(0.2)
        for _ in range(5):
            status, _, data = self.req("GET", "/api/state")
            self.assertEqual(status, 200)
            self.assertEqual(len(json.loads(data)["vehicles"]), 6)
        status, _, data = self.req("POST", "/api/defenses", json.dumps({"preset": "trustlayer"}))
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(data)["ok"])

        # A fresh /events client should also still stream normally
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(b"GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            buf = b""
            deadline = time.monotonic() + 3.0
            while b"\n\n" not in buf and time.monotonic() < deadline:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
            self.assertIn(b"HTTP/1.1 200", buf)
            self.assertIn(b"data: {", buf)

    def test_03_slow_byte_by_byte_client_does_not_delay_others(self):
        raw_req = b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        started_sending = threading.Event()
        slow_done = threading.Event()
        slow_result = {}

        def slow_client():
            s = socket.create_connection(("127.0.0.1", self.port), timeout=10)
            try:
                for i, byte in enumerate(raw_req):
                    s.sendall(bytes([byte]))
                    if i == 5:
                        started_sending.set()
                    time.sleep(0.06)  # ~2.6 s total to trickle request
                resp = b""
                while chunk := s.recv(4096):
                    resp += chunk
                slow_result["resp"] = resp
            except Exception as exc:
                slow_result["err"] = repr(exc)
            finally:
                s.close()
                slow_done.set()

        t = threading.Thread(target=slow_client, daemon=True)
        t.start()
        self.assertTrue(started_sending.wait(timeout=3), "Slow client never started")

        # While the slow client is mid-request, normal clients must finish quickly (< 2 s)
        for i in range(5):
            t0 = time.monotonic()
            status, _, data = self.req("GET", "/api/state", timeout=5)
            elapsed = time.monotonic() - t0
            self.assertEqual(status, 200)
            self.assertEqual(len(json.loads(data)["vehicles"]), 6)
            self.assertLess(elapsed, 2.0, f"Normal client {i} delayed by {elapsed:.2f}s")
        self.assertFalse(slow_done.is_set(), "Normal clients did not finish while slow client was mid-request")

        self.assertTrue(slow_done.wait(timeout=8), "Slow client did not finish")
        self.assertNotIn("err", slow_result)
        self.assertTrue(slow_result["resp"].startswith(b"HTTP/1.1 200"))

    def test_04_attack_and_reset_race_ten_threads(self):
        n_threads = 10
        iters = 12
        barrier = threading.Barrier(n_threads)
        errors = []
        attacks = ("real-brake", "can-inject", "compromise-fake", "compromise-ghost", "false-report")

        def worker(tid):
            try:
                barrier.wait(timeout=5)
                for step in range(iters):
                    if (tid + step) % 2 == 0:
                        atk = attacks[(tid + step) % len(attacks)]
                        status, _, data = self.req(
                            "POST", "/api/attack", json.dumps({"name": atk, "car": (tid % 6) + 1}), timeout=10
                        )
                        body = json.loads(data)
                        if status not in (200, 400) or "ok" not in body:
                            errors.append(f"unexpected attack response {status}: {body}")
                    else:
                        status, _, data = self.req("POST", "/api/reset", "{}", timeout=10)
                        body = json.loads(data)
                        if status != 200 or not body.get("ok"):
                            errors.append(f"unexpected reset response {status}: {body}")

                    # Interleave state reads to verify snapshots stay consistent mid-race
                    if step % 3 == 0:
                        st, _, sdata = self.req("GET", "/api/state", timeout=10)
                        state = json.loads(sdata)
                        if st != 200 or len(state.get("vehicles", [])) != 6:
                            errors.append(f"inconsistent state mid-race: status={st}, vehicles={len(state.get('vehicles', []))}")
            except Exception as exc:
                errors.append((tid, repr(exc)))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)

        self.assertEqual(errors, [], f"Race errors: {errors}")

        status, _, data = self.req("POST", "/api/reset", "{}")
        self.assertEqual(status, 200)
        status, _, data = self.req("GET", "/api/state")
        self.assertEqual(status, 200)
        state = json.loads(data)
        self.assertEqual(len(state["vehicles"]), 6)
        self.assertEqual(state["metrics"]["errors"], 0)
        self.assertEqual([v["name"] for v in state["vehicles"]], [f"Car {i}" for i in range(1, 7)])
        for v in state["vehicles"]:
            self.assertIsInstance(v["s"], (int, float))
            self.assertIsInstance(v["kmh"], (int, float))
            self.assertIsInstance(v["a"], (int, float))

    def test_05_two_hundred_rapid_bad_json_posts(self):
        bad_payloads = [
            b"{bad",
            b"not json",
            b"[1, 2, 3]",
            b'"just a string"',
            b"42",
            b"\xff\xfe\xfd",
            b'{"preset": ',
            b"{'single': 'quotes'}",
        ]
        endpoints = ("/api/defenses", "/api/attack", "/api/gnss", "/api/reset")
        for i in range(200):
            payload = bad_payloads[i % len(bad_payloads)]
            path = endpoints[i % len(endpoints)]
            status, _, data = self.req("POST", path, payload)
            self.assertEqual(status, 400, f"request {i} to {path} with {payload!r} returned {status}")
            body = json.loads(data)
            self.assertFalse(body["ok"])


if __name__ == "__main__":
    unittest.main()
