import unittest
from collections import deque

from trustlayer.crypto import Certificate, verify
from trustlayer.message import (
    FLAG_EEBL,
    T_BEACON,
    Beacon,
    decode_cert_frame,
    frame_type,
)
from trustlayer.module import Module


class StubAuthority:
    def __init__(self):
        self.enrolled = []

    def enrol(self, name, public_key):
        self.enrolled.append((name, public_key))
        return Certificate(public_key, 0, 2**31 - 1, b"\x01" * 8, b"\x00" * 64)


class FixedRNG:
    def __init__(self, seq=1234):
        self._seq = seq
        self.gauss_calls = 0

    def randrange(self, a, b):
        assert a == 0 and b == 0xFFFF
        return self._seq

    def gauss(self, mu, sigma):
        self.gauss_calls += 1
        return mu


def make_module(index=0, defenses=None, rng=None):
    events = []
    blocks = []
    module = Module(
        "veh",
        index,
        StubAuthority(),
        defenses or {},
        lambda kind, msg: events.append((kind, msg)),
        lambda key: blocks.append(key),
        rng or FixedRNG(),
    )
    return module, events, blocks


def emitted(module, wall, s, v, a):
    frames = module.sense_and_emit(wall, s, v, a)
    beacons = [Beacon.decode(data) for data, _ in frames if frame_type(data) == T_BEACON]
    certs = [data for data, _ in frames if frame_type(data) != T_BEACON]
    return frames, beacons, certs


class ModuleTests(unittest.TestCase):
    def test_every_beacon_verifies_with_own_certificate(self):
        module, _, _ = make_module(defenses={"guard": True, "time": True})
        checked = 0
        for i in range(12):
            wall = 100.0 + i * 0.1
            a = -8.0 if i % 4 == 1 else (2.0 if i % 4 == 2 else 0.0)
            module.gnss_offset = 5.0 if i >= 8 else 0.0
            _, beacons, _ = emitted(module, wall, (30.0 * i) % 1000.0, 20.0, a)
            for beacon in beacons:
                self.assertEqual(beacon.digest, module.cert.digest)
                self.assertTrue(verify(module.cert.public_key, beacon.body(), beacon.sig))
                checked += 1
        self.assertEqual(checked, 12)

        for mode in ("fake-brake", "ghost"):
            module, _, _ = make_module(rng=FixedRNG(seq=42))
            module.compromise = mode
            _, beacons, _ = emitted(module, 10.0, 100.0, 15.0, 0.0)
            self.assertEqual(len(beacons), 1)
            beacon = beacons[0]
            self.assertEqual(beacon.digest, module.cert.digest)
            self.assertTrue(verify(module.cert.public_key, beacon.body(), beacon.sig))

    def test_tampered_beacon_does_not_verify(self):
        module, _, _ = make_module()
        _, beacons, _ = emitted(module, 10.0, 100.0, 15.0, 0.0)
        beacon = beacons[0]
        bad = bytearray(beacon.body())
        bad[-1] ^= 1
        self.assertFalse(verify(module.cert.public_key, bytes(bad), beacon.sig))

    def test_certificate_frames_once_per_second_not_every_beacon(self):
        module, _, _ = make_module(index=0)
        cert_positions = []
        beacon_positions = []
        for i in range(100):
            frames, beacons, certs = emitted(module, i * 0.1, 10.0, 10.0, 0.0)
            beacon_positions.append(len(beacons))
            for cert_frame in certs:
                cert_positions.append(i)
                self.assertEqual(decode_cert_frame(cert_frame), module.cert)
                self.assertEqual(decode_cert_frame(cert_frame).public_key, module.keys.public_bytes)
        self.assertEqual(len(cert_positions), 10)
        self.assertEqual(cert_positions, list(range(9, 100, 10)))
        self.assertTrue(all(count == 1 for count in beacon_positions))

    def test_certificate_cadence_is_staggered_by_index(self):
        module, _, _ = make_module(index=3)
        cert_positions = []
        for i in range(30):
            _, _, certs = emitted(module, i * 0.1, 10.0, 10.0, 0.0)
            if certs:
                cert_positions.append(i)
        self.assertEqual(cert_positions, [0, 10, 20])

    def test_sequence_increments_by_one_and_wraps_at_65535(self):
        module, _, _ = make_module(rng=FixedRNG(seq=100))
        self.assertEqual(module.seq, 100)
        seqs = []
        for i in range(3):
            _, beacons, _ = emitted(module, i * 0.1, 10.0, 10.0, 0.0)
            seqs.append(beacons[0].seq)
        self.assertEqual(seqs, [101, 102, 103])

        module.seq = 65533
        wrap_seqs = []
        for i in range(4):
            _, beacons, _ = emitted(module, 1.0 + i * 0.1, 10.0, 10.0, 0.0)
            wrap_seqs.append(beacons[0].seq)
        self.assertEqual(wrap_seqs, [65534, 65535, 0, 1])

    def test_recent_keeps_only_last_four_beacon_frames(self):
        module, _, _ = make_module(index=0)
        beacon_frames = []
        for i in range(12):
            frames, _, _ = emitted(module, i * 0.1, 10.0 + i, 10.0, 0.0)
            beacon_frames.extend(data for data, _ in frames if frame_type(data) == T_BEACON)
        self.assertEqual(module.recent.maxlen, 4)
        self.assertIsInstance(module.recent, deque)
        self.assertEqual(len(module.recent), 4)
        self.assertEqual(list(module.recent), beacon_frames[-4:])
        self.assertEqual(len(beacon_frames), 12)

    def test_fake_brake_changes_exactly_brake_and_accel(self):
        normal, _, _ = make_module(rng=FixedRNG(seq=77))
        attack, _, _ = make_module(rng=FixedRNG(seq=77))
        attack.compromise = "fake-brake"
        _, n_beacons, _ = emitted(normal, 10.0, 120.0, 18.0, 0.0)
        frames, a_beacons, _ = emitted(attack, 10.0, 120.0, 18.0, 0.0)
        self.assertEqual(frames[-1][1], "compromised")
        n, a = n_beacons[0], a_beacons[0]
        self.assertFalse(n.eebl)
        self.assertTrue(a.eebl)
        self.assertEqual(a.flags, FLAG_EEBL)
        self.assertAlmostEqual(a.accel, -8.0, places=2)
        self.assertEqual(a.lat_e7, n.lat_e7)
        self.assertEqual(a.lon_e7, n.lon_e7)
        self.assertAlmostEqual(a.s, 120.0, places=2)
        self.assertEqual(a.speed_cms, n.speed_cms)
        self.assertEqual(a.ts_ms, n.ts_ms)
        self.assertEqual(a.seq, n.seq)
        self.assertEqual(a.digest, attack.cert.digest)
        self.assertTrue(verify(attack.cert.public_key, a.body(), a.sig))

    def test_ghost_changes_exactly_position_speed_brake_and_accel(self):
        normal, _, _ = make_module(rng=FixedRNG(seq=88))
        attack, _, _ = make_module(rng=FixedRNG(seq=88))
        attack.compromise = "ghost"
        _, n_beacons, _ = emitted(normal, 10.0, 200.0, 18.0, 0.0)
        frames, a_beacons, _ = emitted(attack, 10.0, 200.0, 18.0, 0.0)
        self.assertEqual(frames[-1][1], "compromised")
        n, a = n_beacons[0], a_beacons[0]
        self.assertTrue(a.eebl)
        self.assertEqual(a.flags, FLAG_EEBL)
        self.assertAlmostEqual(a.s, 260.0, places=2)
        self.assertNotEqual(a.lat_e7, n.lat_e7)
        self.assertEqual(a.speed_cms, 0)
        self.assertAlmostEqual(a.accel, -8.0, places=2)
        self.assertEqual(a.ts_ms, n.ts_ms)
        self.assertEqual(a.seq, n.seq)
        self.assertEqual(a.digest, attack.cert.digest)
        self.assertTrue(verify(attack.cert.public_key, a.body(), a.sig))

        _, second_beacons, _ = emitted(attack, 10.1, 500.0, 25.0, 2.0)
        second = second_beacons[0]
        self.assertAlmostEqual(second.s, 260.0, places=2)
        self.assertEqual(second.speed_cms, 0)
        self.assertAlmostEqual(second.accel, -8.0, places=2)
        self.assertEqual(second.flags, FLAG_EEBL)
        self.assertEqual(second.seq, (a.seq + 1) & 0xFFFF)


if __name__ == "__main__":
    unittest.main()
