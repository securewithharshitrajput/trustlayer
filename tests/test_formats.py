"""Edge-case tests for the on-air frame formats and certificate crypto."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer.crypto import (CERT_LEN, SIG_LEN, Certificate, CertificateAuthority,  # noqa: E402
                               KeyPair, hashed_id8, verify)
from trustlayer.message import (BEACON_LEN, CERT_FRAME_LEN, RING_M, T_BEACON, T_CERT,  # noqa: E402
                                Beacon, decode_cert_frame, encode_cert_frame,
                                latlon_to_ring, ring_to_latlon)

DIGEST = b"\x01" * 8
ZERO_SIG = bytes(SIG_LEN)


def ring_gap(a: float, b: float) -> float:
    d = abs((a - b) % RING_M)
    return min(d, RING_M - d)


class TestBeaconBoundaries(unittest.TestCase):
    def assert_round_trip(self, b: Beacon) -> Beacon:
        if not b.sig:
            b.sig = ZERO_SIG
        data = b.encode()
        self.assertEqual(len(data), BEACON_LEN)
        d = Beacon.decode(data)
        for field in ("digest", "seq", "ts_ms", "lat_e7", "lon_e7", "speed_cms",
                      "heading_cdeg", "accel_cms2", "flags", "sig"):
            self.assertEqual(getattr(d, field), getattr(b, field), field)
        return d

    def test_speed_boundaries(self):
        for speed, expected in ((0.0, 0), (-1.0, 0), (655.35, 65535),
                                (655.36, 65535), (1e6, 65535)):
            with self.subTest(speed=speed):
                b = Beacon.build(DIGEST, 0, 0.0, 0.0, speed, 0.0, 0)
                self.assertEqual(b.speed_cms, expected)
                self.assertEqual(self.assert_round_trip(b).speed_cms, expected)
        self.assertEqual(Beacon.build(DIGEST, 0, 0.0, 0.0, 655.35, 0.0, 0).speed, 655.35)

    def test_acceleration_boundaries(self):
        for accel, expected in ((-327.68, -32768), (-327.69, -32768),
                                (327.67, 32767), (327.68, 32767),
                                (1e6, 32767), (-1e6, -32768)):
            with self.subTest(accel=accel):
                b = Beacon.build(DIGEST, 0, 0.0, 0.0, 0.0, accel, 0)
                self.assertEqual(b.accel_cms2, expected)
                self.assertEqual(self.assert_round_trip(b).accel_cms2, expected)
        for raw in (-32768, 32767):
            with self.subTest(raw=raw):
                b = Beacon(DIGEST, 0, 0, 0, 0, 0, 0, raw, 0, ZERO_SIG)
                self.assertEqual(self.assert_round_trip(b).accel_cms2, raw)

    def test_sequence_boundaries(self):
        for seq, expected in ((0, 0), (65535, 65535), (65536, 0), (0x1FFFF, 65535)):
            with self.subTest(seq=seq):
                b = Beacon.build(DIGEST, seq, 0.0, 0.0, 0.0, 0.0, 0)
                self.assertEqual(b.seq, expected)
                self.assertEqual(self.assert_round_trip(b).seq, expected)

    def test_timestamp_boundaries(self):
        b = Beacon.build(DIGEST, 0, 0.0, 0.0, 0.0, 0.0, 0)
        self.assertEqual(b.ts_ms, 0)
        self.assertEqual(self.assert_round_trip(b).ts_ms, 0)

        b = Beacon.build(DIGEST, 0, 1_700_000_000.25, 0.0, 0.0, 0.0, 0)
        self.assertEqual(b.ts_ms, 1_700_000_000_250)
        self.assertEqual(self.assert_round_trip(b).ts_ms, 1_700_000_000_250)

        b = Beacon(DIGEST, 0, 0xFFFFFFFFFFFF, 0, 0, 0, 0, 0, 0, ZERO_SIG)
        self.assertEqual(self.assert_round_trip(b).ts_ms, 0xFFFFFFFFFFFF)

    def test_position_boundaries(self):
        for s in (0.0, 999.9, 999.999):
            with self.subTest(s=s):
                b = Beacon.build(DIGEST, 0, 0.0, s, 0.0, 0.0, 0)
                d = self.assert_round_trip(b)
                self.assertLess(ring_gap(d.s, s), 0.05)


class TestRingConversions(unittest.TestCase):
    def test_round_trip_all_around_ring(self):
        for i in range(0, 1001):
            s = float(i) % RING_M
            with self.subTest(s=s):
                lat, lon = ring_to_latlon(s)
                self.assertLess(ring_gap(latlon_to_ring(lat, lon), s), 0.01)
        lat, lon = ring_to_latlon(999.9)
        self.assertLess(ring_gap(latlon_to_ring(lat, lon), 999.9), 0.01)

    def test_ring_start_wraps_consistently(self):
        lat0, lon0 = ring_to_latlon(0.0)
        lat1, lon1 = ring_to_latlon(RING_M)
        self.assertAlmostEqual(lat0, lat1, places=12)
        self.assertAlmostEqual(lon0, lon1, places=12)
        self.assertLess(ring_gap(latlon_to_ring(*ring_to_latlon(999.999)), 999.999), 0.01)


class TestFormatValidation(unittest.TestCase):
    def test_beacon_wrong_lengths_raise(self):
        for n in (0, 1, BEACON_LEN - 1, BEACON_LEN + 1, CERT_FRAME_LEN):
            data = (bytes([T_BEACON]) + bytes(n - 1)) if n else b""
            with self.subTest(n=n), self.assertRaises(ValueError):
                Beacon.decode(data)

    def test_beacon_wrong_type_raises(self):
        for t in (T_CERT, 0x00, 0xFF):
            with self.subTest(type=t), self.assertRaises(ValueError):
                Beacon.decode(bytes([t]) + bytes(BEACON_LEN - 1))

    def test_cert_frame_wrong_lengths_raise(self):
        for n in (0, 1, CERT_FRAME_LEN - 1, CERT_FRAME_LEN + 1):
            data = (bytes([T_CERT]) + bytes(n - 1)) if n else b""
            with self.subTest(n=n), self.assertRaises(ValueError):
                decode_cert_frame(data)

    def test_cert_frame_wrong_type_raises(self):
        for t in (T_BEACON, 0x00, 0xFF):
            with self.subTest(type=t), self.assertRaises(ValueError):
                decode_cert_frame(bytes([t]) + bytes(CERT_FRAME_LEN - 1))

    def test_certificate_wrong_lengths_raise(self):
        for n in (0, CERT_LEN - 1, CERT_LEN + 1):
            with self.subTest(n=n), self.assertRaises(ValueError):
                Certificate.decode(bytes(n))


class TestCertificate(unittest.TestCase):
    def setUp(self):
        self.ca = CertificateAuthority()
        self.key = KeyPair()
        self.cert = self.ca.issue(self.key.public_bytes, now=1_000_000)

    def test_encode_decode_round_trip(self):
        data = self.cert.encode()
        self.assertEqual(len(data), CERT_LEN)
        self.assertEqual(CERT_LEN, 114)
        self.assertEqual(Certificate.decode(data), self.cert)

        frame = encode_cert_frame(self.cert)
        self.assertEqual(len(frame), CERT_FRAME_LEN)
        self.assertEqual(frame[0], T_CERT)
        self.assertEqual(decode_cert_frame(frame), self.cert)

    def test_valid_at_exactly_at_boundaries(self):
        cert = self.cert
        self.assertTrue(cert.valid_at(cert.valid_from))
        self.assertTrue(cert.valid_at(cert.valid_to))
        self.assertTrue(cert.valid_at(float(cert.valid_from)))
        self.assertTrue(cert.valid_at(float(cert.valid_to)))
        self.assertFalse(cert.valid_at(cert.valid_from - 1))
        self.assertFalse(cert.valid_at(cert.valid_to + 1))

    def test_hashed_id8(self):
        self.assertEqual(len(hashed_id8(b"abc")), 8)
        self.assertNotEqual(hashed_id8(b"abc"), hashed_id8(b"abd"))
        self.assertEqual(len(self.cert.digest), 8)
        self.assertEqual(self.cert.digest, hashed_id8(self.cert.encode()))
        self.assertEqual(Certificate.decode(self.cert.encode()).digest, self.cert.digest)

        other = self.ca.issue(KeyPair().public_bytes, now=1_000_000)
        self.assertEqual(len(other.digest), 8)
        self.assertNotEqual(self.cert.digest, other.digest)


class TestVerify(unittest.TestCase):
    def setUp(self):
        self.key = KeyPair()
        self.data = b"trustlayer"
        self.sig = self.key.sign(self.data)

    def test_valid_signature_accepted(self):
        self.assertTrue(verify(self.key.public, self.data, self.sig))
        self.assertTrue(verify(self.key.public_bytes, self.data, self.sig))

    def test_wrong_length_signatures_rejected(self):
        for bad in (b"", self.sig[:63], self.sig + b"\x00", bytes(SIG_LEN * 2)):
            with self.subTest(length=len(bad)):
                self.assertFalse(verify(self.key.public, self.data, bad))

    def test_all_zero_signature_rejected(self):
        self.assertFalse(verify(self.key.public, self.data, bytes(SIG_LEN)))
        self.assertFalse(verify(self.key.public_bytes, self.data, bytes(SIG_LEN)))

    def test_different_key_rejected(self):
        other = KeyPair()
        self.assertFalse(verify(other.public, self.data, self.sig))
        self.assertFalse(verify(other.public_bytes, self.data, self.sig))
        self.assertFalse(verify(self.key.public, b"other data", self.sig))


if __name__ == "__main__":
    unittest.main()
