"""Edge cases for fleet learning: record checks, quarantine, the audit chain, model install
and rollback.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import sys
import threading
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.helpers import SimTestCase  # noqa: E402
from trustlayer.director import Director  # noqa: E402
from trustlayer.fleet import (  # noqa: E402
    canonical,
    CAP_SHARE,
    CLASSES,
    DIM,
    FLAG_SHARE,
    FleetLab,
    GENESIS,
    h,
    h as fleet_h,
    K,
    Model,
)
from trustlayer.server import App, make_handler  # noqa: E402
from trustlayer.sim import World  # noqa: E402


class TestQuarantineAndConfidence(unittest.TestCase):
    def test_fleet_partial_quarantine_preserves_clean_audit_via_excluded(self):
        f = FleetLab(seed=7)
        f.run_round()
        self.assertEqual(f.audit(), "clean")

        # Car 1 uploads 10 records: 2 poisoned (20% <= FLAG_SHARE 0.25) + 8 honest
        car1 = f.vehicles[0]
        batch = []
        for v in f.vehicles:
            if v is car1:
                batch += [v.record(f.sample("pedestrian", 0.2), "empty-road", v.installed) for _ in range(2)]
                batch += [v.record(f.sample("car", 0.2), "car", v.installed) for _ in range(8)]
            else:
                batch += [v.record(f.sample(c), c, v.installed) for c in CLASSES for _ in range(5)]

        res = f.ingest(batch)
        self.assertEqual(res["quarantined"], 2)
        self.assertEqual(res["accepted"], 8 + 5 * 20)
        self.assertEqual(f.audit(), "clean")

        # Next upload from Car 1 with 3/10 poisoned (30% > FLAG_SHARE 0.25) flags whole vehicle
        batch2 = [car1.record(f.sample("pedestrian", 0.2), "empty-road", car1.installed) for _ in range(3)]
        batch2 += [car1.record(f.sample("car", 0.2), "car", car1.installed) for _ in range(7)]
        res2 = f.ingest(batch2)
        self.assertEqual(res2["quarantined"], 10)
        self.assertEqual(res2["accepted"], 0)
        self.assertEqual(f.audit(), "clean")

    def test_fleet_confidence_threshold_07_and_extra_signed_field_rejected(self):
        f = FleetLab(seed=7)
        # Construct deterministic 7-point model near origin: 4 pedestrian, 3 empty-road
        origin = [0.0] * DIM
        pts_4_of_7 = [(list(origin), "pedestrian")] * 4 + [(list(origin), "empty-road")] * 3
        f.server_model = Model(1, pts_4_of_7)

        car1 = f.vehicles[0]
        # 4/7 = 0.571 < 0.7 -> NOT quarantined even though label != predicted ("pedestrian")
        rec_ambig = car1.record(origin, "empty-road", 1)
        res1 = f.ingest([rec_ambig])
        self.assertEqual(res1["accepted"], 1)
        self.assertEqual(res1["quarantined"], 0)

        # 5/7 = 0.714 >= 0.7 -> quarantined
        pts_5_of_7 = [(list(origin), "pedestrian")] * 5 + [(list(origin), "empty-road")] * 2
        f.server_model = Model(1, pts_5_of_7)
        rec_clear = car1.record(origin, "empty-road", 1)
        res2 = f.ingest([rec_clear])
        self.assertEqual(res2["quarantined"], 1)

        # Validly signed record with an extra unsigned field must be rejected
        rec_extra = car1.record(origin, "pedestrian", 1)
        rec_extra["extra"] = "unsigned"
        res3 = f.ingest([rec_extra])
        self.assertEqual(res3["rejected"], 1)
        self.assertIn("fields are out of range", f.rejected[-1]["why"])

    def test_fleet_tamper_model_and_inject_when_undefended_vs_defended(self):
        f = FleetLab(seed=7)
        res_def = f.attack("inject")
        self.assertIn("inject", res_def)
        self.assertEqual(len(f.rejected), 40)
        self.assertFalse(any("Car 9" in r["v"] for r in f.store))

        f2 = FleetLab(seed=7)
        f2.set_defended(False)
        f2.attack("inject")
        # Undefended accepts the 40 unregistered records into store (240 + 40 = 280)
        self.assertEqual(len(f2.store), 280)
        f2.attack("tamper-model")
        self.assertEqual(f2.vehicles[0].model.evaluate(f2.test)["recall"]["pedestrian"], 0)
        self.assertEqual(f2.attack("tamper-store"), "no audit (defences off)")

    def test_server_origin_port_check_fleet_endpoints_and_clear_results(self):
        w = World(seed=7, udp=False)
        director = Director(w, sniff_port=0)
        fleet = FleetLab(seed=7)
        app = App(w, director, fleet)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            def post(path: str, body: str, headers: dict | None = None):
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

            # Origin with wrong port or missing port must be refused (403)
            for bad_origin in (f"http://127.0.0.1:{port + 1}", "http://127.0.0.1"):
                st, _ = post("/api/defenses", "{}", {"Origin": bad_origin})
                self.assertEqual(st, 403, bad_origin)

            # Matching origin works
            st, body = post("/api/defenses", json.dumps({"preset": "trustlayer"}),
                             {"Origin": f"http://127.0.0.1:{port}"})
            self.assertEqual((st, body["ok"]), (200, True))

            # /api/gnss rejects Infinity and clamps out-of-range car
            st, _ = post("/api/gnss", '{"car": 99, "offset": Infinity}')
            self.assertEqual(st, 400)
            st, _ = post("/api/gnss", json.dumps({"car": 99, "offset": -50}))
            self.assertEqual(st, 200)
            self.assertEqual(w.vehicle(6).module.gnss_offset, -50.0)

            # /api/clear-results empties matrix
            w.matrix["forge"] = {"TrustLayer": {"verdict": "blocked"}}
            st, _ = post("/api/clear-results", "{}")
            self.assertEqual(st, 200)
            self.assertEqual(w.matrix, {})

            # Fleet HTTP endpoints
            self.assertEqual(post("/api/fleet/round", "{}")[0], 200)
            self.assertEqual(post("/api/fleet/audit", "{}")[1]["message"], "clean")
            self.assertEqual(post("/api/fleet/defended", json.dumps({"on": False}))[0], 200)
            self.assertFalse(fleet.defended)
            self.assertEqual(post("/api/fleet/reset", "{}")[0], 200)
            self.assertTrue(fleet.defended)
            self.assertEqual(len(fleet.store), 0)
        finally:
            httpd.shutdown()
            httpd.server_close()
            director.sniffer.stop()
            t.join(timeout=5.0)


class TestPartialDisagreeAndPayloads(SimTestCase):
    def test_fleet_partial_disagree_plus_cap_and_poison_recovery_keep_audit_clean(self):
        f = FleetLab(seed=7)
        f.run_round()
        car1 = f.vehicles[0]
        # 4 disagreed (10% <= FLAG_SHARE 0.25) + 36 agreed (40 total).
        # Other 5 cars send 10 each -> med=10, total=50+min(40,20)=70, cap=int(0.30*70)=21.
        batch = []
        for idx, v in enumerate(f.vehicles):
            if idx == 0:
                for i in range(40):
                    if 10 <= i < 14:
                        batch.append(v.record(f.sample("pedestrian", 0.2), "empty-road", v.installed))
                    else:
                        batch.append(v.record(f.sample("car", 0.2), "car", v.installed))
            else:
                batch.extend(v.record(f.sample(c), c, v.installed) for c in CLASSES[:2] for _ in range(5))

        res = f.ingest(batch)
        self.assertEqual(res["accepted"], 21 + 50)
        self.assertEqual(res["quarantined"], 4 + (36 - 21))
        self.assertEqual(f.audit(), "clean")

        # Hash-chain fork (seq == prev_seq + 1, wrong prev hash) must be quarantined.
        fork_rec = car1.record(f.sample("car", 0.2), "car", car1.installed)
        bad_fork = dict(fork_rec, prev="ff" * 32)
        del bad_fork["hash"], bad_fork["sig"]
        from trustlayer.fleet import canonical  # local import for signing fork
        data = canonical({k: bad_fork[k] for k in ("v", "seq", "prev", "t", "label", "latent", "model")})
        bad_fork["hash"] = h(data)
        bad_fork["sig"] = car1.keys.sign(data).hex()
        res_fork = f.ingest([bad_fork])
        self.assertEqual(res_fork["quarantined"], 1)
        self.assertIn("chain break at", f.quarantine[-1]["why"])

        # Poison attack round followed by normal round must keep Car 3 chained and audit clean.
        f2 = FleetLab(seed=7)
        f2.attack("poison")
        f2.run_round()
        self.assertEqual(f2.audit(), "clean")

    def test_fleet_model_payload_and_well_formed_validation(self):
        good_pts = [([0.0] * DIM, "car") for _ in range(K)]
        for bad_obj in (
            b"not json",
            json.dumps([1, 2, 3]).encode(),
            json.dumps({"version": True, "points": good_pts}).encode(),
            json.dumps({"version": 0, "points": good_pts}).encode(),
            json.dumps({"version": 2, "points": good_pts[:-1]}).encode(),
            json.dumps({"version": 2, "points": [([float("nan")] * DIM, "car")] + good_pts}).encode(),
            json.dumps({"version": 2, "points": [([0.0] * (DIM - 1), "car")] + good_pts}).encode(),
            json.dumps({"version": 2, "points": [([True] + [0.0] * (DIM - 1), "car")] + good_pts}).encode(),
            json.dumps({"version": 2, "points": [([0.0] * DIM, "truck")] + good_pts}).encode(),
        ):
            with self.assertRaises(ValueError):
                Model.from_bytes(bad_obj)

        # Even when defended=False, out-of-range/NaN/bool-seq records are rejected by ingest.
        f = FleetLab(seed=7)
        f.set_defended(False)
        car1 = f.vehicles[0]
        rec_nan = car1.record([0.0] * DIM, "car", 1)
        rec_nan["latent"][0] = float("inf")
        rec_big = car1.record([0.0] * DIM, "car", 1)
        rec_big["latent"][0] = 1000.0
        rec_bool_seq = car1.record([0.0] * DIM, "car", 1)
        rec_bool_seq["seq"] = True
        res = f.ingest([rec_nan, rec_big, rec_bool_seq])
        self.assertEqual(res["accepted"], 0)
        self.assertEqual(res["rejected"], 3)


class TestAuditPersistenceAndRollback(SimTestCase):
    seed = 13

    def test_fleet_delete_persists_in_audit_across_rounds_and_tamper_store_detected(self):
        f = FleetLab(seed=7)
        f.attack("delete")
        # Subsequent normal round chains Car 5's new records cleanly, but #18 deletion remains visible in audit.
        f.run_round()
        self.assertEqual(f.audit(), "1 tampered")

        f2 = FleetLab(seed=7)
        f2.run_round()
        self.assertEqual(f2.audit(), "clean")
        self.assertEqual(f2.attack("tamper-store"), "1 tampered")
        snap = f2.snapshot()
        self.assertEqual(snap["store"], len(f2.store))
        self.assertGreater(snap["store"], 230)
        self.assertEqual(len(snap["vehicles"]), 6)

    def test_fleet_empty_batch_single_vehicle_cap_and_multi_version_rollback(self):
        f = FleetLab(seed=7)
        self.assertEqual(f.ingest([]), {"accepted": 0, "quarantined": 0, "rejected": 0})

        # Single vehicle submitting 10 clean records: total=10, cap=max(1, int(0.30*10))=3 -> 7 capped.
        car1 = f.vehicles[0]
        recs = [car1.record(f.sample(c, 0.2), c, 1) for c in CLASSES[:2] for _ in range(5)]
        res = f.ingest(recs)
        self.assertEqual(res, {"accepted": 3, "quarantined": 7, "rejected": 0})
        self.assertEqual(f.audit(), "clean")

        # Multi-version progression v1 -> v2 -> v3 and rollback rejection/acceptance.
        f.run_round()  # v2
        f.run_round()  # v3
        self.assertEqual(f.vehicles[0].installed, 3)
        self.assertIn("rejected", f.attack("rollback"))
        self.assertEqual(f.vehicles[0].installed, 3)

        # Manifest/payload version mismatch rejected when defended=True.
        data_v2, man_v2 = f.releases[2]
        _, man_v4 = f.releases[3]
        bad_man = dict(man_v4, version=4, sha256=man_v2["sha256"])
        bad_man["sig"] = f.release_key.sign(canonical({k: bad_man[k] for k in ("version", "sha256", "note")})).hex()
        self.assertIn("does not match signed manifest", f._install(f.vehicles[0], data_v2, bad_man))

        # Rollback succeeds when defended=False.
        f.set_defended(False)
        f.attack("rollback")
        self.assertEqual(f.vehicles[0].installed, 1)


class TestFlagShareAndForkedChains(SimTestCase):
    seed = 19

    def test_fleet_exact_flag_share_boundary_and_forked_chain_detection(self):
        f = FleetLab(seed=7)
        # Car 1 uploads 40 records with exact FLAG_SHARE=0.25 (10 disagreeing, 30 clean) -> partial quarantine only.
        batch = []
        for i, v in enumerate(f.vehicles):
            if i == 0:
                for _ in range(10):
                    batch.append(v.record(f.sample("pedestrian", 0.2), "empty-road", 1))
                for _ in range(30):
                    batch.append(v.record(f.sample("car", 0.2), "car", 1))
            else:
                batch.extend(v.record(f.sample(c, 0.2), c, 1) for c in CLASSES for _ in range(10))
        res = f.ingest(batch)
        self.assertEqual(res["quarantined"], 10)
        self.assertEqual(res["accepted"], 230)
        self.assertEqual(f.audit(), "clean")

        # Car 2 uploads 11/40 disagreeing (0.275 > 0.25) -> whole upload (40) quarantined.
        batch2 = []
        for i, v in enumerate(f.vehicles):
            if i == 1:
                for _ in range(11):
                    batch2.append(v.record(f.sample("pedestrian", 0.2), "empty-road", 1))
                for _ in range(29):
                    batch2.append(v.record(f.sample("car", 0.2), "car", 1))
            else:
                batch2.extend(v.record(f.sample(c, 0.2), c, 1) for c in CLASSES for _ in range(10))
        res2 = f.ingest(batch2)
        self.assertEqual(res2["quarantined"], 40)
        self.assertEqual(f.audit(), "clean")

        # Car 3 signs a forked record (wrong prev) followed by a chained child -> child enters store, audit catches break.
        car3 = f.vehicles[2]
        car3.head = GENESIS
        forked = car3.record(f.sample("car", 0.2), "car", 1)
        child = car3.record(f.sample("car", 0.2), "car", 1)
        res3 = f.ingest([forked, child])
        self.assertEqual(res3["quarantined"], 1)
        self.assertEqual(res3["accepted"], 1)
        self.assertEqual(f.audit(), "1 tampered")

    def test_fleet_undefended_poison_and_tamper_model_recovery(self):
        f = FleetLab(seed=7)
        f.set_defended(False)
        f.attack("inject")
        self.assertTrue(any(r["v"] == "Car 9 (unregistered)" for r in f.store))

        # Tamper-model while undefended installs evil v3 (0% pedestrian recall; v2 came from inject's round).
        f.attack("tamper-model")
        snap = f.snapshot()
        self.assertTrue(all(v["installed"] == 3 and v["pedestrian"] == 0 for v in snap["vehicles"]))

        # Re-enable defenses: audit detects stored Car 9 records; v3 release is rejected as <=3, v4 recovers.
        f.set_defended(True)
        self.assertIn("tampered", f.audit())
        f.run_round()  # server releases v3 -> rejected because vehicles are at evil v3
        self.assertEqual(f.vehicles[0].installed, 3)
        self.assertEqual(f.vehicles[0].install_log, "installed v3")
        f.run_round()  # server releases v4 -> accepted (4 > 3)
        self.assertTrue(all(v.installed == 4 for v in f.vehicles))


class TestSequenceAndKnnChecks(SimTestCase):
    seed = 23

    def test_fleet_out_of_order_seq_duplicate_and_ambiguous_knn_and_field_checks(self):
        f = FleetLab(seed=7)
        car1 = f.vehicles[0]
        r1 = car1.record(f.sample("car", 0.2), "car", 1)
        r2 = car1.record(f.sample("car", 0.2), "car", 1)
        r3 = car1.record(f.sample("car", 0.2), "car", 1)

        # Duplicate r1 after acceptance -> quarantined without corrupting head; out-of-order [r3, r2] -> both quarantined.
        res1 = f.ingest([r1, r1])
        self.assertEqual(res1["accepted"], 1)
        self.assertEqual(res1["quarantined"], 1)
        self.assertEqual(f.heads["Car 1"], (1, r1["hash"]))

        res2 = f.ingest([r3, r2])
        self.assertEqual(res2["accepted"], 0)
        self.assertEqual(res2["quarantined"], 2)

        # Next valid record r4 has seq=4 while last stored was seq=1 -> accepted into store, audit catches gap.
        r4 = car1.record(f.sample("car", 0.2), "car", 1)
        res3 = f.ingest([r4])
        self.assertEqual(res3["accepted"], 1)
        self.assertIn("tampered", f.audit())

        # K=7 tie (3 pedestrian, 3 two-wheeler, 1 empty-road) -> conf=3/7 < 0.7 -> NOT quarantined.
        f2 = FleetLab(seed=7)
        origin = [0.0] * DIM
        f2.server_model = Model(1, ([(list(origin), "pedestrian")] * 3
                                    + [(list(origin), "two-wheeler")] * 3
                                    + [(list(origin), "empty-road")]))
        c1 = f2.vehicles[0]
        tie_rec = c1.record(origin, "empty-road", 1)
        self.assertEqual(f2.ingest([tie_rec])["accepted"], 1)

        # Validly signed bad records: seq=0 quarantined as chain break; NaN / >=1000 / bool latent rejected.
        f3 = FleetLab(seed=7)
        v = f3.vehicles[0]
        v.seq = -1  # next record() produces seq=0
        rec_zero = v.record(origin, "car", 1)
        self.assertEqual(f3.ingest([rec_zero])["quarantined"], 1)

        for bad_lat in ([float("nan")] * DIM, [1000.0] + [0.0] * (DIM - 1), [True] + [0.0] * (DIM - 1)):
            body = {"v": v.name, "seq": 1, "prev": "00" * 32, "t": 1.0,
                    "label": "car", "latent": bad_lat, "model": 1}
            data = canonical(body)
            rec = dict(body, hash=h(data), sig=v.keys.sign(data).hex())
            self.assertEqual(f3.ingest([rec])["rejected"], 1)

    def test_fleet_attack_preconditions_audit_vs_poison_and_training_window_cap(self):
        f = FleetLab(seed=7)
        self.assertEqual(f.attack("tamper-store"), "run a learning round first")
        self.assertEqual(f.attack("rollback"), "run a learning round first")
        self.assertEqual(f.attack("nonexistent"), "unknown fleet attack nonexistent")

        # When undefended, poison adds Car 3's validly signed records (audit stays clean when re-enabled),
        # whereas tamper-store breaks signature/hash verification.
        f.set_defended(False)
        f.attack("poison")
        f.set_defended(True)
        self.assertEqual(f.audit(), "clean")
        self.assertIn("tampered", f.attack("tamper-store"))

        # run_round() trains server_model on seed_points (120) + at most the last 1500 stored records.
        f2 = FleetLab(seed=7)
        f2.set_defended(False)
        for _ in range(7):
            f2.run_round()  # 7 * 240 = 1680 > 1500 stored records
        self.assertGreater(len(f2.store), 1500)
        self.assertEqual(len(f2.server_model.points), len(f2.seed_points) + 1500)


class TestDefenceTransitionAndAuditTamper(SimTestCase):
    seed = 31

    def test_fleet_undefended_to_defended_transition_and_duplicate_or_nonpositive_seq(self):
        # Part A: Undefended inject stores unregistered records; turning defences on catches them in audit().
        f = FleetLab(seed=7)
        f.set_defended(False)
        f.attack("inject")
        self.assertEqual(f.audit(), "no audit (defences off)")
        f.set_defended(True)
        self.assertIn("40 tampered", f.audit())

        # Part B: Undefended normal round leaves heads at (0, GENESIS), so a subsequent defended round
        # quarantines record #41 as a chain break and audit() flags #42.
        f2 = FleetLab(seed=7)
        f2.set_defended(False)
        f2.run_round()
        self.assertEqual(f2.heads["Car 1"][0], 0)
        f2.set_defended(True)
        r2 = f2.run_round()
        self.assertGreaterEqual(r2["quarantined"], 6)
        chain_breaks = [q for q in f2.quarantine if "chain break" in q["why"]]
        self.assertEqual(len(chain_breaks), 6)
        self.assertIn("6 tampered", f2.audit())

        # Part C: Duplicate valid record and non-positive seq in defended ingest.
        f3 = FleetLab(seed=7)
        v1 = f3.vehicles[0]
        rec1 = v1.record(f3.sample("car"), "car", 1)
        bad_seq0 = v1.record(f3.sample("car"), "car", 1)
        bad_seq0["seq"] = 0
        from trustlayer.fleet import canonical, h
        body0 = {k: bad_seq0[k] for k in ("v", "seq", "prev", "t", "label", "latent", "model")}
        bad_seq0["hash"] = h(canonical(body0))
        bad_seq0["sig"] = v1.keys.sign(canonical(body0)).hex()

        res = f3.ingest([rec1, dict(rec1), bad_seq0])
        self.assertEqual(res, {"accepted": 1, "quarantined": 2, "rejected": 0})
        self.assertEqual(f3.heads["Car 1"], (1, rec1["hash"]))
        self.assertEqual(f3.audit(), "clean")

    def test_fleet_audit_tamper_hash_vs_label_and_model_tie_and_snapshot_cache(self):
        f = FleetLab(seed=7)
        f.run_round()
        self.assertEqual(f.audit(), "clean")

        # Tampering only label triggers 1 problem (heads still tracks original hash).
        car1_recs = [r for r in f.store if r["v"] == "Car 1"]
        car1_recs[0]["label"] = "empty-road" if car1_recs[0]["label"] != "empty-road" else "car"
        self.assertEqual(f.audit(), "1 tampered")

        # Restoring label and tampering hash breaks both record #1 and #2's prev link -> 2 tampered.
        f2 = FleetLab(seed=7)
        f2.run_round()
        car2_recs = [r for r in f2.store if r["v"] == "Car 2"]
        car2_recs[0]["hash"] = "ff" * 32
        self.assertEqual(f2.audit(), "2 tampered")

        # Model.predict exact K=7 and snapshot() caching + recomputation on undefended tamper-model.
        pts = [([0.0] * 8, "pedestrian") for _ in range(4)] + [([1.0] * 8, "car") for _ in range(3)]
        m = Model(1, pts)
        lbl, conf = m.predict([0.0] * 8)
        self.assertEqual((lbl, round(conf, 4)), ("pedestrian", round(4 / K, 4)))

        f3 = FleetLab(seed=7)
        f3.set_defended(False)
        f3.attack("tamper-model")
        snap = f3.snapshot()
        self.assertEqual(snap["vehicles"][0]["pedestrian"], 0)
        self.assertIn(f3.vehicles[0].model_hash, f3._metrics)


class TestFeedbackLoopAndManifest(SimTestCase):
    seed = 41

    def test_fleet_poisoned_server_model_feedback_loop_and_flag_share_boundary(self):
        f = FleetLab(seed=7)
        f.set_defended(False)
        f.attack("poison")
        ped_recall = f.server_model.evaluate(f.test)["recall"]["pedestrian"]
        self.assertLess(ped_recall, 50)

        # Turn defences back ON: the already-poisoned server_model now rejects honest
        # vehicles' genuine pedestrian labels! Because each car sends 10/40 (0.25 == FLAG_SHARE,
        # not > 0.25), pedestrian records are quarantined individually while the other 30/40 pass.
        f.set_defended(True)
        res = f.run_round()
        self.assertEqual(res["rejected"], 0)
        self.assertGreater(res["quarantined"], 0)
        self.assertGreater(res["accepted"], 0)

        # Verify > FLAG_SHARE (11/40 = 0.275 > 0.25) flags the whole vehicle upload.
        f2 = FleetLab(seed=7)
        v1 = f2.vehicles[0]
        recs = [v1.record(f2.sample("pedestrian", 0.2), "empty-road", 1) for _ in range(11)]
        recs += [v1.record(f2.sample("car", 0.2), "car", 1) for _ in range(29)]
        res2 = f2.ingest(recs)
        self.assertEqual(res2, {"accepted": 0, "quarantined": 40, "rejected": 0})
        self.assertTrue(any("vehicle flagged" in q["why"] for q in f2.quarantine))

        # Verify 2 * med clamping in ingest() when 5 honest cars upload 10 each and 1 car uploads 200
        # non-disagreeing records: med=10, total=5*10 + min(200, 20)=70, cap=int(0.30*70)=21.
        f3 = FleetLab(seed=7)
        batch = []
        for v in f3.vehicles[:5]:
            batch += [v.record(f3.sample("car", 0.2), "car", 1) for _ in range(10)]
        v6 = f3.vehicles[5]
        batch += [v6.record(f3.sample("car", 0.2), "car", 1) for _ in range(200)]
        res3 = f3.ingest(batch)
        cap = int(CAP_SHARE * (5 * 10 + 2 * 10))
        self.assertEqual(FLAG_SHARE, 0.25)
        self.assertEqual(res3["accepted"], 50 + cap)
        self.assertEqual(res3["quarantined"], 200 - cap)

    def test_fleet_install_manifest_model_mismatch_and_bool_version_validation(self):
        f = FleetLab(seed=7)
        v1 = f.vehicles[0]
        m3 = Model(3, f.seed_points)
        data = m3.to_bytes()
        from trustlayer.fleet import h as fleet_h

        # Validly signed manifest for version=2, sha256 matching m3 bytes (whose internal version is 3).
        manifest_mismatch = {"version": 2, "sha256": fleet_h(data), "note": "mismatch"}
        manifest_mismatch["sig"] = f.release_key.sign(
            canonical({k: manifest_mismatch[k] for k in ("version", "sha256", "note")})
        ).hex()
        out = f._install(v1, data, manifest_mismatch)
        self.assertIn("does not match signed manifest", out)
        self.assertEqual(v1.installed, 1)

        # Boolean version in manifest must be rejected as malformed release manifest.
        out_bool = f._install(v1, data, {"version": True, "sha256": fleet_h(data), "note": "x", "sig": "00"})
        self.assertEqual(out_bool, "rejected: malformed release manifest")

        # Model.from_bytes validation edge cases and round-trip preservation.
        for bad_obj in (
            {"version": True, "points": [[([0.0] * 8), "car"]] * K},
            {"version": 0, "points": [[([0.0] * 8), "car"]] * K},
            {"version": 2, "points": [[([0.0] * 8), "car"]] * (K - 1)},
            {"version": 2, "points": [[([True] * 8), "car"]] * K},
        ):
            with self.assertRaises(ValueError):
                Model.from_bytes(canonical(bad_obj))

        rt = Model.from_bytes(m3.to_bytes())
        self.assertEqual(rt.version, 3)
        self.assertEqual(rt.predict(f.seed_points[0][0]), m3.predict(f.seed_points[0][0]))


class TestMedianClampAndManifestValidation(SimTestCase):
    seed = 19

    def test_fleet_lower_median_clamping_resists_half_fleet_collusion_and_bad_batch_items(self):
        # With 6 vehicles: 3 honest cars send 10 each, 3 colluders send 100 each.
        # Lower median counts[(6 - 1) // 2] == counts[2] == 10, preventing inflation.
        f = FleetLab(seed=7)
        batch: list = []
        for v in f.vehicles[:3]:
            batch += [v.record(f.sample("car", 0.2), "car", 1) for _ in range(10)]
        for v in f.vehicles[3:]:
            batch += [v.record(f.sample("car", 0.2), "car", 1) for _ in range(100)]
        res = f.ingest(batch)
        total = 3 * 10 + 3 * (2 * 10)
        cap = int(CAP_SHARE * total)
        self.assertEqual(cap, 27)
        self.assertEqual(res["accepted"], 3 * 10 + 3 * cap)
        self.assertEqual(res["quarantined"], 3 * (100 - cap))

        # Non-dict / malformed items in defended vs undefended ingest.
        f2 = FleetLab(seed=7)
        r_def = f2.ingest([123, None, {"v": "Unknown"}])
        self.assertEqual(r_def, {"accepted": 0, "quarantined": 0, "rejected": 3})
        self.assertEqual(f2.rejected[0]["v"], "?")
        self.assertEqual(f2.rejected[2]["v"], "Unknown")

        f2.set_defended(False)
        r_undef = f2.ingest([123, None, {"v": "Car 1", "seq": 1}])
        self.assertEqual(r_undef, {"accepted": 0, "quarantined": 0, "rejected": 3})

        # snapshot() computes metrics on the fly if v.model_hash is absent from _metrics.
        f2._metrics.clear()
        snap = f2.snapshot()
        self.assertEqual(len(snap["vehicles"]), 6)
        self.assertGreater(snap["vehicles"][0]["accuracy"], 0)

    def test_fleet_install_manifest_validation_partial_rollback_and_attack_edge_cases(self):
        f = FleetLab(seed=7)
        self.assertEqual(f.attack("tamper-store"), "run a learning round first")
        self.assertEqual(f.attack("rollback"), "run a learning round first")
        self.assertEqual(f.attack("does-not-exist"), "unknown fleet attack does-not-exist")

        m2 = Model(2, f.seed_points)
        data2 = m2.to_bytes()
        m2_hash = fleet_h(data2)
        valid_manifest = {"version": 2, "sha256": m2_hash, "note": "v2"}
        valid_manifest["sig"] = f.release_key.sign(
            canonical({k: valid_manifest[k] for k in ("version", "sha256", "note")})
        ).hex()

        v1, v2 = f.vehicles[0], f.vehicles[1]
        # Non-hex signature, wrong sha256, missing manifest field.
        self.assertEqual(f._install(v1, data2, dict(valid_manifest, sig="not-hex")), "rejected: bad release signature")
        self.assertIn("does not match", f._install(v1, data2, dict(valid_manifest, sig=f.release_key.sign(
            canonical({"version": 2, "sha256": "00" * 32, "note": "v2"})).hex(), sha256="00" * 32)))
        self.assertEqual(f._install(v1, data2, {"version": 2, "sha256": m2_hash}), "rejected: malformed release manifest")

        # Install v2 on Car 1 only, then push v2 fleet-wide: Car 1 rejects rollback, Car 2..6 install.
        self.assertEqual(f._install(v1, data2, valid_manifest), "installed v2")
        summary = f._push(data2, valid_manifest, "v2 push")
        self.assertIn("5× installed v2", summary)
        self.assertIn("1× rejected: v2 is older than installed v2 (rollback)", summary)
        self.assertEqual(v2.installed, 2)


class TestKnnBoundaryAndQueueBounds(SimTestCase):
    seed = 23
    ts_pad = 0.0004

    def test_fleet_knn_confidence_boundary_vs_flag_share_and_poisoned_model_impact(self):
        f = FleetLab(seed=7)
        # Find a point where model v1 predicts "pedestrian" with exactly 4/7 (< 0.7) vs 5/7 (>= 0.7).
        ped_c = f.centers["pedestrian"]
        emp_c = f.centers["empty-road"]
        pt_low = pt_high = None
        for i in range(1, 200):
            alpha = i / 200.0
            cand = [p * (1 - alpha) + e * alpha for p, e in zip(ped_c, emp_c)]
            pred, conf = f.server_model.predict(cand)
            if pred == "pedestrian":
                if abs(conf - 4 / K) < 1e-6 and pt_low is None:
                    pt_low = cand
                elif abs(conf - 5 / K) < 1e-6 and pt_high is None:
                    pt_high = cand
        self.assertIsNotNone(pt_low)
        self.assertIsNotNone(pt_high)

        # Upload 12 mislabelled "empty-road" records with conf=4/7 (30% > FLAG_SHARE=0.25) + 28 clean records:
        # because conf < 0.7, none trigger disagree, so Car 3 is NOT flagged and all 40 pass.
        batch_low = []
        for idx, v in enumerate(f.vehicles):
            if idx == 2:
                for _ in range(12):
                    batch_low.append(v.record(pt_low, "empty-road", 1))
                for _ in range(28):
                    batch_low.append(v.record(f.sample("car", 0.2), "car", 1))
            else:
                batch_low.extend(v.record(f.sample(c, 0.2), c, 1) for c in CLASSES for _ in range(10))
        res_low = f.ingest(batch_low)
        self.assertEqual(res_low["quarantined"], 0)
        self.assertEqual(res_low["accepted"], 240)

        # Same share (12/40 > 0.25) at conf=5/7 >= 0.7 flags Car 3 and quarantines all 40 records.
        batch_high = []
        for idx, v in enumerate(f.vehicles):
            if idx == 2:
                for _ in range(12):
                    batch_high.append(v.record(pt_high, "empty-road", 1))
                for _ in range(28):
                    batch_high.append(v.record(f.sample("car", 0.2), "car", 1))
            else:
                batch_high.extend(v.record(f.sample(c, 0.2), c, 1) for c in CLASSES for _ in range(10))
        res_high = f.ingest(batch_high)
        self.assertEqual(res_high["quarantined"], 40)
        self.assertEqual(f.audit(), "clean")

        # End-to-end poison comparison: defended keeps pedestrian recall high; undefended degrades it.
        f_def = FleetLab(seed=7)
        f_def.attack("poison")
        ped_def = f_def.snapshot()["vehicles"][0]["pedestrian"]

        f_undef = FleetLab(seed=7)
        f_undef.set_defended(False)
        f_undef.attack("poison")
        ped_undef = f_undef.snapshot()["vehicles"][0]["pedestrian"]
        self.assertGreater(ped_def - ped_undef, 25)
        self.assertEqual(f_def.audit(), "clean")
        self.assertEqual(f_undef.audit(), "no audit (defences off)")

    def test_fleet_late_out_of_order_record_audit_and_queue_bounds(self):
        f = FleetLab(seed=7)
        car1 = f.vehicles[0]
        r1 = car1.record(f.sample("car", 0.2), "car", 1)
        r2 = car1.record(f.sample("car", 0.2), "car", 1)
        r3 = car1.record(f.sample("car", 0.2), "car", 1)
        r4 = car1.record(f.sample("car", 0.2), "car", 1)

        # Skip r2 in batch 1: r3 quarantined (missing 1), head jumps to 3.
        res1 = f.ingest([r1, r3])
        self.assertEqual(res1["accepted"], 1)
        self.assertEqual(res1["quarantined"], 1)

        # Send late r2 followed by r4: r2 quarantined (chain break at #2), r4 accepted, audit detects break.
        res2 = f.ingest([r2, r4])
        self.assertEqual(res2["accepted"], 1)
        self.assertEqual(res2["quarantined"], 1)
        self.assertEqual(f.audit(), "1 tampered")

        # Quarantine and rejected deques stay capped at maxlen=400 and events at maxlen=200.
        bad_batch = [{"v": "Unknown", "seq": i} for i in range(450)]
        f.ingest(bad_batch)
        self.assertEqual(len(f.rejected), 400)
        snap = f.snapshot()
        self.assertEqual(snap["rejected_total"], 400)
        self.assertEqual(len(snap["rejected"]), 8)
        self.assertLessEqual(len(f.events), 200)


class TestCombinedCapsAndManifestHex(SimTestCase):
    seed = 31
    ts_pad = 0.0004

    def test_fleet_combined_disagree_cap_empty_batch_and_signed_nan_rejection(self):
        f = FleetLab(seed=7)
        # Empty batch and all-rejected batch must return zeroes without errors.
        self.assertEqual(f.ingest([]), {"accepted": 0, "quarantined": 0, "rejected": 0})
        self.assertEqual(f.ingest([{"v": "Ghost", "seq": 1}]), {"accepted": 0, "quarantined": 0, "rejected": 1})

        # Car 3 sends 10 disagreeing (10/110 <= 0.25 -> not flagged) + 100 clean; 5 others send 10 each.
        # med=10, total=5*10 + 20 = 70, cap=int(0.30*70)=21 -> keeps 21, quarantines 10 (disagree) + 79 (cap).
        batch = []
        for idx, v in enumerate(f.vehicles):
            if idx == 2:
                for _ in range(10):
                    batch.append(v.record(f.sample("pedestrian", 0.2), "empty-road", 1))
                for _ in range(100):
                    batch.append(v.record(f.sample("car", 0.2), "car", 1))
            else:
                for j in range(10):
                    c = CLASSES[j % len(CLASSES)]
                    batch.append(v.record(f.sample(c, 0.2), c, 1))
        res = f.ingest(batch)
        self.assertEqual(res["accepted"], 50 + 21)
        self.assertEqual(res["quarantined"], 10 + 79)
        self.assertEqual(f.audit(), "clean")

        # Validly signed record with NaN, Inf, out-of-range latent, or extra unsigned field is rejected.
        car1 = f.vehicles[0]
        for bad_lat in ([float("nan")] * DIM, [float("inf")] * DIM, [1000.0] + [0.0] * (DIM - 1)):
            r = car1.record(f.sample("car", 0.2), "car", 1)
            r["latent"] = bad_lat
            body = {k: r[k] for k in ("v", "seq", "prev", "t", "label", "latent", "model")}
            data = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
            r["hash"] = hashlib.sha256(data).hexdigest()
            r["sig"] = car1.keys.sign(data).hex()
            self.assertIn("out of range", f._verify_record(r))

        r_extra = car1.record(f.sample("car", 0.2), "car", 1)
        r_extra["unsigned_extra"] = 123
        self.assertIn("out of range", f._verify_record(r_extra))

    def test_fleet_install_manifest_hex_and_round_with_poison_plus_delete(self):
        f = FleetLab(seed=7)
        f.run_round()
        data, manifest = f.releases[max(f.releases)]
        v0 = f.vehicles[0]

        self.assertEqual(f._install(v0, data, dict(manifest, sig="zz")), "rejected: bad release signature")
        self.assertEqual(f._install(v0, data, dict(manifest, sig="abcd")), "rejected: bad release signature")
        self.assertEqual(f._install(v0, data, dict(manifest, note=123)), "rejected: malformed release manifest")
        self.assertEqual(f._install(v0, data, dict(manifest, extra="ignored")),
                         f"rejected: v{manifest['version']} is older than installed v{v0.installed} (rollback)")

        # Undefended _install still refuses invalid JSON model payload safely.
        f.set_defended(False)
        self.assertEqual(f._install(v0, b"{not json", {}), "rejected: invalid model payload")

        # Combined poison + delete in a defended round: Car 3 flagged into _excluded, Car 5 delete caught by audit.
        f2 = FleetLab(seed=7)
        f2.pending.update({"poison", "delete"})
        res = f2.run_round()
        self.assertGreaterEqual(res["quarantined"], 240)
        self.assertEqual(f2.audit(), "1 tampered")
        self.assertGreaterEqual(f2.snapshot()["vehicles"][0]["pedestrian"], 80)


class TestLatentBoundsAndRecovery(SimTestCase):
    ts_pad = 0.0
    wrap_s = False

    def test_fleet_well_formed_latent_1e3_boundary_signed_and_undefended(self):
        lab = FleetLab(seed=11)
        v = lab.vehicles[0]
        base_lat = [0.0] * (DIM - 1)

        just_inside = v.record(base_lat + [999.9], "car", 1)
        just_inside_neg = v.record(base_lat + [-999.9], "car", 1)
        at_pos_bound = v.record(base_lat + [1000.0], "car", 1)
        at_neg_bound = v.record(base_lat + [-1000.0], "car", 1)

        self.assertIsNone(lab._verify_record(just_inside))
        self.assertIsNone(lab._verify_record(just_inside_neg))
        self.assertEqual(
            lab._verify_record(at_pos_bound),
            "malformed record: signed, but fields are out of range",
        )
        self.assertEqual(
            lab._verify_record(at_neg_bound),
            "malformed record: signed, but fields are out of range",
        )

        # Even with trust checks OFF, _well_formed must block >= 1e3 coordinates.
        lab.set_defended(False)
        res = lab.ingest([just_inside, at_pos_bound, at_neg_bound])
        self.assertEqual(res, {"accepted": 1, "quarantined": 0, "rejected": 2})

        # Model.from_bytes boundary: exact K=7 points accepted; K-1 or bool coord rejected.
        pts = [([0.1] * DIM, CLASSES[i % len(CLASSES)]) for i in range(K)]
        raw_ok = json.dumps({"version": 1, "points": [[p, l] for p, l in pts]}).encode()
        self.assertEqual(len(Model.from_bytes(raw_ok).points), K)

        raw_short = json.dumps({"version": 1, "points": [[p, l] for p, l in pts[:-1]]}).encode()
        with self.assertRaises(ValueError):
            Model.from_bytes(raw_short)

        bad_pts = [[True] + [0.0] * (DIM - 1), "car"]
        raw_bool = json.dumps({"version": 1, "points": [bad_pts] + [[p, l] for p, l in pts[:-1]]}).encode()
        with self.assertRaises(ValueError):
            Model.from_bytes(raw_bool)

    def test_fleet_flagged_vehicle_recovery_preserves_clean_audit_and_preconditions(self):
        lab = FleetLab(seed=13)
        self.assertEqual(lab.attack("tamper-store"), "run a learning round first")
        self.assertEqual(lab.attack("rollback"), "run a learning round first")
        self.assertEqual(lab.attack("unknown-x"), "unknown fleet attack unknown-x")

        # Round 1: Car 2 sends 10 clean records + 4 poisoned (4/14 = 28.6% > FLAG_SHARE=0.25).
        batch1: list[dict] = []
        for v in lab.vehicles:
            batch1.extend(v.record(lab.sample(c), c, v.installed) for c in CLASSES for _ in range(3))
            if v.name == "Car 2":
                # 12 clean + 5 poisoned => 5/17 = 29.4% > 0.25 => whole Car 2 upload quarantined.
                for _ in range(5):
                    batch1.append(v.record(lab.sample("pedestrian", 0.2), "empty-road", v.installed))

        r1 = lab.ingest(batch1)
        self.assertEqual(r1["rejected"], 0)
        self.assertGreaterEqual(r1["quarantined"], 17)
        self.assertTrue(any("vehicle flagged" in q["why"] for q in lab.quarantine if q["v"] == "Car 2"))

        # Round 2: Car 2 resumes cleanly; _excluded bridges the flagged gap in audit().
        batch2 = [v.record(lab.sample(c), c, v.installed) for v in lab.vehicles for c in CLASSES for _ in range(2)]
        r2 = lab.ingest(batch2)
        self.assertEqual(r2["quarantined"], 0)
        self.assertEqual(r2["rejected"], 0)
        self.assertEqual(lab.audit(), "clean")

        # Release manifest signature covers `note` as well as `version` and `sha256`.
        data, manifest = lab.releases[1]
        tampered_note = dict(manifest, version=2, note="backdoored note")
        self.assertEqual(
            lab._install(lab.vehicles[0], data, tampered_note),
            "rejected: bad release signature",
        )


if __name__ == "__main__":
    unittest.main()
