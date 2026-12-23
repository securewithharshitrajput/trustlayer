"""FleetLab tests: every attack with checks on and off, hash-chain rules,
quota boundaries, audit, and model installation checks."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer.fleet import (CAP_SHARE, FLAG_SHARE, FleetLab, Model,  # noqa: E402
                              canonical, h)


def center_records(lab, car, n, label="car"):
    return [car.record(list(lab.centers[label]), label, car.installed) for _ in range(n)]


class TestFleetAttacks(unittest.TestCase):
    def test_poison_with_checks_on(self):
        lab = FleetLab(seed=7)
        lab.set_defended(True)
        result = lab.attack("poison")
        self.assertEqual(result, "poison attack ran in a learning round")
        self.assertGreaterEqual(lab.history[-1]["recall"]["pedestrian"], 90)
        self.assertLessEqual(len(lab.store), 5 * 40)
        self.assertTrue(all(r["v"] != "Car 3" for r in lab.store))
        self.assertGreaterEqual(len(lab.quarantine), 240)
        self.assertTrue(any(q["v"] == "Car 3" and "vehicle flagged: 200/240" in q["why"]
                            for q in lab.quarantine))
        self.assertEqual(len(lab.rejected), 0)

    def test_poison_with_checks_off(self):
        lab = FleetLab(seed=7)
        lab.set_defended(False)
        result = lab.attack("poison")
        self.assertEqual(result, "poison attack ran in a learning round")
        self.assertEqual(len(lab.store), 440)
        self.assertEqual(len(lab.quarantine), 0)
        self.assertEqual(len(lab.rejected), 0)
        self.assertLess(lab.history[-1]["recall"]["pedestrian"], 70)

    def test_delete_with_checks_on(self):
        lab = FleetLab(seed=7)
        lab.set_defended(True)
        lab.attack("delete")
        car5 = {r["seq"] for r in lab.store if r["v"] == "Car 5"}
        self.assertIn(17, car5)
        self.assertNotIn(18, car5)
        self.assertNotIn(19, car5)
        self.assertIn(20, car5)
        self.assertTrue(any(q["v"] == "Car 5" and q["seq"] == 19 and "chain break" in q["why"]
                            for q in lab.quarantine))
        self.assertTrue(any(e["level"] == "detect" and "Car 5" in e["text"]
                            and "hash chain broken at record #19" in e["text"]
                            and "1 missing" in e["text"] for e in lab.events))
        self.assertEqual(len(lab.rejected), 0)
        self.assertGreaterEqual(lab.history[-1]["recall"]["pedestrian"], 90)

    def test_delete_with_checks_off(self):
        lab = FleetLab(seed=7)
        lab.set_defended(False)
        lab.attack("delete")
        car5 = {r["seq"] for r in lab.store if r["v"] == "Car 5"}
        self.assertIn(17, car5)
        self.assertNotIn(18, car5)
        self.assertIn(19, car5)
        self.assertIn(20, car5)
        self.assertEqual(len(lab.store), 239)
        self.assertEqual(len(lab.quarantine), 0)
        self.assertEqual(len(lab.rejected), 0)
        self.assertFalse(any("hash chain broken" in e["text"] for e in lab.events))

    def test_inject_with_checks_on(self):
        lab = FleetLab(seed=7)
        lab.set_defended(True)
        lab.attack("inject")
        rogue = "Car 9 (unregistered)"
        self.assertEqual(len(lab.rejected), 40)
        self.assertTrue(all(r["v"] == rogue and "unknown device" in r["why"]
                            for r in lab.rejected))
        self.assertEqual(len([r for r in lab.store if r["v"] == rogue]), 0)
        self.assertLessEqual(len(lab.store), 240)
        self.assertGreaterEqual(lab.history[-1]["recall"]["pedestrian"], 90)

    def test_inject_with_checks_off(self):
        lab = FleetLab(seed=7)
        lab.set_defended(False)
        lab.attack("inject")
        rogue = "Car 9 (unregistered)"
        self.assertEqual(len(lab.store), 280)
        self.assertEqual(len([r for r in lab.store if r["v"] == rogue]), 40)
        self.assertEqual(len(lab.quarantine), 0)
        self.assertEqual(len(lab.rejected), 0)

    def test_tamper_store_with_checks_on(self):
        lab = FleetLab(seed=7)
        lab.set_defended(True)
        self.assertEqual(lab.attack("tamper-store"), "run a learning round first")
        lab.run_round()
        before = len(lab.store)
        self.assertEqual(lab.attack("tamper-store"), "1 tampered")
        self.assertEqual(len(lab.store), before)
        self.assertTrue(any(e["level"] == "detect" and "Audit found 1 tampered record" in e["text"]
                            for e in lab.events))

    def test_tamper_store_with_checks_off(self):
        lab = FleetLab(seed=7)
        lab.set_defended(False)
        self.assertEqual(lab.attack("tamper-store"), "run a learning round first")
        lab.run_round()
        before = len(lab.store)
        self.assertEqual(lab.attack("tamper-store"), "no audit (defences off)")
        self.assertEqual(len(lab.store), before)
        self.assertTrue(any(e["level"] == "harm" and "No audit trail" in e["text"]
                            for e in lab.events))
        self.assertFalse(any(e["level"] == "detect" for e in lab.events))

    def test_tamper_model_with_checks_on(self):
        lab = FleetLab(seed=7)
        lab.set_defended(True)
        result = lab.attack("tamper-model")
        self.assertEqual(result, "6× rejected: bad release signature")
        self.assertTrue(all(v.installed == 1 and v.model.version == 1 for v in lab.vehicles))
        self.assertEqual(len(lab.history), 1)
        self.assertTrue(any(e["level"] == "detect" and "Tampered model pushed" in e["text"]
                            for e in lab.events))

    def test_tamper_model_with_checks_off(self):
        lab = FleetLab(seed=7)
        lab.set_defended(False)
        result = lab.attack("tamper-model")
        self.assertEqual(result, "6× installed v2")
        self.assertTrue(all(v.installed == 2 and v.model.version == 2 for v in lab.vehicles))
        self.assertTrue(all(v.model.predict(list(lab.centers["pedestrian"]))[0] == "empty-road"
                            for v in lab.vehicles))
        self.assertEqual(len(lab.history), 1)
        self.assertTrue(any(e["level"] == "harm" and "Tampered model pushed" in e["text"]
                            for e in lab.events))

    def test_rollback_with_checks_on(self):
        lab = FleetLab(seed=7)
        lab.set_defended(True)
        self.assertEqual(lab.attack("rollback"), "run a learning round first")
        lab.run_round()
        result = lab.attack("rollback")
        self.assertEqual(result, "6× rejected: v1 is older than installed v2 (rollback)")
        self.assertTrue(all(v.installed == 2 and v.model.version == 2 for v in lab.vehicles))
        self.assertTrue(any(e["level"] == "detect" and "Rollback pushed" in e["text"]
                            for e in lab.events))

    def test_rollback_with_checks_off(self):
        lab = FleetLab(seed=7)
        lab.set_defended(False)
        self.assertEqual(lab.attack("rollback"), "run a learning round first")
        lab.run_round()
        result = lab.attack("rollback")
        self.assertEqual(result, "6× installed v1")
        self.assertTrue(all(v.installed == 1 and v.model.version == 1 for v in lab.vehicles))
        self.assertTrue(any(e["level"] == "harm" and "Rollback pushed" in e["text"]
                            for e in lab.events))


class TestHashChain(unittest.TestCase):
    def test_gap_is_quarantined_and_chain_resyncs(self):
        lab = FleetLab(seed=7)
        car = lab.vehicles[0]
        recs = center_records(lab, car, 5)
        for rec in recs[:2]:
            self.assertEqual(lab.ingest([rec]),
                             {"accepted": 1, "quarantined": 0, "rejected": 0})
        out = lab.ingest([recs[3]])
        self.assertEqual(out, {"accepted": 0, "quarantined": 1, "rejected": 0})
        q = lab.quarantine[-1]
        self.assertEqual((q["v"], q["seq"]), ("Car 1", 4))
        self.assertIn("1 record(s) missing before #4", q["why"])
        self.assertTrue(any(e["level"] == "detect" and "record #4 (1 missing)" in e["text"]
                            for e in lab.events))
        out = lab.ingest([recs[4]])
        self.assertEqual(out["accepted"], 1)
        self.assertEqual([r["seq"] for r in lab.store], [1, 2, 5])

    def test_reordered_records_are_quarantined_without_losing_the_next(self):
        lab = FleetLab(seed=7)
        car = lab.vehicles[0]
        recs = center_records(lab, car, 5)
        self.assertEqual(lab.ingest([recs[0]])["accepted"], 1)
        out = lab.ingest([recs[2]])
        self.assertEqual(out, {"accepted": 0, "quarantined": 1, "rejected": 0})
        self.assertIn("1 record(s) missing before #3", lab.quarantine[-1]["why"])
        out = lab.ingest([recs[1]])
        self.assertEqual(out, {"accepted": 0, "quarantined": 1, "rejected": 0})
        self.assertIn("chain break at #2", lab.quarantine[-1]["why"])
        out = lab.ingest([recs[3]])
        self.assertEqual(out, {"accepted": 1, "quarantined": 0, "rejected": 0})
        out = lab.ingest([recs[4]])
        self.assertEqual(out, {"accepted": 1, "quarantined": 0, "rejected": 0})
        self.assertEqual([q["seq"] for q in lab.quarantine], [3, 2])
        self.assertEqual([r["seq"] for r in lab.store], [1, 4, 5])

    def test_replayed_old_records_cannot_rewind_or_duplicate(self):
        lab = FleetLab(seed=7)
        car = lab.vehicles[0]
        recs = center_records(lab, car, 5)
        for rec in recs:
            self.assertEqual(lab.ingest([rec])["accepted"], 1)
        self.assertEqual([r["seq"] for r in lab.store], [1, 2, 3, 4, 5])
        out = lab.ingest([recs[1]])
        self.assertEqual(out, {"accepted": 0, "quarantined": 1, "rejected": 0})
        self.assertIn("chain break at #2", lab.quarantine[-1]["why"])
        out = lab.ingest([recs[2]])
        self.assertEqual(out, {"accepted": 0, "quarantined": 1, "rejected": 0})
        self.assertIn("chain break at #3", lab.quarantine[-1]["why"])
        self.assertEqual(len(lab.store), 5)
        fresh = car.record(list(lab.centers["car"]), "car", car.installed)
        out = lab.ingest([fresh])
        self.assertEqual(out, {"accepted": 1, "quarantined": 0, "rejected": 0})
        self.assertEqual([r["seq"] for r in lab.store], [1, 2, 3, 4, 5, 6])


class TestBoundaries(unittest.TestCase):
    def _cap_lab(self, car1_count, others):
        lab = FleetLab(seed=7)
        batch = []
        for car, n in zip(lab.vehicles, [car1_count] + others):
            batch += center_records(lab, car, n)
        return lab, batch

    def test_contribution_cap_exact_boundary_is_accepted(self):
        self.assertEqual(int(CAP_SHARE * 100), 30)
        lab, batch = self._cap_lab(30, [15, 15, 15, 15, 10])
        out = lab.ingest(batch)
        self.assertEqual(out, {"accepted": 100, "quarantined": 0, "rejected": 0})
        self.assertEqual(len(lab.quarantine), 0)

    def test_contribution_cap_one_over_is_quarantined(self):
        lab, batch = self._cap_lab(31, [17, 17, 17, 17, 1])
        out = lab.ingest(batch)
        self.assertEqual(out, {"accepted": 99, "quarantined": 1, "rejected": 0})
        q = lab.quarantine[-1]
        self.assertEqual((q["v"], q["seq"], q["why"]),
                         ("Car 1", 31, "contribution cap: one vehicle cannot dominate a round"))
        self.assertEqual([r["seq"] for r in lab.store if r["v"] == "Car 1"],
                         list(range(1, 31)))

    def _flag_lab(self, bad_count):
        lab = FleetLab(seed=7)
        batch = []
        car1 = lab.vehicles[0]
        for i in range(8):
            if i < bad_count:
                batch.append(car1.record(list(lab.centers["pedestrian"]), "empty-road", 1))
            else:
                batch.append(car1.record(list(lab.centers["car"]), "car", 1))
        others = [18, 18, 18, 19, 19]
        for car, n in zip(lab.vehicles[1:], others):
            batch += center_records(lab, car, n)
        return lab, batch

    def test_flag_threshold_exact_boundary_does_not_flag(self):
        self.assertEqual(2 / 8, FLAG_SHARE)
        lab, batch = self._flag_lab(2)
        out = lab.ingest(batch)
        self.assertEqual(out, {"accepted": 98, "quarantined": 2, "rejected": 0})
        whys = [q["why"] for q in lab.quarantine]
        self.assertTrue(all("disagrees with fleet model" in w for w in whys))
        self.assertFalse(any("vehicle flagged" in w for w in whys))
        self.assertEqual([r["seq"] for r in lab.store if r["v"] == "Car 1"],
                         [3, 4, 5, 6, 7, 8])

    def test_flag_threshold_above_boundary_flags_whole_upload(self):
        lab, batch = self._flag_lab(3)
        out = lab.ingest(batch)
        self.assertEqual(out, {"accepted": 92, "quarantined": 8, "rejected": 0})
        self.assertTrue(all(q["why"] == "vehicle flagged: 3/8 labels disagree"
                            for q in lab.quarantine))
        self.assertFalse(any(r["v"] == "Car 1" for r in lab.store))


class TestAudit(unittest.TestCase):
    def test_audit_before_and_after_insider_edit(self):
        lab = FleetLab(seed=7)
        lab.set_defended(True)
        lab.run_round()
        self.assertEqual(lab.audit(), "clean")
        self.assertTrue(any(e["level"] == "info" and "verify against their signatures" in e["text"]
                            for e in lab.events))
        target = next(r for r in reversed(lab.store) if r["label"] == "pedestrian")
        target["label"] = "empty-road"
        self.assertEqual(lab.audit(), "1 tampered")
        self.assertTrue(any(e["level"] == "detect" and "Audit found 1 tampered record" in e["text"]
                            for e in lab.events))

    def test_audit_with_defences_off_reports_nothing(self):
        lab = FleetLab(seed=7)
        lab.set_defended(False)
        lab.run_round()
        target = next(r for r in reversed(lab.store) if r["label"] == "pedestrian")
        self.assertEqual(lab.audit(), "no audit (defences off)")
        target["label"] = "empty-road"
        self.assertEqual(lab.audit(), "no audit (defences off)")
        self.assertFalse(any(e["level"] == "detect" for e in lab.events))


class TestInstall(unittest.TestCase):
    def test_model_bytes_not_matching_manifest_hash(self):
        for defended in (True, False):
            with self.subTest(defended=defended):
                lab = FleetLab(seed=7)
                lab.set_defended(defended)
                data, manifest = lab.releases[1]
                model = Model.from_bytes(data)
                model.points = [(p, "empty-road" if l == "pedestrian" else l)
                                for p, l in model.points]
                evil = model.to_bytes()
                self.assertNotEqual(h(evil), manifest["sha256"])
                car = lab.vehicles[0]
                result = lab._install(car, evil, manifest)
                if defended:
                    self.assertEqual(result,
                                     "rejected: model file hash does not match the signed manifest")
                    self.assertEqual(car.installed, 1)
                    self.assertEqual(car.model_hash, manifest["sha256"])
                    self.assertEqual(car.model.predict(list(lab.centers["pedestrian"]))[0],
                                     "pedestrian")
                else:
                    self.assertEqual(result, "installed v1")
                    self.assertEqual(car.model_hash, h(evil))
                    self.assertEqual(car.model.predict(list(lab.centers["pedestrian"]))[0],
                                     "empty-road")

    def test_manifest_with_same_version_as_installed(self):
        for defended in (True, False):
            with self.subTest(defended=defended):
                lab = FleetLab(seed=7)
                lab.set_defended(defended)
                car = lab.vehicles[0]
                new_data = Model(1, lab.seed_points[:12]).to_bytes()
                new_manifest = {"version": 1, "sha256": h(new_data),
                                "note": "same-version replacement"}
                new_manifest["sig"] = lab.release_key.sign(
                    canonical({k: new_manifest[k] for k in ("version", "sha256", "note")})).hex()
                self.assertEqual(car.installed, 1)
                result = lab._install(car, new_data, new_manifest)
                if defended:
                    self.assertEqual(result,
                                     "rejected: v1 is older than installed v1 (rollback)")
                    self.assertNotEqual(car.model_hash, h(new_data))
                else:
                    self.assertEqual(result, "installed v1")
                    self.assertEqual(car.model_hash, h(new_data))
                self.assertEqual(car.installed, 1)


if __name__ == "__main__":
    unittest.main()
