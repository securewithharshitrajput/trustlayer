"""Fast unit tests for tools/mutate.py (AST discovery, application, and reporting)."""
from __future__ import annotations

import ast
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tools.mutate import (  # noqa: E402
    DEFAULT_FILES,
    MutantResult,
    ROOT,
    apply_mutation,
    discover_mutants,
    format_markdown,
    run_mutations,
)


SAMPLE_SRC = """\
def check(x, y):
    if x < 10 and y == 0:
        return True
    if x >= 20 or y != 5.0:
        return False
    return (x + 2.0) - y
"""


class TestMutateDiscoveryAndApply(unittest.TestCase):
    def test_discovers_all_requested_mutant_kinds(self):
        specs = discover_mutants("sample.py", SAMPLE_SRC)
        descs = [s.desc for s in specs]
        self.assertTrue(any("flip `<` -> `<=`" in d for d in descs))
        self.assertTrue(any("flip `>=` -> `>`" in d for d in descs))
        self.assertTrue(any("flip `==` -> `!=`" in d for d in descs))
        self.assertTrue(any("flip `!=` -> `==`" in d for d in descs))
        self.assertTrue(any("flip `and` -> `or`" in d for d in descs))
        self.assertTrue(any("flip `or` -> `and`" in d for d in descs))
        self.assertTrue(any("flip `True` -> `False`" in d for d in descs))
        self.assertTrue(any("flip `False` -> `True`" in d for d in descs))
        self.assertTrue(any("flip `+` -> `-`" in d for d in descs))
        self.assertTrue(any("flip `-` -> `+`" in d for d in descs))
        self.assertTrue(any("10 -> 11 (+10%)" in d for d in descs))
        self.assertTrue(any("10 -> 9 (-10%)" in d for d in descs))
        self.assertTrue(any("5.0 -> 5.5 (+10%)" in d for d in descs))
        self.assertTrue(any("delete return guard" in d for d in descs))
        self.assertFalse(any(d.startswith("0 ->") for d in descs))

    def test_apply_mutation_one_at_a_time_and_valid_syntax(self):
        specs = discover_mutants("sample.py", SAMPLE_SRC)
        for spec in specs:
            mutated = apply_mutation(SAMPLE_SRC, spec)
            self.assertNotEqual(mutated, SAMPLE_SRC)
            ast.parse(mutated)

    def test_all_five_target_files_generate_valid_mutants(self):
        for rel_path in DEFAULT_FILES:
            src = (ROOT / rel_path).read_text(encoding="utf-8")
            specs = discover_mutants(rel_path, src)
            self.assertGreater(len(specs), 0, rel_path)
            for spec in specs:
                ast.parse(apply_mutation(src, spec))


class TestMutateRunnerAndReport(unittest.TestCase):
    def test_run_mutations_uses_temp_copy_and_respects_limit(self):
        seen_cwds: list[Path] = []
        mbd_before = (ROOT / "trustlayer/mbd.py").read_text(encoding="utf-8")

        def fake_suite(work_dir: Path, python_exe: str, timeout: int) -> tuple[bool, bool]:
            seen_cwds.append(work_dir)
            self.assertNotEqual(work_dir.resolve(), ROOT.resolve())
            self.assertEqual(timeout, 120)
            return (len(seen_cwds) % 2 == 1), False

        with mock.patch("tools.mutate._run_suite", side_effect=fake_suite):
            by_file = run_mutations(["trustlayer/mbd.py"], limit=3, timeout=120, jobs=1)

        self.assertEqual(len(by_file["trustlayer/mbd.py"]), 3)
        self.assertEqual(len(seen_cwds), 3)
        self.assertFalse(any(p.exists() for p in seen_cwds))
        self.assertEqual((ROOT / "trustlayer/mbd.py").read_text(encoding="utf-8"), mbd_before)

    def test_format_markdown_lists_kill_rate_and_survivors(self):
        specs = discover_mutants("trustlayer/mbd.py", SAMPLE_SRC)[:2]
        by_file = {
            "trustlayer/mbd.py": [
                MutantResult(specs[0], killed=True, timed_out=False, duration=0.1),
                MutantResult(specs[1], killed=False, timed_out=False, duration=0.2),
            ]
        }
        md = format_markdown(by_file)
        self.assertIn("50.0%", md)
        self.assertIn(f"trustlayer/mbd.py:{specs[1].lineno}", md)
        self.assertNotIn(f"trustlayer/mbd.py:{specs[0].lineno} — {specs[0].desc}", md)


if __name__ == "__main__":
    unittest.main()
