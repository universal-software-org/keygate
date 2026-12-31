"""Tests for coverage_ratchet.py: python3 -m unittest scripts/test_coverage_ratchet.py"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from coverage_ratchet import TOLERANCE, drops, measured, raised  # noqa: E402

ROOT = "/repo"


def report(**files):
    """an llvm-cov JSON summary with `file=(covered, count)` entries"""
    return {"data": [{"files": [
        {"filename": f"{ROOT}/{name.replace('__', '/')}.rs", "summary": {"lines": {"covered": c, "count": n}}}
        for name, (c, n) in files.items()
    ]}]}


class Measured(unittest.TestCase):
    def test_reads_percent_per_file_relative_to_the_root_and_skips_empty_files(self):
        got = measured(report(crates__a=(1, 3), crates__b=(0, 0)), ROOT)
        self.assertEqual(got, {"crates/a.rs": 33.3})


class Drops(unittest.TestCase):
    def test_a_drop_past_the_tolerance_fails_and_jitter_inside_it_does_not(self):
        recorded = {"a.rs": 80.0, "b.rs": 80.0}
        current = {"a.rs": 80.0 - TOLERANCE, "b.rs": 80.0 - TOLERANCE - 0.1}
        self.assertEqual([d.split(":")[0] for d in drops(current, recorded)], ["b.rs"])

    def test_new_and_deleted_files_are_not_drops(self):
        self.assertEqual(list(drops({"new.rs": 0.0}, {"gone.rs": 90.0})), [])


class Raised(unittest.TestCase):
    def test_keeps_the_higher_number_adds_new_files_and_forgets_deleted_ones(self):
        recorded = {"up.rs": 50.0, "down.rs": 90.0, "gone.rs": 70.0}
        current = {"up.rs": 60.0, "down.rs": 89.8, "new.rs": 10.0}
        self.assertEqual(raised(current, recorded), {"down.rs": 90.0, "new.rs": 10.0, "up.rs": 60.0})


if __name__ == "__main__":
    unittest.main()
