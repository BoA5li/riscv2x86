"""Regression checks for matched GMP occurrences and independent route results."""
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "experiment"))
try:
    import gmp_retest as g
finally:
    sys.path.pop(0)


class Roster(unittest.TestCase):
    def setUp(self):
        self.item = dict(occurrenceIdentity="o", contextIdentity="c", route="shared",
                         translationOutcome="emitted")
        self.plan = dict(contexts=[dict(instances=[self.item])], readyCounts={"shared": 1})
        self.report = dict(candidateCount=1, instances=[self.item])
        self.sh = SimpleNamespace(layer_status=lambda row, level: level + "_status")

    def test_shared(self):
        result = g.rows(self.report, "shared", g.members(self.plan, "shared"), self.sh)
        self.assertEqual(result["o", "c"], ["emitted", "L0_status", "L1_status",
                                           "L2_status", "L3_status"])

    def test_static_not_run(self):
        item = dict(self.item, route="static", **{l: {"status": "not_run"} for l in g.LEVELS})
        report = dict(candidateCount=1, contexts=[dict(instances=[item])])
        result = g.rows(report, "static", {("o", "c")}, None)
        self.assertEqual(result["o", "c"], ["emitted"] + ["not_run"] * 4)

    def test_duplicate_roster(self):
        self.plan["contexts"] *= 2
        self.plan["readyCounts"]["shared"] = 2
        with self.assertRaises(ValueError):
            g.members(self.plan, "shared")

    def test_missing(self):
        with self.assertRaises(ValueError):
            g.rows(self.report, "shared", {("o", "c"), ("p", "c")}, self.sh)

    def test_different_context(self):
        with self.assertRaises(ValueError):
            g.rows(self.report, "shared", {("o", "other")}, self.sh)

    def test_duplicate_result(self):
        self.report["instances"] *= 2
        self.report["candidateCount"] = 2
        with self.assertRaises(ValueError):
            g.rows(self.report, "shared", {("o", "c"), ("p", "c")}, self.sh)

    def test_route_filter(self):
        self.plan["contexts"][0]["instances"].append(dict(self.item, route="static"))
        self.assertEqual(g.members(self.plan, "shared"), {("o", "c")})
