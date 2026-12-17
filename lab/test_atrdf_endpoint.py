import csv
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import atrdf_endpoint as exp


def row(i, y, shape, ep="GET /orders/{id}"):
    return ("2022-11-11", i, str(i), ep, ("GET", 0, shape, 1), y)


class EndpointTest(unittest.TestCase):
    def setUp(self):
        self.normal = [row(i, 0, 0) for i in range(30)]
        self.attack = [row(i, 1, 1) for i in range(30, 35)]

    def test_distinct_support_and_scope(self):
        self.assertFalse(exp.fit(self.normal + self.attack[:1] * 5, {})[0])
        self.assertFalse(exp.fit(self.normal[:29] + self.attack, {})[0])
        self.assertFalse(exp.fit(self.attack + [row(i, 0, 0, "GET /other") for i in range(30)], {})[0])
        rules, _ = exp.fit(self.normal + self.attack, {})
        self.assertEqual(len(rules), 1)
        self.assertFalse(exp.fit(self.normal + self.attack + [row(77, 0, 1)], {})[0])

    def test_absolute_fp_and_absent_normals(self):
        rules, _ = exp.fit(self.normal + self.attack, {})
        with TemporaryDirectory() as tmp, patch.object(exp, "OUT", Path(tmp)):
            uncovered = exp.evaluate("uncovered", self.attack, set(), {}, rules)
            self.assertTrue(uncovered["affected_endpoints_failing"])
            other = exp.evaluate("other", self.normal + self.attack + [row(77, 0, 1)], set(), {}, rules)
            self.assertFalse(other["passed"])
            with (Path(tmp) / "other-endpoints.csv").open(encoding="utf-8-sig") as f:
                data = next(csv.DictReader(f))
            self.assertEqual((data["C_FP"], data["FP_assessment"]), ("1", "absolute_fp_exceeded"))


if __name__ == "__main__":
    unittest.main()
