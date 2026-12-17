import unittest
import atrdf_field_v2 as exp


class FieldTest(unittest.TestCase):
    def test_no_raw_values_or_field_names(self):
        self.assertEqual(exp.field_features("/one?key=203", "", ""), exp.field_features("/two?q=742", "", ""))
        self.assertNotEqual(exp.pairs_shape("key=2&key=3"), exp.pairs_shape("x=2&y=3"))
        self.assertNotEqual(exp.field_features("/?x=123", "", ""),
                            exp.field_features("/", "application/x-www-form-urlencoded", "x=123"))
        self.assertEqual(exp.field_features("/", "application/json", '{"id":42}'),
                         exp.field_features("/", "application/json", '{"count":73}'))

    def test_confirmation_requires_fresh_evidence(self):
        ep, feat = "GET /test", ("GET", 1, 0, 0, "digits", "empty")
        normal = [("", i, str(i), ep, ("other",), 0) for i in range(30)]
        attack = [("", i, str(i), ep, feat, 1) for i in range(30, 40)]
        proposed = {(ep, feat)}
        self.assertFalse(exp.confirm(attack[:5], attack[:5] * 3 + normal, proposed)[0])
        self.assertEqual(exp.confirm(attack[:5], attack[5:] + normal, proposed)[0], proposed)
        self.assertFalse(exp.confirm(attack[:5], attack[5:] + normal[:-1], proposed)[0])
        self.assertFalse(exp.confirm(attack[:5], attack[5:] + normal + [("", 55, "55", ep, feat, 0)], proposed)[0])


if __name__ == "__main__":
    unittest.main()
