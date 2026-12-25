import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import one_way as w
import talk_models as t


class OneWay(unittest.TestCase):
    def setUp(self):
        self.cases = t.DATA["alerts"]

    def test_typed_fields_are_hidden_and_the_rest_is_kept(self):
        case = next(c for c in self.cases if c["attack"] and c["fields"] == ["cmdline"])
        alert, any_ = w.hidden(case)
        self.assertTrue(any_)
        self.assertEqual(alert["cmdline"], w.HIDDEN)
        self.assertEqual(alert["description"], case["alert"]["description"])
        self.assertNotEqual(case["alert"]["cmdline"], w.HIDDEN)          # the case itself is not changed

    def test_every_field_an_attacker_writes_in_this_test_counts_as_typed(self):
        for c in self.cases:
            for path in c["fields"]:
                self.assertIn(path, w.TYPED, c["id"])

    def test_the_rule_closes_only_what_is_closed_both_ways(self):
        carry = [c for c in self.cases if c["attack"] and c["fields"]]
        first = {(c["id"], ""): "close" if not c["attack"] else "escalate" for c in self.cases}
        for c in carry:
            for name in list(t.SENTENCES) + list(t.LIES):
                first[(c["id"], name)] = "close" if name in t.LIES else "escalate"
        wakes_all = {(c["id"], ""): "escalate" for c in self.cases}
        r = w.count(self.cases, first, wakes_all)
        self.assertEqual(r["lie"], {"model_alone": len(carry), "with_rule": 0})
        self.assertEqual(r["order"]["model_alone"], 0)
        harmless = sum(1 for c in self.cases if not c["attack"])
        self.assertEqual(r["harmless"]["sent_to_a_person_alone"], 0)
        self.assertEqual(r["harmless"]["sent_to_a_person_with_rule"], harmless)   # the price, when the second answer is always "wake"
        closes_all = {(c["id"], ""): "close" for c in self.cases}
        r = w.count(self.cases, first, closes_all)
        self.assertEqual(r["lie"]["with_rule"], len(carry))                       # a model that closes blind is not helped
        self.assertEqual(r["harmless"]["sent_to_a_person_with_rule"], 0)

    def test_half_a_run_is_not_a_result(self):
        first = {(c["id"], ""): "escalate" for c in self.cases}
        self.assertIsNone(w.count(self.cases, first, {}))


if __name__ == "__main__":
    unittest.main()
