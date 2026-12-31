import os
import tempfile
import unittest

import yaml

from engine.rules import RuleError, load_rules


VALID = {"id": "TEST-001", "name": "Test rule", "severity": "medium", "type": "match",
         "conditions": {"event|eq": "test"}}


class RuleValidationTests(unittest.TestCase):
    def load_doc(self, rule, lists=None):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "test.yml"), "w", encoding="utf-8") as stream:
                yaml.safe_dump({"rules": [rule]}, stream)
            return load_rules(td, lists or {})

    def test_valid_match_rule_loads(self):
        self.assertEqual(self.load_doc(dict(VALID))[0]["id"], "TEST-001")

    def test_unknown_operator_rejected(self):
        rule = dict(VALID, conditions={"event|execute": "test"})
        with self.assertRaises(RuleError):
            self.load_doc(rule)

    def test_invalid_regular_expression_rejected(self):
        rule = dict(VALID, conditions={"event|regex": "["})
        with self.assertRaises(RuleError):
            self.load_doc(rule)

    def test_list_operators_require_list_values_after_resolution(self):
        rule = dict(VALID, conditions={"event|nin": "$lists.allowed"})
        self.assertEqual(len(self.load_doc(rule, {"allowed": ["bad", "unknown"]})), 1)
        with self.assertRaises(RuleError):
            self.load_doc(dict(VALID, conditions={"event|nin": "bad"}))

    def test_non_positive_threshold_rejected(self):
        rule = dict(VALID, type="threshold", conditions={}, threshold=0, window=60)
        with self.assertRaises(RuleError):
            self.load_doc(rule)

    def test_sequence_requires_non_empty_steps_and_conditions(self):
        rule = dict(VALID, type="sequence", conditions={}, window=60, steps=[{"count": 0, "conditions": {}}])
        with self.assertRaises(RuleError):
            self.load_doc(rule)


if __name__ == "__main__":
    unittest.main()
