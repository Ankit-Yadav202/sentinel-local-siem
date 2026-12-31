"""Exercise every advertised action through policy, approval, execution and verification."""

from app.models.action import CATALOGUE, validate_action
from app.errors import ValidationError
from tests.support import BaseCase, alert

PARAMS = {
    "NET-05": {"protocol": "tcp"}, "NET-06": {"packets_per_second": 50},
    "IAM-07": {"role": "operator"}, "END-01": {"process_start": "12345"}, "END-02": {"sha256": "a" * 64},
    "INC-02": {"severity": "critical"}, "INC-03": {"ioc_type": "domain", "value": "bad.example"},
    "INC-04": {"alert_ids": ["test-002"]}, "INC-05": {"assignee": "analyst"},
    "INC-06": {"resolution": "Confirmed classroom simulation"}, "INC-07": {"note": "Investigated"},
    "NOT-01": {"message": "Please investigate"}, "NOT-02": {"message": "Escalation"},
    "NOT-03": {"message": "Administrator review requested"}
}


class CatalogueTests(BaseCase):
    def test_exactly_34_unique_action_codes(self):
        self.assertEqual(len(CATALOGUE), 34)

    def test_unknown_action_is_rejected(self):
        with self.assertRaises(ValidationError):
            self.manual("SHELL-01", "anything")

    def test_extra_parameters_are_rejected(self):
        with self.assertRaises(ValidationError):
            self.manual(params={"command": "echo unsafe"})

    def test_boolean_is_not_a_port(self):
        with self.assertRaises(ValidationError):
            validate_action("NET-05", True, {"protocol": "tcp"})

    def test_missing_required_parameter(self):
        with self.assertRaises(ValidationError):
            self.manual("END-01", 12345, {})


def catalogue_case(code):
    def test(self):
        self.system.submit(self.analyst, alert("test-002"))
        spec = CATALOGUE[code]
        parameters = dict(PARAMS.get(code, {}))
        if code == "NOT-05":
            prior = self.execute(self.manual("INC-07", None, {"note": "Previous result"}))
            parameters = {"action_id": prior["id"]}
        if code == "NOT-03":
            waiting = self.manual()
            parameters = {"action_id": waiting["id"], "message": "Please review this approval request"}
        target = alert()["entities"][spec.target] if spec.target else None
        proposed = self.manual(code, target, parameters)
        result = self.execute(proposed)
        self.assertEqual(result["status"], "succeeded" if spec.adapter == "internal" else "simulated", result)
        self.assertTrue(result["result"]["verification"]["verified"])
        if spec.reversible:
            request = self.system.rollback.request(self.analyst, result["id"], "Restore classroom state")
            self.system.approvals.decide(self.admin, request["approval_id"], True, "Approved restoration")
            restored = self.system.executor.run(self.analyst, result["id"])
            self.assertEqual(restored["status"], "rolled_back", restored)
        self.assertTrue(self.system.db.verify_audit()["valid"])
    return test


for _code in CATALOGUE:
    setattr(CatalogueTests, "test_action_" + _code.replace("-", "_"), catalogue_case(_code))
