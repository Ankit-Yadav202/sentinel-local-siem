import json
import time
from unittest.mock import patch

from app.ai.action_parser import parse_analysis
from app.errors import AdapterError, AuthorizationError, ConflictError, ValidationError
from app.models.action import validate_action
from app.models.alert import Alert
from app.settings import Settings
from app.utils import read_json, strict_json
from tests.support import BaseCase, alert
from tests.ai.test_analyzer import response


class RegressionTests(BaseCase):
    def test_null_model_content_is_validation_error(self):
        with self.assertRaises(ValidationError):
            strict_json(None)

    def test_object_action_code_is_validation_error(self):
        with self.assertRaises(ValidationError):
            validate_action({}, None, {})

    def test_object_protocol_is_validation_error(self):
        with self.assertRaises(ValidationError):
            validate_action("NET-05", 4444, {"protocol": []})

    def test_python_metadata_must_be_json_compatible(self):
        item = alert()
        item["metadata"]["object"] = object()
        with self.assertRaises(ValidationError):
            Alert.parse(item)

    def test_mapped_loopback_and_local_url_are_protected(self):
        for code, target in (("NET-01", "::ffff:127.0.0.1"), ("NET-04", "http://127.0.0.1/a"),
                             ("NET-04", "http://localhost./a")):
            self.assertEqual(self.manual(code, target)["status"], "denied")

    def test_hallucinated_correlation_id_rejected(self):
        raw = response()
        raw["actions"] = [{"code": "INC-04", "target": None, "parameters": {"alert_ids": ["invented"]}, "reason": "test"}]
        with self.assertRaises(ValidationError):
            parse_analysis(json.dumps(raw), Alert.parse(alert()).to_dict(), ["known"])

    def test_invalid_settings_fail_with_actionable_validation(self):
        path = self.root / "config/settings.json"
        original = read_json(path)
        for key, value in (("mode", []), ("plugins", []), ("ollama_url", "http://127.0.0.1:99999"),
                           ("quarantine_max_bytes", True), ("network_provider", "made-up")):
            with self.subTest(key=key):
                changed = {**original, key: value}
                path.write_text(json.dumps(changed))
                with self.assertRaises(ValidationError):
                    Settings(self.root)

    def test_missing_settings_key_rejected(self):
        path = self.root / "config/settings.json"
        value = read_json(path)
        del value["ollama_model"]
        path.write_text(json.dumps(value))
        with self.assertRaises(ValidationError):
            Settings(self.root)

    def test_cancel_pending_action_prevents_execution(self):
        action = self.manual()
        result = self.system.actions.cancel(self.analyst, action["id"], "False positive")
        self.assertEqual(result["status"], "cancelled")
        with self.assertRaises(ConflictError):
            self.system.executor.run(self.analyst, action["id"])

    def test_cancel_rollback_preserves_completed_action(self):
        action = self.execute(self.manual())
        self.system.rollback.request(self.analyst, action["id"], "Restore")
        result = self.system.actions.cancel(self.analyst, action["id"], "Keep containment")
        self.assertEqual(result["status"], "simulated")

    def test_cancel_executed_action_is_not_rollback(self):
        action = self.execute(self.manual())
        with self.assertRaises(ConflictError):
            self.system.actions.cancel(self.analyst, action["id"], "Cannot undo by cancellation")

    def test_changed_policy_is_rechecked_before_execution(self):
        action = self.manual()
        self.approve(action)
        self.system.settings.policy["disabled_actions"].append("NET-01")
        self.assertEqual(self.system.executor.run(self.analyst, action["id"])["status"], "denied")

    def test_live_mode_can_be_disabled_before_execution(self):
        self.set_mode("live")
        self.system.settings.policy["allowed_live_cidrs"].append("192.0.2.0/24")
        action = self.manual()
        self.approve(action)
        self.set_mode("simulation")
        with self.assertRaises(ConflictError):
            self.system.executor.run(self.analyst, action["id"])

    def test_immediate_reconciliation_cannot_race_active_execution(self):
        action = self.manual()
        with self.system.db.transaction() as conn:
            conn.execute("UPDATE actions SET status='executing' WHERE id=?", (action["id"],))
        with self.assertRaises(ConflictError):
            self.system.executor.reconcile(self.admin, action["id"])

    def test_report_export_contains_actual_incident(self):
        action = self.execute(self.manual("NOT-04", None))
        report_path = action["result"]["evidence"]["report_path"]
        report = read_json(report_path)
        self.assertEqual(report["incident"]["alert_id"], "test-001")
        self.assertEqual(report["report_action_id"], action["id"])

    def test_remote_alert_cannot_kill_a_local_pid(self):
        item = alert("remote-endpoint")
        item["entities"]["host_id"] = "remote-host"
        self.system.submit(self.analyst, item)
        self.set_mode("live")
        action = self.system.actions.manual(self.analyst, "remote-endpoint", "END-01", 45678,
                                            {"process_start": "12345"}, "Remote alert")
        result = self.execute(action)
        self.assertEqual(result["status"], "failed")
        self.assertIn("local_host_id", result["error"])
