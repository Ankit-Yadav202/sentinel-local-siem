import concurrent.futures
import json
import time
from unittest.mock import patch

from app.actions.simulation import SimulationAdapter
from app.errors import AdapterError, AuthorizationError, ConflictError, UnavailableError, ValidationError
from app.storage.action_store import ActionStore
from tests.support import BaseCase, alert


class WorkflowTests(BaseCase):
    def test_every_new_alert_is_analyzed(self):
        self.system.submit(self.analyst, alert("test-002"))
        self.system.tick(self.analyst)
        self.system.tick(self.analyst)
        self.assertEqual(self.analyzer.calls, 2)
        self.assertEqual(self.system.db.one("SELECT COUNT(*) n FROM alerts WHERE status='analyzed'")["n"], 2)

    def test_duplicate_alert_does_not_run_ai_twice(self):
        self.system.tick(self.analyst)
        self.assertTrue(self.system.submit(self.analyst, alert())["duplicate"])
        self.system.tick(self.analyst)
        self.assertEqual(self.analyzer.calls, 1)

    def test_duplicate_id_different_data_conflicts(self):
        item = alert()
        item["message"] = "changed"
        with self.assertRaises(ConflictError):
            self.system.submit(self.analyst, item)

    def test_ai_failure_creates_human_notification(self):
        with patch.object(self.analyzer, "analyze", side_effect=UnavailableError("offline")):
            self.system.tick(self.analyst)
        self.assertEqual(self.system.logs.get("test-001")["analysis"]["source"], "fallback")
        self.assertEqual(len(self.system.db.rows("SELECT * FROM notifications")), 1)
        self.assertFalse(self.system.db.rows("SELECT * FROM actions WHERE code LIKE 'NET-%'"))

    def test_external_action_cannot_execute_without_approval(self):
        action = self.manual()
        with self.assertRaises(ConflictError):
            self.system.executor.run(self.analyst, action["id"])

    def test_admin_cannot_approve_own_manual_request(self):
        action = self.manual(actor=self.admin)
        with self.assertRaises(AuthorizationError):
            self.approve(action, self.admin)
        self.approve(action, self.reviewer)

    def test_analyst_cannot_approve(self):
        action = self.manual()
        with self.assertRaises(AuthorizationError):
            self.approve(action, self.analyst)

    def test_viewer_cannot_submit_or_propose_or_execute(self):
        with self.assertRaises(AuthorizationError):
            self.system.submit(self.viewer, alert("other"))
        with self.assertRaises(AuthorizationError):
            self.manual(actor=self.viewer)
        action = self.manual()
        self.approve(action)
        with self.assertRaises(AuthorizationError):
            self.system.executor.run(self.viewer, action["id"])

    def test_rejected_action_stays_denied(self):
        action = self.manual()
        approval = self.system.db.one("SELECT id FROM approvals WHERE action_id=?", (action["id"],))
        self.system.approvals.decide(self.admin, approval["id"], False, "Insufficient evidence")
        with self.assertRaises(ConflictError):
            self.system.executor.run(self.analyst, action["id"])

    def test_expired_approval_persists_expiration(self):
        action = self.manual()
        with self.system.db.transaction() as conn:
            conn.execute("UPDATE approvals SET expires=?", (time.time() - 1,))
        with self.assertRaises(ConflictError):
            self.approve(action)
        self.assertEqual(ActionStore(self.system.db).get(action["id"])["status"], "denied")

    def test_approval_expires_before_execution(self):
        action = self.manual()
        self.approve(action)
        with self.system.db.transaction() as conn:
            conn.execute("UPDATE approvals SET expires=?", (time.time() - 1,))
        result = self.system.executor.run(self.analyst, action["id"])
        self.assertEqual(result["status"], "denied")

    def test_manual_idempotency_key(self):
        a = self.manual(key="request-001")
        b = self.manual(key="request-001")
        self.assertEqual(a["id"], b["id"])
        with self.assertRaises(ConflictError):
            self.manual(target="192.0.2.46", key="request-001")

    def test_live_switch_cannot_promote_simulation_proposal(self):
        action = self.manual()
        self.approve(action)
        self.set_mode("live")
        result = self.system.executor.run(self.analyst, action["id"])
        self.assertEqual(result["status"], "simulated")

    def test_protected_targets_are_denied(self):
        for address in ("127.0.0.1", "::1", "0.0.0.0", "169.254.0.2", "224.0.0.1"):
            with self.subTest(address=address):
                self.assertEqual(self.manual(target=address)["status"], "denied")
        self.assertEqual(self.manual("IAM-01", "root")["status"], "denied")
        self.assertEqual(self.manual("NET-05", 22, {"protocol": "tcp"})["status"], "denied")

    def test_live_scope_empty_denies_network(self):
        self.set_mode("live")
        self.assertEqual(self.manual()["status"], "denied")

    def test_missing_live_adapter_fails_truthfully(self):
        self.set_mode("live")
        result = self.execute(self.manual("NET-04", "https://bad.example/a"))
        self.assertEqual(result["status"], "failed")
        self.assertIn("No live adapter", result["error"])

    def test_ai_cannot_unblock_or_unlock(self):
        with self.system.db.transaction() as conn:
            for code, target in (("NET-02", "192.0.2.45"), ("IAM-02", "student")):
                action = self.system.actions.propose(conn, "test-001", code, target, {}, "AI request", 1.0,
                                                     "ai", "ai-worker", "test-" + code)
                self.assertEqual(action["status"], "denied")

    def test_concurrent_execution_runs_only_once(self):
        action = self.manual()
        self.approve(action)
        def run():
            try:
                return self.system.executor.run(self.analyst, action["id"])["status"]
            except ConflictError:
                return "conflict"
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: run(), range(2)))
        self.assertCountEqual(results, ["simulated", "conflict"])

    def test_mutation_exception_becomes_uncertain_and_reconciles(self):
        class Faulty(SimulationAdapter):
            def apply(adapter, action, receipt):
                super().apply(action, receipt)
                raise AdapterError("Lost acknowledgement")
        action = self.manual()
        self.approve(action)
        with patch.object(self.system.executor.registry, "adapter", return_value=(Faulty(self.system.db), "test-fingerprint")):
            result = self.system.executor.run(self.analyst, action["id"])
        self.assertEqual(result["status"], "uncertain")
        self.assertEqual(len(self.system.db.rows("SELECT * FROM resource_locks")), 1)
        with patch.object(self.system.executor.registry, "adapter", return_value=(SimulationAdapter(self.system.db), "test-fingerprint")):
            result = self.system.executor.reconcile(self.admin, action["id"])
        self.assertEqual(result["status"], "simulated")
        self.assertFalse(self.system.db.rows("SELECT * FROM resource_locks"))

    def test_uncertain_action_is_not_replayed_by_worker(self):
        action = self.manual()
        self.approve(action)
        with patch.object(SimulationAdapter, "apply", side_effect=AdapterError("timeout")):
            self.system.executor.run(self.analyst, action["id"])
        with patch.object(SimulationAdapter, "apply") as apply:
            self.system.tick(self.analyst)
            apply.assert_not_called()

    def test_unverified_action_is_uncertain(self):
        action = self.manual()
        self.approve(action)
        with patch.object(SimulationAdapter, "verify", return_value={"verified": False}):
            result = self.system.executor.run(self.analyst, action["id"])
        self.assertEqual(result["status"], "uncertain")

    def test_prepare_failure_has_no_effect_and_releases_lock(self):
        action = self.manual()
        self.approve(action)
        with patch.object(SimulationAdapter, "prepare", side_effect=AdapterError("unsupported")):
            result = self.system.executor.run(self.analyst, action["id"])
        self.assertEqual(result["status"], "failed")
        self.assertFalse(self.system.db.rows("SELECT * FROM resource_locks"))

    def test_newer_action_blocks_old_rollback(self):
        first = self.execute(self.manual())
        self.execute(self.manual("NET-02", "192.0.2.45"))
        request = self.system.rollback.request(self.analyst, first["id"], "restore")
        self.system.approvals.decide(self.admin, request["approval_id"], True, "review")
        with self.assertRaises(ConflictError):
            self.system.executor.run(self.analyst, first["id"])

    def test_irreversible_action_rejects_rollback(self):
        result = self.execute(self.manual("END-01", 12345, {"process_start": "42"}))
        with self.assertRaises(ValidationError):
            self.system.rollback.request(self.analyst, result["id"], "Undo")

    def test_audit_detects_modified_record(self):
        self.manual()
        self.assertTrue(self.system.db.verify_audit()["valid"])
        with self.system.db.transaction() as conn:
            conn.execute("UPDATE audit SET event='tampered' WHERE seq=1")
        self.assertFalse(self.system.db.verify_audit()["valid"])

    def test_inbox_ignores_partial_and_rejects_bad_json(self):
        folder = self.root / "data/alerts/inbox"
        folder.mkdir(parents=True)
        (folder / "partial.tmp").write_text('{"alert_id":')
        (folder / "bad.json").write_text('{"alert_id":')
        (folder / "good.json").write_text(json.dumps(alert("watched")))
        result = self.system.import_inbox(self.analyst)
        self.assertEqual(len(result), 2)
        self.assertTrue((folder / "partial.tmp").exists())
        self.assertEqual(self.system.logs.get("watched")["status"], "queued")

    def test_expired_analysis_lease_can_be_reclaimed(self):
        first = self.system.logs.claim(1)
        with self.system.db.transaction() as conn:
            conn.execute("UPDATE alerts SET lease_until=? WHERE id=?", (time.time() - 1, first["id"]))
        second = self.system.logs.claim(60)
        self.assertEqual(first["id"], second["id"])
        self.assertNotEqual(first["owner"], second["owner"])
