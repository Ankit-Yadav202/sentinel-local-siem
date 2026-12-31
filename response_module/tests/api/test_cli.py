import json
import os
import subprocess
import sys
from pathlib import Path

from app.main import token_path
from app.utils import atomic_write, digest
from tests.support import BaseCase, PROJECT, alert


class CLITests(BaseCase):
    def setUp(self):
        super().setUp()
        self.home = self.root / "terminal-profile"
        self.env = {**os.environ, "HOME": str(self.home), "LOCALAPPDATA": str(self.home), "PYTHONPATH": str(PROJECT)}
        for username, token in self.tokens.items():
            path = self.home / "siem-response" / digest(str(self.root))[:20] / f"{username}.session"
            atomic_write(path, token + "\n")

    def cli(self, *args, user="analyst", expected=0):
        result = subprocess.run([sys.executable, "-m", "app.main", "--project", str(self.root), "--user", user, *args],
                                cwd=PROJECT, env=self.env, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def test_manual_approval_execution_and_rollback_across_terminals(self):
        proposed = self.cli("manual", "--alert", "test-001", "--code", "NET-01", "--target", "192.0.2.45", "--reason", "Manual triage")
        approvals = self.cli("approvals", user="admin")
        self.cli("approve", approvals[0]["id"], "--reason", "Verified evidence", user="admin")
        result = self.cli("run", proposed["id"])
        self.assertEqual(result["status"], "simulated")
        rollback = self.cli("rollback", proposed["id"], "--reason", "Restore test state")
        self.cli("approve", rollback["approval_id"], "--reason", "Approve restore", user="admin")
        self.assertEqual(self.cli("run", proposed["id"])["status"], "rolled_back")

    def test_unknown_session_exits_cleanly(self):
        result = self.cli("status", user="missing", expected=2)
        self.assertIn("error", result)

    def test_viewer_cannot_submit_from_terminal(self):
        path = self.root / "alert.json"
        path.write_text(json.dumps(alert("cli-alert")))
        self.cli("submit", str(path), user="viewer", expected=2)

    def test_notification_ack_and_backup(self):
        action = self.execute(self.manual("NOT-01", None, {"message": "Investigate"}))
        self.assertEqual(len(self.cli("inbox")), 1)
        self.assertEqual(self.cli("inbox", "--ack", action["id"]), [])
        backup = self.root / "backup.sqlite3"
        self.cli("backup", str(backup), user="admin")
        self.assertTrue(backup.is_file())
        self.cli("backup", str(backup), user="admin", expected=2)

    def test_three_process_workers_claim_distinct_alerts(self):
        for i in range(8):
            self.system.submit(self.analyst, alert(f"concurrent-{i}"))
        code = """import sys
from tests.support import FakeAnalyzer
from app.runtime import ResponseSystem
s=ResponseSystem(sys.argv[1],analyzer=FakeAnalyzer())
actor=s.auth.authenticate('test-only-analyst-token')
for _ in range(10):
    s.tick(actor)
"""
        children = [subprocess.Popen([sys.executable, "-c", code, str(self.root)], cwd=PROJECT, env=self.env,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(3)]
        for child in children:
            stdout, stderr = child.communicate(timeout=20)
            self.assertEqual(child.returncode, 0, stdout + stderr)
        self.assertEqual(self.system.db.one("SELECT COUNT(*) n FROM alerts WHERE status='analyzed'")["n"], 9)
        self.assertEqual(self.system.db.one("SELECT COUNT(*) n FROM audit WHERE event='alert.analyzed'")["n"], 9)
        self.assertEqual(self.system.db.one("SELECT COUNT(*) n FROM actions")["n"], 27)
        self.assertTrue(self.system.db.verify_audit()["valid"])
