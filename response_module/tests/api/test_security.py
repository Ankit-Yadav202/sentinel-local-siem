import json
import shutil
import tempfile
import time
from pathlib import Path

from app.api.actions import execute_action, propose_action
from app.api.alerts import submit_alert
from app.api.approvals import decide_approval
from app.errors import AuthorizationError, ConflictError, ValidationError
from app.models.alert import Alert
from app.models.user import User
from app.security.authorization import require
from app.settings import Settings
from app.utils import read_json, strict_json
from tests.support import BaseCase, PASSWORD, alert


class SecurityTests(BaseCase):
    def test_login_and_logout(self):
        token = self.system.auth.login("analyst", PASSWORD)
        actor = self.system.auth.authenticate(token)
        self.system.auth.logout(actor)
        with self.assertRaises(AuthorizationError):
            self.system.auth.authenticate(token)

    def test_wrong_password_and_lockout(self):
        for _ in range(5):
            with self.assertRaises(AuthorizationError):
                self.system.auth.login("analyst", "wrong")
        with self.assertRaises(AuthorizationError):
            self.system.auth.login("analyst", PASSWORD)
        self.assertEqual(self.system.db.one("SELECT failures FROM login_attempts WHERE username='analyst'")["failures"], 5)

    def test_session_expiry_is_rechecked(self):
        with self.system.db.transaction() as conn:
            conn.execute("UPDATE sessions SET expires=? WHERE username='analyst'", (time.time() - 1,))
        with self.assertRaises(AuthorizationError):
            self.manual()

    def test_forged_role_does_not_grant_authority(self):
        forged = User("analyst", "admin", self.analyst.token_hash)
        with self.assertRaises(AuthorizationError):
            require(self.system.db, forged, "admin")

    def test_bootstrap_cannot_replace_existing_admin(self):
        with self.assertRaises(ConflictError):
            self.system.auth.bootstrap("other", PASSWORD)

    def test_short_password_rejected(self):
        with self.assertRaises(ValidationError):
            self.system.auth.add_user(self.admin, "new-user", "short", "analyst")

    def test_internal_service_namespaces_are_reserved(self):
        for username in ("web-attacker", "WEB-attacker", "service-ai", "SERVICE-execute", "ai-worker", "AI-WORKER"):
            with self.subTest(username=username):
                with self.assertRaises(ValidationError):
                    self.system.auth.add_user(self.admin, username, PASSWORD, "admin")

    def test_bootstrap_rejects_internal_service_namespaces(self):
        from app.runtime import ResponseSystem
        with tempfile.TemporaryDirectory(prefix="siem-bootstrap-") as td:
            shutil.copytree(Path(__file__).resolve().parents[2] / "config", Path(td) / "config")
            fresh = ResponseSystem(td, analyzer=self.analyzer)
            for username in ("web-attacker", "service-ai", "ai-worker"):
                with self.subTest(username=username):
                    with self.assertRaises(ValidationError):
                        fresh.auth.bootstrap(username, PASSWORD)

    def test_python_facade_respects_roles(self):
        with self.assertRaises(AuthorizationError):
            submit_alert(self.system, self.tokens["viewer"], alert("new"))
        action = propose_action(self.system, self.tokens["analyst"], "test-001", "NET-01", "192.0.2.45", {}, "Investigate")
        approval = self.system.db.one("SELECT id FROM approvals WHERE action_id=?", (action["id"],))
        decide_approval(self.system, self.tokens["admin"], approval["id"], True, "Approved")
        self.assertEqual(execute_action(self.system, self.tokens["analyst"], action["id"])["status"], "simulated")

    def test_duplicate_json_keys_rejected(self):
        with self.assertRaises(ValidationError):
            strict_json('{"x":1,"x":2}')

    def test_oversized_json_rejected(self):
        with self.assertRaises(ValidationError):
            strict_json('"' + 'a' * 140000 + '"')

    def test_alert_missing_fields_rejected(self):
        with self.assertRaises(ValidationError):
            Alert.parse({"message": "raw text needs normalization"})

    def test_alert_extra_top_level_fields_rejected(self):
        item = alert()
        item["execute"] = "command"
        with self.assertRaises(ValidationError):
            Alert.parse(item)

    def test_timestamp_requires_timezone(self):
        item = alert()
        item["timestamp"] = "2026-10-07T01:00:00"
        with self.assertRaises(ValidationError):
            Alert.parse(item)

    def test_shell_syntax_is_not_an_ip(self):
        item = alert()
        item["entities"]["ip"] = "192.0.2.1; echo injected"
        with self.assertRaises(ValidationError):
            Alert.parse(item)

    def test_cloud_ollama_url_is_rejected(self):
        path = self.root / "config/settings.json"
        settings = read_json(path)
        settings["ollama_url"] = "https://example.org"
        path.write_text(json.dumps(settings))
        with self.assertRaises(ValidationError):
            Settings(self.root)

    def test_terminal_escape_in_alert_rejected(self):
        item = alert()
        item["message"] = "\x1b[2J"
        with self.assertRaises(ValidationError):
            Alert.parse(item)
