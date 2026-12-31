"""Isolated test projects; tests never invoke a real firewall or service manager."""

import json
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from app.runtime import ResponseSystem
from app.security.secrets import hash_password, token_hash
from app.utils import now

PROJECT = Path(__file__).resolve().parents[1]
PASSWORD = "Test-password-42!"
HASHED = hash_password(PASSWORD)


def alert(alert_id="test-001", ip="192.0.2.45"):
    return {"alert_id": alert_id, "timestamp": "2026-10-07T01:00:00+05:30", "source": "tests",
            "rule_name": "Repeated authentication failures", "severity": "high",
            "message": "24 authentication failures observed.",
            "entities": {"ip": ip, "username": "student", "host_id": "local-host",
                         "domain": "bad.example", "url": "https://bad.example/a", "port": 4444,
                         "pid": 45678, "process_start": "12345", "file_path": "/opt/lab/malware.bin",
                         "sha256": "a" * 64, "role": "operator", "service": "lab.service",
                         "session_id": "ses-example", "api_key_id": "key-example"}, "metadata": {}}


class FakeAnalyzer:
    def __init__(self):
        self.calls = 0

    def analyze(self, item, related):
        self.calls += 1
        return {"summary": "Repeated authentication failures merit investigation.", "severity": "high",
                "confidence": 0.95, "source": "ollama", "actions": [
                    {"code": "NET-01", "target": item["entities"]["ip"], "parameters": {}, "reason": "Contain source"},
                    {"code": "INC-07", "target": None, "parameters": {"note": "Investigate"}, "reason": "Record triage"}]}


class BaseCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="siem-test-")
        self.root = Path(self.temp.name)
        shutil.copytree(PROJECT / "config", self.root / "config")
        self.analyzer = FakeAnalyzer()
        self.system = ResponseSystem(self.root, analyzer=self.analyzer)
        self.tokens = {name: f"test-only-{name}-token" for name in ("admin", "reviewer", "analyst", "viewer")}
        with self.system.db.transaction() as conn:
            for username, role in (("admin", "admin"), ("reviewer", "admin"), ("analyst", "analyst"), ("viewer", "viewer")):
                conn.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)", (username, HASHED, role, now()))
                conn.execute("INSERT INTO sessions VALUES(?,?,?)", (token_hash(self.tokens[username]), username, time.time() + 3600))
        self.admin, self.reviewer, self.analyst, self.viewer = [self.system.auth.authenticate(self.tokens[name]) for name in self.tokens]
        self.system.submit(self.analyst, alert())

    def tearDown(self):
        self.temp.cleanup()

    def set_mode(self, mode):
        self.system.settings.values["mode"] = mode

    def approve(self, action, actor=None):
        row = self.system.db.one("SELECT id FROM approvals WHERE action_id=? AND status='pending' ORDER BY created_at DESC LIMIT 1", (action["id"],))
        if row:
            return self.system.approvals.decide(actor or self.admin, row["id"], True, "Reviewed in isolated test")

    def manual(self, code="NET-01", target="192.0.2.45", params=None, actor=None, key=None):
        return self.system.actions.manual(actor or self.analyst, "test-001", code, target, params or {}, "Test response", key)

    def execute(self, action):
        self.approve(action)
        return self.system.executor.run(self.analyst, action["id"])
