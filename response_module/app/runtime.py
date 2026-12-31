"""Application composition shared by terminal commands and in-process integration."""

import json
import time
from pathlib import Path

from app.ai.analyzer import Analyzer
from app.ai.decision_engine import create_proposals
from app.detection.correlation_engine import correlate
from app.detection.rule_engine import fallback_analysis
from app.errors import ConflictError, SIEMError
from app.response.action_manager import ActionManager
from app.response.approval_manager import ApprovalManager
from app.response.executor import Executor
from app.response.rollback_manager import RollbackManager
from app.security.authentication import Authentication
from app.security.authorization import require
from app.security.managed_identity import ManagedIdentity
from app.settings import Settings
from app.storage.action_store import ActionStore
from app.storage.json_database import JsonDatabase as Database
from app.storage.incident_store import IncidentStore
from app.storage.log_store import LogStore
from app.utils import canonical, now, read_json


class ResponseSystem:
    def __init__(self, root, analyzer=None):
        self.settings = Settings(root)
        self.db = Database(self.settings)
        self.auth = Authentication(self.db, self.settings)
        self.logs = LogStore(self.db)
        self.actions = ActionManager(self.db, self.settings)
        self.approvals = ApprovalManager(self.db)
        self.executor = Executor(self.db, self.settings)
        self.rollback = RollbackManager(self.db, self.settings)
        self.incidents = IncidentStore(self.db)
        self.identities = ManagedIdentity(self.db)
        self.analyzer = analyzer or Analyzer(self.settings)

    def submit(self, actor, alert):
        require(self.db, actor, "analyst")
        return self.logs.submit(alert, actor.username)

    def process_one(self, actor):
        require(self.db, actor, "analyst")
        lease = self.settings["ollama_timeout_seconds"] * self.settings["ollama_attempts"] + 120
        claim = self.logs.claim(lease)
        if not claim:
            return None
        alert = claim["alert"]
        related = correlate(self.db, alert)
        try:
            analysis = self.analyzer.analyze(alert, related)
        except SIEMError as exc:
            analysis = fallback_analysis(alert, str(exc))
        try:
            with self.db.transaction() as conn:
                owned = conn.execute("SELECT owner,status FROM alerts WHERE id=?", (claim["id"],)).fetchone()
                if owned["owner"] != claim["owner"] or owned["status"] != "analyzing":
                    raise ConflictError("Alert analysis lease was claimed by another worker")
                proposals = create_proposals(self.actions, conn, alert, analysis, related)
                conn.execute("UPDATE alerts SET status='analyzed',analysis=?,error=?,owner=NULL,lease_until=NULL WHERE id=?",
                             (canonical(analysis), analysis.get("error"), claim["id"]))
                self.db.audit(conn, "ai-worker", "alert.analyzed", claim["id"],
                              {"source": analysis["source"], "proposals": len(proposals)})
        except SIEMError as exc:
            with self.db.transaction() as conn:
                conn.execute("UPDATE alerts SET status='failed',error=?,owner=NULL,lease_until=NULL WHERE id=? AND owner=?",
                             (str(exc), claim["id"], claim["owner"]))
                self.db.audit(conn, "ai-worker", "alert.analysis_failed", claim["id"], {"error": str(exc)})
            return {"alert_id": claim["id"], "status": "failed", "error": str(exc)}
        return {"alert_id": claim["id"], "analysis": analysis, "action_ids": [a["id"] for a in proposals]}

    def tick(self, actor):
        require(self.db, actor, "analyst")
        self.approvals.expire()
        analysis = self.process_one(actor)
        completed = []
        ready = self.db.rows("SELECT id FROM actions WHERE status IN ('ready','rollback_ready') ORDER BY created_at,id LIMIT 50")
        for row in ready:
            try:
                result = self.executor.run(actor, row["id"])
                completed.append({"action_id": result["id"], "status": result["status"]})
            except ConflictError:
                continue  # Another terminal owns this action/resource.
        return {"analysis": analysis, "completed": completed}

    def import_inbox(self, actor):
        require(self.db, actor, "analyst")
        folder = self.settings.data / "alerts" / "inbox"
        folder.mkdir(parents=True, exist_ok=True)
        results = []
        for path in sorted(folder.glob("*.json"))[:100]:
            if path.is_symlink() or not path.is_file():
                continue
            try:
                result = self.submit(actor, read_json(path))
                destination = folder.parent / "processed"
            except (SIEMError, OSError) as exc:
                result = {"file": path.name, "error": str(exc)}
                destination = folder.parent / "rejected"
            destination.mkdir(parents=True, exist_ok=True)
            # Unique archival names avoid rereading unbounded or rejected files.
            import uuid
            try:
                suffix = uuid.uuid4().hex
                archived = destination / f"{path.stem}-{suffix}.json"
                path.rename(archived)
            except FileNotFoundError:
                pass  # Another watcher already archived the identical file.
            results.append(result)
        return results

    def status(self, actor):
        require(self.db, actor)
        return {"mode": self.settings.mode, "model": self.settings["ollama_model"],
                "alerts": self.db.rows("SELECT status,COUNT(*) AS count FROM alerts GROUP BY status"),
                "actions": self.db.rows("SELECT status,COUNT(*) AS count FROM actions GROUP BY status"),
                "locked_resources": self.db.rows("SELECT * FROM resource_locks")}
