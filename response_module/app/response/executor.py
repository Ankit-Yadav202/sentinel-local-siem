"""Crash-aware execution; external exactly-once delivery is not claimed.

Prepare -> durably journal -> apply -> verify. Unknown outcomes hold a resource lock.
Neither an execution timeout nor a restart causes blind replay of a mutation.
"""

import json
from datetime import datetime, timezone

from app.actions.registry import Registry
from app.errors import AdapterError, ConflictError, ValidationError
from app.models.action import CATALOGUE
from app.response.policy_engine import PolicyEngine
from app.response.verifier import verify
from app.security.authorization import require
from app.storage.action_store import ActionStore, decode_action
from app.utils import canonical, now, text_field


class Executor:
    def __init__(self, db, settings):
        self.db, self.settings = db, settings
        self.store = ActionStore(db)
        self.registry = Registry(db, settings)
        # Optional integration hooks; standalone CLI retains its original policy.
        self.policy = PolicyEngine(settings)
        self.execution_guard = None

    def _finish(self, actor, action, status, result=None, error=None, release=True):
        with self.db.transaction() as conn:
            conn.execute("UPDATE actions SET status=?,result=?,error=?,updated_at=? WHERE id=?",
                         (status, canonical(result) if result is not None else None, error, now(), action["id"]))
            if status in {"succeeded", "simulated", "rolled_back"}:
                owner = action["id"] if status != "rolled_back" else "rollback:" + action["id"]
                conn.execute("INSERT OR REPLACE INTO resource_versions VALUES(?,?)", (action["resource_key"], owner))
            if release:
                conn.execute("DELETE FROM resource_locks WHERE action_id=?", (action["id"],))
            self.db.audit(conn, actor.username, "action." + status, action["id"], {"error": error, "result": result})
        return self.store.get(action["id"])

    def run(self, actor, action_id):
        require(self.db, actor, "analyst")
        with self.db.transaction() as conn:
            action = decode_action(conn.execute("SELECT * FROM actions WHERE id=?", (action_id,)).fetchone())
            if action["status"] not in {"ready", "rollback_ready"}:
                raise ConflictError("Action is not ready; approvals and previous execution states cannot be bypassed")
            rollback = action["status"] == "rollback_ready"
            if self.execution_guard:
                self.execution_guard(conn, action, rollback)
            if action["mode"] == "live" and self.settings.mode != "live":
                raise ConflictError("Live execution is currently disabled in settings")
            if not rollback:
                status, reason = self.policy.evaluate(action["code"], action["target"], action["parameters"],
                                                                    action["origin"], action["confidence"], action["mode"])
            else:
                status, reason = "pending_approval", "Rollback requires approval"
                version = conn.execute("SELECT owner FROM resource_versions WHERE resource_key=?", (action["resource_key"],)).fetchone()
                if not version or version[0] != action_id:
                    raise ConflictError("A newer action changed this resource; rollback requires a new compensating action")
            if status == "pending_approval":
                approval = conn.execute("SELECT * FROM approvals WHERE action_id=? AND purpose=? AND status='approved' "
                                        "ORDER BY created_at DESC LIMIT 1", (action_id, "rollback" if rollback else "execute")).fetchone()
                import time
                if not approval or approval["expires"] <= time.time():
                    status, reason = "denied", "Approval is missing or expired at execution time"
            if status == "denied":
                conn.execute("UPDATE actions SET status='denied',error=?,updated_at=? WHERE id=?", (reason, now(), action_id))
                self.db.audit(conn, actor.username, "action.denied_at_execution", action_id, {"reason": reason})
                return decode_action(conn.execute("SELECT * FROM actions WHERE id=?", (action_id,)).fetchone())
            held = conn.execute("SELECT action_id FROM resource_locks WHERE resource_key=?", (action["resource_key"],)).fetchone()
            if held:
                raise ConflictError("Resource is locked by action " + held[0])
            conn.execute("INSERT INTO resource_locks VALUES(?,?)", (action["resource_key"], action_id))
            conn.execute("UPDATE actions SET status=?,updated_at=? WHERE id=?",
                         ("rolling_back" if rollback else "executing", now(), action_id))
            self.db.audit(conn, actor.username, "rollback.started" if rollback else "action.started", action_id)
        mutation_started = False
        try:
            adapter, fingerprint = self.registry.adapter(action)
            if rollback:
                envelope = action["receipt"]
                if not envelope or envelope["provider"] != adapter.name or envelope["fingerprint"] != fingerprint:
                    raise ConflictError("Adapter configuration changed; restore it before rollback")
            else:
                receipt = adapter.prepare(action)
                envelope = {"provider": adapter.name, "fingerprint": fingerprint, "data": receipt}
                with self.db.transaction() as conn:
                    conn.execute("UPDATE actions SET receipt=?,updated_at=? WHERE id=?", (canonical(envelope), now(), action_id))
                    self.db.audit(conn, actor.username, "action.prepared", action_id, {"provider": adapter.name})
            if self.execution_guard:
                with self.db.transaction() as conn:
                    self.execution_guard(conn, action, rollback)
                    self.db.audit(conn, actor.username, "action.dispatch_authorized", action_id)
            mutation_started = True
            evidence = adapter.rollback(action, envelope["data"]) if rollback else adapter.apply(action, envelope["data"])
            verification = verify(adapter, action, envelope["data"], rollback=rollback)
            status = "rolled_back" if rollback else ("simulated" if adapter.name == "simulation" else "succeeded")
            return self._finish(actor, action, status, {"evidence": evidence, "verification": verification})
        except Exception as exc:
            # Untrusted adapter diagnostics aren't printed. Known application errors are designed to be safe.
            from app.errors import SIEMError
            error = str(exc) if isinstance(exc, SIEMError) else f"{type(exc).__name__}: operation failed; inspect target state"
            status = ("rollback_uncertain" if rollback else "uncertain") if mutation_started else (
                "rollback_ready" if rollback else "failed")
            return self._finish(actor, action, status, error=error, release=not mutation_started)

    def reconcile(self, actor, action_id):
        require(self.db, actor, "admin")
        action = self.store.get(action_id)
        rollback = action["status"] in {"rolling_back", "rollback_uncertain"}
        if action["status"] not in {"executing", "uncertain", "rolling_back", "rollback_uncertain"}:
            raise ConflictError("Only an interrupted or uncertain action can be reconciled")
        if action["status"] in {"executing", "rolling_back"}:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(action["updated_at"])).total_seconds()
            if age < 4 * self.settings["adapter_timeout_seconds"] + 60:
                raise ConflictError("Execution may still be running; wait for its bounded execution window")
        adapter, fingerprint = self.registry.adapter(action)
        envelope = action["receipt"]
        if not envelope:
            raise ConflictError("No preparation receipt exists; inspect the target and use resolve-failed")
        if envelope["provider"] != adapter.name or envelope["fingerprint"] != fingerprint:
            raise ConflictError("Adapter configuration changed; cannot reconcile automatically")
        verification = verify(adapter, action, envelope["data"], rollback=rollback)
        status = "rolled_back" if rollback else ("simulated" if adapter.name == "simulation" else "succeeded")
        return self._finish(actor, action, status, {"reconciled": True, "verification": verification})

    def resolve_failed(self, actor, action_id, reason):
        require(self.db, actor, "admin")
        text_field(reason, "investigation finding")
        action = self.store.get(action_id)
        if action["status"] not in {"uncertain", "rollback_uncertain", "executing", "rolling_back"}:
            raise ConflictError("Action is not awaiting recovery")
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(action["updated_at"])).total_seconds()
        if age < 4 * self.settings["adapter_timeout_seconds"] + 60:
            raise ConflictError("Wait for the execution window before releasing its lock")
        return self._finish(actor, action, "failed", {"manual_resolution": reason,
                            "warning": "May have partial effects; administrator inspected and accepted target state"})
