"""Action creation, immutable execution mode and idempotent request IDs."""

import time
import uuid

from app.errors import AuthorizationError, ConflictError
from app.models.action import resource_key, validate_action, validate_confidence
from app.response.policy_engine import PolicyEngine
from app.security.authorization import require
from app.storage.action_store import ActionStore, decode_action
from app.storage.incident_store import IncidentStore
from app.utils import canonical, identifier, now, text_field


class ActionManager:
    def __init__(self, db, settings):
        self.db, self.settings = db, settings
        self.policy = PolicyEngine(settings)
        self.store = ActionStore(db)

    def propose(self, conn, alert_id, code, target, parameters, reason, confidence, origin, created_by, request_key):
        identifier(request_key, "request_key")
        target, parameters = validate_action(code, target, parameters)
        confidence = validate_confidence(confidence)
        text_field(reason, "reason")
        existing = conn.execute("SELECT * FROM actions WHERE alert_id=? AND request_key=?", (alert_id, request_key)).fetchone()
        if existing:
            old = decode_action(existing)
            if any(old[k] != v for k, v in {"code": code, "target": target, "parameters": parameters,
                                            "reason": reason, "created_by": created_by, "origin": origin}.items()):
                raise ConflictError("Request ID was reused for a different action")
            return old
        IncidentStore(self.db).ensure(conn, alert_id)
        mode = self.settings.mode
        status, policy_reason = self.policy.evaluate(code, target, parameters, origin, confidence, mode)
        action_id = "act-" + uuid.uuid4().hex
        timestamp = now()
        conn.execute("INSERT INTO actions(id,alert_id,request_key,code,target,parameters,reason,confidence,origin,created_by,"
                     "mode,status,policy_reason,resource_key,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (action_id, alert_id, request_key, code, canonical(target), canonical(parameters), reason,
                      confidence, origin, created_by, mode, status, policy_reason,
                      resource_key(code, target, parameters, alert_id), timestamp, timestamp))
        if status == "pending_approval":
            conn.execute("INSERT INTO approvals(id,action_id,purpose,status,requested_by,expires,created_at) "
                         "VALUES(?,?,'execute','pending',?,?,?)",
                         ("apr-" + uuid.uuid4().hex, action_id, created_by,
                          time.time() + self.settings["approval_ttl_seconds"], timestamp))
        self.db.audit(conn, created_by, "action.proposed", action_id,
                      {"code": code, "status": status, "mode": mode, "policy_reason": policy_reason})
        return decode_action(conn.execute("SELECT * FROM actions WHERE id=?", (action_id,)).fetchone())

    def manual(self, actor, alert_id, code, target, parameters, reason, request_key=None):
        require(self.db, actor, "analyst")
        with self.db.transaction() as conn:
            return self.propose(conn, alert_id, code, target, parameters, reason, 1.0, "manual",
                                actor.username, request_key or "manual-" + uuid.uuid4().hex)

    def cancel(self, actor, action_id, reason):
        require(self.db, actor, "analyst")
        text_field(reason, "cancellation reason")
        with self.db.transaction() as conn:
            action = decode_action(conn.execute("SELECT * FROM actions WHERE id=?", (action_id,)).fetchone())
            if actor.role != "admin" and action["created_by"] != actor.username:
                raise AuthorizationError("Only the requester or an administrator may cancel this action")
            if action["status"] not in {"pending_approval", "ready", "rollback_pending", "rollback_ready"}:
                raise ConflictError("Only unstarted actions or rollback requests can be cancelled")
            rollback = action["status"].startswith("rollback")
            status = ("simulated" if action["receipt"]["provider"] == "simulation" else "succeeded") if rollback else "cancelled"
            conn.execute("UPDATE approvals SET status='cancelled',decided_by=?,reason=? "
                         "WHERE action_id=? AND purpose=? AND status IN ('pending','approved')",
                         (actor.username, reason, action_id, "rollback" if rollback else "execute"))
            conn.execute("UPDATE actions SET status=?,updated_at=? WHERE id=?", (status, now(), action_id))
            self.db.audit(conn, actor.username, "rollback.cancelled" if rollback else "action.cancelled", action_id, {"reason": reason})
        return self.store.get(action_id)
