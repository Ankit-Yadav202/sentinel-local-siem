"""Rollback is a new approved operation; irreversible operations stay irreversible."""

import time
import uuid

from app.errors import ConflictError, ValidationError
from app.models.action import CATALOGUE
from app.security.authorization import require
from app.storage.action_store import decode_action
from app.utils import now, text_field


class RollbackManager:
    def __init__(self, db, settings):
        self.db, self.settings = db, settings

    def request(self, actor, action_id, reason):
        require(self.db, actor, "analyst")
        text_field(reason, "rollback reason")
        with self.db.transaction() as conn:
            action = decode_action(conn.execute("SELECT * FROM actions WHERE id=?", (action_id,)).fetchone())
            if action["status"] not in {"succeeded", "simulated"}:
                raise ConflictError("Only completed actions can be rolled back")
            if not CATALOGUE[action["code"]].reversible:
                raise ValidationError("This action is irreversible; use an explicit compensating response")
            approval_id = "apr-" + uuid.uuid4().hex
            conn.execute("INSERT INTO approvals(id,action_id,purpose,status,requested_by,reason,expires,created_at) "
                         "VALUES(?,?,'rollback','pending',?,?,?,?)",
                         (approval_id, action_id, actor.username, reason,
                          time.time() + self.settings["approval_ttl_seconds"], now()))
            conn.execute("UPDATE actions SET status='rollback_pending',updated_at=? WHERE id=?", (now(), action_id))
            self.db.audit(conn, actor.username, "rollback.requested", action_id, {"approval_id": approval_id, "reason": reason})
        return {"approval_id": approval_id, "action_id": action_id, "status": "rollback_pending"}
