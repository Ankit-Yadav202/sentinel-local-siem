"""Expiring, separate-person administrator approval with atomic decisions."""

import time

from app.errors import AuthorizationError, ConflictError, ValidationError
from app.security.authorization import require
from app.utils import now, text_field


class ApprovalManager:
    def __init__(self, db):
        self.db = db

    def decide(self, actor, approval_id, approved, reason):
        require(self.db, actor, "admin")
        text_field(reason, "approval reason")
        if type(approved) is not bool:
            raise ValidationError("approved must be boolean")
        expired = False
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
            if not row:
                raise ValidationError("Approval not found")
            if row["status"] != "pending":
                raise ConflictError("Approval was already decided or expired")
            if row["requested_by"] == actor.username:
                raise AuthorizationError("A different administrator must approve this request")
            action = conn.execute("SELECT * FROM actions WHERE id=?", (row["action_id"],)).fetchone()
            expected = "pending_approval" if row["purpose"] == "execute" else "rollback_pending"
            if action["status"] != expected:
                raise ConflictError("Action is no longer waiting for this approval")
            expired = row["expires"] <= time.time()
            decision = "expired" if expired else ("approved" if approved else "rejected")
            if row["purpose"] == "execute":
                state = "ready" if approved and not expired else "denied"
            else:
                state = "rollback_ready" if approved and not expired else ("simulated" if action["mode"] == "simulation" else "succeeded")
            conn.execute("UPDATE approvals SET status=?,decided_by=?,reason=? WHERE id=?",
                         (decision, actor.username, reason, approval_id))
            conn.execute("UPDATE actions SET status=?,updated_at=? WHERE id=?", (state, now(), row["action_id"]))
            self.db.audit(conn, actor.username, "approval." + decision, approval_id,
                          {"action_id": row["action_id"], "purpose": row["purpose"], "reason": reason})
        if expired:
            raise ConflictError("Approval expired; action was not authorized")
        return {"approval_id": approval_id, "decision": decision, "action_id": row["action_id"], "action_status": state}

    def expire(self):
        with self.db.transaction() as conn:
            rows = conn.execute("SELECT * FROM approvals WHERE status='pending' AND expires<=?", (time.time(),)).fetchall()
            for row in rows:
                action = conn.execute("SELECT * FROM actions WHERE id=?", (row["action_id"],)).fetchone()
                state = "denied" if row["purpose"] == "execute" else ("simulated" if action["mode"] == "simulation" else "succeeded")
                conn.execute("UPDATE approvals SET status='expired' WHERE id=?", (row["id"],))
                conn.execute("UPDATE actions SET status=?,updated_at=? WHERE id=?", (state, now(), row["action_id"]))
                self.db.audit(conn, "scheduler", "approval.expired", row["id"])
        return len(rows)
