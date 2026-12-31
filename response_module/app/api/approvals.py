"""Approval integration; existing web/backend code can import these functions."""

from app.security.authorization import require


def pending_approvals(system, token):
    require(system.db, system.auth.authenticate(token))
    return system.db.rows("SELECT * FROM approvals WHERE status='pending' ORDER BY created_at LIMIT 100")


def decide_approval(system, token, approval_id, approved, reason):
    return system.approvals.decide(system.auth.authenticate(token), approval_id, approved, reason)
