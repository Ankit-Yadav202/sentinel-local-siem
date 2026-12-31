"""Decode persisted action records in one place."""

import json

from app.errors import ValidationError


def decode_action(row):
    if not row:
        raise ValidationError("Action not found")
    row = dict(row)
    for key in ("target", "parameters", "receipt", "result"):
        row[key] = json.loads(row[key]) if row[key] is not None else None
    return row


class ActionStore:
    def __init__(self, db):
        self.db = db

    def get(self, action_id):
        return decode_action(self.db.one("SELECT * FROM actions WHERE id=?", (action_id,)))

    def list(self, status=None, limit=100):
        if status:
            rows = self.db.rows("SELECT * FROM actions WHERE status=? ORDER BY created_at DESC LIMIT ?", (status, limit))
        else:
            rows = self.db.rows("SELECT * FROM actions ORDER BY created_at DESC LIMIT ?", (limit,))
        return [decode_action(row) for row in rows]
