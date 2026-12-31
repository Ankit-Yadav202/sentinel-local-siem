"""Idempotent ingestion and leased, cross-process alert claims."""

import json
import time
import uuid

from app.errors import ConflictError, ValidationError
from app.models.alert import Alert
from app.utils import canonical, digest, now


class LogStore:
    def __init__(self, db):
        self.db = db

    def submit(self, raw, actor):
        alert = Alert.parse(raw)
        payload = alert.to_dict()
        fingerprint = digest(payload)
        with self.db.transaction() as conn:
            existing = conn.execute("SELECT digest FROM alerts WHERE id=?", (alert.alert_id,)).fetchone()
            if existing:
                if existing[0] != fingerprint:
                    raise ConflictError("alert_id already exists with different content")
                return {"alert_id": alert.alert_id, "duplicate": True}
            conn.execute("INSERT INTO alerts(id,payload,digest,status,created_at) VALUES(?,?,?,'queued',?)",
                         (alert.alert_id, canonical(payload), fingerprint, now()))
            self.db.audit(conn, actor, "alert.submitted", alert.alert_id)
        return {"alert_id": alert.alert_id, "duplicate": False}

    def get(self, alert_id):
        row = self.db.one("SELECT * FROM alerts WHERE id=?", (alert_id,))
        if not row:
            raise ValidationError("Alert not found")
        row["payload"] = json.loads(row["payload"])
        row["analysis"] = json.loads(row["analysis"]) if row["analysis"] else None
        return row

    def claim(self, lease_seconds):
        owner = str(uuid.uuid4())
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE status='queued' OR "
                               "(status='analyzing' AND lease_until<?) ORDER BY created_at,id LIMIT 1",
                               (time.time(),)).fetchone()
            if not row:
                return None
            conn.execute("UPDATE alerts SET status='analyzing',owner=?,lease_until=? WHERE id=?",
                         (owner, time.time() + lease_seconds, row["id"]))
            self.db.audit(conn, "ai-worker", "alert.claimed", row["id"], {"owner": owner})
        return {"id": row["id"], "owner": owner, "alert": json.loads(row["payload"])}
