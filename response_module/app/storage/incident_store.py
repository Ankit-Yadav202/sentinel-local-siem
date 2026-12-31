"""Incidents, links and evidence use the response JSON journal."""

import json

from app.errors import ValidationError
from app.utils import digest, now


class IncidentStore:
    def __init__(self, db):
        self.db = db

    def ensure(self, conn, alert_id):
        incident_id = "inc-" + digest(alert_id)[:24]
        row = conn.execute("SELECT payload FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if not row:
            raise ValidationError("Alert not found")
        severity = json.loads(row[0])["severity"]
        conn.execute("INSERT OR IGNORE INTO incidents VALUES(?,?,?,'open',NULL,?,?)",
                     (incident_id, alert_id, severity, now(), now()))
        return incident_id

    def get(self, incident_id):
        row = self.db.one("SELECT * FROM incidents WHERE id=?", (incident_id,))
        if not row:
            raise ValidationError("Incident not found")
        row["events"] = self.db.rows("SELECT * FROM incident_events WHERE incident_id=? ORDER BY id", (incident_id,))
        for event in row["events"]:
            event["payload"] = json.loads(event["payload"])
        row["iocs"] = self.db.rows("SELECT * FROM iocs WHERE incident_id=?", (incident_id,))
        return row
