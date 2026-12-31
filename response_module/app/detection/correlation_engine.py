"""Bounded correlation by exact structured entity matches within the last day."""

import json
from datetime import datetime, timedelta, timezone


def correlate(db, alert):
    cutoff = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    rows = db.rows("SELECT id,payload FROM alerts WHERE id<>? AND created_at>=? "
                   "ORDER BY created_at DESC LIMIT 500", (alert["alert_id"], cutoff))
    keys = {"ip", "username", "host_id", "sha256", "domain"}
    return [row["id"] for row in rows if any(
        key in alert["entities"] and json.loads(row["payload"])["entities"].get(key) == alert["entities"][key]
        for key in keys)][:20]
