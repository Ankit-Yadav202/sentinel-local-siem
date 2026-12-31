"""Read-only incident facade; mutations must be audited actions."""

from app.security.authorization import require


def get_incident(system, token, incident_id):
    require(system.db, system.auth.authenticate(token))
    return system.incidents.get(incident_id)


def list_incidents(system, token):
    require(system.db, system.auth.authenticate(token))
    return system.db.rows("SELECT * FROM incidents ORDER BY created_at DESC LIMIT 100")
