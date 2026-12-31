"""Public incident snapshot representation."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Incident:
    incident_id: str
    alert_id: str
    severity: str
    status: str
    assignee: str | None
    created_at: str
