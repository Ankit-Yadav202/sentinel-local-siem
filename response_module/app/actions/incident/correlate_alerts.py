"""Typed catalogue entry for INC-04; all execution goes through policy and approval."""

from app.models.action import CATALOGUE

SPEC = CATALOGUE["INC-04"]


def propose(system, actor, alert_id, *, target=None, parameters=None, reason, request_id=None):
    """Create a manual proposal; this never bypasses the response executor."""
    return system.actions.manual(actor, alert_id, SPEC.code, target,
                                 parameters if parameters is not None else {}, reason, request_id)
