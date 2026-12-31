"""Manual and approved execution use the same response pipeline as AI proposals."""

from app.security.authorization import require
from app.storage.action_store import ActionStore


def propose_action(system, token, alert_id, code, target, parameters, reason, request_id=None):
    return system.actions.manual(system.auth.authenticate(token), alert_id, code, target, parameters, reason, request_id)


def execute_action(system, token, action_id):
    return system.executor.run(system.auth.authenticate(token), action_id)


def list_actions(system, token, status=None):
    require(system.db, system.auth.authenticate(token))
    return ActionStore(system.db).list(status)
