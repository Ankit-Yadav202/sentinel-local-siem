"""An execution return code alone never constitutes verified success."""

from app.errors import AdapterError


def verify(adapter, action, receipt, rollback=False):
    result = adapter.verify(action, receipt, rollback=rollback)
    if not isinstance(result, dict) or result.get("verified") is not True:
        raise AdapterError("Postcondition could not be verified; manual reconciliation is required")
    return result
