"""JSON-over-stdin adapter for an existing firewall, IAM, proxy or endpoint agent."""

import hashlib
import json
from pathlib import Path

from app.actions.process_runner import run_bounded
from app.errors import AdapterError
from app.utils import canonical, strict_json


class PluginAdapter:
    name = "plugin"

    def __init__(self, config, timeout, db=None):
        self.config, self.timeout, self.db = config, timeout, db

    def _call(self, phase, action, receipt=None):
        argv = self.config.get("argv")
        if (not isinstance(argv, list) or not argv or not all(isinstance(x, str) and x for x in argv)
                or not Path(argv[0]).is_absolute() or not Path(argv[0]).is_file()):
            raise AdapterError("Adapter argv must start with an existing absolute executable path")
        for item in self.config.get("pinned_files", []):
            path = Path(item["path"])
            if not path.is_absolute() or hashlib.sha256(path.read_bytes()).hexdigest() != item["sha256"]:
                raise AdapterError("Adapter file integrity check failed")
        safe_action = {k: action[k] for k in ("id", "alert_id", "code", "target", "parameters", "mode", "resource_key")}
        if self.db:
            row = self.db.one("SELECT payload FROM alerts WHERE id=?", (action["alert_id"],))
            safe_action["host_id"] = json.loads(row["payload"])["entities"].get("host_id") if row else None
        response = strict_json(run_bounded(argv, canonical({"protocol_version": 1, "phase": phase,
                                                            "action": safe_action, "receipt": receipt}), self.timeout), 262144)
        if not isinstance(response, dict) or response.get("ok") is not True:
            raise AdapterError("Adapter did not return ok=true")
        return response

    def prepare(self, action):
        response = self._call("prepare", action)
        if not isinstance(response.get("receipt"), dict):
            raise AdapterError("Adapter must return a pre-mutation receipt")
        return response["receipt"]

    def apply(self, action, receipt):
        return self._call("execute", action, receipt).get("evidence", {})

    def verify(self, action, receipt, rollback=False):
        response = self._call("verify_rollback" if rollback else "verify", action, receipt)
        if type(response.get("verified")) is not bool:
            raise AdapterError("Adapter must return a boolean verified field")
        return {"verified": response["verified"], "evidence": response.get("evidence", {})}

    def rollback(self, action, receipt):
        return self._call("rollback", action, receipt).get("evidence", {})
