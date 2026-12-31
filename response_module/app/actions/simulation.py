"""Persistent simulation: deliberately reports simulated, never host enforcement."""

import json

from app.errors import ConflictError
from app.utils import canonical


class SimulationAdapter:
    name = "simulation"

    def __init__(self, db):
        self.db = db

    def prepare(self, action):
        before = self.db.one("SELECT * FROM simulation_state WHERE resource_key=?", (action["resource_key"],))
        return {"before": before, "after": {"code": action["code"], "target": action["target"],
                                          "parameters": action["parameters"]}}

    def apply(self, action, receipt):
        with self.db.transaction() as conn:
            conn.execute("INSERT OR REPLACE INTO simulation_state VALUES(?,?,?)",
                         (action["resource_key"], canonical(receipt["after"]), action["id"]))
        return {"simulated": True, "message": "Only the simulation state changed"}

    def verify(self, action, receipt, rollback=False):
        row = self.db.one("SELECT * FROM simulation_state WHERE resource_key=?", (action["resource_key"],))
        if rollback:
            verified = row == receipt["before"]
        else:
            verified = bool(row and row["owner"] == action["id"] and json.loads(row["payload"]) == receipt["after"])
        return {"verified": verified, "simulated": True}

    def rollback(self, action, receipt):
        with self.db.transaction() as conn:
            row = conn.execute("SELECT owner FROM simulation_state WHERE resource_key=?", (action["resource_key"],)).fetchone()
            if not row or row[0] != action["id"]:
                raise ConflictError("State changed after this action; rollback would overwrite newer work")
            conn.execute("DELETE FROM simulation_state WHERE resource_key=?", (action["resource_key"],))
            before = receipt["before"]
            if before:
                conn.execute("INSERT INTO simulation_state VALUES(?,?,?)", (before["resource_key"], before["payload"], before["owner"]))
        return {"restored": True, "simulated": True}
