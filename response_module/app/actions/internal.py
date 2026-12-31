"""Real local incident operations and durable offline notification inbox."""

from pathlib import Path

from app.errors import AdapterError, ValidationError
from app.storage.incident_store import IncidentStore
from app.utils import atomic_write, canonical, now


class InternalAdapter:
    name = "internal"

    def __init__(self, db, settings):
        self.db, self.settings = db, settings
        self.incidents = IncidentStore(db)

    def prepare(self, action):
        with self.db.transaction() as conn:
            incident_id = self.incidents.ensure(conn, action["alert_id"])
        return {"incident_id": incident_id}

    def apply(self, action, receipt):
        import json
        code, p, aid, iid = action["code"], action["parameters"], action["id"], receipt["incident_id"]
        with self.db.transaction() as conn:
            previous = conn.execute("SELECT receipt FROM effects WHERE action_id=?", (aid,)).fetchone()
            if previous:
                return json.loads(previous[0])
            evidence = {"incident_id": iid, "local": True, "mode": action["mode"]}
            if code == "INC-02":
                conn.execute("UPDATE incidents SET severity=?,updated_at=? WHERE id=?", (p["severity"], now(), iid))
            elif code == "INC-05":
                user = conn.execute("SELECT role FROM users WHERE username=? AND disabled=0", (p["assignee"],)).fetchone()
                if not user or user[0] not in {"admin", "analyst"}:
                    raise ValidationError("Assignee must be an active analyst or administrator")
                conn.execute("UPDATE incidents SET assignee=?,updated_at=? WHERE id=?", (p["assignee"], now(), iid))
            elif code == "INC-06":
                unresolved = conn.execute("SELECT 1 FROM actions WHERE alert_id=? AND id<>? AND status IN "
                                          "('pending_approval','ready','executing','uncertain','rollback_pending',"
                                          "'rollback_ready','rolling_back','rollback_uncertain') LIMIT 1", (action["alert_id"], aid)).fetchone()
                if unresolved:
                    raise ValidationError("Resolve all pending/uncertain actions before closing the incident")
                conn.execute("UPDATE incidents SET status='closed',updated_at=? WHERE id=?", (now(), iid))
            elif code in {"INC-03", "NET-08"}:
                kind, value = ("ip", action["target"]) if code == "NET-08" else (p["ioc_type"], p["value"])
                conn.execute("INSERT INTO iocs VALUES(?,?,?,?,?) ON CONFLICT(kind,value,incident_id) DO UPDATE "
                             "SET blacklisted=MAX(iocs.blacklisted,excluded.blacklisted)",
                             (kind, value, iid, int(code == "NET-08"), now()))
            elif code == "INC-04":
                for linked in p["alert_ids"]:
                    if not conn.execute("SELECT 1 FROM alerts WHERE id=?", (linked,)).fetchone():
                        raise ValidationError(f"Related alert not found: {linked}")
            elif code.startswith("NOT-"):
                if code == "NOT-04":
                    # Save content in the transaction; export after commit is recoverable.
                    incident = dict(conn.execute("SELECT * FROM incidents WHERE id=?", (iid,)).fetchone())
                    report = {"incident": incident,
                              "actions": [dict(r) for r in conn.execute("SELECT id,code,status,mode,reason,error FROM actions WHERE alert_id=?", (action["alert_id"],))],
                              "iocs": [dict(r) for r in conn.execute("SELECT * FROM iocs WHERE incident_id=?", (iid,))],
                              "generated_at": now(), "report_action_id": aid,
                              "note": "Point-in-time report; the report-generation action may still be executing."}
                    evidence["report"] = report
                    evidence["report_path"] = str(self.settings.data / "incidents" / f"{aid}.json")
                    message = "Incident report generated: " + aid
                elif code == "NOT-03":
                    import time
                    approval = conn.execute("SELECT p.id FROM approvals p JOIN actions a ON a.id=p.action_id "
                                            "WHERE a.id=? AND a.alert_id=? AND a.status IN ('pending_approval','rollback_pending') "
                                            "AND p.status='pending' AND p.expires>? ORDER BY p.created_at DESC LIMIT 1",
                                            (p["action_id"], action["alert_id"], time.time())).fetchone()
                    if not approval:
                        raise ValidationError("Referenced action has no active approval request in this incident")
                    evidence["approval_id"] = approval[0]
                    message = canonical({"message": p["message"], "action_id": p["action_id"], "approval_id": approval[0]})
                elif code == "NOT-05":
                    result = conn.execute("SELECT id,code,status,mode,result,error FROM actions WHERE id=? AND alert_id=?",
                                          (p["action_id"], action["alert_id"])).fetchone()
                    if not result:
                        raise ValidationError("Action result must belong to this incident")
                    message = canonical(dict(result))
                else:
                    message = p["message"]
                conn.execute("INSERT INTO notifications VALUES(?,?,?,?,?,NULL)", (aid, iid, code, message, now()))
                if code == "NOT-02":
                    conn.execute("UPDATE incidents SET status='escalated',updated_at=? WHERE id=?", (now(), iid))
            conn.execute("INSERT INTO incident_events(incident_id,kind,payload,action_id,created_at) VALUES(?,?,?,?,?)",
                         (iid, code, canonical({"target": action["target"], "parameters": p, "mode": action["mode"]}), aid, now()))
            conn.execute("INSERT INTO effects VALUES(?,?)", (aid, canonical(evidence)))
        self._export_report(evidence)
        return evidence

    @staticmethod
    def _export_report(evidence):
        if "report" in evidence:
            atomic_write(evidence["report_path"], canonical(evidence["report"]) + "\n")

    def verify(self, action, receipt, rollback=False):
        import json
        row = self.db.one("SELECT receipt FROM effects WHERE action_id=?", (action["id"],))
        if row and not rollback:
            evidence = json.loads(row["receipt"])
            self._export_report(evidence)
            return {"verified": True, "transaction_committed": True}
        return {"verified": False}

    def rollback(self, action, receipt):
        raise AdapterError("Incident history is append-only; create a compensating action")
