"""Translate validated analysis to proposals; it never executes model output directly."""

from app.errors import ValidationError
from app.models.alert import SEVERITIES
from app.utils import digest


def create_proposals(manager, conn, alert, analysis, related):
    baseline = {"code": "INC-01", "target": None, "parameters": {}, "reason": "Track every submitted alert"}
    candidates = [baseline] + [a for a in analysis["actions"] if a["code"] != "INC-01"]
    actions = []
    for index, item in enumerate(candidates):
        if item["code"] == "INC-04" and not set(item["parameters"]["alert_ids"]).issubset(related):
            raise ValidationError("AI correlation IDs were not present in its context")
        if item["code"] == "INC-02" and SEVERITIES.index(item["parameters"]["severity"]) < SEVERITIES.index(alert["severity"]):
            # Discard de-escalation; the original alert severity remains authoritative.
            continue
        action = manager.propose(conn, alert["alert_id"], item["code"], item["target"], item["parameters"],
                                 item["reason"], analysis["confidence"], "ai", "ai-worker",
                                 f"ai-{index}-" + digest(item)[:32])
        actions.append(action)
    return actions
