"""Context enrichment only: report repeated structured entities, not a trained ML detector."""


def repetition_signal(related_alert_ids):
    return {"related_count": len(related_alert_ids), "repeated_entity": len(related_alert_ids) >= 3}
