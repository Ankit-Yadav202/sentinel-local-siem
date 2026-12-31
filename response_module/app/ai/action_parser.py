"""Reject malformed, unknown, ungrounded and excessive model actions."""

from app.errors import ValidationError
from app.models.action import CATALOGUE, validate_action, validate_confidence
from app.models.alert import SEVERITIES
from app.utils import strict_json, text_field

ANALYSIS_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "required": ["summary", "severity", "confidence", "actions"],
    "properties": {
        "summary": {"type": "string", "maxLength": 4000},
        "severity": {"type": "string", "enum": list(SEVERITIES)},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "actions": {"type": "array", "maxItems": 6, "items": {
            "type": "object", "additionalProperties": False,
            "required": ["code", "target", "parameters", "reason"],
            "properties": {"code": {"type": "string", "enum": list(CATALOGUE)},
                           "target": {"type": ["string", "integer", "null"]},
                           "parameters": {"type": "object"},
                           "reason": {"type": "string", "maxLength": 4000}}
        }}
    }
}


def parse_analysis(content, alert, related=None):
    raw = strict_json(content)
    if not isinstance(raw, dict) or set(raw) != {"summary", "severity", "confidence", "actions"}:
        raise ValidationError("Invalid analysis object")
    text_field(raw["summary"], "summary")
    if raw["severity"] not in SEVERITIES:
        raise ValidationError("Invalid analysis severity")
    raw["confidence"] = validate_confidence(raw["confidence"])
    if not isinstance(raw["actions"], list) or len(raw["actions"]) > 6:
        raise ValidationError("The model may propose at most six actions")
    for item in raw["actions"]:
        if not isinstance(item, dict) or set(item) != {"code", "target", "parameters", "reason"}:
            raise ValidationError("Invalid action object")
        item["target"], item["parameters"] = validate_action(item["code"], item["target"], item["parameters"])
        text_field(item["reason"], "reason")
        spec = CATALOGUE[item["code"]]
        if spec.target and item["target"] != alert["entities"].get(spec.target):
            raise ValidationError("AI target was not present in the alert's structured entities")
        for key in ("process_start", "sha256", "role"):
            if key in item["parameters"] and item["parameters"][key] != alert["entities"].get(key):
                raise ValidationError(f"AI parameter {key} is not grounded in evidence")
        if item["code"] == "INC-03":
            p = item["parameters"]
            if alert["entities"].get(p["ioc_type"]) != p["value"]:
                raise ValidationError("AI IOC was not present in structured entities")
        if item["code"] == "INC-04" and not set(item["parameters"]["alert_ids"]).issubset(related or []):
            raise ValidationError("AI correlation IDs were not present in context")
    raw["source"] = "ollama"
    return raw
