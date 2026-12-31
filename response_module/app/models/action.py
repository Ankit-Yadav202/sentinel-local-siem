"""Allowlisted action vocabulary; no AI-generated command strings."""

import math
from dataclasses import dataclass

from app.errors import ValidationError
from app.models.alert import SEVERITIES, normalize_entity
from app.utils import text_field


@dataclass(frozen=True)
class ActionSpec:
    code: str
    name: str
    target: str | None
    adapter: str
    reversible: bool
    parameters: tuple = ()


SPECS = [
    ActionSpec("NET-01", "Block IP", "ip", "network", True),
    ActionSpec("NET-02", "Unblock IP", "ip", "network", True),
    ActionSpec("NET-03", "Block domain", "domain", "network", True),
    ActionSpec("NET-04", "Block URL", "url", "network", True),
    ActionSpec("NET-05", "Block port", "port", "network", True, ("protocol",)),
    ActionSpec("NET-06", "Rate-limit IP", "ip", "network", True, ("packets_per_second",)),
    ActionSpec("NET-07", "Isolate host/network endpoint", "host_id", "endpoint", True),
    ActionSpec("NET-08", "Add IP to IOC blacklist", "ip", "internal", False),
    ActionSpec("IAM-01", "Lock user", "username", "identity", True),
    ActionSpec("IAM-02", "Unlock user", "username", "identity", True),
    ActionSpec("IAM-03", "Force logout", "username", "identity", False),
    ActionSpec("IAM-04", "Revoke session/token", "session_id", "identity", False),
    ActionSpec("IAM-05", "Disable user", "username", "identity", True),
    ActionSpec("IAM-06", "Force password reset", "username", "identity", False),
    ActionSpec("IAM-07", "Remove privilege/role", "username", "identity", True, ("role",)),
    ActionSpec("IAM-08", "Revoke API key", "api_key_id", "identity", False),
    ActionSpec("END-01", "Kill suspicious process", "pid", "endpoint", False, ("process_start",)),
    ActionSpec("END-02", "Quarantine file", "file_path", "endpoint", True, ("sha256",)),
    ActionSpec("END-03", "Isolate endpoint", "host_id", "endpoint", True),
    ActionSpec("END-04", "Stop suspicious service", "service", "endpoint", True),
    ActionSpec("END-05", "Collect forensic information", "host_id", "forensics", False),
    ActionSpec("END-06", "Restart service", "service", "endpoint", False),
    ActionSpec("INC-01", "Create incident", None, "internal", False),
    ActionSpec("INC-02", "Change severity", None, "internal", False, ("severity",)),
    ActionSpec("INC-03", "Add IOC", None, "internal", False, ("ioc_type", "value")),
    ActionSpec("INC-04", "Correlate alerts", None, "internal", False, ("alert_ids",)),
    ActionSpec("INC-05", "Assign incident", None, "internal", False, ("assignee",)),
    ActionSpec("INC-06", "Close incident", None, "internal", False, ("resolution",)),
    ActionSpec("INC-07", "Add investigation note", None, "internal", False, ("note",)),
    ActionSpec("NOT-01", "Notify SOC analyst", None, "internal", False, ("message",)),
    ActionSpec("NOT-02", "Escalate incident", None, "internal", False, ("message",)),
    ActionSpec("NOT-03", "Request administrator approval", None, "internal", False, ("action_id", "message")),
    ActionSpec("NOT-04", "Generate incident report", None, "internal", False),
    ActionSpec("NOT-05", "Send action result", None, "internal", False, ("action_id",)),
]
CATALOGUE = {s.code: s for s in SPECS}


def validate_action(code, target, parameters):
    if not isinstance(code, str) or code not in CATALOGUE:
        raise ValidationError("Unknown action code")
    spec = CATALOGUE[code]
    if spec.target:
        target = normalize_entity(spec.target, target)
    elif target is not None:
        raise ValidationError(f"{code} does not accept a target")
    if not isinstance(parameters, dict) or set(parameters) != set(spec.parameters):
        raise ValidationError(f"{code} requires exactly these parameters: {', '.join(spec.parameters) or '(none)'}")
    p = dict(parameters)
    for key, value in p.items():
        if key == "protocol":
            if not isinstance(value, str) or value not in {"tcp", "udp"}:
                raise ValidationError("protocol must be tcp or udp")
        elif key == "packets_per_second":
            if type(value) is not int or not 1 <= value <= 100000:
                raise ValidationError("packets_per_second must be an integer in [1, 100000]")
        elif key == "severity":
            if value not in SEVERITIES:
                raise ValidationError("Invalid severity")
        elif key in {"role", "process_start", "sha256"}:
            p[key] = normalize_entity(key, value)
        elif key == "alert_ids":
            from app.utils import identifier
            if not isinstance(value, list) or not 1 <= len(value) <= 20:
                raise ValidationError("alert_ids must contain 1 to 20 IDs")
            p[key] = list(dict.fromkeys(identifier(x, "alert_id") for x in value))
        elif key in {"assignee", "action_id"}:
            from app.utils import identifier
            p[key] = identifier(value, key)
        else:
            text_field(value, key)
    if code == "INC-03":
        if not isinstance(p["ioc_type"], str) or p["ioc_type"] not in {"ip", "domain", "url", "sha256"}:
            raise ValidationError("ioc_type must be ip, domain, url, or sha256")
        p["value"] = normalize_entity(p["ioc_type"], p["value"])
    return target, p


def validate_confidence(value):
    if type(value) not in {int, float} or not math.isfinite(value) or not 0 <= value <= 1:
        raise ValidationError("confidence must be finite and between 0 and 1")
    return float(value)


def resource_key(code, target, parameters, alert_id):
    if code in {"NET-01", "NET-02", "NET-06"}:
        return f"network:ip:{target}"
    if code in {"NET-07", "END-03"}:
        return f"endpoint:host:{target}"
    spec = CATALOGUE[code]
    if code.startswith("IAM-"):
        return "identity:global"  # Sessions/keys can belong to the same account.
    if code == "NET-05":
        return f"network:port:{parameters['protocol']}:{target}"
    return f"{spec.adapter}:{spec.target}:{target}" if spec.target else f"incident:{alert_id}"
