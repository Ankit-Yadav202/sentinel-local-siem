"""Strict boundary between a detector's evidence and response actions."""

import ipaddress
from dataclasses import asdict, dataclass
from datetime import datetime
from urllib.parse import urlsplit

from app.errors import ValidationError
from app.utils import canonical, identifier, text_field

SEVERITIES = ("informational", "low", "medium", "high", "critical")
ENTITY_NAMES = {"ip", "domain", "url", "port", "username", "pid", "process_start",
                "file_path", "host_id", "service", "session_id", "api_key_id", "role", "sha256"}


def normalize_entity(name, value):
    if name in {"pid", "port"}:
        if type(value) is not int or not 1 <= value <= (65535 if name == "port" else 2**31 - 1):
            raise ValidationError(f"Invalid {name}")
        return value
    value = text_field(value, name, 2048 if name in {"url", "file_path"} else 255)
    if name == "ip":
        try:
            if "%" in value:
                raise ValueError("scoped IP")
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValidationError("A single IPv4/IPv6 address is required") from exc
    if name == "domain":
        import re
        try:
            value = value.rstrip(".").encode("idna").decode().lower()
        except UnicodeError as exc:
            raise ValidationError("Invalid domain") from exc
        if len(value) > 253 or "." not in value or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
            for part in value.split(".")
        ):
            raise ValidationError("Invalid domain")
        return value
    if name == "url":
        try:
            parts = urlsplit(value)
            port = parts.port
            if (parts.scheme not in {"http", "https"} or not parts.hostname or
                    parts.username or parts.password or parts.fragment or any(c.isspace() for c in value)):
                raise ValueError("invalid URL")
            if port is not None and not 1 <= port <= 65535:
                raise ValueError("port")
        except ValueError as exc:
            raise ValidationError("URL must be absolute HTTP(S), without credentials or fragment") from exc
    if name in {"username", "host_id", "service", "session_id", "api_key_id", "role", "process_start"}:
        identifier(value, name)
    if name == "sha256":
        import re
        if not re.fullmatch("[0-9a-fA-F]{64}", value):
            raise ValidationError("Invalid SHA-256")
        value = value.lower()
    return value


@dataclass(frozen=True)
class Alert:
    alert_id: str
    timestamp: str
    source: str
    rule_name: str
    severity: str
    message: str
    entities: dict
    metadata: dict

    @classmethod
    def parse(cls, raw):
        if not isinstance(raw, dict):
            raise ValidationError("An alert must be a JSON object")
        required = {"alert_id", "timestamp", "source", "rule_name", "severity", "message", "entities"}
        if required - raw.keys() or raw.keys() - required - {"metadata"}:
            raise ValidationError("Alert fields do not match the documented alert contract")
        identifier(raw["alert_id"], "alert_id")
        try:
            timestamp = datetime.fromisoformat(raw["timestamp"].replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                raise ValueError("Timezone required")
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValidationError("timestamp must be ISO 8601 with a timezone") from exc
        if raw["severity"] not in SEVERITIES:
            raise ValidationError("Unknown severity")
        for key, maximum in (("source", 128), ("rule_name", 256), ("message", 16000)):
            text_field(raw[key], key, maximum)
        entities = raw["entities"]
        if not isinstance(entities, dict) or entities.keys() - ENTITY_NAMES:
            raise ValidationError("Unknown entities; use metadata for detector-specific fields")
        entities = {k: normalize_entity(k, v) for k, v in entities.items()}
        metadata = raw.get("metadata", {})
        try:
            encoded_metadata = canonical(metadata)
        except (TypeError, ValueError, RecursionError) as exc:
            raise ValidationError("metadata must contain JSON-compatible values") from exc
        if not isinstance(metadata, dict) or len(encoded_metadata) > 32000:
            raise ValidationError("metadata must be an object of at most 32000 encoded characters")
        return cls(raw["alert_id"], timestamp.isoformat(), raw["source"], raw["rule_name"],
                   raw["severity"], raw["message"], entities, metadata)

    def to_dict(self):
        return asdict(self)
