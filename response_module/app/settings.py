"""Project-local settings, validated before opening the JSON journal."""

import ipaddress
from pathlib import Path
from urllib.parse import urlsplit

from app.errors import ValidationError
from app.models.action import CATALOGUE, validate_confidence
from app.utils import identifier, read_json, text_field


class Settings:
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.values = read_json(self.root / "config/settings.json")
        self.policy = read_json(self.root / "config/action_policies.json")
        v = self.values
        expected = {"mode", "ollama_url", "ollama_model", "ollama_timeout_seconds", "ollama_attempts",
                    "poll_seconds", "approval_ttl_seconds", "session_ttl_seconds", "adapter_timeout_seconds",
                    "network_provider", "identity_provider", "endpoint_provider", "local_host_id", "nft_binary",
                    "systemctl_binary", "quarantine_max_bytes", "plugins"}
        expected_policy = {"require_separate_approver", "minimum_ai_confidence", "auto_internal_actions",
                           "disabled_actions", "protected_cidrs", "allowed_live_cidrs", "protected_users",
                           "protected_domains", "protected_ports", "allowed_host_ids", "allowed_services",
                           "allowed_process_executables", "allowed_quarantine_roots"}
        if not isinstance(v, dict) or set(v) != expected:
            raise ValidationError("settings.json has missing or unknown keys; compare the distributed example")
        if not isinstance(self.policy, dict) or set(self.policy) != expected_policy:
            raise ValidationError("action_policies.json has missing or unknown keys")
        if not isinstance(v.get("mode"), str) or v.get("mode") not in {"simulation", "live"}:
            raise ValidationError("mode must be simulation or live")
        text_field(v["ollama_url"], "ollama_url", 256)
        try:
            url = urlsplit(v["ollama_url"])
            port = url.port
            if port is not None and not 1 <= port <= 65535:
                raise ValueError("port")
        except ValueError as exc:
            raise ValidationError("Invalid Ollama URL/port") from exc
        if (url.scheme != "http" or url.hostname not in {"127.0.0.1", "::1", "localhost"}
                or url.username or url.password or url.path not in {"", "/"} or url.query or url.fragment):
            raise ValidationError("Ollama must use a loopback HTTP URL; cloud endpoints are disabled")
        for key, lower, upper in [("ollama_timeout_seconds", 1, 600), ("ollama_attempts", 1, 3),
                                  ("poll_seconds", 0.05, 60), ("approval_ttl_seconds", 60, 86400),
                                  ("session_ttl_seconds", 60, 86400), ("adapter_timeout_seconds", 1, 300)]:
            if type(v.get(key)) not in {int, float} or not lower <= v[key] <= upper:
                raise ValidationError(f"Invalid setting: {key}")
        if type(v["ollama_attempts"]) is not int:
            raise ValidationError("ollama_attempts must be an integer")
        text_field(v["ollama_model"], "ollama_model", 128)
        identifier(v["local_host_id"], "local_host_id")
        for key, allowed in (("network_provider", {"nftables", "plugin"}), ("identity_provider", {"managed", "plugin"}),
                             ("endpoint_provider", {"native", "plugin"})):
            if not isinstance(v[key], str) or v[key] not in allowed:
                raise ValidationError(f"Invalid {key}")
        for key in ("nft_binary", "systemctl_binary"):
            text_field(v[key], key, 2048)
        if type(v["quarantine_max_bytes"]) is not int or not 1 <= v["quarantine_max_bytes"] <= 1073741824:
            raise ValidationError("quarantine_max_bytes must be in [1, 1073741824]")
        if not isinstance(v["plugins"], dict):
            raise ValidationError("plugins must be an object")
        for code, plugin in v["plugins"].items():
            if code not in CATALOGUE or CATALOGUE[code].adapter == "internal" or not isinstance(plugin, dict):
                raise ValidationError("Plugin must map an external action code to a configuration object")
            if set(plugin) - {"argv", "pinned_files"} or not isinstance(plugin.get("argv"), list) or not plugin["argv"]:
                raise ValidationError("Plugin requires a fixed argv array")
            if len(plugin["argv"]) > 20 or not all(isinstance(x, str) and x and "\x00" not in x for x in plugin["argv"]):
                raise ValidationError("Invalid plugin argv")
            pins = plugin.get("pinned_files", [])
            if not isinstance(pins, list):
                raise ValidationError("pinned_files must be an array")
            for pin in pins:
                if not isinstance(pin, dict) or set(pin) != {"path", "sha256"}:
                    raise ValidationError("Each pinned file requires path and sha256")
                text_field(pin["path"], "pinned path", 2048)
                from app.models.alert import normalize_entity
                normalize_entity("sha256", pin["sha256"])
        for key in expected_policy - {"require_separate_approver", "minimum_ai_confidence"}:
            if not isinstance(self.policy[key], list):
                raise ValidationError(f"Policy {key} must be an array")
            if key != "protected_ports" and not all(isinstance(x, str) and x for x in self.policy[key]):
                raise ValidationError(f"Policy {key} must contain strings")
        for code in self.policy["auto_internal_actions"] + self.policy["disabled_actions"]:
            if code not in CATALOGUE:
                raise ValidationError("Unknown action code in policy")
        if any(CATALOGUE[code].adapter != "internal" for code in self.policy["auto_internal_actions"]):
            raise ValidationError("auto_internal_actions may contain only local incident/notification actions")
        validate_confidence(self.policy["minimum_ai_confidence"])
        if any(type(port) is not int or not 1 <= port <= 65535 for port in self.policy["protected_ports"]):
            raise ValidationError("Invalid protected port")
        for key in ("allowed_live_cidrs", "protected_cidrs"):
            for item in self.policy[key]:
                try:
                    ipaddress.ip_network(item, strict=True)
                except ValueError as exc:
                    raise ValidationError(f"Invalid network in {key}") from exc
        self.policy["protected_domains"] = [x.rstrip(".").lower() for x in self.policy["protected_domains"]]
        if self.policy.get("require_separate_approver") is not True:
            raise ValidationError("Separate approval is required for consequential actions")
        self.data = self.root / "data"
        # The JSON edition keeps the original attribute name for small pieces
        # of compatibility code, but no SQLite file is opened or written.
        self.json_path = self.data / "response.json"
        self.db_path = self.json_path

    def __getitem__(self, key):
        return self.values[key]

    @property
    def mode(self):
        return self.values["mode"]
