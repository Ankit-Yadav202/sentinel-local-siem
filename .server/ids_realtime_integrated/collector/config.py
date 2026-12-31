"""Load and validate collector configuration before opening any sources."""
from __future__ import annotations

import math
import os
import re
import shlex
import shutil

import yaml

PARSERS = {
    "json", "jsonl", "apache_access", "nginx_access", "syslog", "linux_auth",
    "journald_json", "ufw", "dnsmasq", "suricata_eve", "windows_event_json", "auditd",
}
SOURCE_TYPES = {"file", "command", "stdin", "network"}
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class ConfigError(ValueError):
    """Raised when the collector configuration is invalid or unsafe to start."""


def _positive_number(value, name, minimum=0, maximum=None, integer=False):
    allowed = (int,) if integer else (int, float)
    if type(value) not in allowed or not math.isfinite(value) or value <= minimum:
        raise ConfigError(f"{name} must be a number greater than {minimum}")
    if maximum is not None and value > maximum:
        raise ConfigError(f"{name} must not exceed {maximum}")
    return value


def _cmd_available(command):
    try:
        parts = shlex.split(command, posix=(os.name != "nt"))
        if not parts:
            return False
    except ValueError:
        return False
    return shutil.which(parts[0]) is not None


def source_available(src):
    platform = src.get("platform")
    if platform and src["type"] != "network":
        current = "windows" if os.name == "nt" else "linux"
        if platform != current:
            return False
    if src["type"] == "file":
        return os.path.exists(os.path.expanduser(os.path.expandvars(src.get("path", ""))))
    if src["type"] == "command":
        return _cmd_available(src.get("command", ""))
    return True


def _validate_source(source, index, names):
    label = f"sources[{index}]"
    if not isinstance(source, dict):
        raise ConfigError(f"{label} must be a mapping")
    for key in ("name", "type", "parser", "log_type"):
        if key not in source:
            raise ConfigError(f"{label} missing {key}")
    name = source["name"]
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise ConfigError(f"{label}.name must use 1–64 letters, numbers, dots, underscores or hyphens")
    if name in names:
        raise ConfigError(f"duplicate source name: {name}")
    names.add(name)
    if source["type"] not in SOURCE_TYPES:
        raise ConfigError(f"{name}: unsupported source type")
    if source["parser"] not in PARSERS:
        raise ConfigError(f"{name}: unsupported parser {source['parser']}")
    log_types = source["log_type"]
    if not ((isinstance(log_types, str) and log_types.strip()) or
            (isinstance(log_types, list) and log_types and all(isinstance(x, str) and x.strip() for x in log_types))):
        raise ConfigError(f"{name}: log_type must be a non-empty string or list of strings")
    enabled = source.get("enabled", True)
    if type(enabled) is not bool and enabled != "auto":
        raise ConfigError(f"{name}: enabled must be true, false or 'auto'")
    platform = source.get("platform")
    if platform is not None and platform not in {"linux", "windows"}:
        raise ConfigError(f"{name}: platform must be linux or windows")

    source_type = source["type"]
    if source_type == "file":
        if not isinstance(source.get("path"), str) or not source["path"].strip():
            raise ConfigError(f"{name}: file source needs a path")
        _positive_number(source.get("poll_seconds", 0.25), f"{name}.poll_seconds", maximum=3600)
        if "resume" in source and type(source["resume"]) is not bool:
            raise ConfigError(f"{name}.resume must be a boolean")
        if "accept_partial" in source and type(source["accept_partial"]) is not bool:
            raise ConfigError(f"{name}.accept_partial must be a boolean")
    elif source_type == "command":
        command = source.get("command")
        if not isinstance(command, str) or not command.strip():
            raise ConfigError(f"{name}: command source needs a command")
        try:
            if not shlex.split(command, posix=(os.name != "nt")):
                raise ValueError()
        except ValueError as exc:
            raise ConfigError(f"{name}: command has invalid quoting or is empty") from exc
        _positive_number(source.get("restart_seconds", 2), f"{name}.restart_seconds", maximum=3600)
    elif source_type == "network":
        protocol = str(source.get("protocol", "")).lower()
        if protocol not in {"udp", "tcp"}:
            raise ConfigError(f"{name}: network source needs protocol udp or tcp")
        port = source.get("port")
        _positive_number(port, f"{name}.port", maximum=65535, integer=True)
        host = source.get("host", "127.0.0.1")
        if not isinstance(host, str) or not host.strip():
            raise ConfigError(f"{name}.host must be a non-empty bind address")
        maximum = 65535 if protocol == "udp" else 16 * 1024 * 1024
        _positive_number(source.get("max_message_bytes", maximum), f"{name}.max_message_bytes", maximum=maximum, integer=True)
        tls = source.get("tls", False)
        if type(tls) is not bool:
            raise ConfigError(f"{name}.tls must be a boolean")
        if tls and protocol != "tcp":
            raise ConfigError(f"{name}: TLS is supported only for TCP")
        require_client_cert = source.get("require_client_cert", False)
        if type(require_client_cert) is not bool:
            raise ConfigError(f"{name}.require_client_cert must be a boolean")
        if require_client_cert and not tls:
            raise ConfigError(f"{name}: require_client_cert needs TLS enabled")
        if tls:
            for key in ("certfile", "keyfile"):
                if not isinstance(source.get(key), str) or not source[key].strip():
                    raise ConfigError(f"{name}: TLS requires {key}")
            if require_client_cert and (not isinstance(source.get("client_ca_file"), str) or not source["client_ca_file"].strip()):
                raise ConfigError(f"{name}: client certificate verification requires client_ca_file")
        if protocol == "tcp":
            _positive_number(source.get("backlog", 128), f"{name}.backlog", maximum=4096, integer=True)
            _positive_number(source.get("max_clients", 32), f"{name}.max_clients", maximum=512, integer=True)
            _positive_number(source.get("idle_timeout_seconds", 300), f"{name}.idle_timeout_seconds", minimum=0.999, maximum=86400)
            _positive_number(source.get("client_timeout_seconds", 1), f"{name}.client_timeout_seconds", minimum=0.099, maximum=30)
            _positive_number(source.get("handshake_timeout_seconds", 5), f"{name}.handshake_timeout_seconds", minimum=0.999, maximum=60)


def load_config(path):
    try:
        with open(path, encoding="utf-8") as stream:
            cfg = yaml.safe_load(stream) or {}
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise ConfigError(f"Cannot read collector configuration: {exc}") from exc
    if not isinstance(cfg, dict):
        raise ConfigError("config root must be a mapping")

    for key in ("collector", "output"):
        if key in cfg and not isinstance(cfg[key], dict):
            raise ConfigError(f"{key} must be a mapping")
    cfg["_config_dir"] = os.path.dirname(os.path.abspath(path))
    cfg.setdefault("collector", {})
    cfg.setdefault("output", {})
    cfg.setdefault("sources", [])
    if not isinstance(cfg["sources"], list):
        raise ConfigError("sources must be a list")

    _positive_number(cfg["collector"].get("workers", 1), "collector.workers", maximum=256, integer=True)
    _positive_number(cfg["collector"].get("queue_size", 10000), "collector.queue_size", maximum=1_000_000, integer=True)
    _positive_number(cfg["collector"].get("heartbeat_seconds", 10), "collector.heartbeat_seconds", maximum=3600)

    names = set()
    for index, source in enumerate(cfg["sources"]):
        _validate_source(source, index, names)

    output = cfg["output"]
    output.setdefault("normalized_path", "output/normalized_logs.jsonl")
    output.setdefault("alerts_path", "output/alerts.jsonl")
    output.setdefault("checkpoint_path", "runtime/checkpoints.json")
    output.setdefault("max_bytes", 50_000_000)
    output.setdefault("backups", 5)
    for key in ("normalized_path", "alerts_path", "checkpoint_path"):
        if not isinstance(output[key], str) or not output[key].strip():
            raise ConfigError(f"output.{key} must be a non-empty path")
    _positive_number(output["max_bytes"], "output.max_bytes", maximum=10_000_000_000, integer=True)
    _positive_number(output["backups"], "output.backups", maximum=100, integer=True)

    alerts = cfg.get("alerts") or {}
    if not isinstance(alerts, dict):
        raise ConfigError("alerts must be a mapping")
    alerts.setdefault("min_severity", "low")
    alerts.setdefault("dedupe_seconds", 120)
    alerts.setdefault("console", True)
    alerts.setdefault("color", True)
    alerts.setdefault("evidence_limit", 5)
    if alerts["min_severity"] not in {"low", "medium", "high", "critical"}:
        raise ConfigError("alerts.min_severity must be low, medium, high or critical")
    _positive_number(alerts["dedupe_seconds"], "alerts.dedupe_seconds", maximum=86400)
    _positive_number(alerts["evidence_limit"], "alerts.evidence_limit", maximum=100, integer=True)
    for key in ("console", "color"):
        if type(alerts[key]) is not bool:
            raise ConfigError(f"alerts.{key} must be a boolean")
    cfg["alerts"] = alerts

    lists = cfg.get("lists") or {}
    if not isinstance(lists, dict):
        raise ConfigError("lists must be a mapping")
    if any(not isinstance(key, str) or not isinstance(value, list) for key, value in lists.items()):
        raise ConfigError("each lists entry must be a named list")
    cfg["lists"] = lists
    cfg["telemetry"] = cfg.get("telemetry") or {}
    if not isinstance(cfg["telemetry"], dict):
        raise ConfigError("telemetry must be a mapping")
    return cfg
