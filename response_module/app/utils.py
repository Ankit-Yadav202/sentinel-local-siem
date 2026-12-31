"""Bounded JSON, canonical serialization and atomic local files."""

import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from app.errors import ValidationError

MAX_JSON = 131_072
SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$")


def now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def strict_json(text, maximum=MAX_JSON):
    if not isinstance(text, str):
        raise ValidationError("JSON input must be text")
    if len(text.encode("utf-8")) > maximum:
        raise ValidationError("JSON input exceeds the configured size limit")
    try:
        return json.loads(text, object_pairs_hook=_unique,
                          parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))
    except (ValueError, RecursionError) as exc:
        raise ValidationError("Invalid JSON") from exc


def read_json(path, maximum=MAX_JSON):
    with Path(path).open("rb") as stream:
        raw = stream.read(maximum + 1)
    if len(raw) > maximum:
        raise ValidationError("JSON input is too large")
    try:
        return strict_json(raw.decode("utf-8-sig"), maximum)
    except UnicodeError as exc:
        raise ValidationError("JSON must use UTF-8") from exc


def identifier(value, name="id"):
    if not isinstance(value, str) or not SAFE_ID.fullmatch(value):
        raise ValidationError(f"Invalid {name}")
    return value


def text_field(value, name, maximum=4000):
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise ValidationError(f"{name} must be non-empty text of at most {maximum} characters")
    if any(ord(c) < 32 and c not in "\n\t\r" for c in value):
        raise ValidationError(f"Control characters are not allowed in {name}")
    return value


def atomic_write(path, text, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temp = tempfile.mkstemp(prefix=".siem-", dir=path.parent)
    try:
        os.chmod(temp, mode)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)
