"""Validated, fail-closed collector checkpoints.

A corrupt checkpoint must never silently reset a file source to its configured
start-at-end position, which could skip security events. Preserve the bad file
and stop startup so an operator can investigate or restore a verified copy.
"""
from __future__ import annotations

import json
import os
import threading


class CheckpointError(RuntimeError):
    """Raised when an existing collector checkpoint cannot be trusted."""


class CheckpointStore:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.data = {}
        self.dirty = False
        self._load()

    def _load(self):
        if os.path.islink(self.path):
            raise CheckpointError(f"Collector checkpoint {self.path!r} must not be a symlink")
        try:
            with open(self.path, encoding="utf-8") as stream:
                data = json.load(stream)
        except FileNotFoundError:
            self.data = {}
            return
        except (json.JSONDecodeError, UnicodeError, OSError) as exc:
            raise CheckpointError(
                f"Collector checkpoint {self.path!r} is unreadable; preserve it, "
                "stop the collector, and restore or move it aside before restarting."
            ) from exc

        if not isinstance(data, dict):
            raise CheckpointError(f"Collector checkpoint {self.path!r} must contain a JSON object")
        for name, checkpoint in data.items():
            if not isinstance(name, str) or not name or not isinstance(checkpoint, dict):
                raise CheckpointError(f"Collector checkpoint {self.path!r} has an invalid source entry")
            inode, offset = checkpoint.get("inode"), checkpoint.get("offset")
            if (type(inode) is not int or inode < 0 or type(offset) is not int or offset < 0):
                raise CheckpointError(
                    f"Collector checkpoint {self.path!r} has invalid inode/offset for source {name!r}"
                )
        self.data = data

    def get(self, name):
        with self.lock:
            return dict(self.data.get(name, {}))

    def set(self, name, value):
        if not isinstance(name, str) or not name or not isinstance(value, dict):
            raise ValueError("checkpoint source and value must be valid")
        inode, offset = value.get("inode"), value.get("offset")
        if type(inode) is not int or inode < 0 or type(offset) is not int or offset < 0:
            raise ValueError("checkpoint inode and offset must be non-negative integers")
        with self.lock:
            self.data[name] = {"inode": inode, "offset": offset}
            self.dirty = True

    def save(self):
        with self.lock:
            if not self.dirty:
                return
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            temporary = self.path + ".tmp"
            try:
                with open(temporary, "w", encoding="utf-8") as stream:
                    json.dump(self.data, stream, indent=2, sort_keys=True)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, self.path)
                self.dirty = False
            finally:
                try:
                    os.unlink(temporary)
                except FileNotFoundError:
                    pass
