"""Scoped local endpoint actions. No remote endpoint access is implied."""

import hashlib
import json
import os
import platform
import signal
import stat
import time
from pathlib import Path

from app.actions.process_runner import run_bounded
from app.errors import AdapterError, ConflictError
from app.utils import atomic_write, canonical, read_json

SUPPORTED = {"END-01", "END-02", "END-04", "END-05", "END-06"}


def process_info(pid):
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
        fields = raw.rsplit(")", 1)[1].split()
        executable = None if fields[0] == "Z" else str(Path(f"/proc/{pid}/exe").resolve(strict=True))
        return {"pid": pid, "process_start": fields[19], "executable": executable, "state": fields[0]}
    except (OSError, IndexError) as exc:
        raise AdapterError("Cannot inspect the Linux process") from exc


def file_hash(path):
    hasher = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


class NativeEndpointAdapter:
    name = "native_endpoint"

    def __init__(self, settings, db=None):
        self.settings, self.db = settings, db

    def _service(self, verb, target):
        if target not in self.settings.policy["allowed_services"]:
            raise AdapterError("Service not in the configured allowlist")
        argv = [self.settings["systemctl_binary"], verb]
        if verb == "show":
            argv += ["--property=ActiveState", "--value"]
        argv += ["--", target]
        return run_bounded(argv, "", self.settings["adapter_timeout_seconds"]).strip()

    def _trusted_file(self, path):
        path = Path(path)
        if not path.is_absolute() or ".." in path.parts:
            raise AdapterError("File path must be absolute without traversal")
        resolved = path.resolve(strict=True)
        if resolved != path or any(parent.is_symlink() for parent in [path, *path.parents]):
            raise AdapterError("Symlinks are not allowed for native quarantine")
        roots = [Path(p).resolve(strict=True) for p in self.settings.policy["allowed_quarantine_roots"]]
        if not any(root != Path("/") and resolved.is_relative_to(root) for root in roots):
            raise AdapterError("File is outside configured quarantine roots")
        # Only admin-controlled directories: this adapter does not attempt to race hostile directories.
        for parent in path.parents:
            st = parent.stat()
            if st.st_uid not in {0, os.geteuid()} or st.st_mode & 0o022:
                raise AdapterError("Quarantine requires trusted, non-group/world-writable parent directories")
        st = path.stat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > self.settings["quarantine_max_bytes"]:
            raise AdapterError("Only bounded regular files with one hard link can be quarantined")
        return st

    def prepare(self, action):
        code, target = action["code"], action["target"]
        if code != "END-05" and platform.system() != "Linux":
            raise AdapterError("Native endpoint mutation requires Linux; configure a Windows/EDR plugin")
        if code != "END-05":
            row = self.db.one("SELECT payload FROM alerts WHERE id=?", (action["alert_id"],)) if self.db else None
            host = json.loads(row["payload"])["entities"].get("host_id") if row else None
            if host != self.settings["local_host_id"]:
                raise AdapterError("Native endpoint mutation requires alert evidence for the configured local_host_id")
        if code == "END-01":
            if target in {1, os.getpid(), os.getppid()}:
                raise AdapterError("Protected process")
            info = process_info(target)
            if info["process_start"] != action["parameters"]["process_start"]:
                raise ConflictError("PID was reused or process evidence is stale")
            if info["executable"] not in self.settings.policy["allowed_process_executables"]:
                raise AdapterError("Process executable is outside the live allowlist")
            if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
                raise AdapterError("pidfd support is required to prevent PID-reuse races")
            return info
        if code == "END-02":
            st = self._trusted_file(target)
            expected = action["parameters"]["sha256"]
            if file_hash(target) != expected:
                raise ConflictError("File hash does not match alert evidence")
            folder = self.settings.data / "quarantine"
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
            for parent in [folder, *folder.parents]:
                st_folder = parent.stat()
                if parent.is_symlink() or st_folder.st_uid not in {0, os.geteuid()} or st_folder.st_mode & 0o022:
                    raise AdapterError("Quarantine destination must have trusted, private parent directories")
            if folder.stat().st_dev != st.st_dev:
                raise AdapterError("Native quarantine requires the same filesystem; configure a file adapter otherwise")
            destination = folder / (action["id"] + ".bin")
            if destination.exists():
                raise ConflictError("Quarantine destination already exists")
            return {"source": target, "destination": str(destination), "sha256": expected,
                    "inode": st.st_ino, "device": st.st_dev, "mode": stat.S_IMODE(st.st_mode)}
        if code in {"END-04", "END-06"}:
            state = self._service("show", target)
            if state not in {"active", "inactive"}:
                raise AdapterError("Service is missing or in a transitional state")
            return {"service": target, "before": state}
        if code == "END-05":
            if target != self.settings["local_host_id"]:
                raise AdapterError("Native collection only supports the configured local_host_id")
            return {"path": str(self.settings.data / "incidents" / (action["id"] + "-forensics.json"))}
        raise AdapterError("Endpoint isolation requires an installed endpoint/gateway plugin")

    def apply(self, action, receipt):
        code = action["code"]
        if code == "END-01":
            fd = os.pidfd_open(action["target"], 0)
            try:
                if process_info(action["target"])["process_start"] != receipt["process_start"]:
                    raise ConflictError("PID identity changed")
                signal.pidfd_send_signal(fd, signal.SIGTERM)
            finally:
                os.close(fd)
            deadline = time.monotonic() + self.settings["adapter_timeout_seconds"]
            while time.monotonic() < deadline:
                if self.verify(action, receipt)["verified"]:
                    break
                time.sleep(0.1)
            return {"signal": "SIGTERM", "pid": action["target"]}
        if code == "END-02":
            st = self._trusted_file(receipt["source"])
            if (st.st_dev, st.st_ino) != (receipt["device"], receipt["inode"]) or file_hash(receipt["source"]) != receipt["sha256"]:
                raise ConflictError("File changed after approval/preparation")
            # Exclusive destination avoids overwrite; directories are required to be trusted.
            os.link(receipt["source"], receipt["destination"], follow_symlinks=False)
            os.unlink(receipt["source"])
            os.chmod(receipt["destination"], 0o600)
            return {"quarantine_path": receipt["destination"]}
        if code in {"END-04", "END-06"}:
            self._service("stop" if code == "END-04" else "restart", action["target"])
            return {"service": action["target"]}
        report = {"action_id": action["id"], "host_id": action["target"], "platform": platform.platform(),
                  "machine": platform.machine(), "python_version": platform.python_version(),
                  "scope": "Local basic system snapshot; not a full disk/memory forensic image"}
        for name in ("uptime", "loadavg", "meminfo"):
            path = Path("/proc") / name
            if path.is_file():
                report[name] = path.read_text()[:8192]
        atomic_write(receipt["path"], canonical(report) + "\n")
        return {"report_path": receipt["path"]}

    def verify(self, action, receipt, rollback=False):
        code = action["code"]
        if code == "END-01":
            try:
                current = process_info(action["target"])
                ok = current["process_start"] != receipt["process_start"] or current["state"] == "Z"
            except AdapterError:
                ok = not Path(f"/proc/{action['target']}").exists()
        elif code == "END-02":
            present = Path(receipt["source"] if rollback else receipt["destination"])
            absent = Path(receipt["destination"] if rollback else receipt["source"])
            if present.exists() and not present.is_symlink() and not absent.exists():
                # Mode 0600 removes execute bits and allows the authorized owner to hash it.
                ok = file_hash(present) == receipt["sha256"]
            else:
                ok = False
        elif code in {"END-04", "END-06"}:
            expected = ("active" if receipt["before"] == "active" else "inactive") if rollback else ("inactive" if code == "END-04" else "active")
            ok = self._service("show", action["target"]) == expected
        else:
            path = Path(receipt["path"])
            ok = path.is_file() and read_json(path).get("action_id") == action["id"]
        return {"verified": ok}

    def rollback(self, action, receipt):
        if not self.verify(action, receipt)["verified"]:
            raise ConflictError("Endpoint state changed; rollback refused")
        if action["code"] == "END-02":
            destination, source = Path(receipt["destination"]), Path(receipt["source"])
            if source.exists() or source.is_symlink():
                raise ConflictError("Original path is occupied")
            # Revalidate parent trust before restoring an executable into that directory.
            for parent in source.parents:
                st = parent.stat()
                if parent.is_symlink() or st.st_uid not in {0, os.geteuid()} or st.st_mode & 0o022:
                    raise AdapterError("Restore parent directory is not trusted")
            os.link(destination, source, follow_symlinks=False)
            destination.unlink()
            os.chmod(source, receipt["mode"])
        elif action["code"] == "END-04":
            if receipt["before"] == "active":
                self._service("start", action["target"])
        else:
            raise AdapterError("Native operation is irreversible")
        return {"restored": True}
