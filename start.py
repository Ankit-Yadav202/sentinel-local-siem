#!/usr/bin/env python3
"""Cross-platform launcher for the local JSON SIEM.

The launcher starts each bounded worker as a separate process so collection,
local AI, delivery, and execution have independent failure/restart domains.
No shell command is built from telemetry or model output.
"""
from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parent
SERVER = ROOT / ".server"
RESPONSE = ROOT / "response_module"
PYTHON = sys.executable


def environment() -> dict[str, str]:
    env = os.environ.copy()
    entries = [str(SERVER), str(RESPONSE)]
    old = env.get("PYTHONPATH")
    if old:
        entries.append(old)
    env["PYTHONPATH"] = os.pathsep.join(entries)
    env.setdefault("DJANGO_SETTINGS_MODULE", "siem_server.settings")
    env.setdefault("SIEM_RESPONSE_ROOT", str(RESPONSE))
    env.setdefault("SIEM_DATA_DIR", str(ROOT / "data"))
    return env


def python_module(module: str, *args: str) -> list[str]:
    return [PYTHON, "-m", module, *args]


def django(*args: str) -> list[str]:
    return [PYTHON, str(SERVER / "manage.py"), *args]


def run_foreground(command: list[str]) -> int:
    return subprocess.call(command, cwd=str(ROOT), env=environment())


def response_cli(args: argparse.Namespace) -> int:
    command = args.command
    forwarded = ["--project", str(RESPONSE), "--user", args.user, command]
    if command == "init":
        return run_foreground(python_module("app.main", *forwarded))
    if command == "login":
        return run_foreground(python_module("app.main", *forwarded))
    if command == "backup":
        return run_foreground(python_module("app.main", *forwarded, str(Path(args.output).resolve())))
    if command in {"status", "catalog", "doctor"}:
        return run_foreground(python_module("app.main", *forwarded))
    raise SystemExit(f"Unsupported terminal command: {command}")


def worker_command(name: str, live: bool = False) -> list[str]:
    if name == "web":
        port = os.environ.get("SIEM_PORT", "5000")
        return python_module("waitress", f"--listen=127.0.0.1:{port}", "siem_server.wsgi:application")
    if name == "detector":
        return django("runengine")
    if name in {"deliver", "ai", "execute"}:
        command = django("runresponse", "--lane", name)
        if name == "execute" and live:
            command.append("--live")
        return command
    raise SystemExit(f"Unknown worker: {name}")


@dataclass
class WorkerState:
    name: str
    process: subprocess.Popen[bytes] | None = None
    started_at: float = 0.0
    failures: int = 0
    restart_at: float = 0.0


def restart_delay(failures: int, base: float = 1.0, maximum: float = 60.0) -> float:
    """Return bounded exponential restart backoff for an unstable worker."""
    if failures < 1:
        return 0.0
    return min(maximum, base * (2 ** min(failures - 1, 16)))


def run_workers(args: argparse.Namespace) -> int:
    env = environment()
    runtime = Path(env["SIEM_DATA_DIR"]) / "runtime"
    runtime.mkdir(parents=True, exist_ok=True)
    names = ["web", "detector", "deliver", "ai", "execute"]
    states = [WorkerState(name=name) for name in names]
    creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

    def spawn(name: str) -> subprocess.Popen[bytes]:
        log_path = runtime / f"{name}.log"
        with log_path.open("ab", buffering=0) as log:
            return subprocess.Popen(
                worker_command(name, live=args.live if name == "execute" else False),
                cwd=str(ROOT), env=env, stdout=log, stderr=subprocess.STDOUT,
                start_new_session=(os.name != "nt"), creationflags=creationflags,
            )

    def start(state: WorkerState, now: float) -> None:
        try:
            state.process = spawn(state.name)
            state.started_at = now
            print(f"{state.name:8} pid={state.process.pid} log={(runtime / f'{state.name}.log')}", flush=True)
        except OSError as exc:
            state.failures += 1
            delay = restart_delay(state.failures)
            state.restart_at = now + delay
            print(f"Worker {state.name} could not start ({type(exc).__name__}); retrying in {delay:g}s.",
                  file=sys.stderr, flush=True)

    try:
        now = time.monotonic()
        for state in states:
            start(state, now)
        print("Local SIEM workers are supervised. Press Ctrl+C to stop them.", flush=True)
        while True:
            now = time.monotonic()
            for state in states:
                if state.process is not None:
                    code = state.process.poll()
                    if code is None:
                        continue
                    runtime_seconds = now - state.started_at
                    state.process = None
                    state.failures = 0 if runtime_seconds >= 60 else state.failures + 1
                    delay = restart_delay(state.failures)
                    state.restart_at = now + delay
                    print(f"Worker {state.name} exited ({code}); restarting in {delay:g}s.",
                          file=sys.stderr, flush=True)
                if state.process is None and now >= state.restart_at:
                    start(state, now)
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("Stopping local SIEM workers…", flush=True)
    finally:
        for state in states:
            process = state.process
            if process is not None and process.poll() is None:
                if os.name == "nt":
                    process.send_signal(signal.CTRL_BREAK_EVENT)
                else:
                    process.terminate()
        deadline = time.monotonic() + 10
        for state in states:
            process = state.process
            if process is None:
                continue
            remaining = max(0, deadline - time.monotonic())
            try:
                process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                process.kill()
    return 0

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Start the local JSON-backed Sentinel SIEM")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("init", "login", "status", "catalog", "doctor"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--user", default=os.environ.get("SIEM_USER", "admin"))
    backup = sub.add_parser("backup")
    backup.add_argument("output")
    backup.add_argument("--user", default=os.environ.get("SIEM_USER", "admin"))
    sub.add_parser("run", help="Start web, detection, delivery, AI and execution workers")
    sub.add_parser("web", help="Run only the local WSGI web service")
    sub.add_parser("detector", help="Run only collection and detection")
    for name in ("deliver", "ai", "execute"):
        cmd = sub.add_parser(name, help=f"Run only the {name} worker")
        if name == "execute":
            cmd.add_argument("--live", action="store_true", help="Allow the live executor process to run")
    ingest = sub.add_parser("ingest", help="Ingest a JSON or JSONL file into normalized telemetry")
    ingest.add_argument("path")
    args = parser.parse_args(argv)
    if args.command in {"init", "login", "status", "catalog", "doctor", "backup"}:
        return response_cli(args)
    if args.command == "run":
        args.live = False
        return run_workers(args)
    if args.command in {"web", "detector", "deliver", "ai", "execute"}:
        return run_foreground(worker_command(args.command, getattr(args, "live", False)))
    if args.command == "ingest":
        return run_foreground(django("ingest_file", str(Path(args.path).resolve())))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
