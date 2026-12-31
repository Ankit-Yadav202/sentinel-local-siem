#!/usr/bin/env python3
"""Single-process real-time IDS: live collection -> normalization -> detection -> alerting."""
from __future__ import annotations

import argparse
import json
import os
import queue
import signal
import sys
import threading
import time
from datetime import datetime, timezone

from collector.config import ConfigError, load_config, source_available
from collector.pipeline import CollectorPipeline
from engine.alerts import AlertManager, ConsoleHandler, RotatingJsonlHandler
from engine.detector import Detector
from engine.rules import RuleError, load_rules, SEVERITIES

BASE = os.path.dirname(os.path.abspath(__file__))


class Runtime:
    def __init__(self, cfg):
        self.cfg = cfg
        self.stop = threading.Event()
        self.events = queue.Queue(maxsize=int(cfg["collector"].get("queue_size", 10000)))
        self.last_error = None

        handlers = []
        if cfg["alerts"].get("console", True):
            handlers.append(ConsoleHandler(bool(cfg["alerts"].get("color", True))))
        apath = cfg["output"]["alerts_path"]
        if not os.path.isabs(apath):
            apath = os.path.join(BASE, apath)
        handlers.append(RotatingJsonlHandler(
            apath,
            append=True,
            max_bytes=cfg["output"].get("max_bytes", 50_000_000),
            backups=cfg["output"].get("backups", 5),
        ))
        self.alerts = AlertManager(cfg["alerts"], handlers)
        self.detector = Detector(load_rules(os.path.join(BASE, "rules"), cfg.get("lists")), self.alerts)

        self.collector = CollectorPipeline(cfg, self.enqueue)
        self.consumer_thread = threading.Thread(target=self.consume, name="ids-detector", daemon=True)
        self.status_thread = threading.Thread(target=self.heartbeat, name="ids-status", daemon=True)

    def enqueue(self, event, source):
        # Queue applies backpressure instead of silently dropping security telemetry.
        while not self.stop.is_set():
            try:
                self.events.put((event, source), timeout=1.0)
                return
            except queue.Full:
                continue

    def consume(self):
        while not self.stop.is_set() or not self.events.empty():
            try:
                event, source = self.events.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self.detector.process(event)
            except Exception as exc:
                self.last_error = f"detector error from {source}: {exc}"
            finally:
                self.events.task_done()

    def heartbeat(self):
        interval = max(5, int(self.cfg["collector"].get("heartbeat_seconds", 10)))
        health_path = os.path.join(BASE, "runtime", "health.json")
        os.makedirs(os.path.dirname(health_path), exist_ok=True)
        while not self.stop.wait(interval):
            self.write_health(health_path)
            srcs = self.collector.status()
            total = sum(x["events_emitted"] for x in srcs.values())
            print(
                f"[STATUS] live sources={len(self.collector.sources)} "
                f"events={total} detected={self.detector.events_seen} "
                f"alerts={self.alerts.total} queue={self.events.qsize()}",
                flush=True,
            )

    def write_health(self, path):
        payload = {
            "status": "running" if not self.stop.is_set() else "stopping",
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "detector_events_seen": self.detector.events_seen,
            "alerts": self.alerts.summary(),
            "queue_depth": self.events.qsize(),
            "sources": self.collector.status(),
            "skipped_sources": [{"name": n, "reason": r} for n, r in self.collector.skipped_sources],
            "last_error": self.last_error,
            "pid": os.getpid(),
        }
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
        os.replace(tmp, path)

    def start(self):
        pid_path = os.path.join(BASE, "runtime", "ids.pid")
        os.makedirs(os.path.dirname(pid_path), exist_ok=True)
        if os.path.exists(pid_path):
            try:
                old_pid = int(open(pid_path).read().strip())
                os.kill(old_pid, 0)
                raise RuntimeError(f"IDS is already running with PID {old_pid}")
            except ProcessLookupError:
                pass
            except (ValueError, PermissionError):
                pass
        with open(pid_path, "w", encoding="utf-8") as fh:
            fh.write(str(os.getpid()))
        try:
            return self._start_inner(pid_path)
        finally:
            try:
                os.remove(pid_path)
            except FileNotFoundError:
                pass

    def _start_inner(self, pid_path):
        if not self.collector.sources:
            raise RuntimeError(
                "No live telemetry sources are available. "
                "Install/enable at least journald, syslog/auth logs, Suricata, UFW, auditd, Apache or Nginx."
            )
        print("=" * 78)
        print("REAL-TIME INTEGRATED IDS")
        print("=" * 78)
        print(f"[OK] Detection rules loaded: {len(self.detector.rules)}")
        print(f"[OK] Live telemetry sources enabled: {len(self.collector.sources)}")
        for src in self.collector.sources:
            label = src.cfg.get("log_type")
            if isinstance(label, list):
                label = ",".join(label)
            print(f"  [RUN] {src.name:22} parser={src.cfg['parser']:18} type={label}")
        for name, reason in self.collector.skipped_sources:
            print(f"  [SKIP] {name:20} {reason}")
        print()
        print("[RUNNING] Collection -> normalization -> detection -> alerting")
        print("[RUNNING] No bundled sample data is used.")
        print("[RUNNING] Press Ctrl+C to stop.")
        print()

        self.consumer_thread.start()
        self.status_thread.start()

        try:
            self.collector.run()
        finally:
            self.stop.set()
            self.events.join()
            self.write_health(os.path.join(BASE, "runtime", "health.json"))
            self.alerts.close()
            print("\n[STOPPED]")
            print(json.dumps(self.alerts.summary(), indent=2, sort_keys=True))


def prepare_config(cfg):
    # On non-systemd Linux, enable direct file fallbacks automatically when journalctl is absent.
    journal = next((s for s in cfg["sources"] if s["name"] == "linux_journal"), None)
    journal_ok = bool(journal and source_available(journal))
    if not journal_ok:
        for name in ("linux_auth_file", "linux_syslog_file"):
            for s in cfg["sources"]:
                if s["name"] == name and source_available(s):
                    s["enabled"] = True
    return cfg


def load_runtime_config(path):
    try:
        cfg = prepare_config(load_config(path))
        rules = load_rules(os.path.join(BASE, "rules"), cfg.get("lists"))
        if cfg["alerts"].get("min_severity") not in SEVERITIES:
            raise ConfigError("alerts.min_severity must be one of low, medium, high, critical")
        return cfg, rules
    except (OSError, ConfigError, RuleError) as exc:
        raise SystemExit(f"Configuration/rule error: {exc}")


def main():
    ap = argparse.ArgumentParser(description="Real-time integrated Log Collector + Normalizer + Threat Detection Engine")
    ap.add_argument("--config", default=os.path.join(BASE, "config.yml"))
    ap.add_argument("--check", action="store_true", help="show live telemetry availability and validate rules; do not start")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()

    cfg, rules = load_runtime_config(args.config)
    if args.no_color:
        cfg["alerts"]["color"] = False

    if args.check:
        print(f"Rules: {len(rules)} valid")
        for s in cfg["sources"]:
            avail = source_available(s)
            state = "AVAILABLE" if avail else "missing/unavailable"
            print(f"{s['name']:24} {state:20} {s['type']:7} {s['parser']}")
        return

    runtime = Runtime(cfg)

    def handle_signal(signum, frame):
        print(f"\n[STOP] signal={signum}", flush=True)
        runtime.stop.set()
        runtime.collector.stop()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    runtime.start()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
