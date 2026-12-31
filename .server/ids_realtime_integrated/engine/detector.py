"""Stateful streaming detector. One event at a time, safe for a real-time pipeline."""
from __future__ import annotations
import json
from collections import defaultdict, deque
from typing import Any, Dict
from .rules import get_field, match_conditions, rule_matches

UNKNOWN = "unknown"

class Detector:
    PRUNE_EVERY = 2000
    def __init__(self, rules, alert_manager):
        self.rules = rules
        self.alerts = alert_manager
        self.windows = defaultdict(deque)
        self.seq = {}
        self.events_seen = 0
        self.skipped = defaultdict(lambda: defaultdict(int))
        self._win = {r["id"]: float(r["window"]) for r in rules if "window" in r}

    @staticmethod
    def _hashable(v):
        if isinstance(v, (dict, list, set)):
            return json.dumps(v, sort_keys=True, default=str)
        return v

    def _group(self, event, rule, fill_missing):
        out, missing = {"simulation": bool(event.get("simulation"))}, []
        for field in rule.get("group_by") or []:
            v = get_field(event, field)
            if v is None:
                missing.append(field); out[field] = UNKNOWN
            else:
                out[field] = self._hashable(v)
        if missing and not fill_missing:
            return None, missing
        return out, missing

    def _note_skip(self, rule, missing):
        for field in missing:
            self.skipped[rule["id"]][field] += 1

    def skipped_report(self):
        if not self.skipped:
            return ""
        return "\n".join(
            ["[WARN] Some matching events lacked required group fields:"]
            + [f"  {rid}: " + ", ".join(f"{f} x{n}" for f, n in sorted(fields.items()))
               for rid, fields in sorted(self.skipped.items())]
        )

    def process(self, event: Dict[str, Any]):
        self.events_seen += 1
        ts = float(event["_ts"])
        for rule in self.rules:
            typ = rule["type"]
            if typ == "sequence":
                self._sequence(rule, event, ts)
                continue
            if not rule_matches(event, rule):
                continue
            group, missing = self._group(event, rule, fill_missing=(typ == "match"))
            if group is None:
                self._note_skip(rule, missing)
                continue
            if typ == "match":
                self.alerts.raise_alert(rule, group, ts, [event])
            else:
                self._windowed(rule, event, ts, group)
        if self.events_seen % self.PRUNE_EVERY == 0:
            self._prune(ts)

    def _windowed(self, rule, event, ts, group):
        key = (rule["id"], tuple(sorted(group.items())))
        dq = self.windows[key]
        value = get_field(event, rule["field"]) if rule["type"] == "distinct_count" else None
        dq.append((ts, self._hashable(value), event))
        while dq and ts - dq[0][0] > rule["window"]:
            dq.popleft()
        if rule["type"] == "threshold":
            hit = len(dq) >= rule["threshold"]
        else:
            hit = len({v for _, v, _ in dq if v is not None}) >= rule["threshold"]
        if hit:
            fired = self.alerts.raise_alert(rule, group, ts, [e for _, _, e in dq])
            if fired is not None:
                dq.clear()

    def _sequence(self, rule, event, ts):
        allowed = rule.get("log_type")
        if allowed and event.get("log_type") not in (allowed if isinstance(allowed, list) else [allowed]):
            return
        group, missing = self._group(event, rule, fill_missing=False)
        if group is None:
            if any(match_conditions(event, s.get("conditions")) for s in rule["steps"]):
                self._note_skip(rule, missing)
            return
        key = (rule["id"], tuple(sorted(group.items())))
        state = self.seq.setdefault(key, {"idx": 0, "count": 0, "start": None, "ev": []})
        if state["start"] is not None and ts - state["start"] > rule["window"]:
            state.update(idx=0, count=0, start=None, ev=[])
        step = rule["steps"][state["idx"]]
        if not match_conditions(event, step.get("conditions")):
            return
        if state["start"] is None:
            state["start"] = ts
        state["count"] += 1
        state["ev"].append(event)
        if state["count"] >= step.get("count", 1):
            state["idx"] += 1
            state["count"] = 0
            if state["idx"] == len(rule["steps"]):
                self.alerts.raise_alert(rule, group, ts, state["ev"])
                state.update(idx=0, count=0, start=None, ev=[])

    def _prune(self, ts):
        for key in [k for k,dq in self.windows.items() if not dq or ts-dq[-1][0] > self._win.get(k[0],0)]:
            del self.windows[key]
        for key in [k for k,st in self.seq.items() if st["start"] is None or ts-st["start"] > self._win.get(k[0],0)]:
            del self.seq[key]
        self.alerts.prune(ts)
