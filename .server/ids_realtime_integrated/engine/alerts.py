"""Alert manager with console output and rotating durable JSONL storage."""
from __future__ import annotations
import json, os, uuid
from datetime import datetime, timezone
from .rules import SEVERITIES

COLORS={"low":"\033[36m","medium":"\033[33m","high":"\033[91m","critical":"\033[95;1m"}
RESET="\033[0m"; BOLD="\033[1m"; DIM="\033[2m"

def build_alert(rule, group, ts, evidence, evidence_limit=5):
    clean=[{k:v for k,v in e.items() if not k.startswith("_")} for e in evidence[-evidence_limit:]]
    return {
        "alert_id": uuid.uuid5(uuid.NAMESPACE_URL, json.dumps([rule["id"], group, ts, clean], sort_keys=True, default=str)).hex,
        "rule_id": rule["id"],
        "rule_name": rule["name"],
        "severity": rule["severity"],
        "status": "new",
        "description": rule.get("description","").strip(),
        "mitre": rule.get("mitre",[]),
        "recommendation": rule.get("recommendation","").strip(),
        "group": group,
        "event_time": datetime.fromtimestamp(ts,timezone.utc).isoformat(),
        "evidence_count": len(evidence),
        "evidence": clean,
    }

class ConsoleHandler:
    def __init__(self,color=True): self.color=color
    def handle(self,a):
        c=COLORS.get(a["severity"],"") if self.color else ""; r=RESET if self.color else ""; b=BOLD if self.color else ""; d=DIM if self.color else ""
        grp=", ".join(f"{k}={v}" for k,v in a["group"].items()) or "global"
        print(f"{c}[ALERT {a['severity'].upper():8}]{r} {b}{a['rule_id']}{r} {a['rule_name']}",flush=True)
        print(f"  time={a['event_time']} id={a['alert_id']} group={grp}",flush=True)
        if a["description"]: print(f"  {d}{a['description']}{r}",flush=True)
        if a["mitre"]: print(f"  MITRE={','.join(a['mitre'])} evidence={a['evidence_count']}",flush=True)
        if a["recommendation"]: print(f"  -> {a['recommendation']}",flush=True)

class RotatingJsonlHandler:
    def __init__(self,path,append=True,max_bytes=50_000_000,backups=5):
        self.path=path; self.max_bytes=int(max_bytes); self.backups=max(1,int(backups))
        os.makedirs(os.path.dirname(path) or ".",exist_ok=True)
        self.fh=open(path,"a" if append else "w",encoding="utf-8")
    def _rotate(self,n):
        if self.fh.tell()+n<=self.max_bytes: return
        self.fh.close()
        for i in range(self.backups-1,0,-1):
            s=f"{self.path}.{i}"; d=f"{self.path}.{i+1}"
            if os.path.exists(s): os.replace(s,d)
        if os.path.exists(self.path): os.replace(self.path,self.path+".1")
        self.fh=open(self.path,"a",encoding="utf-8")
    def handle(self,a):
        line=json.dumps(a,ensure_ascii=False,separators=(",",":"))+"\n"
        self._rotate(len(line.encode("utf-8"))); self.fh.write(line); self.fh.flush()
    def close(self):
        self.fh.flush(); self.fh.close()

class AlertManager:
    def __init__(self,cfg,handlers):
        ms=cfg.get("min_severity","low")
        if ms not in SEVERITIES: raise ValueError(f"alerts.min_severity must be one of {SEVERITIES}")
        self.min_idx=SEVERITIES.index(ms); self.dedupe=float(cfg.get("dedupe_seconds",120)); self.limit=int(cfg.get("evidence_limit",5))
        self.handlers=handlers; self.last={}; self.count={s:0 for s in SEVERITIES}; self.by_rule={}; self.suppressed=0
    def raise_alert(self,rule,group,ts,evidence):
        if SEVERITIES.index(rule["severity"])<self.min_idx: return None
        key=(rule["id"],json.dumps({k:v for k,v in group.items() if k not in {"features","anomaly_score","statistical_z"}},sort_keys=True,default=str))
        prev=self.last.get(key)
        if prev is not None and ts-prev<self.dedupe:
            self.suppressed+=1; return None
        self.last[key]=ts
        a=build_alert(rule,group,ts,evidence,self.limit)
        if rule.get("type")=="sequence": a["group"]["sequence"]=True
        self.count[rule["severity"]]+=1; self.by_rule[rule["id"]]=self.by_rule.get(rule["id"],0)+1
        for h in self.handlers: h.handle(a)
        return a
    def prune(self,ts):
        for k,v in list(self.last.items()):
            if ts-v>=self.dedupe: del self.last[k]
    @property
    def total(self): return sum(self.count.values())
    def summary(self):
        return {"total_alerts":self.total,"suppressed_duplicates":self.suppressed,"by_severity":dict(self.count),"by_rule":dict(self.by_rule)}
    def close(self):
        for h in self.handlers:
            c=getattr(h,"close",None)
            if c: c()
