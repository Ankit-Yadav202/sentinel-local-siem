from __future__ import annotations
import json, os, threading, time
from concurrent.futures import ThreadPoolExecutor
from .checkpoints import CheckpointStore
from .sources import LineSource

class RotatingJsonlSink:
    def __init__(self,path,max_bytes=50_000_000,backups=5):
        self.path=path; self.max_bytes=int(max_bytes); self.backups=max(1,int(backups)); self.lock=threading.Lock()
        os.makedirs(os.path.dirname(path) or ".",exist_ok=True); self.fh=open(path,"a",encoding="utf-8")
    def _rotate(self,n):
        if self.fh.tell()+n<=self.max_bytes:return
        self.fh.close()
        for i in range(self.backups-1,0,-1):
            a=f"{self.path}.{i}";b=f"{self.path}.{i+1}"
            if os.path.exists(a):os.replace(a,b)
        if os.path.exists(self.path):os.replace(self.path,self.path+".1")
        self.fh=open(self.path,"a",encoding="utf-8")
    def write(self,event):
        line=json.dumps({k:v for k,v in event.items() if not k.startswith("_")},ensure_ascii=False,separators=(",",":"))+"\n"
        with self.lock:
            self._rotate(len(line.encode("utf-8")));self.fh.write(line);self.fh.flush()
    def close(self):
        with self.lock:
            self.fh.flush();self.fh.close()

class CollectorPipeline:
    def __init__(self,cfg,on_event):
        base=cfg["_config_dir"];o=cfg["output"]
        np,cp=o["normalized_path"],o["checkpoint_path"]
        if not os.path.isabs(np):np=os.path.join(base,np)
        if not os.path.isabs(cp):cp=os.path.join(base,cp)
        self.checkpoints=CheckpointStore(cp)
        self.sink=RotatingJsonlSink(np,o.get("max_bytes",50_000_000),o.get("backups",5))
        self.stop_event=threading.Event()
        self.on_event=on_event;self.sources=[];self.skipped_sources=[];self.cfg=cfg;self.source_failures={}
        self._build()
    def _build(self):
        from .config import source_available
        current_platform="windows" if os.name=="nt" else "linux"
        for s in self.cfg["sources"]:
            if s.get("platform") and s["platform"]!=current_platform:
                # Network inputs are intentionally platform-neutral: a Windows SIEM
                # host can receive Linux/firewall/IDS syslog from remote systems.
                if s.get("type")!="network":
                    self.skipped_sources.append((s["name"],f"platform mismatch: requires {s['platform']}"))
                    continue
            enabled=s.get("enabled",True)
            available=source_available(s)
            if enabled=="auto":enabled=available
            if not enabled:
                if s.get("enabled")=="auto" and not available:self.skipped_sources.append((s["name"],"not present / unavailable"))
                continue
            if not available:
                self.skipped_sources.append((s["name"],"not present / unavailable"))
                continue
            s.setdefault("cwd",self.cfg["_config_dir"])
            self.sources.append(LineSource(s,self._emit,self.stop_event,self.checkpoints))
    def _emit(self,event,source):
        self.sink.write(event);self.on_event(event,source)
    def run(self):
        configured = max(1, int(self.cfg["collector"].get("workers", len(self.sources) or 1)))
        workers = max(1, min(configured, max(1, len(self.sources))))
        failure_counts = {index: 0 for index in range(len(self.sources))}
        retry_at = {}
        futures = {}
        try:
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="ids-source") as pool:
                for index, source in enumerate(self.sources):
                    futures[index] = pool.submit(source.run)
                try:
                    while not self.stop_event.wait(1.0):
                        self.checkpoints.save()
                        now = time.monotonic()
                        for index, future in list(futures.items()):
                            if not future.done():
                                continue
                            source = self.sources[index]
                            try:
                                future.result()
                                failure = "source returned unexpectedly"
                            except Exception as exc:
                                failure = f"{type(exc).__name__}: {exc}"
                            del futures[index]
                            if self.stop_event.is_set():
                                break
                            failure_counts[index] += 1
                            delay = min(60.0, 2.0 ** min(failure_counts[index] - 1, 6))
                            source.stats.restarts += 1
                            source.stats.state = "backoff"
                            source.stats.detail = f"{failure}; retrying in {delay:g}s"
                            self.source_failures[source.name] = failure
                            retry_at[index] = now + delay
                        if self.stop_event.is_set():
                            break
                        for index, due in list(retry_at.items()):
                            if now >= due and index not in futures:
                                source = self.sources[index]
                                source.stats.state = "starting"
                                self.source_failures.pop(source.name, None)
                                futures[index] = pool.submit(source.run)
                                del retry_at[index]
                    self.checkpoints.save()
                finally:
                    # Release blocked source threads before executor shutdown waits for them.
                    self.stop_event.set()
        finally:
            self.sink.close()
    def stop(self):self.stop_event.set()
    def status(self):
        active={}
        for s in self.sources:
            active[s.name]={"lines_seen":s.stats.lines_seen,"events_emitted":s.stats.events_emitted,"bad_lines":s.stats.bad_lines,
                "errors":s.stats.errors,"restarts":s.stats.restarts,"last_event_time":s.stats.last_event_time,
                "bytes_received":s.stats.bytes_received,"clients":s.stats.clients,"last_source_ip":s.stats.last_source_ip,
                "state":s.stats.state,"detail":s.stats.detail,"fatal_error":self.source_failures.get(s.name)}
        return active
