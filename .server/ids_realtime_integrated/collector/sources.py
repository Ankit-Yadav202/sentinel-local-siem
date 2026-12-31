from __future__ import annotations
import os, shlex, socket, ssl, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from dataclasses import dataclass
from parsers.builtin import PARSERS

@dataclass
class SourceStats:
    lines_seen:int=0
    events_emitted:int=0
    bad_lines:int=0
    errors:int=0
    restarts:int=0
    last_event_time:float=0.0
    bytes_received:int=0
    clients:int=0
    last_source_ip:str=""
    state:str="starting"
    detail:str=""

class LineSource:
    def __init__(self,cfg,emit,stop,checkpoints):
        self.cfg=cfg;self.emit=emit;self.stop=stop;self.checkpoints=checkpoints;self.stats=SourceStats()
    @property
    def name(self):return self.cfg["name"]
    def run(self):
        self.stats.state="running"
        try:
            if self.cfg["type"]=="file":self._file()
            elif self.cfg["type"]=="command":self._command()
            elif self.cfg["type"]=="network":self._network()
            else:self._stream(sys.stdin)
        except Exception as exc:
            self.stats.errors+=1;self.stats.state="failed";self.stats.detail=str(exc)[:500]
            raise
        finally:
            if self.stats.state!="failed":self.stats.state="stopped"

    def _parse(self,line, source_override=None):
        self.stats.lines_seen+=1
        fn=PARSERS[self.cfg["parser"]]
        try:
            if self.cfg["parser"] in {"journald_json","suricata_eve","auditd","dnsmasq","windows_event_json"}:
                events=fn(line,source=source_override or self.name,parser=self.cfg["parser"],defaults=self.cfg)
            else:
                lt=self.cfg["log_type"];events=[]
                if isinstance(lt,list):
                    for one in lt:events += fn(line,log_type=one,source=source_override or self.name,parser=self.cfg["parser"],defaults=self.cfg) or []
                else:events=fn(line,log_type=lt,source=source_override or self.name,parser=self.cfg["parser"],defaults=self.cfg) or []
        except Exception:
            self.stats.errors+=1;return
        if not events:
            self.stats.bad_lines+=1;return
        for e in events:
            self.emit(e,source_override or self.name);self.stats.events_emitted+=1;self.stats.last_event_time=e.get("_ts",0.0)

    def _stream(self,fh):
        while not self.stop.is_set():
            line=fh.readline()
            if line:self._parse(line)
            else:
                if self.stop.wait(0.1):break

    def _command(self):
        delay=float(self.cfg.get("restart_seconds",2));proc=None;reader=None
        argv=shlex.split(self.cfg["command"], posix=(os.name != "nt"))
        if not argv: raise ValueError(f"empty command source: {self.name}")
        while not self.stop.is_set():
            try:
                self.stats.state="running"
                proc=subprocess.Popen(argv,shell=False,cwd=self.cfg.get("cwd"),stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,bufsize=1)
                def reader_fn():
                    if proc and proc.stdout:
                        for line in proc.stdout:
                            if self.stop.is_set(): break
                            self._parse(line)
                reader=threading.Thread(target=reader_fn,name=f"src-{self.name}-reader",daemon=True);reader.start()
                while not self.stop.wait(0.2):
                    if proc.poll() is not None: break
                if self.stop.is_set(): break
                self.stats.restarts+=1
            except Exception as exc:
                self.stats.errors+=1;self.stats.detail=str(exc)[:500]
            finally:
                try:
                    if proc and proc.poll() is None:proc.terminate()
                except Exception:pass
                if reader: reader.join(timeout=1.0)
            self.stop.wait(delay)

    def _file(self):
        path=os.path.expanduser(os.path.expandvars(self.cfg["path"]));poll=float(self.cfg.get("poll_seconds",0.25))
        start_at=self.cfg.get("start_at","end");resume=bool(self.cfg.get("resume",True));fh=None;inode=None;buf=""
        try:
            while not self.stop.is_set():
                try:st=os.stat(path)
                except FileNotFoundError:
                    if not self.cfg.get("optional",True):self.stats.errors+=1
                    self.stats.state="waiting";self.stop.wait(poll);continue
                if fh is None or inode!=st.st_ino or st.st_size < fh.tell():
                    if fh:fh.close()
                    try:fh=open(path,"r",encoding=self.cfg.get("encoding","utf-8"),errors="replace")
                    except OSError as exc:self.stats.errors+=1;self.stats.detail=str(exc)[:500];self.stop.wait(poll);continue
                    inode=st.st_ino;buf="";cp=self.checkpoints.get(self.name) if resume else {}
                    if cp.get("inode")==inode and 0<=cp.get("offset",0)<=st.st_size:fh.seek(cp["offset"])
                    elif start_at=="end":fh.seek(0,os.SEEK_END)
                    self.stats.state="running"
                line=fh.readline()
                if line:
                    buf+=line
                    if not line.endswith("\n") and not self.cfg.get("accept_partial",False):continue
                    complete,buf=buf,"";self._parse(complete)
                    self.checkpoints.set(self.name,{"inode":inode,"offset":fh.tell()})
                else:self.stop.wait(poll)
        finally:
            if fh:fh.close()

    def _network(self):
        protocol=str(self.cfg.get("protocol","udp")).lower()
        host=str(self.cfg.get("host","0.0.0.0"));port=int(self.cfg.get("port",5514))
        if not (1<=port<=65535):raise ValueError(f"{self.name}: invalid port {port}")
        if protocol=="udp":self._network_udp(host,port)
        elif protocol=="tcp":self._network_tcp(host,port)
        else:raise ValueError(f"{self.name}: unsupported network protocol {protocol}")

    def _network_udp(self,host,port):
        sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        sock.bind((host,port));sock.settimeout(1.0);self.stats.state="running";self.stats.detail=f"UDP {host}:{port}"
        max_bytes=int(self.cfg.get("max_message_bytes",65535))
        try:
            while not self.stop.is_set():
                try:data,addr=sock.recvfrom(max_bytes)
                except socket.timeout:continue
                except OSError as exc:
                    if self.stop.is_set():break
                    self.stats.errors+=1;self.stats.detail=str(exc)[:500];continue
                self.stats.bytes_received+=len(data);self.stats.last_source_ip=str(addr[0]);self.stats.clients=1
                for line in self._split_network_payload(data):self._parse(line,source_override=self.name+"@"+str(addr[0]))
        finally:sock.close()

    def _network_tcp(self,host,port):
        max_clients=int(self.cfg.get("max_clients",32))
        if not 1 <= max_clients <= 512:
            raise ValueError(f"{self.name}: max_clients must be between 1 and 512")
        backlog=int(self.cfg.get("backlog",128))
        idle_timeout=float(self.cfg.get("idle_timeout_seconds",300))
        client_timeout=float(self.cfg.get("client_timeout_seconds",1))
        handshake_timeout=float(self.cfg.get("handshake_timeout_seconds",5))
        if not 1 <= backlog <= 4096:
            raise ValueError(f"{self.name}: backlog must be between 1 and 4096")
        if not 1 <= idle_timeout <= 86400 or not 0.1 <= client_timeout <= 30 or not 1 <= handshake_timeout <= 60:
            raise ValueError(f"{self.name}: invalid TCP timeout configuration")

        tls=self.cfg.get("tls",False)
        context=None
        if tls:
            cert=self.cfg.get("certfile");key=self.cfg.get("keyfile")
            if not cert or not key:
                raise ValueError(f"{self.name}: TLS requires certfile and keyfile")
            base=Path(self.cfg.get("_config_dir", self.cfg.get("cwd", ".")))
            cert_path=Path(cert);key_path=Path(key)
            if not cert_path.is_absolute():cert_path=base/cert_path
            if not key_path.is_absolute():key_path=base/key_path
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version=ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(certfile=str(cert_path),keyfile=str(key_path))
            if self.cfg.get("require_client_cert",False):
                cafile=self.cfg.get("client_ca_file")
                if not cafile:
                    raise ValueError(f"{self.name}: client certificate verification requires client_ca_file")
                ca_path=Path(cafile)
                if not ca_path.is_absolute():ca_path=base/ca_path
                context.load_verify_locations(cafile=str(ca_path))
                context.verify_mode=ssl.CERT_REQUIRED
        elif self.cfg.get("require_client_cert",False):
            raise ValueError(f"{self.name}: require_client_cert needs TLS enabled")

        raw=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        try:
            raw.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            raw.bind((host,port))
            raw.listen(backlog)
            raw.settimeout(1.0)
        except Exception:
            raw.close()
            raise

        slots=threading.BoundedSemaphore(max_clients)
        executor=ThreadPoolExecutor(max_workers=max_clients,thread_name_prefix=f"src-{self.name}")
        self.stats.state="running"
        self.stats.detail=f"TCP{'/TLS' if tls else ''} {host}:{port}; max_clients={max_clients}"
        try:
            while not self.stop.is_set():
                try:conn,addr=raw.accept()
                except socket.timeout:continue
                except OSError as exc:
                    if self.stop.is_set():break
                    self.stats.errors+=1;self.stats.detail=str(exc)[:500];continue
                if not slots.acquire(blocking=False):
                    self.stats.errors+=1
                    self.stats.detail=f"TCP client limit reached ({max_clients}); rejected {addr[0]}"
                    conn.close()
                    continue
                try:
                    conn.settimeout(handshake_timeout if context else client_timeout)
                    if context:
                        conn=context.wrap_socket(conn,server_side=True)
                    conn.settimeout(client_timeout)
                    future=executor.submit(self._tcp_client,conn,addr,idle_timeout,max_bytes=int(self.cfg.get("max_message_bytes",1024*1024)))
                    future.add_done_callback(lambda _future, permit=slots: permit.release())
                except (ssl.SSLError,OSError,RuntimeError) as exc:
                    try:conn.close()
                    except OSError:pass
                    slots.release()
                    self.stats.errors+=1
                    self.stats.detail=f"TCP client setup failed: {str(exc)[:400]}"
                    continue
                self.stats.clients+=1
        finally:
            raw.close()
            executor.shutdown(wait=True,cancel_futures=True)

    def _tcp_client(self,conn,addr,idle_timeout=300,max_bytes=1024*1024):
        buf=b"";source=self.name+"@"+str(addr[0]);last_activity=time.monotonic()
        try:
            while not self.stop.is_set():
                try:chunk=conn.recv(65536)
                except socket.timeout:
                    if time.monotonic()-last_activity>=idle_timeout:break
                    continue
                except (OSError,ssl.SSLError):break
                if not chunk:break
                last_activity=time.monotonic()
                self.stats.bytes_received+=len(chunk);buf+=chunk
                if len(buf)>max_bytes: self.stats.errors+=1;buf=b"";continue
                messages,buf=self._extract_tcp_messages(buf)
                for message in messages:self._parse(message,source_override=source)
        finally:
            try:conn.close()
            except OSError:pass

    @staticmethod
    def _split_network_payload(data):
        text=data.decode("utf-8",errors="replace").strip("\x00\r\n")
        return [x.strip() for x in text.splitlines() if x.strip()] or ([text] if text else [])

    def _extract_tcp_messages(self,buf):
        messages=[]
        while buf:
            # RFC 6587 octet-counted framing: <length> <message>
            i=buf.find(b" ")
            if i>0 and buf[:i].isdigit():
                n=int(buf[:i])
                if n>0 and len(buf)>=i+1+n:
                    messages.append(buf[i+1:i+1+n].decode("utf-8",errors="replace"));buf=buf[i+1+n:];continue
                break
            idx=buf.find(b"\n")
            if idx<0:break
            messages.append(buf[:idx].rstrip(b"\r").decode("utf-8",errors="replace"));buf=buf[idx+1:]
        return messages,buf
