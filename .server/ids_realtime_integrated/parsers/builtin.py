"""Parsers for live Linux, network, web, audit and optional Windows telemetry."""
from __future__ import annotations
import json,re,shlex
from typing import Any
from collector.normalize import normalize_event

PREFIX=re.compile(r'^(?:<\d{1,3}>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+(?P<proc>[^:]+):\s*(?P<msg>.*)$')
RFC5424=re.compile(r'^<(?P<pri>\d{1,3})>(?P<ver>\d+)\s+(?P<ts>[^ ]+)\s+(?P<host>[^ ]+)\s+(?P<app>[^ ]+)\s+(?P<proc>[^ ]+)\s+(?P<msgid>[^ ]+)\s+(?P<sd>-|\[.*?\])(?:\s+(?P<msg>.*))?$',re.S)
ACCESS=re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<url>[^ ]+) [^"]*" (?P<status>\d{3}) (?P<size>\S+)(?: "[^"]*" "(?P<ua>[^"]*)")?$')
UFW=re.compile(r'^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+kernel:\s+\[UFW (?P<decision>BLOCK|ALLOW)\].*?SRC=(?P<src_ip>\S+).*?DST=(?P<dst_ip>\S+).*?(?:SPT=(?P<src_port>\d+))?.*?(?:DPT=(?P<dst_port>\d+))?.*?(?:PROTO=(?P<protocol>\S+))?',re.I)
KV=re.compile(r'(?P<key>[A-Za-z0-9_.@-]+)=(?P<value>"(?:\\.|[^"\\])*"|\S+)')
AUDIT_HEAD=re.compile(r'type=(?P<type>\w+).*?msg=audit\((?P<ts>\d+(?:\.\d+)?):(?P<serial>\d+)\):')

def one(raw,log_type,source,parser,defaults=None):
 e=normalize_event(raw,log_type=log_type,source=source,parser=parser,defaults=defaults);return [e] if e else []

def parse_json(line,*,log_type,source,parser,defaults=None):
 try:o=json.loads(line)
 except json.JSONDecodeError:return []
 os=o if isinstance(o,list) else [o];out=[]
 for r in os:out+=one(r,log_type,source,parser,defaults)
 return out

def parse_apache(line,*,log_type,source,parser,defaults=None):
 m=ACCESS.match(line.strip())
 if not m:return []
 g=m.groupdict()
 return one({"timestamp":g["ts"],"src_ip":g["ip"],"url":g["url"],"status_code":g["status"],
             "bytes_out":None if g["size"]=="-" else g["size"],"user_agent":g.get("ua") or "",
             "http_method":g["method"],"message":line.strip()},log_type,source,parser,defaults)

def parse_syslog(line,*,log_type,source,parser,defaults=None):
 s=line.strip()
 r=RFC5424.match(s)
 if r:
  g=r.groupdict()
  raw={"timestamp":g["ts"],"host":g["host"],"app":g["app"],"process_id":None if g["proc"]=="-" else g["proc"],"message_id":None if g["msgid"]=="-" else g["msgid"],"message":g.get("msg") or ""}
  return one(raw,log_type,source,parser,defaults)
 m=PREFIX.match(s)
 if not m:return []
 g=m.groupdict()
 return one({"timestamp":g["ts"],"host":g["host"],"app":g["proc"].split("[")[0],"message":g["msg"]},log_type,source,parser,defaults)

def _auth_raw(prefix_match):
 g=prefix_match.groupdict();msg=g["msg"]
 raw={"timestamp":g["ts"],"host":g["host"],"app":g["proc"].split("[")[0],"message":msg}
 fail=re.search(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)",msg)
 ok=re.search(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)",msg)
 if fail:raw.update(user=fail.group("user"),src_ip=fail.group("ip"),status="failure",event="login_failure")
 elif ok:raw.update(user=ok.group("user"),src_ip=ok.group("ip"),status="success",event="login_success")
 elif re.search(r"authentication failure|pam_unix|sudo:|su:",msg,re.I):raw.update(status="failure",event="authentication")
 return raw

def parse_auth(line,*,log_type,source,parser,defaults=None):
 m=PREFIX.match(line.strip())
 return one(_auth_raw(m),log_type,source,parser,defaults) if m else []

def parse_journald(line,*,source,parser,defaults=None):
 try:raw=json.loads(line)
 except json.JSONDecodeError:return []
 if not isinstance(raw,dict):return []
 if raw.get("__REALTIME_TIMESTAMP") is not None:
  try:raw["timestamp"]=float(raw["__REALTIME_TIMESTAMP"])/1_000_000
  except (TypeError,ValueError):pass
 raw.setdefault("host",raw.get("_HOSTNAME"))
 raw.setdefault("app",raw.get("_SYSTEMD_UNIT") or raw.get("SYSLOG_IDENTIFIER") or raw.get("_COMM"))
 raw.setdefault("message",raw.get("MESSAGE"))
 msg=str(raw.get("message") or "");app=str(raw.get("app") or "")
 auth=bool(re.search(r"(Failed password|Accepted (?:password|publickey)|authentication failure|pam_unix|sudo:|su:)",msg,re.I)
           or app in {"sshd","sudo","su","login","systemd-logind","polkit"})
 if auth:
  fail=re.search(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)",msg)
  ok=re.search(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)",msg)
  if fail:raw.update(user=fail.group("user"),src_ip=fail.group("ip"),status="failure",event="login_failure")
  elif ok:raw.update(user=ok.group("user"),src_ip=ok.group("ip"),status="success",event="login_success")
  elif re.search(r"authentication failure|pam_unix",msg,re.I):raw.update(status="failure",event="authentication")
  else:raw.setdefault("event","authentication")
  return one(raw,"authentication",source,parser,defaults)
 return one(raw,"linux",source,parser,defaults)

def parse_ufw(line,*,log_type,source,parser,defaults=None):
 m=UFW.search(line.strip())
 if not m:return []
 g=m.groupdict(); text=line.strip()
 pick=lambda key: (re.search(rf"\b{key}=([^ ]+)", text, re.I).group(1)
                   if re.search(rf"\b{key}=([^ ]+)", text, re.I) else None)
 return one({"timestamp":g["ts"],"host":g["host"],"src_ip":g["src_ip"],"dst_ip":g["dst_ip"],
             "src_port":pick("SPT"),"dst_port":pick("DPT"),"protocol":pick("PROTO"),
             "action":"deny" if g["decision"].upper()=="BLOCK" else "allow","message":text},
            "firewall",source,parser,defaults)

def parse_dnsmasq(line,*,source,parser,defaults=None):
 s=line.strip()
 m=re.search(r'(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d).*?query\[(?P<rtype>[A-Z0-9]+)\]\s+(?P<query>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)',s,re.I)
 if m:
  return one({"timestamp":m.group("ts"),"record_type":m.group("rtype"),"query":m.group("query"),"src_ip":m.group("ip"),"action":"query","message":s},"dns",source,parser,defaults)
 m=re.search(r'(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d).*?(?P<action>DHCPOFFER|DHCPREQUEST|DHCPACK|DHCPNAK|DHCPDECLINE)\S*\s+(?:\([^)]+\)\s+)?(?P<ip>[0-9a-fA-F:.]+)?\s*(?P<mac>[0-9a-fA-F:]{17})?',s,re.I)
 if m:
  mp={"DHCPOFFER":"offer","DHCPREQUEST":"request","DHCPACK":"ack","DHCPNAK":"nak","DHCPDECLINE":"decline"}
  raw={"timestamp":m.group("ts"),"action":mp[m.group("action").upper()],"message":s,"server_ip":defaults.get("server_ip")}
  if m.group("ip"):raw["dst_ip"]=m.group("ip")
  if m.group("mac"):raw["mac"]=m.group("mac")
  return one(raw,"dhcp",source,parser,defaults)
 return []

def parse_suricata(line,*,source,parser,defaults=None):
 try:r=json.loads(line)
 except json.JSONDecodeError:return []
 if not isinstance(r,dict):return []
 c={"timestamp":r.get("timestamp"),"src_ip":r.get("src_ip"),"dst_ip":r.get("dest_ip"),
    "src_port":r.get("src_port"),"dst_port":r.get("dest_port"),"protocol":r.get("proto")}
 et=str(r.get("event_type","")).lower()
 if et=="alert" and isinstance(r.get("alert"),dict):
  a=r["alert"]
  return one({**c,"signature":a.get("signature"),"priority":a.get("severity"),"action":a.get("action") or "alert",
              "message":a.get("signature"),"event_id":a.get("signature_id")},"ids_ips",source,parser,defaults)
 if et=="dns" and isinstance(r.get("dns"),dict):
  d=r["dns"];return one({**c,"query":d.get("rrname"),"record_type":d.get("rrtype"),"action":"query"},"dns",source,parser,defaults)
 if et=="flow" and isinstance(r.get("flow"),dict):
  f=r["flow"];return one({**c,"bytes_out":f.get("bytes_toserver"),"direction":"outbound",
                           "action":f.get("state") or "flow","app":r.get("app_proto"),"message":str(r.get("flow_id") or "")},
                          "network_flow",source,parser,defaults)
 return []

def parse_windows(line,*,source,parser,defaults=None):
 try:r=json.loads(line)
 except json.JSONDecodeError:return []
 if not isinstance(r,dict):return []
 data=r.get("EventData") or r.get("Properties") or {};data=data if isinstance(data,dict) else {}
 m={**r,**data}
 try:eid=int(r.get("Id") or r.get("EventID") or 0)
 except (ValueError,TypeError):return []
 event={**m,"timestamp":r.get("TimeCreated") or r.get("timestamp"),"event_id":eid,
   "host":r.get("MachineName") or r.get("Computer"),
   "user":m.get("TargetUserName") or m.get("SubjectUserName") or m.get("AccountName"),
   "src_ip":m.get("IpAddress") or m.get("SourceAddress"),
   "message":r.get("Message") or r.get("message") or "",
   "event":'process_creation' if eid==4688 else r.get("TaskDisplayName") or r.get("ProviderName"),
   "action":m.get("Action"),"process_name":m.get("NewProcessName") or m.get("Image"),
   "command_line":m.get("CommandLine")}
 if eid in (4624,4625):event['status']='success' if eid==4624 else 'failure'
 return one(event,'authentication' if eid in (4624,4625) else 'windows',source,parser,defaults)

def _kv(s):return {m.group("key"):m.group("value").strip('"') for m in KV.finditer(s)}

def parse_auditd(line,*,source,parser,defaults=None):
 s=line.strip();head=AUDIT_HEAD.search(s)
 if not head:return []
 record=head.group("type").upper();ts=float(head.group("ts"));kv=_kv(s)
 base={"timestamp":ts,"host":defaults.get("host"),"user":kv.get("uid") or kv.get("auid")}
 if record=="EXECVE":
  pairs=[(int(k[1:]),v) for k,v in kv.items() if re.fullmatch(r"a\d+",k)]
  cmd=" ".join(v for _,v in sorted(pairs))
  base.update(command_line=cmd,process_name=kv.get("comm"),message=cmd or s,event="process_exec")
  return one(base,"linux",source,parser,defaults)
 if record=="PATH":
  name=kv.get("name");nametype=(kv.get("nametype") or "").upper()
  if not name or name=="UNKNOWN":return []
  base.update(file_path=name,message=f"audit PATH {name} nametype={nametype}",event="file_access")
  out=one(base,"linux",source,parser,defaults)
  if nametype in {"CREATE","MOVED_FROM","MOVED_TO"}:
   action="rename" if nametype.startswith("MOVED_") else "write"
   out+=one({**base,"action":action},"file_audit",source,parser,defaults)
  return out
 if record=="SYSCALL":
  base.update(process_name=kv.get("comm"),message=s,event="syscall",action="success" if kv.get("success")=="yes" else "failure")
  return one(base,"linux",source,parser,defaults)
 return []

PARSERS={"json":parse_json,"jsonl":parse_json,"apache_access":parse_apache,"nginx_access":parse_apache,
         "syslog":parse_syslog,"linux_auth":parse_auth,"journald_json":parse_journald,"ufw":parse_ufw,
         "dnsmasq":parse_dnsmasq,"suricata_eve":parse_suricata,"windows_event_json":parse_windows,"auditd":parse_auditd}

def get_parser(name):return PARSERS.get(name)
