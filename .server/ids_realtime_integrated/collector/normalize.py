"""Canonical event normalization for all telemetry entering the detection engine."""
from __future__ import annotations
import math, re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, Optional

NUMBER=re.compile(r"[+-]?\d+(?:\.\d+)?$")
ISO=re.compile(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:[.,](\d+))?\s*(Z|[+-]\d{2}(?::?\d{2})?)?$",re.I)
SYSLOG_TS=re.compile(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d$")
FORMATS=["%d/%b/%Y:%H:%M:%S %z","%a, %d %b %Y %H:%M:%S %z","%Y/%m/%d %H:%M:%S","%d %b %Y %H:%M:%S"]

ALIASES={
 "timestamp":["time","@timestamp","ts","event_time","datetime","date","__REALTIME_TIMESTAMP"],
 "src_ip":["source_ip","src","client_ip","clientip","source.ip","srcaddr","src_addr","SourceAddress","IpAddress","ClientAddress"],
 "dst_ip":["destination_ip","dest_ip","dst","destination.ip","dstaddr","dst_addr","DestinationAddress"],
 "src_port":["source_port","srcport","SourcePort"],"dst_port":["destination_port","dest_port","dstport","DestinationPort"],
 "user":["username","user_name","account","AccountName","TargetUserName","SubjectUserName","user.name"],
 "host":["hostname","computer","device","Computer","host.name","ComputerName","_HOSTNAME"],
 "process_name":["process","image","exe","Image","NewProcessName","process.name"],
 "parent_process":["parent_process_name","parent_image","ParentImage","CreatorProcessName"],
 "command_line":["cmdline","command","commandline","CommandLine","process.command_line"],
 "event_id":["eventid","event_code","EventID","event.id"],"status":["outcome","result","Status","Result"],
 "url":["uri","request_uri","path","request","RequestUri","http.url"],"user_agent":["ua","useragent","UserAgent","http.user_agent"],
 "bytes_out":["bytes_sent","out_bytes","bytes","bytes_outbound","BytesSent"],
 "record_type":["rrtype","recordtype","query_type","dns.type"],"action":["decision","verdict","operation","Action"],
 "message":["msg","Message","message.text"],"signature":["Signature","alert.signature","rule","rule_name"],
 "priority":["Priority","severity","alert.severity"],"mac":["MAC","mac_address","client_mac","chaddr"],
 "server_ip":["server","dhcp_server","ServerIP"],"file_path":["filename","file","TargetFilename","file.name"],
 "status_code":["response_code","http.status","statusCode"],"app":["application","service","program","Application"],
 "level":["severity_level","loglevel","LogLevel","Level"],"event":["event_name","Event","event.action","ActionType"],
 "user_role":["role","UserRole","user.role"],"geo_country":["country","geoip.country","GeoCountry","Country"],
 "protocol":["proto","transport","Protocol"],"direction":["flow_direction","Direction"],
}

def _epoch(x:float):
 a=abs(x)
 if a>=1e17:return x/1e9
 if a>=1e14:return x/1e6
 if a>=1e11:return x/1e3
 return x

def _fix_tz(tz):
 if not tz or tz.upper()=="Z":return "+00:00"
 d=tz[1:].replace(":","")
 if len(d)==2:d+="00"
 return f"{tz[0]}{d[:2]}:{d[2:]}"

def parse_timestamp(value,now:Optional[datetime]=None):
 if value is None or isinstance(value,bool):return None
 if isinstance(value,(int,float)):
  try:return _epoch(float(value))
  except (TypeError,ValueError):return None
 s=str(value).strip()
 if not s:return None
 if NUMBER.fullmatch(s):
  try:return _epoch(float(s))
  except ValueError:return None
 m=ISO.fullmatch(s)
 if m:
  d,t,frac,tz=m.groups();frac=(frac or "")[:6].ljust(6,"0")
  try:return datetime.fromisoformat(f"{d}T{t}.{frac}{_fix_tz(tz)}").timestamp()
  except ValueError:return None
 for fmt in FORMATS:
  try:
   dt=datetime.strptime(s,fmt);return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()
  except ValueError:pass
 if SYSLOG_TS.fullmatch(s):
  now_dt=now or datetime.now(timezone.utc)
  try:
   dt=datetime.strptime(f"{now_dt.year} {s}","%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
   if dt.timestamp()>now_dt.timestamp()+86400:dt=dt.replace(year=dt.year-1)
   return dt.timestamp()
  except ValueError:return None
 return None

def nested(obj:Dict[str,Any],path:str):
 if path in obj:return obj[path]
 cur:Any=obj
 for part in path.split("."):
  if not isinstance(cur,dict) or part not in cur:return None
  cur=cur[part]
 return cur

def first_value(raw,names:Iterable[str]):
 for n in names:
  v=nested(raw,n)
  if v is not None:return v
 return None

def _int(v):
 if v is None or v=="":return v
 try:return int(str(v).strip())
 except (TypeError,ValueError):return v

def _float(v):
 if v is None or v=="":return v
 try:return float(str(v).strip())
 except (TypeError,ValueError):return v

def canon_log_type(v):
 return re.sub(r"[^a-z0-9]+","_",str(v).lower()).strip("_") if v is not None else None

def normalize_event(raw:Dict[str,Any],*,log_type:str,source:str,parser:str,defaults:Optional[Dict[str,Any]]=None):
 if not isinstance(raw,dict):return None
 defaults=defaults or {}
 event=dict(raw)
 # Explicit defaults are source-specific and are allowed to override only missing values.
 for k,v in (defaults.get("defaults") or {}).items():event.setdefault(k,v)
 for canon,names in ALIASES.items():
  if event.get(canon) is None:
   v=first_value(raw,[canon,*names])
   if v is not None:event[canon]=v
 ts=parse_timestamp(event.get("timestamp"))
 if ts is None:return None
 event["timestamp"]=datetime.fromtimestamp(ts,timezone.utc).isoformat().replace("+00:00","Z")
 event["_ts"]=ts; event["log_type"]=canon_log_type(log_type)
 if not event["log_type"]:return None
 for f in ("src_port","dst_port","status_code","event_id","priority"):
  if f in event:event[f]=_int(event[f])
 if "bytes_out" in event:event["bytes_out"]=_float(event["bytes_out"])
 for f in ("action","status","record_type","direction","level","event","user_role","geo_country"):
  if isinstance(event.get(f),str):event[f]=event[f].strip()
 if isinstance(event.get("status"),str):
  event["status"]={"failed":"failure","fail":"failure","denied":"failure","ok":"success","succeeded":"success","success":"success","failure":"failure"}.get(event["status"].lower(),event["status"].lower())
 if isinstance(event.get("action"),str):
  event["action"]={"blocked":"deny","dropped":"drop","allowed":"allow","block":"deny"}.get(event["action"].lower(),event["action"].lower())
 if isinstance(event.get("direction"),str):
  event["direction"]={"out":"outbound","in":"inbound","egress":"outbound","ingress":"inbound"}.get(event["direction"].lower(),event["direction"].lower())
 if isinstance(event.get("record_type"),str):event["record_type"]=event["record_type"].upper()
 if isinstance(event.get("geo_country"),str):event["geo_country"]=event["geo_country"].upper()
 event.setdefault("schema_version","1.0")
 event["collector_source"]=source;event["collector_parser"]=parser
 return event
