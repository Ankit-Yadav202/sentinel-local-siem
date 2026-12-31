"""Normalized telemetry, detector state and correlated incidents in atomic JSON."""
import copy
import hashlib
import json
import math
import os
import threading
import time
from collections import deque
from datetime import datetime, timezone
from types import SimpleNamespace
from django.conf import settings
from app.storage.json_file import JsonFile, encoded
from app.errors import ValidationError, ConflictError
from app.utils import canonical, digest, now
from collector.normalize import normalize_event
from collector.config import load_config
from engine.rules import load_rules
from engine.detector import Detector
from engine.alerts import AlertManager
from engine.sigma_engine import SigmaEngine
from engine.anomaly import AnomalyDetector
from api.risk import score_alerts

class InvalidTelemetryEvent(ValidationError):
    """A permanent event-schema/normalization failure, safe to quarantine once."""


_REJECT_LOCK = threading.Lock()
_REJECT_MAX_BYTES = 5 * 1024 * 1024
_REJECT_BACKUPS = 3


INITIAL = {'logs':{},'alerts':{},'incidents':{},'detector':{},'sources':{},'audit':[],
           'engine':{'enabled':True},'received_total':0,'archived_total':0}


def store(): return JsonFile(settings.LOCAL_DATA / 'telemetry.json', INITIAL)


def append_audit(data, actor, event, object_id, details=None):
    previous = data['audit'][-1]['hash'] if data['audit'] else '0'*64
    row = {'at':now(),'actor':actor,'event':event,'object_id':object_id,'details':details or {},'previous':previous}
    row['hash'] = digest(row); data['audit'].append(row)


def normalize(raw, source):
    if not isinstance(raw,dict): raise ValidationError('Event must be a JSON object of at most 128 KiB')
    try:
        raw_size = len(encoded(raw))
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValidationError('Event must contain finite, JSON-compatible values') from exc
    if raw_size > 128*1024: raise ValidationError('Event must be a JSON object of at most 128 KiB')
    raw = dict(raw)
    if not any(k in raw for k in ('timestamp','@timestamp','time','event_time','ts')): raw['timestamp']=now()
    lt = raw.get('log_type') or raw.get('type') or 'application'
    event=normalize_event(raw,log_type=lt,source=source,parser='json')
    if not event or not math.isfinite(event['_ts']) or event['_ts']>time.time()+300: raise ValidationError('Invalid or future event timestamp')
    for field in ('src_port','dst_port'):
        if event.get(field) not in (None,'') and (type(event[field]) is not int or not 0<=event[field]<=65535): raise ValidationError('Invalid port')
    fingerprint={k:v for k,v in event.items() if k not in {'_source','_parser','collector_source','collector_parser'}}
    uid=digest(fingerprint)
    return {'id':uid,'received_at':now(),'processed':False,'error':'','raw':event,'type':event['log_type'].upper(),
        'time':event['timestamp'],'sourceIp':event.get('src_ip',''),'destinationIp':event.get('dst_ip',''),
        'sourcePort':event.get('src_port'),'destinationPort':event.get('dst_port'),'user':event.get('user',''),
        'event':str(event.get('event') or event.get('action') or 'TELEMETRY'),
        'details':str(event.get('message') or event.get('details') or '')}


def enqueue_many(events, source='api'):
    if not isinstance(events,list) or not 1<=len(events)<=500: raise ValidationError('Supply 1–500 events')
    try:
        records=[normalize(e,source) for e in events]  # Validate entire batch before writing.
    except ValidationError as exc:
        raise InvalidTelemetryEvent(str(exc)) from exc
    created=0
    with store().edit() as data:
        new_ids={r['id'] for r in records}-data['logs'].keys()
        if len(data['logs'])+len(new_ids)>settings.LOG_LIMIT:
            raise ConflictError('Active JSON log capacity reached. Archive processed logs from the terminal; incoming data was not acknowledged.')
        for record in records:
            if record['id'] not in data['logs']:
                data['logs'][record['id']]=record;created+=1
        data['received_total']+=created
    return {'accepted':created,'duplicates':len(records)-created,'ids':[r['id'] for r in records]}



def reject_invalid_event(event, source, error):
    """Durably quarantine a permanently invalid collector event before advancing its file offset."""
    path = settings.LOCAL_DATA / 'collector' / 'rejected-events.jsonl'
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    record = {'received_at': now(), 'source': str(source)[:120],
              'error': str(error)[:500], 'event': event}
    try:
        serialized = json.dumps(record, ensure_ascii=False, separators=(',', ':'), default=str,
                                allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        # Preserve a bounded forensic representation if the rejected object itself is not strict JSON.
        record['event'] = {'unserializable_event': repr(event)[:8192]}
        serialized = json.dumps(record, ensure_ascii=False, separators=(',', ':'), allow_nan=False)
    line = (serialized + '\n').encode('utf-8')
    with _REJECT_LOCK:
        if path.exists() and path.stat().st_size + len(line) > _REJECT_MAX_BYTES:
            for index in range(_REJECT_BACKUPS - 1, 0, -1):
                older = path.with_name(path.name + f'.{index}')
                newer = path.with_name(path.name + f'.{index + 1}')
                if older.exists(): os.replace(older, newer)
            if path.exists(): os.replace(path, path.with_name(path.name + '.1'))
        fd = os.open(path, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, 'ab') as stream:
                stream.write(line)
                stream.flush()
                os.fsync(stream.fileno())
        except Exception:
            try: os.close(fd)
            except OSError: pass
            raise

def persist_alert(data, alert):
    aid=alert['alert_id']
    if aid in data['alerts']: return
    ev=alert.get('evidence') or [];group=alert.get('group') or {};first=ev[-1] if ev else {}
    src=str(group.get('src_ip') or first.get('src_ip') or '')
    host=str(group.get('host') or first.get('host') or '')
    user=str(group.get('user') or first.get('user') or '')
    sim=bool(first.get('simulation'))
    ts=datetime.fromisoformat(alert['event_time'].replace('Z','+00:00')).timestamp()
    key=digest([sim,['source',src,host] if src else ['host_user',host,user] if host else ['isolated',aid]])
    candidates=[i for i in data['incidents'].values() if i['key']==key and i['last_ts']>=ts-600 and i['first_ts']<=ts+600 and i['status']!='Closed']
    inc=max(candidates,key=lambda i:i['last_ts']) if candidates else None
    if inc is None:
        iid='INC-'+digest([key,aid])[:16].upper()
        inc={'id':iid,'key':key,'title':alert['rule_name'],'first_ts':ts,'last_ts':ts,'sourceIp':src,'targetHost':host,'targetUser':user,
             'simulation':sim,'alertIds':[],'timeline':[],'status':'Open','revision':0,'riskScore':0,'severity':alert['severity'].capitalize()}
        data['incidents'][iid]=inc
    inc['alertIds'].append(aid);inc['revision']+=1;inc['last_ts']=max(ts,inc['last_ts']);inc['first_ts']=min(ts,inc['first_ts'])
    row={'id':aid,'ruleId':alert['rule_id'],'detection':alert['rule_name'],'severity':alert['severity'].capitalize(),
         'description':alert.get('description',''),'recommendation':alert.get('recommendation',''),'sourceIp':src,'time':alert['event_time'],
         'status':'Open','mitre':alert.get('mitre',[]),'group':group,'evidence':ev,'evidenceCount':alert.get('evidence_count',len(ev)),
         'incidentId':inc['id'],'response_delivered':False,'response_error':''}
    data['alerts'][aid]=row
    related=[data['alerts'][a] for a in inc['alertIds']]
    objects=[SimpleNamespace(severity=a['severity'],rule_id=a['ruleId'],evidence_count=a['evidenceCount'],group_data=a['group']) for a in related]
    inc['riskScore'],inc['severity'],inc['riskFactors'],inc['anomalyScore']=score_alerts(objects)
    inc['title']=f"{len(related)} related alert(s): {alert['rule_name']}"
    inc['firstSeen']=datetime.fromtimestamp(inc['first_ts'],timezone.utc).isoformat()
    inc['lastSeen']=datetime.fromtimestamp(inc['last_ts'],timezone.utc).isoformat()
    inc['timeline']=(inc['timeline']+[{'time':alert['event_time'],'event':alert['rule_name'],'alertId':aid}])[-100:]
    for a in related: a['risk']=inc['riskScore']
    append_audit(data,'detector','alert.created',aid,{'incident_id':inc['id'],'rule_id':alert['rule_id']})


def response_source(row):
    return SimpleNamespace(id=row['id'],time_display=row['time'],created_at=datetime.fromisoformat(row['time'].replace('Z','+00:00')),
        group_data=row['group'],evidence=row['evidence'],incident_id=row['incidentId'],rule_id=row['ruleId'],
        rule_name=row['detection'],severity=row['severity'],description=row['description'])


class SecurityPipeline:
    def __init__(self):
        cfg=load_config(str(settings.IDS_DIR/'config.yml'));self.pending=[]
        class Handler:
            def handle(_,alert): self.pending.append(alert)
        self.manager=AlertManager(cfg['alerts'],[Handler()])
        self.rules=load_rules(str(settings.IDS_DIR/'rules'),cfg.get('lists'))
        self.detector=Detector(self.rules,self.manager)
        self.sigma=SigmaEngine(settings.IDS_DIR/'sigma_rules',self.manager)
        self.anomaly=AnomalyDetector(settings.ANOMALY_BASELINE,self.manager)
        self.watermark=0;self.entity_times={}
        self.signature=hashlib.sha256(encoded(self.rules)+b''.join(p.read_bytes() for p in sorted((settings.IDS_DIR/'sigma_rules').glob('*.yml')))).hexdigest()
        saved=store().read()['detector']
        if saved.get('signature')==self.signature:self.restore(saved)

    def snapshot(self):
        return copy.deepcopy({'signature':self.signature,'watermark':self.watermark,'entity_times':self.entity_times,
            'windows':[[[k[0],list(k[1])],list(v)] for k,v in self.detector.windows.items()],
            'seq':[[[k[0],list(k[1])],v] for k,v in self.detector.seq.items()],
            'last':[[list(k),v] for k,v in self.manager.last.items()],
            'anomaly':self.anomaly.buckets,'model_id':self.anomaly.model_id})

    def restore(self,data):
        self.watermark=data.get('watermark',0);self.entity_times=data.get('entity_times',{})
        self.detector.windows.clear();self.detector.seq.clear()
        for k,v in data.get('windows',[]):self.detector.windows[(k[0],tuple(tuple(x) for x in k[1]))]=deque(v)
        for k,v in data.get('seq',[]):self.detector.seq[(k[0],tuple(tuple(x) for x in k[1]))]=v
        self.manager.last={tuple(k):v for k,v in data.get('last',[])}
        self.anomaly.buckets=data.get('anomaly',{}) if data.get('model_id')==self.anomaly.model_id else {}

    def process_event(self,event):
        ts=float(event['_ts']);self.watermark=max(self.watermark,ts)
        entity=canonical([bool(event.get('simulation')),event.get('src_ip',''),event.get('host','')])
        late=ts<self.entity_times.get(entity,ts);self.entity_times[entity]=max(ts,self.entity_times.get(entity,ts))
        if late:
            from engine.rules import rule_matches
            event['late_arrival']=True
            for rule in self.rules:
                if rule['type']=='match' and rule_matches(event,rule):
                    group,_=self.detector._group(event,rule,True);self.manager.raise_alert(rule,group,ts,[event])
        else:self.detector.process(event);self.anomaly.process(event)
        self.sigma.process(event)
        if len(self.entity_times)>10000:self.entity_times={k:v for k,v in self.entity_times.items() if v>=self.watermark-3600}

    def drain(self,limit=100):
        before=self.snapshot();self.pending=[];count=0
        try:
            with store().edit() as data:
                # JSON snapshots are canonicalized with sorted object keys, so
                # dictionary iteration is not an event-time order.  Drain in
                # timestamp order or a normal batch can look like late data
                # after a restart and suppress threshold/sequence detections.
                records=sorted((r for r in data['logs'].values()
                                if not r['processed'] and not r['error']),
                               key=lambda r: (r['raw'].get('_ts', 0), r['id']))[:limit]
                for row in records:
                    self.process_event(dict(row['raw']));row['processed']=True;count+=1
                for alert in self.pending:persist_alert(data,alert)
                if count:data['detector']=self.snapshot()
        except BaseException:
            self.restore(before);self.pending=[];raise
        return count

    def flush(self):
        before=self.snapshot();self.pending=[]
        try:
            self.anomaly.flush(time.time())
            after=self.snapshot()
            if after!=before or self.pending:
                with store().edit() as data:
                    for alert in self.pending:persist_alert(data,alert)
                    data['detector']=after
        except BaseException:self.restore(before);raise
