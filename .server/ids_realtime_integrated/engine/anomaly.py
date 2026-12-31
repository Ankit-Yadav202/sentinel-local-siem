"""Frozen, analyst-supplied baseline. One sample per source/host/service/minute.
No automatic learning from potentially malicious incoming data; no probability claim.
"""
import json,hashlib,math
from pathlib import Path
import numpy as np
from sklearn.ensemble import IsolationForest
FEATURES=['events','failures','distinct_ports','distinct_users','bytes']

def new_bucket(event):
    return {'start':int(event['_ts']//60)*60,'src_ip':event.get('src_ip',''),
      'host':event.get('host',''),'service':event.get('service') or event.get('log_type',''),
      'simulation':bool(event.get('simulation')),'events':0,'failures':0,'ports':[], 'users':[], 'bytes':0,'evidence':[]}

def update_bucket(b,e):
    b['events']+=1
    b['failures']+=int(str(e.get('status') or e.get('action') or '').lower() in {'failure','failed','deny','denied'})
    for field,target in [('dst_port','ports'),('user','users')]:
        v=e.get(field)
        if v is not None and v not in b[target] and len(b[target])<4096:b[target].append(v)
    try: b['bytes']+=max(0,min(float(e.get('bytes') or e.get('bytes_out') or 0),1e15))
    except (TypeError,ValueError): pass
    b['evidence']=(b['evidence']+[e])[-5:]

def vector(b): return [b['events'],b['failures'],len(b['ports']),len(b['users']),b['bytes']]
def group_key(e):
    return json.dumps([e.get('src_ip',''),e.get('host',''),e.get('service') or e.get('log_type',''),bool(e.get('simulation'))])

def build_training(events):
    buckets={}
    for e in events:
        k=(group_key(e),int(e['_ts']//60))
        b=buckets.setdefault(k,new_bucket(e));update_bucket(b,e)
    return [vector(b) for b in buckets.values()]

class AnomalyDetector:
    def __init__(self,baseline_path,alerts):
        self.alerts=alerts;self.buckets={};self.model=None;self.model_id=None
        path=Path(baseline_path)
        self.status='needs_baseline'
        if not path.exists():return
        obj=json.loads(path.read_text());rows=np.asarray(obj['rows'],dtype=float)
        if rows.ndim!=2 or rows.shape[1]!=5 or len(rows)<30 or not np.isfinite(rows).all() or (rows<0).any():
            raise ValueError('Baseline needs >=30 finite, nonnegative feature windows of five columns')
        self.baseline_simulation=bool(obj.get('simulation'))
        x=np.log1p(rows)
        self.model=IsolationForest(n_estimators=100,random_state=42,contamination='auto',n_jobs=1).fit(x)
        self.center=np.median(x,axis=0)
        self.scale=np.maximum(np.median(np.abs(x-self.center),axis=0)*1.4826,0.15)
        self.model_id=hashlib.sha256(path.read_bytes()).hexdigest()[:16]
        self.status='demo_baseline' if self.baseline_simulation else 'ready'
    def process(self,event):
        k=group_key(event);minute=int(event['_ts']//60)*60
        old=self.buckets.get(k)
        if old and minute>old['start']:
            self.finish(old);old=None
        if old and minute<old['start']:return # late event still goes through rules; don't contaminate current minute
        if old is None: old=new_bucket(event);self.buckets[k]=old
        update_bucket(old,event)
    def flush(self,watermark):
        for k,b in list(self.buckets.items()):
            if b['start']+65<=watermark:
                self.finish(b);del self.buckets[k]
    def finish(self,b):
        if self.model is None:return
        # A demonstration baseline never scores real telemetry.
        if self.baseline_simulation!=b['simulation']: return
        x=np.log1p(np.array([vector(b)],dtype=float))
        raw=float(-self.model.score_samples(x)[0])
        z=float(np.maximum((x[0]-self.center)/self.scale,0).max())
        scaled_if=max(0,min(1,(raw-0.45)/0.30))
        statistical=max(0,min(1,(z-3)/9))
        score=round(max(scaled_if,statistical),3)
        if score<0.7 or b['events']<3:return
        group={k:b[k] for k in ('src_ip','host','service')}
        group.update(simulation=b['simulation'],anomaly_score=score,model_id=self.model_id,features=dict(zip(FEATURES,vector(b))),statistical_z=round(z,3))
        self.alerts.raise_alert({'id':'ANOM-001','name':'Unusual activity against approved baseline','severity':'high' if score>=.9 else 'medium',
          'description':'Isolation Forest / robust statistical outlier. Score is not an attack probability.',
          'recommendation':'Inspect feature changes and related alerts before taking action.'},
          group,b['start']+59,b['evidence'])
