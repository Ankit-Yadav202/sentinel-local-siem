"""Offline event matcher using pySigma's parsed condition tree.
Supports string/wildcard, numeric, boolean, null, exists, AND/OR/NOT.
Unsupported value types and unmapped log sources fail at load, not silently.
"""
import re
from pathlib import Path
from sigma.collection import SigmaCollection
from sigma.types import SigmaString, SigmaNumber, SigmaBool, SigmaNull, SigmaExists
from sigma.conditions import ConditionAND,ConditionOR,ConditionNOT,ConditionFieldEqualsValueExpression,ConditionValueExpression
from engine.rules import get_field

FIELDS={'EventID':'event_id','Computer':'host','User':'user','SourceIp':'src_ip',
 'DestinationIp':'dst_ip','DestinationPort':'dst_port','Image':'process_name',
 'CommandLine':'command_line','TargetFilename':'file_path'}
PRODUCTS={'windows':{'windows','endpoint_edr'},'linux':{'linux','authentication','endpoint_edr'},
 'webserver':{'web_server'}}
CATEGORIES={'process_creation':lambda e: str(e.get('event_id','')) in {'1','4688'} or e.get('event')=='process_creation',
 'file_event':lambda e: str(e.get('event_id','')) in {'11','4663'} or e.get('event')=='file_event',
 'network_connection':lambda e: str(e.get('event_id',''))=='3' or e.get('log_type')=='network_flow'}
SERVICES={'security':{'windows'},'sysmon':{'windows','endpoint_edr'},'sshd':{'authentication'}}

def evaluate(node,event,validate=False):
    if isinstance(node,(ConditionAND,ConditionOR,ConditionNOT)):
        values=[evaluate(n,event,validate) for n in node.args]
        if isinstance(node,ConditionAND): return all(values)
        if isinstance(node,ConditionOR): return any(values)
        return not values[0]
    if not isinstance(node,(ConditionFieldEqualsValueExpression,ConditionValueExpression)):
        raise ValueError(f'Unsupported Sigma condition: {type(node).__name__}')
    field=getattr(node,'field',None)
    actual=get_field(event,FIELDS.get(field,field)) if field else event.get('message','')
    value=node.value
    if isinstance(value,SigmaString):
        pattern=value.convert(wildcard_multi='.*',wildcard_single='.',add_escaped='\\.^$+{}[]|()')
        return actual is not None and re.fullmatch(pattern,str(actual),re.IGNORECASE|re.DOTALL) is not None
    if isinstance(value,SigmaNull): return actual is None
    if isinstance(value,SigmaExists): return (actual is not None)==value.exists
    if isinstance(value,SigmaBool): return actual is value.boolean
    if isinstance(value,SigmaNumber):
        try: return float(actual)==float(value.number)
        except (TypeError,ValueError): return False
    raise ValueError(f'Unsupported Sigma value: {type(value).__name__}')

class SigmaEngine:
    def __init__(self,path,alerts):
        self.rules=[];self.alerts=alerts
        for file in sorted(Path(path).glob('*.yml')):
            for rule in SigmaCollection.from_yaml(file.read_text()).rules:
                if not getattr(rule,'detection',None): raise ValueError(f'{file}: Sigma correlation rules are not supported')
                ls=rule.logsource
                if ls.product and ls.product not in PRODUCTS: raise ValueError(f'{file}: unmapped product {ls.product}')
                if ls.category and ls.category not in CATEGORIES: raise ValueError(f'{file}: unmapped category {ls.category}')
                if ls.service and ls.service not in SERVICES: raise ValueError(f'{file}: unmapped service {ls.service}')
                for condition in rule.detection.parsed_condition: evaluate(condition.parsed,{},True)
                self.rules.append(rule)
    def process(self,event):
        for rule in self.rules:
            ls=rule.logsource
            if ls.product and event.get('log_type') not in PRODUCTS[ls.product]: continue
            if ls.category and not CATEGORIES[ls.category](event): continue
            if ls.service and event.get('log_type') not in SERVICES[ls.service]: continue
            if any(evaluate(c.parsed,event) for c in rule.detection.parsed_condition):
                self.alerts.raise_alert({'id':'SIGMA-'+str(rule.id),'name':rule.title,
                  'severity':rule.level.name.lower() if rule.level else 'medium',
                  'description':rule.description or '', 'mitre':[str(t) for t in rule.tags],
                  'recommendation':'Review matched Sigma evidence and target asset.'},
                  {k:event[k] for k in ('src_ip','host','user') if event.get(k)} | {'simulation':bool(event.get('simulation'))},event['_ts'],[event])
