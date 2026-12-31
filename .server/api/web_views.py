"""Django/JSON API. Auth tokens are HttpOnly cookies; mutations require CSRF."""
import json
import secrets
import time
from functools import wraps
from datetime import datetime
from django.conf import settings
from django.http import JsonResponse, HttpResponse
from django.middleware.csrf import get_token, rotate_token
from django.views.decorators.csrf import csrf_exempt
from app.errors import SIEMError, AuthorizationError, ConflictError, ValidationError
from app.models.alert import Alert as AlertContract
from app.utils import now, digest, strict_json
from api import control, response_bridge as bridge, telemetry

COOKIE='siem_session'

def body(request):
    if len(request.body)>1024*1024:raise ValidationError('Request exceeds 1 MiB')
    value=strict_json(request.body.decode('utf-8') or '{}',1024*1024)
    if not isinstance(value,dict):raise ValidationError('JSON object required')
    return value

def api(methods=('GET',),roles=None):
    def decorate(fn):
        @wraps(fn)
        def wrapped(request,*args,**kwargs):
            if request.method not in methods:return JsonResponse({'error':'Method not allowed'},status=405)
            try:
                request.rs=bridge.system()
                if roles is not None:
                    try:
                        request.actor=request.rs.auth.authenticate(request.COOKIES.get(COOKIE,''))
                    except (AuthorizationError, ValidationError) as exc:
                        request.auth_failed=True
                        raise AuthorizationError('Login required') from exc
                    if roles and request.actor.role not in roles:raise AuthorizationError('Insufficient role for this operation')
                return fn(request,*args,**kwargs)
            except AuthorizationError as exc:
                status=401 if getattr(request,'auth_failed',False) else 403
                return JsonResponse({'error':str(exc)},status=status)
            except ConflictError as exc:return JsonResponse({'error':str(exc)},status=409)
            except (SIEMError,ValueError,TypeError,KeyError,UnicodeError) as exc:return JsonResponse({'error':str(exc)},status=400)
            except OSError:return JsonResponse({'error':'Local storage is unavailable; no success was recorded. Check disk space and permissions.'},status=503)
        return wrapped
    return decorate

def csrf_failure(request,reason=''):return JsonResponse({'error':'CSRF verification failed; refresh the page and retry'},status=403)

@api()
def me(request):
    actor=None
    # ``/auth/me`` is the bootstrap endpoint: an empty cookie is an expected
    # unauthenticated state, not a malformed-request error.  The response also
    # seeds Django's CSRF cookie so the subsequent login POST is protected.
    try:actor=request.rs.auth.authenticate(request.COOKIES.get(COOKIE,''))
    except (AuthorizationError, ValidationError):pass
    return JsonResponse({'authenticated':bool(actor),'username':actor.username if actor else '', 'role':actor.role if actor else None,
        'csrfToken':get_token(request),'initialized':bool(request.rs.db.one("SELECT 1 FROM users WHERE role='admin' AND disabled=0"))})

@api(('POST',))
def login(request):
    data=body(request)
    # Reserved internal principals cannot be selected through the browser.
    if str(data.get('username','')).startswith('web-'):raise AuthorizationError('Invalid credentials')
    token=request.rs.auth.login(data['username'],data['password']);actor=request.rs.auth.authenticate(token)
    rotate_token(request)
    result=JsonResponse({'authenticated':True,'username':actor.username,'role':actor.role,'csrfToken':get_token(request)})
    result.set_cookie(COOKIE,token,max_age=int(request.rs.settings['session_ttl_seconds']),httponly=True,samesite='Strict',secure=False)
    return result

@api(('POST',),())
def logout(request):
    request.rs.auth.logout(request.actor);response=JsonResponse({'success':True});response.delete_cookie(COOKIE);return response

@api(roles=())
def overview(request):
    data=telemetry.store().read();logs=list(data['logs'].values());alerts=list(data['alerts'].values());rs=request.rs
    response=bridge.status(rs)
    for w in response['workers']:w['online']=w['online'] and w['state']=='running'
    recent=[l for l in logs if time.time()-datetime.fromisoformat(l['received_at']).timestamp()<3600]
    buckets=[0]*12
    for l in recent:
        age=time.time()-datetime.fromisoformat(l['received_at']).timestamp();buckets[11-min(11,int(age//300))]+=1
    return JsonResponse({'logs':len(logs),'received_total':data['received_total'],'archived_total':data['archived_total'],
        'alerts':len(alerts),'incidents':len(data['incidents']),'log_types':sorted({l['type'] for l in logs}),
        'severities':{s:sum(a['severity'].lower()==s.lower() for a in alerts) for s in ('Critical','High','Medium','Low','Informational')},
        'response':response,'detector':data['engine'],'sources':data['sources'], 'ingestion_buckets':buckets,
        'queued_logs':sum(not l['processed'] and not l['error'] for l in logs),'failed_logs':sum(bool(l['error']) for l in logs),
        'pending_delivery':sum(not a['response_delivered'] and not a['response_error'] for a in alerts),
        'delivery_errors':sum(bool(a['response_error']) for a in alerts),'log_limit':settings.LOG_LIMIT})

@api(('GET','POST'),())
def logs(request):
    if request.method=='POST':
        if request.actor.role=='viewer':raise AuthorizationError('Analyst role required')
        data=body(request)
        return JsonResponse(telemetry.enqueue_many(data.get('events',[data]),'browser'),status=202)
    query=request.GET;records=list(telemetry.store().read()['logs'].values())
    kind=query.get('type','');search=query.get('search','').casefold();source=query.get('source','').casefold()
    if kind:records=[r for r in records if r['type'].casefold()==kind.casefold()]
    if source:records=[r for r in records if source in r['sourceIp'].casefold()]
    if search:records=[r for r in records if search in json.dumps(r,ensure_ascii=False).casefold()]
    for key,lower in [('from',True),('to',False)]:
        if query.get(key):
            moment=datetime.fromisoformat(query[key].replace('Z','+00:00'))
            if moment.tzinfo is None:raise ValidationError('Time filters require a timezone')
            records=[r for r in records if (datetime.fromisoformat(r['time']).timestamp()>=moment.timestamp() if lower else datetime.fromisoformat(r['time']).timestamp()<=moment.timestamp())]
    records.sort(key=lambda r:(r['time'],r['id']),reverse=True)
    offset=max(0,int(query.get('offset',0)));limit=max(1,min(200,int(query.get('limit',50))))
    return JsonResponse({'items':records[offset:offset+limit],'total':len(records),'offset':offset,'limit':limit})

@csrf_exempt
@api(('POST',))
def ingest(request):
    supplied=request.headers.get('Authorization','').removeprefix('Bearer ')
    if not settings.INGEST_TOKEN or not secrets.compare_digest(supplied,settings.INGEST_TOKEN):raise AuthorizationError('Invalid ingestion token')
    data=body(request)
    source=request.headers.get('X-SIEM-Source','machine-ingest').strip()[:120] or 'machine-ingest'
    return JsonResponse(telemetry.enqueue_many(data.get('events',[data]),source),status=202)

@api(roles=())
def alerts(request):
    records=list(telemetry.store().read()['alerts'].values())
    if request.GET.get('severity'):records=[r for r in records if r['severity'].lower()==request.GET['severity'].lower()]
    if request.GET.get('status'):records=[r for r in records if r['status']==request.GET['status']]
    return JsonResponse(sorted(records,key=lambda a:a['time'],reverse=True)[:1000],safe=False)

@api(('GET','PATCH'),())
def alert_detail(request,alert_id):
    with telemetry.store().edit() as data:
        if alert_id not in data['alerts']:return JsonResponse({'error':'Alert not found'},status=404)
        record=data['alerts'][alert_id]
        if request.method=='PATCH':
            if request.actor.role=='viewer':raise AuthorizationError('Analyst role required')
            status=body(request).get('status')
            if status not in {'Open','Investigating','Resolved'}:raise ValidationError('Invalid status')
            record['status']=status;telemetry.append_audit(data,request.actor.username,'alert.status',alert_id,{'status':status})
    return JsonResponse(record)

@api(('POST',),('admin','analyst'))
def submit_alert(request):
    payload=AlertContract.parse(body(request)).to_dict();aid=payload['alert_id']
    with telemetry.store().edit() as data:
        if aid in data['alerts']:
            if data['alerts'][aid]['group'].get('_response_contract')!=payload:raise ConflictError('Alert ID already exists with different content')
            return JsonResponse({'alert_id':aid,'duplicate':True})
        entities=payload['entities'];e={'host':entities.get('host_id',''),'src_ip':entities.get('ip',''),'user':entities.get('username',''),
                                     'simulation':payload.get('metadata',{}).get('simulation',False)}
        telemetry.persist_alert(data,{'alert_id':aid,'event_time':payload['timestamp'],'rule_id':'EXTERNAL','rule_name':payload['rule_name'],
            'description':payload['message'],'severity':payload['severity'],'group':{'_response_contract':payload},'evidence':[e],'evidence_count':1})
    return JsonResponse({'alert_id':aid,'queued':True},status=202)

@api(roles=())
def incidents(request):
    return JsonResponse(sorted(telemetry.store().read()['incidents'].values(),key=lambda i:i['last_ts'],reverse=True)[:1000],safe=False)

@api(roles=())
def incident_detail(request,incident_id):
    data=telemetry.store().read();inc=data['incidents'].get(incident_id)
    if not inc:return JsonResponse({'error':'Incident not found'},status=404)
    cases=[]
    for aid in inc['alertIds']:
        row=request.rs.db.one('SELECT id FROM incidents WHERE alert_id=?',(aid,))
        if row:cases.append(request.rs.incidents.get(row['id']))
    return JsonResponse({'incident':inc,'alerts':[data['alerts'][a] for a in inc['alertIds']],'response_cases':cases})

@api(('GET','PATCH'),())
def controls(request):
    if request.method=='PATCH':
        if request.actor.role!='admin':raise AuthorizationError('Administrator role required')
        return JsonResponse(control.change(request.rs.db,request.actor.username,body(request)))
    return JsonResponse(control.read(request.rs.db))

@api(roles=())
def catalogue(request):return JsonResponse(request.rs.executor.registry.capabilities(),safe=False)

@api(('GET','POST'),())
def actions(request):
    rs=request.rs
    if request.method=='GET':return JsonResponse(bridge.actions(rs,request.GET.get('alert_id')),safe=False)
    if request.actor.role=='viewer':raise AuthorizationError('Analyst role required')
    data=body(request);source=telemetry.store().read()['alerts'].get(data['alert_id'])
    if not source:return JsonResponse({'error':'Alert not found'},status=404)
    if not source['response_delivered']:bridge.deliver(rs,telemetry.response_source(source))
    result=rs.actions.manual(request.actor,data['alert_id'],data['code'],data.get('target'),data.get('parameters',{}),data['reason'],data.get('request_key'))
    bridge.save_report(rs,result['alert_id'])
    return JsonResponse(result,status=201)

@api(('POST',),('admin','analyst'))
def action_operation(request,action_id,operation):
    rs=request.rs;data=body(request);actor=request.actor
    if operation=='cancel':result=rs.actions.cancel(actor,action_id,data['reason'])
    elif operation=='rollback':result=rs.rollback.request(actor,action_id,data['reason'])
    elif operation=='execute':
        item=rs.actions.store.get(action_id)
        if item['status'] not in {'ready','rollback_ready'}:raise ConflictError('Action is not approved/ready')
        result={'id':action_id,'status':item['status'],'message':'Ready for executor; check worker health and verification.'}
    else:raise ValidationError('Unknown operation; recovery is available in the local terminal')
    return JsonResponse(result)

@api(roles=())
def approvals(request):
    request.rs.approvals.expire()
    return JsonResponse(request.rs.db.rows("SELECT p.*,a.code,a.target,a.mode,a.alert_id FROM approvals p JOIN actions a ON a.id=p.action_id ORDER BY p.created_at DESC LIMIT 300"),safe=False)

@api(('POST',),('admin',))
def approve(request,approval_id):
    data=body(request)
    result=request.rs.approvals.decide(request.actor,approval_id,data['approved'],data['reason'])
    action=request.rs.actions.store.get(result['action_id']);bridge.save_report(request.rs,action['alert_id'])
    return JsonResponse(result)

@api(roles=())
def analyses(request):
    records=request.rs.db.rows('SELECT id,status,analysis,error,created_at FROM alerts ORDER BY created_at DESC LIMIT 300')
    for r in records:r['analysis']=json.loads(r['analysis']) if r['analysis'] else None
    return JsonResponse(records,safe=False)

@api(roles=())
def reports(request):return JsonResponse(request.rs.db.rows('SELECT id,alert_id,created_at FROM web_reports ORDER BY created_at DESC LIMIT 300'),safe=False)

@api(roles=())
def report_detail(request,report_id):
    row=request.rs.db.one('SELECT payload FROM web_reports WHERE id=?',(report_id,))
    if not row:return JsonResponse({'error':'Report not found'},status=404)
    if request.GET.get('download')=='1':
        response=HttpResponse(row['payload'],content_type='application/json');response['Content-Disposition']=f'attachment; filename="{report_id}.json"';return response
    return JsonResponse(json.loads(row['payload']))

@api(roles=())
def notifications(request):return JsonResponse(request.rs.db.rows('SELECT * FROM notifications ORDER BY created_at DESC LIMIT 300'),safe=False)

@api(('POST',),('admin','analyst'))
def acknowledge(request,notification_id):
    with request.rs.db.transaction() as conn:
        row=conn.execute('SELECT id FROM notifications WHERE id=?',(notification_id,)).fetchone()
        if not row:raise ValidationError('Notification not found')
        conn.execute('UPDATE notifications SET ack_by=? WHERE id=?',(request.actor.username,notification_id))
        request.rs.db.audit(conn,request.actor.username,'notification.ack',notification_id)
    return JsonResponse({'acknowledged':True})

@api(roles=())
def audit(request):
    rows=request.rs.db.rows('SELECT * FROM audit ORDER BY seq DESC LIMIT 300')
    for row in rows:row['details']=json.loads(row['details'])
    return JsonResponse({'response':rows,'detector':telemetry.store().read()['audit'][-100:][::-1],'verification':request.rs.db.verify_audit()})

@api(('GET','POST'),('admin',))
def operators(request):
    if request.method=='POST':
        data=body(request)
        request.rs.auth.add_user(request.actor,data['username'],data['password'],data['role'])
        return JsonResponse({'username':data['username'],'role':data['role']},status=201)
    return JsonResponse(request.rs.db.rows("SELECT username,role,disabled FROM users WHERE username NOT LIKE 'web-%' AND username NOT LIKE 'service-%' AND username!='ai-worker'"),safe=False)

@api(('POST',),('admin',))
def operator_access(request,username):
    data=body(request)
    if type(data.get('disabled')) is not bool:raise ValidationError('disabled must be boolean')
    if username==request.actor.username or username.startswith('web-'):raise ValidationError('Cannot change the current or service operator')
    with request.rs.db.transaction() as conn:
        if not conn.execute('SELECT 1 FROM users WHERE username=?',(username,)).fetchone():raise ValidationError('Operator not found')
        conn.execute('UPDATE users SET disabled=? WHERE username=?',(int(data['disabled']),username))
        conn.execute('DELETE FROM sessions WHERE username=?',(username,))
        request.rs.db.audit(conn,request.actor.username,'operator.access',username,{'disabled':data['disabled']})
    return JsonResponse({'username':username,'disabled':data['disabled']})

@api(('POST',),('admin',))
def diagnostics(request):
    rs=request.rs;rs.settings.values['ollama_timeout_seconds']=3
    try:ollama=rs.analyzer.health()
    except SIEMError as exc:ollama={'reachable':False,'error':str(exc)}
    return JsonResponse({'ollama':ollama,'storage':{'type':'atomic-json','telemetry':'ok','response':'ok'},'response':bridge.status(rs)})

@api(('POST',),('admin',))
def engine_control(request,operation):
    if operation not in {'start','stop'}:raise ValidationError('Invalid engine operation')
    with telemetry.store().edit() as data:
        data['engine']['enabled']=operation=='start'
        telemetry.append_audit(data,request.actor.username,'engine.'+operation,'detector')
    return JsonResponse({'enabled':operation=='start','message':'Collector/detector worker observes this setting; use launcher to start missing workers.'})
