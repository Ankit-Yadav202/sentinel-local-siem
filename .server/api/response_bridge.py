"""Alert-only, idempotent bridge to the response module.

This file never imports ordinary telemetry logs. A crash after response JSON
submit but before the detector delivery flag causes a safe duplicate delivery,
not duplicate actions.
"""
import contextlib
import json
import secrets
import socket
import time
from django.conf import settings
from app.runtime import ResponseSystem
from app.models.alert import Alert as ResponseAlert, normalize_entity
from app.models.action import CATALOGUE
from app.models.user import User
from app.errors import SIEMError, ConflictError, ValidationError
from app.utils import canonical, now, digest
from app.storage.action_store import decode_action
from api import control


def system():
    rs = ResponseSystem(settings.RESPONSE_ROOT)
    control.init(rs.db)
    state = control.read(rs.db)
    rs.settings.values['mode'] = state['mode']
    for target, source in [('allowed_live_cidrs', 'allowed_cidrs'), ('allowed_services', 'allowed_services'),
                           ('allowed_process_executables', 'allowed_process_executables'),
                           ('allowed_quarantine_roots', 'allowed_quarantine_roots')]:
        rs.settings.policy[target] = state[source]
    rs.actions.policy = rs.executor.policy = control.IntegratedPolicy(rs.db, rs.settings)
    rs.executor.execution_guard = lambda conn, action, rollback: control.guard(rs.db, conn, action, rollback)
    from api.local_adapters import LocalRegistry
    rs.executor.registry = LocalRegistry(rs.db, rs.settings)
    return rs


@contextlib.contextmanager
def principal(rs, username, role):
    """Short-lived delegation only after Django role checking, or inside a local worker.

No reusable password/token crosses HTTP or appears in logs. Standalone response
operators retain their own namespace and cannot be overwritten by web users.
"""
    name = 'web-' + username
    token = digest(secrets.token_hex(32))
    with rs.db.transaction() as conn:
        existing = conn.execute('SELECT password_hash,role,disabled FROM users WHERE username=?', (name,)).fetchone()
        if existing:
            if existing['password_hash'] != '!django-delegation-only':
                raise ConflictError('Internal service-account namespace is already occupied')
            if existing['disabled']:
                raise ConflictError('Internal service account is disabled; an administrator must investigate it')
            conn.execute('UPDATE users SET role=? WHERE username=?', (role, name))
        else:
            conn.execute('INSERT INTO users(username,password_hash,role,disabled,created_at) VALUES(?,?,?,0,?)',
                         (name, '!django-delegation-only', role, now()))
        conn.execute('DELETE FROM sessions WHERE expires<?', (time.time(),))
        conn.execute('INSERT INTO sessions VALUES(?,?,?)', (token, name, time.time() + 1200))
    try:
        yield User(name, role, token)
    finally:
        with rs.db.transaction() as conn:
            conn.execute('DELETE FROM sessions WHERE token_hash=?', (token,))


def alert_payload(alert, rs):
    """Only structured, validated entities from this detector alert enter AI context.

Entity values must be unambiguous across evidence. Missing/ambiguous bindings
are omitted; no PID, account, hash or host is invented by inference.
"""
    aliases = {'ip': ('src_ip',), 'username': ('user',), 'host_id': ('host',), 'port': ('dst_port',),
               'pid': ('pid', 'process_id'), 'process_start': ('process_start',), 'sha256': ('sha256',),
               'file_path': ('file_path',), 'service': ('service',), 'role': ('user_role', 'role'),
               'domain': ('domain', 'query_name'), 'url': ('url',), 'session_id': ('session_id',)}
    entities, omitted = {}, []
    evidence = [alert.group_data, *alert.evidence]
    for entity, keys in aliases.items():
        values = []
        for event in evidence:
            if not isinstance(event, dict):
                continue
            for key in keys:
                if event.get(key) in (None, ''):
                    continue
                value = event[key]
                if entity == 'host_id' and str(value).casefold() in {socket.gethostname().casefold(), socket.getfqdn().casefold(), rs.settings['local_host_id'].casefold()}:
                    value = rs.settings['local_host_id']
                try:
                    value = normalize_entity(entity, value)
                    if value not in values:
                        values.append(value)
                except SIEMError:
                    omitted.append(entity)
        if len(values) == 1:
            entities[entity] = values[0]
        elif len(values) > 1:
            omitted.append(entity)
    payload = {'alert_id': alert.id, 'timestamp': alert.time_display or alert.created_at.isoformat(),
               'source': 'local-detection', 'rule_name': alert.rule_name, 'severity': alert.severity.lower(),
               'message': alert.description or alert.rule_name, 'entities': entities,
               'metadata': {'detector_incident_id': alert.incident_id, 'rule_id': alert.rule_id,
                            'simulation': any(bool(e.get('simulation')) for e in alert.evidence if isinstance(e, dict)),
                            'omitted_entities': sorted(set(omitted))}}
    return ResponseAlert.parse(payload).to_dict()


def deliver(rs, alert):
    # A normalized response-contract alert may also be supplied directly by a detector.
    payload = alert.group_data.get('_response_contract') if isinstance(alert.group_data, dict) else None
    payload = ResponseAlert.parse(payload).to_dict() if payload else alert_payload(alert, rs)
    result = rs.logs.submit(payload, 'detector-bridge')
    from api.telemetry import store
    with store().edit() as data:
        data['alerts'][alert.id]['response_delivered'] = True
        data['alerts'][alert.id]['response_error'] = ''
    return result


def deliver_pending(rs, limit=100):
    from api.telemetry import store, response_source
    count = 0
    pending = [a for a in store().read()['alerts'].values() if not a['response_delivered'] and not a['response_error']][:limit]
    for row in pending:
        alert = response_source(row)
        try:
            deliver(rs, alert)
            count += 1
        except SIEMError as exc:
            with store().edit() as data:
                data['alerts'][alert.id]['response_error'] = str(exc)[:1000]
    return count


def actions(rs, alert_id=None, limit=200):
    where, args = (' WHERE alert_id=?', [alert_id]) if alert_id else ('', [])
    return [decode_action(r) for r in rs.db.rows('SELECT * FROM actions' + where + ' ORDER BY created_at DESC,id DESC LIMIT ?', (*args, limit))]


def report(rs, alert_id):
    record = rs.logs.get(alert_id)
    analysis = record['analysis']
    items = actions(rs, alert_id, 500)
    result = {'alert_id': alert_id, 'generated_at': now(), 'alert': record['payload'],
              'analysis_status': record['status'], 'analysis': analysis, 'actions': items,
              'summary_source': analysis.get('source') if analysis else 'pending',
              'counts': {state: sum(a['status'] == state for a in items) for state in sorted({a['status'] for a in items})},
              'notice': 'AI text explains the alert; recorded statuses, receipts and verification are the authority for effects. Simulated is not enforced. This is a point-in-time report.'}
    return result


def save_report(rs, alert_id):
    result = report(rs, alert_id)
    rid = 'report-' + digest({k: v for k, v in result.items() if k != 'generated_at'})[:32]
    with rs.db.transaction() as conn:
        conn.execute('INSERT OR IGNORE INTO web_reports VALUES(?,?,?,?)', (rid, alert_id, now(), canonical(result)))
    return rid


def execute_ready(rs, actor, allow_live=False):
    rs.approvals.expire()
    completed = []
    for row in rs.db.rows("SELECT id,mode,code FROM actions WHERE status IN ('ready','rollback_ready') ORDER BY created_at,id LIMIT 50"):
        if row['mode'] == 'live' and CATALOGUE[row['code']].adapter != 'internal' and not allow_live:
            continue
        try:
            result = rs.executor.run(actor, row['id'])
            completed.append(result['id'])
            save_report(rs, result['alert_id'])
        except ConflictError:
            continue
    return completed


def status(rs):
    workers = rs.db.rows('SELECT * FROM web_worker')
    for worker in workers:
        worker['online'] = time.time() - worker['heartbeat'] < 15
    return {'controls': control.read(rs.db), 'workers': workers,
            'queues': rs.db.rows('SELECT status,COUNT(*) AS count FROM alerts GROUP BY status'),
            'action_counts': rs.db.rows('SELECT status,COUNT(*) AS count FROM actions GROUP BY status'),
            'host_id': rs.settings['local_host_id'], 'hostname': socket.gethostname(), 'model': rs.settings['ollama_model']}
