"""Atomic controls share the response JSON journal's lock with dispatch.

No settings supplied by the LLM are accepted here.
"""
import copy
import ipaddress
import json
import time
from app.errors import ConflictError, ValidationError
from app.models.action import CATALOGUE
from app.utils import canonical, now

AUTO_ELIGIBLE = {'NET-01', 'NET-03', 'NET-05', 'NET-06', 'NET-08', 'IAM-01', 'IAM-05',
                 'END-05', 'INC-01', 'INC-02', 'INC-03', 'INC-04', 'INC-07', 'NOT-01', 'NOT-02', 'NOT-04'}
DEFAULTS = {
    'revision': 1, 'ai_enabled': True, 'response_enabled': True, 'mode': 'simulation',
    'minimum_confidence': 0.90, 'auto_actions': [], 'grant_expires': 0,
    'allowed_cidrs': [], 'allowed_accounts': [], 'allowed_services': [],
    'allowed_process_executables': [], 'allowed_quarantine_roots': [],
}


def init(db):
    with db.transaction() as conn:
        conn.execute('CREATE TABLE IF NOT EXISTS web_control(id INTEGER PRIMARY KEY, value TEXT NOT NULL)')
        conn.execute('INSERT OR IGNORE INTO web_control VALUES(1,?)', (canonical(DEFAULTS),))
        conn.execute('CREATE TABLE IF NOT EXISTS web_worker(name TEXT PRIMARY KEY, heartbeat REAL, state TEXT, detail TEXT)')
        conn.execute('CREATE TABLE IF NOT EXISTS web_reports(id TEXT PRIMARY KEY, alert_id TEXT NOT NULL, created_at TEXT, payload TEXT NOT NULL)')


def read(db, conn=None):
    row = conn.execute('SELECT value FROM web_control WHERE id=1').fetchone() if conn else db.one('SELECT value FROM web_control WHERE id=1')
    return json.loads(row['value'])


def change(db, actor, data):
    if not isinstance(data, dict) or set(data) - set(DEFAULTS) - {'reason'}:
        raise ValidationError('Unknown control fields')
    if not isinstance(data.get('reason'), str) or not 5 <= len(data['reason'].strip()) <= 1000:
        raise ValidationError('A settings-change reason of 5–1000 characters is required')
    with db.transaction() as conn:
        old = read(db, conn)
        if data.get('revision') != old['revision']:
            raise ConflictError('Settings changed in another session; reload before saving')
        new = {**old, **{k: v for k, v in data.items() if k not in {'reason', 'revision'}}}
        for key in ('ai_enabled', 'response_enabled'):
            if type(new[key]) is not bool:
                raise ValidationError(f'{key} must be boolean')
        if new['mode'] not in {'simulation', 'live'}:
            raise ValidationError('Invalid execution mode')
        if type(new['minimum_confidence']) not in {int, float} or not .85 <= new['minimum_confidence'] <= 1:
            raise ValidationError('Minimum model confidence must be 0.85–1 (not a calibrated probability)')
        if type(new['grant_expires']) not in {int, float} or not 0 <= new['grant_expires'] <= time.time() + 86400:
            raise ValidationError('Automatic-action grants may last at most 24 hours')
        for key in ('auto_actions', 'allowed_cidrs', 'allowed_accounts', 'allowed_services',
                    'allowed_process_executables', 'allowed_quarantine_roots'):
            if not isinstance(new[key], list) or len(new[key]) > 100 or not all(isinstance(v, str) and 0 < len(v) <= 2048 for v in new[key]):
                raise ValidationError(f'{key} must be an array of at most 100 non-empty strings')
            new[key] = list(dict.fromkeys(new[key]))
        if set(new['auto_actions']) - AUTO_ELIGIBLE:
            raise ValidationError('An irreversible, recovery, or isolation action cannot be granted automatic authority')
        for cidr in new['allowed_cidrs']:
            try:
                network = ipaddress.ip_network(cidr, strict=True)
                if network.prefixlen == 0:
                    raise ValueError()
            except ValueError as exc:
                raise ValidationError('Supply explicit, valid target CIDRs; /0 is not accepted') from exc
        from app.utils import identifier
        for key in ('allowed_accounts', 'allowed_services'):
            for value in new[key]:
                identifier(value, key)
                if value.startswith('-'):
                    raise ValidationError('Account/service names cannot start with a hyphen')
        if new['auto_actions'] and new['grant_expires'] <= time.time():
            raise ValidationError('Automatic actions require an unexpired time-limited grant')
        new['revision'] += 1
        conn.execute('UPDATE web_control SET value=? WHERE id=1', (canonical(new),))
        # Changes revoke previously queued AI authority instead of silently authorizing old proposals.
        authority_changed = any(new[k] != old[k] for k in new if k != 'revision')
        if authority_changed:
            ids = conn.execute("SELECT id FROM actions WHERE origin='ai' AND status IN ('ready','pending_approval')").fetchall()
            for row in ids:
                conn.execute("UPDATE actions SET status='cancelled',error='AI authority changed; review a new manual request',updated_at=? WHERE id=?", (now(), row[0]))
                conn.execute("UPDATE approvals SET status='cancelled' WHERE action_id=? AND status IN ('pending','approved')", (row[0],))
        db.audit(conn, actor, 'controls.changed', str(new['revision']), {'before': old, 'after': new, 'reason': data['reason']})
    return new


class IntegratedPolicy:
    def __init__(self, db, settings):
        self.db, self.settings = db, settings
        self.revision = read(db)['revision']

    def evaluate(self, code, target, parameters, origin, confidence, mode):
        from app.response.policy_engine import PolicyEngine
        state = read(self.db)
        if origin == 'ai' and state['revision'] != self.revision:
            return 'denied', 'Controls changed during inference; stale AI proposals are not authorized'
        if origin == 'ai' and not state['ai_enabled']:
            return 'denied', 'AI is disconnected'
        if not state['response_enabled']:
            return 'denied', 'Response execution is paused'
        snapshot = copy.copy(self.settings)
        snapshot.policy = copy.deepcopy(self.settings.policy)
        snapshot.policy['allowed_live_cidrs'] = state['allowed_cidrs']
        snapshot.policy['allowed_services'] = state['allowed_services']
        snapshot.policy['minimum_ai_confidence'] = state['minimum_confidence']
        # AI authority is an explicit web control.  The standalone response
        # module's internal auto list remains available to terminal/manual
        # operators, but it must not silently grant the model authority.
        if origin == 'ai':
            snapshot.policy['auto_internal_actions'] = []
            if (code in state['auto_actions'] and confidence >= state['minimum_confidence']
                    and time.time() < state['grant_expires']):
                snapshot.policy['auto_internal_actions'] = [code]
        outcome, reason = PolicyEngine(snapshot).evaluate(code, target, parameters, origin, confidence, mode)
        if outcome == 'denied':
            return outcome, reason
        if mode == 'live' and CATALOGUE[code].target == 'username' and target not in state['allowed_accounts']:
            return 'denied', 'OS account is outside the administrator-configured scope'
        if origin == 'ai' and code in state['auto_actions'] and confidence >= state['minimum_confidence'] and time.time() < state['grant_expires']:
            return 'ready', f"Explicit administrator grant, controls revision {state['revision']}"
        return outcome, reason


def guard(db, conn, action, rollback=False):
    state = read(db, conn)
    if not rollback and not state['response_enabled']:
        raise ConflictError('Response execution is paused')
    if action['origin'] == 'ai' and not rollback and not state['ai_enabled']:
        raise ConflictError('AI access was revoked')
    if action['mode'] == 'live' and state['mode'] != 'live':
        raise ConflictError('Live execution was disabled; switch back explicitly for live rollback')
    current = conn.execute('SELECT status FROM actions WHERE id=?', (action['id'],)).fetchone()
    if not current or current[0] in {'cancelled', 'denied'}:
        raise ConflictError('The request was cancelled or denied')


def heartbeat(db, name, state, detail=''):
    with db.transaction() as conn:
        conn.execute('INSERT OR REPLACE INTO web_worker VALUES(?,?,?,?)', (name, time.time(), state, detail[:1000]))
