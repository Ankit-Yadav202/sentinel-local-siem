"""Local-host-only OS adapters layered over the original response registry."""
import datetime
import getpass
import hashlib
import json
import os
import platform
import re
from pathlib import Path
from app.actions.registry import Registry
from app.actions.endpoint.native import NativeEndpointAdapter
from app.actions.process_runner import run_bounded
from app.errors import AdapterError, ConflictError
from app.models.action import CATALOGUE
from app.utils import canonical, digest
from api import control

ACCOUNT_CODES = {'IAM-01', 'IAM-02', 'IAM-03', 'IAM-05', 'IAM-06', 'IAM-07'}
WINDOWS_CODES = ACCOUNT_CODES | {'NET-01', 'NET-02', 'NET-05', 'END-01', 'END-04', 'END-06'}


def local_evidence(db, settings, action):
    row = db.one('SELECT payload FROM alerts WHERE id=?', (action['alert_id'],))
    payload = json.loads(row['payload']) if row else {}
    if payload.get('entities', {}).get('host_id') != settings['local_host_id']:
        raise AdapterError('Live target actions require matching local-host evidence on the alert')
    if payload.get('metadata', {}).get('simulation'):
        raise AdapterError('Simulation evidence cannot authorize live target actions')
    return payload


class LinuxAccounts:
    name = 'linux_os_accounts'

    def __init__(self, db, settings):
        self.db, self.settings = db, settings

    def run(self, binary, *args):
        # Fixed absolute executable names. No shell, arbitrary scripts or passwords.
        return run_bounded([binary, *args], '', self.settings['adapter_timeout_seconds']).strip()

    def inspect(self, name, role=None):
        import pwd
        import grp
        # Read only local /etc/passwd identities; never silently mutate LDAP/AD users.
        rows = [line.split(':') for line in Path('/etc/passwd').read_text().splitlines()]
        local = next((p for p in rows if p[0] == name), None)
        if not local:
            raise AdapterError('Local OS account does not exist')
        uid, gid = int(local[2]), int(local[3])
        protected = {pwd.getpwuid(os.getuid()).pw_name, os.environ.get('SUDO_USER', ''), 'nobody'}
        if uid < 1000 or uid == 65534 or name in protected:
            raise AdapterError('System, current operator and built-in accounts are protected')
        try:
            shadow = next(p for p in (line.split(':') for line in Path('/etc/shadow').read_text().splitlines()) if p[0] == name)
        except (OSError, StopIteration) as exc:
            raise AdapterError('Cannot inspect local shadow state; a separately authorized OS worker is required') from exc
        password = shadow[1]
        # Receipts contain only a digest, never a reusable password hash.
        result = {'uid': uid, 'gid': gid, 'locked': password.startswith(('!', '*')),
                  'can_unlock': bool(password.lstrip('!')) and not password.lstrip('!').startswith('*'),
                  'password_digest': hashlib.sha256(password.lstrip('!').encode()).hexdigest(),
                  'expire': shadow[7] or '-1', 'last_change': shadow[2] or '-1'}
        if role:
            group = grp.getgrnam(role)
            if group.gr_gid == gid:
                raise AdapterError('Cannot remove a primary group')
            result['role_member'] = name in group.gr_mem
            result['role_gid'] = group.gr_gid
        return result

    def sessions(self, target):
        raw = self.run('/usr/bin/loginctl', 'list-sessions', '--no-legend', '--no-pager')
        return [p[0] for line in raw.splitlines() if len(p := line.split()) >= 3 and p[2] == target]

    def prepare(self, action):
        local_evidence(self.db, self.settings, action)
        target = action['target']
        if target not in control.read(self.db)['allowed_accounts'] or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]{0,63}\$?', target):
            raise AdapterError('Account is outside explicit scope or has an unsupported local name')
        state = self.inspect(target, action['parameters'].get('role'))
        if action['code'] == 'IAM-02' and not state['can_unlock']:
            raise AdapterError('Unlock would create a passwordless or unusable account')
        if action['code'] == 'IAM-03':
            state['sessions'] = self.sessions(target)
        return state

    def apply(self, action, receipt):
        target, code = action['target'], action['code']
        current = self.inspect(target, action['parameters'].get('role'))
        if current != {k: v for k, v in receipt.items() if k != 'sessions'}:
            raise ConflictError('Account changed after preparation; inspect before retrying')
        if code in {'IAM-01', 'IAM-02'}:
            self.run('/usr/sbin/usermod', '--lock' if code == 'IAM-01' else '--unlock', target)
        elif code == 'IAM-05':
            self.run('/usr/sbin/usermod', '--expiredate', '1970-01-02', target)
        elif code == 'IAM-06':
            self.run('/usr/bin/chage', '--lastday', '0', target)
        elif code == 'IAM-07' and receipt['role_member']:
            self.run('/usr/bin/gpasswd', '--delete', target, action['parameters']['role'])
        elif code == 'IAM-03':
            self.run('/usr/bin/loginctl', 'terminate-user', target)
        return {'os_account': target, 'operation': code, 'scope': 'local account; password lock does not revoke SSH keys or existing sessions'}

    def verify(self, action, receipt, rollback=False):
        current = self.inspect(action['target'], action['parameters'].get('role'))
        code = action['code']
        if current['uid'] != receipt['uid']:
            return {'verified': False}
        if code in {'IAM-01', 'IAM-02'}:
            ok = current['locked'] == (receipt['locked'] if rollback else code == 'IAM-01')
        elif code == 'IAM-05':
            ok = current['expire'] == (receipt['expire'] if rollback else '1')
        elif code == 'IAM-06':
            ok = current['last_change'] == '0'
        elif code == 'IAM-07':
            ok = current['role_member'] == (receipt['role_member'] if rollback else False)
        else:
            ok = not self.sessions(action['target'])
        return {'verified': ok, 'local_account': action['target']}

    def rollback(self, action, receipt):
        current = self.inspect(action['target'], action['parameters'].get('role'))
        if current['uid'] != receipt['uid'] or current['password_digest'] != receipt['password_digest']:
            raise ConflictError('Account identity or password changed; automatic restoration refused')
        if not self.verify(action, receipt)['verified']:
            raise ConflictError('Account no longer matches the action postcondition')
        code, target = action['code'], action['target']
        if code in {'IAM-01', 'IAM-02'}:
            self.run('/usr/sbin/usermod', '--lock' if receipt['locked'] else '--unlock', target)
        elif code == 'IAM-05':
            self.run('/usr/sbin/usermod', '--expiredate', receipt['expire'], target)
        elif code == 'IAM-07' and receipt['role_member']:
            self.run('/usr/bin/gpasswd', '--add', target, action['parameters']['role'])
        else:
            if code not in {'IAM-07'}:
                raise AdapterError('Action is not reversible')
        return {'restored': target}


class WindowsAdapter:
    name = 'windows_local_os'

    def __init__(self, db, settings):
        self.db, self.settings = db, settings

    def call(self, phase, action, receipt=None):
        script = Path(__file__).with_name('windows_adapter.ps1')
        system_root = Path(os.environ.get('SystemRoot', r'C:\Windows'))
        executable = system_root / 'System32/WindowsPowerShell/v1.0/powershell.exe'
        payload = {'phase': phase, 'code': action['code'], 'target': action['target'],
                   'parameters': action['parameters'], 'receipt': receipt, 'action_id': action['id']}
        result = json.loads(run_bounded([str(executable), '-NoProfile', '-NonInteractive', '-File', str(script)],
                                       canonical(payload), self.settings['adapter_timeout_seconds']))
        if not result.get('ok'):
            raise AdapterError(result.get('error', 'Windows action failed'))
        return result['data']

    def prepare(self, action):
        local_evidence(self.db, self.settings, action)
        state = control.read(self.db)
        if action['code'] in ACCOUNT_CODES and action['target'] not in state['allowed_accounts']:
            raise AdapterError('OS account is outside configured scope')
        if action['code'] in {'END-04', 'END-06'} and action['target'] not in state['allowed_services']:
            raise AdapterError('Service is outside configured scope')
        result = self.call('prepare', action)
        if action['code'] == 'END-01' and result['path'] not in state['allowed_process_executables']:
            raise AdapterError('Process executable is outside configured scope')
        return result

    def apply(self, action, receipt):
        return self.call('apply', action, receipt)

    def verify(self, action, receipt, rollback=False):
        return self.call('verify_rollback' if rollback else 'verify', action, receipt)

    def rollback(self, action, receipt):
        return self.call('rollback', action, receipt)


class LocalRegistry(Registry):
    def adapter(self, action):
        adapter, fingerprint = self._adapter(action)
        if action['mode'] == 'live' and CATALOGUE[action['code']].adapter != 'internal':
            adapter = HostBoundAdapter(adapter, self.db, self.settings)
        return adapter, fingerprint

    def _adapter(self, action):
        code = action['code']
        if action['mode'] != 'live' or CATALOGUE[code].adapter == 'internal':
            return super().adapter(action)
        if code in {'IAM-04', 'IAM-08'}:
            raise AdapterError('Generic OS accounts have no application session/API-key revocation API; no connector configured')
        if platform.system() == 'Windows' and code == 'IAM-03':
            raise AdapterError('Windows logon-session termination adapter is not available')
        if platform.system() == 'Windows' and code in WINDOWS_CODES:
            return WindowsAdapter(self.db, self.settings), digest({'provider': 'windows_local_os', 'v': 1, 'host': self.settings['local_host_id']})
        if platform.system() == 'Linux' and code in ACCOUNT_CODES:
            return LinuxAccounts(self.db, self.settings), digest({'provider': 'linux_os_accounts', 'v': 1, 'host': self.settings['local_host_id']})
        if platform.system() == 'Windows' and code != 'END-05':
            raise AdapterError('No native Windows adapter is configured for this action')
        return super().adapter(action)

    def capabilities(self):
        items = super().capabilities()
        for item in items:
            item['auto_eligible'] = item['code'] in control.AUTO_ELIGIBLE
            item['platform'] = platform.system()
            item['requires_configuration'] = item['live_provider'] != 'internal'
        return items


class HostBoundAdapter:
    def __init__(self, adapter, db, settings):
        self.adapter, self.db, self.settings = adapter, db, settings
        self.name = adapter.name

    def __getattr__(self, name): return getattr(self.adapter, name)

    def prepare(self, action):
        local_evidence(self.db, self.settings, action)
        return self.adapter.prepare(action)
