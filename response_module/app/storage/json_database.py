"""Compatibility adapter: JSON is authoritative; SQL exists only in memory.

Keeping the original parameterised queries preserves the response state machine
and its constraints without persisting a database. One OS file lock surrounds
each complete transaction. On failure, the previous JSON snapshot stays intact.
"""
import contextlib
import json
import sqlite3
import threading
from app.storage.json_file import JsonFile, file_lock, encoded
from app.utils import digest, canonical, now
from app.errors import ConflictError

EXTRA_SCHEMA = '''
CREATE TABLE IF NOT EXISTS web_control(id INTEGER PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS web_worker(name TEXT PRIMARY KEY,heartbeat REAL,state TEXT,detail TEXT);
CREATE TABLE IF NOT EXISTS web_reports(id TEXT PRIMARY KEY,alert_id TEXT NOT NULL,created_at TEXT,payload TEXT NOT NULL);
'''
_local = threading.local()


class JsonDatabase:
    def __init__(self, settings):
        self.path = settings.data / 'response.json'
        self.file = JsonFile(self.path, {'tables': {}})

    def _connection(self, data):
        from app.storage.json_schema import SCHEMA
        conn = sqlite3.connect(':memory:', isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.executescript(SCHEMA + EXTRA_SCHEMA)
        names = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if set(data) != {'tables'} or not isinstance(data['tables'], dict) or set(data['tables']) - names:
            conn.close(); raise ConflictError('Unexpected JSON response schema')
        for name, rows in data['tables'].items():
            columns = [r['name'] for r in conn.execute(f'PRAGMA table_info("{name}")')]
            if not isinstance(rows, list): raise ConflictError('Invalid JSON rows')
            for row in rows:
                if set(row) != set(columns): raise ConflictError('Invalid JSON row fields')
                conn.execute(f'INSERT INTO "{name}" ({",".join(columns)}) VALUES({",".join("?" for _ in columns)})', [row[c] for c in columns])
        # Load parent/child tables in canonical JSON order with enforcement
        # temporarily off, then validate all references before the connection
        # is exposed to callers.  This supports a stable, sorted JSON dump.
        conn.execute('PRAGMA foreign_keys=ON')
        if conn.execute('PRAGMA foreign_key_check').fetchone():
            conn.close(); raise ConflictError('JSON response references are inconsistent')
        conn.execute("INSERT OR IGNORE INTO metadata VALUES('schema_version','1')")
        return conn

    @staticmethod
    def _dump(conn):
        names = [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY rowid")]
        return {'tables': {name: [dict(row) for row in conn.execute(f'SELECT * FROM "{name}"')] for name in names}}

    @contextlib.contextmanager
    def connect(self):
        key = str(self.path)
        active = getattr(_local, 'active', {})
        if key in active:
            yield active[key]
            return
        with file_lock(self.file.lock_path):
            conn = self._connection(self.file._load()['data'])
            try: yield conn
            finally: conn.close()

    @contextlib.contextmanager
    def transaction(self):
        key = str(self.path)
        active = getattr(_local, 'active', {})
        _local.active = active
        if key in active:
            # SQL savepoints preserve the expected nested rollback boundary.
            conn = active[key]
            conn.execute('SAVEPOINT nested_json')
            try: yield conn
            except BaseException:
                conn.execute('ROLLBACK TO nested_json');conn.execute('RELEASE nested_json');raise
            else: conn.execute('RELEASE nested_json')
            return
        with self.file.edit() as data:
            conn = self._connection(data)
            active[key] = conn
            conn.execute('BEGIN')
            try:
                yield conn
                conn.commit()
                data.clear(); data.update(self._dump(conn))
            except BaseException:
                conn.rollback(); raise
            finally:
                del active[key];conn.close()

    def rows(self, sql, args=()):
        with self.connect() as conn: return [dict(r) for r in conn.execute(sql, args)]

    def one(self, sql, args=()):
        rows=self.rows(sql,args)
        return rows[0] if rows else None

    @staticmethod
    def audit(conn, actor, event, object_id, details=None):
        previous=conn.execute('SELECT hash FROM audit ORDER BY seq DESC LIMIT 1').fetchone()
        previous=previous[0] if previous else '0'*64
        row={'created_at':now(),'actor':actor,'event':event,'object_id':object_id,'details':details or {},'prev_hash':previous}
        conn.execute('INSERT INTO audit(created_at,actor,event,object_id,details,prev_hash,hash) VALUES(?,?,?,?,?,?,?)',
            (row['created_at'],actor,event,object_id,canonical(row['details']),previous,digest(row)))

    def verify_audit(self):
        previous='0'*64;rows=self.rows('SELECT * FROM audit ORDER BY seq')
        for row in rows:
            expected=digest({k:json.loads(row[k]) if k=='details' else row[k] for k in ('created_at','actor','event','object_id','details','prev_hash')})
            if row['prev_hash']!=previous or row['hash']!=expected:return {'valid':False,'failed_sequence':row['seq']}
            previous=row['hash']
        return {'valid':True,'records':len(rows),'head':previous}

    def backup(self,destination): return self.file.backup(destination)
