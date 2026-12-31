"""Schema used by the in-memory response state machine.

The schema is never opened as a persistent database; json_database.py loads it
into a short-lived in-memory SQLite connection and writes authoritative JSON.
"""
SCHEMA = """
CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY,password_hash TEXT NOT NULL,
 role TEXT NOT NULL,disabled INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,username TEXT NOT NULL REFERENCES users(username),expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS login_attempts(username TEXT PRIMARY KEY,failures INTEGER NOT NULL,blocked_until REAL NOT NULL);
CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY,payload TEXT NOT NULL,digest TEXT NOT NULL,
 status TEXT NOT NULL,owner TEXT,lease_until REAL,analysis TEXT,error TEXT,created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS alerts_queue ON alerts(status,created_at);
CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY,alert_id TEXT UNIQUE NOT NULL REFERENCES alerts(id),
 severity TEXT NOT NULL,status TEXT NOT NULL,assignee TEXT,created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS incident_events(id INTEGER PRIMARY KEY AUTOINCREMENT,incident_id TEXT NOT NULL REFERENCES incidents(id),
 kind TEXT NOT NULL,payload TEXT NOT NULL,action_id TEXT,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS iocs(kind TEXT NOT NULL,value TEXT NOT NULL,incident_id TEXT NOT NULL REFERENCES incidents(id),
 blacklisted INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL,PRIMARY KEY(kind,value,incident_id));
CREATE TABLE IF NOT EXISTS actions(id TEXT PRIMARY KEY,alert_id TEXT NOT NULL REFERENCES alerts(id),
 request_key TEXT NOT NULL,code TEXT NOT NULL,target TEXT,parameters TEXT NOT NULL,reason TEXT NOT NULL,
 confidence REAL NOT NULL,origin TEXT NOT NULL,created_by TEXT NOT NULL,mode TEXT NOT NULL,
 status TEXT NOT NULL,policy_reason TEXT NOT NULL,resource_key TEXT NOT NULL,receipt TEXT,result TEXT,error TEXT,
 created_at TEXT NOT NULL,updated_at TEXT NOT NULL,UNIQUE(alert_id,request_key));
CREATE INDEX IF NOT EXISTS actions_queue ON actions(status,created_at);
CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY,action_id TEXT NOT NULL REFERENCES actions(id),
 purpose TEXT NOT NULL,status TEXT NOT NULL,requested_by TEXT NOT NULL,decided_by TEXT,
 reason TEXT,expires REAL NOT NULL,created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS approvals_action ON approvals(action_id,status);
CREATE TABLE IF NOT EXISTS resource_locks(resource_key TEXT PRIMARY KEY,action_id TEXT UNIQUE NOT NULL REFERENCES actions(id));
CREATE TABLE IF NOT EXISTS resource_versions(resource_key TEXT PRIMARY KEY,owner TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS effects(action_id TEXT PRIMARY KEY REFERENCES actions(id),receipt TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS simulation_state(resource_key TEXT PRIMARY KEY,payload TEXT NOT NULL,owner TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notifications(id TEXT PRIMARY KEY,incident_id TEXT NOT NULL REFERENCES incidents(id),
 kind TEXT NOT NULL,message TEXT NOT NULL,created_at TEXT NOT NULL,ack_by TEXT);
CREATE TABLE IF NOT EXISTS managed_identities(username TEXT PRIMARY KEY,password_hash TEXT NOT NULL,
 state TEXT NOT NULL,version INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS managed_credentials(id TEXT PRIMARY KEY,username TEXT NOT NULL REFERENCES managed_identities(username),
 kind TEXT NOT NULL,token_hash TEXT UNIQUE NOT NULL,revoked INTEGER NOT NULL DEFAULT 0,expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT,created_at TEXT NOT NULL,actor TEXT NOT NULL,
 event TEXT NOT NULL,object_id TEXT NOT NULL,details TEXT NOT NULL,prev_hash TEXT NOT NULL,hash TEXT NOT NULL);
"""

__all__ = ["SCHEMA"]
