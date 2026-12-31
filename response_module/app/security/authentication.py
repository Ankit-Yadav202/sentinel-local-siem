"""Operator authentication and expiring sessions, separate from target identities."""

import time

from app.errors import AuthorizationError, ConflictError, ValidationError
from app.models.user import User
from app.security.secrets import check_password, hash_password, new_token, token_hash
from app.utils import identifier, now

ROLES = {"admin", "analyst", "viewer"}
RESERVED_USERNAME_PREFIXES = ("web-", "service-")
RESERVED_USERNAMES = {"ai-worker"}


def _validate_public_username(username):
    """Keep internal delegated/service principals out of operator namespaces."""
    identifier(username, "username")
    normalized = username.casefold()
    if normalized in RESERVED_USERNAMES or normalized.startswith(RESERVED_USERNAME_PREFIXES):
        raise ValidationError("Username is reserved for an internal service account")


class Authentication:
    def __init__(self, db, settings):
        self.db, self.settings = db, settings

    def bootstrap(self, username, password):
        _validate_public_username(username)
        hashed = hash_password(password)
        with self.db.transaction() as conn:
            if conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
                raise ConflictError("Already initialized; use users-add with an administrator session")
            conn.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",
                         (username, hashed, "admin", now()))
            self.db.audit(conn, username, "operator.bootstrap", username)

    def add_user(self, actor, username, password, role):
        from app.security.authorization import require
        require(self.db, actor, "admin")
        _validate_public_username(username)
        if role not in ROLES:
            raise ValidationError("role must be admin, analyst, or viewer")
        hashed = hash_password(password)
        with self.db.transaction() as conn:
            if conn.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
                raise ConflictError("Operator already exists")
            conn.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",
                         (username, hashed, role, now()))
            self.db.audit(conn, actor.username, "operator.created", username, {"role": role})

    def login(self, username, password):
        identifier(username, "username")
        timestamp = time.time()
        with self.db.transaction() as conn:
            attempt = conn.execute("SELECT * FROM login_attempts WHERE username=?", (username,)).fetchone()
            if attempt and attempt["blocked_until"] > timestamp:
                raise AuthorizationError("Too many login failures; retry after the lockout period")
            user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            valid = bool(user and not user["disabled"] and check_password(password, user["password_hash"]))
            if not valid:
                failures = (attempt["failures"] if attempt and attempt["blocked_until"] == 0 else 0) + 1
                conn.execute("INSERT OR REPLACE INTO login_attempts VALUES(?,?,?)",
                             (username, failures, timestamp + 300 if failures >= 5 else 0))
                self.db.audit(conn, username, "login.failed", username)
            else:
                conn.execute("DELETE FROM login_attempts WHERE username=?", (username,))
                conn.execute("DELETE FROM sessions WHERE expires<?", (timestamp,))
                token = new_token()
                conn.execute("INSERT INTO sessions VALUES(?,?,?)",
                             (token_hash(token), username, timestamp + self.settings["session_ttl_seconds"]))
                self.db.audit(conn, username, "login.succeeded", username)
        if not valid:
            raise AuthorizationError("Invalid credentials")
        return token

    def authenticate(self, token):
        user = self.db.one("SELECT u.* FROM users u JOIN sessions s ON s.username=u.username "
                           "WHERE s.token_hash=? AND s.expires>? AND u.disabled=0", (token_hash(token), time.time()))
        if not user:
            raise AuthorizationError("Session expired or invalid; run login")
        return User(user["username"], user["role"], token_hash(token))

    def logout(self, actor):
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash=?", (actor.token_hash,))
            self.db.audit(conn, actor.username, "logout", actor.username)
