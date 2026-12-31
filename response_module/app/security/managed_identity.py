"""Optional application identity store for a teammate's Python authentication layer.

These are NOT Linux/Windows accounts. A consuming application must call check_token()
on every protected operation for response controls to take effect.
"""

import json
import time
import uuid

from app.errors import AuthorizationError, ConflictError, ValidationError
from app.security.authorization import require
from app.security.secrets import check_password, hash_password, new_token, token_hash
from app.utils import canonical, identifier


class ManagedIdentity:
    def __init__(self, db):
        self.db = db

    def create(self, actor, username, password, roles):
        require(self.db, actor, "admin")
        identifier(username, "username")
        if not isinstance(roles, list) or len(roles) > 20:
            raise ValidationError("roles must be a list of at most 20 identifiers")
        roles = sorted(set(identifier(role, "role") for role in roles))
        hashed = hash_password(password)
        state = {"locked": False, "disabled": False, "reset_required": False, "roles": roles}
        with self.db.transaction() as conn:
            if conn.execute("SELECT 1 FROM managed_identities WHERE username=?", (username,)).fetchone():
                raise ConflictError("Managed identity already exists")
            conn.execute("INSERT INTO managed_identities VALUES(?,?,?,0)", (username, hashed, canonical(state)))
            self.db.audit(conn, actor.username, "identity.created", username)
        return {"username": username, **state}

    def issue(self, username, password, kind="session", ttl=3600):
        if kind not in {"session", "api_key"} or type(ttl) is not int or not 60 <= ttl <= 86400:
            raise ValidationError("Invalid credential kind or TTL")
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM managed_identities WHERE username=?", (username,)).fetchone()
            if not row or not check_password(password, row["password_hash"]):
                raise AuthorizationError("Invalid target identity credentials")
            state = json.loads(row["state"])
            if any(state[x] for x in ("locked", "disabled", "reset_required")):
                raise AuthorizationError("Identity is locked, disabled, or requires a password reset")
            token = new_token()
            cred_id = ("ses-" if kind == "session" else "key-") + uuid.uuid4().hex
            conn.execute("INSERT INTO managed_credentials VALUES(?,?,?,?,0,?)",
                         (cred_id, username, kind, token_hash(token), time.time() + ttl))
            conn.execute("UPDATE managed_identities SET version=version+1 WHERE username=?", (username,))
            self.db.audit(conn, username, "identity.credential_issued", cred_id, {"kind": kind})
        return {"id": cred_id, "token": token, "expires_in": ttl}

    def check_token(self, token, required_role=None):
        row = self.db.one("SELECT c.id,c.username,c.revoked,c.expires,i.state FROM managed_credentials c "
                          "JOIN managed_identities i ON i.username=c.username WHERE c.token_hash=?", (token_hash(token),))
        if not row or row["revoked"] or row["expires"] <= time.time():
            raise AuthorizationError("Credential is revoked, expired or invalid")
        state = json.loads(row["state"])
        if any(state[x] for x in ("locked", "disabled", "reset_required")):
            raise AuthorizationError("Identity is restricted")
        if required_role and required_role not in state["roles"]:
            raise AuthorizationError("Identity lacks the required role")
        return {"username": row["username"], "credential_id": row["id"], "roles": state["roles"]}

    def change_password(self, username, old_password, new_password):
        hashed = hash_password(new_password)
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM managed_identities WHERE username=?", (username,)).fetchone()
            if not row or not check_password(old_password, row["password_hash"]):
                raise AuthorizationError("Invalid target identity credentials")
            state = json.loads(row["state"])
            if state["locked"] or state["disabled"]:
                raise AuthorizationError("Identity is restricted")
            state["reset_required"] = False
            conn.execute("UPDATE managed_identities SET password_hash=?,state=?,version=version+1 WHERE username=?",
                         (hashed, canonical(state), username))
            conn.execute("UPDATE managed_credentials SET revoked=1 WHERE username=?", (username,))
            self.db.audit(conn, username, "identity.password_changed", username)
