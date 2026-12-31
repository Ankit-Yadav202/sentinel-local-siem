"""Transactional response controls for ManagedIdentity only."""

import json

from app.errors import AdapterError, ConflictError
from app.utils import canonical


class ManagedIdentityAdapter:
    name = "managed_identity"

    def __init__(self, db, settings):
        self.db, self.settings = db, settings

    def prepare(self, action):
        code, target = action["code"], action["target"]
        credentials = []
        if code in {"IAM-04", "IAM-08"}:
            kind = "session" if code == "IAM-04" else "api_key"
            item = self.db.one("SELECT id,username FROM managed_credentials WHERE id=? AND kind=?", (target, kind))
            if not item:
                raise AdapterError("Managed credential not found; configure a plugin for external identity providers")
            username = item["username"]
            credentials = [target]
        else:
            username = target
        if username.casefold() in {x.casefold() for x in self.settings.policy["protected_users"]}:
            raise AdapterError("Credential belongs to a protected account")
        row = self.db.one("SELECT state,version FROM managed_identities WHERE username=?", (username,))
        if not row:
            raise AdapterError("Managed identity not found; OS and external accounts require a configured adapter")
        before = json.loads(row["state"])
        after = json.loads(row["state"])
        if code in {"IAM-01", "IAM-02"}:
            after["locked"] = code == "IAM-01"
        elif code == "IAM-05":
            after["disabled"] = True
        elif code == "IAM-06":
            after["reset_required"] = True
        elif code == "IAM-07":
            role = action["parameters"]["role"]
            if role not in after["roles"]:
                raise AdapterError("Identity does not hold this role")
            after["roles"].remove(role)
        return {"username": username, "before": before, "after": after,
                "version": row["version"], "credentials": credentials}

    def apply(self, action, receipt):
        with self.db.transaction() as conn:
            changed = conn.execute("UPDATE managed_identities SET state=?,version=version+1 WHERE username=? AND version=?",
                                   (canonical(receipt["after"]), receipt["username"], receipt["version"])).rowcount
            if changed != 1:
                raise ConflictError("Identity changed after preparation")
            if action["code"] == "IAM-03":
                conn.execute("UPDATE managed_credentials SET revoked=1 WHERE username=? AND kind='session'", (receipt["username"],))
            for cred_id in receipt["credentials"]:
                conn.execute("UPDATE managed_credentials SET revoked=1 WHERE id=?", (cred_id,))
        return {"managed_identity": receipt["username"], "scope": "applications using ManagedIdentity.check_token"}

    def verify(self, action, receipt, rollback=False):
        row = self.db.one("SELECT state,version FROM managed_identities WHERE username=?", (receipt["username"],))
        expected = receipt["before"] if rollback else receipt["after"]
        version = receipt["version"] + (2 if rollback else 1)
        ok = bool(row and json.loads(row["state"]) == expected and row["version"] == version)
        if not rollback:
            if action["code"] == "IAM-03":
                ok = ok and not self.db.one("SELECT 1 FROM managed_credentials WHERE username=? AND kind='session' AND revoked=0",
                                             (receipt["username"],))
            for cred_id in receipt["credentials"]:
                item = self.db.one("SELECT revoked FROM managed_credentials WHERE id=?", (cred_id,))
                ok = ok and bool(item and item["revoked"])
        return {"verified": bool(ok), "scope": "managed application identities"}

    def rollback(self, action, receipt):
        with self.db.transaction() as conn:
            changed = conn.execute("UPDATE managed_identities SET state=?,version=version+1 WHERE username=? AND version=? AND state=?",
                                   (canonical(receipt["before"]), receipt["username"], receipt["version"] + 1,
                                    canonical(receipt["after"]))).rowcount
            if changed != 1:
                raise ConflictError("Identity changed; rollback refused")
        return {"restored": True}
