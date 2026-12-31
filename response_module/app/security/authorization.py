"""Revalidate stored sessions at every public operation."""

import time

from app.errors import AuthorizationError


def require(db, actor, minimum="viewer"):
    if actor is None:
        raise AuthorizationError("Authentication required")
    row = db.one("SELECT u.username,u.role FROM users u JOIN sessions s ON s.username=u.username "
                 "WHERE s.token_hash=? AND s.expires>? AND u.disabled=0",
                 (actor.token_hash, time.time()))
    levels = {"viewer": 0, "analyst": 1, "admin": 2}
    if (not row or row["username"] != actor.username or row["role"] != actor.role
            or levels[row["role"]] < levels[minimum]):
        raise AuthorizationError(f"An active {minimum} session is required")
