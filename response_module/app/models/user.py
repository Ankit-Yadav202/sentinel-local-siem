"""Authenticated principal. Construct through Authentication.authenticate()."""

from dataclasses import dataclass


@dataclass(frozen=True)
class User:
    username: str
    role: str
    token_hash: str
