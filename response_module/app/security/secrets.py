"""Password hashing and token generation. No credentials in config files."""

import hashlib
import hmac
import secrets

from app.errors import ValidationError

ITERATIONS = 600_000


def hash_password(password):
    if not isinstance(password, str) or not 12 <= len(password) <= 1024:
        raise ValidationError("Passwords must contain 12 to 1024 characters")
    salt = secrets.token_hex(16)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), ITERATIONS)
    return f"pbkdf2_sha256${ITERATIONS}${salt}${key.hex()}"


def check_password(password, encoded):
    if not isinstance(password, str) or len(password) > 1024:
        return False
    try:
        algorithm, rounds, salt, expected = encoded.split("$")
        if algorithm != "pbkdf2_sha256" or not 100_000 <= int(rounds) <= 2_000_000:
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(rounds))
        return hmac.compare_digest(actual.hex(), expected)
    except (ValueError, TypeError, AttributeError):
        return False


def new_token():
    return secrets.token_urlsafe(48)


def token_hash(token):
    if not isinstance(token, str) or not 1 <= len(token) <= 4096:
        raise ValidationError("Token must be non-empty text of at most 4096 characters")
    return hashlib.sha256(token.encode()).hexdigest()
