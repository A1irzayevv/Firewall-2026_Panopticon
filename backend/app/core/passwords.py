"""Password hashing with scrypt (standard library, memory-hard). Format: scrypt$n$r$p$salt$hash."""

import base64
import hashlib
import hmac
import secrets

N, R, P = 2**14, 8, 1
SALT_BYTES = 16
KEY_BYTES = 32
MIN_PASSWORD_LENGTH = 10


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(SALT_BYTES)
    key = hashlib.scrypt(password.encode(), salt=salt, n=N, r=R, p=P, dklen=KEY_BYTES)
    return f"scrypt${N}${R}${P}${_b64(salt)}${_b64(key)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt_b64, key_b64 = stored.split("$")
        if algo != "scrypt":
            return False
        expected = base64.b64decode(key_b64)
        key = hashlib.scrypt(
            password.encode(),
            salt=base64.b64decode(salt_b64),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(expected),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(key, expected)


# Checked when a username doesn't exist, so a wrong username takes as long as a wrong password
DUMMY_HASH = hash_password(secrets.token_hex(16))


def is_valid_hash(stored: str) -> bool:
    """True if stored has the format hash_password produces (it checks no password)."""
    try:
        algo, n, r, p, salt_b64, key_b64 = stored.split("$")
        return (
            algo == "scrypt"
            and min(int(n), int(r), int(p)) > 0
            and len(base64.b64decode(salt_b64, validate=True)) >= SALT_BYTES
            and len(base64.b64decode(key_b64, validate=True)) >= KEY_BYTES
        )
    except (ValueError, TypeError):
        return False


def password_problem(password: str) -> str | None:
    """Why a new password is unacceptable, or None."""
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters"
    return None
