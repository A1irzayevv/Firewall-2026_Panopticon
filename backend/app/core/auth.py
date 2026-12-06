"""Username/password authentication with server-side sessions.

The browser holds only a random session id (HttpOnly cookie); the database stores its hash.
Scans belong to the username that started them.
"""

import logging
import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request

from app.core.config import settings
from app.core.passwords import hash_password, is_valid_hash, password_problem, verify_password
from app.db import ScanDB

log = logging.getLogger(__name__)

COOKIE_NAME = "panopticon_session"


def _db(request: Request) -> ScanDB:
    db: ScanDB = request.app.state.db
    return db


def current_user(request: Request) -> str:
    """FastAPI dependency: the logged-in username, or 401."""
    session_id = request.cookies.get(COOKIE_NAME)
    user = _db(request).session_user(session_id) if session_id else None
    if user is None:
        raise HTTPException(401, "Not logged in")
    return user


class LoginThrottle:
    """Slow down password guessing: too many failures for one user from one address -> 429."""

    def __init__(self, max_failures: int = 5, window_s: float = 15 * 60) -> None:
        self.max_failures = max_failures
        self.window_s = window_s
        self._failures: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _recent(self, key: tuple[str, str], now: float) -> deque[float]:
        q = self._failures[key]
        while q and now - q[0] > self.window_s:
            q.popleft()
        return q

    def retry_after(self, key: tuple[str, str]) -> int | None:
        """Seconds until another attempt is allowed, or None if allowed now."""
        now = time.monotonic()
        with self._lock:
            q = self._recent(key, now)
            if len(q) < self.max_failures:
                return None
            return max(1, int(self.window_s - (now - q[0])))

    def failed(self, key: tuple[str, str]) -> None:
        with self._lock:
            q = self._recent(key, time.monotonic())
            q.append(time.monotonic())

    def succeeded(self, key: tuple[str, str]) -> None:
        with self._lock:
            self._failures.pop(key, None)


throttle = LoginThrottle()


def ensure_admin(db: ScanDB) -> None:
    """Create the admin from .env, or update its password to match.

    The password comes from PANOPTICON_ADMIN_PASSWORD_HASH (preferred: .env then holds no
    password) or PANOPTICON_ADMIN_PASSWORD.
    """
    name, password, wanted_hash = (
        settings.admin_user,
        settings.admin_password,
        settings.admin_password_hash,
    )
    if not name and not password and not wanted_hash:
        if db.count_users() == 0:
            log.warning(
                "No user accounts exist. Set PANOPTICON_ADMIN_USER and "
                "PANOPTICON_ADMIN_PASSWORD_HASH in .env, then restart."
            )
        return
    if not name or not (password or wanted_hash):
        log.error(
            "Set PANOPTICON_ADMIN_USER and PANOPTICON_ADMIN_PASSWORD_HASH "
            "(or PANOPTICON_ADMIN_PASSWORD); admin not created"
        )
        return
    if password and wanted_hash:
        log.error(
            "Set only one of PANOPTICON_ADMIN_PASSWORD_HASH and PANOPTICON_ADMIN_PASSWORD; "
            "admin not changed"
        )
        return
    if wanted_hash and not is_valid_hash(wanted_hash):
        log.error(
            "PANOPTICON_ADMIN_PASSWORD_HASH is not a valid password hash; admin not changed. "
            "Generate one with `python -m app.users hash` and keep the single quotes around it "
            "in .env (without them, Docker Compose drops the parts after each $)."
        )
        return
    if password and (problem := password_problem(password)):
        log.error("Admin account not created: %s", problem)
        return

    stored = db.password_hash(name)
    if stored is None:
        try:
            created = db.create_user(name, wanted_hash or hash_password(password))
        except ValueError as e:
            log.error("Admin account not created: %s", e)
            return
        log.info("Created admin account '%s'", created)
    elif wanted_hash and stored != wanted_hash:
        db.set_password(name, wanted_hash)
        log.info("Updated the admin password from PANOPTICON_ADMIN_PASSWORD_HASH")
    elif password and not verify_password(password, stored):
        db.set_password(name, hash_password(password))
        log.info("Updated the admin password from PANOPTICON_ADMIN_PASSWORD")
