"""Login, logout and session check."""

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel

from app.core.auth import COOKIE_NAME, current_user, throttle
from app.core.config import settings
from app.core.passwords import DUMMY_HASH, verify_password
from app.db import ScanDB, normalize_username

router = APIRouter(prefix="/api")


class LoginRequest(BaseModel):
    username: str
    password: str


def _db(request: Request) -> ScanDB:
    db: ScanDB = request.app.state.db
    return db


@router.post("/login", status_code=204)
def login(body: LoginRequest, request: Request, response: Response) -> None:
    db = _db(request)
    if db.count_users() == 0:
        raise HTTPException(
            503,
            "No accounts exist yet: set PANOPTICON_ADMIN_USER and PANOPTICON_ADMIN_PASSWORD "
            "in .env and restart.",
        )
    name = normalize_username(body.username)
    key = (request.client.host if request.client else "?", name)
    if wait := throttle.retry_after(key):
        raise HTTPException(
            429,
            f"Too many failed attempts. Try again in {wait // 60 + 1} min.",
            headers={"Retry-After": str(wait)},
        )
    stored = db.password_hash(name)
    # Always run one hash check, so unknown usernames aren't revealed by response time
    ok = verify_password(body.password, stored or DUMMY_HASH) and stored is not None
    if not ok:
        throttle.failed(key)
        raise HTTPException(401, "Wrong username or password")
    throttle.succeeded(key)
    lifetime = timedelta(days=settings.session_days)
    session_id = db.create_session(name, lifetime)
    response.set_cookie(
        COOKIE_NAME,
        session_id,
        max_age=int(lifetime.total_seconds()),
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path="/",
    )


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response) -> None:
    if session_id := request.cookies.get(COOKIE_NAME):
        _db(request).delete_session(session_id)
    response.delete_cookie(
        COOKIE_NAME, httponly=True, secure=settings.cookie_secure, samesite="strict", path="/"
    )


@router.get("/me")
def me(user: Annotated[str, Depends(current_user)]) -> dict[str, str]:
    return {"user": user}
