"""Authentication (who are you) and authorization (whose scan is it)."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.auth import COOKIE_NAME
from tests.conftest import ALICE, BOB, PASSWORDS, login
from tests.test_report import make_result

PROTECTED = [
    ("GET", "/api/me"),
    ("GET", "/api/scans"),
    ("POST", "/api/scans"),
    ("GET", "/api/checks"),
    ("GET", "/api/samples"),
    ("POST", "/api/samples/DIVA.apk/scan"),
    ("GET", "/api/scans/abc123"),
    ("GET", "/api/scans/abc123/report.html"),
    ("GET", "/api/scans/abc123/report.pdf"),
]


def _seed_done(client: TestClient, owner: str) -> str:
    db = client.app.state.db  # type: ignore[attr-defined]
    scan_id: str = db.create("ab" * 32, owner=owner)
    db.update(scan_id, status="done", step="done", result=make_result())
    return scan_id


@pytest.mark.parametrize(("method", "path"), PROTECTED)
def test_protected_routes_need_login(anon_client: TestClient, method: str, path: str) -> None:
    assert anon_client.request(method, path).status_code == 401
    anon_client.cookies.set(COOKIE_NAME, "made-up-session-id")
    assert anon_client.request(method, path).status_code == 401


def test_health_is_public(anon_client: TestClient) -> None:
    assert anon_client.get("/api/health").json() == {"status": "ok"}


def test_login_sets_strict_httponly_cookie_with_a_random_session_id(
    anon_client: TestClient,
) -> None:
    r = anon_client.post("/api/login", json={"username": ALICE, "password": PASSWORDS[ALICE]})
    assert r.status_code == 204
    cookie = r.headers["set-cookie"].lower()
    assert f"{COOKIE_NAME}=" in cookie
    assert "httponly" in cookie and "secure" in cookie and "samesite=strict" in cookie
    assert PASSWORDS[ALICE] not in r.headers["set-cookie"]  # the cookie isn't the password
    assert anon_client.get("/api/me").json() == {"user": ALICE}


def test_username_is_case_insensitive(anon_client: TestClient) -> None:
    r = anon_client.post("/api/login", json={"username": " Alice ", "password": PASSWORDS[ALICE]})
    assert r.status_code == 204


def test_wrong_password_and_unknown_user_look_the_same(anon_client: TestClient) -> None:
    wrong = anon_client.post("/api/login", json={"username": ALICE, "password": "nope-nope-nope"})
    unknown = anon_client.post("/api/login", json={"username": "zed", "password": "nope-nope-nope"})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


def test_logout_ends_the_session_on_the_server(anon_client: TestClient) -> None:
    login(anon_client, ALICE)
    session_id = anon_client.cookies[COOKIE_NAME]
    assert anon_client.post("/api/logout").status_code == 204
    # Replaying the old cookie doesn't work: the session is gone, not just the cookie
    anon_client.cookies.set(COOKIE_NAME, session_id)
    assert anon_client.get("/api/me").status_code == 401


def test_repeated_failures_are_throttled(anon_client: TestClient) -> None:
    bad = {"username": ALICE, "password": "wrong-password-0"}
    codes = [anon_client.post("/api/login", json=bad).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]
    # Even the right password waits until the window passes
    good = {"username": ALICE, "password": PASSWORDS[ALICE]}
    r = anon_client.post("/api/login", json=good)
    assert r.status_code == 429 and "retry-after" in r.headers
    # Other users aren't locked out by someone guessing alice's password
    assert (
        anon_client.post(
            "/api/login", json={"username": BOB, "password": PASSWORDS[BOB]}
        ).status_code
        == 204
    )


def test_other_users_scans_are_invisible(anon_client: TestClient) -> None:
    scan_id = _seed_done(anon_client, ALICE)
    login(anon_client, ALICE)
    assert anon_client.get(f"/api/scans/{scan_id}").status_code == 200
    assert [s["id"] for s in anon_client.get("/api/scans").json()] == [scan_id]

    login(anon_client, BOB)
    # bob gets 404, not 403, so scan ids can't be probed
    assert anon_client.get(f"/api/scans/{scan_id}").status_code == 404
    assert anon_client.get(f"/api/scans/{scan_id}/report.html").status_code == 404
    assert anon_client.get(f"/api/scans/{scan_id}/report.pdf").status_code == 404
    assert anon_client.get("/api/scans").json() == []


def test_login_without_any_accounts_explains_setup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.core.config import settings
    from app.main import app

    monkeypatch.setattr(settings, "data_dir", tmp_path)
    monkeypatch.setattr(settings, "admin_user", "")
    monkeypatch.setattr(settings, "admin_password", "")
    monkeypatch.setattr(settings, "admin_password_hash", "")
    with TestClient(app, base_url="https://testserver") as c:
        r = c.post("/api/login", json={"username": "x", "password": "y"})
    assert r.status_code == 503 and "PANOPTICON_ADMIN_USER" in r.json()["detail"]


def test_admin_from_env_is_created_and_password_kept_in_sync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.core.config import settings
    from app.main import app

    monkeypatch.setattr(settings, "data_dir", tmp_path)
    monkeypatch.setattr(settings, "admin_user", "Admin")
    monkeypatch.setattr(settings, "admin_password_hash", "")
    monkeypatch.setattr(settings, "admin_password", "first-password-1")
    with TestClient(app, base_url="https://testserver") as c:
        r = c.post("/api/login", json={"username": "admin", "password": "first-password-1"})
        assert r.status_code == 204
    # Changing the password in .env takes effect on the next start
    monkeypatch.setattr(settings, "admin_password", "second-password-2")
    with TestClient(app, base_url="https://testserver") as c:
        old = c.post("/api/login", json={"username": "admin", "password": "first-password-1"})
        new = c.post("/api/login", json={"username": "admin", "password": "second-password-2"})
    assert old.status_code == 401 and new.status_code == 204


def test_short_admin_password_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.core.config import settings
    from app.main import app

    monkeypatch.setattr(settings, "data_dir", tmp_path)
    monkeypatch.setattr(settings, "admin_user", "admin")
    monkeypatch.setattr(settings, "admin_password", "short")
    monkeypatch.setattr(settings, "admin_password_hash", "")
    with TestClient(app, base_url="https://testserver") as c:
        assert c.app.state.db.list_users() == []  # type: ignore[attr-defined]


def _start_with_admin_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, password: str = "", password_hash: str = ""
) -> TestClient:
    from app.core.config import settings
    from app.main import app

    monkeypatch.setattr(settings, "data_dir", tmp_path)
    monkeypatch.setattr(settings, "admin_user", "admin")
    monkeypatch.setattr(settings, "admin_password", password)
    monkeypatch.setattr(settings, "admin_password_hash", password_hash)
    return TestClient(app, base_url="https://testserver")


def _admin_login(c: TestClient, password: str) -> int:
    return c.post("/api/login", json={"username": "admin", "password": password}).status_code


def test_admin_from_password_hash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """.env can hold only a hash; signing in with the matching password works."""
    from app.core.passwords import hash_password

    first = hash_password("first-password-1")
    with _start_with_admin_env(tmp_path, monkeypatch, password_hash=first) as c:
        assert _admin_login(c, "first-password-1") == 204
        assert _admin_login(c, first) == 401  # the hash itself is not a password
    # A new hash in .env replaces the password on the next start
    with _start_with_admin_env(
        tmp_path, monkeypatch, password_hash=hash_password("second-password-2")
    ) as c:
        assert _admin_login(c, "first-password-1") == 401
        assert _admin_login(c, "second-password-2") == 204


@pytest.mark.parametrize(
    "bad_hash",
    [
        "not-a-hash",
        # What Docker Compose leaves of an unquoted hash: every "$..." part is dropped
        "scrypt$16384$8$1====",
        "scrypt$16384$8$1$c2FsdA==$",
    ],
)
def test_invalid_password_hash_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_hash: str, caplog: pytest.LogCaptureFixture
) -> None:
    with _start_with_admin_env(tmp_path, monkeypatch, password_hash=bad_hash) as c:
        assert c.app.state.db.list_users() == []  # type: ignore[attr-defined]
    assert "single quotes" in caplog.text


def test_password_and_hash_together_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.core.passwords import hash_password

    with _start_with_admin_env(
        tmp_path,
        monkeypatch,
        password="some-password-1",
        password_hash=hash_password("other-pw-123"),
    ) as c:
        assert c.app.state.db.list_users() == []  # type: ignore[attr-defined]
