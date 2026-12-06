"""Shared API fixtures: an isolated data dir and two accounts, alice and bob."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ALICE, BOB = "alice", "bob"
PASSWORDS = {ALICE: "alice-password-123", BOB: "bob-password-456"}


def login(client: TestClient, username: str) -> None:
    r = client.post("/api/login", json={"username": username, "password": PASSWORDS[username]})
    assert r.status_code == 204, r.text


@pytest.fixture()
def anon_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """Not logged in. HTTPS base URL so the Secure session cookie is sent back."""
    from app.core import auth
    from app.core.config import settings
    from app.core.passwords import hash_password

    monkeypatch.setattr(settings, "data_dir", tmp_path)
    monkeypatch.setattr(settings, "admin_user", "")
    monkeypatch.setattr(settings, "admin_password", "")
    monkeypatch.setattr(settings, "admin_password_hash", "")
    auth.throttle._failures.clear()
    from app.main import app

    with TestClient(app, base_url="https://testserver") as c:
        db = c.app.state.db  # type: ignore[attr-defined]
        for name, password in PASSWORDS.items():
            db.create_user(name, hash_password(password))
        yield c


@pytest.fixture()
def client(anon_client: TestClient) -> TestClient:
    """Logged in as alice."""
    login(anon_client, ALICE)
    return anon_client
