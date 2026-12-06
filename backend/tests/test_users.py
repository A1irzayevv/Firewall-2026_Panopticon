"""Password hashing, user storage and the `python -m app.users` command."""

import io
from datetime import timedelta
from pathlib import Path

import pytest

from app.core.passwords import hash_password, verify_password
from app.db import ScanDB


def test_hash_is_salted_and_verifies() -> None:
    a, b = hash_password("correct horse"), hash_password("correct horse")
    assert a != b and a.startswith("scrypt$")
    assert verify_password("correct horse", a)
    assert not verify_password("wrong horse", a)
    assert not verify_password("x", "garbage")


def test_users_and_sessions(tmp_path: Path) -> None:
    db = ScanDB(tmp_path / "t.db")
    assert db.create_user("Alice", hash_password("pw-1234567890")) == "alice"
    with pytest.raises(ValueError, match="already exists"):
        db.create_user("alice", hash_password("pw-1234567890"))
    with pytest.raises(ValueError, match="Username must be"):
        db.create_user("bad name!", hash_password("pw-1234567890"))

    sid = db.create_session("alice", timedelta(days=1))
    assert db.session_user(sid) == "alice"
    expired = db.create_session("alice", timedelta(seconds=-1))
    assert db.session_user(expired) is None

    # A password change ends existing sessions
    db.set_password("alice", hash_password("new-pw-1234567"))
    assert db.session_user(sid) is None

    sid2 = db.create_session("alice", timedelta(days=1))
    assert db.delete_user("alice")
    assert db.session_user(sid2) is None  # removed with the user
    assert db.list_users() == []


def _run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, args: list[str], stdin: str = "") -> int:
    from app import users
    from app.core.config import settings

    monkeypatch.setattr(settings, "data_dir", tmp_path)
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    return users.main(args)


def test_cli_add_list_passwd_remove(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(monkeypatch, tmp_path, ["add", "bob", "--password-stdin"], "bob-password-1\n") == 0
    assert _run(monkeypatch, tmp_path, ["list"]) == 0
    assert "bob" in capsys.readouterr().out
    db = ScanDB(tmp_path / "panopticon.db")
    stored = db.password_hash("bob")
    assert stored is not None and verify_password("bob-password-1", stored)

    assert (
        _run(monkeypatch, tmp_path, ["passwd", "bob", "--password-stdin"], "bob-password-2\n") == 0
    )
    stored = db.password_hash("bob")
    assert stored is not None and verify_password("bob-password-2", stored)

    assert _run(monkeypatch, tmp_path, ["remove", "bob"]) == 0
    assert db.list_users() == []


def test_cli_rejects_short_password_and_duplicates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(SystemExit, match="at least 10"):
        _run(monkeypatch, tmp_path, ["add", "bob", "--password-stdin"], "short\n")
    _run(monkeypatch, tmp_path, ["add", "bob", "--password-stdin"], "bob-password-1\n")
    with pytest.raises(SystemExit, match="already exists"):
        _run(monkeypatch, tmp_path, ["add", "BOB", "--password-stdin"], "bob-password-1\n")


def test_cli_hash_prints_a_quoted_env_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from app.core.passwords import is_valid_hash

    assert _run(monkeypatch, tmp_path, ["hash", "--password-stdin"], "admin-password-1\n") == 0
    line = capsys.readouterr().out.strip()
    assert line.startswith("PANOPTICON_ADMIN_PASSWORD_HASH='") and line.endswith("'")
    stored = line.split("=", 1)[1].strip("'")
    assert is_valid_hash(stored) and verify_password("admin-password-1", stored)
    assert "admin-password-1" not in line


def test_cli_hash_refuses_short_password(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(SystemExit, match="at least 10"):
        _run(monkeypatch, tmp_path, ["hash", "--password-stdin"], "short\n")
