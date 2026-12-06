"""Cached results are reused only when produced by the current rules."""

import sqlite3
from contextlib import closing
from pathlib import Path

from app.core.version import scanner_version
from app.db import ScanDB
from app.models import AppInfo, ScanResult

OWNER = "owner-a"


def _done(db: ScanDB, sha: str, version: str, owner: str = OWNER) -> str:
    scan_id = db.create(sha, owner=owner)
    result = ScanResult(app=AppInfo(sha256=sha, file_name="a.apk"), scanner_version=version)
    db.update(scan_id, status="done", step="done", result=result)
    return scan_id


def test_cache_ignores_results_from_old_rules(tmp_path: Path) -> None:
    db = ScanDB(tmp_path / "t.db")
    _done(db, "abc", "old-rules")
    assert db.find_done_by_sha("abc", scanner_version(), owner=OWNER) is None
    assert (
        db.find_done_by_sha("abc", owner=OWNER) is not None
    )  # without a version: any finished scan


def test_cache_reuses_matching_version(tmp_path: Path) -> None:
    db = ScanDB(tmp_path / "t.db")
    scan_id = _done(db, "abc", scanner_version())
    cached = db.find_done_by_sha("abc", scanner_version(), owner=OWNER)
    assert cached is not None and cached.id == scan_id


def test_scanner_version_is_stable() -> None:
    assert scanner_version() == scanner_version()
    assert len(scanner_version()) == 12


def test_reads_are_scoped_to_owner(tmp_path: Path) -> None:
    db = ScanDB(tmp_path / "t.db")
    scan_id = _done(db, "abc", scanner_version(), owner="alice")
    assert db.get(scan_id, owner="alice") is not None
    assert db.get(scan_id, owner="bob") is None
    assert db.find_done_by_sha("abc", scanner_version(), owner="bob") is None
    assert [s.id for s in db.list_recent(owner="alice")] == [scan_id]
    assert db.list_recent(owner="bob") == []


def test_old_database_gains_owner_column_and_hides_old_rows(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    with closing(sqlite3.connect(path)) as c, c:
        c.execute(
            "CREATE TABLE scans (id TEXT PRIMARY KEY, sha256 TEXT NOT NULL, status TEXT NOT NULL,"
            " step TEXT NOT NULL, error TEXT, result_json TEXT, created_at TEXT NOT NULL)"
        )
        c.execute("INSERT INTO scans VALUES ('old1', 'abc', 'done', 'done', NULL, NULL, 'x')")
    db = ScanDB(path)
    assert db.get("old1", owner="alice") is None
    assert db.list_recent(owner="alice") == []
    _done(db, "abc", scanner_version(), owner="alice")  # new rows work after the migration
    assert len(db.list_recent(owner="alice")) == 1
