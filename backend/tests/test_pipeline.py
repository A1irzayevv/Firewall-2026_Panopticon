"""Pipeline helpers that don't need the decompilers."""

from pathlib import Path

import pytest

from app.pipeline import framework_warnings
from tests.test_targets import make_ctx


def test_framework_warnings(tmp_path: Path) -> None:
    ctx = make_ctx(tmp_path)
    assert ctx.apktool_dir
    assert framework_warnings(ctx.apktool_dir)[0].startswith("Flutter app")
    assert framework_warnings(None) == []
    (ctx.apktool_dir / "lib" / "arm64-v8a" / "libflutter.so").unlink()
    assert framework_warnings(ctx.apktool_dir) == []


def test_web_scan_fails_when_decompilers_produce_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The web app must show a failed scan, not a clean grade, when the tools can't read the APK."""
    import zipfile

    from app import pipeline
    from app.db import ScanDB
    from app.decompile.runner import DecompileOutput

    apk = tmp_path / "a.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", "<manifest/>")
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setattr(
        pipeline,
        "decompile",
        lambda *a: DecompileOutput(empty, None, ["jadx failed (exit 1)"]),
    )
    monkeypatch.setattr(pipeline.settings, "data_dir", tmp_path)
    db = ScanDB(tmp_path / "t.db")
    scan_id = db.create("ab" * 32, owner="alice")
    pipeline.run_scan(db, scan_id, apk, "ab" * 32, "a.apk")
    status = db.get(scan_id, owner="alice")
    assert status is not None and status.status == "failed" and status.result is None
    assert status.error and "Could not scan this app" in status.error
