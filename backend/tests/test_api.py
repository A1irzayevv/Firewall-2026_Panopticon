import io
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from tests.conftest import BOB, login


def _apk_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", "<manifest/>")
    return buf.getvalue()


def test_checks_cover_every_category(client: TestClient) -> None:
    checks = client.get("/api/checks").json()
    assert len(checks) == 6
    assert all(c["checks"] > 0 for c in checks)


def test_recent_scans_empty(client: TestClient) -> None:
    assert client.get("/api/scans").json() == []


def test_unknown_scan_404(client: TestClient) -> None:
    assert client.get("/api/scans/nope").status_code == 404


def test_upload_rejects_non_apk(client: TestClient, tmp_path: Path) -> None:
    r = client.post("/api/scans", files={"file": ("evil.apk", b"#!/bin/sh\necho hi\n")})
    assert r.status_code == 400
    assert r.json()["detail"] == "Not an APK file"
    assert list((tmp_path / "uploads").iterdir()) == []


def test_upload_accepts_zip(client: TestClient) -> None:
    r = client.post("/api/scans", files={"file": ("ok.apk", _apk_bytes())})
    assert r.status_code == 200


def test_same_apk_from_another_user_is_not_served_from_their_cache(client: TestClient) -> None:
    """The scan cache is per user: bob uploading alice's APK must not get alice's scan."""
    from app.core.version import scanner_version
    from tests.test_report import make_result

    alice_scan = client.post("/api/scans", files={"file": ("a.apk", _apk_bytes())}).json()["id"]
    db = client.app.state.db  # type: ignore[attr-defined]
    result = make_result().model_copy(update={"scanner_version": scanner_version()})
    db.update(alice_scan, status="done", step="done", result=result)
    again = client.post("/api/scans", files={"file": ("a.apk", _apk_bytes())}).json()
    assert again["id"] == alice_scan and again["cached"] is True  # alice reuses her own

    login(client, BOB)
    bob = client.post("/api/scans", files={"file": ("a.apk", _apk_bytes())}).json()
    assert bob["id"] != alice_scan and not bob.get("cached")
    assert client.get(f"/api/scans/{alice_scan}").status_code == 404
