import zipfile
from pathlib import Path

import pytest

from app.decompile.runner import UnsafeApkError, check_apk_safe


def make_zip(path: Path, names: list[str]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for n in names:
            zf.writestr(n, "x")
    return path


def test_rejects_non_zip(tmp_path: Path) -> None:
    p = tmp_path / "a.apk"
    p.write_text("not a zip")
    with pytest.raises(UnsafeApkError):
        check_apk_safe(p)


def test_rejects_traversal(tmp_path: Path) -> None:
    p = make_zip(tmp_path / "a.apk", ["AndroidManifest.xml", "../../evil.sh"])
    with pytest.raises(UnsafeApkError):
        check_apk_safe(p)


def test_accepts_normal(tmp_path: Path) -> None:
    check_apk_safe(make_zip(tmp_path / "a.apk", ["AndroidManifest.xml", "classes.dex"]))


def test_rejects_symlink(tmp_path: Path) -> None:
    import stat

    p = tmp_path / "a.apk"
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("AndroidManifest.xml", "<manifest/>")
        link = zipfile.ZipInfo("res/passwd")
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(link, "/etc/passwd")
    with pytest.raises(UnsafeApkError, match="Symlink"):
        check_apk_safe(p)


def test_rejects_high_compression_ratio(tmp_path: Path) -> None:
    p = tmp_path / "a.apk"
    with zipfile.ZipFile(p, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", "<manifest/>")
        zf.writestr("assets/bomb.bin", b"\0" * (5 * 1024 * 1024))  # ~1000:1
    with pytest.raises(UnsafeApkError, match="compression ratio"):
        check_apk_safe(p)


def test_accepts_small_highly_compressible_file(tmp_path: Path) -> None:
    p = tmp_path / "a.apk"
    with zipfile.ZipFile(p, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", "<manifest/>")
        zf.writestr("assets/blank.txt", b" " * 100_000)  # high ratio but tiny
    check_apk_safe(p)


def test_rejects_too_large_unpacked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.core.config import settings

    monkeypatch.setattr(settings, "max_unpacked_bytes", 1000)
    p = tmp_path / "a.apk"
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("AndroidManifest.xml", "<manifest/>")
        zf.writestr("classes.dex", b"x" * 2000)
    with pytest.raises(UnsafeApkError, match="allowed size"):
        check_apk_safe(p)


def test_rejects_too_many_entries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.core.config import settings

    monkeypatch.setattr(settings, "max_apk_entries", 10)
    p = make_zip(tmp_path / "a.apk", ["AndroidManifest.xml"] + [f"res/{i}.xml" for i in range(20)])
    with pytest.raises(UnsafeApkError, match="too many files"):
        check_apk_safe(p)
