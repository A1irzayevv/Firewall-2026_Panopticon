"""Runtime configuration: paths and safety limits."""

import os
from pathlib import Path

from pydantic import BaseModel


class Settings(BaseModel):
    data_dir: Path = Path(os.getenv("PANOPTICON_DATA", "data")).resolve()
    max_upload_bytes: int = 150 * 1024 * 1024
    tool_timeout_s: int = 120
    max_files_scanned: int = 20_000
    max_file_bytes: int = 1_000_000
    # Zip-bomb limits, checked from the APK's file list before anything is unpacked
    max_apk_entries: int = 50_000
    max_unpacked_bytes: int = 1024 * 1024 * 1024  # 1 GB
    max_compression_ratio: int = 100
    ratio_check_min_bytes: int = 1024 * 1024  # small files may compress extremely well
    apktool_bin: str = os.getenv("APKTOOL_BIN", "apktool")
    jadx_bin: str = os.getenv("JADX_BIN", "jadx")
    anthropic_model: str | None = os.getenv("ANTHROPIC_MODEL")
    # Admin account, created on startup if missing (its password is reset to this value).
    # Other users are added with `python -m app.users add <name>`.
    admin_user: str = os.getenv("PANOPTICON_ADMIN_USER", "").strip()
    admin_password: str = os.getenv("PANOPTICON_ADMIN_PASSWORD", "")
    # Preferred over admin_password: a scrypt hash from `python -m app.users hash`, so .env
    # never holds the password itself
    admin_password_hash: str = os.getenv("PANOPTICON_ADMIN_PASSWORD_HASH", "").strip()
    session_days: int = int(os.getenv("PANOPTICON_SESSION_DAYS", "1"))
    # Session cookie is HTTPS-only unless explicitly turned off for plain-HTTP development
    cookie_secure: bool = os.getenv("PANOPTICON_COOKIE_SECURE", "true").lower() != "false"

    @property
    def uploads_dir(self) -> Path:
        return self.data_dir / "uploads"

    # Decompiled output: keep on fast local disk (not a bind mount) — set via env in Docker
    work_root: Path | None = (
        Path(os.environ["PANOPTICON_WORK"]) if os.getenv("PANOPTICON_WORK") else None
    )

    @property
    def work_dir(self) -> Path:
        return self.work_root or self.data_dir / "work"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "panopticon.db"

    def ensure_dirs(self) -> None:
        for d in (self.data_dir, self.uploads_dir, self.work_dir):
            d.mkdir(parents=True, exist_ok=True)


settings = Settings()
