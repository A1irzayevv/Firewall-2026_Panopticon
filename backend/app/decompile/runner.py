"""apktool + jadx wrappers. Never raise on tool failure: return partial output + warnings."""

import logging
import os
import shutil
import stat
import subprocess
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from app.core.config import settings

log = logging.getLogger(__name__)


class UnsafeApkError(Exception):
    pass


class DecompileError(Exception):
    """The decompilers produced too little to scan; reporting a grade would be misleading."""


@dataclass
class DecompileOutput:
    apktool_dir: Path | None
    jadx_dir: Path | None
    warnings: list[str] = field(default_factory=list)


def check_apk_safe(apk: Path) -> None:
    """Reject non-zip files, zip bombs, symlinks and entries with path traversal / absolute paths.

    Sizes come from the zip's central directory, so nothing is decompressed here.
    """
    if not zipfile.is_zipfile(apk):
        raise UnsafeApkError("File is not a valid APK (zip) archive")
    with zipfile.ZipFile(apk) as zf:
        infos = zf.infolist()
        if len(infos) > settings.max_apk_entries:
            raise UnsafeApkError(f"APK has too many files ({len(infos)})")
        if "AndroidManifest.xml" not in {i.filename for i in infos}:
            raise UnsafeApkError("APK has no AndroidManifest.xml")
        total = 0
        for info in infos:
            name = info.filename
            norm = name.replace("\\", "/")
            if norm.startswith("/") or ".." in norm.split("/") or ":" in norm.split("/")[0]:
                raise UnsafeApkError(f"Unsafe zip entry: {name!r}")
            if stat.S_ISLNK(info.external_attr >> 16):
                raise UnsafeApkError(f"Symlink in APK: {name!r}")
            total += info.file_size
            if total > settings.max_unpacked_bytes:
                raise UnsafeApkError("APK unpacks to more than the allowed size (zip bomb?)")
            if (
                info.file_size >= settings.ratio_check_min_bytes
                and info.file_size > info.compress_size * settings.max_compression_ratio
            ):
                raise UnsafeApkError(f"Suspicious compression ratio in {name!r} (zip bomb?)")


def _run(name: str, args: list[str], out_dir: Path) -> tuple[Path | None, str | None]:
    if shutil.which(args[0]) is None:
        return None, f"{name} not installed; skipped"
    # Java ignores $HOME and takes the home folder from the user database. Under a user id with no
    # entry there (common in CI: docker run --user), it falls back to "?" and apktool and jadx
    # can't create their config folders. Each scan gets its own writable home instead; scans
    # then also share no cached state.
    home = out_dir.parent / "java-home"
    home.mkdir(parents=True, exist_ok=True)
    java_opts = f"{os.environ.get('JAVA_TOOL_OPTIONS', '')} -Duser.home={home}".strip()
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=settings.tool_timeout_s,
            check=False,
            env={**os.environ, "JAVA_TOOL_OPTIONS": java_opts},
        )
    except subprocess.TimeoutExpired:
        log.warning("%s timed out", name)
        return (out_dir if out_dir.exists() else None), f"{name} timed out; using partial output"
    except OSError as e:
        log.exception("%s failed to start", name)
        return None, f"{name} failed to start: {e}"
    if proc.returncode != 0:
        # jadx often returns non-zero with "errors count" but still writes most sources
        log.warning("%s exited %s: %s", name, proc.returncode, proc.stderr[-500:])
        if out_dir.exists():
            return out_dir, f"{name} reported errors; using partial output"
        return None, f"{name} failed (exit {proc.returncode})"
    return out_dir, None


def require_usable_output(out: DecompileOutput) -> None:
    """Raise DecompileError unless both tools produced something to analyze.

    An empty output folder counts as a failure: without the manifest or any code, every check
    would pass and the app would look perfectly secure.
    """
    reason = "; ".join(out.warnings) or "no output"
    if out.apktool_dir is None or not (out.apktool_dir / "AndroidManifest.xml").is_file():
        raise DecompileError(f"apktool could not decode the app ({reason})")
    if out.jadx_dir is None or next(out.jadx_dir.rglob("*.java"), None) is None:
        raise DecompileError(f"jadx could not decompile any code ({reason})")


def decompile(apk: Path, work: Path) -> DecompileOutput:
    work.mkdir(parents=True, exist_ok=True)
    apktool_out = work / "apktool"
    jadx_out = work / "jadx"
    jobs = {
        "apktool": [settings.apktool_bin, "d", "-f", "-o", str(apktool_out), str(apk)],
        "jadx": [settings.jadx_bin, "-d", str(jadx_out), "--no-res", "--show-bad-code", str(apk)],
    }
    outs = {"apktool": apktool_out, "jadx": jadx_out}
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = {n: pool.submit(_run, n, a, outs[n]) for n, a in jobs.items()}
        results = {n: f.result() for n, f in futures.items()}
    warnings = [w for _, w in results.values() if w]
    return DecompileOutput(
        apktool_dir=results["apktool"][0], jadx_dir=results["jadx"][0], warnings=warnings
    )
