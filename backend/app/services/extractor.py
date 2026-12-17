import shutil
import zipfile
from pathlib import Path, PurePosixPath

MAX_FILES = 5000
MAX_SINGLE_FILE = 20 * 1024 * 1024      # 20 MB per file
MAX_TOTAL_SIZE = 200 * 1024 * 1024      # 200 MB after extraction

IGNORED_DIRS = {
    ".git", ".venv", "venv", "env", "node_modules", "__pycache__",
    ".idea", ".vscode", "dist", "build", ".mypy_cache", ".pytest_cache",
}


class UnsafeZipError(Exception):
    """Raised when a ZIP file is invalid or unsafe to extract."""


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = info.external_attr >> 16
    return (mode & 0o170000) == 0o120000


def safe_extract(zip_path, dest_dir) -> int:
    """Extract a ZIP into dest_dir safely. Returns the number of files extracted."""
    dest = Path(dest_dir).resolve()
    dest.mkdir(parents=True, exist_ok=True)

    try:
        zf = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile:
        raise UnsafeZipError("Not a valid ZIP file")

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_FILES:
            raise UnsafeZipError("ZIP contains too many files")

        # Pass 1: check everything BEFORE writing anything to disk.
        planned = []
        total = 0
        for info in infos:
            name = info.filename.replace("\\", "/")
            parts = PurePosixPath(name).parts

            if name.startswith("/") or ".." in parts or (parts and ":" in parts[0]):
                raise UnsafeZipError(f"Unsafe path in ZIP: {info.filename}")
            if _is_symlink(info):
                raise UnsafeZipError(f"Symbolic links are not allowed: {info.filename}")
            if any(p in IGNORED_DIRS for p in parts):
                continue

            target = (dest / name).resolve()
            if not target.is_relative_to(dest):
                raise UnsafeZipError(f"Unsafe path in ZIP: {info.filename}")

            if not info.is_dir():
                if info.file_size > MAX_SINGLE_FILE:
                    raise UnsafeZipError(f"File too large: {info.filename}")
                total += info.file_size
                if total > MAX_TOTAL_SIZE:
                    raise UnsafeZipError("ZIP is too large when extracted")
            planned.append((info, target))

        # Pass 2: write the files, counting real bytes (headers can lie).
        count = 0
        written_total = 0
        try:
            for info, target in planned:
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                written = 0
                with zf.open(info) as src, open(target, "wb") as out:
                    while chunk := src.read(64 * 1024):
                        written += len(chunk)
                        written_total += len(chunk)
                        if written > MAX_SINGLE_FILE or written_total > MAX_TOTAL_SIZE:
                            raise UnsafeZipError("ZIP expands beyond the allowed size")
                        out.write(chunk)
                count += 1
        except UnsafeZipError:
            shutil.rmtree(dest, ignore_errors=True)
            raise
    return count