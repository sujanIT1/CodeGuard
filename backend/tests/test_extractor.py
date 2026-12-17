import zipfile

import pytest

from app.services import extractor
from app.services.extractor import UnsafeZipError, safe_extract


def make_zip(path, files):
    with zipfile.ZipFile(path, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)


def test_normal_zip_extracts_and_skips_junk(tmp_path):
    z = tmp_path / "p.zip"
    make_zip(z, {
        "app.py": "print(1)",
        "pkg/util.py": "x = 1",
        "node_modules/a.js": "x",
        ".git/config": "x",
        "__pycache__/a.pyc": "x",
    })
    dest = tmp_path / "out"
    assert safe_extract(z, dest) == 2
    assert (dest / "app.py").exists()
    assert (dest / "pkg" / "util.py").exists()
    assert not (dest / "node_modules").exists()
    assert not (dest / ".git").exists()


def test_path_traversal_rejected(tmp_path):
    z = tmp_path / "evil.zip"
    make_zip(z, {"../evil.py": "x"})
    with pytest.raises(UnsafeZipError):
        safe_extract(z, tmp_path / "out")
    assert not (tmp_path / "evil.py").exists()


def test_absolute_path_rejected(tmp_path):
    z = tmp_path / "evil.zip"
    make_zip(z, {"/tmp/evil.py": "x"})
    with pytest.raises(UnsafeZipError):
        safe_extract(z, tmp_path / "out")


def test_symlink_rejected(tmp_path):
    z = tmp_path / "link.zip"
    with zipfile.ZipFile(z, "w") as zf:
        info = zipfile.ZipInfo("link")
        info.external_attr = 0o120777 << 16
        zf.writestr(info, "/etc/passwd")
    with pytest.raises(UnsafeZipError):
        safe_extract(z, tmp_path / "out")


def test_not_a_zip_rejected(tmp_path):
    z = tmp_path / "bad.zip"
    z.write_text("this is not a zip")
    with pytest.raises(UnsafeZipError):
        safe_extract(z, tmp_path / "out")


def test_too_many_files_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(extractor, "MAX_FILES", 2)
    z = tmp_path / "many.zip"
    make_zip(z, {"a.py": "1", "b.py": "2", "c.py": "3"})
    with pytest.raises(UnsafeZipError):
        safe_extract(z, tmp_path / "out")