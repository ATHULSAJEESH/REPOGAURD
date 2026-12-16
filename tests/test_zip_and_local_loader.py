"""Tests for ZIP safety, ZIP Slip prevention, path traversal guards, and local loader."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from core.engine.risk_engine import run_security_scan
from core.ingestion.local_loader import load_local_directory, load_supplied_files
from core.ingestion.safety import UnsafePathError, sanitize_relative_path
from core.ingestion.zip_loader import load_zip_archive
from core.models import ScanCompleteness, SecurityVerdict


@pytest.mark.parametrize(
    "unsafe_path",
    [
        "../secret.txt",
        "foo/../../etc/passwd",
        "/etc/passwd",
        "\\Windows\\System32\\cmd.exe",
        "C:\\Users\\test\\file.txt",
        "D:relative.txt",
        "//server/share/file",
        "bad\x00name.txt",
        "",
    ],
)
def test_sanitize_relative_path_blocks_traversal(unsafe_path: str) -> None:
    with pytest.raises(UnsafePathError):
        sanitize_relative_path(unsafe_path)


def _build_zip(entries: list[tuple[str, bytes, int]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, ext_attr in entries:
            info = zipfile.ZipInfo(name)
            if ext_attr:
                info.external_attr = ext_attr
            zf.writestr(info, data)
    return buf.getvalue()


def test_zip_slip_entry_is_blocked_and_flagged() -> None:
    raw = _build_zip(
        [
            ("../../etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n", 0),
            ("README.md", b"# Benign readme\n", 0),
        ]
    )
    res = load_zip_archive(raw, archive_name="malicious.zip")
    assert any(s["reason"] == "unsafe_path_traversal" for s in res.skipped_files)
    assert [f.path for f in res.files] == ["README.md"]
    assert res.completeness == ScanCompleteness.PARTIAL

    scan = run_security_scan(res, enable_osv=False)
    assert any(f.rule_id == "RG-INT-001" for f in scan.findings)
    assert scan.assessment.security_verdict == SecurityVerdict.DO_NOT_INSTALL


def test_zip_symlink_and_binary_handling() -> None:
    symlink_attr = 0o120777 << 16
    raw = _build_zip(
        [
            ("link_to_hosts", b"/etc/hosts", symlink_attr),
            ("logo.bin", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", 0),
            ("app.py", b"print('hello')\n", 0),
        ]
    )
    res = load_zip_archive(raw, archive_name="mixed.zip")
    assert any(s["reason"] == "symlink_rejected" for s in res.skipped_files)
    by_path = {f.path: f for f in res.files}
    assert by_path["logo.bin"].is_binary is True
    assert by_path["logo.bin"].content is None
    assert by_path["app.py"].is_binary is False


def test_zip_nested_depth_limit() -> None:
    inner2 = _build_zip([("deep.py", b"print(1)\n", 0)])
    inner1 = _build_zip([("inner2.zip", inner2, 0), ("ok.txt", b"hello", 0)])
    outer = _build_zip([("inner1.zip", inner1, 0)])

    res = load_zip_archive(outer, archive_name="nested.zip", max_nested_depth=1)
    assert any(s["reason"] == "nested_depth_exceeded" for s in res.skipped_files)
    assert any(f.path == "inner1.zip!/ok.txt" for f in res.files)


def test_zip_size_limit_rejects_oversized_archive() -> None:
    raw = _build_zip([("big.txt", b"A" * 5000, 0)])
    res = load_zip_archive(raw, archive_name="too_big.zip", max_archive_bytes=100)
    assert res.completeness == ScanCompleteness.FAILED
    assert res.errors


def test_local_supplied_files_and_directory_loader(tmp_path: Path) -> None:
    (tmp_path / "safe.py").write_text("x = 1 + 2\n", encoding="utf-8")
    res_dir = load_local_directory(tmp_path, allowed_root=tmp_path)
    assert res_dir.completeness == ScanCompleteness.COMPLETE
    assert len(res_dir.files) == 1

    # Outside allowed root should fail
    other_dir = tmp_path / "sub"
    other_dir.mkdir()
    res_denied = load_local_directory(tmp_path, allowed_root=other_dir)
    assert res_denied.completeness == ScanCompleteness.FAILED

    # Supplied files blocks traversal names
    res_sup = load_supplied_files([("../escape.py", b"print(1)"), ("ok.py", b"print(2)")])
    assert any(s["reason"] == "unsafe_path_traversal" for s in res_sup.skipped_files)
    assert [f.path for f in res_sup.files] == ["ok.py"]
