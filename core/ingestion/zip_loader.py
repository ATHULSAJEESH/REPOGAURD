"""Safe in-memory ZIP archive loader with ZIP Slip, symlink, and zip-bomb defenses."""

from __future__ import annotations

import io
import stat
import zipfile
from typing import BinaryIO, Union

from core.ingestion.safety import (
    UnsafePathError,
    compute_sha256,
    decode_text_safely,
    sanitize_relative_path,
)
from core.models import (
    IngestionResult,
    RepoMetadata,
    ScanCompleteness,
    ScannedFile,
)

MAX_ARCHIVE_BYTES = 25 * 1024 * 1024  # 25 MB compressed archive limit
MAX_EXTRACTED_BYTES = 50 * 1024 * 1024  # 50 MB total uncompressed limit
MAX_FILE_COUNT = 1500
MAX_SINGLE_FILE_BYTES = 1 * 1024 * 1024  # 1 MB per text file
MAX_COMPRESSION_RATIO = 100.0
MIN_RATIO_CHECK_BYTES = 64 * 1024  # Only enforce ratio guard above 64 KB
MAX_NESTED_ARCHIVE_DEPTH = 1


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    """Detect POSIX symlink mode bits stored inside ZIP external_attr."""
    unix_mode = (info.external_attr >> 16) & 0xFFFF
    return stat.S_ISLNK(unix_mode)


def _read_zip_entry_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    """Read at most `limit + 1` bytes from a ZipInfo stream to prevent memory exhaustion."""
    with zf.open(info, "r") as member_stream:
        return member_stream.read(limit + 1)


def load_zip_archive(
    source: Union[bytes, bytearray, BinaryIO],
    archive_name: str = "uploaded_archive.zip",
    *,
    max_archive_bytes: int = MAX_ARCHIVE_BYTES,
    max_extracted_bytes: int = MAX_EXTRACTED_BYTES,
    max_file_count: int = MAX_FILE_COUNT,
    max_single_file_bytes: int = MAX_SINGLE_FILE_BYTES,
    max_nested_depth: int = MAX_NESTED_ARCHIVE_DEPTH,
) -> IngestionResult:
    """Safely inspect a ZIP archive completely in memory without extracting to disk."""
    safe_archive_name = archive_name.replace("\\", "/").split("/")[-1] or "uploaded_archive.zip"
    metadata = RepoMetadata(
        source_type="zip",
        identity=safe_archive_name,
        name=safe_archive_name,
    )

    if isinstance(source, (bytes, bytearray)):
        raw_bytes = bytes(source)
    else:
        raw_bytes = source.read(max_archive_bytes + 1)

    if not raw_bytes:
        return IngestionResult(
            metadata=metadata,
            errors=["Uploaded ZIP archive is empty."],
            completeness=ScanCompleteness.FAILED,
            completeness_reasons=["Uploaded ZIP archive contains 0 bytes."],
        )

    if len(raw_bytes) > max_archive_bytes:
        return IngestionResult(
            metadata=metadata,
            errors=[
                f"Archive exceeds maximum allowed size of {max_archive_bytes // (1024 * 1024)} MB."
            ],
            completeness=ScanCompleteness.FAILED,
            completeness_reasons=["ZIP archive exceeded compressed size limit."],
        )

    files: list[ScannedFile] = []
    skipped_files: list[dict] = []
    warnings: list[str] = []
    errors: list[str] = []
    completeness_reasons: list[str] = []
    seen_paths: set[str] = set()

    state = {
        "total_extracted": 0,
        "total_entries": 0,
        "partial": False,
    }

    def _process_zip_bytes(buf: bytes, prefix: str, depth: int) -> None:
        try:
            zf_cm = zipfile.ZipFile(io.BytesIO(buf), "r")
        except (zipfile.BadZipFile, OSError, EOFError) as exc:
            msg = f"Invalid or corrupted ZIP archive ({prefix or safe_archive_name}): {exc}"
            if depth == 0:
                errors.append(msg)
                completeness_reasons.append(msg)
            else:
                warnings.append(msg)
                state["partial"] = True
                completeness_reasons.append(msg)
            return

        with zf_cm as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue

                if state["total_entries"] >= max_file_count:
                    state["partial"] = True
                    reason = f"Reached maximum archive file count limit ({max_file_count})."
                    if reason not in completeness_reasons:
                        completeness_reasons.append(reason)
                        warnings.append(reason)
                    break

                state["total_entries"] += 1

                # 1. Path traversal / ZIP Slip check
                try:
                    clean_rel = sanitize_relative_path(info.filename)
                except UnsafePathError as exc:
                    skipped_files.append(
                        {
                            "path": info.filename,
                            "reason": "unsafe_path_traversal",
                            "detail": str(exc),
                        }
                    )
                    warnings.append(f"Blocked unsafe archive path entry: {info.filename!r}")
                    state["partial"] = True
                    completeness_reasons.append(
                        "Archive contained unsafe path traversal entry that was blocked."
                    )
                    continue

                full_rel = f"{prefix}/{clean_rel}" if prefix else clean_rel

                # 2. Symlink check
                if _is_zip_symlink(info):
                    skipped_files.append(
                        {
                            "path": full_rel,
                            "reason": "symlink_rejected",
                            "detail": "POSIX symlink entries inside ZIP archives are blocked.",
                        }
                    )
                    warnings.append(f"Blocked symlink entry in archive: {full_rel}")
                    state["partial"] = True
                    completeness_reasons.append("Archive contained symlink entry that was blocked.")
                    continue

                # 3. Encrypted entry check
                if info.flag_bits & 0x1:
                    skipped_files.append(
                        {
                            "path": full_rel,
                            "reason": "encrypted_entry",
                            "detail": "Encrypted ZIP member cannot be inspected.",
                        }
                    )
                    warnings.append(f"Skipped encrypted archive entry: {full_rel}")
                    state["partial"] = True
                    completeness_reasons.append("Archive contained encrypted entries.")
                    continue

                # 4. Zip-bomb compression ratio check on declared header sizes
                if info.file_size > MIN_RATIO_CHECK_BYTES:
                    if info.compress_size == 0 or (info.file_size / info.compress_size) > MAX_COMPRESSION_RATIO:
                        skipped_files.append(
                            {
                                "path": full_rel,
                                "reason": "zip_bomb_ratio",
                                "detail": (
                                    f"Suspicious compression ratio "
                                    f"({info.file_size} / {max(info.compress_size, 1)})."
                                ),
                            }
                        )
                        warnings.append(f"Blocked suspicious high-ratio entry: {full_rel}")
                        state["partial"] = True
                        completeness_reasons.append(
                            "Blocked archive entry exceeding safe compression ratio."
                        )
                        continue

                # 5. Bounded read from member stream
                remaining_budget = max_extracted_bytes - state["total_extracted"]
                if remaining_budget <= 0:
                    state["partial"] = True
                    reason = f"Reached cumulative extracted size limit ({max_extracted_bytes // (1024 * 1024)} MB)."
                    if reason not in completeness_reasons:
                        completeness_reasons.append(reason)
                        warnings.append(reason)
                    break

                read_cap = min(max_single_file_bytes, remaining_budget)
                try:
                    data = _read_zip_entry_bounded(zf, info, read_cap)
                except (RuntimeError, zipfile.BadZipFile, OSError, EOFError) as exc:
                    skipped_files.append(
                        {
                            "path": full_rel,
                            "reason": "read_error",
                            "detail": str(exc),
                        }
                    )
                    warnings.append(f"Failed to read archive entry {full_rel}: {exc}")
                    state["partial"] = True
                    completeness_reasons.append(f"Could not read entry {full_rel}.")
                    continue

                actual_len = len(data)
                if actual_len > read_cap:
                    # Verify whether cumulative limit or single-file limit hit
                    if read_cap == remaining_budget:
                        state["partial"] = True
                        reason = (
                            f"Reached cumulative extracted size limit "
                            f"({max_extracted_bytes // (1024 * 1024)} MB)."
                        )
                        if reason not in completeness_reasons:
                            completeness_reasons.append(reason)
                            warnings.append(reason)
                        skipped_files.append(
                            {
                                "path": full_rel,
                                "reason": "extracted_budget_exceeded",
                                "detail": "File exceeded remaining archive extraction budget.",
                            }
                        )
                        break

                state["total_extracted"] += min(actual_len, max_single_file_bytes)

                # 6. Nested ZIP inspection (bounded by depth)
                if full_rel.lower().endswith(".zip"):
                    if depth < max_nested_depth:
                        if actual_len <= max_single_file_bytes:
                            _process_zip_bytes(data, prefix=f"{full_rel}!", depth=depth + 1)
                        else:
                            skipped_files.append(
                                {
                                    "path": full_rel,
                                    "reason": "nested_archive_too_large",
                                    "detail": "Nested archive exceeded single-file size limit.",
                                }
                            )
                            state["partial"] = True
                            completeness_reasons.append(f"Nested archive {full_rel} exceeded size limit.")
                    else:
                        skipped_files.append(
                            {
                                "path": full_rel,
                                "reason": "nested_depth_exceeded",
                                "detail": f"Nested archive depth exceeds limit ({max_nested_depth}).",
                            }
                        )
                        warnings.append(f"Skipped nested archive beyond depth {max_nested_depth}: {full_rel}")
                        state["partial"] = True
                        completeness_reasons.append(
                            f"Nested archive {full_rel} exceeded recursion depth limit."
                        )
                    continue

                if full_rel in seen_paths:
                    warnings.append(f"Duplicate archive entry ignored: {full_rel}")
                    continue
                seen_paths.add(full_rel)

                content, is_binary, truncated = decode_text_safely(data, max_bytes=max_single_file_bytes)
                if is_binary:
                    skipped_files.append(
                        {
                            "path": full_rel,
                            "reason": "binary_file",
                            "detail": f"Binary file ({info.file_size} bytes) not parsed as text.",
                        }
                    )
                files.append(
                    ScannedFile(
                        path=full_rel,
                        size_bytes=info.file_size,
                        content=content,
                        is_binary=is_binary,
                        truncated=truncated or (info.file_size > max_single_file_bytes),
                        sha256=compute_sha256(data[:max_single_file_bytes]),
                    )
                )

    _process_zip_bytes(raw_bytes, prefix="", depth=0)
    metadata.total_files_discovered = len(files) + len(
        [s for s in skipped_files if s.get("reason") != "binary_file"]
    )

    if errors:
        completeness = ScanCompleteness.FAILED
    elif state["partial"]:
        completeness = ScanCompleteness.PARTIAL
    elif not files:
        completeness = ScanCompleteness.FAILED
        errors.append("ZIP archive contained no inspectable files.")
        completeness_reasons.append("No inspectable files found inside ZIP archive.")
    else:
        completeness = ScanCompleteness.COMPLETE

    return IngestionResult(
        metadata=metadata,
        files=files,
        skipped_files=skipped_files,
        warnings=warnings,
        errors=errors,
        completeness=completeness,
        completeness_reasons=list(dict.fromkeys(completeness_reasons)),
    )
