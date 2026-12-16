"""Safe local file and directory loader. Never executes or modifies supplied files."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, Optional, Sequence, Tuple, Union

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

MAX_LOCAL_FILES = 1500
MAX_LOCAL_TOTAL_BYTES = 50 * 1024 * 1024
MAX_SINGLE_FILE_BYTES = 1 * 1024 * 1024

SKIP_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
    }
)


def load_supplied_files(
    items: Iterable[Tuple[str, bytes]],
    project_name: str = "uploaded-files",
    *,
    max_files: int = MAX_LOCAL_FILES,
    max_total_bytes: int = MAX_LOCAL_TOTAL_BYTES,
    max_single_file_bytes: int = MAX_SINGLE_FILE_BYTES,
) -> IngestionResult:
    """Load explicitly supplied (filename, bytes) pairs safely into memory."""
    metadata = RepoMetadata(
        source_type="local",
        identity=project_name,
        name=project_name,
    )
    files: list[ScannedFile] = []
    skipped_files: list[dict] = []
    warnings: list[str] = []
    errors: list[str] = []
    completeness_reasons: list[str] = []
    seen_paths: set[str] = set()

    total_bytes = 0
    partial = False

    for raw_name, raw_data in items:
        if len(files) >= max_files:
            partial = True
            reason = f"Reached maximum supplied file limit ({max_files})."
            completeness_reasons.append(reason)
            warnings.append(reason)
            break

        try:
            clean_path = sanitize_relative_path(raw_name)
        except UnsafePathError as exc:
            skipped_files.append(
                {
                    "path": str(raw_name),
                    "reason": "unsafe_path_traversal",
                    "detail": str(exc),
                }
            )
            warnings.append(f"Blocked unsafe uploaded file path: {raw_name!r}")
            partial = True
            completeness_reasons.append("Uploaded file had an unsafe path and was skipped.")
            continue

        if clean_path in seen_paths:
            warnings.append(f"Duplicate supplied file skipped: {clean_path}")
            continue
        seen_paths.add(clean_path)

        size_bytes = len(raw_data)
        if total_bytes + min(size_bytes, max_single_file_bytes) > max_total_bytes:
            partial = True
            reason = f"Reached total supplied payload budget ({max_total_bytes // (1024 * 1024)} MB)."
            completeness_reasons.append(reason)
            warnings.append(reason)
            skipped_files.append(
                {
                    "path": clean_path,
                    "reason": "total_size_budget_exceeded",
                    "detail": reason,
                }
            )
            break

        bounded = raw_data[:max_single_file_bytes]
        total_bytes += len(bounded)
        content, is_binary, truncated = decode_text_safely(raw_data, max_bytes=max_single_file_bytes)
        if is_binary:
            skipped_files.append(
                {
                    "path": clean_path,
                    "reason": "binary_file",
                    "detail": f"Binary file ({size_bytes} bytes) not parsed as text.",
                }
            )

        files.append(
            ScannedFile(
                path=clean_path,
                size_bytes=size_bytes,
                content=content,
                is_binary=is_binary,
                truncated=truncated,
                sha256=compute_sha256(bounded),
            )
        )

    metadata.total_files_discovered = len(files)
    if not files and not skipped_files:
        errors.append("No files were supplied for analysis.")
        completeness = ScanCompleteness.FAILED
        completeness_reasons.append("No files supplied.")
    elif partial:
        completeness = ScanCompleteness.PARTIAL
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


def load_local_directory(
    directory: Union[str, Path],
    *,
    allowed_root: Optional[Union[str, Path]] = None,
    max_files: int = MAX_LOCAL_FILES,
    max_total_bytes: int = MAX_LOCAL_TOTAL_BYTES,
    max_single_file_bytes: int = MAX_SINGLE_FILE_BYTES,
) -> IngestionResult:
    """Safely read an explicit local directory (read-only, no symlink escapes, no execution)."""
    target = Path(directory)
    metadata = RepoMetadata(
        source_type="local",
        identity=target.name or str(target),
        name=target.name or str(target),
    )

    try:
        resolved_target = target.resolve(strict=True)
    except OSError as exc:
        return IngestionResult(
            metadata=metadata,
            errors=[f"Target directory cannot be accessed: {exc}"],
            completeness=ScanCompleteness.FAILED,
            completeness_reasons=["Target directory does not exist or cannot be resolved."],
        )

    if not resolved_target.is_dir():
        return IngestionResult(
            metadata=metadata,
            errors=["Target path is not a directory."],
            completeness=ScanCompleteness.FAILED,
            completeness_reasons=["Target path is not a directory."],
        )

    if allowed_root is not None:
        resolved_root = Path(allowed_root).resolve()
        if not resolved_target.is_relative_to(resolved_root):
            return IngestionResult(
                metadata=metadata,
                errors=["Access denied: directory is outside the allowed inspection root."],
                completeness=ScanCompleteness.FAILED,
                completeness_reasons=["Directory outside allowed filesystem scope."],
            )

    collected: list[Tuple[str, bytes]] = []
    skipped_files: list[dict] = []
    warnings: list[str] = []
    completeness_reasons: list[str] = []
    partial = False

    for item in sorted(resolved_target.rglob("*")):
        if len(collected) >= max_files:
            partial = True
            completeness_reasons.append(f"Reached maximum file count ({max_files}).")
            break

        # Skip symlinks to prevent escaping the directory
        if item.is_symlink():
            skipped_files.append(
                {
                    "path": str(item.relative_to(resolved_target)),
                    "reason": "symlink_rejected",
                    "detail": "Symlinks are not followed during local inspection.",
                }
            )
            continue

        if item.is_dir():
            continue

        rel = item.relative_to(resolved_target)
        if any(part in SKIP_DIR_NAMES for part in rel.parts[:-1]):
            continue

        try:
            resolved_item = item.resolve(strict=True)
            if not resolved_item.is_relative_to(resolved_target):
                skipped_files.append(
                    {
                        "path": rel.as_posix(),
                        "reason": "outside_root_rejected",
                        "detail": "Resolved path escaped target directory.",
                    }
                )
                partial = True
                completeness_reasons.append("Blocked file resolving outside target directory.")
                continue

            with open(resolved_item, "rb") as fh:
                data = fh.read(max_single_file_bytes + 1)
        except OSError as exc:
            skipped_files.append(
                {
                    "path": rel.as_posix(),
                    "reason": "read_error",
                    "detail": str(exc),
                }
            )
            warnings.append(f"Could not read {rel.as_posix()}: {exc}")
            partial = True
            completeness_reasons.append(f"Failed to read {rel.as_posix()}.")
            continue

        collected.append((rel.as_posix(), data))

    result = load_supplied_files(
        collected,
        project_name=resolved_target.name,
        max_files=max_files,
        max_total_bytes=max_total_bytes,
        max_single_file_bytes=max_single_file_bytes,
    )
    result.skipped_files.extend(skipped_files)
    result.warnings.extend(warnings)
    result.completeness_reasons = list(dict.fromkeys(result.completeness_reasons + completeness_reasons))
    if partial and result.completeness == ScanCompleteness.COMPLETE:
        result.completeness = ScanCompleteness.PARTIAL
    return result
