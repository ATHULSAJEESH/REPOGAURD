"""Shared ingestion safety utilities: path sanitization, binary detection, and bounded decoding."""

from __future__ import annotations

import hashlib
import posixpath
import re
from typing import Optional


class UnsafePathError(ValueError):
    """Raised when an archive or upload path attempts traversal or uses unsafe syntax."""


_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")

TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".pyi",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".sh",
        ".bash",
        ".zsh",
        ".fish",
        ".ps1",
        ".psm1",
        ".bat",
        ".cmd",
        ".md",
        ".markdown",
        ".txt",
        ".rst",
        ".json",
        ".jsonc",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
        ".xml",
        ".html",
        ".htm",
        ".css",
        ".sql",
        ".dockerfile",
        ".gitignore",
        ".npmrc",
        ".pypirc",
    }
)

SECURITY_PRIORITY_BASENAMES: frozenset[str] = frozenset(
    {
        "skill.md",
        "claude.md",
        "agents.md",
        "gemini.md",
        "readme.md",
        "readme",
        "mcp.json",
        ".mcp.json",
        "claude_desktop_config.json",
        "cursor_mcp.json",
        "package.json",
        "package-lock.json",
        "requirements.txt",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "pipfile",
        "dockerfile",
        "makefile",
        "install.sh",
        "setup.sh",
        ".env",
        ".env.example",
    }
)


def sanitize_relative_path(raw_path: str) -> str:
    """Validate and normalize an untrusted relative file path.

    Rejects traversal (`..`), absolute paths, Windows drive letters, UNC paths,
    and control characters. Returns a clean POSIX-style relative path.
    """
    if not raw_path or not isinstance(raw_path, str):
        raise UnsafePathError("Empty or non-string file path.")

    if _CONTROL_CHARS_RE.search(raw_path):
        raise UnsafePathError(f"Control characters detected in path: {raw_path!r}")

    normalized = raw_path.replace("\\", "/").strip()
    if normalized.startswith("/") or normalized.startswith("//"):
        raise UnsafePathError(f"Absolute or UNC path rejected: {raw_path!r}")

    if _DRIVE_PREFIX_RE.match(normalized):
        raise UnsafePathError(f"Drive-letter path rejected: {raw_path!r}")

    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if not parts:
        raise UnsafePathError(f"Path resolves to empty: {raw_path!r}")

    for part in parts:
        if part == ".." or _DRIVE_PREFIX_RE.match(part):
            raise UnsafePathError(f"Path traversal segment rejected: {raw_path!r}")

    clean = posixpath.join(*parts)
    if clean.startswith("/") or ".." in clean.split("/"):
        raise UnsafePathError(f"Unsafe normalized path: {raw_path!r}")
    return clean


def is_binary_bytes(data: bytes) -> bool:
    """Detect whether raw bytes represent binary content rather than UTF-8/text."""
    if not data:
        return False
    sample = data[:8192]
    if b"\x00" in sample:
        return True
    # Check ratio of suspicious control bytes (excluding tab, LF, CR, FF, ESC)
    control_count = sum(
        1 for b in sample if b < 0x20 and b not in (0x09, 0x0A, 0x0D, 0x0C, 0x1B)
    )
    if len(sample) > 0 and (control_count / len(sample)) > 0.05:
        return True
    try:
        sample.decode("utf-8")
        return False
    except UnicodeDecodeError:
        # Allow UTF-8 boundary split at end of 8192-byte sample
        for trim in range(1, 4):
            if len(sample) > trim:
                try:
                    sample[:-trim].decode("utf-8")
                    return False
                except UnicodeDecodeError:
                    continue
        # Fall back to latin-1 check only if mostly printable ASCII
        non_printable = sum(1 for b in sample if b > 0x7E or (b < 0x20 and b not in (9, 10, 13)))
        return (non_printable / len(sample)) > 0.30


def decode_text_safely(data: bytes, max_bytes: int = 512 * 1024) -> tuple[Optional[str], bool, bool]:
    """Safely decode file bytes up to max_bytes.

    Returns (text_or_none, is_binary, truncated).
    """
    if is_binary_bytes(data):
        return None, True, False

    truncated = len(data) > max_bytes
    bounded = data[:max_bytes]
    text = bounded.decode("utf-8", errors="replace")
    return text, False, truncated


def compute_sha256(data: bytes) -> str:
    """Return hex SHA-256 digest for bytes."""
    return hashlib.sha256(data).hexdigest()


def file_priority_score(rel_path: str) -> int:
    """Return higher score for files of highest security/AI/MCP relevance."""
    lower = rel_path.lower()
    basename = posixpath.basename(lower)
    score = 0

    if basename in SECURITY_PRIORITY_BASENAMES:
        score += 100
    if "mcp" in lower:
        score += 60
    if any(k in lower for k in ("skill", "agent", "prompt", "claude", "gemini", ".github/workflows")):
        score += 50

    _, ext = posixpath.splitext(basename)
    if ext in (".py", ".js", ".ts", ".mjs", ".cjs", ".sh", ".bash", ".ps1"):
        score += 40
    elif ext in (".json", ".yaml", ".yml", ".toml", ".md"):
        score += 30
    elif ext in TEXT_EXTENSIONS:
        score += 15

    # Deprioritize lockfiles / tests / docs slightly relative to code & skills
    if basename in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock"):
        score -= 40
    if lower.startswith(("node_modules/", ".git/", "dist/", "build/", "vendor/")):
        score -= 80

    return score
