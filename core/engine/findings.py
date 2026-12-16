"""Finding normalization, deduplication, sorting, and integrity-finding synthesis."""

from __future__ import annotations

from core.models import (
    SEVERITY_ORDER,
    Category,
    Confidence,
    Finding,
    IngestionResult,
    Severity,
)

CONFIDENCE_ORDER: dict[Confidence, int] = {
    Confidence.HIGH: 3,
    Confidence.MEDIUM: 2,
    Confidence.LOW: 1,
}


def synthesize_ingestion_findings(ingestion: IngestionResult) -> list[Finding]:
    """Convert security-relevant ingestion blocks (e.g., ZIP Slip, symlinks, zip bombs) into Findings."""
    findings: list[Finding] = []
    for entry in ingestion.skipped_files:
        reason = entry.get("reason")
        raw_path = str(entry.get("path") or "<unknown>")
        detail = str(entry.get("detail") or "")

        if reason == "unsafe_path_traversal":
            findings.append(
                Finding(
                    rule_id="RG-INT-001",
                    title="Archive Path Traversal (ZIP Slip) Entry Blocked",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    category=Category.FILE_INTEGRITY,
                    file_path=raw_path,
                    evidence=f"Blocked path: {raw_path!r} ({detail})",
                    simple_explanation=(
                        "This archive contains a file path that tries to escape the extraction folder "
                        "(for example using `../` or an absolute path). Attackers use this 'ZIP Slip' trick "
                        "to overwrite important files on your computer."
                    ),
                    technical_explanation=(
                        f"Archive member `{raw_path}` failed path sanitization ({detail}) and was blocked "
                        "without writing to disk."
                    ),
                    potential_impact=(
                        "Extracting this archive with an unsafe tool could overwrite system or configuration files."
                    ),
                    recommended_action="Do NOT extract this archive with standard unzip tools. Reject the package.",
                    dedup_key=f"RG-INT-001:{raw_path}",
                )
            )
        elif reason == "symlink_rejected":
            findings.append(
                Finding(
                    rule_id="RG-INT-002",
                    title="Symbolic Link Entry Blocked in Archive/Directory",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    category=Category.FILE_INTEGRITY,
                    file_path=raw_path,
                    evidence=f"Symlink entry: {raw_path!r}",
                    simple_explanation=(
                        "This package contains a symbolic link (shortcut file), which can sometimes be used "
                        "to trick tools into reading files outside the project folder."
                    ),
                    technical_explanation=f"Blocked symbolic link entry `{raw_path}` during ingestion.",
                    potential_impact="Potential out-of-tree file read or extraction symlink attack.",
                    recommended_action="Verify why the repository contains symlinks before unpacking.",
                    dedup_key=f"RG-INT-002:{raw_path}",
                )
            )
        elif reason == "zip_bomb_ratio":
            findings.append(
                Finding(
                    rule_id="RG-INT-003",
                    title="Extreme Compression Ratio Entry Blocked (Potential Zip Bomb)",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    category=Category.FILE_INTEGRITY,
                    file_path=raw_path,
                    evidence=f"Entry {raw_path!r}: {detail}",
                    simple_explanation=(
                        "A compressed file inside this archive expands to an unusually huge size, which can "
                        "freeze or crash your computer if unpacked normally."
                    ),
                    technical_explanation=f"Entry `{raw_path}` exceeded safe compression ratio guard: {detail}",
                    potential_impact="Denial of service via disk or memory exhaustion during extraction.",
                    recommended_action="Do not extract this archive.",
                    dedup_key=f"RG-INT-003:{raw_path}",
                )
            )
    return findings


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Deduplicate findings sharing the same effective_dedup_key, preserving highest severity/confidence."""
    best_by_key: dict[str, Finding] = {}
    for f in findings:
        key = f.effective_dedup_key()
        existing = best_by_key.get(key)
        if existing is None:
            best_by_key[key] = f
            continue
        new_rank = (SEVERITY_ORDER[f.severity], CONFIDENCE_ORDER[f.confidence])
        old_rank = (SEVERITY_ORDER[existing.severity], CONFIDENCE_ORDER[existing.confidence])
        if new_rank > old_rank:
            best_by_key[key] = f

    deduped = list(best_by_key.values())
    deduped.sort(
        key=lambda f: (
            -SEVERITY_ORDER[f.severity],
            -CONFIDENCE_ORDER[f.confidence],
            f.category.value,
            f.file_path,
            f.line_number or 0,
        )
    )
    return deduped


def group_findings_by_category(findings: list[Finding]) -> dict[str, list[Finding]]:
    """Group findings into the 8 standard security categories."""
    grouped: dict[str, list[Finding]] = {cat.value: [] for cat in Category}
    for f in findings:
        grouped.setdefault(f.category.value, []).append(f)
    return {k: v for k, v in grouped.items() if v}
