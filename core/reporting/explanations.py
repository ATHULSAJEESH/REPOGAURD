"""Plain-English executive summaries and dual-level finding formatters."""

from __future__ import annotations

from core.models import ScanCompleteness, ScanResult, SecurityVerdict, Severity


def build_executive_summary(scan: ScanResult) -> str:
    """Generate a clear plain-English summary suitable for non-experts and security analysts."""
    a = scan.assessment
    meta = scan.ingestion.metadata
    counts = count_findings_by_severity(scan)

    if a.scan_completeness == ScanCompleteness.FAILED:
        reasons = "; ".join(a.completeness_reasons) or "Unknown ingestion failure."
        return (
            f"RepoGuard could not complete the scan for **{meta.identity}** ({reasons}). "
            "Because files could not be inspected, **do not assume this project is safe**."
        )

    if a.security_verdict == SecurityVerdict.DO_NOT_INSTALL:
        return (
            f"RepoGuard flagged **{meta.identity}** as **{a.risk_classification.value} RISK ({a.risk_score}/100)** "
            f"with **{counts['CRITICAL']} critical** and **{counts['HIGH']} high-severity** findings. "
            "We recommend **NOT installing or loading this project** until these issues are fully investigated."
        )

    if a.security_verdict == SecurityVerdict.REVIEW_BEFORE_INSTALLING:
        return (
            f"RepoGuard detected potential risks in **{meta.identity}** (Risk Score **{a.risk_score}/100**, "
            f"tier **{a.risk_classification.value}**). Review the flagged files, scripts, and dependencies "
            "in detail before running or connecting this project to an AI assistant."
        )

    if a.scan_completeness == ScanCompleteness.PARTIAL:
        return (
            f"RepoGuard inspected **{a.coverage.files_scanned} of {a.coverage.files_total}** discovered files "
            f"in **{meta.identity}**, but the scan was **PARTIAL** ({'; '.join(a.completeness_reasons)}). "
            "A partial scan cannot certify safety—review uninspected files manually."
        )

    return (
        f"RepoGuard inspected **{a.coverage.files_scanned}** text file(s) in **{meta.identity}** "
        f"and recorded a low risk score of **{a.risk_score}/100**. No major security issues were detected by "
        "automated static checks, though static analysis never guarantees 100% safety—always review entrypoints."
    )


def count_findings_by_severity(scan: ScanResult) -> dict[str, int]:
    """Return exact counts per severity level."""
    counts = {sev.value: 0 for sev in Severity}
    for f in scan.findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
    return counts


def format_location(file_path: str, line_number: int | None, byte_offset: int | None) -> str:
    """Format file path with line number or byte offset cleanly."""
    if line_number is not None:
        return f"{file_path}:{line_number}"
    if byte_offset is not None:
        return f"{file_path} (byte {byte_offset})"
    return file_path
