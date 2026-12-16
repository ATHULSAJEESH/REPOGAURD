"""Explainable risk scoring engine and end-to-end scan pipeline."""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import Optional

import httpx

from core.engine.findings import deduplicate_findings, synthesize_ingestion_findings
from core.models import (
    Category,
    Confidence,
    DependencyRecord,
    Finding,
    IngestionResult,
    RiskAssessment,
    RiskClassification,
    ScanCompleteness,
    ScanCoverage,
    ScanResult,
    SecurityVerdict,
    Severity,
)
from core.scanners.ai_skills import scan_ai_skills
from core.scanners.javascript_scan import scan_javascript_files
from core.scanners.mcp import scan_mcp_configs
from core.scanners.provenance import analyze_provenance
from core.scanners.python_scan import scan_python_files
from core.scanners.shell_scan import scan_shell_files
from core.security.dependencies import analyze_dependencies
from core.security.unicode import scan_hidden_unicode

BASE_SEVERITY_WEIGHT: dict[Severity, int] = {
    Severity.CRITICAL: 36,
    Severity.HIGH: 20,
    Severity.MEDIUM: 9,
    Severity.LOW: 3,
    Severity.INFO: 0,
}

CONFIDENCE_MULTIPLIER: dict[Confidence, float] = {
    Confidence.HIGH: 1.0,
    Confidence.MEDIUM: 0.75,
    Confidence.LOW: 0.45,
}

# Rules that represent high-confidence confirmed malicious / critical pre-install hazards
HIGH_RISK_OVERRIDE_RULES: frozenset[str] = frozenset(
    {
        "RG-AI-001",   # System instruction override / prompt injection
        "RG-AI-003",   # Credential path targeting
        "RG-AI-004",   # Exfiltration / webhook directive
        "RG-UNI-001",  # Invisible Unicode tag smuggling
        "RG-MCP-001",  # MCP server remote curl|sh or dangerous shell command
        "RG-PY-001",   # Decoded obfuscated payload execution
        "RG-PY-007",   # Credential access + outbound network exfil
        "RG-JS-001",   # Dangerous preinstall/postinstall hook
        "RG-JS-002",   # Obfuscated JS execution
        "RG-SH-001",   # curl|bash remote execution
        "RG-SH-002",   # Encoded shell payload
        "RG-SH-003",   # Reverse shell
        "RG-SH-004",   # Credential harvesting / env exfil
        "RG-INT-001",  # ZIP Slip path traversal
    }
)


def classify_risk_score(score: int) -> RiskClassification:
    """Map numeric 0-100 risk score to standard classification tier."""
    if score >= 90:
        return RiskClassification.CRITICAL
    if score >= 70:
        return RiskClassification.HIGH
    if score >= 40:
        return RiskClassification.ELEVATED
    if score >= 20:
        return RiskClassification.GUARDED
    return RiskClassification.LOW


def compute_risk_assessment(
    *,
    findings: list[Finding],
    ingestion: IngestionResult,
    coverage: ScanCoverage,
    provenance_confidence: str,
    provenance_score: Optional[int],
) -> RiskAssessment:
    """Calculate explainable risk score, classification, verdict, and recommendations."""
    deduped = deduplicate_findings(findings)

    # Diminishing-returns scoring per rule_id so repeated occurrences do not skew score linearly
    rule_occurrences: dict[str, int] = {}
    category_scores: dict[str, float] = {cat.value: 0.0 for cat in Category}
    breakdown: list[dict] = []
    raw_total = 0.0

    critical_override_reasons: list[str] = []

    for f in deduped:
        base_w = BASE_SEVERITY_WEIGHT[f.severity]
        conf_m = CONFIDENCE_MULTIPLIER[f.confidence]
        occ = rule_occurrences.get(f.rule_id, 0)
        rule_occurrences[f.rule_id] = occ + 1

        # Decay weight on repeated hits of the same rule across files/lines
        decay = 1.0 if occ == 0 else (0.5 if occ == 1 else (0.25 if occ == 2 else 0.1))
        points = round(base_w * conf_m * decay, 2)

        if points > 0:
            raw_total += points
            category_scores[f.category.value] = category_scores.get(f.category.value, 0.0) + points
            breakdown.append(
                {
                    "rule_id": f.rule_id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "confidence": f.confidence.value,
                    "category": f.category.value,
                    "file_path": f.file_path,
                    "points": points,
                }
            )

        if (
            f.severity == Severity.CRITICAL
            and f.confidence == Confidence.HIGH
            and f.rule_id in HIGH_RISK_OVERRIDE_RULES
        ):
            critical_override_reasons.append(f"{f.rule_id} ({f.title})")

    # Compute bounded 0-100 score
    score = min(100, round(raw_total))
    override_triggered: Optional[str] = None

    if critical_override_reasons:
        floor = 92 if len(critical_override_reasons) >= 2 else 85
        if score < floor:
            score = floor
        override_triggered = (
            f"High-risk safety override triggered by confirmed critical indicator(s): "
            f"{', '.join(critical_override_reasons[:3])}"
        )

    classification = classify_risk_score(score)
    completeness = ingestion.completeness

    # Verdict logic: NEVER mark a partial or failed scan as safe!
    if completeness == ScanCompleteness.FAILED:
        verdict = SecurityVerdict.SCAN_INCOMPLETE
    elif override_triggered or score >= 70:
        verdict = SecurityVerdict.DO_NOT_INSTALL
    elif completeness == ScanCompleteness.PARTIAL:
        if score >= 20 or len(deduped) > 0:
            verdict = SecurityVerdict.REVIEW_BEFORE_INSTALLING
        else:
            verdict = SecurityVerdict.SCAN_INCOMPLETE
    elif score >= 20:
        verdict = SecurityVerdict.REVIEW_BEFORE_INSTALLING
    else:
        verdict = SecurityVerdict.NO_MAJOR_ISSUES

    # Actionable recommendations
    recommendations: list[str] = []
    if verdict == SecurityVerdict.DO_NOT_INSTALL:
        recommendations.append(
            "Do not install, import, or load this component into an AI assistant until critical findings are resolved."
        )
    elif verdict == SecurityVerdict.SCAN_INCOMPLETE:
        recommendations.append(
            "Scan did not achieve full coverage. Resolve ingestion limits (e.g., supply a GitHub token or upload full archive) before trusting."
        )
    elif verdict == SecurityVerdict.REVIEW_BEFORE_INSTALLING:
        recommendations.append(
            "Review all flagged files, install scripts, and dependencies before running this repository locally."
        )
    else:
        recommendations.append(
            "No major automated issues were detected in the inspected files, but static analysis cannot guarantee absolute safety—review key entrypoints before use."
        )

    cats_present = {f.category for f in deduped if f.severity != Severity.INFO}
    if Category.AI_SECURITY in cats_present:
        recommendations.append(
            "Inspect SKILL.md / agent prompt files in raw plain text and strip hidden instructions or Unicode controls."
        )
    if Category.MCP_SECURITY in cats_present:
        recommendations.append(
            "Audit MCP server commands, filesystem scope, and tool approval prompts before connecting any AI client."
        )
    if Category.CREDENTIAL_SECURITY in cats_present:
        recommendations.append(
            "Run untrusted tools inside an isolated container/VM with no access to ~/.ssh, ~/.aws, or production .env files."
        )
    if Category.SUPPLY_CHAIN in cats_present:
        recommendations.append(
            "Upgrade vulnerable dependencies, pin exact versions, and avoid running npm lifecycle scripts (`--ignore-scripts`)."
        )
    if any(r.status == "UNKNOWN" for r in []):  # placeholder handled in pipeline if needed
        pass

    rounded_cats = {k: min(100, round(v)) for k, v in category_scores.items() if v > 0}

    return RiskAssessment(
        risk_score=score,
        risk_classification=classification,
        provenance_confidence=provenance_confidence,
        provenance_score=provenance_score,
        security_verdict=verdict,
        scan_completeness=completeness,
        completeness_reasons=list(ingestion.completeness_reasons),
        coverage=coverage,
        category_scores=rounded_cats,
        score_breakdown=breakdown,
        override_triggered=override_triggered,
        recommendations=list(dict.fromkeys(recommendations)),
    )


def run_security_scan(
    ingestion: IngestionResult,
    *,
    enable_osv: bool = True,
    osv_client: Optional[httpx.Client] = None,
) -> ScanResult:
    """Execute all modular scanners, dependency intelligence, and risk scoring on an IngestionResult."""
    started = time.perf_counter()
    scan_id = f"RG-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"
    timestamp_utc = datetime.now(timezone.utc).isoformat()

    all_findings: list[Finding] = []
    scanners_executed: list[str] = []
    scanners_skipped: dict[str, str] = {}

    # 1. Ingestion / File Integrity findings
    all_findings.extend(synthesize_ingestion_findings(ingestion))
    scanners_executed.append("File Integrity Guard")

    # 2. Provenance analysis
    prov_findings, prov_conf, prov_score = analyze_provenance(ingestion.metadata)
    all_findings.extend(prov_findings)
    provenance_checked = ingestion.metadata.source_type == "github"
    if provenance_checked:
        scanners_executed.append("GitHub Provenance Analyzer")
    else:
        scanners_skipped["GitHub Provenance Analyzer"] = (
            f"Source type `{ingestion.metadata.source_type}` has no remote GitHub metadata."
        )

    text_files = [f for f in ingestion.files if not f.is_binary and f.content is not None]
    binary_count = sum(1 for f in ingestion.files if f.is_binary)
    truncated_count = sum(1 for f in ingestion.files if f.truncated)

    # 3. Static Scanners (only meaningful if files exist)
    if text_files:
        all_findings.extend(scan_hidden_unicode(text_files))
        scanners_executed.append("Hidden Unicode & Trojan Source")

        all_findings.extend(scan_ai_skills(text_files))
        scanners_executed.append("AI Skill & Prompt Injection")

        all_findings.extend(scan_mcp_configs(text_files))
        scanners_executed.append("MCP Configuration Analyzer")

        all_findings.extend(scan_python_files(text_files))
        scanners_executed.append("Python AST Static Analyzer")

        all_findings.extend(scan_javascript_files(text_files))
        scanners_executed.append("JavaScript & npm Hook Analyzer")

        all_findings.extend(scan_shell_files(text_files))
        scanners_executed.append("Shell & CI Script Analyzer")
    else:
        for name in (
            "Hidden Unicode & Trojan Source",
            "AI Skill & Prompt Injection",
            "MCP Configuration Analyzer",
            "Python AST Static Analyzer",
            "JavaScript & npm Hook Analyzer",
            "Shell & CI Script Analyzer",
        ):
            scanners_skipped[name] = "No readable text files available to scan."

    # 4. Dependency intelligence (OSV.dev)
    dependencies: list[DependencyRecord] = []
    osv_checked = False
    if text_files:
        dependencies, dep_findings, osv_checked, dep_warning = analyze_dependencies(
            text_files,
            enable_osv=enable_osv,
            client=osv_client,
        )
        all_findings.extend(dep_findings)
        if osv_checked:
            scanners_executed.append("Dependency Intelligence (OSV.dev)")
        else:
            scanners_skipped["Dependency Intelligence (OSV.dev)"] = dep_warning or (
                "OSV.dev lookup disabled or no manifests found."
            )
            if dep_warning:
                ingestion.warnings.append(dep_warning)
    else:
        scanners_skipped["Dependency Intelligence (OSV.dev)"] = "No readable manifests available."

    deduped = deduplicate_findings(all_findings)

    total_discovered = max(ingestion.metadata.total_files_discovered, len(ingestion.files))
    coverage = ScanCoverage(
        scanners_executed=scanners_executed,
        scanners_skipped=scanners_skipped,
        files_scanned=len(text_files),
        files_total=total_discovered,
        binary_files_skipped=binary_count,
        truncated_files=truncated_count,
        osv_checked=osv_checked,
        provenance_checked=provenance_checked,
    )

    assessment = compute_risk_assessment(
        findings=deduped,
        ingestion=ingestion,
        coverage=coverage,
        provenance_confidence=prov_conf,
        provenance_score=prov_score,
    )

    # Add dependency unknown advisory if unpinned/unresolved packages exist
    unknown_deps = [d for d in dependencies if d.status == "UNKNOWN"]
    if unknown_deps:
        assessment.recommendations.append(
            f"{len(unknown_deps)} dependency version(s) could not be resolved to an exact pinned version "
            "and are marked UNKNOWN rather than safe—verify lockfiles before installing."
        )

    duration = round(time.perf_counter() - started, 3)
    return ScanResult(
        scan_id=scan_id,
        timestamp_utc=timestamp_utc,
        ingestion=ingestion,
        findings=deduped,
        dependencies=dependencies,
        assessment=assessment,
        duration_seconds=duration,
    )
