"""RepoGuard shared data models and enumerations."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


class Confidence(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class Category(str, Enum):
    AI_SECURITY = "AI Security"
    CREDENTIAL_SECURITY = "Credential Security"
    CODE_SECURITY = "Code Security"
    NETWORK_SECURITY = "Network Security"
    SUPPLY_CHAIN = "Supply Chain"
    PROVENANCE = "Provenance"
    MCP_SECURITY = "MCP Security"
    FILE_INTEGRITY = "File Integrity"


class RiskClassification(str, Enum):
    LOW = "LOW"
    GUARDED = "GUARDED"
    ELEVATED = "ELEVATED"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class SecurityVerdict(str, Enum):
    NO_MAJOR_ISSUES = "NO MAJOR ISSUES DETECTED."
    REVIEW_BEFORE_INSTALLING = "REVIEW BEFORE INSTALLING."
    DO_NOT_INSTALL = "DO NOT INSTALL."
    SCAN_INCOMPLETE = "SCAN INCOMPLETE — CANNOT ASSESS."


class ScanCompleteness(str, Enum):
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"


@dataclass(slots=True)
class ScannedFile:
    """In-memory representation of a safely loaded file. Never executed."""

    path: str
    size_bytes: int
    content: Optional[str] = None
    is_binary: bool = False
    truncated: bool = False
    sha256: Optional[str] = None
    source_note: Optional[str] = None


@dataclass(slots=True)
class CommitSummary:
    """Metadata summary of a repository commit."""

    sha: str
    date: Optional[str] = None
    author_name: Optional[str] = None
    verified: Optional[bool] = None
    verification_reason: Optional[str] = None
    message: str = ""
    files_changed: Optional[int] = None
    additions: Optional[int] = None
    deletions: Optional[int] = None


@dataclass(slots=True)
class ReleaseSummary:
    """Metadata summary of a repository release."""

    tag_name: str
    name: str = ""
    published_at: Optional[str] = None
    prerelease: bool = False
    draft: bool = False


@dataclass(slots=True)
class RepoMetadata:
    """Repository or archive provenance metadata."""

    source_type: str  # "github" | "zip" | "local"
    identity: str
    url: Optional[str] = None
    owner: Optional[str] = None
    name: Optional[str] = None
    description: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None
    pushed_at: Optional[str] = None
    default_branch: Optional[str] = None
    stars: Optional[int] = None
    forks: Optional[int] = None
    open_issues: Optional[int] = None
    watchers: Optional[int] = None
    owner_type: Optional[str] = None
    owner_created_at: Optional[str] = None
    owner_followers: Optional[int] = None
    owner_public_repos: Optional[int] = None
    contributors_count: Optional[int] = None
    commits: list[CommitSummary] = field(default_factory=list)
    releases: list[ReleaseSummary] = field(default_factory=list)
    total_files_discovered: int = 0
    license_name: Optional[str] = None
    archived: bool = False
    is_fork: bool = False


@dataclass(slots=True)
class IngestionResult:
    """Output of an ingestion source before static analysis."""

    metadata: RepoMetadata
    files: list[ScannedFile] = field(default_factory=list)
    skipped_files: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    completeness: ScanCompleteness = ScanCompleteness.COMPLETE
    completeness_reasons: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Finding:
    """A single security, provenance, or integrity finding with dual explanations."""

    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    category: Category
    file_path: str
    evidence: str
    simple_explanation: str
    technical_explanation: str
    potential_impact: str
    recommended_action: str
    line_number: Optional[int] = None
    byte_offset: Optional[int] = None
    dedup_key: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def effective_dedup_key(self) -> str:
        """Stable key used to prevent duplicate scoring for the same underlying behavior."""
        if self.dedup_key:
            return self.dedup_key
        loc = f"L{self.line_number}" if self.line_number is not None else f"B{self.byte_offset or 0}"
        return f"{self.rule_id}:{self.file_path}:{loc}"


@dataclass(slots=True)
class DependencyRecord:
    """Dependency intelligence record from package manifests and OSV.dev."""

    ecosystem: str
    name: str
    version_spec: str
    resolved_version: Optional[str]
    status: str  # "VULNERABLE" | "CLEAN_CHECKED" | "UNKNOWN"
    source_file: str
    vulnerabilities: list[dict[str, Any]] = field(default_factory=list)
    note: Optional[str] = None


@dataclass(slots=True)
class ScanCoverage:
    """Transparency metrics showing exactly what was and wasn't analyzed."""

    scanners_executed: list[str] = field(default_factory=list)
    scanners_skipped: dict[str, str] = field(default_factory=dict)
    files_scanned: int = 0
    files_total: int = 0
    binary_files_skipped: int = 0
    truncated_files: int = 0
    osv_checked: bool = False
    provenance_checked: bool = False

    @property
    def coverage_percent(self) -> int:
        if self.files_total <= 0:
            return 0
        return min(100, round((self.files_scanned / self.files_total) * 100))


@dataclass(slots=True)
class RiskAssessment:
    """Separated risk score, provenance confidence, verdict, coverage, and completeness."""

    risk_score: int
    risk_classification: RiskClassification
    provenance_confidence: str  # "HIGH" | "MODERATE" | "LOW" | "UNAVAILABLE"
    provenance_score: Optional[int]
    security_verdict: SecurityVerdict
    scan_completeness: ScanCompleteness
    completeness_reasons: list[str]
    coverage: ScanCoverage
    category_scores: dict[str, int] = field(default_factory=dict)
    score_breakdown: list[dict[str, Any]] = field(default_factory=list)
    override_triggered: Optional[str] = None
    recommendations: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ScanResult:
    """Complete immutable snapshot of a RepoGuard scan."""

    scan_id: str
    timestamp_utc: str
    ingestion: IngestionResult
    findings: list[Finding]
    dependencies: list[DependencyRecord]
    assessment: RiskAssessment
    duration_seconds: float = 0.0
