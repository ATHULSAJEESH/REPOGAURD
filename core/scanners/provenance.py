"""Repository provenance and trust-signal analyzer.

Never treats unsigned commits or low popularity alone as malicious behavior.
Separately computes Provenance Confidence (0-100 + tier) and emits contextual
Provenance findings when anomalies exist.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from core.models import (
    Category,
    Confidence,
    Finding,
    RepoMetadata,
    Severity,
)


def _parse_iso_dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        cleaned = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def analyze_provenance(
    metadata: RepoMetadata,
    *,
    now: Optional[datetime] = None,
) -> tuple[list[Finding], str, Optional[int]]:
    """Evaluate repository provenance signals.

    Returns (findings, provenance_confidence_label, provenance_score_or_none).
    """
    if metadata.source_type != "github":
        return (
            [
                Finding(
                    rule_id="RG-PRV-000",
                    title="No Remote Repository Provenance Available",
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    category=Category.PROVENANCE,
                    file_path="<metadata>",
                    evidence=f"Source type: {metadata.source_type} ({metadata.identity})",
                    simple_explanation=(
                        "Because this scan ran on an uploaded archive or local files rather than a live "
                        "GitHub repository, RepoGuard cannot verify commit history, owner age, or releases."
                    ),
                    technical_explanation=(
                        f"Input source `{metadata.source_type}` does not provide signed remote GitHub provenance "
                        "telemetry (account creation date, commit signatures, contributor graph, releases)."
                    ),
                    potential_impact=(
                        "Origin and maintainer history cannot be independently corroborated from a standalone archive."
                    ),
                    recommended_action=(
                        "Cross-check the upstream repository URL and maintainer identity before installing."
                    ),
                    dedup_key=f"RG-PRV-000:{metadata.identity}",
                )
            ],
            "UNAVAILABLE",
            None,
        )

    ref_now = now or datetime.now(timezone.utc)
    findings: list[Finding] = []
    score = 65  # Neutral baseline for an existing public GitHub repository

    repo_created = _parse_iso_dt(metadata.created_at)
    owner_created = _parse_iso_dt(metadata.owner_created_at)

    repo_age_days: Optional[int] = None
    if repo_created:
        repo_age_days = max(0, (ref_now - repo_created).days)
        if repo_age_days < 7:
            score -= 22
            findings.append(
                Finding(
                    rule_id="RG-PRV-001",
                    title="Very Newly Created Repository (< 7 Days Old)",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    category=Category.PROVENANCE,
                    file_path="<github-metadata>",
                    evidence=f"created_at={metadata.created_at} ({repo_age_days} day(s) old)",
                    simple_explanation=(
                        "This repository was created less than a week ago. Brand-new repositories have very "
                        "little track record, so they deserve extra caution."
                    ),
                    technical_explanation=(
                        f"GitHub repository `{metadata.identity}` was created {repo_age_days} day(s) ago "
                        f"({metadata.created_at})."
                    ),
                    potential_impact=(
                        "Newly registered repositories are frequently used in short-lived typosquatting or "
                        "malicious AI-skill distribution campaigns."
                    ),
                    recommended_action=(
                        "Verify the author's identity and review all executable code and skill instructions carefully."
                    ),
                    dedup_key=f"RG-PRV-001:{metadata.identity}",
                )
            )
        elif repo_age_days < 30:
            score -= 10
            findings.append(
                Finding(
                    rule_id="RG-PRV-002",
                    title="Recently Created Repository (< 30 Days Old)",
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    category=Category.PROVENANCE,
                    file_path="<github-metadata>",
                    evidence=f"created_at={metadata.created_at} ({repo_age_days} day(s) old)",
                    simple_explanation=(
                        "This repository is less than a month old. New projects can be legitimate, "
                        "but they haven't had much community review yet."
                    ),
                    technical_explanation=(
                        f"Repository `{metadata.identity}` age is {repo_age_days} day(s)."
                    ),
                    potential_impact="Limited operational history and community vetting.",
                    recommended_action="Review key scripts, dependencies, and author reputation before installing.",
                    dedup_key=f"RG-PRV-002:{metadata.identity}",
                )
            )
        elif repo_age_days >= 365:
            score += 12
        elif repo_age_days >= 90:
            score += 6

    if owner_created:
        owner_age_days = max(0, (ref_now - owner_created).days)
        if owner_age_days < 14:
            score -= 22
            findings.append(
                Finding(
                    rule_id="RG-PRV-003",
                    title="Very New Repository Owner Account (< 14 Days Old)",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    category=Category.PROVENANCE,
                    file_path="<github-owner>",
                    evidence=(
                        f"owner={metadata.owner}, created_at={metadata.owner_created_at} "
                        f"({owner_age_days} day(s) old), public_repos={metadata.owner_public_repos}"
                    ),
                    simple_explanation=(
                        "The GitHub account that owns this repository was created very recently. "
                        "Attackers often create throwaway accounts to publish malicious tools."
                    ),
                    technical_explanation=(
                        f"Owner account `{metadata.owner}` was created {owner_age_days} day(s) ago "
                        f"with {metadata.owner_public_repos} public repo(s)."
                    ),
                    potential_impact="Low accountability and elevated risk of disposable malicious publisher.",
                    recommended_action="Confirm whether the publisher is known from a trusted source.",
                    dedup_key=f"RG-PRV-003:{metadata.identity}",
                )
            )
        elif owner_age_days >= 365:
            score += 8

    # Commit history & unusually large initial commit
    commits = metadata.commits
    if commits:
        verified_known = [c for c in commits if c.verified is not None]
        verified_true = [c for c in verified_known if c.verified is True]
        if verified_known and len(verified_true) == len(verified_known):
            score += 6  # Positive signal; unsigned commits are NOT penalized as malicious

        if len(commits) == 1:
            c0 = commits[0]
            additions = c0.additions or 0
            files_changed = c0.files_changed or 0
            if additions >= 5000 or files_changed >= 50:
                score -= 12
                findings.append(
                    Finding(
                        rule_id="RG-PRV-004",
                        title="Single Large Initial Commit Without Iterative History",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        category=Category.PROVENANCE,
                        file_path="<git-history>",
                        evidence=(
                            f"1 commit ({c0.sha}): files_changed={files_changed}, additions={additions}"
                        ),
                        simple_explanation=(
                            "This entire project was uploaded in one massive commit instead of being built "
                            "step by step. While sometimes done when mirroring code, it can also hide bundled payloads."
                        ),
                        technical_explanation=(
                            f"Repository `{metadata.identity}` has a single observed commit `{c0.sha}` "
                            f"introducing {files_changed} files and {additions} added lines."
                        ),
                        potential_impact=(
                            "Harder to trace when or why individual files were introduced; may indicate a bulk "
                            "re-upload or repackaged fork."
                        ),
                        recommended_action="Inspect all executable scripts and dependency manifests directly.",
                        dedup_key=f"RG-PRV-004:{metadata.identity}",
                    )
                )
        elif len(commits) >= 10:
            score += 6

    # Stars-to-forks & engagement anomaly check (never treat low popularity as malicious)
    stars = metadata.stars or 0
    forks = metadata.forks or 0
    if stars >= 200 and forks == 0 and (repo_age_days is not None and repo_age_days < 30):
        score -= 15
        findings.append(
            Finding(
                rule_id="RG-PRV-005",
                title="Unusual Stars-to-Forks Ratio on New Repository",
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                category=Category.PROVENANCE,
                file_path="<github-metrics>",
                evidence=f"stars={stars}, forks={forks}, repo_age_days={repo_age_days}",
                simple_explanation=(
                    "This brand-new repository already has hundreds of stars but zero forks, which can "
                    "sometimes happen when popularity signals are artificially boosted."
                ),
                technical_explanation=(
                    f"Repository `{metadata.identity}` exhibits {stars} stars with {forks} forks within "
                    f"{repo_age_days} day(s) of creation."
                ),
                potential_impact="High star counts can create false confidence in an unvetted repository.",
                recommended_action="Do not rely on star count alone; inspect the source code and findings.",
                dedup_key=f"RG-PRV-005:{metadata.identity}",
            )
        )
    elif stars >= 100 and forks >= 10:
        score += 6

    # Contributors & releases positive signals
    if (metadata.contributors_count or 0) >= 3:
        score += 6
    if len(metadata.releases) >= 1:
        score += 5
    if metadata.license_name:
        score += 4

    if metadata.archived:
        findings.append(
            Finding(
                rule_id="RG-PRV-006",
                title="Repository Is Archived (Unmaintained)",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                category=Category.PROVENANCE,
                file_path="<github-metadata>",
                evidence=f"archived=True for {metadata.identity}",
                simple_explanation=(
                    "The maintainer has archived this repository, meaning it is no longer receiving updates "
                    "or security fixes."
                ),
                technical_explanation=f"GitHub flags `{metadata.identity}` as archived/read-only.",
                potential_impact="Known vulnerabilities in dependencies or code will likely remain unpatched.",
                recommended_action="Look for an actively maintained fork or replacement.",
                dedup_key=f"RG-PRV-006:{metadata.identity}",
            )
        )

    bounded_score = max(0, min(100, score))
    if bounded_score >= 75:
        confidence_label = "HIGH"
    elif bounded_score >= 45:
        confidence_label = "MODERATE"
    else:
        confidence_label = "LOW"

    return findings, confidence_label, bounded_score
