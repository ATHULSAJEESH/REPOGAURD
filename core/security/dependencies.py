"""Dependency manifest parser (requirements.txt, package.json) and OSV.dev intelligence client."""

from __future__ import annotations

import json
import posixpath
import re
from typing import Any, Optional
from urllib.parse import urlparse

import httpx

from core.models import (
    Category,
    Confidence,
    DependencyRecord,
    Finding,
    ScannedFile,
    Severity,
)

OSV_API_URL = "https://api.osv.dev/v1/querybatch"
OSV_ALLOWED_HOST = "api.osv.dev"
OSV_TIMEOUT = httpx.Timeout(8.0, connect=4.0)
MAX_OSV_RESPONSE_BYTES = 5 * 1024 * 1024

_PYPI_PINNED_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*===\s*([^\s;#]+)|"
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*==\s*([^\s;#]+)"
)
_PYPI_GENERAL_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*([~!<>=]+.*)?$"
)
_EXACT_SEMVER_RE = re.compile(r"^v?(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?)$")


def parse_requirements_txt(file_path: str, content: str) -> list[DependencyRecord]:
    """Parse pip requirements.txt into DependencyRecord items without executing anything."""
    records: list[DependencyRecord] = []
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--")):
            continue
        # Handle environment markers (e.g. pkg==1.0 ; python_version >= '3.8')
        line_no_marker = line.split(";", 1)[0].strip()
        if not line_no_marker:
            continue

        # Reject direct VCS / URL installs as unpinned/external supply chain refs
        if "://" in line_no_marker or line_no_marker.startswith("git+"):
            records.append(
                DependencyRecord(
                    ecosystem="PyPI",
                    name=line_no_marker[:80],
                    version_spec="direct-url",
                    resolved_version=None,
                    status="UNKNOWN",
                    source_file=file_path,
                    note="Direct URL/VCS dependency cannot be checked by OSV version lookup.",
                )
            )
            continue

        m_pin = _PYPI_PINNED_RE.match(line_no_marker)
        if m_pin:
            name = m_pin.group(1) or m_pin.group(3)
            ver = m_pin.group(2) or m_pin.group(4)
            if name and ver and "*" not in ver:
                records.append(
                    DependencyRecord(
                        ecosystem="PyPI",
                        name=name,
                        version_spec=f"=={ver}",
                        resolved_version=ver,
                        status="UNKNOWN",
                        source_file=file_path,
                    )
                )
                continue

        m_gen = _PYPI_GENERAL_RE.match(line_no_marker)
        if m_gen:
            name = m_gen.group(1)
            spec = (m_gen.group(2) or "").strip() or "unpinned"
            records.append(
                DependencyRecord(
                    ecosystem="PyPI",
                    name=name,
                    version_spec=spec,
                    resolved_version=None,
                    status="UNKNOWN",
                    source_file=file_path,
                    note="Version is unpinned or a range; exact installed version cannot be resolved.",
                )
            )
    return records


def parse_package_json(file_path: str, content: str) -> tuple[list[DependencyRecord], list[Finding]]:
    """Parse package.json dependencies and detect risky unpinned/URL dependency specs."""
    records: list[DependencyRecord] = []
    findings: list[Finding] = []

    try:
        data = json.loads(content)
    except ValueError:
        return records, findings

    if not isinstance(data, dict):
        return records, findings

    dep_sections = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
    for section in dep_sections:
        sec_map = data.get(section)
        if not isinstance(sec_map, dict):
            continue
        for pkg_name, spec in sec_map.items():
            if not isinstance(pkg_name, str) or not isinstance(spec, str):
                continue
            spec_clean = spec.strip()
            m_exact = _EXACT_SEMVER_RE.match(spec_clean)
            if m_exact:
                records.append(
                    DependencyRecord(
                        ecosystem="npm",
                        name=pkg_name,
                        version_spec=spec_clean,
                        resolved_version=m_exact.group(1),
                        status="UNKNOWN",
                        source_file=file_path,
                    )
                )
            else:
                note = "Semver range/tag cannot be uniquely resolved without a verified lockfile."
                if spec_clean in ("*", "latest") or "://" in spec_clean or spec_clean.startswith("git+"):
                    note = "Floating wildcard or direct remote URL dependency."
                    findings.append(
                        Finding(
                            rule_id="RG-SUP-002",
                            title=f"Unpinned or Remote URL Dependency ({pkg_name})",
                            severity=Severity.HIGH
                            if ("://" in spec_clean or spec_clean.startswith("git+"))
                            else Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            category=Category.SUPPLY_CHAIN,
                            file_path=file_path,
                            evidence=f'"{pkg_name}": "{spec_clean}" (in {section})',
                            simple_explanation=(
                                f"The project depends on '{pkg_name}' using '{spec_clean}' instead of a fixed "
                                "version number. That means installing it later could pull unexpected or modified code."
                            ),
                            technical_explanation=(
                                f"Dependency `{pkg_name}` in `{file_path}` ({section}) uses non-deterministic "
                                f"specification `{spec_clean}`."
                            ),
                            potential_impact=(
                                "Upstream compromises or unreviewed remote tarballs/git refs can execute during install."
                            ),
                            recommended_action=(
                                "Pin dependencies to exact vetted versions and verify a committed lockfile."
                            ),
                            dedup_key=f"RG-SUP-002:{file_path}:{pkg_name}",
                        )
                    )
                records.append(
                    DependencyRecord(
                        ecosystem="npm",
                        name=pkg_name,
                        version_spec=spec_clean,
                        resolved_version=None,
                        status="UNKNOWN",
                        source_file=file_path,
                        note=note,
                    )
                )

    return records, findings


def _extract_fixed_versions(vuln: dict[str, Any], pkg_name: str) -> list[str]:
    fixed: list[str] = []
    for affected in vuln.get("affected") or []:
        pkg = affected.get("package") or {}
        if pkg.get("name") and pkg.get("name").lower() != pkg_name.lower():
            continue
        for rng in affected.get("ranges") or []:
            for ev in rng.get("events") or []:
                if "fixed" in ev and ev["fixed"]:
                    fixed.append(str(ev["fixed"]))
    return list(dict.fromkeys(fixed))


def _extract_severity_label(vuln: dict[str, Any]) -> tuple[Severity, str]:
    db_spec = vuln.get("database_specific") or {}
    raw_sev = str(db_spec.get("severity") or "").upper()
    if raw_sev in ("CRITICAL", "HIGH", "MEDIUM", "MODERATE", "LOW"):
        mapped = Severity.MEDIUM if raw_sev == "MODERATE" else Severity[raw_sev]
        return mapped, raw_sev

    for s in vuln.get("severity") or []:
        score_str = str(s.get("score") or "")
        # Try CVSS vector base or numeric score if available
        if score_str.replace(".", "", 1).isdigit():
            val = float(score_str)
            if val >= 9.0:
                return Severity.CRITICAL, f"CVSS {val}"
            if val >= 7.0:
                return Severity.HIGH, f"CVSS {val}"
            if val >= 4.0:
                return Severity.MEDIUM, f"CVSS {val}"
            return Severity.LOW, f"CVSS {val}"
    return Severity.HIGH, "UNSPECIFIED"


def analyze_dependencies(
    files: list[ScannedFile],
    *,
    enable_osv: bool = True,
    client: Optional[httpx.Client] = None,
) -> tuple[list[DependencyRecord], list[Finding], bool, Optional[str]]:
    """Inspect dependency manifests and optionally query OSV.dev for known vulnerabilities.

    Returns (records, findings, osv_checked_successfully, warning_or_none).
    """
    records: list[DependencyRecord] = []
    findings: list[Finding] = []

    for sf in files:
        if sf.is_binary or not sf.content:
            continue
        basename = posixpath.basename(sf.path).lower()
        if basename == "requirements.txt" or (basename.startswith("requirements") and basename.endswith(".txt")):
            records.extend(parse_requirements_txt(sf.path, sf.content))
        elif basename == "package.json":
            pkg_records, pkg_findings = parse_package_json(sf.path, sf.content)
            records.extend(pkg_records)
            findings.extend(pkg_findings)

    if not records:
        return records, findings, False, None

    resolvable = [r for r in records if r.resolved_version is not None]
    if not enable_osv or not resolvable:
        return records, findings, False, (
            "No pinned package versions available for OSV lookup." if enable_osv and not resolvable else None
        )

    # Query OSV.dev batch endpoint (strictly allowlisted host)
    parsed_osv = urlparse(OSV_API_URL)
    if parsed_osv.scheme != "https" or (parsed_osv.hostname or "").lower() != OSV_ALLOWED_HOST:
        return records, findings, False, "Blocked non-allowlisted OSV endpoint."

    queries = [
        {
            "version": r.resolved_version,
            "package": {"name": r.name, "ecosystem": r.ecosystem},
        }
        for r in resolvable
    ]

    own_client = client is None
    if own_client:
        client = httpx.Client(timeout=OSV_TIMEOUT)

    osv_ok = False
    warning_msg: Optional[str] = None
    try:
        # Process in chunks of 100 queries
        for start in range(0, len(queries), 100):
            batch_q = queries[start : start + 100]
            batch_r = resolvable[start : start + 100]
            resp = client.post(
                OSV_API_URL,
                json={"queries": batch_q},
                headers={"User-Agent": "RepoGuard-Security-Scanner/1.0"},
                follow_redirects=False,
            )
            if resp.status_code != 200:
                warning_msg = f"OSV.dev API returned HTTP {resp.status_code}; dependency statuses marked UNKNOWN."
                return records, findings, False, warning_msg

            if len(resp.content) > MAX_OSV_RESPONSE_BYTES:
                warning_msg = "OSV.dev response exceeded size limit; dependency statuses marked UNKNOWN."
                return records, findings, False, warning_msg

            payload = resp.json()
            results = payload.get("results") or []
            osv_ok = True

            for rec, res in zip(batch_r, results):
                vulns = res.get("vulns") or []
                if not vulns:
                    rec.status = "CLEAN_CHECKED"
                    continue

                rec.status = "VULNERABLE"
                for v in vulns[:10]:
                    vuln_id = str(v.get("id") or "UNKNOWN-ID")
                    aliases = v.get("aliases") or []
                    display_id = next((a for a in aliases if str(a).startswith("CVE-")), vuln_id)
                    sev_enum, sev_label = _extract_severity_label(v)
                    fixed_vers = _extract_fixed_versions(v, rec.name)
                    summary = str(v.get("summary") or v.get("details") or "Known vulnerability in package version.")
                    rec.vulnerabilities.append(
                        {
                            "id": display_id,
                            "osv_id": vuln_id,
                            "severity": sev_label,
                            "fixed_versions": fixed_vers,
                            "summary": summary[:220],
                        }
                    )
                    fixed_txt = f" Upgrade to {', '.join(fixed_vers)}." if fixed_vers else " Check advisory for patched release."
                    findings.append(
                        Finding(
                            rule_id="RG-SUP-001",
                            title=f"Vulnerable Dependency: {rec.name} {rec.resolved_version} ({display_id})",
                            severity=sev_enum,
                            confidence=Confidence.HIGH,
                            category=Category.SUPPLY_CHAIN,
                            file_path=rec.source_file,
                            evidence=f"{rec.ecosystem} {rec.name}=={rec.resolved_version} -> {display_id} ({sev_label})",
                            simple_explanation=(
                                f"This project uses `{rec.name}` version `{rec.resolved_version}`, which has a "
                                f"known security vulnerability ({display_id})."
                            ),
                            technical_explanation=(
                                f"OSV.dev matched `{vuln_id}` ({display_id}, severity: {sev_label}) against "
                                f"`{rec.name}` version `{rec.resolved_version}` declared in `{rec.source_file}`. "
                                f"Summary: {summary[:200]}"
                            ),
                            potential_impact=(
                                "Installing vulnerable dependencies can expose your environment to known exploits "
                                "affecting that library."
                            ),
                            recommended_action=(
                                f"Update `{rec.name}` in `{rec.source_file}`.{fixed_txt}"
                            ),
                            dedup_key=f"RG-SUP-001:{rec.source_file}:{rec.name}:{display_id}",
                        )
                    )
    except (httpx.HTTPError, ValueError) as exc:
        warning_msg = f"OSV.dev lookup unavailable ({exc}); checked packages remain UNKNOWN."
        return records, findings, False, warning_msg
    finally:
        if own_client:
            client.close()

    return records, findings, osv_ok, warning_msg
