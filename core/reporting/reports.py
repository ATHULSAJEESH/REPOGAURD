"""JSON and HTML security report exporters for RepoGuard."""

from __future__ import annotations

import html
import json
from typing import Any

from core.models import ScanResult
from core.reporting.explanations import build_executive_summary, count_findings_by_severity, format_location


def scan_result_to_dict(scan: ScanResult) -> dict[str, Any]:
    """Serialize a ScanResult into a deterministic JSON-compatible dictionary."""
    meta = scan.ingestion.metadata
    a = scan.assessment
    return {
        "repoguard_version": "1.0.0",
        "scan_id": scan.scan_id,
        "timestamp_utc": scan.timestamp_utc,
        "duration_seconds": scan.duration_seconds,
        "repository": {
            "source_type": meta.source_type,
            "identity": meta.identity,
            "url": meta.url,
            "owner": meta.owner,
            "name": meta.name,
            "description": meta.description,
            "created_at": meta.created_at,
            "default_branch": meta.default_branch,
            "stars": meta.stars,
            "forks": meta.forks,
            "contributors_count": meta.contributors_count,
            "license": meta.license_name,
            "archived": meta.archived,
            "total_files_discovered": meta.total_files_discovered,
            "commits_inspected": len(meta.commits),
            "releases_inspected": len(meta.releases),
        },
        "assessment": {
            "risk_score": a.risk_score,
            "risk_classification": a.risk_classification.value,
            "security_verdict": a.security_verdict.value,
            "provenance_confidence": a.provenance_confidence,
            "provenance_score": a.provenance_score,
            "scan_completeness": a.scan_completeness.value,
            "completeness_reasons": a.completeness_reasons,
            "override_triggered": a.override_triggered,
            "category_scores": a.category_scores,
            "score_breakdown": a.score_breakdown,
            "recommendations": a.recommendations,
        },
        "coverage": {
            "files_scanned": a.coverage.files_scanned,
            "files_total": a.coverage.files_total,
            "coverage_percent": a.coverage.coverage_percent,
            "binary_files_skipped": a.coverage.binary_files_skipped,
            "truncated_files": a.coverage.truncated_files,
            "osv_checked": a.coverage.osv_checked,
            "provenance_checked": a.coverage.provenance_checked,
            "scanners_executed": a.coverage.scanners_executed,
            "scanners_skipped": a.coverage.scanners_skipped,
        },
        "severity_counts": count_findings_by_severity(scan),
        "findings": [
            {
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity.value,
                "confidence": f.confidence.value,
                "category": f.category.value,
                "file_path": f.file_path,
                "line_number": f.line_number,
                "byte_offset": f.byte_offset,
                "evidence": f.evidence,
                "simple_explanation": f.simple_explanation,
                "technical_explanation": f.technical_explanation,
                "potential_impact": f.potential_impact,
                "recommended_action": f.recommended_action,
            }
            for f in scan.findings
        ],
        "dependencies": [
            {
                "ecosystem": d.ecosystem,
                "name": d.name,
                "version_spec": d.version_spec,
                "resolved_version": d.resolved_version,
                "status": d.status,
                "source_file": d.source_file,
                "vulnerabilities": d.vulnerabilities,
                "note": d.note,
            }
            for d in scan.dependencies
        ],
        "warnings": scan.ingestion.warnings,
        "errors": scan.ingestion.errors,
    }


def export_json_report(scan: ScanResult) -> str:
    """Export formatted JSON report string."""
    return json.dumps(scan_result_to_dict(scan), indent=2, ensure_ascii=False)


def export_html_report(scan: ScanResult) -> str:
    """Generate a self-contained dark-themed HTML intelligence report with safe HTML escaping."""
    meta = scan.ingestion.metadata
    a = scan.assessment
    summary_text = build_executive_summary(scan).replace("**", "")
    counts = count_findings_by_severity(scan)

    sev_colors = {
        "CRITICAL": "#FF3030",
        "HIGH": "#F97316",
        "MEDIUM": "#EAB308",
        "LOW": "#60A5FA",
        "INFO": "#929292",
    }

    findings_html_parts: list[str] = []
    for f in scan.findings:
        color = sev_colors.get(f.severity.value, "#929292")
        loc = html.escape(format_location(f.file_path, f.line_number, f.byte_offset))
        findings_html_parts.append(
            f"""
            <div class="card" style="border-left: 4px solid {color};">
              <div class="finding-header">
                <span class="badge" style="background:{color}22;color:{color};border:1px solid {color}66;">
                  {html.escape(f.severity.value)}
                </span>
                <span class="meta-tag">{html.escape(f.category.value)}</span>
                <span class="meta-tag">{html.escape(f.rule_id)}</span>
                <span class="meta-tag">Confidence: {html.escape(f.confidence.value)}</span>
              </div>
              <h3>{html.escape(f.title)}</h3>
              <p class="loc"><code>{loc}</code></p>
              <pre class="evidence">{html.escape(f.evidence)}</pre>
              <div class="explain-grid">
                <div>
                  <h4>Simple Explanation</h4>
                  <p>{html.escape(f.simple_explanation)}</p>
                  <h4>Potential Impact</h4>
                  <p>{html.escape(f.potential_impact)}</p>
                </div>
                <div>
                  <h4>Technical Explanation</h4>
                  <p>{html.escape(f.technical_explanation)}</p>
                  <h4>Recommended Action</h4>
                  <p>{html.escape(f.recommended_action)}</p>
                </div>
              </div>
            </div>
            """
        )

    findings_block = (
        "".join(findings_html_parts)
        if findings_html_parts
        else '<div class="card"><p>No findings were recorded during this scan.</p></div>'
    )

    recs_html = "".join(f"<li>{html.escape(r)}</li>" for r in a.recommendations)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>RepoGuard Report — {html.escape(meta.identity)}</title>
  <style>
    body {{
      background: #080808;
      color: #F5F5F5;
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      margin: 0;
      padding: 32px;
      line-height: 1.55;
    }}
    .container {{ max-width: 1100px; margin: 0 auto; }}
    .header {{
      background: #111111;
      border: 1px solid #262626;
      border-top: 3px solid #B91C1C;
      border-radius: 10px;
      padding: 24px;
      margin-bottom: 20px;
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 14px;
      margin-bottom: 20px;
    }}
    .kpi, .card {{
      background: #181818;
      border: 1px solid #262626;
      border-radius: 8px;
      padding: 16px 18px;
      margin-bottom: 14px;
    }}
    .kpi-label {{ color: #929292; font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; }}
    .kpi-val {{ font-size: 24px; font-weight: 700; margin-top: 4px; }}
    .badge {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: 700;
      margin-right: 6px;
    }}
    .meta-tag {{
      display: inline-block;
      background: #111111;
      border: 1px solid #303030;
      color: #CFCFCF;
      padding: 2px 8px;
      border-radius: 4px;
      font-size: 11px;
      margin-right: 6px;
    }}
    pre.evidence, code {{
      font-family: "JetBrains Mono", Consolas, monospace;
      background: #0D0D0D;
      border: 1px solid #2A2A2A;
      border-radius: 6px;
      padding: 10px 12px;
      overflow-x: auto;
      font-size: 12px;
      color: #E5E5E5;
    }}
    code {{ padding: 2px 6px; }}
    .explain-grid {{
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 18px;
      margin-top: 10px;
    }}
    h1, h2, h3, h4 {{ margin: 0 0 8px 0; }}
    h4 {{ color: #929292; font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; }}
    .muted {{ color: #929292; font-size: 13px; }}
    @media (max-width: 768px) {{ .explain-grid {{ grid-template-columns: 1fr; }} }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div class="muted">REPOGUARD PRE-INSTALLATION SECURITY INTELLIGENCE REPORT</div>
      <h1>{html.escape(meta.identity)}</h1>
      <p class="muted">Scan ID: {html.escape(scan.scan_id)} &bull; Timestamp (UTC): {html.escape(scan.timestamp_utc)} &bull; Source: {html.escape(meta.source_type)}</p>
      <p>{html.escape(summary_text)}</p>
    </div>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">Risk Score</div>
        <div class="kpi-val">{a.risk_score} / 100 ({html.escape(a.risk_classification.value)})</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Security Verdict</div>
        <div class="kpi-val" style="font-size:16px;">{html.escape(a.security_verdict.value)}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Provenance Confidence</div>
        <div class="kpi-val" style="font-size:18px;">{html.escape(a.provenance_confidence)}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Coverage / Completeness</div>
        <div class="kpi-val" style="font-size:18px;">{a.coverage.files_scanned}/{a.coverage.files_total} ({html.escape(a.scan_completeness.value)})</div>
      </div>
    </div>

    <div class="card">
      <h3>Severity Summary</h3>
      <p class="muted">Critical: {counts['CRITICAL']} &bull; High: {counts['HIGH']} &bull; Medium: {counts['MEDIUM']} &bull; Low: {counts['LOW']} &bull; Info: {counts['INFO']}</p>
      <h4>Recommendations</h4>
      <ul>{recs_html}</ul>
    </div>

    <h2 style="margin: 22px 0 12px 0;">Detailed Findings</h2>
    {findings_block}
  </div>
</body>
</html>
"""
