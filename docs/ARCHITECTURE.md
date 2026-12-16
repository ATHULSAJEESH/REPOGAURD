# RepoGuard Architecture

## Design Principles

1. **Zero Target Execution:** All ingestion and analysis stages operate on raw bytes, decoded text, and Python `ast.parse()` trees. Target code is never compiled, imported, or executed, and MCP servers are never started.
2. **Strict Separation of Signals:**
   - **Repository Risk Score (0–100):** Weighted, deduplicated measure of detected threats and vulnerabilities.
   - **Provenance Confidence:** Independent assessment of GitHub repository history and maintainer signals (`UNAVAILABLE` for local/ZIP scans).
   - **Security Verdict:** Actionable gate (`NO MAJOR ISSUES DETECTED.`, `REVIEW BEFORE INSTALLING.`, `DO NOT INSTALL.`, `SCAN INCOMPLETE — CANNOT ASSESS.`).
   - **Detection Coverage & Scan Completeness:** Transparent accounting of which scanners ran, which files were skipped/truncated, and why.
3. **SSRF & Archive Hardening:**
   - GitHub URLs are validated strictly against `https://github.com/<owner>/<repo>` with no credentials, custom ports, queries, or non-GitHub hosts.
   - HTTP calls verify host membership in `{api.github.com, raw.githubusercontent.com, api.osv.dev}` prior to dispatch and on redirect hops.
   - ZIP archives are read into bounded memory streams; traversal paths (`..`, drive letters, UNC paths), symlinks, encrypted entries, and high compression-ratio entries are rejected before reading.
4. **Dual-Level Explanations:** Every finding maps technical rule matches and `file_path:line` evidence to both a beginner-friendly plain-English explanation and an analyst-ready remediation brief.
