# RepoGuard

**Pre-Installation Cybersecurity Intelligence Platform for GitHub Repositories, MCP Servers, and AI Agent Skills.**

RepoGuard analyzes untrusted repositories, Model Context Protocol (MCP) server configurations, and AI agent instruction files (`SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`) **before** you clone, install, trust, or execute them.

---

## Key Capabilities

- **Three Safe Ingestion Channels**
  - **GitHub REST API Inspection:** Validates public `https://github.com/owner/repo` URLs (with strict SSRF prevention), fetches repository & owner provenance, commit history, releases, file tree inventory, and prioritized raw files without cloning or executing anything.
  - **Hardened In-Memory ZIP Loader:** Inspects `.zip` archives purely in memory with ZIP Slip path-traversal blocking, POSIX symlink rejection, compression-ratio zip-bomb protection, nested archive depth limits, and binary detection.
  - **Local Folder / Multi-File Upload:** Restricts inspection strictly to explicitly supplied files without modifying or executing local scripts.
- **Modular Security Detection Engine**
  - **AI Skill & Prompt Injection:** Detects system prompt overrides, stealth directives, credential path targeting (`.env`, `~/.ssh`, `~/.aws`, browser cookie/password stores), exfiltration URLs, hidden Markdown HTML comments, and Base64-encoded instructions.
  - **Hidden Unicode & Trojan Source:** Detects zero-width characters (`U+200B`, `U+200D`, mid-file `U+FEFF`), bidirectional overrides (`U+202E`, `U+2066`–`U+2069`), and invisible Unicode Tag smuggling (`U+E0000`–`U+E007F`).
  - **MCP Security:** Statically inspects `mcp.json`, `.mcp.json`, `claude_desktop_config.json`, `cursor_mcp.json`, and `package.json` `mcp` blocks for shell-spawning commands, broad filesystem args, sensitive env vars, raw IP/tunnel endpoints, and prompt-injected tool descriptions.
  - **Contextual Static Code Analysis:**
    - **Python (`ast`):** Contextual detection of `eval`/`exec` (especially paired with `b64decode`/`decompress`), `subprocess` (`shell=True` vs argument lists), dynamic imports, credential paths, and outbound network calls.
    - **JavaScript / TypeScript:** `package.json` lifecycle hooks (`preinstall`, `postinstall`, `install`), `child_process`, `eval`/`new Function`, obfuscation patterns, and suspicious endpoints.
    - **Shell & CI Workflows:** `curl | bash`, `wget | sh`, `base64 -d | sh`, `powershell -EncodedCommand`, reverse shells, credential harvesting, and startup persistence.
  - **Supply Chain Intelligence (OSV.dev):** Parses `requirements.txt` and `package.json` and queries `api.osv.dev` for known CVEs/GHSAs. Unpinned or unresolvable versions are marked `UNKNOWN` rather than safe.
  - **Repository Provenance:** Evaluates repository/owner age, commit history, initial commit size, stars-to-forks ratio, contributors, and releases without assuming unsigned commits or low popularity are malicious.
- **Explainable Risk Intelligence & RPM Gauge**
  - Automotive RPM-style semicircular Plotly risk gauge (`0–100`).
  - Separates **Repository Risk Score**, **Provenance Confidence**, **Security Verdict**, **Detection Coverage**, and **Scan Completeness**.
  - Never marks a partial or failed scan as safe.
  - Every finding includes both a **Simple Explanation** (plain English) and a **Technical Explanation** (evidence, line/byte offset, impact, remediation).
- **Reporting:** Exportable JSON and standalone dark-themed HTML intelligence reports.

---

## Project Structure

```text
RepoGuard/
├── app.py
├── requirements.txt
├── README.md
├── LICENSE
├── .streamlit/
│   └── config.toml
├── assets/
│   └── styles.css
├── core/
│   ├── models.py
│   ├── ingestion/
│   │   ├── github.py
│   │   ├── local_loader.py
│   │   ├── safety.py
│   │   └── zip_loader.py
│   ├── scanners/
│   │   ├── ai_skills.py
│   │   ├── javascript_scan.py
│   │   ├── mcp.py
│   │   ├── provenance.py
│   │   ├── python_scan.py
│   │   └── shell_scan.py
│   ├── security/
│   │   ├── dependencies.py
│   │   ├── prompt_injection.py
│   │   └── unicode.py
│   ├── engine/
│   │   ├── findings.py
│   │   └── risk_engine.py
│   └── reporting/
│       ├── explanations.py
│       ├── gauge.py
│       └── reports.py
├── tests/
└── docs/
    └── ARCHITECTURE.md
```

---

## Quick Start

1. **Create and activate a virtual environment (Python 3.11+):**

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS / Linux:
source .venv/bin/activate
```

2. **Install dependencies:**

```bash
pip install -r requirements.txt
```

3. **Run the test suite:**

```bash
pytest -v
```

4. **Launch RepoGuard:**

```bash
streamlit run app.py
```

---

## Security Architecture Notes

- RepoGuard **never** runs `git clone`, `pip install`, `npm install`, `import` on target modules, or executes scanned scripts/MCP servers.
- Outbound HTTP requests are strictly allowlisted to `https://api.github.com`, `https://raw.githubusercontent.com`, and `https://api.osv.dev`, with timeouts and bounded response sizes.
- Optional GitHub Personal Access Tokens are held only in Streamlit session memory and are never written to disk.

---

## License

MIT License — see [LICENSE](LICENSE).
