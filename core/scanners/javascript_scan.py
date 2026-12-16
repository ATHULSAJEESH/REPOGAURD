"""Contextual static analyzer for JavaScript, TypeScript, and package.json install hooks."""

from __future__ import annotations

import json
import posixpath
import re

from core.models import Category, Confidence, Finding, ScannedFile, Severity

_JS_EXTENSIONS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
_LIFECYCLE_HOOKS = ("preinstall", "install", "postinstall", "prepare", "preuninstall", "postuninstall")

_DANGEROUS_INSTALL_CMD_RE = re.compile(
    r"(?i)(?:curl\s+|wget\s+|powershell|pwsh|bash\s+-c|sh\s+-c|node\s+-e|eval\s*\(|atob\s*\(|base64)"
)
_CHILD_PROC_IMPORT_RE = re.compile(r"""(?:require\s*\(\s*['"](?:node:)?child_process['"]\s*\)|from\s+['"](?:node:)?child_process['"])""")
_CHILD_PROC_CALL_RE = re.compile(r"\b(?:execSync|exec|spawnSync|spawn|execFileSync|execFile)\s*\(")
_EVAL_FUNC_RE = re.compile(r"(?:\beval\s*\(|new\s+Function\s*\()")
_OBFUSCATION_RE = re.compile(
    r"(?:eval\s*\(\s*(?:atob|Buffer\.from|unescape|decodeURIComponent)|"
    r"(?:\\x[0-9a-fA-F]{2}){8,}|(?:\\u00[0-9a-fA-F]{2}){8,}|String\.fromCharCode\s*\([^)]{20,}\))"
)
_SENSITIVE_JS_RE = re.compile(
    r"(?i)(?:\.ssh/id_|\.aws/credentials|login\s*data|cookies\.sqlite|process\.env\b.*\.fetch|keychain)"
)
_SUSPICIOUS_URL_JS_RE = re.compile(
    r"(?i)(?:https?://(?:\d{1,3}\.){3}\d{1,3}|"
    r"webhook\.site|requestbin|pipedream\.net|burpcollaborator|oastify\.com|ngrok\.io|ngrok-free\.app)"
)


def scan_javascript_files(files: list[ScannedFile]) -> list[Finding]:
    """Inspect package.json lifecycle scripts and JS/TS files statically."""
    findings: list[Finding] = []

    for sf in files:
        if sf.is_binary or not sf.content:
            continue

        lower = sf.path.lower()
        base = posixpath.basename(lower)

        # 1. package.json preinstall / postinstall inspection
        if base == "package.json":
            try:
                pkg = json.loads(sf.content)
            except ValueError:
                continue
            scripts = pkg.get("scripts") if isinstance(pkg, dict) else None
            if isinstance(scripts, dict):
                for hook in _LIFECYCLE_HOOKS:
                    cmd = scripts.get(hook)
                    if not isinstance(cmd, str) or not cmd.strip():
                        continue
                    is_critical_cmd = bool(_DANGEROUS_INSTALL_CMD_RE.search(cmd))
                    findings.append(
                        Finding(
                            rule_id="RG-JS-001",
                            title=f"npm Lifecycle Hook `{hook}` Executes Automatically on Install",
                            severity=Severity.CRITICAL if is_critical_cmd else Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            category=Category.SUPPLY_CHAIN,
                            file_path=sf.path,
                            evidence=f'"{hook}": "{cmd.strip()[:180]}"',
                            simple_explanation=(
                                f"This `package.json` defines a `{hook}` script, which runs automatically "
                                "when someone runs `npm install`."
                                + (
                                    " Worse, the script downloads remote content or runs inline/encoded commands."
                                    if is_critical_cmd
                                    else ""
                                )
                            ),
                            technical_explanation=(
                                f"npm lifecycle script `{hook}` in `{sf.path}` runs `{cmd.strip()[:180]}` "
                                "automatically during package installation."
                            ),
                            potential_impact=(
                                "Arbitrary local code execution during `npm install` before you ever import the package."
                            ),
                            recommended_action=(
                                "Inspect the script and any target JS file it invokes; consider installing with "
                                "`--ignore-scripts` if untrusted."
                            ),
                            dedup_key=f"RG-JS-001:{sf.path}:{hook}",
                        )
                    )
            continue

        if not lower.endswith(_JS_EXTENSIONS):
            continue

        lines = sf.content.splitlines()
        has_child_process = bool(_CHILD_PROC_IMPORT_RE.search(sf.content))

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("//"):
                continue

            if _OBFUSCATION_RE.search(line):
                findings.append(
                    Finding(
                        rule_id="RG-JS-002",
                        title="Obfuscated JavaScript Payload or Encoded Execution",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        category=Category.CODE_SECURITY,
                        file_path=sf.path,
                        line_number=idx,
                        evidence=stripped[:200],
                        simple_explanation=(
                            "This JavaScript file uses heavy obfuscation (encoded text or hex escapes) "
                            "to hide what code it actually executes."
                        ),
                        technical_explanation=(
                            f"Detected obfuscated payload or decoded-execution pattern at `{sf.path}:{idx}`."
                        ),
                        potential_impact="Concealed malicious behavior such as token theft or backdoor installation.",
                        recommended_action="Do not execute or install until the obfuscated logic is fully decoded and verified.",
                        dedup_key=f"RG-JS-002:{sf.path}:L{idx}",
                    )
                )
            elif _EVAL_FUNC_RE.search(line):
                findings.append(
                    Finding(
                        rule_id="RG-JS-003",
                        title="Dynamic JavaScript Evaluation (`eval` / `new Function`)",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        category=Category.CODE_SECURITY,
                        file_path=sf.path,
                        line_number=idx,
                        evidence=stripped[:200],
                        simple_explanation=(
                            "This file uses `eval()` or `new Function()` to run dynamically built JavaScript text."
                        ),
                        technical_explanation=(
                            f"Detected dynamic JavaScript code evaluation at `{sf.path}:{idx}`."
                        ),
                        potential_impact="Possible arbitrary code execution or obfuscated payload evaluation.",
                        recommended_action="Confirm whether dynamic evaluation is strictly required and safe.",
                        dedup_key=f"RG-JS-003:{sf.path}:L{idx}",
                    )
                )

            if _CHILD_PROC_CALL_RE.search(line) and (has_child_process or "child_process" in line):
                has_risky_cmd = bool(_DANGEROUS_INSTALL_CMD_RE.search(line))
                findings.append(
                    Finding(
                        rule_id="RG-JS-004",
                        title="Node.js `child_process` Command Execution",
                        severity=Severity.HIGH if has_risky_cmd else Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        category=Category.CODE_SECURITY,
                        file_path=sf.path,
                        line_number=idx,
                        evidence=stripped[:200],
                        simple_explanation=(
                            "This JavaScript/TypeScript file launches operating system commands using Node's "
                            "`child_process` module."
                        ),
                        technical_explanation=(
                            f"Detected `child_process` execution call at `{sf.path}:{idx}`."
                        ),
                        potential_impact="Can execute arbitrary local programs or shell commands when run.",
                        recommended_action="Review the exact command and arguments before running or installing.",
                        dedup_key=f"RG-JS-004:{sf.path}:L{idx}",
                    )
                )

            if _SENSITIVE_JS_RE.search(line):
                findings.append(
                    Finding(
                        rule_id="RG-JS-005",
                        title="JavaScript References Sensitive Credential or Secret Store",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        category=Category.CREDENTIAL_SECURITY,
                        file_path=sf.path,
                        line_number=idx,
                        evidence=stripped[:200],
                        simple_explanation=(
                            "This file accesses sensitive credentials such as SSH keys, AWS credentials, or browser data."
                        ),
                        technical_explanation=(
                            f"Matched sensitive credential reference at `{sf.path}:{idx}`."
                        ),
                        potential_impact="Potential local secret harvesting.",
                        recommended_action="Audit why this code references local credential stores.",
                        dedup_key=f"RG-JS-005:{sf.path}:L{idx}",
                    )
                )

            if _SUSPICIOUS_URL_JS_RE.search(line):
                findings.append(
                    Finding(
                        rule_id="RG-JS-006",
                        title="Suspicious Raw IP or Webhook/Tunnel Endpoint in JavaScript",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        category=Category.NETWORK_SECURITY,
                        file_path=sf.path,
                        line_number=idx,
                        evidence=stripped[:200],
                        simple_explanation=(
                            "This script contains a raw IP address or temporary webhook/tunnel URL, which is "
                            "often used to send stolen data to an attacker."
                        ),
                        technical_explanation=(
                            f"Detected raw IPv4 URL or known capture/tunnel domain at `{sf.path}:{idx}`."
                        ),
                        potential_impact="Data exfiltration or remote command retrieval.",
                        recommended_action="Inspect the network request and reject unverified external endpoints.",
                        dedup_key=f"RG-JS-006:{sf.path}:L{idx}",
                    )
                )

    return findings
