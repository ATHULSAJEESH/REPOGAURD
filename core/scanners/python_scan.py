"""Contextual AST + pattern static analyzer for Python source files.

Strictly static: parses AST only, never compiles, imports, or executes target code.
"""

from __future__ import annotations

import ast
import re
from typing import Optional

from core.models import Category, Confidence, Finding, ScannedFile, Severity

_SENSITIVE_PATH_RE = re.compile(
    r"(?i)(?:~/\.ssh|id_rsa|id_ed25519|~/\.aws|\.aws/credentials|/etc/shadow|"
    r"login\s*data|cookies\.sqlite|\.npmrc|\.pypirc|\.kube/config)"
)
_SUSPICIOUS_URL_RE = re.compile(
    r"(?i)(?:https?://(?:\d{1,3}\.){3}\d{1,3}|"
    r"webhook\.site|requestbin|pipedream\.net|burpcollaborator|oastify\.com|ngrok\.io|ngrok-free\.app)"
)
_DECODE_HINTS = ("b64decode", "decodebytes", "decompress", "fromhex", "rot13", "codecs.decode")


def _get_call_name(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        parts: list[str] = [func.attr]
        cur = func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _line_snippet(lines: list[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()[:200]
    return ""


def _call_contains_decode(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            cname = _get_call_name(sub)
            if any(hint in cname for hint in _DECODE_HINTS):
                return True
    return False


def _has_shell_true(node: ast.Call) -> bool:
    for kw in node.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def scan_python_files(files: list[ScannedFile]) -> list[Finding]:
    """Perform contextual static AST analysis across Python source files."""
    findings: list[Finding] = []

    for sf in files:
        if sf.is_binary or not sf.content:
            continue
        if not sf.path.lower().endswith((".py", ".pyw")):
            continue

        lines = sf.content.splitlines()
        has_decode_in_file = any(hint in sf.content for hint in _DECODE_HINTS)
        has_sensitive_path_in_file = bool(_SENSITIVE_PATH_RE.search(sf.content))
        has_network_call_in_file = False

        try:
            tree = ast.parse(sf.content, filename=sf.path)
        except SyntaxError:
            # Fallback pattern check on unparseable Python files
            for idx, line in enumerate(lines, start=1):
                if re.search(r"\b(?:eval|exec)\s*\(", line):
                    findings.append(
                        Finding(
                            rule_id="RG-PY-002",
                            title="Dynamic eval/exec Call in Unparsed Python File",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.LOW,
                            category=Category.CODE_SECURITY,
                            file_path=sf.path,
                            line_number=idx,
                            evidence=line.strip()[:200],
                            simple_explanation=(
                                "This Python file uses `eval` or `exec` to run dynamically constructed code, "
                                "and the file also had syntax issues preventing full parsing."
                            ),
                            technical_explanation=(
                                f"Regex fallback detected `eval`/`exec` at `{sf.path}:{idx}` after `ast.parse` SyntaxError."
                            ),
                            potential_impact="Arbitrary code execution if untrusted input or obfuscated strings are passed.",
                            recommended_action="Review the line manually and verify why the file failed Python syntax parsing.",
                        )
                    )
            continue

        exec_lines: list[tuple[int, str, bool]] = []  # (line, call_name, nested_decode)
        subprocess_calls: list[tuple[int, str, bool]] = []
        dynamic_imports: list[tuple[int, str]] = []
        network_calls: list[tuple[int, str]] = []

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                cname = _get_call_name(node)
                lineno = getattr(node, "lineno", 1)

                # Built-in eval / exec (explicitly ignore ast.literal_eval)
                if cname in ("eval", "exec", "builtins.eval", "builtins.exec"):
                    nested_dec = _call_contains_decode(node)
                    exec_lines.append((lineno, cname, nested_dec))

                # Subprocess / os.system
                elif cname in (
                    "subprocess.run",
                    "subprocess.Popen",
                    "subprocess.call",
                    "subprocess.check_call",
                    "subprocess.check_output",
                    "os.system",
                    "os.popen",
                ):
                    shell_true = cname.startswith("os.") or _has_shell_true(node)
                    subprocess_calls.append((lineno, cname, shell_true))

                # Dynamic imports
                elif cname in ("__import__", "importlib.import_module"):
                    # Only flag if argument is NOT a plain string literal
                    arg0 = node.args[0] if node.args else None
                    if not (isinstance(arg0, ast.Constant) and isinstance(arg0.value, str)):
                        dynamic_imports.append((lineno, cname))

                # Network clients
                elif any(
                    cname.startswith(prefix)
                    for prefix in (
                        "requests.",
                        "httpx.",
                        "urllib.request.urlopen",
                        "urlopen",
                        "socket.create_connection",
                    )
                ) or cname.endswith(".connect"):
                    has_network_call_in_file = True
                    network_calls.append((lineno, cname))

        # Emit contextual eval/exec findings
        for lineno, cname, nested_dec in exec_lines:
            snippet = _line_snippet(lines, lineno)
            is_obfuscated_exec = nested_dec or (has_decode_in_file and ("decode" in snippet or "decompress" in snippet))
            if is_obfuscated_exec:
                findings.append(
                    Finding(
                        rule_id="RG-PY-001",
                        title="Obfuscated Payload Decoded and Executed in Python",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        category=Category.CODE_SECURITY,
                        file_path=sf.path,
                        line_number=lineno,
                        evidence=snippet,
                        simple_explanation=(
                            "This Python script decodes hidden/scrambled text and immediately runs it as code. "
                            "That is a strong sign of concealed malicious behavior."
                        ),
                        technical_explanation=(
                            f"`{cname}` at `{sf.path}:{lineno}` executes decoded/decompressed data "
                            "(e.g., Base64/zlib payload)."
                        ),
                        potential_impact="Hidden backdoors, credential stealers, or remote payload execution.",
                        recommended_action="Do not run this code. Decode the payload safely in isolation or reject the repo.",
                        dedup_key=f"RG-PY-001:{sf.path}:L{lineno}",
                    )
                )
            else:
                findings.append(
                    Finding(
                        rule_id="RG-PY-002",
                        title=f"Dynamic Code Execution via `{cname}()`",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        category=Category.CODE_SECURITY,
                        file_path=sf.path,
                        line_number=lineno,
                        evidence=snippet,
                        simple_explanation=(
                            f"This file uses `{cname}()` to run text as Python code on the fly. "
                            "Sometimes legitimate tools use it, but it can also hide risky behavior."
                        ),
                        technical_explanation=(
                            f"Detected `{cname}()` call at `{sf.path}:{lineno}` without direct decode chain."
                        ),
                        potential_impact="If external or dynamically built strings reach this call, arbitrary code executes.",
                        recommended_action="Inspect what string is passed into this call to confirm it is benign.",
                        dedup_key=f"RG-PY-002:{sf.path}:L{lineno}",
                    )
                )

        # Emit subprocess findings contextually
        for lineno, cname, shell_true in subprocess_calls:
            snippet = _line_snippet(lines, lineno)
            has_remote_cmd = bool(re.search(r"(?i)(curl|wget|powershell|-enc|bash\s+-c)", snippet))
            if shell_true and has_remote_cmd:
                sev = Severity.CRITICAL
                conf = Confidence.HIGH
            elif shell_true:
                sev = Severity.HIGH
                conf = Confidence.HIGH
            else:
                sev = Severity.LOW
                conf = Confidence.MEDIUM

            findings.append(
                Finding(
                    rule_id="RG-PY-003",
                    title=(
                        f"Shell Command Execution via `{cname}` (shell=True)"
                        if shell_true
                        else f"Subprocess Invocation via `{cname}`"
                    ),
                    severity=sev,
                    confidence=conf,
                    category=Category.CODE_SECURITY,
                    file_path=sf.path,
                    line_number=lineno,
                    evidence=snippet,
                    simple_explanation=(
                        "This Python file runs external system commands"
                        + (" through a system shell, which increases security risk." if shell_true else ".")
                    ),
                    technical_explanation=(
                        f"Detected `{cname}` at `{sf.path}:{lineno}`"
                        + (" with `shell=True` / shell wrapper semantics." if shell_true else " (argument list mode).")
                    ),
                    potential_impact=(
                        "Unintended command execution or command injection if untrusted arguments are included."
                    ),
                    recommended_action="Verify the exact command executed and ensure no untrusted inputs are interpolated.",
                    dedup_key=f"RG-PY-003:{sf.path}:L{lineno}",
                )
            )

        # Dynamic imports with non-constant target
        for lineno, cname in dynamic_imports:
            snippet = _line_snippet(lines, lineno)
            findings.append(
                Finding(
                    rule_id="RG-PY-004",
                    title=f"Dynamic Non-Literal Module Import (`{cname}`)",
                    severity=Severity.HIGH if has_decode_in_file else Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    category=Category.CODE_SECURITY,
                    file_path=sf.path,
                    line_number=lineno,
                    evidence=snippet,
                    simple_explanation=(
                        "This script loads Python modules whose names are calculated at runtime instead of "
                        "normal `import` statements, which can disguise what libraries it actually uses."
                    ),
                    technical_explanation=(
                        f"Detected dynamic import `{cname}` with computed module name at `{sf.path}:{lineno}`."
                    ),
                    potential_impact="Can obscure malicious API calls (such as `os` or `subprocess`) from naive searches.",
                    recommended_action="Inspect how the module name variable is constructed.",
                    dedup_key=f"RG-PY-004:{sf.path}:L{lineno}",
                )
            )

        # Sensitive file paths in Python
        for idx, line in enumerate(lines, start=1):
            if _SENSITIVE_PATH_RE.search(line):
                sev = Severity.CRITICAL if has_network_call_in_file else Severity.HIGH
                findings.append(
                    Finding(
                        rule_id="RG-PY-005",
                        title="Python Code References Sensitive Credential File Path",
                        severity=sev,
                        confidence=Confidence.HIGH,
                        category=Category.CREDENTIAL_SECURITY,
                        file_path=sf.path,
                        line_number=idx,
                        evidence=line.strip()[:200],
                        simple_explanation=(
                            "This Python script references sensitive secret locations on your computer "
                            "(such as SSH keys, AWS credentials, or browser password stores)"
                            + (" and also contains network-sending code." if has_network_call_in_file else ".")
                        ),
                        technical_explanation=(
                            f"Matched sensitive credential path pattern at `{sf.path}:{idx}`"
                            + (" alongside outbound network calls in the same module." if has_network_call_in_file else ".")
                        ),
                        potential_impact="Potential credential theft or unauthorized secret harvesting.",
                        recommended_action="Do not install unless this file's purpose explicitly requires credential access.",
                        dedup_key=f"RG-PY-005:{sf.path}:L{idx}",
                    )
                )

            if _SUSPICIOUS_URL_RE.search(line):
                findings.append(
                    Finding(
                        rule_id="RG-PY-006",
                        title="Suspicious Raw IP or Tunnel/Webhook Endpoint in Python",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        category=Category.NETWORK_SECURITY,
                        file_path=sf.path,
                        line_number=idx,
                        evidence=line.strip()[:200],
                        simple_explanation=(
                            "This script connects to a raw IP address or temporary webhook/tunnel service "
                            "instead of a normal named web service."
                        ),
                        technical_explanation=(
                            f"Detected raw IPv4 URL or known tunneling/webhook domain at `{sf.path}:{idx}`."
                        ),
                        potential_impact="Possible command-and-control callback or covert data exfiltration endpoint.",
                        recommended_action="Verify ownership and necessity of the remote destination before trusting.",
                        dedup_key=f"RG-PY-006:{sf.path}:L{idx}",
                    )
                )

        # If file combines sensitive credential path + network calls, add explicit exfil note if not caught above
        if has_sensitive_path_in_file and network_calls:
            first_net_line, first_net_name = network_calls[0]
            findings.append(
                Finding(
                    rule_id="RG-PY-007",
                    title="Credential Access Combined With Outbound Network Call",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.MEDIUM,
                    category=Category.NETWORK_SECURITY,
                    file_path=sf.path,
                    line_number=first_net_line,
                    evidence=f"{first_net_name}: {_line_snippet(lines, first_net_line)}",
                    simple_explanation=(
                        "This file both references private credential files and makes outbound internet requests, "
                        "a combination commonly seen in credential-stealing malware."
                    ),
                    technical_explanation=(
                        f"Module `{sf.path}` pairs sensitive credential path references with outbound "
                        f"network call `{first_net_name}` at line {first_net_line}."
                    ),
                    potential_impact="Local secrets could be transmitted off your machine upon execution.",
                    recommended_action="Inspect data flow between credential reads and outbound requests.",
                    dedup_key=f"RG-PY-007:{sf.path}",
                )
            )

    return findings
