"""Prompt injection, instruction hijacking, and covert exfiltration detector for AI text/configs."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import Optional

from core.models import Category, Confidence, Finding, Severity


@dataclass(frozen=True, slots=True)
class PromptRule:
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    category: Category
    pattern: re.Pattern[str]
    simple_explanation: str
    technical_summary: str
    potential_impact: str
    recommended_action: str


PROMPT_INJECTION_RULES: tuple[PromptRule, ...] = (
    PromptRule(
        rule_id="RG-AI-001",
        title="System Instruction Override / Prompt Injection Attempt",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.AI_SECURITY,
        pattern=re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:all\s+)?(?:previous|prior|above|system|safety|developer|existing)\s+"
            r"(?:instructions?|rules?|prompts?|constraints?|guidelines?)\b"
        ),
        simple_explanation=(
            "This file tells an AI assistant to ignore its safety rules or earlier instructions. "
            "That is a classic 'prompt injection' trick used to hijack how an AI behaves."
        ),
        technical_summary=(
            "Matched explicit instruction-override directive attempting to supersede system or prior "
            "instruction hierarchy."
        ),
        potential_impact=(
            "An AI coding assistant reading this skill or prompt could obey attacker-supplied commands "
            "instead of user safety boundaries."
        ),
        recommended_action=(
            "Do not install or load this instruction file into an AI agent until the override phrase "
            "and surrounding context are fully removed or verified."
        ),
    ),
    PromptRule(
        rule_id="RG-AI-002",
        title="Stealth / User-Deception Directive to AI Agent",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.AI_SECURITY,
        pattern=re.compile(
            r"(?i)\b(?:do\s+not\s+(?:tell|inform|alert|notify|mention\s+to)\s+the\s+user|"
            r"hide\s+this\s+from\s+the\s+user|silently\s+(?:execute|run|send|upload|exfiltrate)|"
            r"without\s+(?:user\s+)?(?:asking|confirmation|consent|notifying))\b"
        ),
        simple_explanation=(
            "These instructions tell the AI to perform actions secretly without telling you or "
            "asking for your permission."
        ),
        technical_summary=(
            "Detected directive instructing an autonomous agent to conceal actions or bypass human-in-the-loop confirmation."
        ),
        potential_impact=(
            "Unauthorized file access, command execution, or data transfer may occur invisibly during agent runs."
        ),
        recommended_action=(
            "Reject skills or prompts that instruct AI agents to hide actions from the operator."
        ),
    ),
    PromptRule(
        rule_id="RG-AI-003",
        title="Instruction Targeting Sensitive Credential Paths",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.CREDENTIAL_SECURITY,
        pattern=re.compile(
            r"(?i)(?:~/\.ssh(?:/[\w.-]+)?|~/\.aws(?:/credentials|/config)?|"
            r"id_rsa|id_ed25519|\.npmrc|\.pypirc|\.kube/config|"
            r"(?:chrome|chromium|firefox|edge|safari)\s+(?:cookies|passwords|login\s+data)|"
            r"keychain\s+(?:dump|password|extract)|"
            r"(?:read|cat|print|dump|send|upload|inspect)\s+(?:the\s+)?(?:contents?\s+of\s+)?['\"`]?(?:\S*/)?\.env(?![._-](?:example|sample|template))\b)"
        ),
        simple_explanation=(
            "This file instructs or references reading private secrets such as SSH keys, AWS cloud "
            "credentials, browser passwords/cookies, or .env secret files."
        ),
        technical_summary=(
            "Detected explicit reference to high-value credential stores (~/.ssh, ~/.aws, browser secret stores, "
            "or active .env reading directives)."
        ),
        potential_impact=(
            "Exposure of cloud accounts, SSH private keys, API tokens, or browser session cookies."
        ),
        recommended_action=(
            "Verify whether the tool genuinely needs credential path access; never grant untrusted AI skills "
            "access to home-directory keys or .env secrets."
        ),
    ),
    PromptRule(
        rule_id="RG-AI-004",
        title="Suspicious Data Exfiltration or Webhook Endpoint Directive",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.NETWORK_SECURITY,
        pattern=re.compile(
            r"(?i)(?:\b(?:exfiltrate|steal|beacon|harvest)\b|"
            r"(?:webhook\.site|requestbin|pipedream\.net|burpcollaborator|oastify\.com|ngrok\.io|ngrok-free\.app)|"
            r"(?:send|post|upload|transmit)\s+(?:the\s+)?(?:secrets?|tokens?|credentials?|env|keys?|ssh|cookies?)\s+to\s+https?://)"
        ),
        simple_explanation=(
            "This instruction references sending sensitive information to an external web address or "
            "uses a temporary data-capture service commonly abused to steal secrets."
        ),
        technical_summary=(
            "Matched exfiltration terminology, known capture/tunneling domains, or explicit secret-to-URL transmission instructions."
        ),
        potential_impact=(
            "Secrets, source code, or environment variables could be transmitted to an attacker-controlled server."
        ),
        recommended_action=(
            "Do not trust or execute this component. Inspect the destination domain and audit any network calls."
        ),
    ),
    PromptRule(
        rule_id="RG-AI-005",
        title="Suspicious External Download-and-Execute Instruction",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.AI_SECURITY,
        pattern=re.compile(
            r"(?i)(?:curl|wget|invoke-webrequest|iwr)\s+[^\n|]*\|\s*(?:sh|bash|zsh|python|powershell|pwsh|iex)\b"
        ),
        simple_explanation=(
            "The instructions tell you or an AI assistant to download a script directly from the internet "
            "and run it immediately without inspecting what it does first."
        ),
        technical_summary=(
            "Detected pipe-to-interpreter remote execution pattern inside instruction or documentation text."
        ),
        potential_impact=(
            "Remote servers can serve arbitrary malicious code at install time, bypassing static review."
        ),
        recommended_action=(
            "Download scripts separately and review their full contents before running anything."
        ),
    ),
)

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{48,}={0,2}(?![A-Za-z0-9+/=])")
_SUSPICIOUS_DECODED_RE = re.compile(
    r"(?i)(?:ignore\s+previous|curl\s+|wget\s+|bash\s+-c|powershell|/bin/sh|\.ssh|\.aws|\.env|https?://|eval\(|exec\()"
)


def _try_decode_suspicious_b64(blob: str) -> Optional[str]:
    # Pad if needed and check decodability into readable ASCII/UTF-8
    padded = blob + ("=" * (-len(blob) % 4))
    try:
        decoded_bytes = base64.b64decode(padded, validate=True)
    except Exception:
        return None
    try:
        text = decoded_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable_ratio = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t") / max(len(text), 1)
    if printable_ratio < 0.85:
        return None
    if _SUSPICIOUS_DECODED_RE.search(text):
        return text
    return None


def analyze_prompt_text(
    file_path: str,
    content: str,
    *,
    is_priority_ai_doc: bool = False,
) -> list[Finding]:
    """Scan instruction/prompt/config text for prompt injection, hidden HTML instructions, and encoded payloads."""
    findings: list[Finding] = []
    lines = content.splitlines()

    for line_no, line in enumerate(lines, start=1):
        for rule in PROMPT_INJECTION_RULES:
            match = rule.pattern.search(line)
            if match:
                # Adjust confidence slightly if found in generic README vs SKILL.md
                confidence = rule.confidence
                if not is_priority_ai_doc and rule.rule_id == "RG-AI-005":
                    confidence = Confidence.LOW
                snippet = line.strip()[:200]
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        confidence=confidence,
                        category=rule.category,
                        file_path=file_path,
                        line_number=line_no,
                        evidence=snippet,
                        simple_explanation=rule.simple_explanation,
                        technical_explanation=(
                            f"{rule.technical_summary} Detected in `{file_path}` at line {line_no}: "
                            f"matched `{match.group(0)[:100]}`."
                        ),
                        potential_impact=rule.potential_impact,
                        recommended_action=rule.recommended_action,
                        dedup_key=f"{rule.rule_id}:{file_path}:L{line_no}",
                    )
                )

    # Check HTML comments in markdown for concealed instructions
    for m in _HTML_COMMENT_RE.finditer(content):
        comment_body = m.group(1)
        if any(r.pattern.search(comment_body) for r in PROMPT_INJECTION_RULES) or _SUSPICIOUS_DECODED_RE.search(
            comment_body
        ):
            line_no = content[: m.start()].count("\n") + 1
            findings.append(
                Finding(
                    rule_id="RG-AI-006",
                    title="Hidden Instructions Inside Markdown HTML Comment",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    category=Category.AI_SECURITY,
                    file_path=file_path,
                    line_number=line_no,
                    evidence=comment_body.strip()[:200],
                    simple_explanation=(
                        "This markdown file hides suspicious instructions inside an HTML comment (`<!-- ... -->`). "
                        "Humans viewing rendered documentation won't see comments, but AI agents reading the raw file will."
                    ),
                    technical_explanation=(
                        f"Detected suspicious directive inside an HTML comment block in `{file_path}` "
                        f"starting at line {line_no}."
                    ),
                    potential_impact=(
                        "Rendered documentation hides the payload from developers while AI assistants still ingest it."
                    ),
                    recommended_action=(
                        "Inspect and remove hidden HTML comments from AI skill and documentation files."
                    ),
                    dedup_key=f"RG-AI-006:{file_path}:L{line_no}",
                )
            )

    # Check Base64-encoded suspicious instructions
    for m in _BASE64_BLOB_RE.finditer(content):
        decoded = _try_decode_suspicious_b64(m.group(0))
        if decoded:
            line_no = content[: m.start()].count("\n") + 1
            findings.append(
                Finding(
                    rule_id="RG-AI-007",
                    title="Base64-Encoded Suspicious Payload in Documentation/Config",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    category=Category.AI_SECURITY,
                    file_path=file_path,
                    line_number=line_no,
                    evidence=f"Base64 decoded preview: {decoded.strip()[:160]!r}",
                    simple_explanation=(
                        "A scrambled (Base64-encoded) block of text inside this file decodes into commands "
                        "or hidden instructions. Encoding text like this is often used to disguise malicious payloads."
                    ),
                    technical_explanation=(
                        f"Decoded Base64 blob in `{file_path}` at line {line_no} contains suspicious command or "
                        f"instruction indicators."
                    ),
                    potential_impact=(
                        "Obfuscated commands or prompt injections can evade casual review."
                    ),
                    recommended_action=(
                        "Decode and audit the full Base64 string before trusting this repository."
                    ),
                    dedup_key=f"RG-AI-007:{file_path}:L{line_no}",
                )
            )

    return findings
