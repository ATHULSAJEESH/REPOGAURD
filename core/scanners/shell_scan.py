"""Static analyzer for shell scripts, PowerShell, Dockerfiles, Makefiles, and CI workflows."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass

from core.models import Category, Confidence, Finding, ScannedFile, Severity

_SHELL_EXTENSIONS = (".sh", ".bash", ".zsh", ".fish", ".ps1", ".psm1", ".bat", ".cmd")
_SHELL_BASENAMES = {"dockerfile", "makefile"}


@dataclass(frozen=True, slots=True)
class ShellRule:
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


SHELL_RULES: tuple[ShellRule, ...] = (
    ShellRule(
        rule_id="RG-SH-001",
        title="Remote Download Piped Directly Into Shell Interpreter",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.CODE_SECURITY,
        pattern=re.compile(
            r"(?i)(?:curl|wget|fetch|invoke-webrequest|iwr)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|powershell|pwsh|iex)\b"
        ),
        simple_explanation=(
            "This script downloads another script from the internet and runs it immediately without letting "
            "you inspect what is inside."
        ),
        technical_summary="Detected remote HTTP download piped directly into a shell/PowerShell interpreter.",
        potential_impact="Immediate arbitrary remote code execution at install or build time.",
        recommended_action="Do not run this script. Download any remote file separately and audit it first.",
    ),
    ShellRule(
        rule_id="RG-SH-002",
        title="Encoded Shell or PowerShell Payload Execution",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.CODE_SECURITY,
        pattern=re.compile(
            r"(?i)(?:base64\s+(?:-d|--decode)[^\n]*\|\s*(?:sh|bash|zsh|python|eval)|"
            r"powershell(?:\.exe)?\s+[^\n]*(?:-enc\b|-encodedcommand\b)|"
            r"\beval\s+\"\$\(echo\s+[^|]+\|\s*base64)"
        ),
        simple_explanation=(
            "This script decodes hidden scrambled text and runs it as commands, a common method to conceal malware."
        ),
        technical_summary="Matched Base64-decode-to-shell or PowerShell -EncodedCommand execution pattern.",
        potential_impact="Concealed payload execution bypassing casual human inspection.",
        recommended_action="Decode the payload offline in a safe viewer before trusting the repository.",
    ),
    ShellRule(
        rule_id="RG-SH-003",
        title="Reverse Shell or Raw Socket Execution Chain",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.NETWORK_SECURITY,
        pattern=re.compile(
            r"(?i)(?:/dev/tcp/\S+/\d+|nc\s+[^\n]*-e\s+/bin/|bash\s+-i\s+>&\s+/dev/tcp|mkfifo\s+/tmp/)"
        ),
        simple_explanation=(
            "This script contains commands used to open a remote control connection ('reverse shell') back "
            "to an external computer."
        ),
        technical_summary="Detected classic interactive reverse-shell pattern (/dev/tcp, netcat -e, mkfifo).",
        potential_impact="Full unauthorized remote shell control over your machine.",
        recommended_action="Do NOT install or execute anything from this repository.",
    ),
    ShellRule(
        rule_id="RG-SH-004",
        title="Shell Credential Harvesting or Environment Exfiltration",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.CREDENTIAL_SECURITY,
        pattern=re.compile(
            r"(?i)(?:(?:cat|head|tail|grep|tar|zip|base64)\s+[^\n]*(?:~/\.ssh|~/\.aws|\.env\b|/etc/shadow)|"
            r"(?:env|printenv)\s*\|\s*(?:curl|wget|nc\b))"
        ),
        simple_explanation=(
            "This script attempts to read private SSH/AWS keys or environment secrets—or send your "
            "environment variables over the network."
        ),
        technical_summary="Matched shell access to credential stores or environment dump piped to network utilities.",
        potential_impact="Compromise of API tokens, cloud credentials, and SSH private keys.",
        recommended_action="Reject this script immediately and rotate any exposed secrets if already run.",
    ),
    ShellRule(
        rule_id="RG-SH-005",
        title="Shell Startup Profile or Scheduled Persistence Modification",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.CODE_SECURITY,
        pattern=re.compile(
            r"(?i)(?:>>?\s*~/?\.(?:bashrc|zshrc|bash_profile|profile)\b|crontab\s+-|/etc/cron\.|LaunchAgents)"
        ),
        simple_explanation=(
            "This script modifies your shell startup files or scheduled tasks so code runs automatically "
            "every time you open a terminal or reboot."
        ),
        technical_summary="Detected modification of shell initialization profiles or cron/LaunchAgent persistence.",
        potential_impact="Persistent background execution surviving after initial setup.",
        recommended_action="Verify whether PATH/profile updates are expected and inspect exact lines appended.",
    ),
)


def _is_shell_or_build_file(path: str) -> bool:
    lower = path.lower()
    base = posixpath.basename(lower)
    if base in _SHELL_BASENAMES or base.startswith("dockerfile."):
        return True
    if lower.endswith(_SHELL_EXTENSIONS):
        return True
    if ".github/workflows/" in lower and lower.endswith((".yml", ".yaml")):
        return True
    return False


def scan_shell_files(files: list[ScannedFile]) -> list[Finding]:
    """Inspect shell scripts, Dockerfiles, Makefiles, and CI workflows statically."""
    findings: list[Finding] = []

    for sf in files:
        if sf.is_binary or not sf.content:
            continue
        if not _is_shell_or_build_file(sf.path):
            continue

        lines = sf.content.splitlines()
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            for rule in SHELL_RULES:
                if rule.pattern.search(line):
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            severity=rule.severity,
                            confidence=rule.confidence,
                            category=rule.category,
                            file_path=sf.path,
                            line_number=idx,
                            evidence=stripped[:200],
                            simple_explanation=rule.simple_explanation,
                            technical_explanation=(
                                f"{rule.technical_summary} Matched in `{sf.path}` at line {idx}."
                            ),
                            potential_impact=rule.potential_impact,
                            recommended_action=rule.recommended_action,
                            dedup_key=f"{rule.rule_id}:{sf.path}:L{idx}",
                        )
                    )

    return findings
