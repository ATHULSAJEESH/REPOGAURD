"""Scanner for AI agent skills, instruction files, and YAML/JSON tool definitions."""

from __future__ import annotations

import json
import posixpath
from typing import Any

import yaml

from core.models import Category, Confidence, Finding, ScannedFile, Severity
from core.security.prompt_injection import analyze_prompt_text

AI_SKILL_FILENAMES: frozenset[str] = frozenset(
    {
        "skill.md",
        "claude.md",
        "agents.md",
        "gemini.md",
        "copilot-instructions.md",
        "cursorrules",
        ".cursorrules",
        ".windsurfrules",
    }
)


def _is_ai_doc(path: str) -> tuple[bool, bool]:
    """Return (should_scan, is_priority_ai_doc)."""
    lower = path.lower()
    base = posixpath.basename(lower)
    if base in AI_SKILL_FILENAMES:
        return True, True
    if any(k in lower for k in ("skill", "agent", "prompt", "claude", "gemini")):
        if base.endswith((".md", ".txt", ".yaml", ".yml", ".json")):
            return True, True
    if base.endswith((".md", ".markdown")):
        return True, False
    return False, False


def _flatten_strings(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    """Extract (key_path, text_value) pairs from parsed YAML/JSON structures."""
    items: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_path = f"{prefix}.{k}" if prefix else str(k)
            items.extend(_flatten_strings(v, key_path))
    elif isinstance(obj, list):
        for idx, v in enumerate(obj):
            items.extend(_flatten_strings(v, f"{prefix}[{idx}]"))
    elif isinstance(obj, str) and len(obj) >= 8:
        items.append((prefix, obj))
    return items


def scan_ai_skills(files: list[ScannedFile]) -> list[Finding]:
    """Inspect AI instruction files and structured YAML/JSON tool definitions."""
    findings: list[Finding] = []

    for sf in files:
        if sf.is_binary or not sf.content:
            continue

        lower = sf.path.lower()
        base = posixpath.basename(lower)
        should_scan_doc, is_priority = _is_ai_doc(sf.path)

        if should_scan_doc:
            findings.extend(
                analyze_prompt_text(sf.path, sf.content, is_priority_ai_doc=is_priority)
            )

        # Safely parse YAML / JSON tool or skill definitions using yaml.safe_load / json.loads
        if base.endswith((".yaml", ".yml")):
            try:
                parsed = yaml.safe_load(sf.content)
            except yaml.YAMLError:
                continue
            for key_path, text_val in _flatten_strings(parsed):
                if any(
                    hint in key_path.lower()
                    for hint in ("description", "prompt", "instruction", "system", "command", "tool")
                ):
                    sub_findings = analyze_prompt_text(
                        sf.path, text_val, is_priority_ai_doc=True
                    )
                    for f in sub_findings:
                        f.evidence = f"[{key_path}] {f.evidence}"
                        f.dedup_key = f"{f.rule_id}:{sf.path}:{key_path}"
                    findings.extend(sub_findings)

        elif base.endswith(".json") and "mcp" not in base:
            # Inspect non-MCP JSON files that look like agent/tool/skill manifests
            if any(k in lower for k in ("skill", "agent", "tool", "plugin", "manifest", "prompt")):
                try:
                    parsed = json.loads(sf.content)
                except ValueError:
                    continue
                for key_path, text_val in _flatten_strings(parsed):
                    sub_findings = analyze_prompt_text(
                        sf.path, text_val, is_priority_ai_doc=True
                    )
                    for f in sub_findings:
                        f.evidence = f"[{key_path}] {f.evidence}"
                        f.dedup_key = f"{f.rule_id}:{sf.path}:{key_path}"
                    findings.extend(sub_findings)

    return findings
