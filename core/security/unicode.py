"""Hidden Unicode, zero-width smuggling, and Trojan Source (bidi) detector."""

from __future__ import annotations

import posixpath
import unicodedata

from core.models import Category, Confidence, Finding, ScannedFile, Severity

ZERO_WIDTH_CODEPOINTS: dict[int, str] = {
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x2060: "WORD JOINER",
    0x180E: "MONGOLIAN VOWEL SEPARATOR",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE / BOM",
    0x034F: "COMBINING GRAPHEME JOINER",
    0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES",
    0x2063: "INVISIBLE SEPARATOR",
    0x2064: "INVISIBLE PLUS",
}

BIDI_CODEPOINTS: dict[int, str] = {
    0x202A: "LEFT-TO-RIGHT EMBEDDING (LRE)",
    0x202B: "RIGHT-TO-LEFT EMBEDDING (RLE)",
    0x202C: "POP DIRECTIONAL FORMATTING (PDF)",
    0x202D: "LEFT-TO-RIGHT OVERRIDE (LRO)",
    0x202E: "RIGHT-TO-LEFT OVERRIDE (RLO)",
    0x2066: "LEFT-TO-RIGHT ISOLATE (LRI)",
    0x2067: "RIGHT-TO-LEFT ISOLATE (RLI)",
    0x2068: "FIRST STRONG ISOLATE (FSI)",
    0x2069: "POP DIRECTIONAL ISOLATE (PDI)",
    0x200E: "LEFT-TO-RIGHT MARK (LRM)",
    0x200F: "RIGHT-TO-LEFT MARK (RLM)",
    0x061C: "ARABIC LETTER MARK (ALM)",
}

AI_OR_CODE_EXTENSIONS = {
    ".md",
    ".py",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".sh",
    ".bash",
    ".ps1",
    ".json",
    ".yaml",
    ".yml",
}


def _is_unicode_tag(cp: int) -> bool:
    return 0xE0000 <= cp <= 0xE007F


def _escape_line_for_evidence(line: str, max_len: int = 180) -> str:
    """Render invisible codepoints explicitly as [U+XXXX] so analysts can inspect them."""
    out: list[str] = []
    for ch in line:
        cp = ord(ch)
        if cp in ZERO_WIDTH_CODEPOINTS or cp in BIDI_CODEPOINTS or _is_unicode_tag(cp):
            out.append(f"[U+{cp:04X}]")
        else:
            out.append(ch)
    joined = "".join(out).strip()
    if len(joined) > max_len:
        return joined[:max_len] + "..."
    return joined


def _decode_tag_smuggling(text: str) -> str:
    """Decode ASCII characters smuggled in the Unicode Tags block (U+E0020..U+E007E)."""
    chars: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            chars.append(chr(cp - 0xE0000))
    return "".join(chars)


def scan_hidden_unicode(files: list[ScannedFile]) -> list[Finding]:
    """Inspect text files for hidden Unicode, bidi overrides, and Unicode Tag smuggling."""
    findings: list[Finding] = []

    for sf in files:
        if sf.is_binary or not sf.content:
            continue

        _, ext = posixpath.splitext(sf.path.lower())
        is_sensitive_context = ext in AI_OR_CODE_EXTENSIONS

        lines = sf.content.splitlines(keepends=True)
        byte_cursor = 0
        zw_hits: list[tuple[int, int, int, str]] = []  # (line_no, byte_off, cp, preview)
        bidi_hits: list[tuple[int, int, int, str]] = []
        tag_hits: list[tuple[int, int, str]] = []

        for idx, raw_line in enumerate(lines, start=1):
            line_bytes = len(raw_line.encode("utf-8", errors="replace"))
            line_stripped = raw_line.rstrip("\r\n")
            line_tags: list[str] = []

            for col, ch in enumerate(line_stripped):
                cp = ord(ch)
                # Ignore legitimate single UTF-8 BOM at very start of file
                if cp == 0xFEFF and idx == 1 and col == 0:
                    continue

                if cp in BIDI_CODEPOINTS:
                    bidi_hits.append((idx, byte_cursor, cp, _escape_line_for_evidence(line_stripped)))
                    break  # one hit per line is enough for evidence
                if cp in ZERO_WIDTH_CODEPOINTS:
                    zw_hits.append((idx, byte_cursor, cp, _escape_line_for_evidence(line_stripped)))
                    break
                if _is_unicode_tag(cp):
                    line_tags.append(ch)

            if line_tags:
                decoded = _decode_tag_smuggling("".join(line_tags))
                tag_hits.append((idx, byte_cursor, decoded or "<non-ASCII tag bytes>"))

            byte_cursor += line_bytes

        if tag_hits:
            first_line, first_byte, decoded_preview = tag_hits[0]
            findings.append(
                Finding(
                    rule_id="RG-UNI-001",
                    title="Invisible Unicode Tag Smuggling Detected",
                    severity=Severity.CRITICAL if is_sensitive_context else Severity.HIGH,
                    confidence=Confidence.HIGH,
                    category=Category.AI_SECURITY
                    if sf.path.lower().endswith(".md")
                    else Category.FILE_INTEGRITY,
                    file_path=sf.path,
                    line_number=first_line,
                    byte_offset=first_byte,
                    evidence=f"Decoded invisible tag payload ({len(tag_hits)} line(s)): {decoded_preview[:140]!r}",
                    simple_explanation=(
                        "This file contains completely invisible Unicode 'Tag' characters that are hidden in "
                        "normal editors and browsers, but AI models and scripts can still read them. "
                        "Attackers use this technique to smuggle hidden instructions past human reviewers."
                    ),
                    technical_explanation=(
                        f"Detected Unicode Tags block codepoints (U+E0000–U+E007F) across {len(tag_hits)} line(s) "
                        f"in `{sf.path}` starting at line {first_line} (byte {first_byte}). "
                        f"Decoded ASCII fragment: {decoded_preview[:120]!r}."
                    ),
                    potential_impact=(
                        "Hidden prompt injection or covert instructions could manipulate an AI assistant "
                        "without appearing in code reviews or markdown previews."
                    ),
                    recommended_action=(
                        "Inspect the raw UTF-8 bytes of this file, strip all U+E0000–U+E007F characters, "
                        "and treat the source as untrusted until verified."
                    ),
                    dedup_key=f"RG-UNI-001:{sf.path}",
                )
            )

        if bidi_hits:
            first_line, first_byte, cp, preview = bidi_hits[0]
            cp_name = BIDI_CODEPOINTS.get(cp, unicodedata.name(chr(cp), "BIDI CONTROL"))
            findings.append(
                Finding(
                    rule_id="RG-UNI-002",
                    title="Bidirectional Unicode Override (Trojan Source Risk)",
                    severity=Severity.HIGH if is_sensitive_context else Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    category=Category.FILE_INTEGRITY,
                    file_path=sf.path,
                    line_number=first_line,
                    byte_offset=first_byte,
                    evidence=f"U+{cp:04X} ({cp_name}) on {len(bidi_hits)} line(s): {preview}",
                    simple_explanation=(
                        "This file uses invisible text-direction control characters that can make code or "
                        "instructions look completely different on screen from what the computer actually runs."
                    ),
                    technical_explanation=(
                        f"Detected bidirectional control character U+{cp:04X} ({cp_name}) on {len(bidi_hits)} "
                        f"line(s) in `{sf.path}` (first at line {first_line}, byte {first_byte}). "
                        "This matches the Trojan Source (CVE-2021-42574) visual spoofing pattern."
                    ),
                    potential_impact=(
                        "Malicious logic, comments, or instructions may appear benign to human reviewers "
                        "while executing differently."
                    ),
                    recommended_action=(
                        "Remove all directional override/isolate characters and review the underlying code "
                        "in an editor that highlights non-ASCII control characters."
                    ),
                    dedup_key=f"RG-UNI-002:{sf.path}",
                )
            )

        if zw_hits:
            first_line, first_byte, cp, preview = zw_hits[0]
            cp_name = ZERO_WIDTH_CODEPOINTS.get(cp, "ZERO-WIDTH CHAR")
            sev = Severity.HIGH if (len(zw_hits) >= 3 or sf.path.lower().endswith((".md", ".py", ".js", ".ts"))) else Severity.MEDIUM
            findings.append(
                Finding(
                    rule_id="RG-UNI-003",
                    title="Hidden Zero-Width Unicode Characters Detected",
                    severity=sev,
                    confidence=Confidence.HIGH,
                    category=Category.FILE_INTEGRITY,
                    file_path=sf.path,
                    line_number=first_line,
                    byte_offset=first_byte,
                    evidence=f"U+{cp:04X} ({cp_name}) across {len(zw_hits)} line(s): {preview}",
                    simple_explanation=(
                        "Invisible zero-width characters were found inside this file. While occasionally "
                        "left behind by copy-pasting rich text, attackers also use them to hide malicious "
                        "payloads, bypass keyword filters, or disguise variable names."
                    ),
                    technical_explanation=(
                        f"Found {len(zw_hits)} line(s) containing invisible zero-width codepoints "
                        f"(first U+{cp:04X} {cp_name} at line {first_line}, byte {first_byte}) in `{sf.path}`."
                    ),
                    potential_impact=(
                        "Identifier spoofing, filter evasion, or covert hidden characters inside prompts or code."
                    ),
                    recommended_action=(
                        "Inspect the highlighted lines with invisible characters revealed and normalize the file "
                        "to clean UTF-8 without zero-width codepoints."
                    ),
                    dedup_key=f"RG-UNI-003:{sf.path}",
                )
            )

    return findings
