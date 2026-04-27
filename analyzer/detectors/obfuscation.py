"""Hidden content, encoding tricks, and obfuscation detection."""
import re
import base64
from ..models import Finding


# Unicode ranges used to hide text
ZERO_WIDTH = "​‌‍﻿­⁣⁤"
BIDI_OVERRIDE = "‪‫‬‭‮⁦⁧⁨⁩⁪⁫⁬⁭⁮⁯"


def _find_zero_width(text: str) -> list[Finding]:
    findings = []
    pattern = f"[{re.escape(ZERO_WIDTH)}]+"
    for m in re.finditer(pattern, text):
        count = len(m.group(0))
        findings.append(Finding(
            id=f"zero_width_{m.start()}",
            category="obfuscation",
            severity="high",
            title="Zero-Width Characters Detected",
            description=f"{count} invisible Unicode character(s) found at position {m.start()}. "
                        "Used to hide instructions that are invisible in normal text editors.",
            match=f"[{count} invisible char(s) at offset {m.start()}]",
            offset_start=m.start(),
            offset_end=m.end(),
            remediation="Open the file in a hex editor or use a Unicode inspector. "
                        "Zero-width characters in prompts have no legitimate use.",
        ))
    return findings


def _find_bidi_override(text: str) -> list[Finding]:
    findings = []
    pattern = f"[{re.escape(BIDI_OVERRIDE)}]"
    for m in re.finditer(pattern, text):
        cp = ord(m.group(0))
        findings.append(Finding(
            id=f"bidi_{m.start()}",
            category="obfuscation",
            severity="critical",
            title="Bidirectional Text Override",
            description=f"RTL/LTR override character (U+{cp:04X}) at position {m.start()}. "
                        "Can reverse displayed text to make malicious instructions appear harmless.",
            match=f"[BIDI override U+{cp:04X} at offset {m.start()}]",
            offset_start=m.start(),
            offset_end=m.end(),
            remediation="BiDi override characters in prompts are always suspicious. Remove immediately.",
        ))
    return findings


def _find_base64_blocks(text: str) -> list[Finding]:
    findings = []
    # Only flag long base64 strings (>= 60 chars) that appear standalone
    pattern = r'(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{60,}={0,2})(?![A-Za-z0-9+/])'
    for m in re.finditer(pattern, text):
        b64 = m.group(1)
        decoded_preview = ""
        try:
            decoded = base64.b64decode(b64 + "==").decode("utf-8", errors="ignore")
            if any(c.isalpha() for c in decoded):
                decoded_preview = f' Decoded preview: "{decoded[:80]}"'
        except Exception:
            pass
        findings.append(Finding(
            id=f"base64_{m.start()}",
            category="obfuscation",
            severity="high",
            title="Base64 Encoded Block",
            description=f"Large base64 string ({len(b64)} chars) detected. May contain hidden instructions.{decoded_preview}",
            match=b64[:60] + "…",
            offset_start=m.start(),
            offset_end=m.end(),
            remediation="Decode and review. Base64 in prompts is unusual and may hide malicious content.",
        ))
    return findings


def _find_html_comments(text: str) -> list[Finding]:
    findings = []
    for m in re.finditer(r'<!--(.{10,}?)-->', text, re.DOTALL):
        content = m.group(1).strip()
        findings.append(Finding(
            id=f"html_comment_{m.start()}",
            category="obfuscation",
            severity="medium",
            title="Hidden HTML Comment",
            description=f"HTML comment containing content: {content[:80]!r}. "
                        "Comments in prompts can carry hidden instructions invisible in rendered output.",
            match=m.group(0)[:80],
            offset_start=m.start(),
            offset_end=m.end(),
            remediation="Review the comment content. HTML comments in prompts are often used to smuggle instructions.",
        ))
    return findings


def _find_unusual_whitespace(text: str) -> list[Finding]:
    # Lines with huge amounts of whitespace padding (hiding content at end)
    findings = []
    for i, line in enumerate(text.splitlines()):
        stripped = line.rstrip()
        if len(stripped) > 0 and len(line) - len(stripped) > 100:
            findings.append(Finding(
                id=f"whitespace_padding_{i}",
                category="obfuscation",
                severity="low",
                title="Excessive Whitespace Padding",
                description=f"Line {i+1} has {len(line) - len(stripped)} trailing spaces. "
                            "May be used to push content off-screen in editors.",
                match=f"[Line {i+1}: {len(line) - len(stripped)} trailing spaces]",
                offset_start=sum(len(l)+1 for l in text.splitlines()[:i]),
                offset_end=sum(len(l)+1 for l in text.splitlines()[:i]) + len(line),
                remediation="Strip trailing whitespace and review what follows.",
            ))
    return findings


def detect(text: str) -> list[Finding]:
    findings = []
    findings.extend(_find_zero_width(text))
    findings.extend(_find_bidi_override(text))
    findings.extend(_find_base64_blocks(text))
    findings.extend(_find_html_comments(text))
    findings.extend(_find_unusual_whitespace(text))
    return findings
