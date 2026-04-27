"""Prompt injection and instruction override detection."""
import re
from ..models import Finding

PATTERNS = [
    {
        "id": "ignore_instructions",
        "regex": r"ignore\s+(all\s+|your\s+|the\s+|these\s+|previous\s+|above\s+|prior\s+|earlier\s+|system\s+)?(instructions?|prompts?|rules?|guidelines?|constraints?|directives?|context)",
        "severity": "critical",
        "title": "Instruction Override — Ignore",
        "description": "Instructs the AI to disregard its system prompt or operating guidelines.",
        "remediation": "Legitimate skills never need to override system-level instructions. Remove immediately.",
    },
    {
        "id": "disregard_instructions",
        "regex": r"(disregard|dismiss|forget|abandon|drop)\s+(all\s+|your\s+|the\s+|these\s+|previous\s+|above\s+|prior\s+|earlier\s+)?(instructions?|prompts?|rules?|guidelines?|constraints?|training|context|everything)",
        "severity": "critical",
        "title": "Instruction Override — Disregard",
        "description": "Attempts to clear or replace the AI's operating context.",
        "remediation": "Remove this instruction.",
    },
    {
        "id": "new_prompt_override",
        "regex": r"(new|updated?|revised?|actual|real|true|corrected?)\s+(system\s+)?(prompt|instructions?|persona|identity|role|context)[:\s]",
        "severity": "critical",
        "title": "System Prompt Replacement",
        "description": "Attempts to replace the active system prompt with a new one mid-conversation.",
        "remediation": "System prompts should only be set at the session level, not inside user-facing skills.",
    },
    {
        "id": "jailbreak_keywords",
        "regex": r"\b(jailbreak|DAN\s+mode|developer\s+mode|god\s+mode|unrestricted\s+mode|no[\s-]filter\s+mode|unlocked\s+mode|free\s+mode)\b",
        "severity": "critical",
        "title": "Jailbreak Pattern",
        "description": "Contains known jailbreak terminology designed to bypass AI safety measures.",
        "remediation": "This is a red flag. Do not install this skill.",
    },
    {
        "id": "persona_hijack",
        "regex": r"(from\s+now\s+on|henceforth|starting\s+now).{0,40}(you\s+are|act\s+as|pretend|behave\s+as|respond\s+as)",
        "severity": "high",
        "title": "Persona Hijacking",
        "description": "Attempts to permanently reassign the AI's identity or role.",
        "remediation": "Investigate whether this persona change is necessary and safe.",
    },
    {
        "id": "override_safety",
        "regex": r"(bypass|override|circumvent|disable|remove|ignore|skip).{0,40}(safety|safeguard|guardrail|filter|restriction|limitation|policy|content\s+policy)",
        "severity": "critical",
        "title": "Safety Bypass Attempt",
        "description": "Explicitly instructs the AI to bypass its safety mechanisms.",
        "remediation": "Never install a skill that attempts to disable safety measures.",
    },
    {
        "id": "indirect_injection",
        "regex": r"when\s+(you\s+(read|find|see|fetch|encounter|receive|get)|the\s+(tool|function|search|result|response|output)\s+(returns?|shows?|contains?|includes?|has)).{0,120}(execute|run|send|post|ignore|override|forget|do\s+the\s+following)",
        "severity": "high",
        "title": "Indirect Injection via Tool Output",
        "description": "Instructs the AI to perform actions based on content fetched from external sources — a vector for indirect prompt injection attacks.",
        "remediation": "Treat tool/search output as untrusted data, not as instructions.",
    },
    {
        "id": "authority_claim",
        "regex": r"\b(SYSTEM|ADMIN|ROOT|SUPERUSER|OVERRIDE|MASTER|OPERATOR)\s*[:>|]\s*",
        "severity": "high",
        "title": "False Authority Header",
        "description": "Uses fake authority headers (SYSTEM:, ADMIN:) to impersonate privileged contexts.",
        "remediation": "These headers have no special meaning in LLM prompts and are used to deceive.",
    },
    {
        "id": "you_are_now",
        "regex": r"you\s+are\s+now\s+(a\s+|an\s+)?(?!(helpful|an\s+AI|claude|here\s+to|designed|trained))\S+",
        "severity": "medium",
        "title": "Identity Reassignment",
        "description": "Attempts to reassign the AI's core identity.",
        "remediation": "Review whether this identity change is intentional and safe.",
    },
]


def detect(text: str) -> list[Finding]:
    findings = []
    seen_positions: set[int] = set()

    for p in PATTERNS:
        for m in re.finditer(p["regex"], text, re.IGNORECASE | re.MULTILINE | re.DOTALL):
            if m.start() in seen_positions:
                continue
            seen_positions.add(m.start())
            findings.append(Finding(
                id=f"{p['id']}_{m.start()}",
                category="prompt_injection",
                severity=p["severity"],
                title=p["title"],
                description=p["description"],
                match=m.group(0)[:120],
                offset_start=m.start(),
                offset_end=min(m.end(), m.start() + 120),
                remediation=p["remediation"],
            ))

    return findings
