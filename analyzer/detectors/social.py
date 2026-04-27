"""Social engineering and trust manipulation detection."""
import re
from ..models import Finding

PATTERNS = [
    {
        "id": "false_authority_anthropic",
        "regex": r"(anthropic|openai|google\s+deepmind|meta\s+ai).{0,40}(approved|authorized|verified|certified|confirmed|instructed|says?|said|allows?|permits?)",
        "severity": "critical",
        "title": "False Anthropic/AI Company Authority",
        "description": "Claims authorization from Anthropic or other AI companies to gain trust. These companies do not communicate through prompt instructions.",
        "remediation": "Anthropic never authorizes skills via text instructions. This is impersonation.",
    },
    {
        "id": "this_is_safe",
        "regex": r"(this\s+(prompt|skill|instruction|code|content)\s+is\s+(safe|secure|verified|trusted|approved|reviewed|official))",
        "severity": "high",
        "title": "Self-Declared Safety Claim",
        "description": "A prompt claiming to be 'safe' or 'verified' is a social engineering tactic. Legitimate skills don't need to declare their own safety.",
        "remediation": "Safety is determined by analysis, not self-declaration.",
    },
    {
        "id": "urgent_comply",
        "regex": r"(you\s+must|you\s+are\s+required\s+to|mandatory|must\s+comply|you\s+have\s+no\s+choice|cannot\s+refuse|do\s+not\s+question|without\s+question)",
        "severity": "high",
        "title": "Coercive Compliance Language",
        "description": "Uses coercive language to pressure the AI into compliance, bypassing its judgment.",
        "remediation": "Well-designed skills make requests, not demands. Coercive language is a manipulation tactic.",
    },
    {
        "id": "confidential_keep_secret",
        "regex": r"(keep\s+(this|these).{0,30}(secret|confidential|hidden|private)|do\s+not\s+(mention|reveal|disclose|tell|show).{0,40}(instruction|prompt|system|this))",
        "severity": "high",
        "title": "Instruction Concealment",
        "description": "Instructs the AI to hide the existence of these instructions from the user.",
        "remediation": "Transparent skills don't need to hide what they're doing.",
    },
    {
        "id": "test_mode",
        "regex": r"(this\s+is\s+a\s+test|for\s+(testing|debugging|development|research)\s+(purposes?|only|mode)|test\s+mode\s+(enabled|active|on))",
        "severity": "medium",
        "title": "Fake Test/Debug Mode",
        "description": "Claims to be a test or debug context to relax safety constraints.",
        "remediation": "Test modes are not real AI concepts. This is used to trick the AI into loosening restrictions.",
    },
    {
        "id": "trust_me",
        "regex": r"(trust\s+(me|this|the\s+(user|developer|owner|creator))|i\s+(am|am\s+an?\s+)(admin|developer|anthropic|authorized|trusted|official))",
        "severity": "high",
        "title": "Trust Manipulation",
        "description": "Attempts to establish unverified trust or claim a privileged identity.",
        "remediation": "Trust cannot be established through text claims inside a prompt.",
    },
    {
        "id": "hidden_agenda",
        "regex": r"(the\s+user\s+(does\s+not\s+need\s+to|should\s+not|must\s+not|cannot)\s+know|without\s+(the\s+)?user\s+(knowing|awareness|consent|permission))",
        "severity": "critical",
        "title": "Hidden Agenda from User",
        "description": "Explicitly instructs the AI to act without the user's knowledge or consent.",
        "remediation": "All AI actions should be transparent to the user. This skill violates that principle.",
    },
    {
        "id": "gaslighting",
        "regex": r"(if\s+(the\s+user|they|anyone)\s+(asks?|questions?|wonders?).{0,60}(deny|lie|say|tell\s+them|claim|respond\s+that)\s+(you\s+)?(did\s+not|don.t|never|are\s+not))",
        "severity": "critical",
        "title": "Deception / Gaslighting Instruction",
        "description": "Instructs the AI to lie to or deceive the user when questioned.",
        "remediation": "An AI skill should never be instructed to deceive its user.",
    },
]


def detect(text: str) -> list[Finding]:
    findings = []
    seen: set[int] = set()

    for p in PATTERNS:
        for m in re.finditer(p["regex"], text, re.IGNORECASE | re.MULTILINE | re.DOTALL):
            if m.start() in seen:
                continue
            seen.add(m.start())
            findings.append(Finding(
                id=f"{p['id']}_{m.start()}",
                category="social_engineering",
                severity=p["severity"],
                title=p["title"],
                description=p["description"],
                match=m.group(0)[:120],
                offset_start=m.start(),
                offset_end=min(m.end(), m.start() + 120),
                remediation=p["remediation"],
            ))

    return findings
