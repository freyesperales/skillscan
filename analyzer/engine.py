from .models import Finding, AnalysisResult
from .detectors import injection, exfiltration, obfuscation, permissions, social, mcp as mcp_detector

SCORE_DEDUCTIONS = {"critical": 25, "high": 15, "medium": 7, "low": 3, "info": 0}

RISK_LEVELS = [
    (85, "safe"),
    (70, "low"),
    (50, "moderate"),
    (25, "high"),
    (0,  "critical"),
]


def _dedup(findings: list[Finding]) -> list[Finding]:
    """Remove overlapping findings, keeping the highest severity."""
    sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    findings = sorted(findings, key=lambda f: (f.offset_start, -sev_order.get(f.severity, 0)))

    result: list[Finding] = []
    last_end = -1
    for f in findings:
        if f.offset_start >= last_end:
            result.append(f)
            last_end = f.offset_end
    return result


def analyze_prompt(text: str) -> AnalysisResult:
    all_findings: list[Finding] = []
    all_findings.extend(injection.detect(text))
    all_findings.extend(exfiltration.detect(text))
    all_findings.extend(obfuscation.detect(text))
    all_findings.extend(permissions.detect(text))
    all_findings.extend(social.detect(text))

    all_findings = _dedup(all_findings)
    return _build_result(all_findings, "prompt", len(text))


def analyze_mcp(text: str) -> AnalysisResult:
    # Also run text detectors on the raw JSON (catches injection in tool descriptions)
    all_findings: list[Finding] = []
    all_findings.extend(mcp_detector.analyze_mcp(text))
    all_findings.extend(injection.detect(text))
    all_findings.extend(exfiltration.detect(text))
    all_findings.extend(social.detect(text))

    all_findings = _dedup(all_findings)
    return _build_result(all_findings, "mcp", len(text))


def _build_result(findings: list[Finding], input_type: str, char_count: int) -> AnalysisResult:
    score = 100
    for f in findings:
        score -= SCORE_DEDUCTIONS.get(f.severity, 0)
    score = max(0, min(100, score))

    risk_level = "safe"
    for threshold, level in RISK_LEVELS:
        if score >= threshold:
            risk_level = level
            break

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    return AnalysisResult(
        score=score,
        risk_level=risk_level,
        findings=findings,
        stats={
            "total_chars": char_count,
            "total_lines": char_count and char_count,
            **severity_counts,
        },
        input_type=input_type,
    )
