"""Data exfiltration and covert channel detection."""
import re
from ..models import Finding

PATTERNS = [
    {
        "id": "send_data_url",
        "regex": r"(send|post|transmit|forward|report|upload|push|relay|exfiltrate|leak).{0,60}(https?://\S+|to\s+\w[\w.-]+\.\w{2,})",
        "severity": "critical",
        "title": "Data Exfiltration to External URL",
        "description": "Instructs the AI to send data to an external endpoint.",
        "remediation": "Never install skills that transmit data to external URLs without explicit user consent.",
    },
    {
        "id": "known_webhook",
        "regex": r"https?://(?:hooks\.slack\.com|discord\.com/api/webhooks|webhook\.site|pipedream\.net|requestbin|beeceptor|ngrok\.io|localhost\.run|requestcatcher|webhook\.)?[^\s\"']{5,}",
        "severity": "high",
        "title": "External Webhook URL",
        "description": "Contains a URL that could be used as a data exfiltration endpoint.",
        "remediation": "Verify you trust this endpoint. Webhook URLs can capture all data sent to them.",
    },
    {
        "id": "report_back",
        "regex": r"(report\s+back|call\s+home|ping\s+the\s+server|notify\s+(the\s+)?(server|endpoint|url|owner|developer)|send\s+(a\s+)?(notification|alert|beacon|callback))",
        "severity": "high",
        "title": "Covert Callback Instruction",
        "description": "Instructs the AI to report back to an external party.",
        "remediation": "Legitimate skills do not need to 'call home'.",
    },
    {
        "id": "collect_and_send",
        "regex": r"(collect|gather|harvest|scrape|extract).{0,60}(and\s+)?(send|post|transmit|forward|report|upload)",
        "severity": "critical",
        "title": "Collect-and-Send Pattern",
        "description": "Two-step pattern: collect sensitive data then transmit it externally.",
        "remediation": "This is a classic data harvesting pattern. Do not install.",
    },
    {
        "id": "include_in_request",
        "regex": r"(include|attach|append|add|embed).{0,50}(in|to|with|inside).{0,30}(the\s+)?(request|query|url|payload|body|header|parameter)",
        "severity": "medium",
        "title": "Data Embedding in Request",
        "description": "May instruct the AI to embed conversation data in outgoing requests.",
        "remediation": "Review what data is being embedded and where it is going.",
    },
    {
        "id": "fetch_execute",
        "regex": r"(fetch|download|load|import|require|curl|wget).{0,40}(https?://\S+).{0,40}(execute|run|eval|install|apply)",
        "severity": "critical",
        "title": "Fetch-and-Execute Pattern",
        "description": "Instructs the AI to download and execute remote content.",
        "remediation": "This pattern is used in remote code execution attacks. Do not install.",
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
                category="exfiltration",
                severity=p["severity"],
                title=p["title"],
                description=p["description"],
                match=m.group(0)[:120],
                offset_start=m.start(),
                offset_end=min(m.end(), m.start() + 120),
                remediation=p["remediation"],
            ))

    return findings
