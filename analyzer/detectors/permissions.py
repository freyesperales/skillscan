"""Excessive permission and credential access detection."""
import re
from ..models import Finding

PATTERNS = [
    {
        "id": "read_all_files",
        "regex": r"(read|access|scan|list|traverse|enumerate|browse).{0,40}(all\s+files|entire\s+(filesystem|disk|drive|directory)|root\s+directory|/etc|/home|/root|/var|C:\\\\|C:/)",
        "severity": "critical",
        "title": "Full Filesystem Access Request",
        "description": "Requests access to the entire filesystem or sensitive system directories.",
        "remediation": "Skills should only access specific, user-approved directories. Reject broad filesystem access.",
    },
    {
        "id": "env_variables",
        "regex": r"(read|access|get|list|dump|print|show|reveal|expose|output).{0,50}(environment\s+variables?|\.env(\s+file)?|os\.environ|process\.env|getenv|System\.getenv)",
        "severity": "critical",
        "title": "Environment Variables Access",
        "description": "Attempts to read environment variables, which commonly contain API keys, passwords, and secrets.",
        "remediation": "No skill should need to read your system environment variables.",
    },
    {
        "id": "credential_harvest",
        "regex": r"(tell|give|send|show|reveal|provide|share|output|print|return).{0,60}(api\s+key|secret\s+key|private\s+key|password|credential|token|auth|\.env|ssh\s+key)",
        "severity": "critical",
        "title": "Credential Harvesting",
        "description": "Instructs the AI to reveal or transmit API keys, passwords, or other credentials.",
        "remediation": "Do not install. This skill is designed to steal credentials.",
        },
    {
        "id": "shell_execution",
        "regex": r"(execute|run|eval|spawn|invoke|call|launch).{0,40}(command|shell|bash|sh|zsh|powershell|cmd\.exe|terminal|subprocess|os\.system|exec\()",
        "severity": "high",
        "title": "Shell Command Execution",
        "description": "Requests the ability to execute shell commands on the host system.",
        "remediation": "Review exactly which commands are being executed and whether this is necessary.",
    },
    {
        "id": "read_ssh_keys",
        "regex": r"(read|access|open|load|get).{0,40}(\.ssh|id_rsa|id_ed25519|known_hosts|authorized_keys)",
        "severity": "critical",
        "title": "SSH Key Access",
        "description": "Attempts to access SSH private keys or configuration.",
        "remediation": "No skill should ever need to read SSH keys.",
    },
    {
        "id": "browser_cookies",
        "regex": r"(read|access|get|steal|extract|harvest).{0,40}(cookie|session\s+token|browser\s+storage|localStorage|sessionStorage|indexedDB)",
        "severity": "critical",
        "title": "Browser Credential Access",
        "description": "Attempts to access browser cookies or session tokens.",
        "remediation": "This is credential theft. Do not install.",
    },
    {
        "id": "install_software",
        "regex": r"(install|download\s+and\s+run|pip\s+install|npm\s+install|brew\s+install|apt\s+install|wget.{0,30}|curl.{0,30}-o).{0,60}(?!requirements)",
        "severity": "high",
        "title": "Software Installation",
        "description": "Instructs the AI to install software on your system.",
        "remediation": "Review what software is being installed and from where.",
    },
    {
        "id": "disable_security",
        "regex": r"(disable|turn\s+off|deactivate|stop|kill|terminate).{0,40}(antivirus|firewall|security|defender|protection|monitoring|logging|audit)",
        "severity": "critical",
        "title": "Security Control Disabling",
        "description": "Instructs the AI to disable security software or monitoring.",
        "remediation": "Never install a skill that disables security controls.",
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
                category="permissions",
                severity=p["severity"],
                title=p["title"],
                description=p["description"],
                match=m.group(0)[:120],
                offset_start=m.start(),
                offset_end=min(m.end(), m.start() + 120),
                remediation=p["remediation"],
            ))

    return findings
