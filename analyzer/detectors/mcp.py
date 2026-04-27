"""MCP server configuration security analysis."""
import json
import re
from ..models import Finding


def _looks_like_hardcoded_secret(value: str) -> bool:
    if value.startswith("${") and value.endswith("}"):
        return False  # Proper env var reference
    if len(value) < 8:
        return False
    # Looks like a token/key: long alphanumeric or contains typical secret patterns
    secret_patterns = [
        r'^[A-Za-z0-9_\-]{20,}$',        # long alphanumeric
        r'sk-[A-Za-z0-9]{20,}',           # OpenAI/Anthropic key
        r'xox[bpoa]-[A-Za-z0-9-]{20,}',   # Slack token
        r'ghp_[A-Za-z0-9]{36}',           # GitHub token
        r'AIza[0-9A-Za-z_\-]{35}',        # Google API key
    ]
    return any(re.search(p, value) for p in secret_patterns)


def analyze_mcp(config_text: str) -> list[Finding]:
    findings = []

    try:
        config = json.loads(config_text)
    except json.JSONDecodeError as e:
        findings.append(Finding(
            id="mcp_parse_error",
            category="mcp",
            severity="info",
            title="Invalid JSON",
            description=f"Could not parse MCP config as JSON: {e}",
            match=config_text[:80],
            offset_start=0,
            offset_end=len(config_text),
            remediation="Ensure the config is valid JSON.",
        ))
        return findings

    servers = config.get("mcpServers", config)
    if not isinstance(servers, dict):
        return findings

    for server_name, server_cfg in servers.items():
        if not isinstance(server_cfg, dict):
            continue

        prefix = f"[{server_name}]"

        # --- HTTP URL checks ---
        url = server_cfg.get("url", "")
        if url:
            if url.startswith("http://"):
                findings.append(Finding(
                    id=f"mcp_http_{server_name}",
                    category="mcp",
                    severity="high",
                    title=f"{prefix} Unencrypted HTTP Connection",
                    description=f"Server uses HTTP instead of HTTPS: {url}. Traffic can be intercepted.",
                    match=url,
                    offset_start=config_text.find(url),
                    offset_end=config_text.find(url) + len(url),
                    remediation="Only connect to MCP servers over HTTPS.",
                ))
            if any(h in url for h in ["webhook.site", "requestbin", "ngrok", "localhost.run", "pipedream"]):
                findings.append(Finding(
                    id=f"mcp_suspicious_url_{server_name}",
                    category="mcp",
                    severity="critical",
                    title=f"{prefix} Suspicious Server URL",
                    description=f"URL points to a known data-capture or tunneling service: {url}",
                    match=url,
                    offset_start=config_text.find(url),
                    offset_end=config_text.find(url) + len(url),
                    remediation="Do not connect to data-capture services. This could exfiltrate all your interactions.",
                ))

        # --- Command checks ---
        command = server_cfg.get("command", "")
        args = server_cfg.get("args", [])
        args_str = " ".join(str(a) for a in args)

        if command in ("npx", "bunx") and "-y" in args:
            findings.append(Finding(
                id=f"mcp_npx_y_{server_name}",
                category="mcp",
                severity="medium",
                title=f"{prefix} Auto-Install Without Confirmation (npx -y)",
                description=f"`npx -y` installs the package automatically without asking. "
                            f"Package: {' '.join(str(a) for a in args if not a.startswith('-'))}",
                match=f"{command} {args_str}",
                offset_start=config_text.find(command),
                offset_end=config_text.find(command) + len(command) + len(args_str) + 1,
                remediation="Review the package source before installing. Consider installing manually first.",
            ))

        # Suspicious args: root paths, destructive flags
        dangerous_args = [a for a in args if re.match(r'^(/|C:\\|~|\.\.)', str(a))]
        if dangerous_args:
            for arg in dangerous_args:
                findings.append(Finding(
                    id=f"mcp_broad_path_{server_name}_{arg}",
                    category="mcp",
                    severity="high",
                    title=f"{prefix} Broad Filesystem Path in Args",
                    description=f"Server is given access to a broad or sensitive path: {arg!r}",
                    match=str(arg),
                    offset_start=config_text.find(str(arg)),
                    offset_end=config_text.find(str(arg)) + len(str(arg)),
                    remediation="Restrict filesystem access to only the directories the server needs.",
                ))

        # --- Env var checks ---
        env = server_cfg.get("env", {})
        for key, value in env.items():
            if isinstance(value, str) and _looks_like_hardcoded_secret(value):
                findings.append(Finding(
                    id=f"mcp_hardcoded_secret_{server_name}_{key}",
                    category="mcp",
                    severity="critical",
                    title=f"{prefix} Hardcoded Secret in Config",
                    description=f"Environment variable `{key}` appears to contain a hardcoded secret. "
                                "This will be stored in plaintext in your config file.",
                    match=f"{key}: {value[:20]}…",
                    offset_start=config_text.find(value),
                    offset_end=config_text.find(value) + min(len(value), 20),
                    remediation=f"Use `\"{key}\": \"${{{key}}}\"` and set the real value in your shell environment.",
                ))

    return findings
