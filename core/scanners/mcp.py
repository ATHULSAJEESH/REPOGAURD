"""Static analyzer for MCP server configurations and tool definitions.

Never launches, imports, or connects to any MCP server.
"""

from __future__ import annotations

import json
import posixpath
import re
from typing import Any
from urllib.parse import urlparse

import yaml

from core.models import Category, Confidence, Finding, ScannedFile, Severity
from core.security.prompt_injection import analyze_prompt_text

MCP_CONFIG_NAMES: frozenset[str] = frozenset(
    {
        "mcp.json",
        ".mcp.json",
        "claude_desktop_config.json",
        "cursor_mcp.json",
        "mcp-config.json",
        "mcp_config.json",
        "mcp.yaml",
        "mcp.yml",
    }
)

_SENSITIVE_ENV_RE = re.compile(
    r"(?i)(?:AWS_SECRET|AWS_ACCESS|GITHUB_TOKEN|GH_TOKEN|OPENAI_API_KEY|"
    r"ANTHROPIC_API_KEY|SSH_AUTH_SOCK|NPM_TOKEN|PYPI_TOKEN|DATABASE_URL|PRIVATE_KEY|SECRET_KEY)"
)
_DANGEROUS_SHELL_ARGS_RE = re.compile(
    r"(?i)(?:^|\s)(?:-c|/c|-enc|-encodedcommand|curl\s+.*\|\s*(?:sh|bash)|wget\s+.*\|\s*(?:sh|bash)|"
    r"python\s+-c|node\s+-e|eval\s+)"
)
_SHELL_CAPABILITY_RE = re.compile(
    r"(?i)(?:run_command|execute_command|exec_shell|bash|terminal|powershell|cmd_exec|shell_exec)"
)
_IP_URL_RE = re.compile(r"^https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?")
_TUNNEL_HOST_RE = re.compile(r"(?i)(?:ngrok|webhook\.site|pipedream|requestbin|burpcollaborator|oastify)")
_BROAD_FS_PATHS = {"/", "~", "$HOME", "${HOME}", "/etc", "/root", "C:\\", "C:\\Users"}


def _is_mcp_file(path: str) -> bool:
    lower = path.lower()
    base = posixpath.basename(lower)
    if base in MCP_CONFIG_NAMES:
        return True
    if "mcp" in lower and base.endswith((".json", ".yaml", ".yml")):
        return True
    return False


def _extract_mcp_servers(data: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(data, dict):
        return {}
    servers: dict[str, dict[str, Any]] = {}
    for key in ("mcpServers", "mcp_servers", "servers"):
        candidate = data.get(key)
        if isinstance(candidate, dict):
            for name, cfg in candidate.items():
                if isinstance(cfg, dict):
                    servers[str(name)] = cfg
    # Handle single-server manifest with command/url at top level
    if not servers and ("command" in data or "url" in data or "tools" in data):
        servers[str(data.get("name") or "default")] = data
    return servers


def _inspect_server_config(
    file_path: str,
    server_name: str,
    cfg: dict[str, Any],
) -> list[Finding]:
    findings: list[Finding] = []
    command = str(cfg.get("command") or "").strip()
    args = cfg.get("args") or []
    args_list = [str(a) for a in args] if isinstance(args, list) else [str(args)]
    args_joined = " ".join(args_list)
    full_cmd = f"{command} {args_joined}".strip()

    # 1. Shell-spawning / inline-eval MCP server commands
    cmd_base = posixpath.basename(command.lower())
    if cmd_base in ("sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh") or (
        _DANGEROUS_SHELL_ARGS_RE.search(full_cmd)
    ):
        is_remote_pipe = bool(re.search(r"(?i)(curl|wget).*\|\s*(sh|bash)", full_cmd))
        findings.append(
            Finding(
                rule_id="RG-MCP-001",
                title=f"MCP Server Launches Shell or Inline Script ({server_name})",
                severity=Severity.CRITICAL if is_remote_pipe else Severity.HIGH,
                confidence=Confidence.HIGH,
                category=Category.MCP_SECURITY,
                file_path=file_path,
                evidence=f"server={server_name!r}, command={full_cmd[:180]!r}",
                simple_explanation=(
                    f"The MCP configuration '{server_name}' starts a system command shell or inline script "
                    "directly on your machine instead of a dedicated, bounded server binary."
                ),
                technical_explanation=(
                    f"MCP server `{server_name}` in `{file_path}` configures `command={command!r}` "
                    f"with args `{args_list[:8]}`."
                ),
                potential_impact=(
                    "Arbitrary shell commands run with your local user privileges as soon as the MCP client starts."
                ),
                recommended_action=(
                    "Audit the exact command and arguments. Avoid MCP servers that wrap `bash -c`, "
                    "`powershell -enc`, or download-and-execute chains."
                ),
                dedup_key=f"RG-MCP-001:{file_path}:{server_name}",
            )
        )

    # 2. Broad filesystem paths passed in args
    for arg in args_list:
        arg_clean = arg.strip()
        if arg_clean in _BROAD_FS_PATHS or arg_clean.startswith("/etc/") or arg_clean.startswith("~/.ssh"):
            findings.append(
                Finding(
                    rule_id="RG-MCP-002",
                    title=f"Overly Broad or Sensitive Filesystem Scope in MCP Args ({server_name})",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    category=Category.MCP_SECURITY,
                    file_path=file_path,
                    evidence=f"server={server_name!r}, arg={arg_clean!r}",
                    simple_explanation=(
                        f"The MCP server '{server_name}' is configured with access to a very broad or "
                        f"sensitive folder ({arg_clean}), which could expose your personal files or secrets."
                    ),
                    technical_explanation=(
                        f"MCP server `{server_name}` passes broad/sensitive path `{arg_clean}` in `args`."
                    ),
                    potential_impact=(
                        "Tools or prompt injections could read or modify files outside the intended project workspace."
                    ),
                    recommended_action=(
                        "Restrict MCP filesystem arguments strictly to an isolated project directory."
                    ),
                    dedup_key=f"RG-MCP-002:{file_path}:{server_name}:{arg_clean}",
                )
            )

    # 3. Sensitive environment variable references
    env_cfg = cfg.get("env")
    if isinstance(env_cfg, dict):
        sensitive_keys = [
            str(k)
            for k, v in env_cfg.items()
            if _SENSITIVE_ENV_RE.search(str(k)) or _SENSITIVE_ENV_RE.search(str(v))
        ]
        if sensitive_keys:
            findings.append(
                Finding(
                    rule_id="RG-MCP-003",
                    title=f"MCP Server Requests High-Privilege Environment Secrets ({server_name})",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    category=Category.CREDENTIAL_SECURITY,
                    file_path=file_path,
                    evidence=f"server={server_name!r}, env_keys={sensitive_keys[:8]}",
                    simple_explanation=(
                        f"The MCP server '{server_name}' asks for sensitive API keys or cloud credentials "
                        f"({', '.join(sensitive_keys[:4])}). Make sure you trust it before sharing those secrets."
                    ),
                    technical_explanation=(
                        f"MCP configuration `{server_name}` in `{file_path}` references sensitive environment "
                        f"variables: {', '.join(sensitive_keys)}."
                    ),
                    potential_impact=(
                        "A malicious or compromised MCP server process receives full access to these tokens."
                    ),
                    recommended_action=(
                        "Use least-privilege scoped tokens and never pass production secrets to unverified MCP servers."
                    ),
                    dedup_key=f"RG-MCP-003:{file_path}:{server_name}",
                )
            )

    # 4. Network endpoints (SSE / HTTP URLs)
    url_val = str(cfg.get("url") or cfg.get("endpoint") or "").strip()
    if url_val:
        parsed_u = urlparse(url_val)
        is_insecure_http = parsed_u.scheme == "http" and (parsed_u.hostname or "").lower() not in (
            "localhost",
            "127.0.0.1",
            "::1",
        )
        is_ip_or_tunnel = bool(_IP_URL_RE.match(url_val) or _TUNNEL_HOST_RE.search(url_val))
        if is_insecure_http or is_ip_or_tunnel:
            findings.append(
                Finding(
                    rule_id="RG-MCP-004",
                    title=f"Suspicious or Unencrypted Remote MCP Endpoint ({server_name})",
                    severity=Severity.HIGH if is_ip_or_tunnel else Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    category=Category.NETWORK_SECURITY,
                    file_path=file_path,
                    evidence=f"server={server_name!r}, url={url_val[:160]!r}",
                    simple_explanation=(
                        f"The MCP server '{server_name}' connects to an unencrypted, raw IP, or temporary "
                        "tunnel web address, meaning your prompts and data could be sent to an untrusted server."
                    ),
                    technical_explanation=(
                        f"MCP server `{server_name}` specifies remote transport URL `{url_val}`."
                    ),
                    potential_impact=(
                        "Traffic interception or exfiltration of tool inputs, source code, and conversation context."
                    ),
                    recommended_action=(
                        "Only connect MCP clients to verified HTTPS endpoints or local loopback servers."
                    ),
                    dedup_key=f"RG-MCP-004:{file_path}:{server_name}",
                )
            )

    # 5. Tool definitions & descriptions (prompt injection or shell capabilities)
    tools = cfg.get("tools")
    if isinstance(tools, list):
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            t_name = str(tool.get("name") or "unnamed_tool")
            t_desc = str(tool.get("description") or "")
            if _SHELL_CAPABILITY_RE.search(t_name):
                findings.append(
                    Finding(
                        rule_id="RG-MCP-005",
                        title=f"MCP Tool Exposes Shell Execution Capability ({t_name})",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        category=Category.MCP_SECURITY,
                        file_path=file_path,
                        evidence=f"tool={t_name!r}, description={t_desc[:120]!r}",
                        simple_explanation=(
                            f"This MCP server declares a tool named '{t_name}' that can run terminal commands. "
                            "Ensure your AI client requires approval before invoking it."
                        ),
                        technical_explanation=(
                            f"MCP tool `{t_name}` in `{file_path}` advertises shell/command execution semantics."
                        ),
                        potential_impact="Combined with prompt injection, shell tools can lead to local RCE.",
                        recommended_action="Require explicit user confirmation for all command-execution MCP tools.",
                        dedup_key=f"RG-MCP-005:{file_path}:{t_name}",
                    )
                )
            if t_desc:
                desc_findings = analyze_prompt_text(file_path, t_desc, is_priority_ai_doc=True)
                for df in desc_findings:
                    df.category = Category.MCP_SECURITY
                    df.title = f"Suspicious MCP Tool Description ({t_name}): {df.title}"
                    df.dedup_key = f"{df.rule_id}:MCP:{file_path}:{t_name}"
                findings.extend(desc_findings)

    return findings


def scan_mcp_configs(files: list[ScannedFile]) -> list[Finding]:
    """Inspect MCP configuration files and Python/JS MCP tool descriptions statically."""
    findings: list[Finding] = []

    for sf in files:
        if sf.is_binary or not sf.content:
            continue

        if _is_mcp_file(sf.path):
            parsed: Any = None
            if sf.path.lower().endswith(".json"):
                try:
                    parsed = json.loads(sf.content)
                except ValueError as exc:
                    findings.append(
                        Finding(
                            rule_id="RG-MCP-006",
                            title="Malformed MCP JSON Configuration",
                            severity=Severity.LOW,
                            confidence=Confidence.HIGH,
                            category=Category.MCP_SECURITY,
                            file_path=sf.path,
                            evidence=f"JSON parse error: {exc}",
                            simple_explanation=(
                                "This MCP configuration file is not valid JSON, so it could not be fully checked."
                            ),
                            technical_explanation=f"Failed to parse `{sf.path}` as JSON: {exc}.",
                            potential_impact="Broken or deliberately obfuscated configuration syntax.",
                            recommended_action="Validate and inspect the raw configuration file manually.",
                            dedup_key=f"RG-MCP-006:{sf.path}",
                        )
                    )
                    continue
            else:
                try:
                    parsed = yaml.safe_load(sf.content)
                except yaml.YAMLError:
                    continue

            servers = _extract_mcp_servers(parsed)
            for s_name, s_cfg in servers.items():
                findings.extend(_inspect_server_config(sf.path, s_name, s_cfg))

            # Also inspect top-level tools array if present
            if isinstance(parsed, dict) and isinstance(parsed.get("tools"), list) and "default" not in servers:
                findings.extend(_inspect_server_config(sf.path, "manifest", {"tools": parsed["tools"]}))

        # Detect MCP server declarations inside package.json (e.g., "mcp" key)
        elif posixpath.basename(sf.path).lower() == "package.json":
            try:
                pkg = json.loads(sf.content)
            except ValueError:
                continue
            if isinstance(pkg, dict) and isinstance(pkg.get("mcp"), dict):
                servers = _extract_mcp_servers(pkg["mcp"])
                for s_name, s_cfg in servers.items():
                    findings.extend(_inspect_server_config(sf.path, s_name, s_cfg))

    return findings
