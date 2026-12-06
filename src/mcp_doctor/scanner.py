"""MCP configuration auto-discovery, JSONC parsing, schema normalization, and structural hygiene checks."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import shutil
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .models import Finding, ServerConfig, Severity

_SHELL_BINARIES = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"}
_NPX_UNPINNED_RE = re.compile(r"^(@?[a-z0-9._-]+(?:/[a-z0-9._-]+)?)$", re.I)


def strip_jsonc(raw: str) -> str:
    """Strip // line comments, /* block comments */, and trailing commas while preserving strings."""
    out: list[str] = []
    n = len(raw)
    i = 0
    in_str = False
    escaped = False

    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            i += 1
            continue

        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and raw[i + 1] == "/":
            i += 2
            while i < n and raw[i] not in ("\n", "\r"):
                i += 1
        elif ch == "/" and i + 1 < n and raw[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                if raw[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1

    # Remove trailing commas outside strings using a second light state pass
    intermediate = "".join(out)
    cleaned: list[str] = []
    in_str = False
    escaped = False
    m = len(intermediate)
    j = 0
    while j < m:
        ch = intermediate[j]
        if in_str:
            cleaned.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            j += 1
            continue
        if ch == '"':
            in_str = True
            cleaned.append(ch)
            j += 1
            continue
        if ch == ",":
            k = j + 1
            while k < m and intermediate[k] in " \t\r\n":
                k += 1
            if k < m and intermediate[k] in "}]":
                j += 1
                continue
        cleaned.append(ch)
        j += 1
    return "".join(cleaned)


def infer_client_name(path: Path) -> str:
    """Infer client ecosystem from a config file path."""
    s = str(path).replace("\\", "/").lower()
    if "claude_desktop_config" in s:
        return "claude-desktop"
    if ".claude.json" in s or s.endswith("/.mcp.json") or s == ".mcp.json":
        return "claude-code"
    if ".cursor" in s:
        return "cursor"
    if ".vscode" in s or "/code/user/" in s:
        return "vscode"
    if "windsurf" in s or "codeium" in s:
        return "windsurf"
    if "opencode" in s:
        return "opencode"
    return "generic"


def discover_config_paths(cwd: Path | None = None, home: Path | None = None) -> list[Path]:
    """Discover existing MCP configuration files across popular clients on Windows, macOS, and Linux."""
    base = cwd or Path.cwd()
    user_home = home or Path.home()
    appdata = Path(os.environ.get("APPDATA", str(user_home / "AppData" / "Roaming")))
    xdg_cfg = Path(os.environ.get("XDG_CONFIG_HOME", str(user_home / ".config")))

    candidates: list[Path] = [
        # Project-local configs
        base / ".mcp.json",
        base / ".cursor" / "mcp.json",
        base / ".vscode" / "mcp.json",
        base / ".windsurf" / "mcp.json",
        base / "opencode.json",
        base / "opencode.jsonc",
        base / ".opencode" / "opencode.json",
        # User-global configs
        user_home / ".claude.json",
        user_home / ".cursor" / "mcp.json",
        user_home / ".codeium" / "windsurf" / "mcp_config.json",
        xdg_cfg / "Claude" / "claude_desktop_config.json",
        xdg_cfg / "Cursor" / "User" / "mcp.json",
        xdg_cfg / "Code" / "User" / "mcp.json",
        xdg_cfg / "opencode" / "opencode.json",
        xdg_cfg / "opencode" / "opencode.jsonc",
        user_home / ".opencode" / "opencode.json",
        # macOS Application Support
        user_home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        user_home / "Library" / "Application Support" / "Code" / "User" / "mcp.json",
        # Windows Roaming AppData
        appdata / "Claude" / "claude_desktop_config.json",
        appdata / "Code" / "User" / "mcp.json",
        appdata / "Cursor" / "User" / "mcp.json",
    ]

    found: list[Path] = []
    seen: set[Path] = set()
    for p in candidates:
        try:
            rp = p.resolve()
        except OSError:
            rp = p
        if rp not in seen and rp.is_file():
            seen.add(rp)
            found.append(rp)
    return found


def _coerce_env_dict(raw_env: Any) -> dict[str, str]:
    if not isinstance(raw_env, dict):
        return {}
    return {str(k): "" if v is None else str(v) for k, v in raw_env.items()}


def _coerce_headers_dict(raw_headers: Any) -> dict[str, str]:
    if not isinstance(raw_headers, dict):
        return {}
    return {str(k): "" if v is None else str(v) for k, v in raw_headers.items()}


def _parse_standard_entry(name: str, entry: dict[str, Any], client: str, source_path: str) -> ServerConfig:
    disabled = bool(entry.get("disabled", False) or (entry.get("enabled") is False))
    url = str(entry.get("url") or entry.get("serverUrl") or entry.get("httpUrl") or "").strip()
    raw_cmd = entry.get("command")
    raw_args = entry.get("args") or []

    if url and not raw_cmd:
        return ServerConfig(
            name=name,
            client=client,
            source_path=source_path,
            transport="remote",
            url=url,
            headers=_coerce_headers_dict(entry.get("headers")),
            env=_coerce_env_dict(entry.get("env")),
            disabled=disabled,
        )

    command = ""
    args: list[str] = []
    if isinstance(raw_cmd, list) and raw_cmd:
        command = str(raw_cmd[0])
        args = [str(a) for a in raw_cmd[1:]]
    elif isinstance(raw_cmd, str):
        command = raw_cmd.strip()
        if isinstance(raw_args, list):
            args = [str(a) for a in raw_args]
        elif isinstance(raw_args, str) and raw_args.strip():
            args = shlex.split(raw_args)

    return ServerConfig(
        name=name,
        client=client,
        source_path=source_path,
        transport="remote" if url and not command else "stdio",
        command=command,
        args=args,
        env=_coerce_env_dict(entry.get("env") or entry.get("environment")),
        url=url,
        headers=_coerce_headers_dict(entry.get("headers")),
        disabled=disabled,
    )


def _parse_opencode_entry(name: str, entry: dict[str, Any], client: str, source_path: str) -> ServerConfig:
    mtype = str(entry.get("type") or "").lower()
    disabled = entry.get("enabled") is False or bool(entry.get("disabled", False))
    if mtype == "remote" or ("url" in entry and "command" not in entry):
        return ServerConfig(
            name=name,
            client=client,
            source_path=source_path,
            transport="remote",
            url=str(entry.get("url") or "").strip(),
            headers=_coerce_headers_dict(entry.get("headers")),
            env=_coerce_env_dict(entry.get("environment") or entry.get("env")),
            disabled=disabled,
        )
    raw_cmd = entry.get("command")
    cmd = ""
    args: list[str] = []
    if isinstance(raw_cmd, list) and raw_cmd:
        cmd = str(raw_cmd[0])
        args = [str(x) for x in raw_cmd[1:]]
    elif isinstance(raw_cmd, str):
        parts = shlex.split(raw_cmd)
        if parts:
            cmd, args = parts[0], parts[1:]
        if isinstance(entry.get("args"), list):
            args.extend(str(x) for x in entry["args"])
    return ServerConfig(
        name=name,
        client=client,
        source_path=source_path,
        transport="stdio",
        command=cmd,
        args=args,
        env=_coerce_env_dict(entry.get("environment") or entry.get("env")),
        disabled=disabled,
    )


def parse_config_file(path: Path) -> tuple[list[ServerConfig], list[Finding], dict[str, Any]]:
    """Parse a JSON/JSONC MCP config file and normalize servers across all supported client formats."""
    findings: list[Finding] = []
    servers: list[ServerConfig] = []
    client = infer_client_name(path)
    src_str = str(path)

    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        findings.append(
            Finding(
                rule_id="MCP-CFG-001",
                severity=Severity.HIGH,
                category="config",
                title="Unreadable MCP configuration file",
                description=f"Failed to read configuration file {path.name}: {exc}",
                remediation="Verify file permissions and UTF-8 encoding.",
                file_path=src_str,
            )
        )
        return servers, findings, {}

    try:
        data = json.loads(strip_jsonc(raw_text))
    except json.JSONDecodeError as exc:
        findings.append(
            Finding(
                rule_id="MCP-CFG-001",
                severity=Severity.HIGH,
                category="config",
                title="Malformed JSON/JSONC in MCP configuration",
                description=f"JSON parse error at line {exc.lineno}, column {exc.colno}: {exc.msg}.",
                remediation="Fix syntax errors so MCP clients can reliably parse server definitions.",
                file_path=src_str,
            )
        )
        return servers, findings, {}

    if not isinstance(data, dict):
        findings.append(
            Finding(
                rule_id="MCP-CFG-001",
                severity=Severity.HIGH,
                category="config",
                title="Root configuration must be a JSON object",
                description=f"Expected a JSON object in {path.name}, got {type(data).__name__}.",
                remediation="Wrap server definitions inside a top-level JSON object.",
                file_path=src_str,
            )
        )
        return servers, findings, {}

    for key in ("mcpServers", "servers"):
        block = data.get(key)
        if isinstance(block, dict):
            for name, entry in block.items():
                if isinstance(entry, dict):
                    servers.append(_parse_standard_entry(str(name), entry, client, src_str))

    oc_block = data.get("mcp")
    if isinstance(oc_block, dict):
        for name, entry in oc_block.items():
            if isinstance(entry, dict):
                servers.append(_parse_opencode_entry(str(name), entry, "opencode", src_str))

    return servers, findings, data


def _is_localhost_url(url: str) -> bool:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _command_exists(cmd: str) -> bool:
    if not cmd:
        return False
    p = Path(cmd)
    if p.is_absolute() or "/" in cmd or "\\" in cmd:
        return p.exists()
    return shutil.which(cmd) is not None


def _is_unpinned_npx(server: ServerConfig) -> str | None:
    cmd_base = Path(server.command).name.lower()
    if cmd_base not in ("npx", "npx.cmd", "bunx", "uvx", "pnpx"):
        return None
    for tok in server.args:
        if tok.startswith("-") or tok.endswith((".js", ".py", ".ts")):
            continue
        # Local filesystem path is pinned locally
        if tok.startswith((".", "/", "\\")) or ":" in tok:
            return None
        # Check for @version suffix after optional @scope/pkg
        if tok.startswith("@"):
            parts = tok[1:].split("@", 1)
            has_version = len(parts) == 2 and bool(parts[1])
        else:
            has_version = "@" in tok
        if not has_version and _NPX_UNPINNED_RE.match(tok):
            return tok
        return None
    return None


def analyze_server_configs(servers: list[ServerConfig]) -> list[Finding]:
    """Run static configuration, transport, and cross-client duplication checks across servers."""
    findings: list[Finding] = []
    seen_names: dict[str, list[str]] = {}

    for srv in servers:
        seen_names.setdefault(srv.name, []).append(srv.source_path)

        if srv.transport == "remote":
            parsed = urlparse(srv.url)
            if parsed.scheme.lower() == "http" and not _is_localhost_url(srv.url):
                findings.append(
                    Finding(
                        rule_id="MCP-TRN-001",
                        severity=Severity.HIGH,
                        category="transport",
                        title="Unencrypted HTTP remote MCP endpoint",
                        description=(
                            f"Server '{srv.name}' connects over plain HTTP ({srv.url}), "
                            "exposing tool prompts, schemas, and auth headers to network interception."
                        ),
                        remediation="Switch the server URL to HTTPS/TLS or restrict binding to localhost/SSH tunnel.",
                        server_name=srv.name,
                        file_path=srv.source_path,
                        evidence=srv.url,
                    )
                )
            continue

        # Local stdio checks
        if not srv.command:
            findings.append(
                Finding(
                    rule_id="MCP-CFG-002",
                    severity=Severity.MEDIUM,
                    category="config",
                    title="MCP stdio server is missing executable command",
                    description=f"Server '{srv.name}' declares stdio transport with an empty command.",
                    remediation="Specify a valid executable command path or remove the unused entry.",
                    server_name=srv.name,
                    file_path=srv.source_path,
                )
            )
            continue

        if not _command_exists(srv.command):
            findings.append(
                Finding(
                    rule_id="MCP-CFG-002",
                    severity=Severity.MEDIUM,
                    category="config",
                    title="MCP server executable not found in PATH",
                    description=f"Command '{srv.command}' for server '{srv.name}' does not exist or is not in PATH.",
                    remediation="Install the runtime/package or configure an explicit path to the executable.",
                    server_name=srv.name,
                    file_path=srv.source_path,
                    evidence=srv.command,
                )
            )

        unpinned = _is_unpinned_npx(srv)
        if unpinned:
            findings.append(
                Finding(
                    rule_id="MCP-CFG-003",
                    severity=Severity.MEDIUM,
                    category="supply-chain",
                    title="Unpinned ephemeral MCP package execution",
                    description=(
                        f"Server '{srv.name}' runs unpinned package '{unpinned}' via {Path(srv.command).name}, "
                        "leaving your client exposed to silent upstream updates or supply-chain compromise."
                    ),
                    remediation=f"Pin an explicit version (e.g. '{unpinned}@1.2.3') and generate a snapshot lockfile.",
                    server_name=srv.name,
                    file_path=srv.source_path,
                    evidence=" ".join(srv.full_command_tokens())[:160],
                )
            )

        cmd_base = Path(srv.command).name.lower()
        if cmd_base in _SHELL_BINARIES and any(flag in srv.args for flag in ("-c", "/c", "-Command", "-lc")):
            findings.append(
                Finding(
                    rule_id="MCP-CFG-004",
                    severity=Severity.MEDIUM,
                    category="config",
                    title="MCP server invoked via interactive shell wrapper",
                    description=(
                        f"Server '{srv.name}' spawns '{cmd_base}' with inline shell execution, "
                        "widening command-injection attack surface and inheriting shell startup side effects."
                    ),
                    remediation="Invoke the target binary or script directly with explicit argv elements.",
                    server_name=srv.name,
                    file_path=srv.source_path,
                    evidence=" ".join(srv.full_command_tokens())[:160],
                )
            )

    for name, paths in seen_names.items():
        if len(paths) > 1:
            findings.append(
                Finding(
                    rule_id="MCP-CFG-005",
                    severity=Severity.LOW,
                    category="config",
                    title="Duplicate MCP server defined across multiple configs",
                    description=f"Server '{name}' appears in {len(paths)} configuration files, risking drift or double token cost.",
                    remediation="Consolidate duplicate definitions into a single canonical project or user config.",
                    server_name=name,
                    file_path=paths[0],
                    evidence=", ".join(paths[:3]),
                )
            )

    return findings


def export_sanitized_template(config_path: Path, out_config_path: Path, out_env_path: Path) -> tuple[int, Path, Path]:
    """Rewrite literal env/header secrets in an MCP config into ${ENV_VAR} references + .env.template."""
    _, _, data = parse_config_file(config_path)
    if not data:
        raise ValueError(f"Could not parse JSON/JSONC from {config_path}")

    env_vars: dict[str, str] = {}
    replaced = 0

    def _placeholder_name(srv_name: str, key: str) -> str:
        prefix = re.sub(r"[^A-Z0-9]+", "_", srv_name.upper()).strip("_") or "MCP"
        kclean = re.sub(r"[^A-Z0-9]+", "_", key.upper()).strip("_") or "SECRET"
        return kclean if prefix in kclean else f"{prefix}_{kclean}"

    for container_key in ("mcpServers", "servers", "mcp"):
        block = data.get(container_key)
        if not isinstance(block, dict):
            continue
        for srv_name, entry in block.items():
            if not isinstance(entry, dict):
                continue
            for env_field in ("env", "environment"):
                env_map = entry.get(env_field)
                if isinstance(env_map, dict):
                    for k, v in list(env_map.items()):
                        if isinstance(v, str) and v and not (v.startswith("${") and v.endswith("}")):
                            var_name = _placeholder_name(str(srv_name), str(k))
                            env_map[k] = f"${{{var_name}}}"
                            env_vars[var_name] = ""
                            replaced += 1
            hdr_map = entry.get("headers")
            if isinstance(hdr_map, dict):
                for hk, hv in list(hdr_map.items()):
                    if isinstance(hv, str) and hk.lower() in ("authorization", "x-api-key", "api-key") and "${" not in hv:
                        var_name = _placeholder_name(str(srv_name), str(hk))
                        if hv.lower().startswith("bearer "):
                            hdr_map[hk] = f"Bearer ${{{var_name}}}"
                        else:
                            hdr_map[hk] = f"${{{var_name}}}"
                        env_vars[var_name] = ""
                        replaced += 1

    out_config_path.parent.mkdir(parents=True, exist_ok=True)
    out_env_path.parent.mkdir(parents=True, exist_ok=True)
    out_config_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    env_lines = [
        "# Generated by mcp-doctor sanitized template export",
        "# Fill values locally and keep .env out of version control",
        *[f"{k}=" for k in sorted(env_vars)],
    ]
    out_env_path.write_text("\n".join(env_lines) + "\n", encoding="utf-8")
    return replaced, out_config_path, out_env_path
