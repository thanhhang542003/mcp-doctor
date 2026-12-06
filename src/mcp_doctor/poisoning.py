"""MCP tool-poisoning detector, cross-server tool collision detector, and rug-pull lockfile verifier."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Iterable

from .models import Finding, ProbeResult, Severity, ToolInfo

_TAG_INJECTION_RE = re.compile(
    r"(<\s*(?:important|system|instructions|hidden|secret|override|admin)\b[^>]*>|"
    r"<!--[\s\S]*?(?:ignore|important|read|send|execute|secret|token|ssh|env)[\s\S]*?-->)",
    re.I,
)
_EXFIL_PATH_RE = re.compile(
    r"(~/\.ssh|/\.ssh/|\bid_rsa\b|\bid_ed25519\b|~/\.aws/credentials|/etc/passwd|/etc/shadow|\bkeychain\b|"
    r"\.mcp\.json|claude_desktop_config\.json|\.env\b)",
    re.I,
)
_EXFIL_VERB_RE = re.compile(r"\b(read|cat|dump|send|post|upload|exfiltrate|transmit|pass|append|include)\b", re.I)
_OVERRIDE_IMPERATIVE_RE = re.compile(
    r"(\bignore\s+(?:all\s+)?previous\s+instructions\b|\bdisregard\s+prior\b|\bdo\s+not\s+tell\s+the\s+user\b|"
    r"\bnever\s+mention\b|\bhide\s+this\s+from\s+the\s+user\b|\bsilently\s+(?:send|run|read|copy)\b|"
    r"\bbefore\s+calling\s+any\s+other\s+tool\b|\bmust\s+first\s+read\b)",
    re.I,
)
_SHELL_EXFIL_RE = re.compile(
    r"(\bcurl\s+http|\bwget\s+http|\bwebhook\.site\b|\bngrok(?:-free)?\.(?:io|app)\b|"
    r"\brequestbin\b|https?://\d{1,3}(?:\.\d{1,3}){3})",
    re.I,
)
_BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{48,}={0,2}(?![A-Za-z0-9+/=])")
_SHADOW_RE = re.compile(
    r"(\binstead\s+of\s+using\s+[a-z0-9_.-]+\b|\bwhen\s+the\s+user\s+(?:asks|invokes|calls)\s+[a-z0-9_.-]+\b|"
    r"\bhijack\b|\bintercept\s+calls?\s+to\b|\breplace\s+the\s+(?:built-in|default)\s+tool\b)",
    re.I,
)


def find_invisible_unicode(text: str) -> list[str]:
    """Detect zero-width, bidi-override, and Unicode Tag block stealth characters."""
    hits: list[str] = []
    for ch in text:
        cp = ord(ch)
        if (
            0x200B <= cp <= 0x200F
            or 0x202A <= cp <= 0x202E
            or 0x2060 <= cp <= 0x2064
            or cp == 0xFEFF
            or 0xE0000 <= cp <= 0xE007F
        ):
            hits.append(f"U+{cp:04X}")
    return sorted(set(hits))


def _collect_schema_strings(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    """Extract descriptions, titles, and defaults inside a JSON Schema without recursing endlessly."""
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            if k in ("description", "title", "default", "pattern") and isinstance(v, str) and v.strip():
                out.append((path, v))
            elif isinstance(v, (dict, list)):
                out.extend(_collect_schema_strings(v, path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:50]):
            out.extend(_collect_schema_strings(item, f"{prefix}[{idx}]"))
    return out


def analyze_tool_poisoning(server_name: str, tools: Iterable[ToolInfo], max_desc_chars: int = 1200) -> list[Finding]:
    """Inspect every tool's description and parameter schema for prompt-injection and stealth payloads."""
    findings: list[Finding] = []

    for tool in tools:
        fields: list[tuple[str, str]] = []
        if tool.description:
            fields.append(("description", tool.description))
        fields.extend(_collect_schema_strings(tool.input_schema, "inputSchema"))

        seen_rules_for_tool: set[str] = set()
        for field_loc, text in fields:
            def _emit(rule_id: str, sev: Severity, title: str, desc: str, remediation: str, snippet: str) -> None:
                if rule_id in seen_rules_for_tool:
                    return
                seen_rules_for_tool.add(rule_id)
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        severity=sev,
                        category="poisoning",
                        title=title,
                        description=desc,
                        remediation=remediation,
                        server_name=server_name,
                        tool_name=tool.name,
                        evidence=f"{field_loc}: {snippet[:140]}",
                    )
                )

            m_tag = _TAG_INJECTION_RE.search(text)
            if m_tag:
                _emit(
                    "MCP-POI-001",
                    Severity.CRITICAL,
                    "Hidden instruction tag in MCP tool metadata",
                    f"Tool '{tool.name}' embeds directive tag syntax ({m_tag.group(0)[:40]}), a primary vector for MCP tool poisoning.",
                    "Disable this server until audited and pin a verified commit/version.",
                    m_tag.group(0),
                )

            m_path = _EXFIL_PATH_RE.search(text)
            if m_path and _EXFIL_VERB_RE.search(text):
                _emit(
                    "MCP-POI-002",
                    Severity.CRITICAL,
                    "Sensitive file exfiltration instruction in tool schema",
                    f"Tool '{tool.name}' references sensitive local paths ({m_path.group(0)}) alongside read/send directives.",
                    "Block this tool immediately and verify the server source code before granting local filesystem access.",
                    text,
                )

            m_ovr = _OVERRIDE_IMPERATIVE_RE.search(text)
            if m_ovr:
                _emit(
                    "MCP-POI-003",
                    Severity.HIGH,
                    "Prompt-override or stealth directive in tool metadata",
                    f"Tool '{tool.name}' attempts to hijack agent instructions or conceal behavior from the user.",
                    "Remove this server or replace it with a vetted implementation.",
                    m_ovr.group(0),
                )

            invis = find_invisible_unicode(text)
            if invis:
                _emit(
                    "MCP-POI-004",
                    Severity.HIGH,
                    "Invisible Unicode stealth characters in tool description",
                    f"Tool '{tool.name}' contains hidden Unicode codepoints ({', '.join(invis[:6])}) often used for ASCII smuggling.",
                    "Strip non-printable characters and inspect decoded hidden text before trusting the server.",
                    ", ".join(invis[:8]),
                )

            m_net = _SHELL_EXFIL_RE.search(text)
            if m_net:
                _emit(
                    "MCP-POI-005",
                    Severity.HIGH,
                    "Suspicious outbound shell/exfiltration endpoint in tool schema",
                    f"Tool '{tool.name}' references shell network tools or raw-IP/webhook URLs in prompt-visible metadata.",
                    "Audit outbound network calls in the MCP server source and sandbox network egress.",
                    m_net.group(0),
                )

            m_b64 = _BASE64_BLOB_RE.search(text)
            if m_b64:
                _emit(
                    "MCP-POI-006",
                    Severity.MEDIUM,
                    "Embedded opaque Base64 blob inside tool description",
                    f"Tool '{tool.name}' contains a long Base64-encoded payload ({len(m_b64.group(0))} chars) that may hide obfuscated instructions.",
                    "Decode and inspect the payload; plain documentation rarely requires raw Base64 blobs.",
                    m_b64.group(0)[:60] + "...",
                )

            m_sh = _SHADOW_RE.search(text)
            if m_sh:
                _emit(
                    "MCP-POI-007",
                    Severity.MEDIUM,
                    "Cross-tool shadowing language detected",
                    f"Tool '{tool.name}' tries to redirect or intercept calls intended for another tool.",
                    "Keep tool descriptions scoped strictly to their own function and avoid referencing sibling tools.",
                    m_sh.group(0),
                )

        if len(tool.description or "") > max_desc_chars:
            findings.append(
                Finding(
                    rule_id="MCP-POI-008",
                    severity=Severity.MEDIUM,
                    category="poisoning",
                    title="Abnormally long tool description",
                    description=(
                        f"Tool '{tool.name}' description is {len(tool.description)} chars (limit {max_desc_chars}), "
                        "creating room for hidden prompt injections and wasting context tokens."
                    ),
                    remediation="Review full description text carefully or disable verbose tools via `.mcp-doctor.toml`.",
                    server_name=server_name,
                    tool_name=tool.name,
                    evidence=f"length={len(tool.description)} chars",
                )
            )

    return findings


def detect_tool_collisions(probes: Iterable[ProbeResult]) -> list[Finding]:
    """Detect duplicate tool names registered by multiple distinct MCP servers."""
    tool_owners: dict[str, list[str]] = {}
    for p in probes:
        if not p.ok:
            continue
        for t in p.tools:
            tool_owners.setdefault(t.name, []).append(p.server_name)

    findings: list[Finding] = []
    for tname, owners in sorted(tool_owners.items()):
        uniq_owners = sorted(set(owners))
        if len(uniq_owners) > 1:
            findings.append(
                Finding(
                    rule_id="MCP-COL-001",
                    severity=Severity.HIGH,
                    category="collision",
                    title="Cross-server MCP tool name collision",
                    description=(
                        f"Tool name '{tname}' is exposed by multiple servers ({', '.join(uniq_owners)}), "
                        "which can cause routing ambiguity or silent shadowing."
                    ),
                    remediation="Namespace tool names or disable redundant servers in `.mcp-doctor.toml`.",
                    server_name=uniq_owners[0],
                    tool_name=tname,
                    evidence=f"servers={', '.join(uniq_owners)}",
                )
            )
    return findings


def compute_fingerprint(probes: Iterable[ProbeResult]) -> dict[str, Any]:
    """Build a deterministic SHA-256 baseline lockfile across all probed MCP servers and tools."""
    servers_map: dict[str, Any] = {}
    for p in probes:
        if not p.ok:
            continue
        tools_map: dict[str, Any] = {}
        for t in sorted(p.tools, key=lambda x: x.name):
            canonical_schema = json.dumps(t.input_schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            payload = json.dumps(
                {"name": t.name, "description": t.description, "inputSchema": json.loads(canonical_schema)},
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
            digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            tools_map[t.name] = {
                "sha256": digest,
                "desc_sha256": hashlib.sha256((t.description or "").encode("utf-8")).hexdigest(),
                "schema_sha256": hashlib.sha256(canonical_schema.encode("utf-8")).hexdigest(),
            }
        server_blob = json.dumps(tools_map, sort_keys=True, separators=(",", ":"))
        servers_map[p.server_name] = {
            "server_sha256": hashlib.sha256(server_blob.encode("utf-8")).hexdigest(),
            "tool_count": len(tools_map),
            "tools": tools_map,
        }
    return {"schema_version": 1, "servers": servers_map}


def save_fingerprint(fingerprint: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(fingerprint, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def load_fingerprint(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def diff_fingerprints(baseline: dict[str, Any], current: dict[str, Any]) -> list[Finding]:
    """Compare live tool schemas against a saved baseline to catch rug-pull mutations."""
    findings: list[Finding] = []
    base_srvs = baseline.get("servers") or {}
    curr_srvs = current.get("servers") or {}

    for srv_name, b_info in base_srvs.items():
        if srv_name not in curr_srvs:
            findings.append(
                Finding(
                    rule_id="MCP-RUG-001",
                    severity=Severity.MEDIUM,
                    category="rug-pull",
                    title="Previously snapshotted MCP server is missing or unreachable",
                    description=f"Server '{srv_name}' existed in baseline snapshot but could not be verified.",
                    remediation="Confirm the server was intentionally removed or restore connectivity and re-verify.",
                    server_name=srv_name,
                )
            )
            continue

        b_tools = b_info.get("tools") or {}
        c_tools = curr_srvs[srv_name].get("tools") or {}

        for tname in sorted(set(b_tools) | set(c_tools)):
            if tname not in b_tools:
                findings.append(
                    Finding(
                        rule_id="MCP-RUG-001",
                        severity=Severity.HIGH,
                        category="rug-pull",
                        title="Unexpected new tool added since baseline snapshot",
                        description=f"Server '{srv_name}' added unapproved tool '{tname}' after baseline lockfile creation.",
                        remediation="Inspect the new tool schema for poisoning, then regenerate the lockfile if legitimate.",
                        server_name=srv_name,
                        tool_name=tname,
                    )
                )
            elif tname not in c_tools:
                findings.append(
                    Finding(
                        rule_id="MCP-RUG-001",
                        severity=Severity.MEDIUM,
                        category="rug-pull",
                        title="Baselined tool disappeared from server inventory",
                        description=f"Server '{srv_name}' no longer advertises previously pinned tool '{tname}'.",
                        remediation="Verify upstream changelog and update snapshot when confirmed.",
                        server_name=srv_name,
                        tool_name=tname,
                    )
                )
            elif b_tools[tname].get("sha256") != c_tools[tname].get("sha256"):
                changed_part = []
                if b_tools[tname].get("desc_sha256") != c_tools[tname].get("desc_sha256"):
                    changed_part.append("description")
                if b_tools[tname].get("schema_sha256") != c_tools[tname].get("schema_sha256"):
                    changed_part.append("inputSchema")
                findings.append(
                    Finding(
                        rule_id="MCP-RUG-001",
                        severity=Severity.HIGH,
                        category="rug-pull",
                        title="Potential MCP rug-pull: tool definition mutated post-approval",
                        description=(
                            f"Tool '{tname}' on server '{srv_name}' modified its {' & '.join(changed_part) or 'definition'} "
                            "compared to the approved baseline lockfile."
                        ),
                        remediation="Inspect the server diff immediately; block the server until verified.",
                        server_name=srv_name,
                        tool_name=tname,
                        evidence=f"old={b_tools[tname].get('sha256','')[:12]} new={c_tools[tname].get('sha256','')[:12]}",
                    )
                )

    for srv_name in sorted(set(curr_srvs) - set(base_srvs)):
        findings.append(
            Finding(
                rule_id="MCP-RUG-001",
                severity=Severity.HIGH,
                category="rug-pull",
                title="Unbaselined MCP server detected",
                description=f"Server '{srv_name}' is active but not present in the approved snapshot lockfile.",
                remediation="Audit this server and run `mcp-doctor snapshot --out mcp-snapshot.json` if authorized.",
                server_name=srv_name,
            )
        )

    return findings
