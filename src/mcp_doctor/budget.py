"""Context window token budget estimator and threshold checks for MCP tool schemas."""

from __future__ import annotations

import json
import math
from typing import Any, Iterable

from .models import Finding, ProbeResult, Severity, ToolInfo

CONTEXT_WINDOWS = (64_000, 128_000, 200_000)


def estimate_tokens(text: str) -> int:
    """Deterministic offline token estimate (~3.6 chars/token + punctuation overhead for JSON/schemas)."""
    s = text or ""
    if not s:
        return 0
    return max(1, math.ceil(len(s) / 3.6))


def estimate_tool_tokens(name: str, description: str, input_schema: dict[str, Any] | None) -> int:
    """Estimate tokens consumed in the LLM system/tool prompt for a single MCP tool definition."""
    payload = {
        "name": name,
        "description": description or "",
        "inputSchema": input_schema or {"type": "object", "properties": {}},
    }
    serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return estimate_tokens(serialized) + 8


def analyze_token_budget(
    probes: Iterable[ProbeResult],
    max_total_tokens: int = 16_000,
    max_server_tokens: int = 6_000,
    max_tool_tokens: int = 1_000,
) -> tuple[dict[str, Any], list[Finding]]:
    """Compute per-server & per-tool token overhead and emit budget bloat findings."""
    findings: list[Finding] = []
    server_rows: list[dict[str, Any]] = []
    all_tools: list[dict[str, Any]] = []
    total_tokens = 0

    for probe in probes:
        if not probe.ok:
            continue
        srv_tokens = 0
        for tool in probe.tools:
            if tool.estimated_tokens <= 0:
                tool.estimated_tokens = estimate_tool_tokens(tool.name, tool.description, tool.input_schema)
            srv_tokens += tool.estimated_tokens
            all_tools.append(
                {
                    "server": probe.server_name,
                    "tool": tool.name,
                    "tokens": tool.estimated_tokens,
                    "description_chars": len(tool.description or ""),
                }
            )
            if tool.estimated_tokens > max_tool_tokens:
                findings.append(
                    Finding(
                        rule_id="MCP-BDG-003",
                        severity=Severity.LOW,
                        category="budget",
                        title="Bloated individual MCP tool schema",
                        description=(
                            f"Tool '{tool.name}' on '{probe.server_name}' consumes ~{tool.estimated_tokens} tokens "
                            f"(threshold {max_tool_tokens})."
                        ),
                        remediation="Trim verbose parameter descriptions or redundant enum prose in this tool.",
                        server_name=probe.server_name,
                        tool_name=tool.name,
                        evidence=f"~{tool.estimated_tokens} tokens",
                    )
                )

        probe.total_tokens = srv_tokens
        total_tokens += srv_tokens
        server_rows.append(
            {
                "server": probe.server_name,
                "tool_count": len(probe.tools),
                "tokens": srv_tokens,
                "latency_ms": round(probe.latency_ms, 2),
                "pct_128k": round((srv_tokens / 128_000) * 100, 2),
            }
        )
        if srv_tokens > max_server_tokens:
            findings.append(
                Finding(
                    rule_id="MCP-BDG-002",
                    severity=Severity.MEDIUM,
                    category="budget",
                    title="High per-server MCP context token overhead",
                    description=(
                        f"Server '{probe.server_name}' ({len(probe.tools)} tools) consumes ~{srv_tokens:,} tokens "
                        f"per turn (threshold {max_server_tokens:,})."
                    ),
                    remediation="Disable unused tools or split large multi-domain MCP servers into focused profiles.",
                    server_name=probe.server_name,
                    evidence=f"~{srv_tokens} tokens ({len(probe.tools)} tools)",
                )
            )

    if total_tokens > max_total_tokens:
        findings.append(
            Finding(
                rule_id="MCP-BDG-001",
                severity=Severity.HIGH,
                category="budget",
                title="Total MCP tool definitions exceed token budget",
                description=(
                    f"Active MCP servers inject ~{total_tokens:,} tokens into every prompt "
                    f"(threshold {max_total_tokens:,}, {total_tokens / 128_000 * 100:.1f}% of a 128k context window)."
                ),
                remediation="Prune redundant servers or move occasional tools to on-demand workspaces.",
                evidence=f"~{total_tokens} total tokens",
            )
        )

    server_rows.sort(key=lambda r: r["tokens"], reverse=True)
    all_tools.sort(key=lambda r: r["tokens"], reverse=True)
    window_pcts = {f"{w // 1000}k": round((total_tokens / w) * 100, 2) for w in CONTEXT_WINDOWS}

    summary = {
        "total_tokens": total_tokens,
        "thresholds": {
            "max_total_tokens": max_total_tokens,
            "max_server_tokens": max_server_tokens,
            "max_tool_tokens": max_tool_tokens,
        },
        "context_window_pct": window_pcts,
        "by_server": server_rows,
        "top_tools": all_tools[:15],
    }
    return summary, findings
