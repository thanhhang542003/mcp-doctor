"""Core data models and scoring primitives for MCP Doctor."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Normalized finding severity levels ordered from highest to lowest risk."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def weight(self) -> int:
        return {
            Severity.CRITICAL: 25,
            Severity.HIGH: 15,
            Severity.MEDIUM: 7,
            Severity.LOW: 3,
            Severity.INFO: 0,
        }[self]

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }[self]

    @property
    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"


def score_to_grade(score: int) -> str:
    """Map a 0-100 security score to a letter grade."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 55:
        return "D"
    return "F"


@dataclass
class Finding:
    """Single security, configuration, poisoning, or budget finding."""

    rule_id: str
    severity: Severity
    category: str
    title: str
    description: str
    remediation: str
    server_name: str = ""
    tool_name: str = ""
    file_path: str = ""
    evidence: str = ""
    suppressed: bool = False

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


@dataclass
class ServerConfig:
    """Parsed MCP server entry normalized across Claude, Cursor, VS Code, Windsurf, and OpenCode."""

    name: str
    client: str
    source_path: str
    transport: str  # "stdio" or "remote"
    command: str = ""
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    disabled: bool = False

    def full_command_tokens(self) -> list[str]:
        return ([self.command] + list(self.args)) if self.command else []

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "client": self.client,
            "source_path": self.source_path,
            "transport": self.transport,
            "command": self.command,
            "args": list(self.args),
            "env_keys": sorted(self.env.keys()),
            "url": self.url,
            "header_keys": sorted(self.headers.keys()),
            "disabled": self.disabled,
        }


@dataclass
class ToolInfo:
    """Live MCP tool definition captured via JSON-RPC 2.0 `tools/list`."""

    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    estimated_tokens: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProbeResult:
    """Live MCP stdio handshake and capability inventory for one server."""

    server_name: str
    ok: bool
    latency_ms: float = 0.0
    protocol_version: str = ""
    server_info: dict[str, Any] = field(default_factory=dict)
    tools: list[ToolInfo] = field(default_factory=list)
    resources_count: int = 0
    prompts_count: int = 0
    total_tokens: int = 0
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "server_name": self.server_name,
            "ok": self.ok,
            "latency_ms": round(self.latency_ms, 2),
            "protocol_version": self.protocol_version,
            "server_info": self.server_info,
            "tools": [t.to_dict() for t in self.tools],
            "resources_count": self.resources_count,
            "prompts_count": self.prompts_count,
            "total_tokens": self.total_tokens,
            "error": self.error,
        }


@dataclass
class AuditReport:
    """Complete aggregated report across config discovery, secret scan, probes, and budget checks."""

    generated_at: str
    version: str
    config_files: list[str] = field(default_factory=list)
    servers: list[ServerConfig] = field(default_factory=list)
    probes: list[ProbeResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    score: int = 100
    grade: str = "A"
    total_tokens: int = 0
    budget_summary: dict[str, Any] = field(default_factory=dict)

    def active_findings(self) -> list[Finding]:
        return [f for f in self.findings if not f.suppressed]

    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.active_findings():
            counts[f.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "version": self.version,
            "score": self.score,
            "grade": self.grade,
            "total_tokens": self.total_tokens,
            "severity_counts": self.severity_counts(),
            "config_files": list(self.config_files),
            "servers": [s.to_dict() for s in self.servers],
            "probes": [p.to_dict() for p in self.probes],
            "findings": [f.to_dict() for f in self.findings],
            "budget_summary": self.budget_summary,
        }
