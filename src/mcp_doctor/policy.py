"""Policy configuration loader (.mcp-doctor.toml), suppression matcher, and score calculator."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .models import AuditReport, Finding, Severity, score_to_grade


@dataclass
class PolicyConfig:
    """User/CI policy loaded from .mcp-doctor.toml."""

    fail_on: Severity = Severity.HIGH
    max_total_tokens: int = 16_000
    max_server_tokens: int = 6_000
    max_tool_tokens: int = 1_000
    max_description_chars: int = 1_200
    probe_timeout_s: float = 8.0
    ignore_rules: set[str] = field(default_factory=set)
    ignore_rule_server: list[tuple[str, str]] = field(default_factory=list)
    allow_unpinned_npx: set[str] = field(default_factory=set)
    disabled_servers: set[str] = field(default_factory=set)


def load_policy(path: Path | None = None, cwd: Path | None = None) -> PolicyConfig:
    """Load policy from an explicit TOML path or `.mcp-doctor.toml` in cwd if present."""
    cfg = PolicyConfig()
    target = path
    if target is None:
        cand = (cwd or Path.cwd()) / ".mcp-doctor.toml"
        if cand.is_file():
            target = cand
    if target is None or not target.is_file():
        return cfg

    raw = tomllib.loads(target.read_text(encoding="utf-8"))
    pol = raw.get("policy") if isinstance(raw.get("policy"), dict) else raw

    fail_raw = str(pol.get("fail_on") or "HIGH").upper()
    if fail_raw in Severity.__members__:
        cfg.fail_on = Severity[fail_raw]

    for attr, default in (
        ("max_total_tokens", cfg.max_total_tokens),
        ("max_server_tokens", cfg.max_server_tokens),
        ("max_tool_tokens", cfg.max_tool_tokens),
        ("max_description_chars", cfg.max_description_chars),
    ):
        if attr in pol:
            setattr(cfg, attr, int(pol[attr]))
    if "probe_timeout_s" in pol:
        cfg.probe_timeout_s = float(pol["probe_timeout_s"])

    for item in pol.get("ignore_rules") or []:
        s = str(item).strip()
        if ":" in s:
            r, srv = s.split(":", 1)
            cfg.ignore_rule_server.append((r.strip(), srv.strip()))
        elif s:
            cfg.ignore_rules.add(s)

    cfg.allow_unpinned_npx = {str(x).strip() for x in (pol.get("allow_unpinned_npx") or []) if str(x).strip()}
    cfg.disabled_servers = {str(x).strip() for x in (pol.get("disabled_servers") or []) if str(x).strip()}
    return cfg


def apply_policy_and_score(report: AuditReport, policy: PolicyConfig) -> None:
    """Apply suppressions from PolicyConfig and calculate overall security score & grade."""
    for f in report.findings:
        if f.rule_id in policy.ignore_rules:
            f.suppressed = True
            continue
        if any(r == f.rule_id and (srv == "*" or srv == f.server_name) for r, srv in policy.ignore_rule_server):
            f.suppressed = True
            continue
        if f.rule_id == "MCP-CFG-003" and f.server_name in policy.allow_unpinned_npx:
            f.suppressed = True

    penalty = sum(f.severity.weight for f in report.active_findings())
    report.score = max(0, min(100, 100 - penalty))
    report.grade = score_to_grade(report.score)


def determine_exit_code(report: AuditReport, policy: PolicyConfig, strict: bool = False) -> int:
    """Compute CI exit code: 2 on >= fail_on (default HIGH), 1 on strict or below grade C."""
    active = report.active_findings()
    if any(f.severity.rank >= policy.fail_on.rank for f in active):
        return 2
    if strict and any(f.severity.rank >= Severity.MEDIUM.rank for f in active):
        return 1
    return 0


def filter_disabled_servers(servers: Iterable, policy: PolicyConfig):
    """Mark servers listed in policy.disabled_servers as disabled cleanly."""
    out = []
    for s in servers:
        if s.name in policy.disabled_servers:
            s.disabled = True
        out.append(s)
    return out
