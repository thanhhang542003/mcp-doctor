"""Credential, token, and private-key scanner with zero-leak evidence masking."""

from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Iterable

from .models import Finding, ServerConfig, Severity

_PLACEHOLDER_RE = re.compile(
    r"^(?:(?:bearer|token|basic)\s+)?(\$\{[A-Za-z0-9_.-]+\}|\$[A-Za-z_][A-Za-z0-9_]*|<[A-Za-z0-9_.-]+>|"
    r"replace[-_]?me|changeme|your[-_a-z0-9]*here|example[-_a-z0-9]*|dummy[-_a-z0-9]*|"
    r"placeholder|xxx+|test[-_]?key|none|null)$",
    re.I,
)
_SENSITIVE_KEY_RE = re.compile(
    r"(token|secret|password|passwd|pwd|api[-_]?key|auth|bearer|credential|private[-_]?key|access[-_]?key)",
    re.I,
)

SECRET_PATTERNS: list[tuple[str, Severity, str, re.Pattern[str]]] = [
    ("MCP-SEC-002", Severity.CRITICAL, "Anthropic API Key", re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b")),
    ("MCP-SEC-015", Severity.HIGH, "OpenRouter API Key", re.compile(r"\bsk-or-v1-[A-Za-z0-9]{24,}\b")),
    ("MCP-SEC-001", Severity.CRITICAL, "OpenAI API Key", re.compile(r"\bsk-(?!ant-|or-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b")),
    ("MCP-SEC-003", Severity.CRITICAL, "GitHub Personal Access Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("MCP-SEC-004", Severity.CRITICAL, "GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("MCP-SEC-005", Severity.CRITICAL, "AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("MCP-SEC-006", Severity.HIGH, "Google / Gemini API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("MCP-SEC-007", Severity.CRITICAL, "Stripe Live Key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b")),
    ("MCP-SEC-008", Severity.CRITICAL, "Polar Access Token", re.compile(r"\bpolar_(?:oat|pat)_[A-Za-z0-9_-]{16,}\b")),
    ("MCP-SEC-009", Severity.CRITICAL, "Apify API Token", re.compile(r"\bapify_api_[A-Za-z0-9]{20,}\b")),
    ("MCP-SEC-010", Severity.HIGH, "Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
    ("MCP-SEC-011", Severity.HIGH, "Slack Webhook URL", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+")),
    ("MCP-SEC-012", Severity.HIGH, "Discord Bot Token", re.compile(r"\b[MN][A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}\b")),
    ("MCP-SEC-013", Severity.HIGH, "HuggingFace Token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("MCP-SEC-014", Severity.HIGH, "Groq API Key", re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b")),
    ("MCP-SEC-016", Severity.HIGH, "Telegram Bot Token", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{30,}\b")),
    ("MCP-SEC-017", Severity.HIGH, "Hardcoded JWT Token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("MCP-SEC-018", Severity.CRITICAL, "PEM Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("MCP-SEC-019", Severity.CRITICAL, "Database URL with Embedded Password", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/]+:[^@\s]{4,}@[^\s]+", re.I)),
    ("MCP-SEC-020", Severity.HIGH, "Hardcoded Bearer Token", re.compile(r"\bBearer\s+(?!\$\{)[A-Za-z0-9._-]{20,}\b")),
]


def mask_secret(value: str) -> str:
    """Mask sensitive literals so secrets never leak into terminal, JSON, SARIF, or HTML reports."""
    s = (value or "").strip()
    if len(s) <= 8:
        return "***"
    return f"{s[:4]}...{s[-4:]}"


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits/character."""
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    return -sum((cnt / n) * math.log2(cnt / n) for cnt in freq.values())


def is_placeholder(value: str) -> bool:
    v = (value or "").strip()
    if not v or _PLACEHOLDER_RE.match(v):
        return True
    low = v.lower()
    if low.startswith("${") and low.endswith("}"):
        return True
    return any(tag in low for tag in ("your_", "insert_", "sample_", "changeme", "<token>", "<key>"))


def _scan_text_value(
    value: str,
    key_name: str,
    server_name: str,
    file_path: str,
    location_label: str,
) -> list[Finding]:
    findings: list[Finding] = []
    if is_placeholder(value):
        return findings

    matched_pattern = False
    for rule_id, sev, label, pat in SECRET_PATTERNS:
        m = pat.search(value)
        if m:
            matched_pattern = True
            findings.append(
                Finding(
                    rule_id=rule_id,
                    severity=sev,
                    category="secrets",
                    title=f"Hardcoded {label} detected",
                    description=(
                        f"Plaintext {label} found in {location_label} for server '{server_name}'. "
                        "Committing or sharing MCP configs with literal credentials causes immediate compromise."
                    ),
                    remediation="Replace the literal secret with an environment placeholder (e.g., `${API_TOKEN}`) or run `mcp-doctor secrets --export-template`.",
                    server_name=server_name,
                    file_path=file_path,
                    evidence=f"{key_name}={mask_secret(m.group(0))}",
                )
            )
            break

    if (
        not matched_pattern
        and _SENSITIVE_KEY_RE.search(key_name)
        and len(value.strip()) >= 16
        and shannon_entropy(value.strip()) >= 3.4
    ):
        findings.append(
            Finding(
                rule_id="MCP-SEC-021",
                severity=Severity.HIGH,
                category="secrets",
                title="High-entropy literal in sensitive credential field",
                description=(
                    f"Sensitive field '{key_name}' in server '{server_name}' ({location_label}) "
                    "contains a high-entropy plaintext value instead of an env var reference."
                ),
                remediation="Move the value into `.env` or a OS keyring and reference `${VAR_NAME}` in the MCP config.",
                server_name=server_name,
                file_path=file_path,
                evidence=f"{key_name}={mask_secret(value)}",
            )
        )
    return findings


def scan_server_secrets(servers: Iterable[ServerConfig]) -> list[Finding]:
    """Scan all env vars, headers, CLI args, and URLs in parsed server configs for hardcoded credentials."""
    findings: list[Finding] = []
    for srv in servers:
        for k, v in srv.env.items():
            findings.extend(_scan_text_value(v, k, srv.name, srv.source_path, f"env['{k}']"))
        for hk, hv in srv.headers.items():
            findings.extend(_scan_text_value(hv, hk, srv.name, srv.source_path, f"headers['{hk}']"))
        for idx, arg in enumerate(srv.args):
            # Support --api-key=VALUE or --token VALUE patterns
            key_hint = srv.args[idx - 1] if idx > 0 else f"arg[{idx}]"
            val_to_scan = arg.split("=", 1)[1] if "=" in arg else arg
            key_for_scan = arg.split("=", 1)[0] if "=" in arg else key_hint
            findings.extend(_scan_text_value(val_to_scan, key_for_scan, srv.name, srv.source_path, f"args[{idx}]"))
        if srv.url:
            findings.extend(_scan_text_value(srv.url, "url", srv.name, srv.source_path, "remote url"))
    return findings


def scan_raw_files_for_secrets(paths: Iterable[Path]) -> list[Finding]:
    """Scan raw config files for private keys or credentials embedded outside normalized fields."""
    findings: list[Finding] = []
    pem_pat = SECRET_PATTERNS[17][3]  # MCP-SEC-018 PEM private key
    for p in paths:
        try:
            txt = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if pem_pat.search(txt):
            findings.append(
                Finding(
                    rule_id="MCP-SEC-018",
                    severity=Severity.CRITICAL,
                    category="secrets",
                    title="PEM Private Key Block in configuration file",
                    description=f"A raw PEM private key block was found inside {p.name}.",
                    remediation="Remove inline private keys and store them under 0600 permissions outside tracked configs.",
                    file_path=str(p),
                    evidence="-----BEGIN PRIVATE KEY----- (masked)",
                )
            )
    return findings
