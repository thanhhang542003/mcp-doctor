"""CLI entrypoint and audit orchestrator for MCP Doctor."""

from __future__ import annotations

import argparse
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .budget import CONTEXT_WINDOWS, analyze_token_budget
from .models import AuditReport, ProbeResult
from .poisoning import (
    analyze_tool_poisoning,
    compute_fingerprint,
    detect_tool_collisions,
    diff_fingerprints,
    load_fingerprint,
    save_fingerprint,
)
from .policy import (
    PolicyConfig,
    apply_policy_and_score,
    determine_exit_code,
    filter_disabled_servers,
    load_policy,
)
from .reporters import render_html, render_json, render_markdown, render_sarif, render_terminal
from .rpc_probe import probe_stdio_server
from .scanner import (
    analyze_server_configs,
    discover_config_paths,
    export_sanitized_template,
    parse_config_file,
)
from .secrets_check import scan_raw_files_for_secrets, scan_server_secrets


def _resolve_configs(raw_configs: list[str] | None) -> list[Path]:
    if raw_configs:
        paths: list[Path] = []
        for raw in raw_configs:
            p = Path(raw)
            if not p.is_file():
                raise FileNotFoundError(f"Configuration file not found: {raw}")
            paths.append(p.resolve())
        return paths
    return discover_config_paths()


def _display_path(p: Path) -> str:
    try:
        return p.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return str(p)


def run_audit(
    config_paths: list[Path],
    policy: PolicyConfig,
    probe: bool = True,
    verify_snapshot_path: Path | None = None,
) -> AuditReport:
    """Execute end-to-end discovery, config/secret/poisoning/budget checks, and optional rug-pull verification."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    report = AuditReport(
        generated_at=now_iso,
        version=__version__,
        config_files=[_display_path(p) for p in config_paths],
    )

    all_servers = []
    for cfg_path in config_paths:
        srvs, parse_findings, _ = parse_config_file(cfg_path)
        disp = _display_path(cfg_path)
        for s in srvs:
            s.source_path = disp
        for pf in parse_findings:
            pf.file_path = disp
        all_servers.extend(srvs)
        report.findings.extend(parse_findings)

    all_servers = filter_disabled_servers(all_servers, policy)
    report.servers = all_servers
    report.findings.extend(analyze_server_configs(all_servers))
    report.findings.extend(scan_server_secrets(all_servers))
    report.findings.extend(scan_raw_files_for_secrets(config_paths))

    if probe and all_servers:
        stdio_active = [s for s in all_servers if s.transport == "stdio" and not s.disabled]
        probes: list[ProbeResult] = []
        if stdio_active:
            with ThreadPoolExecutor(max_workers=min(4, len(stdio_active))) as pool:
                probes = list(pool.map(lambda s: probe_stdio_server(s, timeout=policy.probe_timeout_s), stdio_active))
        report.probes = probes

        for p in probes:
            if p.ok:
                report.findings.extend(
                    analyze_tool_poisoning(p.server_name, p.tools, max_desc_chars=policy.max_description_chars)
                )
        report.findings.extend(detect_tool_collisions(probes))

        budget_summary, budget_findings = analyze_token_budget(
            probes,
            max_total_tokens=policy.max_total_tokens,
            max_server_tokens=policy.max_server_tokens,
            max_tool_tokens=policy.max_tool_tokens,
        )
        report.budget_summary = budget_summary
        report.total_tokens = int(budget_summary.get("total_tokens", 0))
        report.findings.extend(budget_findings)

        if verify_snapshot_path is not None:
            baseline = load_fingerprint(verify_snapshot_path)
            current = compute_fingerprint(probes)
            report.findings.extend(diff_fingerprints(baseline, current))

    apply_policy_and_score(report, policy)
    return report


def _write_output(text: str, out_path: str | None) -> None:
    if out_path:
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
        print(f"Wrote report to {dest}", file=sys.stderr)
        return
    try:
        sys.stdout.write(text)
    except UnicodeEncodeError:
        sys.stdout.buffer.write(text.encode("utf-8", errors="replace"))


def _format_report(report: AuditReport, fmt: str, no_color: bool) -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "html":
        return render_html(report)
    if fmt == "sarif":
        return render_sarif(report)
    if fmt in ("md", "markdown"):
        return render_markdown(report)
    return render_terminal(report, no_color=no_color)


def _cmd_init_ci(preset: str, out_dir: Path) -> int:
    pol_text = (
        '[policy]\n'
        'fail_on = "HIGH"\n'
        f'max_total_tokens = {12000 if preset == "enterprise" else 16000}\n'
        f'max_server_tokens = {4500 if preset == "enterprise" else 6000}\n'
        'max_tool_tokens = 1000\n'
        'max_description_chars = 1200\n'
        'probe_timeout_s = 8.0\n'
        'ignore_rules = []\n'
        'allow_unpinned_npx = []\n'
        'disabled_servers = []\n'
    )
    gh_wf = (
        'name: MCP Security & Budget Gate\n\n'
        'on:\n'
        '  push:\n'
        '    branches: [main]\n'
        '  pull_request:\n\n'
        'jobs:\n'
        '  mcp-doctor:\n'
        '    runs-on: ubuntu-latest\n'
        '    permissions:\n'
        '      security-events: write\n'
        '      contents: read\n'
        '    steps:\n'
        '      - uses: actions/checkout@v4\n'
        '      - uses: actions/setup-python@v5\n'
        '        with:\n'
        '          python-version: "3.12"\n'
        '      - run: pip install .\n'
        '      - run: mcp-doctor scan --config .mcp.json --no-probe --format sarif --out mcp-doctor.sarif\n'
        '      - uses: github/codeql-action/upload-sarif@v3\n'
        '        if: always()\n'
        '        with:\n'
        '          sarif_file: mcp-doctor.sarif\n'
    )
    pol_path = out_dir / ".mcp-doctor.toml"
    wf_path = out_dir / ".github" / "workflows" / "mcp-security.yml"
    wf_path.parent.mkdir(parents=True, exist_ok=True)
    pol_path.write_text(pol_text, encoding="utf-8")
    wf_path.write_text(gh_wf, encoding="utf-8")
    print(f"Created {pol_path} ({preset} preset) and {wf_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-doctor",
        description="Zero-dependency MCP security auditor, tool-poisoning & secret scanner, rug-pull lockfile, and token budget profiler.",
    )
    parser.add_argument("--version", action="version", version=f"mcp-doctor {__version__}")
    sub = parser.add_subparsers(dest="command")

    def _add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--config", action="append", default=[], help="Explicit MCP JSON/JSONC config path (repeatable)")
        p.add_argument("--policy", default="", help="Path to .mcp-doctor.toml policy file")
        p.add_argument("--no-color", action="store_true", help="Disable ANSI color output")

    p_scan = sub.add_parser("scan", help="Run full MCP security, secret, poisoning, and token budget audit")
    _add_common(p_scan)
    p_scan.add_argument("--probe", dest="probe", action="store_true", default=True, help="Probe live stdio servers (default)")
    p_scan.add_argument("--no-probe", dest="probe", action="store_false", help="Static config & secret scan only")
    p_scan.add_argument("--format", choices=("text", "json", "html", "md", "sarif"), default="text")
    p_scan.add_argument("--out", default="", help="Write output to file instead of stdout")
    p_scan.add_argument("--strict", action="store_true", help="Exit 1 on MEDIUM+ findings as well")
    p_scan.add_argument("--verify-snapshot", default="", help="Verify live probes against a snapshot lockfile")

    p_sec = sub.add_parser("secrets", help="Scan MCP configs for hardcoded secrets and export sanitized templates")
    _add_common(p_sec)
    p_sec.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p_sec.add_argument("--export-template", default="", help="Directory to write sanitized config + .env.template")

    p_insp = sub.add_parser("inspect", help="Live JSON-RPC 2.0 probe showing tools, latency, and token weights")
    _add_common(p_insp)
    p_insp.add_argument("--server", default="", help="Inspect only this server name")
    p_insp.add_argument("--format", choices=("text", "json"), default="text")

    p_bdg = sub.add_parser("budget", help="Profile MCP prompt token overhead across LLM context windows")
    _add_common(p_bdg)
    p_bdg.add_argument("--window", choices=("64k", "128k", "200k"), default="128k")
    p_bdg.add_argument("--format", choices=("text", "json", "html"), default="text")
    p_bdg.add_argument("--out", default="", help="Write budget report to file")

    p_snap = sub.add_parser("snapshot", help="Generate or verify a cryptographic MCP tool lockfile")
    _add_common(p_snap)
    p_snap.add_argument("--out", default="", help="Save lockfile JSON to path")
    p_snap.add_argument("--verify", default="", help="Verify live servers against baseline lockfile path")

    p_ci = sub.add_parser("init-ci", help="Scaffold .mcp-doctor.toml and GitHub Actions SARIF workflow")
    p_ci.add_argument("--preset", choices=("indie", "enterprise"), default="indie")
    p_ci.add_argument("--dir", default=".", help="Target project directory")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0

    if args.command == "init-ci":
        return _cmd_init_ci(args.preset, Path(args.dir).resolve())

    try:
        cfg_paths = _resolve_configs(args.config)
        policy = load_policy(Path(args.policy) if args.policy else None)
    except Exception as exc:
        print(f"[mcp-doctor error] {exc}", file=sys.stderr)
        return 3

    if args.command == "secrets":
        if args.export_template:
            if not cfg_paths:
                print("[mcp-doctor error] No MCP configs found to export.", file=sys.stderr)
                return 3
            dest_dir = Path(args.export_template)
            for idx, cp in enumerate(cfg_paths):
                suffix = "" if idx == 0 else f".{idx}"
                cnt, cfg_out, env_out = export_sanitized_template(
                    cp,
                    dest_dir / f"mcp.sanitized{suffix}.json",
                    dest_dir / f".env{suffix}.template",
                )
                print(f"Sanitized {cnt} value(s) from {cp.name} -> {cfg_out} + {env_out}")
        report = run_audit(cfg_paths, policy, probe=False)
        _write_output(_format_report(report, args.format, args.no_color), None)
        return determine_exit_code(report, policy)

    if args.command == "inspect":
        report = run_audit(cfg_paths, policy, probe=True)
        if args.server:
            report.probes = [p for p in report.probes if p.server_name == args.server]
            report.servers = [s for s in report.servers if s.name == args.server]
        if args.format == "json":
            _write_output(render_json(report), None)
        else:
            lines = [f"MCP Live Inspector ({len(report.probes)} stdio probes):"]
            for p in report.probes:
                if p.ok:
                    lines.append(
                        f"- {p.server_name}: OK | proto={p.protocol_version} | "
                        f"tools={len(p.tools)} | ~{p.total_tokens:,} tok | {p.latency_ms:.1f} ms"
                    )
                    for t in p.tools:
                        lines.append(f"    * {t.name} (~{t.estimated_tokens} tok): {t.description[:90]}")
                else:
                    lines.append(f"- {p.server_name}: FAILED ({p.error})")
            _write_output("\n".join(lines) + "\n", None)
        return 0 if all(p.ok for p in report.probes) else 2

    if args.command == "budget":
        report = run_audit(cfg_paths, policy, probe=True)
        if args.format != "text":
            _write_output(_format_report(report, args.format, args.no_color), args.out or None)
        else:
            win_val = {"64k": 64_000, "128k": 128_000, "200k": 200_000}[args.window]
            pct = (report.total_tokens / win_val * 100) if win_val else 0.0
            lines = [
                f"MCP Context Budget ({args.window} window = {win_val:,} tokens)",
                f"Total Prompt Overhead: ~{report.total_tokens:,} tokens ({pct:.2f}% of {args.window} window)",
                "",
            ]
            for row in report.budget_summary.get("by_server") or []:
                srv_pct = row["tokens"] / win_val * 100
                lines.append(f"  - {row['server']:<24} ~{row['tokens']:>6,} tok ({srv_pct:5.2f}%) | {row['tool_count']} tools")
            top_tools = report.budget_summary.get("top_tools") or []
            if top_tools:
                lines.extend(["", "Top Heaviest Tools:"])
                for t in top_tools[:10]:
                    lines.append(f"  - {t['server']}::{t['tool']} (~{t['tokens']:,} tok)")
            _write_output("\n".join(lines) + "\n", args.out or None)
        return determine_exit_code(report, policy)

    if args.command == "snapshot":
        if not args.out and not args.verify:
            print("[mcp-doctor error] Pass --out LOCKFILE or --verify LOCKFILE.", file=sys.stderr)
            return 3
        verify_path = Path(args.verify) if args.verify else None
        if verify_path is not None and not verify_path.is_file():
            print(f"[mcp-doctor error] Snapshot file not found: {verify_path}", file=sys.stderr)
            return 3
        report = run_audit(cfg_paths, policy, probe=True, verify_snapshot_path=verify_path)
        if args.out:
            fp = compute_fingerprint(report.probes)
            save_fingerprint(fp, Path(args.out))
            print(f"Saved MCP lockfile ({len(fp['servers'])} server(s)) to {args.out}")
            return 0
        _write_output(render_terminal(report, no_color=args.no_color), None)
        return determine_exit_code(report, policy)

    # Default: scan
    verify_snap = Path(args.verify_snapshot) if args.verify_snapshot else None
    if verify_snap is not None and not verify_snap.is_file():
        print(f"[mcp-doctor error] Snapshot file not found: {verify_snap}", file=sys.stderr)
        return 3
    report = run_audit(cfg_paths, policy, probe=args.probe, verify_snapshot_path=verify_snap)
    _write_output(_format_report(report, args.format, args.no_color), args.out or None)
    return determine_exit_code(report, policy, strict=args.strict)
