"""Terminal, self-contained interactive HTML, SARIF 2.1.0, Markdown, and JSON reporters."""

from __future__ import annotations

import html
import json
import os
import sys
from typing import Any

from .models import AuditReport, Finding, Severity


def _h(value: Any) -> str:
    """Strict HTML escape with quote escaping to prevent XSS from malicious MCP metadata."""
    return html.escape("" if value is None else str(value), quote=True)


def _supports_color(no_color: bool) -> bool:
    if no_color or os.environ.get("NO_COLOR"):
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _sev_color(sev: Severity, use_color: bool) -> str:
    label = f"[{sev.value}]"
    if not use_color:
        return label
    codes = {
        Severity.CRITICAL: "\033[91;1m",
        Severity.HIGH: "\033[91m",
        Severity.MEDIUM: "\033[93m",
        Severity.LOW: "\033[94m",
        Severity.INFO: "\033[90m",
    }
    return f"{codes[sev]}{label}\033[0m"


def _bar(fraction: float, width: int = 20) -> str:
    clamped = max(0.0, min(1.0, fraction))
    filled = int(round(clamped * width))
    return "#" * filled + "-" * (width - filled)


def render_terminal(report: AuditReport, no_color: bool = False, show_suppressed: bool = False) -> str:
    """Render a crisp, scannable console security & token budget summary."""
    use_color = _supports_color(no_color)
    counts = report.severity_counts()
    active = report.active_findings()
    lines: list[str] = [
        f"MCP Doctor v{report.version} | Score: {report.score}/100 (Grade {report.grade})",
        (
            f"Configs: {len(report.config_files)} | Servers: {len(report.servers)} | "
            f"Probed: {sum(1 for p in report.probes if p.ok)}/{len(report.probes)} | "
            f"Total Tokens: ~{report.total_tokens:,}"
        ),
        (
            f"Findings -> CRITICAL: {counts['CRITICAL']} | HIGH: {counts['HIGH']} | "
            f"MEDIUM: {counts['MEDIUM']} | LOW: {counts['LOW']}"
        ),
        "",
    ]

    if report.config_files:
        lines.append("Discovered Configs:")
        for cf in report.config_files:
            lines.append(f"  - {cf}")
        lines.append("")

    if report.budget_summary.get("by_server"):
        max_tok = max((r["tokens"] for r in report.budget_summary["by_server"]), default=1) or 1
        win_128 = (report.budget_summary.get("context_window_pct") or {}).get("128k", 0.0)
        lines.append(f"Context Token Budget (~{report.total_tokens:,} tokens | {win_128:.2f}% of 128k window):")
        for row in report.budget_summary["by_server"]:
            bar = _bar(row["tokens"] / max_tok, 18)
            lines.append(
                f"  {row['server']:<22} [{bar}] ~{row['tokens']:>6,} tok | "
                f"{row['tool_count']:>2} tools | {row['latency_ms']:>6.1f} ms"
            )
        lines.append("")

    if active:
        lines.append("Findings:")
        ordered = sorted(active, key=lambda f: (-f.severity.rank, f.rule_id, f.server_name))
        for idx, f in enumerate(ordered, 1):
            scope = " / ".join(x for x in (f.server_name, f.tool_name) if x) or f.file_path
            lines.append(f"  {idx}. {_sev_color(f.severity, use_color)} {f.rule_id} - {f.title} ({scope})")
            lines.append(f"     Detail: {f.description}")
            if f.evidence:
                lines.append(f"     Evidence: {f.evidence}")
            lines.append(f"     Fix: {f.remediation}")
        lines.append("")
    else:
        lines.append("No active security or budget findings. Setup looks clean.\n")

    if show_suppressed:
        sup = [f for f in report.findings if f.suppressed]
        if sup:
            lines.append(f"Suppressed by policy ({len(sup)}):")
            for f in sup:
                lines.append(f"  - {f.rule_id} ({f.server_name or f.file_path}): {f.title}")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_json(report: AuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"


def render_markdown(report: AuditReport) -> str:
    """Render concise GitHub PR comment Markdown report."""
    c = report.severity_counts()
    lines = [
        f"## MCP Doctor Security & Token Budget Audit — Grade **{report.grade}** (`{report.score}/100`)",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Configs scanned | {len(report.config_files)} |",
        f"| Servers / Probed | {len(report.servers)} / {sum(1 for p in report.probes if p.ok)} |",
        f"| Active Findings | CRITICAL: {c['CRITICAL']} · HIGH: {c['HIGH']} · MEDIUM: {c['MEDIUM']} · LOW: {c['LOW']} |",
        f"| Prompt Overhead | ~{report.total_tokens:,} tokens ({(report.budget_summary.get('context_window_pct') or {}).get('128k', 0):.2f}% of 128k) |",
        "",
    ]
    active = sorted(report.active_findings(), key=lambda f: (-f.severity.rank, f.rule_id))
    if active:
        lines.extend(["| Severity | Rule | Target | Finding |", "| --- | --- | --- | --- |"])
        for f in active[:30]:
            target = (f.server_name + (f" / `{f.tool_name}`" if f.tool_name else "")) or f.file_path
            title_safe = f.title.replace("|", "\\|")
            lines.append(f"| **{f.severity.value}** | `{f.rule_id}` | {target} | {title_safe} |")
    else:
        lines.append("All active checks passed with zero security or budget violations.")
    return "\n".join(lines) + "\n"


def render_sarif(report: AuditReport) -> str:
    """Render SARIF 2.1.0 output compatible with GitHub Code Scanning."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.active_findings():
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.remediation},
                "defaultConfiguration": {"level": f.severity.sarif_level},
            }
        uri = f.file_path or (report.config_files[0] if report.config_files else "mcp.json")
        loc_note = f" (server={f.server_name}" + (f", tool={f.tool_name})" if f.tool_name else ")") if f.server_name else ""
        results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level,
                "message": {"text": f"{f.title}{loc_note}: {f.description}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri.replace("\\", "/")},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-doctor",
                        "version": report.version,
                        "informationUri": "https://github.com/thanhhang542003/mcp-doctor",
                        "rules": [rules_map[k] for k in sorted(rules_map)],
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


def render_html(report: AuditReport) -> str:
    """Render a polished, self-contained interactive HTML executive security & token report."""
    counts = report.severity_counts()
    active = sorted(report.active_findings(), key=lambda f: (-f.severity.rank, f.rule_id, f.server_name))
    win_pct = report.budget_summary.get("context_window_pct") or {}
    pct_128 = float(win_pct.get("128k", 0.0))
    by_server = report.budget_summary.get("by_server") or []
    max_srv_tok = max((r["tokens"] for r in by_server), default=1) or 1

    ring_r = 44
    circumference = 2 * 3.14159265 * ring_r
    dash_offset = circumference * (1.0 - max(0, min(100, report.score)) / 100.0)
    score_color = "#10b981" if report.score >= 85 else ("#f59e0b" if report.score >= 65 else "#ef4444")

    finding_rows_html: list[str] = []
    for f in active:
        sev = f.severity.value
        scope = " / ".join(x for x in (f.server_name, f.tool_name) if x) or f.file_path or "-"
        ev_html = f'<div class="meta-box"><strong>Evidence:</strong> <code>{_h(f.evidence)}</code></div>' if f.evidence else ""
        finding_rows_html.append(
            f'<article class="finding-card" data-sev="{_h(sev)}" '
            f'data-search="{_h((f.rule_id + " " + f.title + " " + scope + " " + f.description).lower())}">'
            f'<div class="finding-head">'
            f'<span class="badge sev-{_h(sev)}">{_h(sev)}</span>'
            f'<code class="rule-id">{_h(f.rule_id)}</code>'
            f'<span class="finding-title">{_h(f.title)}</span>'
            f'<span class="scope-pill">{_h(scope)}</span>'
            f'</div>'
            f'<p class="finding-desc">{_h(f.description)}</p>'
            f'<details class="finding-details"><summary>Evidence &amp; Remediation</summary>'
            f'{ev_html}'
            f'<div class="meta-box"><strong>Remediation:</strong> {_h(f.remediation)}</div>'
            f'</details></article>'
        )

    if not finding_rows_html:
        finding_rows_html.append('<div class="empty-state">All security, secret, poisoning, and budget checks passed cleanly.</div>')

    server_rows_html: list[str] = []
    for row in by_server:
        w = min(100, round((row["tokens"] / max_srv_tok) * 100))
        server_rows_html.append(
            f'<tr>'
            f'<td><strong>{_h(row["server"])}</strong></td>'
            f'<td>{int(row["tool_count"])}</td>'
            f'<td>{int(row["tokens"]):,} <div class="bar-track"><div class="bar-fill" style="width:{w}%"></div></div></td>'
            f'<td>{float(row["pct_128k"]):.2f}%</td>'
            f'<td>{float(row["latency_ms"]):.1f} ms</td>'
            f'</tr>'
        )
    if not server_rows_html:
        for srv in report.servers:
            server_rows_html.append(
                f'<tr><td><strong>{_h(srv.name)}</strong></td><td>-</td>'
                f'<td>Static scan ({_h(srv.transport)})</td><td>-</td><td>-</td></tr>'
            )

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MCP Doctor Security Report — Grade {_h(report.grade)} ({report.score}/100)</title>
<style>
:root {{
  --bg:#0b1020; --surface:#121931; --card:#17213e; --border:#27345b;
  --text:#e6ecff; --muted:#9fb0d9; --accent:#60a5fa;
  --crit:#ef4444; --high:#f97316; --med:#eab308; --low:#38bdf8; --info:#94a3b8;
}}
[data-theme="light"] {{
  --bg:#f4f7fb; --surface:#ffffff; --card:#ffffff; --border:#dce3f0;
  --text:#101828; --muted:#475467; --accent:#2563eb;
}}
*{{box-sizing:border-box}}
body{{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.5}}
.wrap{{max-width:1120px;margin:0 auto;padding:28px 20px 60px}}
header{{display:flex;flex-wrap:wrap;gap:16px;align-items:center;justify-content:space-between;margin-bottom:24px}}
h1{{margin:0;font-size:1.5rem;letter-spacing:-.02em}}
.sub{{color:var(--muted);font-size:.9rem;margin-top:4px}}
.btn{{border:1px solid var(--border);background:var(--surface);color:var(--text);padding:8px 14px;border-radius:8px;cursor:pointer;font-weight:600}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:16px;margin-bottom:24px}}
.stat-card{{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:18px;display:flex;align-items:center;gap:16px}}
.stat-label{{color:var(--muted);font-size:.82rem;text-transform:uppercase;letter-spacing:.04em}}
.stat-val{{font-size:1.7rem;font-weight:700;margin-top:2px}}
.ring-wrap{{position:relative;width:104px;height:104px;flex:none}}
.ring-text{{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;font-weight:800;font-size:1.3rem}}
.ring-sub{{font-size:.72rem;color:var(--muted)}}
.section{{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:20px;margin-bottom:22px}}
.section h2{{margin:0 0 14px;font-size:1.1rem}}
.toolbar{{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;margin-bottom:16px}}
.pills{{display:flex;flex-wrap:wrap;gap:8px}}
.pill{{border:1px solid var(--border);background:var(--card);color:var(--text);padding:6px 12px;border-radius:999px;cursor:pointer;font-size:.84rem;font-weight:600}}
.pill.active{{outline:2px solid var(--accent);border-color:var(--accent)}}
.search{{background:var(--card);border:1px solid var(--border);color:var(--text);padding:8px 12px;border-radius:8px;min-width:240px}}
.finding-card{{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:14px 16px;margin-bottom:10px}}
.finding-head{{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:6px}}
.badge{{font-size:.73rem;font-weight:800;padding:2px 8px;border-radius:6px;color:#fff}}
.sev-CRITICAL{{background:var(--crit)}} .sev-HIGH{{background:var(--high)}} .sev-MEDIUM{{background:#b45309}} .sev-LOW{{background:#0284c7}} .sev-INFO{{background:var(--info)}}
.rule-id{{background:var(--surface);border:1px solid var(--border);padding:2px 7px;border-radius:6px;font-size:.8rem}}
.finding-title{{font-weight:700}}
.scope-pill{{margin-left:auto;font-size:.8rem;color:var(--muted);background:var(--surface);padding:2px 8px;border-radius:6px;border:1px solid var(--border)}}
.finding-desc{{margin:4px 0 8px;color:var(--muted);font-size:.92rem}}
.finding-details summary{{cursor:pointer;color:var(--accent);font-size:.86rem;font-weight:600}}
.meta-box{{margin-top:8px;padding:8px 10px;background:var(--surface);border-radius:8px;border:1px solid var(--border);font-size:.86rem;overflow-wrap:anywhere}}
table{{width:100%;border-collapse:collapse;font-size:.9rem}}
th,td{{text-align:left;padding:10px 8px;border-bottom:1px solid var(--border)}}
th{{color:var(--muted);font-weight:600}}
.bar-track{{height:7px;background:var(--bg);border-radius:999px;overflow:hidden;margin-top:4px;max-width:180px}}
.bar-fill{{height:100%;background:linear-gradient(90deg,#3b82f6,#10b981)}}
.empty-state{{padding:22px;text-align:center;color:#10b981;font-weight:600}}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>MCP Doctor Security &amp; Token Budget Report</h1>
      <div class="sub">Generated {_h(report.generated_at)} · MCP Doctor v{_h(report.version)} · Configs: {len(report.config_files)} · Servers: {len(report.servers)}</div>
    </div>
    <button class="btn" id="themeBtn" type="button">Toggle Light / Dark</button>
  </header>

  <section class="grid">
    <div class="stat-card">
      <div class="ring-wrap">
        <svg viewBox="0 0 104 104" width="104" height="104">
          <circle cx="52" cy="52" r="{ring_r}" fill="none" stroke="var(--border)" stroke-width="10"/>
          <circle cx="52" cy="52" r="{ring_r}" fill="none" stroke="{score_color}" stroke-width="10"
            stroke-linecap="round" stroke-dasharray="{circumference:.2f}" stroke-dashoffset="{dash_offset:.2f}"
            transform="rotate(-90 52 52)"/>
        </svg>
        <div class="ring-text"><span>{report.score}</span><span class="ring-sub">Grade {_h(report.grade)}</span></div>
      </div>
      <div>
        <div class="stat-label">Security Score</div>
        <div class="stat-val">{_h(report.grade)} ({report.score}/100)</div>
      </div>
    </div>
    <div class="stat-card"><div><div class="stat-label">Critical / High</div><div class="stat-val" style="color:var(--crit)">{counts['CRITICAL']} / {counts['HIGH']}</div></div></div>
    <div class="stat-card"><div><div class="stat-label">Medium / Low</div><div class="stat-val" style="color:var(--med)">{counts['MEDIUM']} / {counts['LOW']}</div></div></div>
    <div class="stat-card"><div><div class="stat-label">Context Tax (128k)</div><div class="stat-val">~{report.total_tokens:,} <span style="font-size:.9rem;color:var(--muted)">({pct_128:.1f}%)</span></div></div></div>
  </section>

  <section class="section">
    <h2>Servers &amp; Token Budget</h2>
    <table>
      <thead><tr><th>Server</th><th>Tools</th><th>Estimated Prompt Tokens</th><th>% of 128k</th><th>Probe Latency</th></tr></thead>
      <tbody>{''.join(server_rows_html)}</tbody>
    </table>
  </section>

  <section class="section">
    <h2>Security, Poisoning &amp; Budget Findings ({len(active)})</h2>
    <div class="toolbar">
      <div class="pills" id="sevPills">
        <button class="pill active" data-filter="ALL" type="button">ALL ({len(active)})</button>
        <button class="pill" data-filter="CRITICAL" type="button">CRITICAL ({counts['CRITICAL']})</button>
        <button class="pill" data-filter="HIGH" type="button">HIGH ({counts['HIGH']})</button>
        <button class="pill" data-filter="MEDIUM" type="button">MEDIUM ({counts['MEDIUM']})</button>
        <button class="pill" data-filter="LOW" type="button">LOW ({counts['LOW']})</button>
      </div>
      <input class="search" id="searchBox" type="search" placeholder="Filter by rule, server, or tool...">
    </div>
    <div id="findingsList">{''.join(finding_rows_html)}</div>
  </section>
</div>
<script>
(function(){{
  var curFilter = "ALL";
  var cards = Array.prototype.slice.call(document.querySelectorAll(".finding-card"));
  var searchBox = document.getElementById("searchBox");
  function apply(){{
    var q = (searchBox.value || "").trim().toLowerCase();
    cards.forEach(function(c){{
      var okSev = curFilter === "ALL" || c.getAttribute("data-sev") === curFilter;
      var okQ = !q || (c.getAttribute("data-search") || "").indexOf(q) !== -1;
      c.style.display = (okSev && okQ) ? "" : "none";
    }});
  }}
  document.getElementById("sevPills").addEventListener("click", function(e){{
    var btn = e.target.closest(".pill");
    if(!btn) return;
    curFilter = btn.getAttribute("data-filter");
    document.querySelectorAll(".pill").forEach(function(p){{ p.classList.remove("active"); }});
    btn.classList.add("active");
    apply();
  }});
  searchBox.addEventListener("input", apply);
  document.getElementById("themeBtn").addEventListener("click", function(){{
    var root = document.documentElement;
    root.setAttribute("data-theme", root.getAttribute("data-theme") === "dark" ? "light" : "dark");
  }});
}})();
</script>
</body>
</html>
"""
