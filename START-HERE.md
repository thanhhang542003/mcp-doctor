# MCP Doctor Pro — Quickstart (2 Minutes)

Welcome to **MCP Doctor Pro (`v1.0.0`)** by **ToanHangDev**. Everything runs **100% locally & offline** using Python 3.11+ standard library (zero external dependencies, zero telemetry).

## 1. Run Immediately (No Install Needed)
```bash
# macOS / Linux
PYTHONPATH=src python3 -m mcp_doctor scan

# Windows PowerShell
$env:PYTHONPATH="src"; python -m mcp_doctor scan
```

Or install cleanly as a global CLI command:
```bash
pip install --no-build-isolation --no-deps .
mcp-doctor --version
```

## 2. Try the Offline Security Demo Lab
See secret detection, tool-poisoning detection (`<IMPORTANT>`, zero-width Unicode, `~/.ssh/id_rsa` exfil), tool collision, and interactive HTML reporting in action:
```bash
# macOS / Linux: replace "python" with "python3" in examples/demo.mcp.json if needed
PYTHONPATH=src python3 -m mcp_doctor scan --config examples/demo.mcp.json --probe --format html --out report.html
```
Open `report.html` in your browser to explore interactive severity filters, search, light/dark toggle, and context token bars.

## 3. Core Daily Commands
- **Auto-discover & audit all local MCP configs:** `mcp-doctor scan --format html --out mcp-report.html`
- **Sanitize hardcoded secrets into `.env.template`:** `mcp-doctor secrets --config .mcp.json --export-template ./sanitized`
- **Lock against tool-definition rug pulls:** `mcp-doctor snapshot --config .mcp.json --out mcp-lock.json`
- **Verify against lockfile later:** `mcp-doctor snapshot --config .mcp.json --verify mcp-lock.json`
- **Profile prompt token tax (`64k` / `128k` / `200k`):** `mcp-doctor budget --window 128k`
- **Scaffold CI workflow + `.mcp-doctor.toml`:** `mcp-doctor init-ci --preset enterprise`

Read [PRO-PLAYBOOK.md](docs/PRO-PLAYBOOK.md) for the 15-rule MCP hardening checklist and [README.md](README.md) for full CLI reference.
