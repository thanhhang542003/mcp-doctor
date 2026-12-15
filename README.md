# MCP Doctor

Zero-dependency security auditor, secret & tool-poisoning scanner, rug-pull lockfile verifier, and context-window token budget profiler for Model Context Protocol (MCP) setups.

Built in pure Python 3.11+ standard library — **zero third-party runtime dependencies**, fast offline execution, and cross-platform support across **Claude Desktop**, **Claude Code**, **Cursor**, **VS Code**, **Windsurf**, and **OpenCode** (including JSONC comments & trailing commas).

---

## Why MCP Doctor?

1. **Tool Poisoning & Stealth Exfiltration Detection (`MCP-POI-001..008`)** — Live-probes stdio JSON-RPC 2.0 servers (`initialize` -> paginated `tools/list`) to inspect descriptions & nested parameter schemas for hidden `<IMPORTANT>`/`<SYSTEM>` tags, invisible Unicode smuggling (`U+200B`, `U+E0001..`), `~/.ssh` / `.env` exfiltration directives, cross-tool shadowing, and Base64 blobs.
2. **Hardcoded Secret Audit & Zero-Leak Sanitizer (`MCP-SEC-001..021`)** — Detects 20+ credential formats (OpenAI, Anthropic, GitHub PAT, AWS, Stripe, Polar, Apify, Slack, Discord, HuggingFace, JWT, PEM keys, DB URIs) + high-entropy fields, masks all evidence in outputs, and exports clean `${ENV_VAR}` configs + `.env.template`.
3. **Rug-Pull Cryptographic Lockfile (`MCP-RUG-001`)** — Snapshots canonical SHA-256 hashes of every server's tool descriptions and input schemas (`snapshot --out`) and fails CI (`exit 2`) if an upstream package silently mutates schemas post-approval (`snapshot --verify`).
4. **Context Token Budget Profiler (`MCP-BDG-001..003`)** — Calculates per-server and per-tool prompt token cost across `64k`, `128k`, and `200k` context windows plus probe latency.
5. **CI-Ready Outputs & Policies** — Exports Terminal tables, **self-contained interactive HTML dashboards**, **SARIF 2.1.0** for GitHub Code Scanning, GitHub PR **Markdown**, and **JSON**, governed by `.mcp-doctor.toml`.

---

## Quickstart

### Install locally
```bash
pip install --no-build-isolation --no-deps .
mcp-doctor --version
```

Or run directly from source with zero installation:
```bash
PYTHONPATH=src python3 -m mcp_doctor scan
```

### Run the included offline demo lab
```bash
PYTHONPATH=src python3 -m mcp_doctor scan --config examples/demo.mcp.json --probe --format html --out report.html
```

---

## CLI Reference

| Command | Purpose |
| --- | --- |
| `mcp-doctor scan` | Auto-discover configs (or `--config`), probe live stdio servers, score `0–100` (`A–F`), export `text\|html\|sarif\|md\|json` |
| `mcp-doctor secrets` | Fast static credential & config audit + `--export-template DIR` to emit sanitized config + `.env.template` |
| `mcp-doctor inspect` | Live JSON-RPC 2.0 handshake showing protocol version, capabilities, latency (ms), and per-tool token overhead |
| `mcp-doctor budget` | Measure prompt token consumption against `--window 64k\|128k\|200k` |
| `mcp-doctor snapshot` | Generate (`--out lock.json`) or verify (`--verify lock.json`) SHA-256 tool lockfiles against rug pulls |
| `mcp-doctor init-ci` | Generate `.mcp-doctor.toml` (`--preset indie\|enterprise`) and `.github/workflows/mcp-security.yml` |

### Exit Codes
- `0` — Audit passed policy (`fail_on` threshold cleanly satisfied)
- `1` — `--strict` enabled and `MEDIUM` finding detected
- `2` — Policy threshold violated (`HIGH`/`CRITICAL`/rug-pull by default) or probe failure in `inspect`
- `3` — Invalid CLI flags or missing config/lockfile path

---

## Policy Configuration (`.mcp-doctor.toml`)

```toml
[policy]
fail_on = "HIGH"
max_total_tokens = 16000
max_server_tokens = 6000
max_tool_tokens = 1000
max_description_chars = 1200
probe_timeout_s = 8.0
ignore_rules = ["MCP-CFG-003:my-trusted-server"]
allow_unpinned_npx = ["my-trusted-server"]
disabled_servers = []
```

---

## Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

---

## MCP Doctor Pro (Polar.sh)

The **MCP Doctor Pro (`$15` one-time)** bundle on Polar.sh includes the complete offline source package, ready-to-paste CI/CD templates (`templates/`), pre-built interactive demo report (`examples/sample-report.html`), the 15-rule hardening playbook (`docs/PRO-PLAYBOOK.md`), and a `Pro` license key.

- [Get MCP Doctor Pro ($15 one-time on Polar.sh)](https://buy.polar.sh/polar_cl_MwFD58gTaDhruXUh4Kb9PyzT37NocV8Hxx8gG2UcjTL)
- [Run MCP Security & Token Budget Scanner on Apify Store](https://apify.com/toanhang0504/mcp-doctor-scanner)

## License

MIT — Copyright (c) 2026 ToanHangDev (`thanhhang542003`)
