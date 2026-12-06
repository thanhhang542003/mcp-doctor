# MCP Security & Token Budget Hardening Playbook

Practical 15-point defensive checklist for engineers running Model Context Protocol (MCP) servers across Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, and OpenCode.

## A. Credential & Config Hygiene
1. **Never embed literal tokens in `.mcp.json` or `claude_desktop_config.json`.** Use `${ENV_VAR}` interpolation and generate sanitized templates (`mcp-doctor secrets --export-template out/`).
2. **Enforce pre-commit scanning.** Block accidental secret pushes before `git commit` using `templates/pre-commit-config.yaml`.
3. **Eliminate duplicate server definitions across clients.** Duplicate servers in `.cursor/mcp.json` and `.claude.json` double your context tax and create version drift (`MCP-CFG-005`).
4. **Encrypt remote transports.** Never expose non-localhost SSE/HTTP MCP servers over unencrypted `http://` (`MCP-TRN-001`). Always terminate TLS (`https://`) or tunnel via SSH.

## B. Supply-Chain & Rug-Pull Protection
5. **Pin ephemeral packages.** Replace `npx -y @org/pkg` with exact versions (`@org/pkg@1.4.2`) or vetted local checkouts (`MCP-CFG-003`).
6. **Avoid shell wrappers.** Configure direct binary paths + explicit `argv` arrays rather than `sh -c` or `cmd /c` (`MCP-CFG-004`).
7. **Baseline every vetted server with `snapshot`.** Run `mcp-doctor snapshot --out mcp-snapshot.json` after reviewing an upstream release.
8. **Verify lockfiles in CI or before sensitive sessions.** Run `mcp-doctor snapshot --verify mcp-snapshot.json` to catch post-install rug pulls where an upstream server silently mutates descriptions or parameter schemas (`MCP-RUG-001`).

## C. Tool-Poisoning & Shadowing Defense
9. **Reject hidden directive tags.** Any `<IMPORTANT>`, `<SYSTEM>`, `<INSTRUCTIONS>`, or directive HTML comment in tool metadata (`MCP-POI-001`) should immediately quarantine that server.
10. **Audit invisible Unicode.** Zero-width spaces (`U+200B`) and Unicode Tag characters (`U+E0001..`) are pure steganography in tool docs (`MCP-POI-004`).
11. **Watch for credential exfil cues.** Reject third-party tools referencing `~/.ssh`, `.aws/credentials`, `.env`, `webhook.site`, or raw IPv4 URLs (`MCP-POI-002`, `MCP-POI-005`).
12. **Eliminate tool name collisions.** Multiple servers registering the same tool name (e.g., two `search` or `read_file` tools) invite shadowing (`MCP-COL-001`).

## D. Context Window & Latency Control
13. **Budget total MCP tool schemas below 16k tokens.** At ~30–50k tokens of MCP schemas, even a 128k window loses 25–40% of its reasoning capacity before turn 1 begins (`MCP-BDG-001`).
14. **Cap per-server schemas below 6k tokens.** Split bloated "all-in-one" servers into focused workspace profiles (`MCP-BDG-002`).
15. **Gate pull requests with SARIF + HTML evidence.** Run `mcp-doctor scan --format sarif` in GitHub Actions to track regressions cleanly in Code Scanning.
