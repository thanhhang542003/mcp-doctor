"""Tests for JSONC parsing, multi-client discovery, config hygiene rules, and template export."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from mcp_doctor.scanner import (  # noqa: E402
    analyze_server_configs,
    discover_config_paths,
    export_sanitized_template,
    parse_config_file,
    strip_jsonc,
)


class ScannerTests(unittest.TestCase):
    def test_strip_jsonc_preserves_urls_and_quotes_while_removing_comments_and_trailing_commas(self) -> None:
        raw = """
        {
          // Single-line comment with https://example.com inside comment
          "url": "https://api.example.com/v1//keep", /* block comment */
          "note": "string with /* not a comment */ and trailing comma,",
          "arr": [1, 2,],
        }
        """
        parsed = json.loads(strip_jsonc(raw))
        self.assertEqual(parsed["url"], "https://api.example.com/v1//keep")
        self.assertEqual(parsed["note"], "string with /* not a comment */ and trailing comma,")
        self.assertEqual(parsed["arr"], [1, 2])

    def test_parse_opencode_and_standard_configs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            oc = tdp / "opencode.json"
            oc.write_text(
                json.dumps(
                    {
                        "mcp": {
                            "local-helper": {
                                "type": "local",
                                "command": [sys.executable, "-V"],
                                "environment": {"API_KEY": "${API_KEY}"},
                                "enabled": True,
                            },
                            "remote-sse": {
                                "type": "remote",
                                "url": "http://remote.example.com/mcp",
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            srvs, parse_f, _ = parse_config_file(oc)
            self.assertEqual(parse_f, [])
            self.assertEqual(len(srvs), 2)
            self.assertEqual(srvs[0].transport, "stdio")
            self.assertEqual(srvs[0].args, ["-V"])
            self.assertEqual(srvs[1].transport, "remote")

            findings = analyze_server_configs(srvs)
            rule_ids = {f.rule_id for f in findings}
            self.assertIn("MCP-TRN-001", rule_ids)

    def test_localhost_http_allowed_and_missing_binary_shell_unpinned_npx_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / ".mcp.json"
            cfg.write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "local-http": {"url": "http://127.0.0.1:8080/mcp"},
                            "missing-bin": {"command": "definitely_nonexistent_mcp_bin_xyz_999"},
                            "unpinned": {"command": "npx", "args": ["-y", "@org/mcp-pkg"]},
                            "pinned": {"command": "npx", "args": ["-y", "@org/mcp-pkg@1.2.3"]},
                            "shell-wrap": {"command": "sh", "args": ["-c", "echo hi"]},
                        }
                    }
                ),
                encoding="utf-8",
            )
            srvs, _, _ = parse_config_file(cfg)
            findings = analyze_server_configs(srvs)
            by_srv = {(f.server_name, f.rule_id) for f in findings}
            self.assertNotIn(("local-http", "MCP-TRN-001"), by_srv)
            self.assertIn(("missing-bin", "MCP-CFG-002"), by_srv)
            self.assertIn(("unpinned", "MCP-CFG-003"), by_srv)
            self.assertNotIn(("pinned", "MCP-CFG-003"), by_srv)
            self.assertIn(("shell-wrap", "MCP-CFG-004"), by_srv)

    def test_duplicate_server_across_configs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            a = tdp / ".mcp.json"
            b = tdp / ".cursor" / "mcp.json"
            b.parent.mkdir(parents=True)
            payload = json.dumps({"mcpServers": {"shared-srv": {"command": sys.executable, "args": ["--version"]}}})
            a.write_text(payload, encoding="utf-8")
            b.write_text(payload, encoding="utf-8")
            found = discover_config_paths(cwd=tdp, home=tdp / "empty_home")
            self.assertEqual(len(found), 2)
            srvs = []
            for p in found:
                s, _, _ = parse_config_file(p)
                srvs.extend(s)
            findings = analyze_server_configs(srvs)
            self.assertTrue(any(f.rule_id == "MCP-CFG-005" and f.server_name == "shared-srv" for f in findings))

    def test_malformed_json_reports_cfg001(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "mcp.json"
            bad.write_text("{broken json", encoding="utf-8")
            srvs, findings, _ = parse_config_file(bad)
            self.assertEqual(srvs, [])
            self.assertEqual(findings[0].rule_id, "MCP-CFG-001")

    def test_export_sanitized_template(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            src = tdp / ".mcp.json"
            fake_val = "demo_" + "A" * 24
            src.write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "my-srv": {
                                "command": sys.executable,
                                "env": {"API_KEY": fake_val, "ALREADY_SET": "${KEEP_ME}"},
                                "headers": {"Authorization": f"Bearer {fake_val}"},
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            cnt, out_cfg, out_env = export_sanitized_template(src, tdp / "sanitized.json", tdp / ".env.template")
            self.assertEqual(cnt, 2)
            cfg_txt = out_cfg.read_text(encoding="utf-8")
            env_txt = out_env.read_text(encoding="utf-8")
            self.assertNotIn(fake_val, cfg_txt)
            self.assertNotIn(fake_val, env_txt)
            self.assertIn("${MY_SRV_API_KEY}", cfg_txt)
            self.assertIn("${KEEP_ME}", cfg_txt)
            self.assertIn("MY_SRV_API_KEY=", env_txt)
            self.assertIn("MY_SRV_AUTHORIZATION=", env_txt)


if __name__ == "__main__":
    unittest.main()
