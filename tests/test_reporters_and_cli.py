"""Tests for HTML/SARIF/Markdown/Terminal reporters, token budgets, policies, and CLI subcommands."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from mcp_doctor.budget import analyze_token_budget  # noqa: E402
from mcp_doctor.cli import main as cli_main  # noqa: E402
from mcp_doctor.models import AuditReport, Finding, ProbeResult, Severity, ToolInfo  # noqa: E402
from mcp_doctor.policy import PolicyConfig, apply_policy_and_score, load_policy  # noqa: E402
from mcp_doctor.reporters import render_html, render_markdown, render_sarif, render_terminal  # noqa: E402


class ReportersAndCliTests(unittest.TestCase):
    def test_html_reporter_escapes_xss_payloads(self) -> None:
        xss_str = '<script>alert("xss")</script>'
        rep = AuditReport(
            generated_at="2026-12-06T00:00:00Z",
            version="1.0.0",
            config_files=[xss_str],
            findings=[
                Finding(
                    rule_id="MCP-POI-001",
                    severity=Severity.CRITICAL,
                    category="poisoning",
                    title=xss_str,
                    description=xss_str,
                    remediation="Fix " + xss_str,
                    server_name="srv" + xss_str,
                    tool_name="tool" + xss_str,
                    evidence=xss_str,
                )
            ],
            score=75,
            grade="C",
        )
        out_html = render_html(rep)
        self.assertNotIn("<script>alert", out_html)
        self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", out_html)

    def test_sarif_and_markdown_and_terminal_formats(self) -> None:
        rep = AuditReport(
            generated_at="2026-12-06T00:00:00Z",
            version="1.0.0",
            config_files=[".mcp.json"],
            findings=[
                Finding(
                    rule_id="MCP-TRN-001",
                    severity=Severity.HIGH,
                    category="transport",
                    title="Plain HTTP endpoint",
                    description="HTTP used without TLS",
                    remediation="Use HTTPS",
                    server_name="remote-http",
                    file_path=".mcp.json",
                )
            ],
            score=85,
            grade="B",
            total_tokens=420,
            budget_summary={"context_window_pct": {"128k": 0.33}, "by_server": []},
        )
        sarif = json.loads(render_sarif(rep))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "mcp-doctor")
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "MCP-TRN-001")
        self.assertEqual(sarif["runs"][0]["results"][0]["level"], "error")

        md = render_markdown(rep)
        self.assertIn("MCP-TRN-001", md)
        term = render_terminal(rep, no_color=True)
        self.assertIn("Score: 85/100 (Grade B)", term)

    def test_budget_thresholds_flag_total_server_and_tool_bloat(self) -> None:
        heavy_desc = "word " * 900
        probes = [
            ProbeResult(
                server_name="heavy-srv",
                ok=True,
                tools=[ToolInfo(name="huge_tool", description=heavy_desc, input_schema={"type": "object"})],
            )
        ]
        summary, findings = analyze_token_budget(probes, max_total_tokens=500, max_server_tokens=500, max_tool_tokens=200)
        rules = {f.rule_id for f in findings}
        self.assertEqual(rules, {"MCP-BDG-001", "MCP-BDG-002", "MCP-BDG-003"})
        self.assertGreater(summary["total_tokens"], 500)

    def test_policy_toml_suppressions_and_cli_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            cfg = tdp / "test.mcp.json"
            cfg.write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "healthy": {
                                "command": sys.executable,
                                "args": [str(ROOT / "examples" / "mock_healthy_server.py")],
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            lock = tdp / "lock.json"
            self.assertEqual(cli_main(["snapshot", "--config", str(cfg), "--out", str(lock)]), 0)
            self.assertTrue(lock.is_file())
            self.assertEqual(cli_main(["snapshot", "--config", str(cfg), "--verify", str(lock)]), 0)

            out_html = tdp / "report.html"
            self.assertEqual(
                cli_main(["scan", "--config", str(cfg), "--format", "html", "--out", str(out_html)]),
                0,
            )
            self.assertIn("Grade A", out_html.read_text(encoding="utf-8"))

            pol_path = tdp / ".mcp-doctor.toml"
            pol_path.write_text('[policy]\nfail_on = "MEDIUM"\nignore_rules = ["MCP-CFG-003:srv"]\n', encoding="utf-8")
            pol = load_policy(pol_path)
            self.assertEqual(pol.fail_on, Severity.MEDIUM)

            rep = AuditReport(
                generated_at="now",
                version="1.0.0",
                findings=[
                    Finding(
                        rule_id="MCP-CFG-003",
                        severity=Severity.MEDIUM,
                        category="supply-chain",
                        title="Unpinned",
                        description="d",
                        remediation="r",
                        server_name="srv",
                    )
                ],
            )
            apply_policy_and_score(rep, pol)
            self.assertEqual(rep.score, 100)
            self.assertEqual(len(rep.active_findings()), 0)

            # Invalid config returns exit code 3
            self.assertEqual(cli_main(["scan", "--config", str(tdp / "missing.json")]), 3)

            # init-ci scaffolds policy + workflow cleanly
            ci_dir = tdp / "ci_proj"
            ci_dir.mkdir()
            self.assertEqual(cli_main(["init-ci", "--preset", "enterprise", "--dir", str(ci_dir)]), 0)
            self.assertTrue((ci_dir / ".mcp-doctor.toml").is_file())
            self.assertTrue((ci_dir / ".github" / "workflows" / "mcp-security.yml").is_file())

    def test_cli_budget_inspect_secrets_and_strict_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            cfg = tdp / "strict.mcp.json"
            cfg.write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "healthy": {
                                "command": sys.executable,
                                "args": [str(ROOT / "examples" / "mock_healthy_server.py")],
                                "env": {"DEMO_TOKEN": "mcpdoc_high_entropy_literal_secret_987654321"},
                            },
                            "unpinned": {"command": "npx", "args": ["-y", "@example/mcp-demo"]},
                        }
                    }
                ),
                encoding="utf-8",
            )
            # secrets scan returns 2 on HIGH literal secret
            exp_dir = tdp / "exported"
            self.assertEqual(cli_main(["secrets", "--config", str(cfg), "--export-template", str(exp_dir)]), 2)
            self.assertTrue((exp_dir / "mcp.sanitized.json").is_file())
            self.assertTrue((exp_dir / ".env.template").is_file())

            # budget JSON output works
            bdg_out = tdp / "budget.json"
            rc_b = cli_main(["budget", "--config", str(cfg), "--format", "json", "--out", str(bdg_out)])
            self.assertEqual(rc_b, 2)
            bdata = json.loads(bdg_out.read_text(encoding="utf-8"))
            self.assertGreater(bdata["total_tokens"], 0)

            # inspect passes on healthy stdio server
            clean_cfg = tdp / "clean.mcp.json"
            clean_cfg.write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "healthy": {
                                "command": sys.executable,
                                "args": [str(ROOT / "examples" / "mock_healthy_server.py")],
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(cli_main(["inspect", "--config", str(clean_cfg)]), 0)
            self.assertEqual(cli_main(["scan", "--config", str(clean_cfg), "--strict"]), 0)

    def test_demo_config_detects_poisoning_secrets_collision_and_transport(self) -> None:
        demo_src = (ROOT / "examples" / "demo.mcp.json").read_text(encoding="utf-8")
        # Rewrite relative script paths & python interpreter cleanly for isolated cwd execution
        rewritten = (
            demo_src.replace('"python"', json.dumps(sys.executable))
            .replace('"examples/mock_healthy_server.py"', json.dumps(str(ROOT / "examples" / "mock_healthy_server.py")))
            .replace('"examples/mock_poisoned_server.py"', json.dumps(str(ROOT / "examples" / "mock_poisoned_server.py")))
        )
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            cfg = tdp / "demo.mcp.json"
            cfg.write_text(rewritten, encoding="utf-8")
            out_json = tdp / "demo.json"
            rc = cli_main(["scan", "--config", str(cfg), "--probe", "--format", "json", "--out", str(out_json)])
            self.assertEqual(rc, 2)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            rules = {f["rule_id"] for f in data["findings"]}
            for expected in ("MCP-POI-001", "MCP-POI-002", "MCP-POI-004", "MCP-COL-001", "MCP-SEC-021", "MCP-TRN-001"):
                self.assertIn(expected, rules, f"Missing expected finding {expected}")


if __name__ == "__main__":
    unittest.main()
