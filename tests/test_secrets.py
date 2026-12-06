"""Tests for hardcoded credential detection, entropy checks, placeholder filtering, and masking."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from mcp_doctor.models import ServerConfig  # noqa: E402
from mcp_doctor.secrets_check import (  # noqa: E402
    is_placeholder,
    mask_secret,
    scan_raw_files_for_secrets,
    scan_server_secrets,
)


class SecretsCheckTests(unittest.TestCase):
    def test_detects_provider_tokens_and_masks_evidence(self) -> None:
        # Constructed dynamically so synthetic strings never resemble real committed tokens verbatim
        tokens = {
            "OPENAI_API_KEY": ("sk-proj-" + "Xy9" * 9, "MCP-SEC-001"),
            "ANTHROPIC_API_KEY": ("sk-ant-api03-" + "Ab4" * 9, "MCP-SEC-002"),
            "GITHUB_TOKEN": ("ghp_" + "9zK2" * 6, "MCP-SEC-003"),
            "AWS_ACCESS_KEY_ID": ("AKIA" + "1234567890ABCDEF", "MCP-SEC-005"),
            "STRIPE_KEY": ("sk_live_" + "51AbCdEfGhIjKlMnOpQrStUv", "MCP-SEC-007"),
            "POLAR_TOKEN": ("polar_oat_" + "Z9y8X7w6V5u4T3s2R1", "MCP-SEC-008"),
            "APIFY_TOKEN": ("apify_api_" + "AbCdEf1234567890GhIjKl", "MCP-SEC-009"),
            "DATABASE_URL": ("postgresql://admin:Sup3rS3cretPw@db.internal:5432/prod", "MCP-SEC-019"),
        }
        for key, (val, expected_rule) in tokens.items():
            srv = ServerConfig(
                name="test-srv",
                client="claude-code",
                source_path=".mcp.json",
                transport="stdio",
                command="python",
                env={key: val},
            )
            findings = scan_server_secrets([srv])
            self.assertEqual(len(findings), 1, f"Failed for {key}")
            self.assertEqual(findings[0].rule_id, expected_rule)
            self.assertNotIn(val, findings[0].evidence)
            self.assertIn("...", findings[0].evidence)

    def test_placeholders_and_env_refs_are_not_flagged(self) -> None:
        srv = ServerConfig(
            name="clean-srv",
            client="claude-code",
            source_path=".mcp.json",
            transport="remote",
            url="https://mcp.example.com/sse",
            env={
                "API_KEY": "${MY_API_KEY}",
                "TOKEN": "$OTHER_VAR",
                "PASSWORD": "changeme",
                "SECRET": "your-secret-here",
            },
            headers={"Authorization": "Bearer ${REMOTE_TOKEN}"},
        )
        self.assertEqual(scan_server_secrets([srv]), [])
        self.assertTrue(is_placeholder("${ENV_VAR}"))
        self.assertTrue(is_placeholder("<TOKEN>"))

    def test_high_entropy_sensitive_env_key_flagged(self) -> None:
        val = "vQ9mK2pX7nL4zR8tB3wF6yH1"
        srv = ServerConfig(
            name="custom",
            client="cursor",
            source_path=".cursor/mcp.json",
            transport="stdio",
            command="node",
            env={"CUSTOM_SERVICE_SECRET": val},
        )
        findings = scan_server_secrets([srv])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "MCP-SEC-021")
        self.assertNotIn(val, findings[0].evidence)

    def test_scan_raw_file_pem_block(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.mcp.json"
            pem_header = "-----BEGIN " + "PRIVATE KEY-----"
            p.write_text(f'{{"note": "{pem_header} abc"}}', encoding="utf-8")
            findings = scan_raw_files_for_secrets([p])
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "MCP-SEC-018")

    def test_mask_secret_short_and_long(self) -> None:
        self.assertEqual(mask_secret("abcd"), "***")
        self.assertEqual(mask_secret("1234567890abcdef"), "1234...cdef")


if __name__ == "__main__":
    unittest.main()
