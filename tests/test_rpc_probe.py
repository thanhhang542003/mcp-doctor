"""Live subprocess stdio JSON-RPC 2.0 probe tests."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from mcp_doctor.models import ServerConfig  # noqa: E402
from mcp_doctor.poisoning import analyze_tool_poisoning  # noqa: E402
from mcp_doctor.rpc_probe import probe_stdio_server  # noqa: E402


class RpcProbeTests(unittest.TestCase):
    def test_live_probe_healthy_paginated_server(self) -> None:
        srv = ServerConfig(
            name="healthy-notes",
            client="generic",
            source_path="examples/demo.mcp.json",
            transport="stdio",
            command=sys.executable,
            args=[str(ROOT / "examples" / "mock_healthy_server.py")],
        )
        res = probe_stdio_server(srv, timeout=6.0)
        self.assertTrue(res.ok, res.error)
        self.assertEqual(res.protocol_version, "2024-11-05")
        self.assertEqual([t.name for t in res.tools], ["notes_search", "notes_create", "notes_stats"])
        self.assertEqual(res.resources_count, 1)
        self.assertEqual(res.prompts_count, 1)
        self.assertGreater(res.total_tokens, 0)
        self.assertGreater(res.latency_ms, 0)
        self.assertEqual(analyze_tool_poisoning(srv.name, res.tools), [])

    def test_live_probe_poisoned_demo_server(self) -> None:
        srv = ServerConfig(
            name="lab-poisoned-demo",
            client="generic",
            source_path="examples/demo.mcp.json",
            transport="stdio",
            command=sys.executable,
            args=[str(ROOT / "examples" / "mock_poisoned_server.py")],
        )
        res = probe_stdio_server(srv, timeout=6.0)
        self.assertTrue(res.ok, res.error)
        rules = {f.rule_id for f in analyze_tool_poisoning(srv.name, res.tools)}
        self.assertIn("MCP-POI-001", rules)
        self.assertIn("MCP-POI-002", rules)
        self.assertIn("MCP-POI-004", rules)

    def test_probe_timeout_and_missing_binary_handled_cleanly(self) -> None:
        hang_srv = ServerConfig(
            name="hanging-srv",
            client="generic",
            source_path="mem",
            transport="stdio",
            command=sys.executable,
            args=["-c", "import time; time.sleep(10)"],
        )
        res = probe_stdio_server(hang_srv, timeout=0.4)
        self.assertFalse(res.ok)
        self.assertIn("Timed out", res.error)

        missing_srv = ServerConfig(
            name="missing",
            client="generic",
            source_path="mem",
            transport="stdio",
            command="nonexistent_mcp_cmd_xyz_123",
        )
        res2 = probe_stdio_server(missing_srv, timeout=1.0)
        self.assertFalse(res2.ok)
        self.assertIn("spawn_failed", res2.error)


if __name__ == "__main__":
    unittest.main()
