#!/usr/bin/env python3
"""Reference healthy MCP stdio server (JSON-RPC 2.0 with paginated tools/list, resources, and prompts)."""

from __future__ import annotations

import json
import sys

PAGE_1_TOOLS = [
    {
        "name": "notes_search",
        "description": "Search workspace markdown notes by exact keyword or tag.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search term"},
                "limit": {"type": "integer", "description": "Max results (1-20)"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "notes_create",
        "description": "Create a new timestamped markdown note in the workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string", "description": "Note heading"},
                "body": {"type": "string", "description": "Markdown body"},
            },
            "required": ["title", "body"],
        },
    },
]

PAGE_2_TOOLS = [
    {
        "name": "notes_stats",
        "description": "Return summary statistics (count and total size) of workspace notes.",
        "inputSchema": {"type": "object", "properties": {}},
    }
]


def _reply(req_id, result=None, error=None) -> None:
    msg = {"jsonrpc": "2.0", "id": req_id}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def main() -> int:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        method = req.get("method")
        req_id = req.get("id")
        params = req.get("params") or {}

        if req_id is None:
            continue
        if method == "initialize":
            _reply(
                req_id,
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
                    "serverInfo": {"name": "mock-healthy-notes", "version": "1.0.0"},
                },
            )
        elif method == "tools/list":
            if params.get("cursor") == "page2":
                _reply(req_id, {"tools": PAGE_2_TOOLS})
            else:
                _reply(req_id, {"tools": PAGE_1_TOOLS, "nextCursor": "page2"})
        elif method == "resources/list":
            _reply(req_id, {"resources": [{"uri": "notes://index", "name": "Notes Index"}]})
        elif method == "prompts/list":
            _reply(req_id, {"prompts": [{"name": "summarize_notes", "description": "Summarize notes"}]})
        else:
            _reply(req_id, error={"code": -32601, "message": f"Method not found: {method}"})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
