"""Cross-platform MCP stdio JSON-RPC 2.0 probe client."""

from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
import time
from typing import Any

from .budget import estimate_tool_tokens
from .models import ProbeResult, ServerConfig, ToolInfo

SUPPORTED_PROTOCOL_VERSION = "2024-11-05"


def _stdout_reader(pipe: Any, out_q: queue.Queue[str | None]) -> None:
    try:
        for raw_line in iter(pipe.readline, ""):
            if raw_line:
                out_q.put(raw_line)
    except Exception:
        pass
    finally:
        out_q.put(None)


def _send_rpc(proc: subprocess.Popen[str], payload: dict[str, Any]) -> None:
    assert proc.stdin is not None
    proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
    proc.stdin.flush()


def _wait_rpc_response(
    out_q: queue.Queue[str | None],
    expected_id: int,
    deadline: float,
) -> dict[str, Any]:
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"Timed out waiting for JSON-RPC response id={expected_id}")
        try:
            line = out_q.get(timeout=min(remaining, 0.25))
        except queue.Empty:
            continue
        if line is None:
            raise EOFError("MCP server closed stdout unexpectedly before replying")
        text = line.strip()
        if not text:
            continue
        try:
            msg = json.loads(text)
        except json.JSONDecodeError:
            # Ignore stray non-JSON stdout banners safely
            continue
        if isinstance(msg, dict) and msg.get("id") == expected_id:
            return msg


def probe_stdio_server(server: ServerConfig, timeout: float = 8.0) -> ProbeResult:
    """Spawn a local stdio MCP server, run initialize -> tools/list (paginated), and tear down cleanly."""
    if server.transport != "stdio":
        return ProbeResult(server_name=server.name, ok=False, error="remote_transport_static_only")
    if server.disabled:
        return ProbeResult(server_name=server.name, ok=False, error="server_disabled")
    if not server.command:
        return ProbeResult(server_name=server.name, ok=False, error="missing_command")

    env = os.environ.copy()
    env.update(server.env)
    cmd = server.full_command_tokens()
    t0 = time.monotonic()
    deadline = t0 + timeout
    proc: subprocess.Popen[str] | None = None

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
    except OSError as exc:
        return ProbeResult(server_name=server.name, ok=False, error=f"spawn_failed: {exc}")

    out_q: queue.Queue[str | None] = queue.Queue()
    reader = threading.Thread(target=_stdout_reader, args=(proc.stdout, out_q), daemon=True)
    reader.start()

    try:
        req_id = 1
        _send_rpc(
            proc,
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "initialize",
                "params": {
                    "protocolVersion": SUPPORTED_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-doctor", "version": "1.0.0"},
                },
            },
        )
        init_resp = _wait_rpc_response(out_q, req_id, deadline)
        if "error" in init_resp:
            return ProbeResult(
                server_name=server.name,
                ok=False,
                latency_ms=(time.monotonic() - t0) * 1000,
                error=f"initialize_error: {init_resp['error']}",
            )
        init_res = init_resp.get("result") or {}
        proto_ver = str(init_res.get("protocolVersion") or "")
        srv_info = dict(init_res.get("serverInfo") or {})

        _send_rpc(proc, {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})

        # Paginate tools/list cleanly up to 10 pages
        tools: list[ToolInfo] = []
        cursor: str | None = None
        for _ in range(10):
            req_id += 1
            params: dict[str, Any] = {"cursor": cursor} if cursor else {}
            _send_rpc(proc, {"jsonrpc": "2.0", "id": req_id, "method": "tools/list", "params": params})
            tools_resp = _wait_rpc_response(out_q, req_id, deadline)
            if "error" in tools_resp:
                return ProbeResult(
                    server_name=server.name,
                    ok=False,
                    latency_ms=(time.monotonic() - t0) * 1000,
                    protocol_version=proto_ver,
                    server_info=srv_info,
                    error=f"tools_list_error: {tools_resp['error']}",
                )
            tres = tools_resp.get("result") or {}
            for raw_t in tres.get("tools") or []:
                if not isinstance(raw_t, dict):
                    continue
                tname = str(raw_t.get("name") or "")
                tdesc = str(raw_t.get("description") or "")
                tschema = raw_t.get("inputSchema") if isinstance(raw_t.get("inputSchema"), dict) else {}
                toks = estimate_tool_tokens(tname, tdesc, tschema)
                tools.append(ToolInfo(name=tname, description=tdesc, input_schema=tschema, estimated_tokens=toks))
            cursor = tres.get("nextCursor")
            if not cursor:
                break

        res_count = 0
        prompts_count = 0
        caps = init_res.get("capabilities") or {}
        if caps.get("resources") is not None:
            try:
                req_id += 1
                _send_rpc(proc, {"jsonrpc": "2.0", "id": req_id, "method": "resources/list", "params": {}})
                rr = _wait_rpc_response(out_q, req_id, min(deadline, time.monotonic() + 2.0))
                if "result" in rr:
                    res_count = len((rr["result"] or {}).get("resources") or [])
            except Exception:
                pass
        if caps.get("prompts") is not None:
            try:
                req_id += 1
                _send_rpc(proc, {"jsonrpc": "2.0", "id": req_id, "method": "prompts/list", "params": {}})
                pr = _wait_rpc_response(out_q, req_id, min(deadline, time.monotonic() + 2.0))
                if "result" in pr:
                    prompts_count = len((pr["result"] or {}).get("prompts") or [])
            except Exception:
                pass

        latency_ms = (time.monotonic() - t0) * 1000
        total_tokens = sum(t.estimated_tokens for t in tools)
        return ProbeResult(
            server_name=server.name,
            ok=True,
            latency_ms=latency_ms,
            protocol_version=proto_ver,
            server_info=srv_info,
            tools=tools,
            resources_count=res_count,
            prompts_count=prompts_count,
            total_tokens=total_tokens,
        )
    except Exception as exc:
        stderr_hint = ""
        if proc and proc.stderr:
            try:
                if proc.poll() is not None:
                    stderr_hint = (proc.stderr.read() or "").strip()[:180]
            except Exception:
                pass
        err_msg = f"{exc}" + (f" ({stderr_hint})" if stderr_hint else "")
        return ProbeResult(
            server_name=server.name,
            ok=False,
            latency_ms=(time.monotonic() - t0) * 1000,
            error=err_msg,
        )
    finally:
        if proc is not None:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream:
                    try:
                        stream.close()
                    except Exception:
                        pass
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=1.5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=1.5)
