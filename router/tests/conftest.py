"""A fake GhidraMCP plugin (HTTP) for tests: /mcp JSON-RPC and /control endpoints."""

from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from ghidra_mcp_router import instances


PROGRESS = """/fw.bin (ARM:LE:32:Cortex)
  functions: 40, named 10 (25%), FUN_* 30
  signatures set 4 (10%), commented 2 (5%)
  code outside functions: 12 instructions in 2 runs, first at 08000100
  undefined bytes in executable memory: 0
  user labels 3, types in program 1, findings 2 (hook 2)"""


class FakePlugin:
    def __init__(self, gpr: str):
        self.gpr = gpr
        self.calls: list[dict] = []
        self.ready = True
        self.dirty = ["/fw.bin"]
        plugin = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):  # quiet
                pass

            def _send(self, status, body):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _guard(self, jsonrpc):
                want = self.headers.get(instances.PROJECT_HEADER)
                if want and instances.canonical(want) != plugin.gpr:
                    err = ("WRONG_PROJECT", f"has {plugin.gpr}, asked {want}")
                    status = 409
                elif jsonrpc and not plugin.ready:
                    err, status = ("NOT_READY", "starting"), 503
                else:
                    return True
                if jsonrpc:
                    self._send(status, {"jsonrpc": "2.0", "id": None, "error": {
                        "code": -32000, "message": f"{err[0]}: {err[1]}", "data": {"code": err[0]}}})
                else:
                    self._send(status, {"success": False, "error": {"code": err[0], "message": err[1]}})
                return False

            def do_GET(self):
                if not self._guard(False):
                    return
                if self.path.startswith("/control/health"):
                    self._send(200, {"success": True, "data": {"ready": plugin.ready, "programs": [
                        {"path": "/fw.bin", "current": True, "unsaved": bool(plugin.dirty)}]}})
                elif self.path.startswith("/control/programs"):
                    self._send(200, {"success": True, "data": ["/fw.bin", "/lib/libc.so"]})
                else:
                    self._send(404, {"success": False, "error": {"code": "NOT_FOUND", "message": self.path}})

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n).decode()
                if self.path == "/mcp":
                    if not self._guard(True):
                        return
                    msg = json.loads(body)
                    plugin.calls.append(msg)
                    if msg["method"] == "tools/list":
                        result = {"tools": [
                            {"name": "decompile_function", "description": "C code",
                             "inputSchema": {"type": "object", "properties": {"address": {"type": "string"}}}},
                            {"name": "select_ghidra_project", "description": "shadowed",
                             "inputSchema": {"type": "object"}},
                            {"name": "rare_tool", "description": "seldom used",
                             "inputSchema": {"type": "object"}}]}
                    elif msg["method"] == "tools/call":
                        p = msg["params"]
                        text = (f"{p['name']} {json.dumps(p['arguments'])}" if p["name"] != "big"
                                else "".join(f"line {i}\n" for i in range(5000)))
                        if p["name"] == "project_progress":
                            text = PROGRESS
                        result = {"content": [{"type": "text", "text": text}],
                                  "isError": p["name"] == "boom"}
                    else:
                        self._send(200, {"jsonrpc": "2.0", "id": msg.get("id"),
                                         "error": {"code": -32601, "message": "nope"}})
                        return
                    self._send(200, {"jsonrpc": "2.0", "id": msg.get("id"), "result": result})
                    return
                if not self._guard(False):
                    return
                if self.path.startswith("/control/save"):
                    saved, plugin.dirty = plugin.dirty, []
                    self._send(200, {"success": True, "data": {
                        "status": "saved" if saved else "unchanged", "saved": saved,
                        "unchanged": [] if saved else ["/fw.bin"], "failed": []}})
                else:
                    self._send(404, {"success": False, "error": {"code": "NOT_FOUND", "message": self.path}})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()


@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("GHIDRA_MCP_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("CLAUDE_PID", raising=False)
    monkeypatch.delenv("CLAUDE_CODE_SESSION_ID", raising=False)
    return tmp_path


def make_instance(root, name, port, pid=None, protocol="mcp"):
    proj = root / name
    proj.mkdir(exist_ok=True)
    gpr = proj / f"{name}.gpr"
    gpr.touch()
    entry = {"pid": pid or os.getpid(), "port": port, "ghidra_version": "12.2",
             "project": name, "project_dir": str(proj), "gpr": str(gpr)}
    if protocol:
        entry["protocol"] = protocol
    d = instances.instances_dir()
    d.mkdir(parents=True, exist_ok=True)
    (d / f"port-{port}.json").write_text(json.dumps(entry))
    return instances.canonical(gpr)


@pytest.fixture
def plugin(state):
    """A running fake plugin registered as project P."""
    proj = state / "P"
    proj.mkdir()
    (proj / "P.gpr").touch()
    fake = FakePlugin(instances.canonical(proj / "P.gpr"))
    make_instance(state, "P", fake.port)
    yield fake
    fake.close()
