"""mcp server over stdio, zero deps.

rea needs node + jadx + a jdk to look at an apk. this is one
python file: point your agent at `sinkpath mcp` and it can ask
for entry -> sink paths with the data followed. tools return
the same evidence the cli prints, blind spots included.
"""

from __future__ import annotations

import json
import sys

from . import __version__
from .analysis import analyze
from .dex import DexError

TOOLS = [
    {
        "name": "analyze_apk",
        "description": (
            "Analyze an APK/dex: entry points (exported/lifecycle) "
            "to dangerous APIs, with taint tracking from intent/"
            "bundle/uri/prefs sources. Returns paths, sources, "
            "severity, and blind spots (reflection, capped "
            "dispatch). No jadx/java needed."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string",
                         "description": "path to .apk, .dex, "
                                        "or directory of dex"},
                "tainted_only": {"type": "boolean",
                                 "default": False},
                "max_depth": {"type": "integer", "default": 12},
            },
            "required": ["path"],
        },
    },
    {
        "name": "tainted_paths",
        "description": (
            "Only the TAINTED paths: data from a source actually "
            "reaches the dangerous call. The short list to read "
            "first when auditing an apk."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
            },
            "required": ["path"],
        },
    },
]


def _call(name, args):
    path = args.get("path", "")
    if not path:
        raise DexError("path required")
    report = analyze(path, max_depth=int(args.get("max_depth", 12)))
    if name == "tainted_paths" or args.get("tainted_only"):
        report.paths = [p for p in report.paths if p.tainted]
        report.unreachable_sinks = []
    return report.to_dict()


def handle(msg):
    method = msg.get("method", "")
    mid = msg.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "sinkpath",
                           "version": __version__}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid,
                "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = msg.get("params", {})
        try:
            data = _call(params.get("name", ""),
                         params.get("arguments", {}) or {})
            text = json.dumps(data, ensure_ascii=False)
            return {"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text", "text": text}],
                "isError": False}}
        except Exception as e:
            return {"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text",
                             "text": f"sinkpath: {e}"}],
                "isError": True}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if mid is None:
        return None      # notification, no reply
    return {"jsonrpc": "2.0", "id": mid, "error": {
        "code": -32601, "message": f"unknown method {method}"}}


def serve(stdin=None, stdout=None):
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        reply = handle(msg)
        if reply is not None:
            stdout.write(json.dumps(reply) + "\n")
            stdout.flush()
    return 0
