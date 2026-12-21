"""mcp server over stdio, zero deps.

rea needs node + jadx + a jdk to look at an apk. this is one
python file: point your agent at `sinkpath mcp` and it can ask
for entry -> sink paths with the data followed, or just poke
around the dex (classes/methods/strings, pseudocode, xrefs)
without decompiling anything first. tools return the same
evidence the cli prints, blind spots included.
"""

from __future__ import annotations

import json
import os
import sys

from . import __version__
from .analysis import analyze
from .dex import DexError

# every browse tool says this out loud: agents pick tools from
# the description alone, and "needs jadx" is the usual assumption
_NO_DEPS = (" Zero dependencies, pure Python: "
            "no jadx, JDK, or Node needed.")

_PATH = {"type": "string",
         "description": "path to .apk, .dex, "
                        "or directory of dex"}
_PATTERN = {"type": "string",
            "description": "optional substring filter; "
                           "omit to list everything (up to limit)"}
_REGEX = {"type": "boolean", "default": False,
          "description": "treat pattern as a regular expression"}
_LIMIT = {"type": "integer", "default": 100,
          "minimum": 1, "maximum": 1000,
          "description": "max results, clamped to 1..1000"}


def _tool(name, description, props, required=("path",)):
    return {
        "name": name,
        "description": description + _NO_DEPS,
        "inputSchema": {
            "type": "object",
            "properties": props,
            "required": list(required),
        },
    }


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
    _tool(
        "list_classes",
        "List classes in an APK/dex: name, descriptor, superclass, "
        "interfaces, method/field counts, and whether the class is "
        "exported. Optional pattern filters the list. Good first "
        "look at what app code vs library code is in there.",
        {"path": _PATH, "pattern": _PATTERN,
         "limit": _LIMIT, "regex": _REGEX}),
    _tool(
        "list_methods",
        "List methods in an APK/dex: owning class, name, prototype, "
        "full signature, access flags, and instruction count. "
        "Optional pattern filters the list.",
        {"path": _PATH, "pattern": _PATTERN,
         "limit": _LIMIT, "regex": _REGEX}),
    _tool(
        "search_strings",
        "List/search strings in an APK/dex, with occurrence counts. "
        "Optional pattern filters the list; set with_xrefs to also "
        "see where each string is referenced. Handy for urls, keys, "
        "and endpoints before reading any code.",
        {"path": _PATH, "pattern": _PATTERN,
         "limit": _LIMIT, "regex": _REGEX,
         "with_xrefs": {"type": "boolean", "default": False,
                        "description": "include where each "
                                       "string is referenced"}}),
    _tool(
        "search",
        "Search classes, methods, and strings in an APK/dex with "
        "one query, instead of three separate list calls.",
        {"path": _PATH,
         "query": {"type": "string",
                   "description": "text to search for across "
                                  "classes, methods and strings"},
         "limit": _LIMIT},
        required=("path", "query")),
    _tool(
        "class_info",
        "One class in detail: superclass, interfaces, exported "
        "flag, and its fields and methods. Query is a class name "
        "like com.x.Main; not-found or ambiguous queries error "
        "with the candidates.",
        {"path": _PATH,
         "query": {"type": "string",
                   "description": "class name, e.g. com.x.Main"}},
        required=("path", "query")),
    _tool(
        "show_method",
        "Pseudocode for one method, plus its callers, callees, "
        "strings used, and fields accessed. Query is like "
        "com.x.Helper.run; pass proto like (Ljava/lang/String;)V "
        "to pick between overloads. Read this instead of "
        "decompiling the whole apk.",
        {"path": _PATH,
         "query": {"type": "string",
                   "description": "method, e.g. com.x.Helper.run"},
         "proto": {"type": "string",
                   "description": "prototype to disambiguate "
                                  "overloads, e.g. "
                                  "(Ljava/lang/String;)V"}},
        required=("path", "query")),
    _tool(
        "xrefs",
        "Cross-references: callers and callees of a method like "
        "com.x.Helper.run, or, with a query like string:https://"
        "example.com, everywhere that string is referenced.",
        {"path": _PATH,
         "query": {"type": "string",
                   "description": "method, e.g. com.x.Helper.run, "
                                  "or string:the text for a string"}},
        required=("path", "query")),
]

_BROWSE_TOOLS = ("list_classes", "list_methods", "search_strings",
                 "search", "class_info", "show_method", "xrefs")


# agents call list -> show -> xrefs back to back on the same apk,
# and re-parsing a big one every call is the slow part. keep just
# the most recent Browser, keyed by path+mtime+size so a rebuilt
# apk at the same path isn't served stale. (same size and mtime
# would slip through; not worth hashing the file over.)
_cached_browser = (None, None)


def _get_browser(path):
    global _cached_browser
    st = os.stat(path)
    key = (os.path.abspath(path), st.st_mtime, st.st_size)
    if _cached_browser[0] == key:
        return _cached_browser[1]
    # lazy, same as the cli: analyze-only users don't need browse
    from .browse import Browser
    browser = Browser(path)
    _cached_browser = (key, browser)
    return browser


def _limit(args):
    raw = args.get("limit", 100)
    if raw is None:
        return 100
    try:
        n = int(raw)
    except (TypeError, ValueError):
        raise DexError("limit must be an integer") from None
    # an agent asking for 100000 rows means "lots", not literally
    # that; clamp instead of erroring or flooding its context
    return max(1, min(1000, n))


def _pattern(args):
    pattern = args.get("pattern")
    if pattern is not None and not isinstance(pattern, str):
        raise DexError("pattern must be a string")
    return pattern or None


def _query(args):
    query = args.get("query")
    if not isinstance(query, str) or not query:
        raise DexError("query required")
    return query


def _call(name, args):
    if not isinstance(args, dict):
        raise DexError("arguments must be an object")
    path = args.get("path", "")
    if not isinstance(path, str) or not path:
        raise DexError("path required")
    if name in ("analyze_apk", "tainted_paths"):
        report = analyze(path,
                         max_depth=int(args.get("max_depth", 12)))
        if name == "tainted_paths" or args.get("tainted_only"):
            report.paths = [p for p in report.paths if p.tainted]
            report.unreachable_sinks = []
        return report.to_dict()
    if name not in _BROWSE_TOOLS:
        raise DexError(f"unknown tool {name}")
    browser = _get_browser(path)
    if name == "list_classes":
        return browser.classes(pattern=_pattern(args),
                               limit=_limit(args),
                               regex=bool(args.get("regex", False)))
    if name == "list_methods":
        return browser.methods(pattern=_pattern(args),
                               limit=_limit(args),
                               regex=bool(args.get("regex", False)))
    if name == "search_strings":
        return browser.strings(
            pattern=_pattern(args), limit=_limit(args),
            regex=bool(args.get("regex", False)),
            with_xrefs=bool(args.get("with_xrefs", False)))
    if name == "search":
        return browser.search(_query(args), limit=_limit(args))
    if name == "class_info":
        return browser.class_info(_query(args))
    if name == "show_method":
        proto = args.get("proto")
        if proto is not None and not isinstance(proto, str):
            raise DexError("proto must be a string")
        return browser.show(_query(args), proto=proto or None)
    return browser.xrefs(_query(args))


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
