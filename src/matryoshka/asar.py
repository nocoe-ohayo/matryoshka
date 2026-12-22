"""electron .asar triage, zero deps.

an asar is a chromium pickle holding a json file tree, then the
file bytes back to back. opening one is easy; the interesting
questions are whether the header hashes still match the bytes
(integrity), what lives outside the archive (unpacked), and
whether the main process handed the renderer the keys:
nodeIntegration on, contextIsolation off, that whole checklist.

the js side is a lexer-masked regex scan, not an ast. comments
and string contents are blanked first so a commented-out
`nodeIntegration: true` doesn't count, and values built from
variables come back as non-literal instead of a guess. absence
of a setting is not flagged either: defaults flipped across
electron versions (contextIsolation defaults on since 12,
nodeIntegration off since 5), and the archive rarely says which
electron will run it.
"""
import hashlib
import json
import re
import struct
from collections import Counter
from pathlib import Path

MAX_FILE = 512 * 1024 * 1024
MAX_HEADER = 64 * 1024 * 1024
MAX_ENTRIES = 200_000
MAX_DEPTH = 64
MAX_LISTED = 5000
# scanning every renderer bundle in a 200mb app is how a triage
# tool becomes the slow part. main/preload/electron-shaped files
# go first, then the rest until the budget runs out, and the
# report says how much was skipped.
MAX_SCAN_FILE = 8 * 1024 * 1024
MAX_SCAN_TOTAL = 24 * 1024 * 1024
MAX_SCAN_FILES = 500
MAX_FINDINGS = 500

SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3,
            "info": 4}

# distinctive enough that seeing one outside a webPreferences
# block still means something. sandbox/preload are generic words,
# those only count inside the block.
_PREF_RULES = {
    # key: (bad literal, severity, why)
    "nodeIntegration": (True, "high",
                        "renderer gets full node access"),
    "nodeIntegrationInWorker": (True, "medium",
                                "web workers get node access"),
    "nodeIntegrationInSubFrames": (True, "medium",
                                   "subframes get node access"),
    "contextIsolation": (False, "high",
                         "preload and page share one context"),
    "webSecurity": (False, "high",
                    "same-origin policy switched off"),
    "allowRunningInsecureContent": (True, "medium",
                                    "https page may load http"),
    "enableRemoteModule": (True, "medium",
                           "renderer can reach main-process "
                           "objects via remote"),
    "sandbox": (False, "medium", "renderer sandbox off"),
    "experimentalFeatures": (True, "low",
                             "experimental chromium features on"),
}
_DISTINCTIVE = {k for k in _PREF_RULES if k != "sandbox"}

_URL_RE = re.compile(r"https?://[^\s\"'<>\\]{4,300}")
_IPC_RE = re.compile(
    r"\b(ipcMain|ipcRenderer)\.(handleOnce|handle|on|once|"
    r"invoke|sendSync|send)\s*\(\s*(['\"])([^'\"]{1,120})\3")
_BRIDGE_RE = re.compile(
    r"\bcontextBridge\.exposeInMainWorld\s*\(\s*(['\"])"
    r"([^'\"]{1,80})\1")
_OPEN_EXTERNAL_RE = re.compile(r"\bshell\.openExternal\s*\(")
_LOAD_URL_RE = re.compile(r"\.loadURL\s*\(")
_EVAL_RE = re.compile(r"(?<![\w$.])eval\s*\(|\bnew\s+Function\s*\(")
_EXEC_JS_RE = re.compile(r"\.executeJavaScript\s*\(")
_REMOTE_RE = re.compile(
    r"require\s*\(\s*(['\"])@electron/remote\1\s*\)"
    r"|\.remote\b")
_CHILD_EXEC_RE = re.compile(
    r"\b(execSync|execFileSync|execFile|exec|spawnSync|spawn)"
    r"\s*\(")
_HANDLERS = ("will-navigate", "will-attach-webview",
             "setWindowOpenHandler", "setPermissionRequestHandler",
             "certificate-error", "new-window")


def analyze_asar(path):
    p = Path(path)
    size = p.stat().st_size
    if size > MAX_FILE:
        return {"name": p.name, "format": "asar",
                "error": f"file is {size} bytes, over the "
                         f"{MAX_FILE} cap"}
    return parse_asar(p.read_bytes(), p.name)


def _u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def parse_asar(data, name="app.asar"):
    info = {"name": name, "format": "asar", "size": len(data),
            "warnings": [], "findings": [], "files": []}
    if len(data) < 16:
        info["error"] = "too small to be an asar"
        return info
    first = _u32(data, 0)
    if first != 4:
        info["error"] = (f"first pickle word is {first}, not 4; "
                         "not an asar (or a very old one)")
        return info
    header_size = _u32(data, 4)
    payload = _u32(data, 8)
    string_len = _u32(data, 12)
    if header_size > MAX_HEADER or string_len > MAX_HEADER:
        info["error"] = "header claims to be over the 64mb cap"
        return info
    if 8 + header_size > len(data) or 16 + string_len > len(data):
        info["error"] = "header overruns the file"
        return info
    aligned = (string_len + 3) & ~3
    if payload != 4 + aligned:
        info["warnings"].append(
            f"header pickle payload {payload} != 4+aligned "
            f"string {4 + aligned}, reading on anyway")
    if header_size != 4 + payload:
        info["warnings"].append(
            f"header size {header_size} != 4+payload "
            f"{4 + payload}; file data offset follows the "
            "outer size like electron does")
    try:
        header = json.loads(
            data[16:16 + string_len].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        info["error"] = f"header json does not parse: {e}"
        return info
    if not isinstance(header, dict) \
            or not isinstance(header.get("files"), dict):
        info["error"] = "header json has no files tree"
        return info
    data_off = 8 + header_size
    info["header_size"] = header_size
    info["data_offset"] = data_off

    entries = _walk(header["files"], info)
    _check_entries(data, data_off, entries, info)
    _package(data, data_off, entries, info)
    _electron_scan(data, data_off, entries, info)

    counts = Counter()
    exts = Counter()
    for e in entries:
        counts[e["kind"]] += 1
        if e["kind"] == "file":
            if e.get("unpacked"):
                counts["unpacked"] += 1
            if e.get("executable"):
                counts["executable"] += 1
            if e["path"].endswith(".node"):
                counts["native_modules"] += 1
            ext = e["path"].rsplit(".", 1)[-1].lower() \
                if "." in e["path"].rsplit("/", 1)[-1] else ""
            if ext and len(ext) <= 10:
                exts[ext] += 1
    info["counts"] = {
        "files": counts["file"], "dirs": counts["dir"],
        "symlinks": counts["link"],
        "unpacked": counts["unpacked"],
        "executable": counts["executable"],
        "native_modules": counts["native_modules"],
        "packed_bytes": sum(e["size"] for e in entries
                            if e["kind"] == "file"
                            and not e.get("unpacked")),
    }
    info["extensions"] = dict(exts.most_common(15))
    files = [e for e in entries if e["kind"] != "dir"]
    info["files"] = files[:MAX_LISTED]
    if len(files) > MAX_LISTED:
        info["files_truncated"] = True
        info["files_total"] = len(files)
    info["largest"] = [
        {"path": e["path"], "size": e["size"]}
        for e in sorted((e for e in entries
                         if e["kind"] == "file"),
                        key=lambda e: -e["size"])[:10]]
    info["findings"].sort(
        key=lambda f: (SEV_RANK.get(f["severity"], 9),
                       f.get("file") or "", f.get("line") or 0))
    if len(info["findings"]) > MAX_FINDINGS:
        info["findings"] = info["findings"][:MAX_FINDINGS]
        info["findings_truncated"] = True
    return info


def _finding(info, severity, kind, detail, file=None, line=None):
    f = {"severity": severity, "kind": kind, "detail": detail}
    if file:
        f["file"] = file
    if line:
        f["line"] = line
    info["findings"].append(f)


def _walk(tree, info):
    """flatten the header tree. iterative, the tree is hostile
    until bounded: depth and entry count both capped."""
    entries = []
    stack = [("", tree, 0)]
    while stack:
        prefix, node, depth = stack.pop()
        if depth > MAX_DEPTH:
            info["warnings"].append(
                f"tree deeper than {MAX_DEPTH} at {prefix}, "
                "stopped there")
            continue
        for child_name, child in node.items():
            if len(entries) >= MAX_ENTRIES:
                info["warnings"].append(
                    f"over {MAX_ENTRIES} entries, listing "
                    "stopped (counts are a floor)")
                return entries
            path = f"{prefix}/{child_name}" if prefix \
                else str(child_name)
            if not isinstance(child, dict):
                info["warnings"].append(
                    f"{path}: header node is not an object")
                continue
            bad = _bad_name(child_name)
            if bad:
                _finding(info, "medium", "path-traversal",
                         f"entry name {child_name!r} {bad}; "
                         "extraction tools that join paths "
                         "naively would write outside the app",
                         file=path)
            if isinstance(child.get("files"), dict):
                entries.append({"path": path, "kind": "dir"})
                stack.append((path, child["files"], depth + 1))
            elif isinstance(child.get("link"), str):
                target = child["link"]
                entries.append({"path": path, "kind": "link",
                                "link": target})
                if target.startswith(("/", "\\")) \
                        or ".." in target.replace("\\", "/") \
                        .split("/"):
                    _finding(info, "medium", "symlink-escape",
                             f"symlink points outside the "
                             f"archive: {target}",
                             file=path)
            else:
                entries.append(_file_entry(path, child, info))
    entries.sort(key=lambda e: e["path"])
    return entries


def _bad_name(name):
    if not isinstance(name, str) or not name:
        return "is empty"
    if "\x00" in name:
        return "contains a NUL"
    if name in (".", ".."):
        return "is a dot component"
    if "/" in name or "\\" in name:
        return "contains a path separator"
    return None


def _file_entry(path, node, info):
    size = node.get("size")
    if isinstance(size, bool) or not isinstance(size, int) \
            or size < 0:
        info["warnings"].append(f"{path}: bad size {size!r}")
        size = 0
    offset = node.get("offset")
    # electron writes offset as a string (uint64), some tools
    # write a number. both fine, anything else is not.
    if isinstance(offset, str) and offset.isdigit():
        offset = int(offset)
    elif isinstance(offset, int) and not isinstance(offset, bool) \
            and offset >= 0:
        pass
    elif node.get("unpacked"):
        offset = None
    else:
        info["warnings"].append(f"{path}: bad offset {offset!r}")
        offset = None
    entry = {"path": path, "kind": "file", "size": size,
             "offset": offset}
    if node.get("unpacked"):
        entry["unpacked"] = True
    if node.get("executable"):
        entry["executable"] = True
    if isinstance(node.get("integrity"), dict):
        entry["_integrity"] = node["integrity"]
    return entry


def _check_entries(data, data_off, entries, info):
    """bounds, overlaps, and the integrity hashes. a hash that
    matches only proves header and bytes agree with each other,
    not that either came from the vendor; that part is the
    electron fuse / code signing, which is not in this file."""
    checked = ok = no_hash = 0
    mismatch = []
    intervals = []
    for e in entries:
        if e["kind"] != "file":
            continue
        integ = e.pop("_integrity", None)
        if e.get("unpacked"):
            e["integrity"] = "unpacked"
            continue
        if e["offset"] is None:
            e["integrity"] = "unknown"
            continue
        start = data_off + e["offset"]
        end = start + e["size"]
        if end > len(data):
            e["integrity"] = "truncated"
            _finding(info, "high", "truncated-entry",
                     f"claims {e['size']} bytes at offset "
                     f"{e['offset']}, file ends "
                     f"{end - len(data)} bytes early",
                     file=e["path"])
            continue
        if e["size"]:
            intervals.append((start, end, e["path"]))
        if not integ:
            e["integrity"] = "none"
            no_hash += 1
            continue
        verdict = _verify(data[start:end], integ)
        e["integrity"] = verdict
        if verdict == "ok":
            checked += 1
            ok += 1
        elif verdict == "mismatch":
            checked += 1
            mismatch.append(e["path"])
        else:
            info["warnings"].append(
                f"{e['path']}: integrity block not verifiable "
                f"({verdict})")
    intervals.sort()
    overlaps = 0
    for (s1, e1, p1), (s2, e2, p2) in zip(intervals,
                                          intervals[1:]):
        if s2 < e1:
            overlaps += 1
            if overlaps <= 10:
                _finding(info, "medium", "overlapping-entries",
                         f"{p1} and {p2} claim the same bytes; "
                         "one of them is not what its name says",
                         file=p2)
    info["integrity"] = {
        "checked": checked, "ok": ok,
        "mismatch": mismatch[:50],
        "mismatch_total": len(mismatch),
        "no_integrity": no_hash,
    }
    if mismatch:
        _finding(info, "high", "integrity-mismatch",
                 f"{len(mismatch)} file(s) do not match their "
                 "header sha256: " + ", ".join(mismatch[:5])
                 + ("..." if len(mismatch) > 5 else "")
                 + ". patched after packaging, or corrupt")
    packed = [e for e in entries if e["kind"] == "file"
              and not e.get("unpacked")]
    if packed and no_hash == len(packed):
        _finding(info, "info", "no-integrity",
                 "no integrity hashes in the header (old "
                 "@electron/asar or stripped); editing file "
                 "bytes would not be caught by the header")
    unpacked = [e["path"] for e in entries if e.get("unpacked")]
    if unpacked:
        _finding(info, "info", "unpacked-files",
                 f"{len(unpacked)} file(s) live outside the "
                 "archive in the .unpacked dir, outside "
                 "integrity: " + ", ".join(unpacked[:5])
                 + ("..." if len(unpacked) > 5 else ""))
    native = [e["path"] for e in entries
              if e["path"].endswith(".node")]
    if native:
        _finding(info, "info", "native-modules",
                 f"{len(native)} native .node module(s): "
                 + ", ".join(native[:5])
                 + ("..." if len(native) > 5 else ""))


def _verify(blob, integ):
    if integ.get("algorithm") != "SHA256":
        return f"algorithm {integ.get('algorithm')!r}"
    want = integ.get("hash")
    if not isinstance(want, str):
        return "no hash"
    if hashlib.sha256(blob).hexdigest() != want.lower():
        return "mismatch"
    blocks = integ.get("blocks")
    block_size = integ.get("blockSize")
    if isinstance(blocks, list) and isinstance(block_size, int) \
            and not isinstance(block_size, bool) \
            and block_size > 0:
        expect = (len(blob) + block_size - 1) // block_size \
            if blob else 0
        if len(blocks) != expect:
            return "mismatch"
        for i, block_hash in enumerate(blocks):
            chunk = blob[i * block_size:(i + 1) * block_size]
            if not isinstance(block_hash, str) or \
                    hashlib.sha256(chunk).hexdigest() \
                    != block_hash.lower():
                return "mismatch"
    return "ok"


def _read_entry(data, data_off, entry, cap):
    if entry.get("unpacked") or entry.get("offset") is None:
        return None
    start = data_off + entry["offset"]
    if start + entry["size"] > len(data) \
            or entry["size"] > cap:
        return None
    return data[start:start + entry["size"]]


def _package(data, data_off, entries, info):
    by_path = {e["path"]: e for e in entries}
    pkg_entry = by_path.get("package.json")
    if pkg_entry is None:
        info["package"] = None
        info["warnings"].append(
            "no package.json at the root; maybe not an "
            "electron app archive")
        return
    blob = _read_entry(data, data_off, pkg_entry, 4 << 20)
    if blob is None:
        info["package"] = None
        info["warnings"].append("package.json unreadable "
                                 "(unpacked, truncated, or huge)")
        return
    try:
        pkg = json.loads(blob.decode("utf-8", "replace"))
    except json.JSONDecodeError as e:
        info["package"] = None
        info["warnings"].append(f"package.json does not parse: {e}")
        return
    if not isinstance(pkg, dict):
        info["package"] = None
        return
    main = pkg.get("main") if isinstance(pkg.get("main"), str) \
        else None
    main_norm = main[2:] if main and main.startswith("./") else main
    deps = pkg.get("dependencies")
    out = {
        "name": pkg.get("name"), "version": pkg.get("version"),
        "main": main,
        "main_exists": bool(main_norm and main_norm in by_path),
        "dependencies": sorted(deps)[:100]
        if isinstance(deps, dict) else [],
        "dependency_count": len(deps) if isinstance(deps, dict)
        else 0,
    }
    if main and not out["main_exists"]:
        _finding(info, "medium", "missing-main",
                 f"package.json main is {main} but that file "
                 "is not in the archive")
    # electron itself sometimes ships inside node_modules in
    # dev builds; its version settles the defaults question
    el = by_path.get("node_modules/electron/package.json")
    if el is not None:
        blob = _read_entry(data, data_off, el, 1 << 20)
        if blob:
            try:
                out["electron_version"] = json.loads(
                    blob.decode("utf-8", "replace")).get("version")
            except (json.JSONDecodeError, AttributeError):
                pass
    info["package"] = out


# --- js masking -------------------------------------------------
# blank comments and string contents, keep length and newlines
# so offsets and line numbers still line up with the original.
# short identifier-ish strings stay readable: they are usually
# object keys or ipc channel names, which is what we search for.
_KEEP_STR = re.compile(r"^@?[A-Za-z0-9_$][\w$.:/-]{0,79}$")


def _mask_js(text):
    out = list(text)
    i, n = 0, len(text)
    prev = ""          # last significant char, for regex vs divide
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = text.find("\n", i)
            j = n if j < 0 else j
            _blank(out, i, j)
            i = j
        elif c == "/" and nxt == "*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            _blank(out, i, j)
            i = j
        elif c in "'\"`":
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == c:
                    break
                if c != "`" and text[j] == "\n":
                    break       # unterminated, stop at the line
                j += 1
            inner = text[i + 1:j]
            if c == "`" or not _KEEP_STR.match(inner):
                _blank(out, i + 1, min(j, n))
            prev = c
            i = min(j + 1, n)
        elif c == "/" and prev in "(,=:[!&|?{};+-*%<>^~":
            # regex literal: blank it, a /"/ inside one would
            # otherwise desync every string after it
            j = i + 1
            in_class = False
            while j < n and text[j] != "\n":
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == "[":
                    in_class = True
                elif text[j] == "]":
                    in_class = False
                elif text[j] == "/" and not in_class:
                    break
                j += 1
            _blank(out, i + 1, min(j, n))
            prev = "/"
            i = min(j + 1, n)
        else:
            if not c.isspace():
                prev = c
            i += 1
    return "".join(out)


def _blank(out, start, end):
    for k in range(start, end):
        if out[k] != "\n":
            out[k] = " "


def _line(text, pos):
    return text.count("\n", 0, pos) + 1


def _balanced(masked, open_pos):
    """index just past the } matching masked[open_pos], or None"""
    depth = 0
    for i in range(open_pos, len(masked)):
        if masked[i] == "{":
            depth += 1
        elif masked[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
    return None


def _split_top(body):
    """split an object body on top-level commas, yield
    (offset_in_body, chunk)"""
    depth = 0
    start = 0
    for i, c in enumerate(body):
        if c in "{[(":
            depth += 1
        elif c in "}])":
            depth -= 1
        elif c == "," and depth == 0:
            yield start, body[start:i]
            start = i + 1
    yield start, body[start:]


def _literal(raw_masked, raw_original):
    """true/false/number/string literal, else ('expr', text)"""
    v = raw_masked.strip()
    if v == "true":
        return True
    if v == "false":
        return False
    if re.fullmatch(r"-?\d+(\.\d+)?", v):
        return float(v) if "." in v else int(v)
    if len(v) >= 2 and v[0] in "'\"`" and v[-1] == v[0]:
        # contents were masked unless identifier-ish; the
        # original at the same offsets has the real string
        lead = len(raw_masked) - len(raw_masked.lstrip())
        orig = raw_original[lead:lead + len(v)]
        return orig[1:-1]
    # expression: show the original, masked strings would make
    # __dirname + '/preload.js' unreadable
    return ("expr", raw_original.strip()[:80])


def _pref_blocks(masked, original):
    """every webPreferences: {...} as (pos, {key: value},
    {key: line})"""
    blocks = []
    for m in re.finditer(r"\bwebPreferences\s*:\s*\{", masked):
        open_pos = m.end() - 1
        end = _balanced(masked, open_pos)
        if end is None:
            continue
        body_m = masked[open_pos + 1:end - 1]
        body_o = original[open_pos + 1:end - 1]
        settings, lines = {}, {}
        for off, chunk in _split_top(body_m):
            km = re.match(
                r"\s*(['\"]?)([A-Za-z_$][\w$]*)\1\s*:(.*)$",
                chunk, re.S)
            if not km:
                continue
            key = km.group(2)
            raw = km.group(3)
            raw_off = off + km.start(3)
            settings[key] = _literal(
                raw, body_o[raw_off:raw_off + len(raw)])
            lines[key] = _line(masked, open_pos + 1 + off
                               + km.start(2))
        blocks.append((m.start(), settings, lines))
    return blocks


def _electron_scan(data, data_off, entries, info):
    by_path = {e["path"]: e for e in entries}
    pkg = info.get("package") or {}
    main = pkg.get("main") or ""
    main_norm = main[2:] if main.startswith("./") else main
    cands = []
    for e in entries:
        if e["kind"] != "file" or e.get("unpacked"):
            continue
        low = e["path"].lower()
        if not low.endswith((".js", ".mjs", ".cjs", ".html",
                             ".htm")):
            continue
        if e["size"] > MAX_SCAN_FILE:
            cands.append((9, e))
            continue
        blob = _read_entry(data, data_off, e, MAX_SCAN_FILE)
        if blob is None:
            continue
        if e["path"] == main_norm:
            tier = 0
        elif b"webPreferences" in blob or b"BrowserWindow" in blob \
                or b"ipcMain" in blob \
                or b"contextBridge" in blob:
            tier = 1
        elif "preload" in low:
            tier = 2
        else:
            tier = 3
        cands.append((tier, e, blob))
    cands.sort(key=lambda t: (t[0], t[1]["size"]))
    scanned, scanned_bytes, skipped = 0, 0, 0
    electron = {"web_preferences": [], "ipc": {},
                "context_bridge": [], "handlers": {},
                "load_urls": []}
    urls, secrets = [], []
    seen_url, seen_secret = set(), set()
    handlers = Counter()
    windows = 0
    for item in cands:
        if len(item) == 2 or scanned >= MAX_SCAN_FILES \
                or scanned_bytes + item[1]["size"] > MAX_SCAN_TOTAL:
            skipped += 1
            continue
        _tier, entry, blob = item
        scanned += 1
        scanned_bytes += entry["size"]
        text = blob.decode("utf-8", "replace")
        for u in _URL_RE.findall(text):
            u = u.rstrip(".,;:")
            if u not in seen_url and len(urls) < 200:
                seen_url.add(u)
                urls.append(u)
        if entry["path"].lower().endswith((".html", ".htm")):
            _scan_html(text, entry["path"], info)
        else:
            windows += _scan_js(text, entry["path"], info,
                                electron, handlers, secrets,
                                seen_secret)
    electron["handlers"] = dict(handlers)
    electron["browser_windows"] = windows
    electron["scanned_files"] = scanned
    electron["scanned_bytes"] = scanned_bytes
    electron["skipped_files"] = skipped
    info["electron"] = electron
    info["urls"] = urls
    info["secrets"] = secrets[:100]
    if windows and not handlers.get("will-navigate") \
            and not handlers.get("setWindowOpenHandler"):
        _finding(info, "low", "no-navigation-handler",
                 f"{windows} BrowserWindow creation(s) seen but "
                 "no will-navigate / setWindowOpenHandler "
                 "anywhere scanned; a renderer navigating away "
                 "or opening windows would not be stopped "
                 "(regex scan, a handler built dynamically "
                 "would be missed)")
    http = [u for u in urls if u.startswith("http://")]
    if http:
        _finding(info, "low", "cleartext-url",
                 f"{len(http)} http:// url(s) in scanned code, "
                 f"e.g. {http[0]}")
    if secrets:
        _finding(info, "medium", "secrets-in-bundle",
                 f"{len(secrets)} key-shaped secret(s) in "
                 "scanned js (redacted in the secrets list); "
                 "anything in an asar is public to whoever "
                 "downloads the app")


def _scan_js(text, path, info, electron, handlers, secrets,
             seen_secret):
    masked = _mask_js(text)
    # secrets via the js analyzer, values already redacted there
    try:
        from .formats import analyze_js
        for s in analyze_js(text)["secrets"]:
            # one secret often matches two patterns (stripe key
            # under an api_key name); same preview+line is one
            key = (s["preview"], path, s["line"])
            if key not in seen_secret:
                seen_secret.add(key)
                secrets.append(dict(s, file=path))
    except Exception:
        pass
    in_block = set()       # (key, line) already judged in a block
    for pos, settings, lines in _pref_blocks(masked, text):
        shown = {k: (v[1] if isinstance(v, tuple) else v)
                 for k, v in settings.items()}
        electron["web_preferences"].append({
            "file": path, "line": _line(masked, pos),
            "settings": shown})
        for key, value in settings.items():
            in_block.add((key, lines.get(key)))
            _judge_pref(info, key, value, path, lines.get(key),
                        in_block=True)
    # distinctive keys outside any block: prefs assembled in a
    # variable, spread into the window options, that shape
    for key in _DISTINCTIVE:
        for m in re.finditer(r"\b" + key + r"\s*:\s*"
                             r"(true|false)\b", masked):
            line = _line(masked, m.start())
            if (key, line) in in_block:
                continue
            _judge_pref(info, key, m.group(1) == "true", path,
                        line, in_block=False)
    for m in _IPC_RE.finditer(masked):
        side, verb, channel = m.group(1), m.group(2), m.group(4)
        bucket = electron["ipc"].setdefault(
            f"{side}.{verb}", [])
        if channel not in bucket and len(bucket) < 200:
            bucket.append(channel)
    for m in _BRIDGE_RE.finditer(masked):
        electron["context_bridge"].append(
            {"file": path, "line": _line(masked, m.start()),
             "key": m.group(2)})
    for h in _HANDLERS:
        n = masked.count(h)
        if n:
            handlers[h] += n
    if "certificate-error" in masked:
        # handler that always says yes: callback(true) anywhere
        # in the same file is the usual shape of it
        if re.search(r"\bcallback\s*\(\s*true\s*\)", masked):
            _finding(info, "high", "cert-validation-off",
                     "certificate-error handler with "
                     "callback(true) in the same file: any "
                     "cert is accepted, tls is decoration",
                     file=path,
                     line=_line(masked,
                                masked.index("certificate-error")))
    for m in _REMOTE_RE.finditer(masked):
        _finding(info, "medium", "remote-module",
                 "@electron/remote or .remote use: renderer "
                 "reaches main-process objects",
                 file=path, line=_line(masked, m.start()))
        break
    for m in _OPEN_EXTERNAL_RE.finditer(masked):
        arg = text[m.end():m.end() + 80].lstrip()
        literal = arg[:1] in "'\"`"
        _finding(info, "info" if literal else "medium",
                 "open-external",
                 "shell.openExternal with "
                 + ("a literal url" if literal else
                    "a non-literal argument; if any of it is "
                    "attacker-controlled it can open arbitrary "
                    "protocol handlers"),
                 file=path, line=_line(masked, m.start()))
    for m in _LOAD_URL_RE.finditer(masked):
        arg = text[m.end():m.end() + 120].lstrip()
        shown = arg[:80].split("\n")[0]
        electron["load_urls"].append(
            {"file": path, "line": _line(masked, m.start()),
             "arg": shown})
        if arg.startswith(("'http://", '"http://', "`http://")):
            _finding(info, "medium", "cleartext-loadurl",
                     "loadURL over plain http",
                     file=path, line=_line(masked, m.start()))
    for regex, kind, detail in (
            (_EVAL_RE, "eval", "eval / new Function"),
            (_EXEC_JS_RE, "execute-javascript",
             "webContents.executeJavaScript")):
        for m in regex.finditer(masked):
            _finding(info, "low", kind, detail, file=path,
                     line=_line(masked, m.start()))
            break       # one per file is the signal
    # child_process with a built-up string is the injection
    # shape; a literal command in main is just the app working
    if "child_process" in masked:
        for m in _CHILD_EXEC_RE.finditer(masked):
            arg = masked[m.end():m.end() + 120]
            if "+" in arg.split(")")[0] or "`" in arg[:2]:
                _finding(info, "low", "exec-built-string",
                         f"{m.group(1)} with a concatenated / "
                         "template argument; check nothing "
                         "untrusted lands in it",
                         file=path, line=_line(masked, m.start()))
                break
    return len(re.findall(r"\bnew\s+BrowserWindow\s*\(", masked))


def _judge_pref(info, key, value, path, line, in_block):
    rule = _PREF_RULES.get(key)
    if rule is None:
        return
    bad, severity, why = rule
    where = "" if in_block else \
        " (outside a webPreferences block I could see)"
    if isinstance(value, tuple):
        _finding(info, "info", "pref-non-literal",
                 f"{key} is set from `{value[1]}`{where}; "
                 "value not resolved, check it by hand",
                 file=path, line=line)
    elif value is bad:
        _finding(info, severity, "insecure-pref",
                 f"{key}: {str(value).lower()}{where} -- {why}",
                 file=path, line=line)


def _scan_html(text, path, info):
    low = text.lower()
    for m in re.finditer(r"<webview\b[^>]*>", low):
        tag = m.group()
        line = _line(text, m.start())
        if "nodeintegration" in tag:
            _finding(info, "high", "webview-nodeintegration",
                     "<webview nodeintegration>: guest page "
                     "gets node", file=path, line=line)
        if "allowpopups" in tag:
            _finding(info, "low", "webview-allowpopups",
                     "<webview allowpopups>", file=path,
                     line=line)
    csp = re.search(
        r"<meta[^>]+http-equiv\s*=\s*['\"]"
        r"content-security-policy['\"][^>]*>", low)
    if not csp:
        if "<script" in low or "<html" in low:
            _finding(info, "low", "no-csp",
                     "no Content-Security-Policy meta tag "
                     "(a header-set csp would not show here)",
                     file=path)
        return
    tag = text[csp.start():csp.end()]
    if "unsafe-eval" in tag:
        _finding(info, "medium", "csp-unsafe-eval",
                 "csp allows unsafe-eval", file=path,
                 line=_line(text, csp.start()))
    if "unsafe-inline" in tag:
        _finding(info, "low", "csp-unsafe-inline",
                 "csp allows unsafe-inline", file=path,
                 line=_line(text, csp.start()))
