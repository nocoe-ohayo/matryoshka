"""WebAssembly module triage, zero deps.

Not a decompiler. this answers the first questions: what does it
import from the host, what does it export, is it stripped, who
built it, what urls/strings sit in data segments. every count and
length from the file is treated as hostile until bounded.
"""
import math
import re
from collections import Counter
from pathlib import Path

MAX_FILE = 256 * 1024 * 1024
MAX_COUNT = 1_000_000
MAX_STRINGS = 2000

SECTION_NAMES = {
    0: "custom", 1: "type", 2: "import", 3: "function",
    4: "table", 5: "memory", 6: "global", 7: "export",
    8: "start", 9: "element", 10: "code", 11: "data",
    12: "datacount", 13: "tag",
}
VALTYPES = {
    0x7F: "i32", 0x7E: "i64", 0x7D: "f32", 0x7C: "f64",
    0x7B: "v128", 0x70: "funcref", 0x6F: "externref",
}
KINDS = {0: "function", 1: "table", 2: "memory", 3: "global",
         4: "tag"}
URL_RE = re.compile(r"https?://[^\s\"'<>\\]{4,200}")
SECRET_RE = re.compile(
    r"(api[_-]?key|secret|password|passwd|access[_-]?token|"
    r"private[_-]?key)\s*[:=]", re.I)
PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{4,}")


class WasmError(ValueError):
    pass


class _Reader:
    def __init__(self, data, start=0, end=None):
        self.d = data
        self.pos = start
        self.end = len(data) if end is None else end

    def left(self):
        return self.end - self.pos

    def byte(self):
        if self.pos >= self.end:
            raise WasmError("unexpected end of section")
        b = self.d[self.pos]
        self.pos += 1
        return b

    def bytes(self, n):
        if n < 0 or self.pos + n > self.end:
            raise WasmError("length overruns section")
        out = self.d[self.pos:self.pos + n]
        self.pos += n
        return out

    def uleb(self):
        # u32 in the spec; a 6th byte is somebody lying
        result = shift = 0
        for _ in range(5):
            b = self.byte()
            result |= (b & 0x7F) << shift
            if not b & 0x80:
                if result > 0xFFFFFFFF:
                    raise WasmError("uleb overflows u32")
                return result
            shift += 7
        raise WasmError("uleb too long")

    def count(self, what):
        n = self.uleb()
        if n > MAX_COUNT:
            raise WasmError(f"{what} count {n} is not believable")
        return n

    def name(self):
        n = self.uleb()
        if n > 65536:
            raise WasmError("name too long")
        raw = self.bytes(n)
        return raw.decode("utf-8", "replace")

    def limits(self):
        flags = self.uleb()
        out = {"min": self.uleb(), "shared": bool(flags & 2),
               "memory64": bool(flags & 4)}
        if flags & 1:
            out["max"] = self.uleb()
        return out

    def expr(self):
        # skip a constant expr: opcodes until matching end.
        # only the shapes that show up in global/elem/data inits
        depth = 0
        start = self.pos
        while self.pos < self.end:
            op = self.byte()
            if op == 0x0B:  # end
                if depth == 0:
                    return self.d[start:self.pos]
                depth -= 1
            elif op in (0x02, 0x03, 0x04):  # block/loop/if
                depth += 1
                self._sleb()
            elif op in (0x41, 0x42):  # i32/i64.const
                self._sleb()
            elif op == 0x43:
                self.bytes(4)
            elif op == 0x44:
                self.bytes(8)
            elif op in (0x23, 0xD2):  # global.get / ref.func
                self.uleb()
            elif op == 0xD0:  # ref.null
                self.byte()
            elif op == 0xFD:  # v128.const is fd 0c + 16 bytes
                sub = self.uleb()
                if sub == 12:
                    self.bytes(16)
            # anything else: keep scanning, end will show up
            if self.pos - start > 65536:
                raise WasmError("init expr too long")
        raise WasmError("init expr never ends")

    def _sleb(self):
        for _ in range(10):
            if not self.byte() & 0x80:
                return
        raise WasmError("sleb too long")


def _entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum(c / n * math.log2(c / n)
                      for c in counts.values()), 3)


def _strings(blob, limit=MAX_STRINGS):
    out = []
    for m in PRINTABLE_RE.finditer(blob):
        s = m.group().decode("ascii", "replace")
        out.append(s[:300])
        if len(out) >= limit:
            break
    return out


def _parse_custom(r, info):
    name = r.name()
    entry = {"name": name, "size": r.left()}
    info["custom_sections"].append(entry)
    if name == "name":
        info["stripped"] = False
        while r.left() > 0:
            sub = r.byte()
            size = r.uleb()
            sub_end = min(r.pos + size, r.end)
            sr = _Reader(r.d, r.pos, sub_end)
            try:
                if sub == 0:
                    info["module_name"] = sr.name()
                elif sub == 1:
                    names = {}
                    for _ in range(sr.count("function names")):
                        idx = sr.uleb()
                        names[idx] = sr.name()
                    info["function_names"] = {
                        str(k): v for k, v in
                        list(names.items())[:MAX_STRINGS]}
                elif sub == 2:
                    info["local_names"] = sr.count("local names")
            except WasmError:
                info["warnings"].append(
                    "name section is malformed, names may be partial")
                break
            r.pos = sub_end
    elif name == "producers":
        producers = {}
        try:
            for _ in range(r.count("producer fields")):
                field = r.name()
                vals = []
                for _ in range(r.count("producer values")):
                    vals.append({"name": r.name(),
                                 "version": r.name()})
                producers[field] = vals[:20]
            info["producers"] = producers
        except WasmError:
            info["warnings"].append("producers section malformed")
    elif name == "target_features":
        feats = []
        try:
            for _ in range(r.count("target features")):
                prefix = chr(r.byte())
                feats.append(prefix + r.name())
            info["target_features"] = feats[:100]
        except WasmError:
            info["warnings"].append("target_features malformed")


def analyze_wasm(path):
    p = Path(path)
    size = p.stat().st_size
    if size > MAX_FILE:
        return {"name": p.name, "format": "wasm",
                "error": f"file is {size} bytes, over the "
                         f"{MAX_FILE} cap"}
    data = p.read_bytes()
    return parse_wasm(data, p.name)


def parse_wasm(data, name="module.wasm"):
    info = {
        "name": name, "format": "wasm", "size": len(data),
        "sections": [], "custom_sections": [], "types": [],
        "imports": [], "exports": [], "function_types": [],
        "tables": [], "memories": [], "globals": [],
        "stripped": True, "warnings": [], "findings": [],
    }
    if len(data) < 8 or data[:4] != b"\x00asm":
        info["error"] = "not a wasm module (bad magic)"
        return info
    version = int.from_bytes(data[4:8], "little")
    info["version"] = version
    if version != 1:
        info["warnings"].append(f"unusual wasm version {version}")
    r = _Reader(data, 8)
    seen_order = []
    code_bodies = []
    data_blobs = []
    try:
        while r.left() > 0:
            sec_id = r.byte()
            sec_size = r.uleb()
            if sec_id > 13:
                raise WasmError(f"unknown section id {sec_id}")
            if r.pos + sec_size > len(data):
                raise WasmError(
                    f"{SECTION_NAMES[sec_id]} section overruns file")
            sec_end = r.pos + sec_size
            sr = _Reader(data, r.pos, sec_end)
            info["sections"].append({
                "id": sec_id, "name": SECTION_NAMES[sec_id],
                "size": sec_size, "offset": r.pos})
            if sec_id != 0:
                if seen_order and sec_id <= seen_order[-1]:
                    info["warnings"].append(
                        f"{SECTION_NAMES[sec_id]} section out of "
                        "order or duplicated")
                seen_order.append(sec_id)
            _parse_section(sec_id, sr, info, code_bodies, data_blobs)
            r.pos = sec_end
    except WasmError as e:
        info["error"] = str(e)
        # keep whatever parsed cleanly before the lie
    info["counts"] = {
        "types": len(info["types"]),
        "imports": len(info["imports"]),
        "functions": len(info["function_types"]),
        "exports": len(info["exports"]),
        "code_bodies": len(code_bodies),
        "data_segments": len(data_blobs),
    }
    if code_bodies:
        info["code"] = {
            "total_bytes": sum(b["size"] for b in code_bodies),
            "largest_body": max(b["size"] for b in code_bodies),
            "locals_total": sum(b["locals"] for b in code_bodies),
        }
    strings = []
    for blob in data_blobs:
        strings += _strings(blob)
        if len(strings) >= MAX_STRINGS:
            break
    info["strings"] = strings[:MAX_STRINGS]
    urls = sorted({u for s in strings for u in URL_RE.findall(s)})
    info["urls"] = urls[:200]
    info["secret_shaped"] = sum(
        1 for s in strings if SECRET_RE.search(s))
    _findings(info)
    return info


def _parse_section(sec_id, r, info, code_bodies, data_blobs):
    if sec_id == 0:
        _parse_custom(r, info)
    elif sec_id == 1:
        for _ in range(r.count("types")):
            form = r.byte()
            if form != 0x60:
                # gc/rec types: note it, stop guessing offsets
                info["warnings"].append(
                    f"type form {form:#x} not decoded (gc?)")
                return
            params = [VALTYPES.get(r.byte(), "?")
                      for _ in range(r.count("params"))]
            results = [VALTYPES.get(r.byte(), "?")
                       for _ in range(r.count("results"))]
            info["types"].append({"params": params,
                                  "results": results})
    elif sec_id == 2:
        for _ in range(r.count("imports")):
            module, nm, kind = r.name(), r.name(), r.byte()
            entry = {"module": module, "name": nm,
                     "kind": KINDS.get(kind, str(kind))}
            if kind == 0:
                entry["type"] = r.uleb()
            elif kind == 1:
                entry["elem_type"] = VALTYPES.get(r.byte(), "?")
                entry["limits"] = r.limits()
            elif kind == 2:
                entry["limits"] = r.limits()
            elif kind == 3:
                entry["val_type"] = VALTYPES.get(r.byte(), "?")
                entry["mutable"] = bool(r.byte())
            elif kind == 4:
                r.byte()
                entry["type"] = r.uleb()
            else:
                raise WasmError(f"bad import kind {kind}")
            info["imports"].append(entry)
    elif sec_id == 3:
        info["function_types"] = [r.uleb()
                                  for _ in range(r.count("funcs"))]
    elif sec_id == 4:
        for _ in range(r.count("tables")):
            info["tables"].append(
                {"elem_type": VALTYPES.get(r.byte(), "?"),
                 "limits": r.limits()})
    elif sec_id == 5:
        for _ in range(r.count("memories")):
            info["memories"].append(r.limits())
    elif sec_id == 6:
        for _ in range(r.count("globals")):
            vt = VALTYPES.get(r.byte(), "?")
            mut = bool(r.byte())
            r.expr()
            info["globals"].append({"val_type": vt, "mutable": mut})
    elif sec_id == 7:
        for _ in range(r.count("exports")):
            nm, kind = r.name(), r.byte()
            info["exports"].append(
                {"name": nm, "kind": KINDS.get(kind, str(kind)),
                 "index": r.uleb()})
    elif sec_id == 8:
        info["start"] = r.uleb()
    elif sec_id == 9:
        info["element_segments"] = r.count("elements")
        # bodies are fiddly; count is the triage answer
    elif sec_id == 10:
        for _ in range(r.count("code bodies")):
            body_size = r.uleb()
            body_end = r.pos + body_size
            if body_end > r.end:
                raise WasmError("code body overruns section")
            locals_total = 0
            for _ in range(r.count("local groups")):
                locals_total += r.count("locals")
                r.byte()  # valtype
            code_bodies.append({"size": body_size,
                                "locals": locals_total})
            r.pos = body_end
    elif sec_id == 11:
        for _ in range(r.count("data segments")):
            kind = r.uleb()
            if kind == 0:
                r.expr()
            elif kind == 2:
                r.uleb()  # memidx
                r.expr()
            elif kind != 1:
                raise WasmError(f"bad data segment kind {kind}")
            n = r.uleb()
            if n > MAX_FILE:
                raise WasmError("data segment too large")
            data_blobs.append(r.bytes(n))
    elif sec_id == 12:
        info["data_count"] = r.uleb()
    elif sec_id == 13:
        info["tags"] = r.count("tags")


def _findings(info):
    f = info["findings"]
    imports = info["imports"]
    modules = sorted({i["module"] for i in imports})
    if modules:
        f.append({"kind": "host-imports", "severity": "info",
                  "detail": "imports from " + ", ".join(modules)})
    wasi = [i["name"] for i in imports
            if i["module"].startswith("wasi")]
    if wasi:
        f.append({"kind": "wasi", "severity": "info",
                  "detail": f"{len(wasi)} wasi imports, this ran "
                            "outside a browser or wants to"})
    env = [i["name"] for i in imports if i["module"] == "env"]
    if env:
        f.append({"kind": "env-imports", "severity": "info",
                  "detail": "env imports: " + ", ".join(env[:20])})
    if any(e["kind"] == "memory" for e in info["exports"]):
        f.append({"kind": "memory-exported", "severity": "info",
                  "detail": "host can read/write linear memory"})
    if not info["stripped"]:
        f.append({"kind": "name-section", "severity": "info",
                  "detail": "function names shipped, not stripped"})
    if info.get("producers"):
        f.append({"kind": "producers", "severity": "info",
                  "detail": "toolchain named in producers section"})
    http = [u for u in info["urls"] if u.startswith("http://")]
    if http:
        f.append({"kind": "cleartext-url", "severity": "low",
                  "detail": f"{len(http)} http:// urls in data"})
    if info["secret_shaped"]:
        f.append({"kind": "secret-shaped", "severity": "medium",
                  "detail": f"{info['secret_shaped']} secret-shaped "
                            "strings in data (values not shown)"})
    if info.get("start") is not None:
        f.append({"kind": "start-function", "severity": "info",
                  "detail": f"runs func {info['start']} on "
                            "instantiation"})
