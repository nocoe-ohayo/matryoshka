"""python .pyc, first pass.

someone hands you a .pyc with no source, or a zipapp, or an
app folder full of __pycache__. marshal.loads on it would
build real code objects from untrusted bytes, and then you
are one exec away from running the sample. so the marshal
format gets parsed by hand into plain dicts: header (magic
-> python version, timestamp vs hash based), the code object
tree (qualname, file, line, args, flags, bytecode size),
referenced names, and the constants -- strings with urls
and secret-shaped ones pulled out redacted, long bytes/base64
consts flagged as embedded-blob shaped.

names are referenced names, not proven calls: eval in a
names tuple means the code mentions eval, go read it. no
bytecode disassembly, opcode numbers move every release and
a wrong table is worse than none. layouts: 3.8-3.10 and
3.11+ code objects, older magics get named and refused
instead of misread.
"""

from __future__ import annotations

import io
import lzma
import re
import struct
import zipfile
import zlib
from pathlib import Path

MAX_FILE = 256 * 1024 * 1024
MAX_OBJECTS = 2_000_000
MAX_DEPTH = 200
MAX_ZIP_PYC = 512

# magic int -> version, the ones people actually ship
_MAGICS = {
    62211: "2.7", 3379: "3.6", 3394: "3.7", 3413: "3.8",
    3425: "3.9", 3439: "3.10", 3495: "3.11", 3531: "3.12",
    3571: "3.13", 3627: "3.14",
}
# which code-object layout a version marshals
_LAYOUT_311 = {"3.11", "3.12", "3.13", "3.14"}

_CODE_FLAGS = {
    0x01: "optimized", 0x02: "newlocals", 0x04: "varargs",
    0x08: "varkeywords", 0x10: "nested", 0x20: "generator",
    0x40: "nofree", 0x80: "coroutine", 0x100: "iterable-coroutine",
    0x200: "async-generator",
}

# referenced name -> (severity, why). a name in the tuple is
# a mention, not a call, findings say that.
_DANGEROUS_NAMES = {
    "eval": ("high", "eval mentioned"),
    "exec": ("high", "exec mentioned"),
    "__import__": ("medium", "dynamic import"),
    "compile": ("medium", "compile() mentioned"),
    "system": ("medium", "os.system-shaped name"),
    "popen": ("medium", "popen-shaped name"),
    "subprocess": ("medium", "subprocess imported/referenced"),
    "Popen": ("medium", "subprocess.Popen-shaped name"),
    "loads": ("low", "loads mentioned (pickle/marshal/json?)"),
    "load": ("low", "load mentioned (pickle/marshal/yaml?)"),
    "urlopen": ("low", "urlopen mentioned"),
    "socket": ("low", "socket referenced"),
    "ctypes": ("medium", "ctypes referenced, native calls"),
    "marshal": ("medium", "marshal referenced"),
    "pickle": ("medium", "pickle referenced"),
    "base64": ("low", "base64 referenced"),
    "b64decode": ("low", "b64decode mentioned"),
    "fromhex": ("low", "bytes.fromhex-shaped name"),
    "getattr": ("low", "getattr, dynamic dispatch"),
    "setattr": ("low", "setattr, dynamic dispatch"),
}

_URL_RX = re.compile(r"https?://([A-Za-z0-9][A-Za-z0-9.-]*)"
                     r"(?::\d+)?(?:/[^\s\"'<>]*)?")
_SECRET_RX = re.compile(
    r"(?i)\b(api[_-]?key|secret|access[_-]?token|password|"
    r"passwd|bearer|aws_secret_access_key)\b\s*[:= ]\s*"
    r"[\"']?([A-Za-z0-9_./+=-]{8,})")
_B64_RX = re.compile(r"^[A-Za-z0-9+/]{200,}={0,2}$")
_HOME_RX = re.compile(r"^(/home/[^/]+|/Users/[^/]+|"
                      r"[A-Za-z]:\\Users\\[^\\]+)[/\\]")


class PycError(Exception):
    pass


class _Reader:
    """bounded marshal reader, plain python values out.

    code objects become dicts tagged _code, refs resolve to
    the same object the writer meant. nothing here can be
    executed, that is the point.
    """

    def __init__(self, blob, layout):
        self.blob = blob
        self.pos = 0
        self.layout = layout
        self.refs = []
        self.objects = 0

    def _take(self, n):
        if n < 0 or self.pos + n > len(self.blob):
            raise PycError("marshal data truncated")
        raw = self.blob[self.pos:self.pos + n]
        self.pos += n
        return raw

    def _i32(self):
        return struct.unpack("<i", self._take(4))[0]

    def _i64(self):
        return struct.unpack("<q", self._take(8))[0]

    def read(self, depth=0):
        if depth > MAX_DEPTH:
            raise PycError("marshal nesting too deep")
        self.objects += 1
        if self.objects > MAX_OBJECTS:
            raise PycError("marshal object count over cap")
        type_byte = self._take(1)[0]
        flag_ref = bool(type_byte & 0x80)
        kind = chr(type_byte & 0x7F)
        # containers and code reserve their ref slot before
        # reading children, same order the writer assigned
        ref_index = None
        if flag_ref and kind in "([<{>c":
            ref_index = len(self.refs)
            self.refs.append(None)
        value = self._read_value(kind, depth)
        if flag_ref:
            if ref_index is None:
                self.refs.append(value)
            else:
                self.refs[ref_index] = value
        return value

    def _read_value(self, kind, depth):
        if kind == "0":
            return _NULL
        if kind == "N":
            return None
        if kind == "F":
            return False
        if kind == "T":
            return True
        if kind == "S":
            return "StopIteration"
        if kind == ".":
            return "Ellipsis"
        if kind == "i":
            return self._i32()
        if kind == "I":
            return self._i64()
        if kind == "l":
            digits = self._i32()
            sign = -1 if digits < 0 else 1
            digits = abs(digits)
            if digits > 100000:
                raise PycError("implausible long digit count")
            value = 0
            for i in range(digits):
                digit, = struct.unpack("<H", self._take(2))
                value |= digit << (15 * i)
            return sign * value
        if kind == "g":
            return struct.unpack("<d", self._take(8))[0]
        if kind == "f":
            n = self._take(1)[0]
            return float(self._take(n).decode("ascii", "replace")
                         or 0)
        if kind == "y":
            real, imag = struct.unpack("<dd", self._take(16))
            return complex(real, imag)
        if kind == "x":
            parts = []
            for _ in range(2):
                n = self._take(1)[0]
                parts.append(float(
                    self._take(n).decode("ascii", "replace") or 0))
            return complex(*parts)
        if kind in "stu":
            raw = self._take(self._i32())
            if kind == "s":
                return raw
            return raw.decode("utf-8", "replace")
        if kind in "aA":
            return self._take(self._i32()).decode(
                "ascii", "replace")
        if kind in "zZ":
            return self._take(self._take(1)[0]).decode(
                "ascii", "replace")
        if kind == "(":
            return tuple(self.read(depth + 1)
                         for _ in range(self._count()))
        if kind == ")":
            return tuple(self.read(depth + 1)
                         for _ in range(self._take(1)[0]))
        if kind == "[":
            return [self.read(depth + 1)
                    for _ in range(self._count())]
        if kind == "{":
            out = {}
            while True:
                key = self.read(depth + 1)
                if key is _NULL:
                    return out
                value = self.read(depth + 1)
                try:
                    out[key] = value
                except TypeError:
                    out[repr(key)] = value
        if kind in "<>":
            items = [self.read(depth + 1)
                     for _ in range(self._count())]
            try:
                return set(items) if kind == "<" \
                    else frozenset(items)
            except TypeError:
                return items
        if kind == "r":
            index = self._i32()
            if not 0 <= index < len(self.refs):
                raise PycError(f"marshal ref {index} out of range")
            return self.refs[index]
        if kind == "c":
            return self._read_code(depth)
        raise PycError(f"unknown marshal type {kind!r} "
                       f"at {self.pos - 1}")

    def _count(self):
        n = self._i32()
        if n < 0 or n > MAX_OBJECTS:
            raise PycError(f"implausible marshal count {n}")
        return n

    def _read_code(self, depth):
        read = lambda: self.read(depth + 1)  # noqa: E731
        if self.layout == "3.11+":
            argcount = self._i32()
            posonly = self._i32()
            kwonly = self._i32()
            stacksize = self._i32()
            flags = self._i32()
            bytecode = read()
            consts = read()
            names = read()
            localsplus = read()
            kinds = read()
            filename = read()
            name = read()
            qualname = read()
            firstlineno = self._i32()
            linetable = read()
            exceptiontable = read()
            varnames = tuple(
                n for n, k in zip(localsplus or (),
                                  kinds or b"") if k & 0x20) \
                if isinstance(kinds, (bytes, bytearray)) \
                else ()
            freevars = cellvars = ()
        else:    # 3.8-3.10
            argcount = self._i32()
            posonly = self._i32()
            kwonly = self._i32()
            nlocals = self._i32()
            stacksize = self._i32()
            flags = self._i32()
            bytecode = read()
            consts = read()
            names = read()
            varnames = read()
            freevars = read()
            cellvars = read()
            filename = read()
            name = read()
            qualname = name
            firstlineno = self._i32()
            linetable = read()
            exceptiontable = b""
            localsplus = varnames
        return {
            "_code": True,
            "name": name if isinstance(name, str) else repr(name),
            "qualname": qualname if isinstance(qualname, str)
            else repr(qualname),
            "filename": filename if isinstance(filename, str)
            else repr(filename),
            "firstlineno": firstlineno,
            "argcount": argcount,
            "posonlyargcount": posonly,
            "kwonlyargcount": kwonly,
            "flags": flags,
            "bytecode_size": len(bytecode)
            if isinstance(bytecode, (bytes, bytearray)) else 0,
            "consts": consts if isinstance(consts, tuple) else (),
            "names": tuple(n for n in (names or ())
                           if isinstance(n, str)),
            "varnames": tuple(v for v in (varnames or ())
                              if isinstance(v, str)),
            "localsplus": tuple(v for v in (localsplus or ())
                                if isinstance(v, str)),
            "freevars": tuple(v for v in (freevars or ())
                              if isinstance(v, str)),
            "cellvars": tuple(v for v in (cellvars or ())
                              if isinstance(v, str)),
            "linetable_size": len(linetable)
            if isinstance(linetable, (bytes, bytearray)) else 0,
            "exceptiontable_size": len(exceptiontable)
            if isinstance(exceptiontable, (bytes, bytearray))
            else 0,
        }


class _Null:
    pass


_NULL = _Null()


def _is_code(value):
    return isinstance(value, dict) and value.get("_code")


def _walk_code(root):
    """every code object, parents before children, cycle-safe"""
    out, seen, stack = [], set(), [root]
    while stack:
        code = stack.pop()
        if id(code) in seen:
            continue
        seen.add(id(code))
        out.append(code)
        for const in code["consts"]:
            if _is_code(const):
                stack.append(const)
    return out


def _summarize_code(root, limit, findings, warnings):
    codes = _walk_code(root)
    hosts, secrets, strings = {}, [], []
    long_bytes, b64_consts = [], []
    name_counts = {}
    dangerous = {}
    filenames = set()
    for code in codes:
        filenames.add(code["filename"])
        for ref_name in code["names"]:
            name_counts[ref_name] = \
                name_counts.get(ref_name, 0) + 1
            if ref_name in _DANGEROUS_NAMES:
                dangerous.setdefault(ref_name, []).append(
                    code["qualname"])
        for const in code["consts"]:
            if isinstance(const, str):
                if len(strings) < 100000:
                    strings.append(const)
                for m in _URL_RX.finditer(const):
                    host = m.group(1).lower()
                    hosts[host] = hosts.get(host, 0) + 1
                for m in _SECRET_RX.finditer(const):
                    v = m.group(2)
                    secrets.append(
                        f"{code['qualname']}: "
                        f"{m.group(1).lower()}: {v[:4]}…"
                        f"({len(v)} chars)")
                if _B64_RX.match(const.strip()):
                    b64_consts.append(
                        {"in": code["qualname"],
                         "chars": len(const)})
            elif isinstance(const, (bytes, bytearray)) \
                    and len(const) >= 512:
                long_bytes.append({"in": code["qualname"],
                                   "bytes": len(const)})
    for ref_name, holders in sorted(dangerous.items()):
        sev, why = _DANGEROUS_NAMES[ref_name]
        findings.append({
            "severity": sev, "kind": "dangerous-name",
            "detail": f"{why}: {ref_name} referenced in "
                      + ", ".join(sorted(set(holders))[:5])
                      + " (referenced name, not a proven call)"})
    if secrets:
        findings.append({
            "severity": "high", "kind": "secret-shaped-consts",
            "detail": f"{len(secrets)} string consts look like "
                      "secrets (redacted)"})
    if long_bytes or b64_consts:
        findings.append({
            "severity": "medium", "kind": "embedded-blob-consts",
            "detail": f"{len(long_bytes)} long bytes consts, "
                      f"{len(b64_consts)} long base64-shaped "
                      "string consts, payload-shaped, go look"})
    home_files = [f for f in filenames if _HOME_RX.match(f)]
    if home_files:
        findings.append({
            "severity": "low", "kind": "build-paths-leak",
            "detail": "code filename carries a home dir: "
                      + sorted(home_files)[0]})
    code_rows = [{
        "qualname": c["qualname"], "name": c["name"],
        "filename": c["filename"],
        "firstlineno": c["firstlineno"],
        "argcount": c["argcount"],
        "kwonlyargcount": c["kwonlyargcount"],
        "flags": [label for bit, label in _CODE_FLAGS.items()
                  if c["flags"] & bit],
        "bytecode_size": c["bytecode_size"],
        "consts": len(c["consts"]),
        "names": list(c["names"][:limit]),
        "varnames": list(c["varnames"][:limit]),
    } for c in codes]
    code_rows.sort(key=lambda r: -r["bytecode_size"])
    interesting_strings = [s for s in strings
                           if _URL_RX.search(s)
                           or _SECRET_RX.search(s)]
    return {
        "counts": {
            "code_objects": len(codes),
            "string_consts": len(strings),
            "referenced_names": len(name_counts),
            "long_bytes_consts": len(long_bytes),
            "base64_consts": len(b64_consts),
        },
        "filenames": sorted(filenames)[:limit],
        "code_objects": code_rows[:limit],
        "top_names": [{"name": n, "refs": c} for n, c in
                      sorted(name_counts.items(),
                             key=lambda kv: -kv[1])[:limit]],
        "hosts": dict(sorted(hosts.items(),
                             key=lambda kv: -kv[1])[:limit]),
        "secrets_redacted": sorted(set(secrets))[:limit],
        "interesting_strings": [
            _SECRET_RX.sub(lambda m: m.group(1) + ": "
                           + m.group(2)[:4] + "…", s)[:300]
            for s in interesting_strings[:limit]],
        "long_bytes_consts": long_bytes[:limit],
        "base64_consts": b64_consts[:limit],
    }


def parse_pyc(blob, name="module.pyc", limit=100):
    if len(blob) > MAX_FILE:
        raise PycError("file over 256mb cap")
    if len(blob) < 16:
        raise PycError("too short for a pyc header")
    magic = struct.unpack_from("<H", blob, 0)[0]
    if blob[2:4] != b"\r\n":
        raise PycError("no pyc magic (bytes 2-3 are not \\r\\n)")
    version = _MAGICS.get(magic)
    if version is None:
        raise PycError(f"unknown pyc magic {magic}, python "
                       "version not recognised")
    if version in ("2.7", "3.6", "3.7"):
        raise PycError(f"python {version} pyc recognised but "
                       "its code layout is not parsed "
                       "(3.8+ only), refusing to misread it")
    flags, = struct.unpack_from("<I", blob, 4)
    hash_based = bool(flags & 0x1)
    header = {"magic": magic, "python": version,
              "hash_based": hash_based,
              "check_source": bool(flags & 0x2)}
    if hash_based:
        header["source_hash"] = blob[8:16].hex()
    else:
        header["source_mtime"], header["source_size"] = \
            struct.unpack_from("<II", blob, 8)
    layout = "3.11+" if version in _LAYOUT_311 else "3.8-3.10"
    reader = _Reader(blob[16:], layout)
    warnings = []
    root = reader.read()
    if not _is_code(root):
        raise PycError("marshal payload is not a code object")
    if reader.pos < len(blob) - 16:
        warnings.append(
            f"{len(blob) - 16 - reader.pos} trailing bytes "
            "after the code object, appended data?")
    findings = []
    summary = _summarize_code(root, limit, findings, warnings)
    return {
        "name": name, "kind": "pyc", "size": len(blob),
        "header": header,
        "module": {"qualname": root["qualname"],
                   "filename": root["filename"]},
        **summary,
        "findings": findings,
        "warnings": warnings,
        "error": None,
        "note": "own marshal parser, nothing was loaded or "
                "executed; referenced names are mentions, not "
                "proven calls; no bytecode disassembly "
                "(opcode numbers move per release)",
    }


def analyze_pyc(path, limit=100):
    p = Path(path)
    blob = p.read_bytes()
    if zipfile.is_zipfile(io.BytesIO(blob)):
        return _analyze_zipapp(blob, p.name, limit)
    return parse_pyc(blob, p.name, limit=limit)


def _analyze_zipapp(blob, name, limit):
    findings, warnings, modules = [], [], []
    total_code = 0
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        infos = zf.infolist()
        pycs = [i for i in infos
                if i.filename.endswith((".pyc", ".pyo"))]
        pys = [i for i in infos if i.filename.endswith(".py")]
        has_main = any(i.filename == "__main__.py"
                       or i.filename == "__main__.pyc"
                       for i in infos)
        for info in pycs[:MAX_ZIP_PYC]:
            if info.file_size > MAX_FILE:
                warnings.append(f"{info.filename} over cap, "
                                "skipped")
                continue
            try:
                parsed = parse_pyc(zf.read(info),
                                   info.filename, limit=limit)
            except (PycError, zipfile.BadZipFile, RuntimeError,
                    NotImplementedError, EOFError, zlib.error,
                    lzma.LZMAError) as e:
                warnings.append(f"{info.filename}: {e}")
                continue
            total_code += parsed["counts"]["code_objects"]
            findings.extend(
                dict(f, detail=f"{info.filename}: {f['detail']}")
                for f in parsed["findings"])
            modules.append({
                "path": info.filename,
                "python": parsed["header"]["python"],
                "code_objects":
                    parsed["counts"]["code_objects"],
                "hosts": parsed["hosts"],
                "top_names": parsed["top_names"][:10],
            })
        if len(pycs) > MAX_ZIP_PYC:
            warnings.append(f"{len(pycs)} pyc entries, only "
                            f"first {MAX_ZIP_PYC} parsed")
    return {
        "name": name, "kind": "zipapp", "size": len(blob),
        "counts": {"entries": len(infos), "pyc": len(pycs),
                   "py": len(pys), "code_objects": total_code},
        "has_main": has_main,
        "modules": modules[:limit],
        "findings": findings[:limit],
        "warnings": warnings,
        "error": None,
        "note": "zipapp: each .pyc parsed with the own "
                "marshal parser, .py sources listed by count "
                "only, nothing executed",
    }
