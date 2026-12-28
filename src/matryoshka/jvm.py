"""jar / war / .class triage, zero deps.

apk's older cousin. a jar is a zip of class files, a war is a
jar with opinions, spring boot hides more jars inside. so:
parse the class files myself (constant pool, attributes,
annotations, bytecode), build the call graph, walk from the
entries (main, servlets, spring/jax-rs handlers, service
providers) to the dangerous calls, and track where the data
came from on the operand stack. not a decompiler, same deal
as the dex side: a reading order with evidence.

every count/length in a class file is attacker-controlled
until bounded. malformed classes become warnings, not crashes.
"""
import io
import lzma
import re
import struct
import zipfile
import zlib
from collections import Counter, defaultdict, deque
from pathlib import Path

MAX_FILE = 512 * 1024 * 1024
MAX_CLASSES = 20000
MAX_CLASS_BYTES = 32 * 1024 * 1024
MAX_TOTAL_CLASS_BYTES = 128 * 1024 * 1024
MAX_ENTRIES = 100000
MAX_NESTED = 200
MAX_NESTED_BYTES = 256 * 1024 * 1024
MAX_STRINGS_OUT = 2000
DISPATCH_CAP = 24

JAVA_VERSIONS = {45: "1.1", 46: "1.2", 47: "1.3", 48: "1.4",
                 49: "5", 50: "6", 51: "7", 52: "8", 53: "9",
                 54: "10", 55: "11", 56: "12", 57: "13",
                 58: "14", 59: "15", 60: "16", 61: "17",
                 62: "18", 63: "19", 64: "20", 65: "21",
                 66: "22", 67: "23", 68: "24", 69: "25"}

CLASS_FLAGS = [(0x0001, "public"), (0x0010, "final"),
               (0x0020, "super"), (0x0200, "interface"),
               (0x0400, "abstract"), (0x1000, "synthetic"),
               (0x2000, "annotation"), (0x4000, "enum"),
               (0x8000, "module")]
FIELD_FLAGS = [(0x0001, "public"), (0x0002, "private"),
               (0x0004, "protected"), (0x0008, "static"),
               (0x0010, "final"), (0x0040, "volatile"),
               (0x0080, "transient"), (0x1000, "synthetic"),
               (0x4000, "enum")]
METHOD_FLAGS = [(0x0001, "public"), (0x0002, "private"),
                (0x0004, "protected"), (0x0008, "static"),
                (0x0010, "final"), (0x0020, "synchronized"),
                (0x0040, "bridge"), (0x0080, "varargs"),
                (0x0100, "native"), (0x0400, "abstract"),
                (0x0800, "strict"), (0x1000, "synthetic")]

URL_RE = re.compile(r"https?://[^\s\"'<>\\\\)\]]{4,200}")
SECRET_RES = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}"
        r"|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("private_key", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("jwt", re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
        r"\.[A-Za-z0-9_-]{5,}\b")),
    ("generic_secret", re.compile(
        r"(?i)\b(api[_-]?key|secret|access[_-]?token|"
        r"auth[_-]?token|password|passwd)\b\s*[:=]\s*"
        r"[\"']?([A-Za-z0-9_./+=-]{8,})")),
]


class JvmError(ValueError):
    pass


def _flags(value, table):
    return [name for bit, name in table if value & bit]


def _mutf8(raw):
    # modified utf-8: nul is c0 80, astral chars are surrogate
    # pairs of 3-byte sequences. plain utf-8 decode rejects
    # both of those encodings, so try it first (fast path for
    # the 99% ascii case) and walk only when it refuses.
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    out = []
    i = 0
    while i < len(raw):
        b = raw[i]
        if b < 0x80:
            out.append(chr(b))
            i += 1
        elif b & 0xE0 == 0xC0 and i + 1 < len(raw):
            out.append(chr(((b & 0x1F) << 6) | (raw[i + 1] & 0x3F)))
            i += 2
        elif b & 0xF0 == 0xE0 and i + 2 < len(raw):
            out.append(chr(((b & 0x0F) << 12)
                           | ((raw[i + 1] & 0x3F) << 6)
                           | (raw[i + 2] & 0x3F)))
            i += 3
        else:
            out.append("�")
            i += 1
    s = "".join(out)
    # join surrogate pairs back into one code point
    res = []
    i = 0
    while i < len(s):
        c = ord(s[i])
        if 0xD800 <= c <= 0xDBFF and i + 1 < len(s) \
                and 0xDC00 <= ord(s[i + 1]) <= 0xDFFF:
            res.append(chr(0x10000 + ((c - 0xD800) << 10)
                           + (ord(s[i + 1]) - 0xDC00)))
            i += 2
        else:
            res.append(s[i])
            i += 1
    return "".join(res)


class _Reader:
    def __init__(self, data):
        self.d = data
        self.pos = 0

    def left(self):
        return len(self.d) - self.pos

    def bytes(self, n):
        if n < 0 or self.pos + n > len(self.d):
            raise JvmError("class file truncated")
        out = self.d[self.pos:self.pos + n]
        self.pos += n
        return out

    def skip(self, n):
        if n < 0 or self.pos + n > len(self.d):
            raise JvmError("class file truncated")
        self.pos += n

    def u1(self):
        if self.pos >= len(self.d):
            raise JvmError("class file truncated")
        b = self.d[self.pos]
        self.pos += 1
        return b

    def u2(self):
        if self.pos + 2 > len(self.d):
            raise JvmError("class file truncated")
        v = (self.d[self.pos] << 8) | self.d[self.pos + 1]
        self.pos += 2
        return v

    def u4(self):
        if self.pos + 4 > len(self.d):
            raise JvmError("class file truncated")
        v = int.from_bytes(self.d[self.pos:self.pos + 4], "big")
        self.pos += 4
        return v


def _desc_params(desc):
    """(param type list, return type) from a method descriptor"""
    if not desc.startswith("("):
        return [], desc
    params = []
    i = 1
    while i < len(desc) and desc[i] != ")":
        start = i
        while i < len(desc) and desc[i] == "[":
            i += 1
        if i < len(desc) and desc[i] == "L":
            j = desc.find(";", i)
            i = len(desc) if j < 0 else j + 1
        else:
            i += 1
        params.append(desc[start:i])
    return params, desc[i + 1:] if i < len(desc) else "V"


def _pretty_type(t):
    if t.startswith("["):
        return _pretty_type(t[1:]) + "[]"
    prim = {"B": "byte", "C": "char", "D": "double", "F": "float",
            "I": "int", "J": "long", "S": "short", "Z": "boolean",
            "V": "void"}
    if t in prim:
        return prim[t]
    if t.startswith("L") and t.endswith(";"):
        return t[1:-1].replace("/", ".")
    return t


# operand byte counts, -1 = variable (switches, wide)
_OPLEN = [0] * 256
for _op in (0x10, 0x12, 0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37,
            0x38, 0x39, 0x3A, 0xA9, 0xBC):
    _OPLEN[_op] = 1
for _op in (0x11, 0x13, 0x14, 0x84, 0x99, 0x9A, 0x9B, 0x9C, 0x9D,
            0x9E, 0x9F, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6,
            0xA7, 0xA8, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8,
            0xBB, 0xBD, 0xC0, 0xC1, 0xC6, 0xC7):
    _OPLEN[_op] = 2
_OPLEN[0xB9] = 4   # invokeinterface
_OPLEN[0xBA] = 4   # invokedynamic
_OPLEN[0xC5] = 3   # multianewarray
_OPLEN[0xC8] = 4   # goto_w
_OPLEN[0xC9] = 4   # jsr_w
_OPLEN[0xAA] = -1  # tableswitch
_OPLEN[0xAB] = -1  # lookupswitch
_OPLEN[0xC4] = -1  # wide

OPNAMES = {
    0xB6: "invokevirtual", 0xB7: "invokespecial",
    0xB8: "invokestatic", 0xB9: "invokeinterface",
    0xBA: "invokedynamic", 0xB2: "getstatic", 0xB3: "putstatic",
    0xB4: "getfield", 0xB5: "putfield", 0xBB: "new",
    0xBD: "anewarray", 0xC0: "checkcast", 0xC1: "instanceof",
}


def _decode_code(code):
    """[(pc, opcode, operand_bytes, branch_targets)] linear scan.
    a bad opcode stops the scan and says so; the rest of the
    method is then invisible, which the caller reports."""
    insns = []
    pc = 0
    n = len(code)
    while pc < n:
        op = code[pc]
        if op in (0xAA, 0xAB):
            pad = (4 - ((pc + 1) % 4)) % 4
            base = pc + 1 + pad
            if op == 0xAA:
                if base + 12 > n:
                    break
                default, low, high = struct.unpack_from(
                    ">iii", code, base)
                count = high - low + 1
                if count < 0 or count > 100000 \
                        or base + 12 + 4 * count > n:
                    break
                targets = [pc + default] + [
                    pc + struct.unpack_from(
                        ">i", code, base + 12 + 4 * k)[0]
                    for k in range(count)]
                size = 1 + pad + 12 + 4 * count
            else:
                if base + 8 > n:
                    break
                default, pairs = struct.unpack_from(
                    ">ii", code, base)
                if pairs < 0 or pairs > 100000 \
                        or base + 8 + 8 * pairs > n:
                    break
                targets = [pc + default] + [
                    pc + struct.unpack_from(
                        ">i", code, base + 8 + 8 * k + 4)[0]
                    for k in range(pairs)]
                size = 1 + pad + 8 + 8 * pairs
            insns.append((pc, op, b"", targets))
            pc += size
            continue
        if op == 0xC4:  # wide
            if pc + 1 >= n:
                break
            sub = code[pc + 1]
            size = 6 if sub == 0x84 else 4
            if pc + size > n:
                break
            insns.append((pc, op, code[pc + 1:pc + size], []))
            pc += size
            continue
        size = 1 + _OPLEN[op]
        if pc + size > n:
            break
        operand = code[pc + 1:pc + size]
        targets = []
        if 0x99 <= op <= 0xA8 or op in (0xC6, 0xC7):
            targets = [pc + struct.unpack(">h", operand)[0]]
        elif op in (0xC8, 0xC9):
            targets = [pc + struct.unpack(">i", operand)[0]]
        insns.append((pc, op, operand, targets))
        pc += size
    return insns, pc


class _Method:
    __slots__ = ("owner", "name", "desc", "flags", "code",
                 "insns", "decode_ok", "annotations", "exceptions",
                 "signature", "line_table", "max_stack",
                 "max_locals", "handlers", "origin")

    def key(self):
        return (self.owner, self.name, self.desc)

    def label(self):
        return f"{self.owner.replace('/', '.')}.{self.name}"


class _Class:
    __slots__ = ("name", "super", "interfaces", "flags", "fields",
                 "methods", "annotations", "source_file",
                 "major", "minor", "cp_strings", "bootstrap",
                 "origin", "module", "signature", "nest_host",
                 "permitted", "record_components")

    def label(self):
        return self.name.replace("/", ".")


def _parse_annotations(r, cp_utf, depth=0):
    count = r.u2()
    if count > 512:
        raise JvmError("annotation count not believable")
    out = {}
    for _ in range(count):
        type_desc = cp_utf(r.u2())
        pairs = r.u2()
        if pairs > 256:
            raise JvmError("annotation pairs not believable")
        vals = {}
        for _ in range(pairs):
            # name first: in vals[cp_utf(r.u2())] = _element_value
            # python evaluates the right side first and the
            # reader desyncs. ask me how i know.
            elem_name = cp_utf(r.u2())
            vals[elem_name] = _element_value(r, cp_utf, depth)
        out[type_desc] = vals
    return out


def _element_value(r, cp_utf, depth=0):
    if depth > 8:
        raise JvmError("annotation nested too deep")
    tag = chr(r.u1())
    if tag in "BCDFIJSZs":
        return ("const", r.u2())
    if tag == "e":
        return ("enum", cp_utf(r.u2()), cp_utf(r.u2()))
    if tag == "c":
        return ("class", cp_utf(r.u2()))
    if tag == "@":
        return ("annotation", _parse_annotations(r, cp_utf, depth + 1))
    if tag == "[":
        n = r.u2()
        if n > 1024:
            raise JvmError("annotation array too big")
        return ("array", [_element_value(r, cp_utf, depth + 1)
                          for _ in range(n)])
    raise JvmError(f"bad annotation tag {tag!r}")


def _resolve_annotation_values(ann, cp):
    """turn (const, index) leaves into actual strings/numbers"""
    def one(v):
        if isinstance(v, tuple):
            if v[0] == "const":
                entry = cp[v[1]] if 0 < v[1] < len(cp) else None
                if entry and entry[0] in ("utf8", "string"):
                    return _cp_string(cp, v[1])
                if entry:
                    return entry[1]
                return None
            if v[0] == "enum":
                return v[2]
            if v[0] == "class":
                return _pretty_type(v[1]) if v[1].startswith(
                    ("L", "[")) else v[1]
            if v[0] == "array":
                return [one(x) for x in v[1]]
            if v[0] == "annotation":
                return {k: {ek: one(ev) for ek, ev in vals.items()}
                        for k, vals in v[1].items()}
        return v
    return {t: {k: one(v) for k, v in vals.items()}
            for t, vals in ann.items()}


def _cp_string(cp, idx):
    if not (0 < idx < len(cp)) or cp[idx] is None:
        return None
    tag, val = cp[idx]
    if tag == "utf8":
        return val
    if tag == "string":
        return _cp_string(cp, val)
    return None


def _cp_class_name(cp, idx):
    if not (0 < idx < len(cp)) or cp[idx] is None:
        return None
    tag, val = cp[idx]
    if tag == "class":
        return _cp_string(cp, val)
    return None


def _cp_ref(cp, idx):
    """method/field/interface ref -> (owner, name, desc)"""
    if not (0 < idx < len(cp)) or cp[idx] is None:
        return None
    tag, val = cp[idx]
    if tag not in ("fieldref", "methodref", "interfaceref"):
        return None
    cls_idx, nat_idx = val
    owner = _cp_class_name(cp, cls_idx)
    if not (0 < nat_idx < len(cp)) or cp[nat_idx] is None \
            or cp[nat_idx][0] != "nameandtype":
        return None
    name = _cp_string(cp, cp[nat_idx][1][0])
    desc = _cp_string(cp, cp[nat_idx][1][1])
    if owner is None or name is None or desc is None:
        return None
    return owner, name, desc


_KEEP_ATTRS = {"Code", "ConstantValue", "Exceptions",
               "Signature", "RuntimeVisibleAnnotations",
               "RuntimeInvisibleAnnotations"}


def parse_class(data, origin=""):
    """one .class -> _Class. raises JvmError on structural lies."""
    if len(data) > MAX_CLASS_BYTES:
        raise JvmError("class file too big")
    r = _Reader(data)
    if r.bytes(4) != b"\xca\xfe\xba\xbe":
        raise JvmError("not a class file (bad magic)")
    minor, major = r.u2(), r.u2()
    cp_count = r.u2()
    if cp_count > 65535:
        raise JvmError("constant pool count not believable")
    cp = [None] * cp_count
    i = 1
    while i < cp_count:
        tag = r.u1()
        if tag == 1:
            cp[i] = ("utf8", _mutf8(r.bytes(r.u2())))
        elif tag == 3:
            cp[i] = ("int", struct.unpack(">i", r.bytes(4))[0])
        elif tag == 4:
            cp[i] = ("float", struct.unpack(">f", r.bytes(4))[0])
        elif tag == 5:
            cp[i] = ("long", struct.unpack(">q", r.bytes(8))[0])
            i += 1  # long/double eat two slots, classic trap
        elif tag == 6:
            cp[i] = ("double", struct.unpack(">d", r.bytes(8))[0])
            i += 1
        elif tag == 7:
            cp[i] = ("class", r.u2())
        elif tag == 8:
            cp[i] = ("string", r.u2())
        elif tag in (9, 10, 11):
            name = {9: "fieldref", 10: "methodref",
                    11: "interfaceref"}[tag]
            cp[i] = (name, (r.u2(), r.u2()))
        elif tag == 12:
            cp[i] = ("nameandtype", (r.u2(), r.u2()))
        elif tag == 15:
            cp[i] = ("methodhandle", (r.u1(), r.u2()))
        elif tag == 16:
            cp[i] = ("methodtype", r.u2())
        elif tag in (17, 18):
            cp[i] = ("dynamic" if tag == 17 else "invokedynamic",
                     (r.u2(), r.u2()))
        elif tag in (19, 20):
            cp[i] = ("module" if tag == 19 else "package", r.u2())
        else:
            raise JvmError(f"unknown constant pool tag {tag}")
        i += 1

    def utf(idx):
        s = _cp_string(cp, idx)
        if s is None:
            raise JvmError("utf8 index out of range")
        return s

    cls = _Class()
    cls.origin = origin
    cls.minor, cls.major = minor, major
    cls.flags = r.u2()
    cls.name = _cp_class_name(cp, r.u2()) or "?"
    super_idx = r.u2()
    cls.super = _cp_class_name(cp, super_idx) if super_idx else None
    iface_count = r.u2()
    if iface_count > 1024:
        raise JvmError("interface count not believable")
    cls.interfaces = [n for n in
                      (_cp_class_name(cp, r.u2())
                       for _ in range(iface_count)) if n]
    cls.cp_strings = []
    for entry in cp:
        if entry and entry[0] == "string":
            s = _cp_string(cp, entry[1])
            if s is not None:
                cls.cp_strings.append(s)

    def members(is_method):
        count = r.u2()
        if count > 8192:
            raise JvmError("member count not believable")
        out = []
        for _ in range(count):
            flags, name, desc = r.u2(), utf(r.u2()), utf(r.u2())
            attr_count = r.u2()
            if attr_count > 256:
                raise JvmError("attribute count not believable")
            attrs = {}
            for _ in range(attr_count):
                aname = utf(r.u2())
                alen = r.u4()
                if alen > r.left():
                    raise JvmError("attribute overruns class file")
                if aname in _KEEP_ATTRS:
                    attrs.setdefault(aname, []).append(
                        r.bytes(alen))
                else:
                    r.skip(alen)
            out.append((flags, name, desc, attrs))
        return out

    cls.fields = []
    for flags, name, desc, attrs in members(False):
        const = None
        if "ConstantValue" in attrs and len(attrs["ConstantValue"][0]) >= 2:
            idx = struct.unpack(
                ">H", attrs["ConstantValue"][0][:2])[0]
            if 0 < idx < len(cp) and cp[idx]:
                const = _cp_string(cp, idx) \
                    if cp[idx][0] in ("utf8", "string") else cp[idx][1]
        ann = {}
        for aname in ("RuntimeVisibleAnnotations",
                      "RuntimeInvisibleAnnotations"):
            for blob in attrs.get(aname, []):
                try:
                    ann.update(_resolve_annotation_values(
                        _parse_annotations(_Reader(blob), utf), cp))
                except JvmError:
                    pass
        cls.fields.append({
            "name": name, "type": _pretty_type(desc),
            "descriptor": desc, "flags": _flags(flags, FIELD_FLAGS),
            "constant": const if isinstance(
                const, (str, int, float)) else None,
            "annotations": ann})

    cls.methods = []
    for flags, name, desc, attrs in members(True):
        m = _Method()
        m.owner, m.name, m.desc, m.flags = cls.name, name, desc, flags
        m.origin = origin
        m.code = b""
        m.insns = []
        m.decode_ok = True
        m.max_stack = m.max_locals = 0
        m.handlers = []
        m.line_table = []
        m.annotations = {}
        m.exceptions = []
        m.signature = None
        for aname in ("RuntimeVisibleAnnotations",
                      "RuntimeInvisibleAnnotations"):
            for blob in attrs.get(aname, []):
                try:
                    m.annotations.update(_resolve_annotation_values(
                        _parse_annotations(_Reader(blob), utf), cp))
                except JvmError:
                    pass
        if "Exceptions" in attrs:
            er = _Reader(attrs["Exceptions"][0])
            try:
                m.exceptions = [n for n in
                                (_cp_class_name(cp, er.u2())
                                 for _ in range(er.u2())) if n]
            except JvmError:
                pass
        if "Signature" in attrs and len(attrs["Signature"][0]) >= 2:
            m.signature = _cp_string(cp, struct.unpack(
                ">H", attrs["Signature"][0][:2])[0])
        if "Code" in attrs:
            cr = _Reader(attrs["Code"][0])
            m.max_stack, m.max_locals = cr.u2(), cr.u2()
            code_len = cr.u4()
            if code_len > cr.left() or code_len > 16 * 1024 * 1024:
                raise JvmError("code length not believable")
            m.code = cr.bytes(code_len)
            exc_count = cr.u2()
            if exc_count > 4096:
                raise JvmError("exception table not believable")
            for _ in range(exc_count):
                start, end, handler, catch = \
                    cr.u2(), cr.u2(), cr.u2(), cr.u2()
                m.handlers.append({
                    "start": start, "end": end, "handler": handler,
                    "catch": _cp_class_name(cp, catch)
                    if catch else None})
            sub_count = cr.u2()
            for _ in range(min(sub_count, 256)):
                sname = utf(cr.u2())
                slen = cr.u4()
                blob = cr.bytes(slen)
                if sname == "LineNumberTable":
                    lr = _Reader(blob)
                    try:
                        for _ in range(lr.u2()):
                            m.line_table.append((lr.u2(), lr.u2()))
                    except JvmError:
                        pass
            m.insns, consumed = _decode_code(m.code)
            m.decode_ok = consumed >= len(m.code)
        # resolve cp operands once, simulation stays cheap
        resolved = []
        for pc, op, operand, targets in m.insns:
            ref = None
            if op in (0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8,
                      0xB9, 0xBB, 0xBD, 0xC0, 0xC1) \
                    and len(operand) >= 2:
                idx = struct.unpack(">H", operand[:2])[0]
                if op in (0xBB, 0xBD, 0xC0, 0xC1):
                    name_ = _cp_class_name(cp, idx)
                    ref = (name_, None, None) if name_ else None
                else:
                    ref = _cp_ref(cp, idx)
            elif op == 0xBA and len(operand) >= 2:
                idx = struct.unpack(">H", operand[:2])[0]
                if 0 < idx < len(cp) and cp[idx] \
                        and cp[idx][0] == "invokedynamic":
                    bsm, nat = cp[idx][1]
                    nm = desc_ = None
                    if 0 < nat < len(cp) and cp[nat] \
                            and cp[nat][0] == "nameandtype":
                        nm = _cp_string(cp, cp[nat][1][0])
                        desc_ = _cp_string(cp, cp[nat][1][1])
                    ref = ("<invokedynamic>", nm, desc_, bsm)
            elif op in (0x12, 0x13, 0x14):
                idx = operand[0] if op == 0x12 \
                    else struct.unpack(">H", operand[:2])[0]
                if 0 < idx < len(cp) and cp[idx]:
                    tag, val = cp[idx]
                    if tag in ("string", "utf8"):
                        ref = ("<const-string>", _cp_string(cp, idx),
                               None)
                    elif tag == "class":
                        ref = ("<const-class>",
                               _cp_class_name(cp, idx), None)
                    elif tag in ("int", "float", "long", "double"):
                        ref = ("<const-number>", val, None)
                    elif tag == "methodhandle":
                        ref = ("<const-handle>", val, None)
                    elif tag == "dynamic":
                        ref = ("<const-dynamic>", val, None)
            resolved.append((pc, op, operand, targets, ref))
        m.insns = resolved
        cls.methods.append(m)

    # class attributes
    cls.annotations = {}
    cls.source_file = None
    cls.bootstrap = []
    cls.module = None
    cls.signature = None
    cls.nest_host = None
    cls.permitted = []
    cls.record_components = []
    attr_count = r.u2()
    if attr_count > 256:
        raise JvmError("class attribute count not believable")
    for _ in range(attr_count):
        aname = utf(r.u2())
        alen = r.u4()
        if alen > r.left():
            raise JvmError("class attribute overruns file")
        blob = r.bytes(alen)
        try:
            if aname in ("RuntimeVisibleAnnotations",
                         "RuntimeInvisibleAnnotations"):
                cls.annotations.update(_resolve_annotation_values(
                    _parse_annotations(_Reader(blob), utf), cp))
            elif aname == "SourceFile" and len(blob) >= 2:
                cls.source_file = _cp_string(
                    cp, struct.unpack(">H", blob[:2])[0])
            elif aname == "Signature" and len(blob) >= 2:
                cls.signature = _cp_string(
                    cp, struct.unpack(">H", blob[:2])[0])
            elif aname == "BootstrapMethods":
                br = _Reader(blob)
                for _ in range(br.u2()):
                    handle_idx = br.u2()
                    args = [br.u2() for _ in range(br.u2())]
                    handle = None
                    if 0 < handle_idx < len(cp) and cp[handle_idx] \
                            and cp[handle_idx][0] == "methodhandle":
                        kind, ref_idx = cp[handle_idx][1]
                        handle = (kind, _cp_ref(cp, ref_idx))
                    arg_vals = []
                    for a in args:
                        if 0 < a < len(cp) and cp[a]:
                            tag, val = cp[a]
                            if tag == "methodhandle":
                                arg_vals.append(
                                    ("handle", val[0],
                                     _cp_ref(cp, val[1])))
                            elif tag in ("string", "utf8"):
                                arg_vals.append(
                                    ("string", _cp_string(cp, a)))
                            elif tag == "class":
                                arg_vals.append(
                                    ("class", _cp_class_name(cp, a)))
                            elif tag == "methodtype":
                                arg_vals.append(
                                    ("type", _cp_string(cp, val)))
                            else:
                                arg_vals.append((tag, val))
                    cls.bootstrap.append(
                        {"handle": handle, "args": arg_vals})
            elif aname == "Module":
                mr = _Reader(blob)
                mod = {"name": None, "requires": [], "exports": [],
                       "opens": [], "uses": [], "provides": []}
                name_idx = mr.u2()
                if 0 < name_idx < len(cp) and cp[name_idx]:
                    mod["name"] = _cp_string(cp, cp[name_idx][1])
                mr.u2()  # flags
                ver_idx = mr.u2()
                mod["version"] = _cp_string(cp, ver_idx) \
                    if ver_idx else None
                for _ in range(mr.u2()):
                    idx, fl, ver = mr.u2(), mr.u2(), mr.u2()
                    nm = _cp_string(cp, cp[idx][1]) \
                        if 0 < idx < len(cp) and cp[idx] else None
                    mod["requires"].append(nm)
                for key in ("exports", "opens"):
                    for _ in range(mr.u2()):
                        idx, fl = mr.u2(), mr.u2()
                        nm = _cp_string(cp, cp[idx][1]) \
                            if 0 < idx < len(cp) and cp[idx] else None
                        tos = []
                        for _ in range(mr.u2()):
                            t = mr.u2()
                            tos.append(_cp_string(cp, cp[t][1])
                                       if 0 < t < len(cp) and cp[t]
                                       else None)
                        mod[key].append({"package": nm, "to": tos})
                for _ in range(mr.u2()):
                    mod["uses"].append(_cp_class_name(cp, mr.u2()))
                for _ in range(mr.u2()):
                    svc = _cp_class_name(cp, mr.u2())
                    impls = [_cp_class_name(cp, mr.u2())
                             for _ in range(mr.u2())]
                    mod["provides"].append(
                        {"service": svc, "with": impls})
                cls.module = mod
            elif aname == "NestHost" and len(blob) >= 2:
                cls.nest_host = _cp_class_name(
                    cp, struct.unpack(">H", blob[:2])[0])
            elif aname == "PermittedSubclasses":
                pr = _Reader(blob)
                cls.permitted = [n for n in
                                 (_cp_class_name(cp, pr.u2())
                                  for _ in range(pr.u2())) if n]
            elif aname == "Record":
                rr = _Reader(blob)
                for _ in range(rr.u2()):
                    cname, cdesc = utf(rr.u2()), utf(rr.u2())
                    for _ in range(rr.u2()):
                        utf(rr.u2())
                        rr.bytes(rr.u4())
                    cls.record_components.append(
                        {"name": cname, "type": _pretty_type(cdesc)})
        except (JvmError, IndexError, struct.error):
            # one rotten attribute shouldn't kill the class
            pass
    return cls


# --- sources and sinks -----------------------------------------
# owner, name, label. matched on the ref as written in the
# constant pool, so a subclass overriding getParameter still
# counts if the call site names the servlet api type.
SOURCES = [
    ("javax/servlet/http/HttpServletRequest", "*", "http request"),
    ("jakarta/servlet/http/HttpServletRequest", "*", "http request"),
    ("javax/servlet/ServletRequest", "*", "servlet request"),
    ("jakarta/servlet/ServletRequest", "*", "servlet request"),
    ("java/lang/System", "getenv", "environment"),
    ("java/lang/System", "getProperty", "system property"),
    ("java/io/BufferedReader", "readLine", "reader input"),
    ("java/util/Scanner", "next", "scanner input"),
    ("java/util/Scanner", "nextLine", "scanner input"),
    ("java/nio/file/Files", "readString", "file contents"),
    ("java/nio/file/Files", "readAllBytes", "file contents"),
    ("java/nio/file/Files", "readAllLines", "file contents"),
    ("java/net/URL", "openStream", "network response"),
    ("java/net/URL", "getContent", "network response"),
    ("java/net/HttpURLConnection", "getInputStream",
     "network response"),
    ("java/net/http/HttpResponse", "body", "network response"),
]
_SOURCE_METHODS = {"getParameter", "getParameterValues",
                   "getParameterMap", "getHeader", "getHeaders",
                   "getQueryString", "getCookies", "getInputStream",
                   "getReader", "getRequestURI", "getRequestURL",
                   "getPathInfo", "getRemoteUser"}


def _source_label(owner, name):
    for o, n, label in SOURCES:
        if owner == o and (n == name or
                           (n == "*" and name in _SOURCE_METHODS)):
            return label
    return None


# (owner, name or *, severity, category, relevant: args/receiver/both)
SINKS = [
    ("java/lang/Runtime", "exec", "critical", "command exec", "args"),
    ("java/lang/ProcessBuilder", "<init>", "critical",
     "command exec", "args"),
    ("java/lang/ProcessBuilder", "command", "critical",
     "command exec", "args"),
    ("java/lang/ProcessBuilder", "start", "critical",
     "command exec", "receiver"),
    ("javax/script/ScriptEngine", "eval", "critical",
     "script eval", "args"),
    ("java/io/ObjectInputStream", "readObject", "critical",
     "deserialization", "receiver"),
    ("java/io/ObjectInputStream", "readUnshared", "critical",
     "deserialization", "receiver"),
    ("java/beans/XMLDecoder", "readObject", "critical",
     "deserialization", "receiver"),
    ("java/lang/ClassLoader", "defineClass", "critical",
     "dynamic class loading", "args"),
    ("java/net/URLClassLoader", "<init>", "high",
     "dynamic class loading", "args"),
    ("java/net/URLClassLoader", "addURL", "high",
     "dynamic class loading", "args"),
    ("java/lang/System", "load", "high", "native load", "args"),
    ("java/lang/System", "loadLibrary", "high", "native load",
     "args"),
    ("java/lang/Class", "forName", "medium", "reflection", "args"),
    ("java/lang/reflect/Method", "invoke", "high", "reflection",
     "both"),
    ("java/lang/reflect/Constructor", "newInstance", "medium",
     "reflection", "both"),
    ("java/lang/ClassLoader", "loadClass", "medium", "reflection",
     "args"),
    ("javax/naming/InitialContext", "lookup", "high", "jndi lookup",
     "args"),
    ("javax/naming/Context", "lookup", "high", "jndi lookup",
     "args"),
    ("java/sql/Statement", "execute", "high", "sql", "args"),
    ("java/sql/Statement", "executeQuery", "high", "sql", "args"),
    ("java/sql/Statement", "executeUpdate", "high", "sql", "args"),
    ("java/sql/Connection", "prepareStatement", "medium", "sql",
     "args"),
    ("java/sql/DriverManager", "getConnection", "medium",
     "database connect", "args"),
    ("java/net/Socket", "<init>", "medium", "network connect",
     "args"),
    ("java/net/URL", "openConnection", "medium", "network connect",
     "receiver"),
    ("java/nio/file/Files", "write", "medium", "file write", "args"),
    ("java/nio/file/Files", "writeString", "medium", "file write",
     "args"),
    ("java/nio/file/Files", "delete", "medium", "file delete",
     "args"),
    ("java/io/FileOutputStream", "<init>", "low", "file write",
     "args"),
    ("java/lang/Thread", "sleep", "info", "sleep", "args"),
]
# library sinks matched by owner suffix, these show up in
# deserialization / expression-language incidents constantly
LIB_SINKS = [
    ("org/yaml/snakeyaml/Yaml", "load", "critical",
     "deserialization", "args"),
    ("com/thoughtworks/xstream/XStream", "fromXML", "critical",
     "deserialization", "args"),
    ("com/fasterxml/jackson/databind/ObjectMapper", "readValue",
     "medium", "deserialization", "args"),
    ("org/springframework/expression/spel/standard/"
     "SpelExpressionParser", "parseExpression", "high",
     "expression language", "args"),
    ("ognl/Ognl", "getValue", "critical", "expression language",
     "args"),
    ("org/mvel2/MVEL", "eval", "critical", "expression language",
     "args"),
    ("javax/xml/bind/Unmarshaller", "unmarshal", "high",
     "deserialization", "args"),
    ("jakarta/xml/bind/Unmarshaller", "unmarshal", "high",
     "deserialization", "args"),
    ("javax/script/ScriptEngineManager", "getEngineByName", "low",
     "script engine", "args"),
    ("sun/misc/Unsafe", "defineClass", "critical",
     "dynamic class loading", "args"),
    ("jdk/internal/misc/Unsafe", "defineClass", "critical",
     "dynamic class loading", "args"),
    ("java/lang/invoke/MethodHandles$Lookup", "defineClass",
     "critical", "dynamic class loading", "args"),
]
_SINK_MAP = {(o, n): (sev, cat, rel)
             for o, n, sev, cat, rel in SINKS + LIB_SINKS}
WEAK_DIGESTS = {"MD5", "SHA", "SHA1", "SHA-1"}
WEAK_CIPHERS = ("DES", "RC4", "ARCFOUR", "BLOWFISH")


def _sink_for(owner, name):
    hit = _SINK_MAP.get((owner, name))
    if hit:
        return hit
    # Statement is an interface; drivers implement it under
    # their own names, the call site usually names the interface.
    # same for ScriptEngine. exact-owner matching covers that.
    return None


EMPTY = (frozenset(), None, None)


def _merge_val(a, b):
    if a == b:
        return a
    const = a[1] if a[1] is not None and a[1] == b[1] else None
    ident = a[2] if a[2] is not None and a[2] == b[2] else None
    return (a[0] | b[0], const, ident)


class _Sim:
    """abstract operand-stack simulation for one method.

    values are (origins, const_string_or_None). origins are
    source labels (str) or ("param", i). branches merge by
    union, handlers start with an empty stack. this is a
    may-analysis: tainted means some path carries it."""

    def __init__(self, ctx, method):
        self.ctx = ctx
        self.m = method
        self.hits = []          # sink hits in this method
        self.return_origins = frozenset()
        self.calls = []         # (callee_key, arg_origin_sets)
        self.reflection = 0

    def run(self, param_sources):
        m = self.m
        if not m.code:
            return
        params, _ret = _desc_params(m.desc)
        locals0 = [EMPTY] * max(m.max_locals, 1)
        slot = 0
        if not m.flags & 0x0008:  # not static: this
            if slot < len(locals0):
                locals0[slot] = EMPTY
            slot += 1
        for i, p in enumerate(params):
            origins = {("param", i)}
            origins |= param_sources.get(i, set())
            if slot < len(locals0):
                locals0[slot] = (frozenset(origins), None, None)
            slot += 2 if p in ("J", "D") else 1
        by_pc = {ins[0]: ins for ins in m.insns}
        order = [ins[0] for ins in m.insns]
        next_pc = {order[i]: order[i + 1]
                   for i in range(len(order) - 1)}
        # leaders: entry, branch targets, handlers, and the
        # insn after any branch/return/switch. states live only
        # at leaders; inside a block we mutate in place instead
        # of copying locals+stack per instruction (that was the
        # whole cost on a 20k-class jar).
        leaders = {order[0]} if order else set()
        for pc, op, operand, targets, ref in m.insns:
            leaders.update(t for t in targets if t in by_pc)
            if (0x99 <= op <= 0xB1 or op in (0xAA, 0xAB, 0xBF)) \
                    and pc in next_pc:
                leaders.add(next_pc[pc])
        for h in m.handlers:
            if h["handler"] in by_pc:
                leaders.add(h["handler"])
        states = {}
        work = deque()
        if order:
            states[order[0]] = (tuple(locals0), ())
            work.append(order[0])
        for h in m.handlers:
            if h["handler"] in by_pc \
                    and h["handler"] not in states:
                states[h["handler"]] = (tuple(locals0), (EMPTY,))
                work.append(h["handler"])
        steps = 0
        cap = max(4000, len(m.insns) * 40)
        queued = set(work)
        while work and steps < cap:
            pc = work.popleft()
            queued.discard(pc)
            if pc not in states:
                continue
            locals_ = list(states[pc][0])
            stack = list(states[pc][1])
            while pc is not None and steps < cap:
                steps += 1
                ins = by_pc[pc]
                fall = next_pc.get(pc)
                succ = self._step(ins, locals_, stack, fall)
                if len(succ) == 1 and succ[0][0] == fall \
                        and fall is not None \
                        and fall not in leaders:
                    pc = fall
                    continue
                for target, t_locals, t_stack in succ:
                    if target is None or target not in by_pc:
                        continue
                    if target not in leaders:
                        # only reachable as fallthrough past a
                        # leader check above; treat as leader
                        leaders.add(target)
                    new = (tuple(t_locals), tuple(t_stack))
                    old = states.get(target)
                    if old is None:
                        states[target] = new
                        if target not in queued:
                            work.append(target)
                            queued.add(target)
                    else:
                        merged_locals = tuple(
                            _merge_val(a, b) for a, b in
                            zip(old[0], new[0]))
                        if len(old[1]) == len(new[1]):
                            merged_stack = tuple(
                                _merge_val(a, b) for a, b in
                                zip(old[1], new[1]))
                        else:
                            # heights should agree at merges;
                            # bad bytecode / handler seeding
                            # can break that, keep the taller
                            merged_stack = old[1] \
                                if len(old[1]) > len(new[1]) \
                                else new[1]
                        merged = (merged_locals, merged_stack)
                        if merged != old:
                            states[target] = merged
                            if target not in queued:
                                work.append(target)
                                queued.add(target)
                pc = None
        self.truncated = steps >= cap

    # stack helpers, tolerant of underflow (bad bytecode
    # shouldn't crash the audit)
    @staticmethod
    def _pop(stack):
        return stack.pop() if stack else EMPTY

    @classmethod
    def _popn(cls, stack, n):
        out = [cls._pop(stack) for _ in range(n)]
        out.reverse()
        return out

    def _step(self, ins, locals_, stack, fallthrough):
        pc, op, operand, targets, ref = ins
        m = self.m
        ctx = self.ctx

        def go(targets_=None):
            if targets_ is None:
                targets_ = [fallthrough] if fallthrough is not None \
                    else []
            # no copies: the caller copies when merging into a
            # leader state, and a lone fallthrough successor
            # just keeps mutating these lists
            return [(t, locals_, stack) for t in targets_]

        # constants
        if op == 0x01 or 0x02 <= op <= 0x0F:
            stack.append(EMPTY)
            return go()
        if op in (0x10, 0x11):
            stack.append(EMPTY)
            return go()
        if op in (0x12, 0x13, 0x14):
            if ref and ref[0] == "<const-string>":
                stack.append((frozenset(), ref[1], None))
            elif ref and ref[0] == "<const-class>":
                stack.append((frozenset(), ref[1], None))
            else:
                stack.append(EMPTY)
            return go()
        # loads
        load_idx = None
        if 0x15 <= op <= 0x19:
            load_idx = operand[0]
        elif 0x1A <= op <= 0x2D:
            load_idx = (op - 0x1A) % 4
        if load_idx is not None:
            stack.append(locals_[load_idx]
                         if load_idx < len(locals_) else EMPTY)
            return go()
        if 0x2E <= op <= 0x35:  # xaload
            _idx = self._pop(stack)
            arr = self._pop(stack)
            stack.append(arr)
            return go()
        # stores
        store_idx = None
        if 0x36 <= op <= 0x3A:
            store_idx = operand[0]
        elif 0x3B <= op <= 0x4E:
            store_idx = (op - 0x3B) % 4
        if store_idx is not None:
            val = self._pop(stack)
            if store_idx < len(locals_):
                locals_[store_idx] = val
            return go()
        if 0x4F <= op <= 0x56:  # xastore
            arr, _idx, val = self._popn(stack, 3)
            # the array usually also sits below (dup before the
            # store) or in a local; taint every copy of it.
            # element precision is still lost: reading any
            # element back gives the union.
            if arr[2] is not None and val[0]:
                self._taint_ident(locals_, stack, arr[2], val[0])
            return go()
        if op == 0x57:
            self._pop(stack)
            return go()
        if op == 0x58:
            self._popn(stack, 2)
            return go()
        if op == 0x59 and stack:
            stack.append(stack[-1])
            return go()
        if op == 0x5A and len(stack) >= 2:
            stack.insert(len(stack) - 2, stack[-1])
            return go()
        if op == 0x5B and len(stack) >= 3:
            stack.insert(len(stack) - 3, stack[-1])
            return go()
        if op == 0x5C:
            stack.extend(stack[-2:])
            return go()
        if op in (0x5D, 0x5E) and len(stack) >= 3:
            top = stack[-2:]
            at = len(stack) - (3 if op == 0x5D else 4)
            stack[at:at] = top
            return go()
        if op == 0x5F and len(stack) >= 2:
            stack[-1], stack[-2] = stack[-2], stack[-1]
            return go()
        if 0x60 <= op <= 0x73 or 0x78 <= op <= 0x83 \
                or 0x94 <= op <= 0x98:
            a, b = self._popn(stack, 2)
            stack.append((a[0] | b[0], None, None))
            return go()
        if 0x74 <= op <= 0x77 or 0x85 <= op <= 0x93:
            stack.append((self._pop(stack)[0], None, None))
            return go()
        if op == 0x84:  # iinc
            return go()
        if 0x99 <= op <= 0x9E or op in (0xC6, 0xC7):
            self._pop(stack)
            return go(targets + ([fallthrough]
                                 if fallthrough is not None else []))
        if 0x9F <= op <= 0xA6:
            self._popn(stack, 2)
            return go(targets + ([fallthrough]
                                 if fallthrough is not None else []))
        if op == 0xA7 or op == 0xC8:  # goto
            return go(targets)
        if op in (0xA8, 0xC9):  # jsr, legacy
            stack.append(EMPTY)
            return go(targets)
        if op == 0xA9:  # ret
            return []
        if op in (0xAA, 0xAB):
            self._pop(stack)
            return go(targets)
        if 0xAC <= op <= 0xB0:  # xreturn
            val = self._pop(stack)
            self.return_origins |= val[0]
            return []
        if op == 0xB1:
            return []
        if op in (0xB2, 0xB3, 0xB4, 0xB5):
            if ref:
                field_key = (ref[0], ref[1])
                if op == 0xB2:
                    stack.append(ctx.field_taint.get(field_key, EMPTY))
                elif op == 0xB3:
                    val = self._pop(stack)
                    old = ctx.field_taint.get(field_key, EMPTY)
                    new = _merge_val(
                        old, (val[0], val[1], None))
                    if new != old:
                        ctx.field_taint[field_key] = new
                        ctx.dirty = True
                elif op == 0xB4:
                    recv = self._pop(stack)
                    fv = ctx.field_taint.get(field_key, EMPTY)
                    stack.append((recv[0] | fv[0], fv[1], None))
                else:
                    val = self._pop(stack)
                    self._pop(stack)
                    old = ctx.field_taint.get(field_key, EMPTY)
                    new = _merge_val(
                        old, (val[0], val[1], None))
                    if new != old:
                        ctx.field_taint[field_key] = new
                        ctx.dirty = True
            else:
                if op in (0xB2,):
                    stack.append(EMPTY)
                elif op == 0xB4:
                    self._pop(stack)
                    stack.append(EMPTY)
                elif op == 0xB5:
                    self._popn(stack, 2)
                else:
                    self._pop(stack)
            return go()
        if op in (0xB6, 0xB7, 0xB8, 0xB9):
            return self._invoke(pc, op, ref, locals_, stack, go)
        if op == 0xBA:
            return self._invokedynamic(pc, ref, locals_, stack, go)
        if op == 0xBB:
            stack.append((frozenset(), None, pc))
            return go()
        if op == 0xBC:
            self._pop(stack)
            stack.append((frozenset(), None, pc))
            return go()
        if op == 0xBD:
            self._pop(stack)
            stack.append((frozenset(), None, pc))
            return go()
        if op == 0xBE:
            stack.append((self._pop(stack)[0], None, None))
            return go()
        if op == 0xBF:
            self._pop(stack)
            return []
        if op == 0xC0:
            return go()  # checkcast keeps the value
        if op == 0xC1:
            stack.append((self._pop(stack)[0], None, None))
            return go()
        if op in (0xC2, 0xC3):
            self._pop(stack)
            return go()
        if op == 0xC4:  # wide
            sub = operand[0]
            idx = struct.unpack(">H", operand[1:3])[0]
            if 0x15 <= sub <= 0x19:
                stack.append(locals_[idx]
                             if idx < len(locals_) else EMPTY)
            elif 0x36 <= sub <= 0x3A:
                val = self._pop(stack)
                if idx < len(locals_):
                    locals_[idx] = val
            elif sub == 0xA9:
                return []
            return go()
        if op == 0xC5:
            dims = operand[2] if len(operand) > 2 else 1
            vals = self._popn(stack, dims)
            origins = frozenset().union(
                *[v[0] for v in vals]) if vals else frozenset()
            stack.append((origins, None, pc))
            return go()
        # unknown / nop: leave the stack alone
        return go()

    @staticmethod
    def _taint_ident(locals_, stack, ident, origins):
        for i, v in enumerate(stack):
            if v[2] == ident:
                stack[i] = (v[0] | origins, v[1], v[2])
        for i, v in enumerate(locals_):
            if v[2] == ident:
                locals_[i] = (v[0] | origins, v[1], v[2])

    def _line(self, pc):
        line = None
        for start, ln in self.m.line_table:
            if start <= pc:
                line = ln
            else:
                break
        return line

    def _invoke(self, pc, op, ref, locals_, stack, go):
        ctx = self.ctx
        if not ref:
            return go()
        owner, name, desc = ref
        params, ret = _desc_params(desc)
        args = self._popn(stack, len(params))
        receiver = None
        if op != 0xB8:
            receiver = self._pop(stack)
        # sink?
        sink = _sink_for(owner, name)
        weak = None
        if owner == "java/security/MessageDigest" \
                and name == "getInstance" and args \
                and args[0][1] in WEAK_DIGESTS:
            weak = ("medium", "weak crypto", "args")
        if owner == "javax/crypto/Cipher" and name == "getInstance" \
                and args and args[0][1]:
            alg = args[0][1].upper()
            if alg.startswith(WEAK_CIPHERS) or "/ECB/" in alg \
                    or alg.endswith("/ECB"):
                weak = ("medium", "weak crypto", "args")
        sink = sink or weak
        if sink:
            sev, cat, relevant = sink
            vals = []
            if relevant in ("args", "both"):
                vals += args
            if relevant in ("receiver", "both") \
                    and receiver is not None:
                vals.append(receiver)
            origins = frozenset().union(
                *[v[0] for v in vals]) if vals else frozenset()
            consts = [v[1] for v in vals if v[1] is not None]
            self.hits.append({
                "sink": f"{owner.replace('/', '.')}.{name}",
                "descriptor": desc, "severity": sev,
                "category": cat, "pc": pc, "line": self._line(pc),
                "origins": origins,
                "constant": bool(vals) and not origins
                and len(consts) == len(vals),
                "holder": self.m.key()})
        if name in ("forName", "loadClass") or \
                owner.startswith("java/lang/reflect/"):
            self.reflection += 1
        # source?
        label = _source_label(owner, name)
        # string plumbing propagates taint through the return
        result = None
        if label:
            result = (frozenset({label}), None, None)
        elif owner == "java/lang/StringBuilder" \
                or owner == "java/lang/StringBuffer":
            if name == "append" and receiver is not None:
                origins = receiver[0] | (args[0][0] if args
                                         else frozenset())
                const = None
                if receiver[1] is not None and args \
                        and args[0][1] is not None:
                    const = receiver[1] + args[0][1]
                elif receiver[1] is not None and not args:
                    const = receiver[1]
                result = (origins, const, receiver[2])
            elif name == "toString" and receiver is not None:
                result = (receiver[0], receiver[1], None)
            elif name == "<init>":
                result = None
        elif owner == "java/lang/String" and name in (
                "concat", "format", "join", "valueOf", "trim",
                "toLowerCase", "toUpperCase", "substring",
                "replace", "replaceAll", "split", "getBytes",
                "toString"):
            vals = ([receiver] if receiver else []) + args
            origins = frozenset().union(
                *[v[0] for v in vals]) if vals else frozenset()
            const = None
            if name == "concat" and receiver and args \
                    and receiver[1] is not None \
                    and args[0][1] is not None:
                const = receiver[1] + args[0][1]
            result = (origins, const, None)
        elif owner in ("java/util/Objects",) and name in (
                "requireNonNull", "toString"):
            vals = args[:1]
            result = vals[0] if vals else EMPTY
        if name == "<init>" and receiver is not None \
                and receiver[2] is not None:
            # new ProcessBuilder(cmd).start(): the object the
            # constructor filled is the one start() reads
            origins = frozenset().union(
                *[a[0] for a in args]) if args else frozenset()
            if origins:
                self._taint_ident(locals_, stack, receiver[2],
                                  origins)
        if owner in ("java/util/Arrays", "java/util/List",
                     "java/util/Collections") and name in (
                "asList", "of", "singletonList", "unmodifiableList"):
            origins = frozenset().union(
                *[a[0] for a in args]) if args else frozenset()
            result = (origins, None, None)
        # internal callee: summary + param taint propagation
        callees = ctx.resolve(owner, name, desc,
                              virtual=op in (0xB6, 0xB9))
        for callee in callees:
            self.calls.append(
                (callee, [a[0] for a in args]))
            for i, a in enumerate(args):
                srcs = {o for o in a[0] if isinstance(o, str)}
                if srcs and not srcs <= ctx.param_taint[callee][i]:
                    ctx.param_taint[callee][i] |= srcs
                    ctx.dirty = True
        if result is None and callees:
            origins = set()
            for callee in callees:
                for o in ctx.summaries.get(callee, frozenset()):
                    if isinstance(o, tuple) and o[0] == "param":
                        if o[1] < len(args):
                            origins |= args[o[1]][0]
                    else:
                        origins.add(o)
            result = (frozenset(origins), None, None)
        if ret != "V":
            stack.append(result if result is not None else EMPTY)
        return go()

    def _invokedynamic(self, pc, ref, locals_, stack, go):
        ctx = self.ctx
        if not ref:
            return go()
        _tag, name, desc, bsm_idx = ref
        params, ret = _desc_params(desc or "()V")
        args = self._popn(stack, len(params))
        cls = ctx.classes.get(self.m.owner)
        bsm = None
        if cls and bsm_idx is not None \
                and 0 <= bsm_idx < len(cls.bootstrap):
            bsm = cls.bootstrap[bsm_idx]
        result = EMPTY
        if bsm and bsm["handle"] and bsm["handle"][1]:
            b_owner, b_name, _b_desc = bsm["handle"][1]
            if b_owner == "java/lang/invoke/StringConcatFactory":
                origins = frozenset().union(
                    *[a[0] for a in args]) if args else frozenset()
                const = None
                recipe = None
                for kind, val in bsm["args"]:
                    if kind == "string":
                        recipe = val
                        break
                if recipe is not None and all(
                        a[1] is not None for a in args):
                    const = recipe
                    for a in args:
                        const = const.replace("\x01", a[1], 1)
                    const = const.replace("\x02", "")
                result = (origins, const, None)
            elif b_owner == "java/lang/invoke/LambdaMetafactory":
                # captured values flow into the lambda body's
                # first parameters. the body itself is a call
                # graph edge, recorded in ctx.edges.
                impl = None
                for arg in bsm["args"]:
                    if arg[0] == "handle" and arg[2]:
                        impl = arg[2]
                        break
                if impl:
                    for callee in ctx.resolve(
                            impl[0], impl[1], impl[2],
                            virtual=False):
                        self.calls.append(
                            (callee, [a[0] for a in args]))
                        for i, a in enumerate(args):
                            srcs = {o for o in a[0]
                                    if isinstance(o, str)}
                            if srcs and not srcs <= \
                                    ctx.param_taint[callee][i]:
                                ctx.param_taint[callee][i] |= srcs
                                ctx.dirty = True
                result = EMPTY
            else:
                ctx.indy_other += 1
                origins = frozenset().union(
                    *[a[0] for a in args]) if args else frozenset()
                result = (origins, None, None)
        if ret != "V":
            stack.append(result)
        return go()


class _Ctx:
    def __init__(self, classes):
        self.classes = classes          # name -> _Class
        self.methods = {}               # key -> _Method
        self.children = defaultdict(set)
        for cls in classes.values():
            for m in cls.methods:
                self.methods[m.key()] = m
            if cls.super:
                self.children[cls.super].add(cls.name)
            for iface in cls.interfaces:
                self.children[iface].add(cls.name)
        self.param_taint = defaultdict(lambda: defaultdict(set))
        self.summaries = {}
        self.field_taint = {}
        self.indy_other = 0
        self.capped_dispatch = 0
        self._resolve_cache = {}
        self.dirty = False
        self._desc_cache = {}

    def _ancestors(self, name):
        seen, out, queue = set(), [], deque([name])
        while queue:
            cur = queue.popleft()
            if cur in seen:
                continue
            seen.add(cur)
            out.append(cur)
            cls = self.classes.get(cur)
            if cls:
                if cls.super:
                    queue.append(cls.super)
                queue.extend(cls.interfaces)
        return out

    def _descendants(self, name):
        seen, out, queue = set(), [], deque([name])
        while queue:
            cur = queue.popleft()
            if cur in seen:
                continue
            seen.add(cur)
            out.append(cur)
            queue.extend(self.children.get(cur, ()))
        return out

    def resolve(self, owner, name, desc, virtual=False):
        cache_key = (owner, name, desc, virtual)
        if cache_key in self._resolve_cache:
            return self._resolve_cache[cache_key]
        found = []
        if (owner, name, desc) in self.methods:
            found = [(owner, name, desc)]
        else:
            # walk up: the ref may name a subclass that
            # inherits the method
            for anc in self._ancestors(owner)[1:]:
                if (anc, name, desc) in self.methods:
                    found = [(anc, name, desc)]
                    break
        if virtual and owner in self.children:
            if owner not in self._desc_cache:
                self._desc_cache[owner] = self._descendants(owner)
            impls = []
            for sub in self._desc_cache[owner]:
                key = (sub, name, desc)
                if key in self.methods:
                    m = self.methods[key]
                    if not m.flags & 0x0400:  # not abstract
                        impls.append(key)
            if len(impls) > DISPATCH_CAP:
                self.capped_dispatch += 1
            elif impls:
                found = impls
        self._resolve_cache[cache_key] = found
        return found

    def call_edges(self, method):
        edges = set()
        for pc, op, operand, targets, ref in method.insns:
            if op in (0xB6, 0xB7, 0xB8, 0xB9) and ref:
                for callee in self.resolve(
                        ref[0], ref[1], ref[2],
                        virtual=op in (0xB6, 0xB9)):
                    edges.add(callee)
            elif op == 0xBA and ref:
                cls = self.classes.get(method.owner)
                bsm_idx = ref[3]
                if cls and bsm_idx is not None \
                        and 0 <= bsm_idx < len(cls.bootstrap):
                    bsm = cls.bootstrap[bsm_idx]
                    if bsm["handle"] and bsm["handle"][1] \
                            and bsm["handle"][1][0] == \
                            "java/lang/invoke/LambdaMetafactory":
                        for arg in bsm["args"]:
                            if arg[0] == "handle" and arg[2]:
                                for callee in self.resolve(
                                        arg[2][0], arg[2][1],
                                        arg[2][2], virtual=False):
                                    edges.add(callee)
        return edges


# --- entries / endpoints ---------------------------------------
MAPPING_ANN = {
    "Lorg/springframework/web/bind/annotation/RequestMapping;":
        "ANY",
    "Lorg/springframework/web/bind/annotation/GetMapping;": "GET",
    "Lorg/springframework/web/bind/annotation/PostMapping;": "POST",
    "Lorg/springframework/web/bind/annotation/PutMapping;": "PUT",
    "Lorg/springframework/web/bind/annotation/DeleteMapping;":
        "DELETE",
    "Lorg/springframework/web/bind/annotation/PatchMapping;":
        "PATCH",
}
JAXRS_ANN = {"Ljakarta/ws/rs/GET;": "GET",
             "Ljakarta/ws/rs/POST;": "POST",
             "Ljakarta/ws/rs/PUT;": "PUT",
             "Ljakarta/ws/rs/DELETE;": "DELETE",
             "Ljakarta/ws/rs/PATCH;": "PATCH",
             "Ljavax/ws/rs/GET;": "GET", "Ljavax/ws/rs/POST;": "POST",
             "Ljavax/ws/rs/PUT;": "PUT",
             "Ljavax/ws/rs/DELETE;": "DELETE",
             "Ljavax/ws/rs/PATCH;": "PATCH"}
CONTROLLER_ANN = {
    "Lorg/springframework/web/bind/annotation/RestController;",
    "Lorg/springframework/stereotype/Controller;",
    "Lorg/springframework/web/bind/annotation/ControllerAdvice;",
}
SERVLET_SUPERS = {"javax/servlet/http/HttpServlet",
                  "jakarta/servlet/http/HttpServlet",
                  "javax/servlet/GenericServlet",
                  "jakarta/servlet/GenericServlet"}


def _ann_paths(vals):
    paths = []
    for key in ("value", "path", "urlPatterns"):
        v = vals.get(key)
        if isinstance(v, str):
            paths.append(v)
        elif isinstance(v, list):
            paths.extend(x for x in v if isinstance(x, str))
    return paths


def _join_path(prefix, path):
    if not prefix:
        return path or "/"
    if not path:
        return prefix
    return prefix.rstrip("/") + "/" + path.lstrip("/")


def _find_entries(ctx, manifest, services, web_xml):
    """entries: method key -> (kind, {param_index: {labels}})"""
    entries = {}
    endpoints = []

    def add(key, kind, param_sources=None):
        if key not in ctx.methods:
            return
        if key in entries:
            old_kind, old_src = entries[key]
            merged = dict(old_src)
            for i, labels in (param_sources or {}).items():
                merged.setdefault(i, set()).update(labels)
            entries[key] = (old_kind, merged)
        else:
            entries[key] = (kind, dict(param_sources or {}))

    main_class = (manifest.get("Start-Class")
                  or manifest.get("Main-Class") or "").replace(
                      ".", "/")
    for cls in ctx.classes.values():
        for m in cls.methods:
            if m.name == "main" and m.flags & 0x0009 == 0x0009 \
                    and m.desc == "([Ljava/lang/String;)V":
                kind = "main" if cls.name == main_class \
                    else "main (not manifest)"
                add(m.key(), kind, {0: {"command line args"}})
        # servlets: superclass chain or @WebServlet
        supers = set(ctx._ancestors(cls.name))
        is_servlet = bool(supers & SERVLET_SUPERS) or any(
            a.endswith("servlet/annotation/WebServlet;")
            for a in cls.annotations)
        if is_servlet:
            for m in cls.methods:
                if m.name in ("doGet", "doPost", "doPut", "doDelete",
                              "doPatch", "service", "init"):
                    params, _ = _desc_params(m.desc)
                    src = {i: {"http request"}
                           for i in range(len(params))}
                    add(m.key(), "servlet", src)
            for ann, vals in cls.annotations.items():
                if ann.endswith("servlet/annotation/WebServlet;"):
                    for p in _ann_paths(vals) or ["?"]:
                        endpoints.append({
                            "method": "ANY", "path": p,
                            "handler": cls.label(),
                            "via": "@WebServlet"})
        # spring / jax-rs
        class_prefix = ""
        for ann, vals in cls.annotations.items():
            if ann in MAPPING_ANN or ann.endswith("/Path;"):
                paths = _ann_paths(vals)
                if paths:
                    class_prefix = paths[0]
        is_controller = bool(set(cls.annotations) & CONTROLLER_ANN) \
            or bool(class_prefix)
        for m in cls.methods:
            for ann, vals in m.annotations.items():
                http = MAPPING_ANN.get(ann) or JAXRS_ANN.get(ann)
                if ann.endswith("/Path;") and not http:
                    http = "ANY"
                if http:
                    paths = _ann_paths(vals) or [""]
                    # spring method= attribute narrows ANY
                    meth_attr = vals.get("method")
                    if isinstance(meth_attr, list) and meth_attr:
                        http = str(meth_attr[0])
                    elif isinstance(meth_attr, str):
                        http = meth_attr
                    for p in paths:
                        endpoints.append({
                            "method": http,
                            "path": _join_path(class_prefix, p),
                            "handler": m.label(),
                            "via": ann[1:-1].split("/")[-1]})
                    params, _ = _desc_params(m.desc)
                    src = {i: {"web request parameter"}
                           for i in range(len(params))}
                    add(m.key(), "web handler", src)
                elif ann.endswith("scheduling/annotation/Scheduled;"):
                    add(m.key(), "scheduled")
                elif ann.endswith("jms/annotation/JmsListener;") \
                        or ann.endswith(
                            "kafka/annotation/KafkaListener;") \
                        or ann.endswith(
                            "amqp/rabbit/annotation/RabbitListener;"):
                    params, _ = _desc_params(m.desc)
                    src = {i: {"message payload"}
                           for i in range(len(params))}
                    add(m.key(), "message listener", src)
    # service providers: constructors + public methods are the
    # surface, but that can be everything. constructors only,
    # the rest shows up via call graph from there or not at all,
    # and the report says so.
    for svc, providers in services.items():
        for provider in providers:
            pname = provider.replace(".", "/")
            cls = ctx.classes.get(pname)
            if cls:
                for m in cls.methods:
                    if m.name == "<init>":
                        add(m.key(), f"service provider ({svc})")
    # web.xml servlets
    for servlet in web_xml.get("servlets", []):
        cname = (servlet.get("class") or "").replace(".", "/")
        cls = ctx.classes.get(cname)
        if cls:
            for m in cls.methods:
                if m.name in ("doGet", "doPost", "doPut", "doDelete",
                              "service", "init"):
                    params, _ = _desc_params(m.desc)
                    add(m.key(), "servlet (web.xml)",
                        {i: {"http request"}
                         for i in range(len(params))})
        for p in servlet.get("url_patterns", []):
            endpoints.append({"method": "ANY", "path": p,
                              "handler": servlet.get("class"),
                              "via": "web.xml"})
    return entries, endpoints


# --- container -------------------------------------------------
def _parse_manifest(raw):
    text = raw.decode("utf-8", "replace")
    # continuation lines start with one space
    text = re.sub(r"\r?\n ", "", text)
    main = {}
    sections = []
    current = main
    for line in re.split(r"\r?\n", text):
        if not line.strip():
            if current is not main and current:
                sections.append(current)
            current = {}
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            current[k.strip()] = v.strip()
    if current and current is not main:
        sections.append(current)
    return main, sections


def _parse_web_xml(raw):
    text = raw.decode("utf-8", "replace")
    # regex, not an xml parser: web.xml is untrusted and
    # ElementTree + entities is a bad afternoon
    servlets = {}
    for block in re.findall(r"<servlet>(.*?)</servlet>", text,
                            re.S | re.I):
        name = re.search(r"<servlet-name>\s*([^<]+)", block, re.I)
        cls = re.search(r"<servlet-class>\s*([^<]+)", block, re.I)
        if name:
            servlets[name.group(1).strip()] = {
                "name": name.group(1).strip(),
                "class": cls.group(1).strip() if cls else None,
                "url_patterns": []}
    for block in re.findall(r"<servlet-mapping>(.*?)"
                            r"</servlet-mapping>", text, re.S | re.I):
        name = re.search(r"<servlet-name>\s*([^<]+)", block, re.I)
        patterns = [p.strip() for p in re.findall(
            r"<url-pattern>\s*([^<]+)", block, re.I)]
        if name and name.group(1).strip() in servlets:
            servlets[name.group(1).strip()]["url_patterns"] \
                .extend(patterns)
    filters = []
    for block in re.findall(r"<filter>(.*?)</filter>", text,
                            re.S | re.I):
        cls = re.search(r"<filter-class>\s*([^<]+)", block, re.I)
        if cls:
            filters.append(cls.group(1).strip())
    return {"servlets": list(servlets.values()), "filters": filters}


def _scan_secrets(text, where, out, urls):
    for u in URL_RE.findall(text):
        urls.add(u[:200])
    for kind, pattern in SECRET_RES:
        for match in pattern.finditer(text):
            value = match.group(0)
            out.append({"type": kind, "where": where,
                        "preview": value[:4] + "…",
                        "length": len(value)})


class _Collector:
    def __init__(self):
        self.classes = {}       # name -> _Class, first wins
        self.duplicates = []
        self.warnings = []
        self.class_bytes = 0
        self.truncated = False

    def add_class(self, data, origin):
        if len(self.classes) >= MAX_CLASSES \
                or self.class_bytes > MAX_TOTAL_CLASS_BYTES:
            self.truncated = True
            return
        self.class_bytes += len(data)
        try:
            cls = parse_class(data, origin=origin)
        except (JvmError, struct.error, IndexError) as e:
            self.warnings.append(f"{origin}: {e}")
            return
        if cls.name in self.classes:
            self.duplicates.append({
                "class": cls.label(), "kept": self.classes[cls.name]
                .origin, "shadowed": origin})
            return
        self.classes[cls.name] = cls


def _walk_zip(zf, prefix, depth, out, collector):
    infos = zf.infolist()
    if len(infos) > MAX_ENTRIES:
        out["warnings"].append(
            f"{prefix or 'archive'}: {len(infos)} entries, "
            f"scanning first {MAX_ENTRIES}")
        infos = infos[:MAX_ENTRIES]
    # classpath-ish order: app classes before nested libs
    def rank(info):
        n = info.filename
        if n.startswith(("WEB-INF/classes/", "BOOT-INF/classes/")):
            return 0
        if n.endswith(".jar") or n.endswith(".war"):
            return 2
        return 1
    infos = sorted(infos, key=rank)
    for info in infos:
        name = info.filename
        full = f"{prefix}{name}"
        if info.is_dir():
            continue
        out["entries_total"] += 1
        out["uncompressed_total"] += info.file_size
        if name.startswith("/") or ".." in name.split("/"):
            out["findings"].append({
                "severity": "medium", "kind": "traversal entry",
                "detail": full})
        if info.file_size > 0 and info.compress_size > 0 \
                and info.file_size / max(info.compress_size, 1) \
                > 200 and info.file_size > 10 * 1024 * 1024:
            out["findings"].append({
                "severity": "medium", "kind": "zip bomb shape",
                "detail": f"{full}: {info.file_size}b from "
                          f"{info.compress_size}b"})
        low = name.lower()
        ext = low.rsplit(".", 1)[-1] if "." in low else ""
        out["extensions"][ext or "(none)"] += 1
        if name == "META-INF/MANIFEST.MF" and depth == 0:
            try:
                main, sections = _parse_manifest(
                    zf.read(info)[:1024 * 1024])
                out["manifest"] = main
                out["manifest_sections"] = len(sections)
            except Exception as e:
                out["warnings"].append(f"manifest: {e}")
            continue
        if re.match(r"META-INF/[^/]+\.(SF|RSA|DSA|EC)$", name):
            out["signature_files"].append(full)
            continue
        if name.startswith("META-INF/services/") \
                and not name.endswith("/"):
            try:
                text = zf.read(info)[:65536].decode(
                    "utf-8", "replace")
                providers = [ln.split("#")[0].strip()
                             for ln in text.splitlines()
                             if ln.split("#")[0].strip()]
                svc = name.rsplit("/", 1)[-1]
                out["services"].setdefault(svc, []).extend(providers)
            except Exception:
                pass
            continue
        if name.endswith("pom.properties") \
                and "META-INF/maven/" in name:
            try:
                text = zf.read(info)[:65536].decode(
                    "utf-8", "replace")
                props = dict(
                    ln.split("=", 1) for ln in text.splitlines()
                    if "=" in ln and not ln.startswith("#"))
                out["dependencies"].append({
                    "group": props.get("groupId"),
                    "artifact": props.get("artifactId"),
                    "version": props.get("version"),
                    "from": full})
            except Exception:
                pass
            continue
        if name.endswith("WEB-INF/web.xml") and depth == 0:
            try:
                out["web_xml"] = _parse_web_xml(
                    zf.read(info)[:2 * 1024 * 1024])
            except Exception as e:
                out["warnings"].append(f"web.xml: {e}")
            continue
        if re.match(r"META-INF/versions/\d+/", name):
            out["multi_release_classes"] += 1
            continue
        if low.endswith(".class"):
            if info.file_size > MAX_CLASS_BYTES:
                out["warnings"].append(
                    f"{full}: class too big, skipped")
                continue
            try:
                collector.add_class(zf.read(info), full)
            except Exception as e:
                out["warnings"].append(f"{full}: {e}")
            continue
        if low.endswith((".jar", ".war", ".ear")):
            out["nested"].append({"path": full,
                                  "size": info.file_size})
            if depth >= 2 or len(out["nested"]) > MAX_NESTED \
                    or info.file_size > MAX_NESTED_BYTES:
                out["warnings"].append(
                    f"{full}: nested archive not opened "
                    f"(depth/count/size cap)")
                continue
            try:
                blob = zf.read(info)
                with zipfile.ZipFile(io.BytesIO(blob)) as inner:
                    _walk_zip(inner, full + "!/", depth + 1,
                              out, collector)
            except Exception as e:
                out["warnings"].append(f"{full}: {e}")
            continue
        if low.endswith((".so", ".dll", ".dylib", ".jnilib")):
            out["native_libs"].append({"path": full,
                                       "size": info.file_size})
            continue
        if ext in ("properties", "yml", "yaml", "xml", "json",
                   "conf", "config", "txt", "ini") \
                and info.file_size <= 512 * 1024 \
                and out["resource_text_scanned"] < 200:
            try:
                text = zf.read(info).decode("utf-8", "replace")
                out["resource_text_scanned"] += 1
                _scan_secrets(text, full, out["secrets"],
                              out["_urls"])
                if ext in ("properties", "yml", "yaml"):
                    out["config_files"].append(full)
            except Exception:
                pass


def analyze_jar(path, limit=100):
    p = Path(path)
    out = {
        "name": p.name, "path": str(p), "kind": None,
        "size": 0, "entries_total": 0, "uncompressed_total": 0,
        "manifest": {}, "manifest_sections": 0,
        "signature_files": [], "signed": False,
        "services": {}, "dependencies": [], "nested": [],
        "native_libs": [], "config_files": [],
        "resource_text_scanned": 0, "multi_release_classes": 0,
        "extensions": Counter(), "web_xml": {"servlets": [],
                                             "filters": []},
        "secrets": [], "_urls": set(), "findings": [],
        "warnings": [], "error": None,
    }
    collector = _Collector()
    try:
        out["size"] = p.stat().st_size
        if out["size"] > MAX_FILE:
            out["error"] = "file too big"
            return _finish(out, collector, limit)
        with open(p, "rb") as fh:
            head = fh.read(4)
        if head == b"\xca\xfe\xba\xbe":
            out["kind"] = "class"
            collector.add_class(p.read_bytes(), p.name)
        elif zipfile.is_zipfile(p):
            suffix = p.suffix.lower()
            out["kind"] = {".jar": "jar", ".war": "war",
                           ".ear": "ear"}.get(suffix, "jar-like zip")
            with zipfile.ZipFile(p) as zf:
                _walk_zip(zf, "", 0, out, collector)
        else:
            out["error"] = "not a jar/war/ear or .class file"
            return _finish(out, collector, limit)
    except (OSError, zipfile.BadZipFile, RuntimeError,
            NotImplementedError, EOFError, zlib.error,
            lzma.LZMAError) as e:
        out["error"] = str(e)
        return _finish(out, collector, limit)
    out["warnings"].extend(collector.warnings[:50])
    if len(collector.warnings) > 50:
        out["warnings"].append(
            f"... and {len(collector.warnings) - 50} more "
            f"unparseable classes")
    if collector.truncated:
        out["warnings"].append(
            f"class cap hit ({MAX_CLASSES} classes / "
            f"{MAX_TOTAL_CLASS_BYTES // 1048576}mb), "
            f"the rest was not analyzed")
    return _finish(out, collector, limit)


def _finish(out, collector, limit):
    classes = collector.classes
    out["signed"] = any(s.endswith(".SF")
                        for s in out["signature_files"])
    urls = out.pop("_urls")
    ctx = _Ctx(classes)
    manifest = out["manifest"]
    entries, endpoints = _find_entries(
        ctx, manifest, out["services"], out["web_xml"])

    # call graph + reachability
    edges = {}
    for key, m in ctx.methods.items():
        if m.code:
            edges[key] = ctx.call_edges(m)
    reachable = {}
    queue = deque()
    for key, (kind, _src) in entries.items():
        if key not in reachable:
            reachable[key] = (key, kind, [key])
            queue.append(key)
    while queue:
        cur = queue.popleft()
        entry_key, kind, path = reachable[cur]
        for callee in edges.get(cur, ()):
            if callee not in reachable:
                reachable[callee] = (entry_key, kind, path + [callee])
                queue.append(callee)

    # simulate: reachable methods, or everything when there is
    # no entry (library jar: still want source->sink inside a
    # method). rounds until param taint / summaries / fields
    # stop moving, capped.
    if entries:
        sim_keys = [k for k in reachable if ctx.methods[k].code]
    else:
        sim_keys = [k for k, m in ctx.methods.items() if m.code]
    total_insns = sum(len(ctx.methods[k].insns) for k in sim_keys)
    sim_truncated = False
    if total_insns > 4_000_000:
        sim_keys = sim_keys[:20000]
        sim_truncated = True
    for key, (_kind, src) in entries.items():
        for i, labels in src.items():
            ctx.param_taint[key][i] |= labels
    hits = {}
    reflection_total = 0
    rounds = 0
    max_rounds = 6 if len(sim_keys) <= 8000 else 3
    for rounds in range(1, max_rounds + 1):
        ctx.dirty = False
        hits = {}
        reflection_total = 0
        for key in sim_keys:
            sim = _Sim(ctx, ctx.methods[key])
            sim.run({i: set(v) for i, v in
                     ctx.param_taint[key].items()})
            if ctx.summaries.get(key) != sim.return_origins:
                ctx.summaries[key] = sim.return_origins
                ctx.dirty = True
            reflection_total += sim.reflection
            for hit in sim.hits:
                dedup = (key, hit["pc"], hit["sink"])
                old = hits.get(dedup)
                if old is None or len(hit["origins"]) \
                        > len(old["origins"]):
                    hits[dedup] = hit
        if not ctx.dirty:
            break

    # sink hits in methods nobody simulated (unreachable):
    # scan-only, taint unknown, labelled as such
    simulated = set(sim_keys)
    for key, m in ctx.methods.items():
        if key in simulated or not m.code:
            continue
        for pc, op, operand, targets, ref in m.insns:
            if op in (0xB6, 0xB7, 0xB8, 0xB9) and ref:
                sink = _sink_for(ref[0], ref[1])
                if sink:
                    sev, cat, _rel = sink
                    hits.setdefault((key, pc, ref[0] + "." + ref[1]),
                                    {
                        "sink": f"{ref[0].replace('/', '.')}"
                                f".{ref[1]}",
                        "descriptor": ref[2], "severity": sev,
                        "category": cat, "pc": pc, "line": None,
                        "origins": frozenset(), "constant": False,
                        "holder": key, "not_simulated": True})

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1,
                "info": 0}
    paths = []
    unreachable = []
    for hit in hits.values():
        holder = hit["holder"]
        sources = sorted(o for o in hit["origins"]
                         if isinstance(o, str))
        params = sorted(o[1] for o in hit["origins"]
                        if isinstance(o, tuple))
        row = {
            "sink": hit["sink"], "category": hit["category"],
            "severity": hit["severity"],
            "holder": ctx.methods[holder].label(),
            "holder_descriptor": ctx.methods[holder].desc,
            "pc": hit["pc"], "line": hit["line"],
            "tainted": bool(sources), "sources": sources,
            "from_params": params, "constant": hit["constant"],
        }
        if holder in reachable:
            entry_key, kind, path = reachable[holder]
            row["entry"] = ctx.methods[entry_key].label()
            row["entry_kind"] = kind
            row["path"] = [ctx.methods[k].label() for k in path]
            paths.append(row)
        else:
            row["not_simulated"] = bool(hit.get("not_simulated"))
            unreachable.append(row)
    paths.sort(key=lambda r: (not r["tainted"],
                              -sev_rank[r["severity"]], r["sink"]))
    unreachable.sort(key=lambda r: (-sev_rank[r["severity"]],
                                    r["sink"]))

    # strings: urls + secrets from constant pools
    all_strings = []
    for cls in classes.values():
        all_strings.extend(cls.cp_strings)
    secret_rows = list(out["secrets"])
    for cls in classes.values():
        for s in cls.cp_strings:
            for u in URL_RE.findall(s):
                urls.add(u[:200])
            for kind, pattern in SECRET_RES:
                match = pattern.search(s)
                if match:
                    secret_rows.append({
                        "type": kind,
                        "where": f"{cls.label()} (constant pool)",
                        "preview": match.group(0)[:4] + "…",
                        "length": len(match.group(0))})
    # dedupe secrets by type+where+preview
    seen = set()
    deduped = []
    for row in secret_rows:
        k = (row["type"], row["where"], row["preview"])
        if k not in seen:
            seen.add(k)
            deduped.append(row)

    versions = Counter()
    packages = Counter()
    short_names = 0
    native_methods = []
    decode_failures = 0
    for cls in classes.values():
        versions[JAVA_VERSIONS.get(cls.major,
                                   f"major {cls.major}")
                 + (" preview" if cls.minor == 0xFFFF else "")] += 1
        pkg = cls.name.rsplit("/", 1)[0] if "/" in cls.name \
            else "(default)"
        packages[pkg.replace("/", ".")] += 1
        simple = cls.name.rsplit("/", 1)[-1].split("$")[-1]
        if len(simple) <= 2:
            short_names += 1
        for m in cls.methods:
            if m.flags & 0x0100:
                native_methods.append(m.label())
            if m.code and not m.decode_ok:
                decode_failures += 1

    module = None
    for cls in classes.values():
        if cls.module:
            module = cls.module
            break

    findings = list(out["findings"])
    for row in paths:
        if row["tainted"] and sev_rank[row["severity"]] >= 3:
            findings.append({
                "severity": row["severity"],
                "kind": f"tainted {row['category']}",
                "detail": f"{row['entry']} -> {row['sink']} "
                          f"(data from {', '.join(row['sources'])})"})
    if collector.duplicates:
        findings.append({
            "severity": "low", "kind": "duplicate classes",
            "detail": f"{len(collector.duplicates)} classes "
                      f"shadowed by an earlier copy"})
    if deduped:
        findings.append({
            "severity": "medium", "kind": "secret-shaped strings",
            "detail": f"{len(deduped)} found, values redacted"})
    findings.sort(key=lambda f: -sev_rank.get(f["severity"], 0))

    blind = [
        "reflection / invokedynamic (non-lambda) call sites are "
        "counted, paths through them are invisible",
        "taint is a may-analysis over the operand stack: "
        "branches merge, array elements share one taint "
        "union per array, fields are "
        "one taint bucket per field across all instances",
        "virtual dispatch follows overrides present in the "
        f"archive (cap {DISPATCH_CAP}); library supertypes "
        "outside the archive are not resolved",
        "annotation endpoints are matched by annotation name; "
        "frameworks that register routes in code are invisible",
        "signature presence is reported, jar signatures are "
        "not cryptographically verified",
    ]
    if out["services"]:
        blind.append(
            "service providers are entered at their "
            "constructors only; provider methods the framework "
            "calls later are not entries")
    if not entries:
        blind.append(
            "no entry point found (library?): every method was "
            "simulated, but nothing is labelled reachable")
    if decode_failures:
        blind.append(
            f"{decode_failures} methods had bytecode the linear "
            f"decoder could not finish; their tails are invisible")
    if sim_truncated:
        blind.append("simulation capped by size; some methods "
                     "were scan-only")

    out.update({
        "counts": {
            "classes": len(classes),
            "methods": len(ctx.methods),
            "fields": sum(len(c.fields) for c in classes.values()),
            "entries": len(entries),
            "reachable_methods": len(reachable),
            "simulated_methods": len(sim_keys),
            "simulation_rounds": rounds,
            "strings": len(all_strings),
            "duplicate_classes": len(collector.duplicates),
            "nested_archives": len(out["nested"]),
            "dependencies": len(out["dependencies"]),
            "endpoints": len(endpoints),
            "reflection_sites": reflection_total,
            "invokedynamic_other": ctx.indy_other,
            "capped_dispatch": ctx.capped_dispatch,
            "native_methods": len(native_methods),
        },
        "java_versions": dict(versions.most_common()),
        "top_packages": [{"package": p, "classes": n}
                         for p, n in packages.most_common(15)],
        "short_class_name_pct": round(
            100 * short_names / len(classes), 1) if classes else 0,
        "module": module,
        "main_class": manifest.get("Main-Class"),
        "start_class": manifest.get("Start-Class"),
        "entries": [{"method": ctx.methods[k].label(),
                     "kind": kind}
                    for k, (kind, _s) in
                    list(entries.items())[:limit]],
        "endpoints": endpoints[:limit],
        "endpoints_total": len(endpoints),
        "paths": paths[:limit],
        "paths_total": len(paths),
        "tainted_total": sum(1 for r in paths if r["tainted"]),
        "unreachable_sinks": unreachable[:limit],
        "unreachable_total": len(unreachable),
        "duplicates": collector.duplicates[:limit],
        "urls": sorted(urls)[:limit],
        "urls_total": len(urls),
        "secrets": deduped[:limit],
        "secrets_total": len(deduped),
        "native_methods": native_methods[:limit],
        "classes_sample": [
            {"name": c.label(),
             "super": c.super.replace("/", ".") if c.super else None,
             "interfaces": [i.replace("/", ".")
                            for i in c.interfaces],
             "flags": _flags(c.flags, CLASS_FLAGS),
             "methods": len(c.methods), "fields": len(c.fields),
             "source_file": c.source_file, "origin": c.origin}
            for c in list(classes.values())[:limit]],
        "findings": findings[:limit],
        "blind_spots": blind,
    })
    out["extensions"] = dict(out["extensions"].most_common(20))
    out["dependencies"] = out["dependencies"][:limit]
    out["nested"] = out["nested"][:limit]
    out["native_libs"] = out["native_libs"][:limit]
    out["config_files"] = out["config_files"][:limit]
    out["services"] = {k: v[:limit]
                       for k, v in out["services"].items()}
    if not classes and not out["error"]:
        out["error"] = "no class files found"
    return out
