"""build .class files byte by byte for tests, no jdk needed.

same idea as dexbuild: if a fixture is wrong you can read the
bytes and see why, instead of trusting a mystery sample jar.
"""
import struct


def _mutf8(s):
    out = bytearray()
    for ch in s:
        o = ord(ch)
        if o == 0:
            out += b"\xc0\x80"
        elif o < 0x80:
            out.append(o)
        elif o < 0x800:
            out += bytes([0xC0 | (o >> 6), 0x80 | (o & 0x3F)])
        elif o <= 0xFFFF:
            out += bytes([0xE0 | (o >> 12),
                          0x80 | ((o >> 6) & 0x3F),
                          0x80 | (o & 0x3F)])
        else:
            o -= 0x10000
            for sur in (0xD800 + (o >> 10), 0xDC00 + (o & 0x3FF)):
                out += bytes([0xE0 | (sur >> 12),
                              0x80 | ((sur >> 6) & 0x3F),
                              0x80 | (sur & 0x3F)])
    return bytes(out)


class CP:
    def __init__(self):
        self.entries = [None]
        self.cache = {}

    def _add(self, key, blob, slots=1):
        if key in self.cache:
            return self.cache[key]
        idx = len(self.entries)
        self.entries.append(blob)
        for _ in range(slots - 1):
            self.entries.append(None)
        self.cache[key] = idx
        return idx

    def utf8(self, s):
        raw = _mutf8(s)
        return self._add(("utf8", s),
                         b"\x01" + struct.pack(">H", len(raw)) + raw)

    def class_(self, name):
        return self._add(("class", name),
                         b"\x07" + struct.pack(">H", self.utf8(name)))

    def string(self, s):
        return self._add(("string", s),
                         b"\x08" + struct.pack(">H", self.utf8(s)))

    def int_(self, v):
        return self._add(("int", v),
                         b"\x03" + struct.pack(">i", v))

    def long_(self, v):
        return self._add(("long", v),
                         b"\x05" + struct.pack(">q", v), slots=2)

    def nameandtype(self, name, desc):
        return self._add(
            ("nat", name, desc),
            b"\x0c" + struct.pack(">HH", self.utf8(name),
                                  self.utf8(desc)))

    def ref(self, tag, owner, name, desc):
        return self._add(
            ("ref", tag, owner, name, desc),
            bytes([tag]) + struct.pack(
                ">HH", self.class_(owner),
                self.nameandtype(name, desc)))

    def methodref(self, owner, name, desc):
        return self.ref(10, owner, name, desc)

    def interfaceref(self, owner, name, desc):
        return self.ref(11, owner, name, desc)

    def fieldref(self, owner, name, desc):
        return self.ref(9, owner, name, desc)

    def methodhandle(self, kind, ref_idx):
        return self._add(("mh", kind, ref_idx),
                         b"\x0f" + bytes([kind])
                         + struct.pack(">H", ref_idx))

    def methodtype(self, desc):
        return self._add(("mt", desc),
                         b"\x10" + struct.pack(">H", self.utf8(desc)))

    def invokedynamic(self, bsm_idx, name, desc):
        return self._add(
            ("indy", bsm_idx, name, desc),
            b"\x12" + struct.pack(
                ">HH", bsm_idx, self.nameandtype(name, desc)))

    def module(self, name):
        return self._add(("module", name),
                         b"\x13" + struct.pack(">H", self.utf8(name)))

    def package(self, name):
        return self._add(("package", name),
                         b"\x14" + struct.pack(">H", self.utf8(name)))

    def bytes(self):
        out = struct.pack(">H", len(self.entries))
        for e in self.entries[1:]:
            if e is not None:
                out += e
        return out


def _element(cp, value):
    kind, *rest = value
    if kind == "s":
        return b"s" + struct.pack(">H", cp.utf8(rest[0]))
    if kind == "array":
        return b"[" + struct.pack(">H", len(rest[0])) + b"".join(
            _element(cp, v) for v in rest[0])
    if kind == "enum":
        return b"e" + struct.pack(">HH", cp.utf8(rest[0]),
                                  cp.utf8(rest[1]))
    if kind == "class":
        return b"c" + struct.pack(">H", cp.utf8(rest[0]))
    raise ValueError(kind)


def annotations_attr(cp, anns):
    """anns: {type_desc: {elem: value}} -> attribute blob"""
    out = struct.pack(">H", len(anns))
    for type_desc, vals in anns.items():
        out += struct.pack(">HH", cp.utf8(type_desc), len(vals))
        for elem, value in vals.items():
            out += struct.pack(">H", cp.utf8(elem))
            out += _element(cp, value)
    return out


class ClassBuilder:
    def __init__(self, name, super_name="java/lang/Object",
                 interfaces=(), flags=0x0021, major=61, minor=0):
        self.cp = CP()
        self.name = name
        self.super_name = super_name
        self.interfaces = interfaces
        self.flags = flags
        self.major = major
        self.minor = minor
        self.fields = []
        self.methods = []
        self.class_attrs = []   # (name, blob-or-callable(cp))
        # reserve this/super early so indexes stay stable-ish
        self.cp.class_(name)
        if super_name:
            self.cp.class_(super_name)
        for iface in interfaces:
            self.cp.class_(iface)

    def field(self, name, desc, flags=0x0001, constant=None,
              annotations=None):
        self.fields.append((name, desc, flags, constant,
                            annotations))
        return self

    def method(self, name, desc, code=b"\xb1", flags=0x0009,
               max_stack=4, max_locals=4, annotations=None,
               line_table=None, handlers=(), exceptions=()):
        self.methods.append({
            "name": name, "desc": desc, "code": code,
            "flags": flags, "max_stack": max_stack,
            "max_locals": max_locals, "annotations": annotations,
            "line_table": line_table, "handlers": handlers,
            "exceptions": exceptions})
        return self

    def attr(self, name, blob):
        self.class_attrs.append((name, blob))
        return self

    def _member(self, name, desc, flags, attrs):
        out = struct.pack(">HHH", flags, self.cp.utf8(name),
                          self.cp.utf8(desc))
        out += struct.pack(">H", len(attrs))
        for aname, blob in attrs:
            if callable(blob):
                blob = blob(self.cp)
            out += struct.pack(">HI", self.cp.utf8(aname),
                               len(blob)) + blob
        return out

    def build(self):
        # two passes: attribute blobs may add cp entries
        # (annotations), so build members first, then assemble
        field_blobs = []
        for name, desc, flags, constant, anns in self.fields:
            attrs = []
            if constant is not None:
                idx = self.cp.string(constant) \
                    if isinstance(constant, str) \
                    else self.cp.int_(constant)
                attrs.append(("ConstantValue",
                              struct.pack(">H", idx)))
            if anns:
                attrs.append((
                    "RuntimeVisibleAnnotations",
                    lambda cp, a=anns: annotations_attr(cp, a)))
            field_blobs.append(
                self._member(name, desc, flags, attrs))
        method_blobs = []
        for m in self.methods:
            attrs = []
            if m["code"] is not None:
                sub = []
                if m["line_table"]:
                    blob = struct.pack(
                        ">H", len(m["line_table"])) + b"".join(
                        struct.pack(">HH", pc, ln)
                        for pc, ln in m["line_table"])
                    sub.append(("LineNumberTable", blob))
                code_attr = struct.pack(
                    ">HHI", m["max_stack"], m["max_locals"],
                    len(m["code"])) + m["code"]
                code_attr += struct.pack(">H", len(m["handlers"]))
                for start, end, handler, catch in m["handlers"]:
                    code_attr += struct.pack(
                        ">HHHH", start, end, handler,
                        self.cp.class_(catch) if catch else 0)
                code_attr += struct.pack(">H", len(sub))
                for sname, blob in sub:
                    code_attr += struct.pack(
                        ">HI", self.cp.utf8(sname), len(blob)) + blob
                attrs.append(("Code", code_attr))
            if m["exceptions"]:
                blob = struct.pack(">H", len(m["exceptions"])) \
                    + b"".join(struct.pack(
                        ">H", self.cp.class_(e))
                        for e in m["exceptions"])
                attrs.append(("Exceptions", blob))
            if m["annotations"]:
                attrs.append((
                    "RuntimeVisibleAnnotations",
                    lambda cp, a=m["annotations"]:
                    annotations_attr(cp, a)))
            method_blobs.append(self._member(
                m["name"], m["desc"], m["flags"], attrs))
        class_attr_blobs = []
        for aname, blob in self.class_attrs:
            if callable(blob):
                blob = blob(self.cp)
            class_attr_blobs.append((aname, blob))

        # class attr section first: its utf8 names must land
        # in the pool before the pool is serialized
        attr_section = struct.pack(">H", len(class_attr_blobs))
        for aname, blob in class_attr_blobs:
            attr_section += struct.pack(
                ">HI", self.cp.utf8(aname), len(blob)) + blob
        out = b"\xca\xfe\xba\xbe"
        out += struct.pack(">HH", self.minor, self.major)
        out += self.cp.bytes()
        out += struct.pack(">HHH", self.flags,
                           self.cp.class_(self.name),
                           self.cp.class_(self.super_name)
                           if self.super_name else 0)
        out += struct.pack(">H", len(self.interfaces))
        for iface in self.interfaces:
            out += struct.pack(">H", self.cp.class_(iface))
        out += struct.pack(">H", len(field_blobs))
        out += b"".join(field_blobs)
        out += struct.pack(">H", len(method_blobs))
        out += b"".join(method_blobs)
        out += attr_section
        return out


def bootstrap_attr(entries):
    """entries: [(handle_cp_idx, [arg_cp_idx...])] needs cp
    indexes known beforehand; returns callable(cp)->blob that
    ignores cp (indexes already resolved by caller)."""
    def make(cp):
        out = struct.pack(">H", len(entries))
        for handle, args in entries:
            out += struct.pack(">HH", handle, len(args))
            for a in args:
                out += struct.pack(">H", a)
        return out
    return make
