"""Tiny DEX builder for matryoshka tests. No dependencies.

It writes a real layout (sorted id sections, class_data, code_items,
map_list, adler32 checksum, sha1 signature), not just enough bytes to
fool our own parser, so fixtures stay honest if we ever feed them to
dexdump / ART.

    dex = build_dex([{
        "descriptor": "Lcom/example/A;",
        "super": "Ljava/lang/Object;",
        "access": 0x1,
        "fields": [("name", "Ljava/lang/String;", 0x1)],
        "methods": [{
            "name": "greet",
            "proto": "(Ljava/lang/String;)V",
            "access": 0x1,
            "registers": 3,
            "ins": 2,
            "outs": 2,
            "insns": [0x000e],            # return-void
        }],
    }], extra_methods=[("Ljava/io/PrintStream;", "println",
                         "(Ljava/lang/String;)V")])

Method/field/string indices depend only on the declarations, never on
insns, so compute an index first and then拼 the instruction yourself:

    classes = [...]                       # insns can be a placeholder here
    idx = method_index(classes, "Ljava/io/PrintStream;", "println",
                       "(Ljava/lang/String;)V",
                       extra_methods=[...])   # same extras as build_dex
    insns = invoke35c(0x6e, idx, [0, 1]) + [0x000e]
    # ... put insns into the method dict, then build_dex(classes, ...)
"""

import hashlib
import struct
import zlib

__all__ = [
    "build_dex", "invoke35c", "parse_proto",
    "string_index", "type_index", "field_index", "method_index",
]

_NO_INDEX = 0xFFFFFFFF
_PRIMITIVES = "ZBCSIJFD"
_ACC_STATIC = 0x0008
_ACC_PRIVATE = 0x0002
_ACC_ABSTRACT = 0x0400
_ACC_NATIVE = 0x0100


# ---------------------------------------------------------------- parsing

def _read_type(s, pos, allow_void=False):
    """Read one type descriptor at pos, return (descriptor, next_pos)."""
    if pos >= len(s):
        raise ValueError("truncated type descriptor in %r" % s)
    c = s[pos]
    if c == "[":
        inner, end = _read_type(s, pos + 1)
        return s[pos:end], end
    if c == "L":
        end = s.find(";", pos)
        if end < 0 or end == pos + 1:
            raise ValueError("bad class descriptor in %r" % s)
        return s[pos:end + 1], end + 1
    if c in _PRIMITIVES or (allow_void and c == "V"):
        return c, pos + 1
    raise ValueError("bad type descriptor %r in %r" % (c, s))


def _check_type(desc, allow_void=False):
    if not isinstance(desc, str) or not desc:
        raise ValueError("type descriptor must be a non-empty string: %r" % (desc,))
    got, end = _read_type(desc, 0, allow_void)
    if end != len(desc):
        raise ValueError("trailing junk in type descriptor %r" % desc)
    return got


def _check_class_desc(desc, what="class"):
    _check_type(desc)
    if not (desc.startswith("L") and desc.endswith(";")):
        raise ValueError("%s descriptor must look like Lfoo/Bar;: %r" % (what, desc))
    return desc


def parse_proto(proto):
    """'(Ljava/lang/String;I)V' -> (params list, return desc, shorty)."""
    if not isinstance(proto, str) or not proto.startswith("("):
        raise ValueError("proto must look like (params)return: %r" % (proto,))
    params, pos = [], 1
    while True:
        if pos >= len(proto):
            raise ValueError("unterminated proto %r" % proto)
        if proto[pos] == ")":
            pos += 1
            break
        desc, pos = _read_type(proto, pos)
        params.append(desc)
    ret, pos = _read_type(proto, pos, allow_void=True)
    if pos != len(proto):
        raise ValueError("trailing junk in proto %r" % proto)

    def short(desc):
        return desc if len(desc) == 1 else "L"

    return params, ret, short(ret) + "".join(short(p) for p in params)


def _param_slots(params):
    return sum(2 if p in ("J", "D") else 1 for p in params)


# ---------------------------------------------------------------- encoding

def _uleb(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _mutf8(s):
    """Modified UTF-8 as used by string_data_item. Returns (utf16_len, bytes)."""
    raw = s.encode("utf-16-be", "surrogatepass")
    out = bytearray()
    for i in range(0, len(raw), 2):
        unit = (raw[i] << 8) | raw[i + 1]
        if unit == 0:
            out += b"\xc0\x80"
        elif unit < 0x80:
            out.append(unit)
        elif unit < 0x800:
            out.append(0xC0 | (unit >> 6))
            out.append(0x80 | (unit & 0x3F))
        else:
            out.append(0xE0 | (unit >> 12))
            out.append(0x80 | ((unit >> 6) & 0x3F))
            out.append(0x80 | (unit & 0x3F))
    return len(raw) // 2, bytes(out)


def invoke35c(op, method_idx, regs):
    """invoke-* {vC, vD, ...}, method@idx  ->  three 16-bit units.

    regs are the argument registers in order (this first for instance
    calls). At most 5, each 0..15; use invoke-*/range fixtures by hand
    if a test needs more.
    """
    regs = list(regs)
    if not 0 <= op <= 0xFF:
        raise ValueError("opcode out of range: %r" % (op,))
    if not 0 <= method_idx <= 0xFFFF:
        raise ValueError("method index out of range: %r" % (method_idx,))
    if len(regs) > 5 or any(not 0 <= r <= 0xF for r in regs):
        raise ValueError("invoke35c takes up to 5 registers, each 0..15: %r" % (regs,))
    padded = regs + [0] * (5 - len(regs))
    c, d, e, f, g = padded
    return [
        op | (g << 8) | (len(regs) << 12),  # 35c: A=count top nibble
        method_idx,
        c | (d << 4) | (e << 8) | (f << 12),
    ]


# ---------------------------------------------------------------- collecting

def _norm_field(owner, field):
    if isinstance(field, dict):
        name, desc = field["name"], field.get("type", field.get("type_desc"))
        access = field.get("access", 0x1)
    else:
        name, desc = field[0], field[1]
        access = field[2] if len(field) > 2 else 0x1
    _check_type(desc)
    return {"owner": owner, "name": name, "type": desc, "access": access}


def _norm_method(owner, method):
    if isinstance(method, dict):
        name = method["name"]
        proto = method.get("proto", "()V")
        access = method.get("access", 0x1)
        insns = method.get("insns", [0x000E])
        registers = method.get("registers")
        ins = method.get("ins")
        outs = method.get("outs", 2)
    else:  # (name, proto, access) shorthand, body is return-void
        name, proto = method[0], method[1]
        access = method[2] if len(method) > 2 else 0x1
        insns, registers, ins, outs = [0x000E], None, None, 2
    params, _, _ = parse_proto(proto)
    if ins is None:
        ins = _param_slots(params) + (0 if access & _ACC_STATIC else 1)
    if registers is None:
        registers = ins + outs
    for label, v in (("registers", registers), ("ins", ins), ("outs", outs)):
        if not isinstance(v, int) or not 0 <= v <= 0xFFFF:
            raise ValueError("%s.%s %s out of range: %r" % (owner, name, label, v))
    if insns is not None:
        insns = list(insns)
        for unit in insns:
            if not isinstance(unit, int) or isinstance(unit, bool) \
                    or not 0 <= unit <= 0xFFFF:
                raise ValueError("%s.%s insn not a 16-bit unit: %r"
                                 % (owner, name, unit))
    # abstract/native methods carry no code_item in a real dex
    if access & (_ACC_ABSTRACT | _ACC_NATIVE):
        insns = None
    return {"owner": owner, "name": name, "proto": proto, "access": access,
            "registers": registers, "ins": ins, "outs": outs, "insns": insns}


def _norm_ref_field(ref):
    if isinstance(ref, dict):
        owner = ref.get("owner", ref.get("class"))
        return _norm_field(_check_class_desc(owner, "field owner"),
                           (ref["name"], ref.get("type", ref.get("type_desc")), 0))
    owner, name, desc = ref[0], ref[1], ref[2]
    return _norm_field(_check_class_desc(owner, "field owner"), (name, desc, 0))


def _norm_ref_method(ref):
    if isinstance(ref, dict):
        owner = ref.get("owner", ref.get("class"))
        name, proto = ref["name"], ref.get("proto", "()V")
    else:
        owner, name, proto = ref[0], ref[1], ref[2]
    _check_class_desc(owner, "method owner")
    parse_proto(proto)
    return {"owner": owner, "name": name, "proto": proto}


def _collect(classes, extra_methods, extra_fields, extra_strings):
    """Normalize the input and work out every id table (sorted, dex-style)."""
    norm_classes, seen = [], set()
    for cls in classes or []:
        desc = _check_class_desc(cls["descriptor"])
        if desc in seen:
            raise ValueError("duplicate class %s" % desc)
        seen.add(desc)
        super_desc = cls.get("super", "Ljava/lang/Object;")
        if super_desc is not None:
            _check_class_desc(super_desc, "superclass")
        interfaces = [_check_class_desc(i, "interface")
                      for i in cls.get("interfaces") or []]
        fields = [_norm_field(desc, f) for f in cls.get("fields") or []]
        methods = [_norm_method(desc, m) for m in cls.get("methods") or []]
        for kind, items, key in (
                ("field", fields, lambda f: (f["name"], f["type"])),
                ("method", methods, lambda m: (m["name"], m["proto"]))):
            keys = [key(i) for i in items]
            if len(set(keys)) != len(keys):
                raise ValueError("duplicate %s in %s" % (kind, desc))
        norm_classes.append({
            "descriptor": desc, "super": super_desc, "interfaces": interfaces,
            "access": cls.get("access", 0x1), "fields": fields, "methods": methods,
        })

    ref_methods = [_norm_ref_method(r) for r in extra_methods or []]
    ref_fields = [_norm_ref_field(r) for r in extra_fields or []]

    strings, types, protos = set(), set(), set()
    for s in extra_strings or []:
        if not isinstance(s, str):
            raise ValueError("extra_strings must be strings: %r" % (s,))
        strings.add(s)

    def note_type(desc):
        types.add(desc)
        strings.add(desc)

    def note_proto(proto):
        protos.add(proto)
        params, ret, shorty = parse_proto(proto)
        strings.add(shorty)
        note_type(ret)
        for p in params:
            note_type(p)

    all_fields, all_methods = [], []
    for cls in norm_classes:
        note_type(cls["descriptor"])
        if cls["super"]:
            note_type(cls["super"])
        for iface in cls["interfaces"]:
            note_type(iface)
        for f in cls["fields"]:
            strings.add(f["name"])
            note_type(f["type"])
            all_fields.append((cls["descriptor"], f["name"], f["type"]))
        for m in cls["methods"]:
            strings.add(m["name"])
            note_proto(m["proto"])
            all_methods.append((cls["descriptor"], m["name"], m["proto"]))
    for f in ref_fields:
        note_type(f["owner"])
        strings.add(f["name"])
        note_type(f["type"])
        all_fields.append((f["owner"], f["name"], f["type"]))
    for m in ref_methods:
        note_type(m["owner"])
        strings.add(m["name"])
        note_proto(m["proto"])
        all_methods.append((m["owner"], m["name"], m["proto"]))

    # dex wants these tables sorted; string order is by UTF-16 code unit
    string_list = sorted(strings, key=lambda s: s.encode("utf-16-be", "surrogatepass"))
    string_idx = {s: i for i, s in enumerate(string_list)}
    type_list = sorted(types, key=lambda d: string_idx[d])
    type_idx = {d: i for i, d in enumerate(type_list)}

    proto_info = {}
    for proto in protos:
        params, ret, shorty = parse_proto(proto)
        proto_info[proto] = (params, ret, shorty)
    proto_list = sorted(
        protos,
        key=lambda p: (type_idx[proto_info[p][1]],
                       tuple(type_idx[t] for t in proto_info[p][0])))
    proto_idx = {p: i for i, p in enumerate(proto_list)}

    field_list = sorted(set(all_fields),
                        key=lambda f: (type_idx[f[0]], string_idx[f[1]], type_idx[f[2]]))
    method_list = sorted(set(all_methods),
                         key=lambda m: (type_idx[m[0]], string_idx[m[1]], proto_idx[m[2]]))

    return {
        "classes": norm_classes,
        "strings": string_list, "string_idx": string_idx,
        "types": type_list, "type_idx": type_idx,
        "protos": proto_list, "proto_idx": proto_idx, "proto_info": proto_info,
        "fields": field_list,
        "field_idx": {f: i for i, f in enumerate(field_list)},
        "methods": method_list,
        "method_idx": {m: i for i, m in enumerate(method_list)},
    }


# Index lookups, for拼ing insns before build_dex. Pass the same
# classes/extras you will build with; insns contents don't matter here.

def string_index(classes, value, extra_methods=(), extra_fields=(), extra_strings=()):
    c = _collect(classes, extra_methods, extra_fields, extra_strings)
    return c["string_idx"][value]


def type_index(classes, descriptor, extra_methods=(), extra_fields=(), extra_strings=()):
    c = _collect(classes, extra_methods, extra_fields, extra_strings)
    return c["type_idx"][descriptor]


def field_index(classes, owner, name, type_desc,
                extra_methods=(), extra_fields=(), extra_strings=()):
    c = _collect(classes, extra_methods, extra_fields, extra_strings)
    return c["field_idx"][(owner, name, type_desc)]


def method_index(classes, owner, name, proto,
                 extra_methods=(), extra_fields=(), extra_strings=()):
    c = _collect(classes, extra_methods, extra_fields, extra_strings)
    return c["method_idx"][(owner, name, proto)]


# ---------------------------------------------------------------- building

def build_dex(classes, extra_methods=(), extra_fields=(), extra_strings=()):
    """Build a dex (version 035) from class dicts. Returns bytes.

    classes: list of {descriptor, super, interfaces=[], access=1,
                      fields=[(name, type_desc, access)],
                      methods=[{name, proto, access, registers, ins,
                                outs=2, insns=[16-bit units]}]}
    extra_methods: (owner, name, proto) refs that only need a method_id
    extra_fields:  (owner, name, type_desc) refs that only need a field_id
    extra_strings: strings that only need a string_id
    """
    c = _collect(classes, extra_methods, extra_fields, extra_strings)
    s_idx, t_idx, p_idx = c["string_idx"], c["type_idx"], c["proto_idx"]
    f_idx, m_idx = c["field_idx"], c["method_idx"]
    classes_sorted = sorted(c["classes"], key=lambda k: t_idx[k["descriptor"]])

    # ---- data section pieces, laid out in this order:
    # string_data, type_lists, code_items, class_data, map_list
    header_size = 112
    n_strings, n_types = len(c["strings"]), len(c["types"])
    n_protos, n_fields = len(c["protos"]), len(c["fields"])
    n_methods, n_classes = len(c["methods"]), len(classes_sorted)

    string_ids_off = header_size if n_strings else 0
    type_ids_off = header_size + 4 * n_strings if n_types else 0
    proto_ids_off = header_size + 4 * n_strings + 4 * n_types if n_protos else 0
    field_ids_off = (header_size + 4 * n_strings + 4 * n_types
                     + 12 * n_protos) if n_fields else 0
    method_ids_off = (header_size + 4 * n_strings + 4 * n_types
                      + 12 * n_protos + 8 * n_fields) if n_methods else 0
    class_defs_off = (header_size + 4 * n_strings + 4 * n_types
                      + 12 * n_protos + 8 * n_fields
                      + 8 * n_methods) if n_classes else 0
    data_off = (header_size + 4 * n_strings + 4 * n_types + 12 * n_protos
                + 8 * n_fields + 8 * n_methods + 32 * n_classes)

    blob = bytearray(b"\x00" * data_off)  # header + id sections filled in later

    def align4():
        while len(blob) % 4:
            blob.append(0)

    # string_data_items, in string_id order
    string_data_offs = []
    for s in c["strings"]:
        string_data_offs.append(len(blob))
        utf16_len, encoded = _mutf8(s)
        blob += _uleb(utf16_len) + encoded + b"\x00"

    # type_lists, deduplicated: proto params + class interfaces
    type_lists = {}   # tuple of type indices -> offset
    wanted = []
    for proto in c["protos"]:
        params = c["proto_info"][proto][0]
        if params:
            wanted.append(tuple(t_idx[p] for p in params))
    for cls in classes_sorted:
        if cls["interfaces"]:
            wanted.append(tuple(t_idx[i] for i in cls["interfaces"]))
    first_type_list_off = None
    for key in dict.fromkeys(wanted):
        align4()
        if first_type_list_off is None:
            first_type_list_off = len(blob)
        type_lists[key] = len(blob)
        blob += struct.pack("<I", len(key))
        for ti in key:
            blob += struct.pack("<H", ti)

    def type_list_off(descs):
        if not descs:
            return 0
        return type_lists[tuple(t_idx[d] for d in descs)]

    # code_items (4-aligned), remember each method's offset
    code_off = {}     # id(method dict) -> offset, 0 when no code
    first_code_off, n_code = None, 0
    for cls in classes_sorted:
        for m in cls["methods"]:
            if m["insns"] is None:
                code_off[id(m)] = 0
                continue
            align4()
            if first_code_off is None:
                first_code_off = len(blob)
            code_off[id(m)] = len(blob)
            n_code += 1
            blob += struct.pack("<HHHHII", m["registers"], m["ins"], m["outs"],
                                0, 0, len(m["insns"]))  # tries, debug_info
            for unit in m["insns"]:
                blob += struct.pack("<H", unit)

    # class_data_items: static/instance fields, direct/virtual methods,
    # each group sorted by id with delta-encoded indices
    class_data_off = {}
    first_class_data_off, n_class_data = None, 0
    for cls in classes_sorted:
        static_f = sorted((f for f in cls["fields"] if f["access"] & _ACC_STATIC),
                          key=lambda f: f_idx[(cls["descriptor"], f["name"], f["type"])])
        inst_f = sorted((f for f in cls["fields"] if not f["access"] & _ACC_STATIC),
                        key=lambda f: f_idx[(cls["descriptor"], f["name"], f["type"])])

        def is_direct(m):
            return bool(m["access"] & (_ACC_STATIC | _ACC_PRIVATE)) \
                or m["name"] in ("<init>", "<clinit>")

        direct = sorted((m for m in cls["methods"] if is_direct(m)),
                        key=lambda m: m_idx[(cls["descriptor"], m["name"], m["proto"])])
        virtual = sorted((m for m in cls["methods"] if not is_direct(m)),
                         key=lambda m: m_idx[(cls["descriptor"], m["name"], m["proto"])])
        if not (static_f or inst_f or direct or virtual):
            class_data_off[cls["descriptor"]] = 0
            continue
        if first_class_data_off is None:
            first_class_data_off = len(blob)
        class_data_off[cls["descriptor"]] = len(blob)
        n_class_data += 1
        blob += _uleb(len(static_f)) + _uleb(len(inst_f)) \
            + _uleb(len(direct)) + _uleb(len(virtual))
        for group in (static_f, inst_f):
            prev = 0
            for f in group:
                idx = f_idx[(cls["descriptor"], f["name"], f["type"])]
                blob += _uleb(idx - prev) + _uleb(f["access"])
                prev = idx
        for group in (direct, virtual):
            prev = 0
            for m in group:
                idx = m_idx[(cls["descriptor"], m["name"], m["proto"])]
                blob += _uleb(idx - prev) + _uleb(m["access"]) \
                    + _uleb(code_off[id(m)])
                prev = idx

    # map_list goes last; its size is known once we count present sections
    map_entries = [(0x0000, 1, 0)]
    if n_strings:
        map_entries.append((0x0001, n_strings, string_ids_off))
    if n_types:
        map_entries.append((0x0002, n_types, type_ids_off))
    if n_protos:
        map_entries.append((0x0003, n_protos, proto_ids_off))
    if n_fields:
        map_entries.append((0x0004, n_fields, field_ids_off))
    if n_methods:
        map_entries.append((0x0005, n_methods, method_ids_off))
    if n_classes:
        map_entries.append((0x0006, n_classes, class_defs_off))
    if n_strings:
        map_entries.append((0x2002, n_strings, string_data_offs[0]))
    if type_lists:
        map_entries.append((0x1001, len(type_lists), first_type_list_off))
    if n_code:
        map_entries.append((0x2001, n_code, first_code_off))
    if n_class_data:
        map_entries.append((0x2000, n_class_data, first_class_data_off))
    align4()
    map_off = len(blob)
    map_entries.append((0x1000, 1, map_off))
    map_entries.sort(key=lambda e: e[2])
    blob += struct.pack("<I", len(map_entries))
    for typ, size, off in map_entries:
        blob += struct.pack("<HHII", typ, 0, size, off)

    file_size = len(blob)

    # ---- now back-fill header + id sections into the reserved space
    for i, off in enumerate(string_data_offs):
        struct.pack_into("<I", blob, string_ids_off + 4 * i, off)
    for i, desc in enumerate(c["types"]):
        struct.pack_into("<I", blob, type_ids_off + 4 * i, s_idx[desc])
    for i, proto in enumerate(c["protos"]):
        params, ret, shorty = c["proto_info"][proto]
        struct.pack_into("<III", blob, proto_ids_off + 12 * i,
                         s_idx[shorty], t_idx[ret], type_list_off(params))
    for i, (owner, name, desc) in enumerate(c["fields"]):
        struct.pack_into("<HHI", blob, field_ids_off + 8 * i,
                         t_idx[owner], t_idx[desc], s_idx[name])
    for i, (owner, name, proto) in enumerate(c["methods"]):
        struct.pack_into("<HHI", blob, method_ids_off + 8 * i,
                         t_idx[owner], p_idx[proto], s_idx[name])
    for i, cls in enumerate(classes_sorted):
        struct.pack_into(
            "<IIIIIIII", blob, class_defs_off + 32 * i,
            t_idx[cls["descriptor"]],
            cls["access"],
            t_idx[cls["super"]] if cls["super"] else _NO_INDEX,
            type_list_off(cls["interfaces"]),
            _NO_INDEX,                      # source_file_idx
            0,                              # annotations_off
            class_data_off[cls["descriptor"]],
            0)                              # static_values_off

    blob[0:8] = b"dex\n035\x00"
    struct.pack_into("<IIIII", blob, 32,
                     file_size, header_size, 0x12345678, 0, 0)   # link_size/off
    struct.pack_into("<I", blob, 52, map_off)
    struct.pack_into("<IIIIIIIIIIII", blob, 56,
                     n_strings, string_ids_off,
                     n_types, type_ids_off,
                     n_protos, proto_ids_off,
                     n_fields, field_ids_off,
                     n_methods, method_ids_off,
                     n_classes, class_defs_off)
    struct.pack_into("<II", blob, 104, file_size - data_off, data_off)

    # signature covers everything after itself, checksum after that field
    blob[12:32] = hashlib.sha1(bytes(blob[32:])).digest()
    struct.pack_into("<I", blob, 8, zlib.adler32(bytes(blob[12:])) & 0xFFFFFFFF)
    return bytes(blob)
