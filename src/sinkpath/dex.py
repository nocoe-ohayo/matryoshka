"""dex parsing, the parts sinkpath actually needs.

not a decompiler. we read the id tables, walk class_data to find
every defined method, then decode its code_item just far enough to
know: who does it call, with which registers, and where does the
result land. that's the whole trick. jadx gives you readable code
and then you grep for exec yourself and walk backwards by hand.
here the walking is the product.

bounds are checked everywhere because the input is an apk somebody
handed you, which is another way of saying untrusted bytes.
"""

from __future__ import annotations

import struct
from functools import lru_cache
from dataclasses import dataclass, field

NO_INDEX = 0xFFFFFFFF
MAX_STRING_IDS = 2_000_000
MAX_TYPE_IDS = 1_000_000
MAX_PROTO_IDS = 500_000
MAX_FIELD_IDS = 1_000_000
MAX_METHOD_IDS = 1_000_000
MAX_CLASS_DEFS = 200_000
MAX_STRING_SCAN = 65536
MAX_DEFINED = 600_000
MAX_TOTAL_INSNS = 30_000_000


class DexError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class MethodRef:
    owner: str          # descriptor, Lcom/x/Y;
    name: str
    proto: str          # (Ljava/lang/String;)V
    _key: tuple = field(default=None, compare=False, repr=False)

    def __post_init__(self):
        object.__setattr__(self, "_key",
                           (self.owner, self.name, self.proto))

    def pretty(self) -> str:
        cls = self.owner[1:-1].replace("/", ".") \
            if self.owner.startswith("L") else self.owner
        return f"{cls}.{self.name}"

    def key(self):
        return self._key


@dataclass(frozen=True, slots=True)
class FieldRef:
    owner: str
    name: str
    type: str

    def key(self):
        return (self.owner, self.name, self.type)


@dataclass
class DefinedMethod:
    ref: MethodRef
    access: int
    registers: int = 0
    ins: int = 0
    insns: tuple = ()       # tuple of u16
    dex_name: str = ""

    @property
    def is_static(self) -> bool:
        return bool(self.access & 0x8)

    def param_types(self):
        return parse_proto(self.ref.proto)[0]

    def return_type(self):
        return parse_proto(self.ref.proto)[1]


@dataclass(frozen=True, slots=True)
class DefinedField:
    owner: str          # descriptor of the defining class
    name: str
    type: str           # type descriptor
    access: int

    @property
    def ref(self):
        return FieldRef(self.owner, self.name, self.type)

    def key(self):
        return (self.owner, self.name, self.type)


@dataclass
class DexFile:
    name: str
    strings: list = field(default_factory=list)
    types: list = field(default_factory=list)
    protos: list = field(default_factory=list)    # proto descriptor str
    fields: list = field(default_factory=list)    # FieldRef
    methods: list = field(default_factory=list)   # MethodRef
    supers: dict = field(default_factory=dict)    # desc -> desc
    interfaces: dict = field(default_factory=dict)
    defined: list = field(default_factory=list)   # DefinedMethod
    classes: dict = field(default_factory=dict)   # desc -> access flags
    defined_fields: list = field(default_factory=list)  # DefinedField
    # kept so strings can be decoded on demand later (browse wants
    # all of them, taint only wants the ones tables point at).
    # yes this pins the whole dex in memory, it was already mostly
    # there as insns tuples. repr off or printing a dex explodes.
    _blob: bytes = field(default=b"", repr=False, compare=False)
    _string_offsets: tuple = field(default=(), repr=False,
                                    compare=False)

    def string_at(self, idx):
        """decode string_id idx, caching into self.strings.

        the cache is the point and also the cost: walking every
        string of a big dex keeps every decoded str around after.
        callers that only need a few should ask for a few."""
        if not 0 <= idx < len(self._string_offsets):
            raise DexError("string index out of range")
        if idx < len(self.strings) and self.strings[idx] is not None:
            return self.strings[idx]
        blob = self._blob
        off = self._string_offsets[idx]
        if off >= len(blob):
            raise DexError("string offset out of bounds")
        _len, pos = _uleb(blob, off)
        end = blob.find(b"\x00", pos, pos + MAX_STRING_SCAN)
        # no NUL in scan window = corrupt or absurdly long, hand
        # back "" like we always have instead of a 64k surprise
        text = "" if end == -1 else blob[pos:end].decode(
            "utf-8", errors="replace")
        if idx < len(self.strings):
            self.strings[idx] = text
        return text

    def all_strings(self, limit=None):
        """every string in the table, in string_id order.

        limit caps how many get decoded (and cached), because
        "all" on a hostile dex is 2M strings. no limit = you
        asked for it."""
        n = len(self._string_offsets)
        if limit is not None:
            n = min(n, max(0, limit))
        return [self.string_at(i) for i in range(n)]


@lru_cache(maxsize=None)
def parse_proto(proto: str):
    """(ILjava/lang/String;[B)Ljava/lang/String; -> ([params], return)"""
    if not proto.startswith("("):
        return [], "V"
    params = []
    i = 1
    while i < len(proto) and proto[i] != ")":
        t, i = _one_type(proto, i)
        params.append(t)
    ret = proto[i + 1:] if i + 1 < len(proto) else "V"
    return params, ret


def _one_type(s: str, i: int):
    start = i
    while i < len(s) and s[i] == "[":
        i += 1
    if i < len(s) and s[i] == "L":
        end = s.find(";", i)
        i = len(s) if end == -1 else end + 1
    else:
        i += 1
    return s[start:i], i


def _uleb(blob, off):
    result = 0
    shift = 0
    for _ in range(5):
        if off >= len(blob):
            raise DexError("truncated uleb128")
        byte = blob[off]
        off += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, off
        shift += 7
    raise DexError("uleb128 too long")


def _section(blob, size, off, item, what):
    if size == 0:
        return off
    if off == 0 or off > len(blob) or size > (len(blob) - off) // item:
        raise DexError(f"{what} table out of bounds")
    return off


def parse_dex(blob: bytes, name: str = "classes.dex") -> DexFile:
    if len(blob) < 112:
        raise DexError("too small for a dex header")
    if blob[:4] != b"dex\n" or blob[7] != 0 or not blob[4:7].isdigit():
        raise DexError("not a dex file (bad magic)")
    (file_size, header_size, endian, _l1, _l2, _map,
     s_size, s_off, t_size, t_off, p_size, p_off,
     f_size, f_off, m_size, m_off, c_size, c_off,
     _d_size, _d_off) = struct.unpack_from("<20I", blob, 32)
    if header_size < 112:
        raise DexError("bad header_size")
    if endian != 0x12345678:
        raise DexError("big-endian dex, not handling that")
    if file_size > len(blob) or file_size < 112:
        raise DexError("truncated dex")
    if file_size < len(blob):
        blob = blob[:file_size]
    for what, size, cap in (("string", s_size, MAX_STRING_IDS),
                            ("type", t_size, MAX_TYPE_IDS),
                            ("proto", p_size, MAX_PROTO_IDS),
                            ("field", f_size, MAX_FIELD_IDS),
                            ("method", m_size, MAX_METHOD_IDS),
                            ("class", c_size, MAX_CLASS_DEFS)):
        if size > cap:
            raise DexError(f"{what} table implausibly large ({size})")
    s_off = _section(blob, s_size, s_off, 4, "string_ids")
    t_off = _section(blob, t_size, t_off, 4, "type_ids")
    p_off = _section(blob, p_size, p_off, 12, "proto_ids")
    f_off = _section(blob, f_size, f_off, 8, "field_ids")
    m_off = _section(blob, m_size, m_off, 8, "method_ids")
    c_off = _section(blob, c_size, c_off, 32, "class_defs")

    dex = DexFile(name=name)
    dex._blob = blob
    dex._string_offsets = struct.unpack_from(
        f"<{s_size}I", blob, s_off) if s_size else ()

    # only decode strings the tables point at, a real dex has 100k
    # of them and we need maybe a tenth. the rest stay None until
    # somebody calls string_at/all_strings (browse does).
    dex.strings = [None] * s_size
    s = dex.string_at

    for i in range(t_size):
        (didx,) = struct.unpack_from("<I", blob, t_off + 4 * i)
        dex.types.append(s(didx))

    def type_at(idx):
        if idx >= len(dex.types):
            raise DexError("type index out of range")
        return dex.types[idx]

    for i in range(p_size):
        _shorty, ret_idx, params_off = struct.unpack_from(
            "<III", blob, p_off + 12 * i)
        params = []
        if params_off:
            if params_off + 4 > len(blob):
                raise DexError("proto params out of bounds")
            (count,) = struct.unpack_from("<I", blob, params_off)
            if count > 255 or params_off + 4 + 2 * count > len(blob):
                raise DexError("proto params out of bounds")
            for j in range(count):
                (tidx,) = struct.unpack_from(
                    "<H", blob, params_off + 4 + 2 * j)
                params.append(type_at(tidx))
        dex.protos.append("(" + "".join(params) + ")" + type_at(ret_idx))

    def proto_at(idx):
        if idx >= len(dex.protos):
            raise DexError("proto index out of range")
        return dex.protos[idx]

    for i in range(f_size):
        cls_idx, type_idx, name_idx = struct.unpack_from(
            "<HHI", blob, f_off + 8 * i)
        dex.fields.append(FieldRef(type_at(cls_idx), s(name_idx),
                                   type_at(type_idx)))
    for i in range(m_size):
        cls_idx, proto_idx, name_idx = struct.unpack_from(
            "<HHI", blob, m_off + 8 * i)
        dex.methods.append(MethodRef(type_at(cls_idx), s(name_idx),
                                     proto_at(proto_idx)))

    for i in range(c_size):
        (class_idx, access, super_idx, ifaces_off, _src, _ann,
         class_data_off, _static) = struct.unpack_from(
            "<IIIIIIII", blob, c_off + 32 * i)
        cls = type_at(class_idx)
        dex.classes[cls] = access
        if super_idx != NO_INDEX:
            dex.supers[cls] = type_at(super_idx)
        if ifaces_off:
            if ifaces_off + 4 > len(blob):
                raise DexError("interfaces out of bounds")
            (count,) = struct.unpack_from("<I", blob, ifaces_off)
            if count > 1024 or ifaces_off + 4 + 2 * count > len(blob):
                raise DexError("interfaces out of bounds")
            dex.interfaces[cls] = [
                type_at(struct.unpack_from(
                    "<H", blob, ifaces_off + 4 + 2 * j)[0])
                for j in range(count)]
        if class_data_off:
            _read_class_data(blob, dex, class_data_off, cls)
    return dex


def _read_class_data(blob, dex, off, owner):
    pos = off
    static_fields, pos = _uleb(blob, pos)
    instance_fields, pos = _uleb(blob, pos)
    direct_methods, pos = _uleb(blob, pos)
    virtual_methods, pos = _uleb(blob, pos)
    if static_fields + instance_fields > 100_000:
        raise DexError("too many fields in class_data")
    if direct_methods + virtual_methods > 100_000:
        raise DexError("too many methods in class_data")
    # field indices are delta-encoded per group, static and
    # instance each restart from zero. easy to get wrong, the
    # old code just skipped these so nobody noticed.
    for count in (static_fields, instance_fields):
        idx = 0
        for _ in range(count):
            diff, pos = _uleb(blob, pos)
            access, pos = _uleb(blob, pos)
            idx += diff
            if idx >= len(dex.fields):
                raise DexError("defined field index out of range")
            if len(dex.defined_fields) >= MAX_DEFINED:
                raise DexError("too many defined fields")
            ref = dex.fields[idx]
            dex.defined_fields.append(DefinedField(
                owner=owner, name=ref.name, type=ref.type,
                access=access))
    for count in (direct_methods, virtual_methods):
        idx = 0
        for _ in range(count):
            diff, pos = _uleb(blob, pos)
            access, pos = _uleb(blob, pos)
            code_off, pos = _uleb(blob, pos)
            idx += diff
            if idx >= len(dex.methods):
                raise DexError("defined method index out of range")
            if len(dex.defined) >= MAX_DEFINED:
                raise DexError("too many defined methods")
            method = DefinedMethod(ref=dex.methods[idx], access=access,
                                   dex_name=dex.name)
            if code_off:
                _read_code(blob, method, code_off)
            dex.defined.append(method)


def _read_code(blob, method, off):
    if off + 16 > len(blob):
        raise DexError("code_item out of bounds")
    registers, ins, _outs, _tries, _debug, insns_size = \
        struct.unpack_from("<HHHHII", blob, off)
    start = off + 16
    if insns_size > 1_000_000 or start + 2 * insns_size > len(blob):
        raise DexError("insns out of bounds")
    if ins > registers:
        raise DexError("code_item ins > registers")
    method.registers = registers
    method.ins = ins
    method.insns = struct.unpack_from(f"<{insns_size}H", blob, start)


# instruction lengths in 16-bit units, by opcode. the boring table
# every dex tool has. payload pseudo-ops handled in decode().
_LENGTHS = (
    [1, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 1, 1, 1, 1, 1] +   # 00-0f
    [1, 1, 1, 2, 3, 2, 2, 3, 5, 2, 2, 3, 2, 1, 1, 2] +   # 10-1f
    [2, 1, 2, 2, 3, 3, 3, 1, 1, 2, 3, 3, 3, 2, 2, 2] +   # 20-2f
    [2] * 14 + [1, 1] +                                   # 30-3f
    # (0x3d if-lez is 2 units like the other if-*z, it was 1
    # here for a while and desynced everything after it)
    [1, 1, 1, 1] + [2] * 12 +                             # 40-4f
    [2] * 16 +                                            # 50-5f
    [2] * 14 + [3, 3] +                                   # 60-6f
    [3, 3, 3, 1, 3, 3, 3, 3, 3, 1, 1] + [1] * 5 +         # 70-7f
    [1] * 16 +                                            # 80-8f
    [2] * 16 +                                            # 90-9f
    [2] * 16 +                                            # a0-af
    [1] * 16 +                                            # b0-bf
    [1] * 16 +                                            # c0-cf
    [2] * 16 +                                            # d0-df
    [2, 2, 2] + [1] * 13 +                                # e0-ef
    [1] * 10 + [3, 3, 2, 2, 4, 4]                         # f0-ff
)
assert len(_LENGTHS) == 256


@dataclass(slots=True)
class Insn:
    pc: int
    op: int
    units: tuple

    @property
    def a(self):
        return self.units[0] >> 8

    @property
    def b(self):
        return self.units[1] if len(self.units) > 1 else 0


def decode(insns):
    """yield Insn, skipping switch/array payloads properly"""
    pc = 0
    n = len(insns)
    while pc < n:
        unit = insns[pc]
        op = unit & 0xFF
        if op == 0 and unit >> 8 in (1, 2, 3):
            # payload: packed-switch / sparse-switch / fill-array
            kind = unit >> 8
            if pc + 1 >= n:
                return
            if kind == 1:
                size = 4 + 2 * insns[pc + 1]
            elif kind == 2:
                size = 2 + 4 * insns[pc + 1]
            else:
                if pc + 3 >= n:
                    return
                width = insns[pc + 1]
                count = insns[pc + 2] | (insns[pc + 3] << 16)
                size = 4 + (width * count + 1) // 2
            pc += max(size, 1)
            continue
        length = _LENGTHS[op]
        if pc + length > n:
            return
        yield Insn(pc=pc, op=op, units=tuple(insns[pc:pc + length]))
        pc += length


INVOKE_OPS = {0x6E, 0x6F, 0x70, 0x71, 0x72,
              0x74, 0x75, 0x76, 0x77, 0x78,
              0xFE, 0xFF}   # invoke-polymorphic[/range]
INVOKE_STATIC = {0x71, 0x77}


def invoke_regs(insn: Insn):
    """(method_index, [arg registers]) for an invoke insn"""
    if insn.op in (0x74, 0x75, 0x76, 0x77, 0x78):   # range
        count = insn.units[0] >> 8
        start = insn.units[2]
        return insn.units[1], list(range(start, start + count))
    count = (insn.units[0] >> 12) & 0xF
    g = (insn.units[0] >> 8) & 0xF
    third = insn.units[2]
    regs = [third & 0xF, (third >> 4) & 0xF,
            (third >> 8) & 0xF, (third >> 12) & 0xF, g]
    return insn.units[1], regs[:count]
