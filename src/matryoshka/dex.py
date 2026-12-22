"""dex parsing, the parts matryoshka actually needs.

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
    _pretty: str = field(default=None, compare=False, repr=False)

    def __post_init__(self):
        object.__setattr__(self, "_key",
                           (self.owner, self.name, self.proto))

    def pretty(self) -> str:
        # sorting paths/browse lists calls this a lot on a big
        # apk, and the replace() adds up. cache it on first use
        # (frozen, hence object.__setattr__).
        if self._pretty is None:
            cls = self.owner[1:-1].replace("/", ".") \
                if self.owner.startswith("L") else self.owner
            object.__setattr__(self, "_pretty", f"{cls}.{self.name}")
        return self._pretty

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
    version: str = ""   # "035".."041" from the magic, "" if unknown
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
    _total_insns: int = field(default=0, repr=False, compare=False)

    def string_at(self, idx):
        """decode string_id idx, caching into self.strings.

        the cache is the point and also the cost: walking every
        string of a big dex keeps every decoded str around after.
        callers that only need a few should ask for a few."""
        strings = self.strings
        if 0 <= idx < len(strings) and strings[idx] is not None:
            return strings[idx]
        if not 0 <= idx < len(self._string_offsets):
            raise DexError("string index out of range")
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
        if idx < len(strings):
            strings[idx] = text
        return text

    def all_strings(self, limit=None):
        """every string in the table, in string_id order.

        limit caps how many get decoded (and cached), because
        "all" on a hostile dex is 2M strings. no limit = you
        asked for it."""
        offsets = self._string_offsets
        n = len(offsets)
        if limit is not None:
            n = min(n, max(0, limit))
        # inlined string_at(): browsing a big apk decodes ~140k
        # strings here and the per-call bounds checks were a
        # visible slice of it. same results, same DexErrors.
        strings, blob, blen = self.strings, self._blob, len(self._blob)
        out = []
        append = out.append
        for i in range(n):
            if i < len(strings) and strings[i] is not None:
                append(strings[i])
                continue
            off = offsets[i]
            if off >= blen:
                raise DexError("string offset out of bounds")
            # uleb128 length prefix, almost always one byte
            byte = blob[off]
            if byte < 0x80:
                pos = off + 1
            else:
                _len, pos = _uleb(blob, off)
            end = blob.find(b"\x00", pos, pos + MAX_STRING_SCAN)
            text = "" if end == -1 else blob[pos:end].decode(
                "utf-8", errors="replace")
            if i < len(strings):
                strings[i] = text
            append(text)
        return out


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


# versions ART actually accepts. 036 is skipped on purpose (an
# old dalvik bug accepted it, so nobody may emit it), 009/013
# are pre-release formats that differ a lot. 041 is the
# container format: 120-byte header, several logical dex files
# concatenated, offsets relative to the physical file, a
# logical file may reference data later in the container.
DEX_VERSIONS = ("035", "037", "038", "039", "040", "041")
_MAX_LOGICAL_DEX = 256


def _dex_version(blob, off=0):
    """version string at header offset off, or raise clearly"""
    if len(blob) - off < 112:
        raise DexError("too small for a dex header")
    magic = blob[off:off + 8]
    if magic[:4] == b"cdex":
        # compact dex: ART-internal, written by dex2oat into
        # vdex/oat, never shipped in an apk. different header
        # and code_item preheaders, we don't pretend to read it.
        ver = magic[4:7].decode("ascii", "replace")
        raise DexError(
            f"compact dex (cdex {ver}) is an ART-internal format, "
            "not a standard dex; extract the standard dex from "
            "the vdex/oat first")
    if magic[:4] != b"dex\n" or magic[7] != 0 \
            or not magic[4:7].isdigit():
        raise DexError("not a dex file (bad magic)")
    version = magic[4:7].decode("ascii")
    if version not in DEX_VERSIONS:
        raise DexError(
            f"unsupported dex version {version} "
            f"(supported: {', '.join(DEX_VERSIONS)})")
    return version


def parse_dex(blob: bytes, name: str = "classes.dex") -> DexFile:
    """one dex. for a 041 container this is the first logical
    file; parse_dexes() gets all of them."""
    return _parse_dex_at(blob, name, 0)


def parse_dexes(blob: bytes, name: str = "classes.dex"):
    """every logical dex in blob: [parse_dex] normally, several
    for a 041 container."""
    version = _dex_version(blob)
    if version != "041":
        return [_parse_dex_at(blob, name, 0)]
    out, off = [], 0
    while off < len(blob):
        if len(out) >= _MAX_LOGICAL_DEX:
            raise DexError("dex container: too many logical dex files")
        label = name if not out else f"{name}#{len(out) + 1}"
        dex, file_size, container_size = _parse_dex_at(
            blob, label, off, want_sizes=True)
        out.append(dex)
        nxt = off + file_size
        if nxt >= container_size:
            break
        # file_size is defined as distance to the next header,
        # but some writers pad to 4 and don't count the pad
        if blob[nxt:nxt + 4] != b"dex\n":
            aligned = (nxt + 3) & ~3
            if blob[aligned:aligned + 4] == b"dex\n":
                nxt = aligned
        if nxt <= off:
            raise DexError("dex container: bad logical file_size")
        off = nxt
    return out


def _parse_dex_at(blob, name, header_off, want_sizes=False):
    version = _dex_version(blob, header_off)
    container = version == "041"
    want_header = 120 if container else 112
    if len(blob) - header_off < want_header:
        raise DexError("too small for a dex header")
    (file_size, header_size, endian, _l1, _l2, _map,
     s_size, s_off, t_size, t_off, p_size, p_off,
     f_size, f_off, m_size, m_off, c_size, c_off,
     _d_size, _d_off) = struct.unpack_from(
        "<20I", blob, header_off + 32)
    if header_size != want_header:
        raise DexError(
            f"bad header_size {header_size} for dex {version} "
            f"(want {want_header})")
    if endian != 0x12345678:
        raise DexError("big-endian dex, not handling that")
    container_size = file_size
    if container:
        container_size, header_offset = struct.unpack_from(
            "<II", blob, header_off + 112)
        if header_offset != header_off:
            raise DexError(
                "dex container: header_offset "
                f"{header_offset} doesn't match where the header "
                f"actually is ({header_off}); pass the whole "
                "container, not a slice of it")
        if container_size > len(blob):
            raise DexError("truncated dex container")
        if file_size < want_header or \
                header_off + file_size > container_size:
            raise DexError("truncated dex in container")
        # offsets are physical and may point past this logical
        # file into shared later data, so no slicing to
        # file_size here, only to the container bounds
        if container_size < len(blob):
            blob = blob[:container_size]
    else:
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

    dex = DexFile(name=name, version=version)
    dex._blob = blob
    dex._string_offsets = struct.unpack_from(
        f"<{s_size}I", blob, s_off) if s_size else ()

    # only decode strings the tables point at, a real dex has 100k
    # of them and we need maybe a tenth. the rest stay None until
    # somebody calls string_at/all_strings (browse does).
    dex.strings = [None] * s_size
    s = dex.string_at
    view = memoryview(blob)
    blen = len(blob)

    if t_size:
        dex.types = [s(i) for i in struct.unpack_from(
            f"<{t_size}I", blob, t_off)]
    types = dex.types

    def type_at(idx):
        if idx >= len(types):
            raise DexError("type index out of range")
        return types[idx]

    # whole tables via iter_unpack: one C loop instead of a
    # struct.unpack_from python call per row (65k methods a dex)
    for _shorty, ret_idx, params_off in struct.iter_unpack(
            "<III", view[p_off:p_off + 12 * p_size]):
        params = []
        if params_off:
            if params_off + 4 > blen:
                raise DexError("proto params out of bounds")
            (count,) = struct.unpack_from("<I", blob, params_off)
            if count > 255 or params_off + 4 + 2 * count > blen:
                raise DexError("proto params out of bounds")
            params = [type_at(i) for i in struct.unpack_from(
                f"<{count}H", blob, params_off + 4)] if count else []
        dex.protos.append("(" + "".join(params) + ")" + type_at(ret_idx))
    protos = dex.protos

    def proto_at(idx):
        if idx >= len(protos):
            raise DexError("proto index out of range")
        return protos[idx]

    dex.fields = [FieldRef(type_at(cls_idx), s(name_idx),
                           type_at(type_idx))
                  for cls_idx, type_idx, name_idx in
                  struct.iter_unpack(
                      "<HHI", view[f_off:f_off + 8 * f_size])]
    dex.methods = [MethodRef(type_at(cls_idx), s(name_idx),
                             proto_at(proto_idx))
                   for cls_idx, proto_idx, name_idx in
                   struct.iter_unpack(
                       "<HHI", view[m_off:m_off + 8 * m_size])]

    for (class_idx, access, super_idx, ifaces_off, _src, _ann,
         class_data_off, _static) in struct.iter_unpack(
            "<IIIIIIII", view[c_off:c_off + 32 * c_size]):
        cls = type_at(class_idx)
        dex.classes[cls] = access
        if super_idx != NO_INDEX:
            dex.supers[cls] = type_at(super_idx)
        if ifaces_off:
            if ifaces_off + 4 > blen:
                raise DexError("interfaces out of bounds")
            (count,) = struct.unpack_from("<I", blob, ifaces_off)
            if count > 1024 or ifaces_off + 4 + 2 * count > blen:
                raise DexError("interfaces out of bounds")
            dex.interfaces[cls] = [
                type_at(i) for i in struct.unpack_from(
                    f"<{count}H", blob, ifaces_off + 4)] if count else []
        if class_data_off:
            _read_class_data(blob, dex, class_data_off, cls)
    if want_sizes:
        return dex, file_size, container_size
    return dex


_CODE_HEAD = struct.Struct("<HHHHII")


@lru_cache(maxsize=4096)
def _insns_struct(n):
    # struct re-parses the format string every unpack_from;
    # method sizes repeat a lot, so keep the compiled ones
    return struct.Struct(f"<{n}H")


def _read_class_data(blob, dex, off, owner):
    # uleb128s here are almost all one byte (small deltas, access
    # flags), and there are ~1.3M of them in a big apk. inline
    # the fast path instead of a _uleb() call + tuple per value.
    blen = len(blob)
    pos = off

    def uleb(pos):
        if pos >= blen:
            raise DexError("truncated uleb128")
        byte = blob[pos]
        if byte < 0x80:
            return byte, pos + 1
        return _uleb(blob, pos)

    static_fields, pos = uleb(pos)
    instance_fields, pos = uleb(pos)
    direct_methods, pos = uleb(pos)
    virtual_methods, pos = uleb(pos)
    if static_fields + instance_fields > 100_000:
        raise DexError("too many fields in class_data")
    if direct_methods + virtual_methods > 100_000:
        raise DexError("too many methods in class_data")
    fields, methods = dex.fields, dex.methods
    defined_fields, defined = dex.defined_fields, dex.defined
    if len(defined_fields) + static_fields + instance_fields \
            > MAX_DEFINED:
        raise DexError("too many defined fields")
    if len(defined) + direct_methods + virtual_methods > MAX_DEFINED:
        raise DexError("too many defined methods")
    # field indices are delta-encoded per group, static and
    # instance each restart from zero. easy to get wrong, the
    # old code just skipped these so nobody noticed.
    for count in (static_fields, instance_fields):
        idx = 0
        for _ in range(count):
            diff, pos = uleb(pos)
            access, pos = uleb(pos)
            idx += diff
            if idx >= len(fields):
                raise DexError("defined field index out of range")
            ref = fields[idx]
            defined_fields.append(DefinedField(
                owner=owner, name=ref.name, type=ref.type,
                access=access))
    total_insns = dex._total_insns
    for count in (direct_methods, virtual_methods):
        idx = 0
        for _ in range(count):
            diff, pos = uleb(pos)
            access, pos = uleb(pos)
            code_off, pos = uleb(pos)
            idx += diff
            if idx >= len(methods):
                raise DexError("defined method index out of range")
            method = DefinedMethod(ref=methods[idx], access=access,
                                   dex_name=dex.name)
            if code_off:
                # _read_code inlined, 250k calls on a big apk
                if code_off + 16 > blen:
                    raise DexError("code_item out of bounds")
                registers, ins, _outs, _tries, _debug, size = \
                    _CODE_HEAD.unpack_from(blob, code_off)
                start = code_off + 16
                if size > 1_000_000 or start + 2 * size > blen:
                    raise DexError("insns out of bounds")
                if ins > registers:
                    raise DexError("code_item ins > registers")
                total_insns += size
                if total_insns > MAX_TOTAL_INSNS:
                    raise DexError("too many instructions in dex")
                method.registers = registers
                method.ins = ins
                method.insns = _insns_struct(size).unpack_from(
                    blob, start)
            defined.append(method)
    dex._total_insns = total_insns


def _read_code(blob, method, off):
    if off + 16 > len(blob):
        raise DexError("code_item out of bounds")
    registers, ins, _outs, _tries, _debug, insns_size = \
        _CODE_HEAD.unpack_from(blob, off)
    start = off + 16
    if insns_size > 1_000_000 or start + 2 * insns_size > len(blob):
        raise DexError("insns out of bounds")
    if ins > registers:
        raise DexError("code_item ins > registers")
    method.registers = registers
    method.ins = ins
    method.insns = _insns_struct(insns_size).unpack_from(blob, start)


# instruction lengths in 16-bit units, by opcode. the boring table
# every dex tool has. payload pseudo-ops handled in decode().
# checked against the dalvik bytecode spec row by row: unused
# opcodes (3e-43, 73, 79-7a, e3-ef, f0-f9) are 1 unit so a
# stray one desyncs by the least possible amount, and the new
# stuff is fa/fb invoke-custom[/range] 3, fc const-method-handle
# 2, fd const-method-type 2, fe/ff invoke-polymorphic[/range] 4.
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


def _payload_size(insns, pc, n, kind):
    """units in a switch/fill-array payload, None if truncated"""
    if pc + 1 >= n:
        return None
    if kind == 1:       # packed-switch
        return 4 + 2 * insns[pc + 1]
    if kind == 2:       # sparse-switch
        return 2 + 4 * insns[pc + 1]
    if pc + 3 >= n:     # fill-array-data
        return None
    width = insns[pc + 1]
    count = insns[pc + 2] | (insns[pc + 3] << 16)
    return 4 + (width * count + 1) // 2


def decode(insns):
    """yield Insn, skipping switch/array payloads properly"""
    pc = 0
    n = len(insns)
    lengths = _LENGTHS
    is_tuple = type(insns) is tuple
    while pc < n:
        unit = insns[pc]
        op = unit & 0xFF
        if op == 0 and unit >> 8 in (1, 2, 3):
            size = _payload_size(insns, pc, n, unit >> 8)
            if size is None:
                return
            pc += max(size, 1)
            continue
        length = lengths[op]
        if pc + length > n:
            return
        # tuple slice is already a tuple, tuple(slice) copied it
        units = insns[pc:pc + length]
        yield Insn(pc, op, units if is_tuple else tuple(units))
        pc += length


INVOKE_OPS = {0x6E, 0x6F, 0x70, 0x71, 0x72,
              0x74, 0x75, 0x76, 0x77, 0x78,
              0xFE, 0xFF}   # invoke-polymorphic[/range]
INVOKE_STATIC = {0x71, 0x77}
INVOKE_CUSTOM_OPS = {0xFA, 0xFB}
# reserved/unused in every dex version we accept
UNUSED_OPS = frozenset(
    list(range(0x3E, 0x44)) + [0x73, 0x79, 0x7A]
    + list(range(0xE3, 0xF0)) + list(range(0xF0, 0xFA)))
OPCODE_LENGTHS = tuple(_LENGTHS)


def _invoke_regs_at(insns, pc, op):
    """(method_index, regs tuple) reading units in place"""
    if op in (0x74, 0x75, 0x76, 0x77, 0x78, 0xFF):   # range forms
        count = insns[pc] >> 8
        start = insns[pc + 2]
        return insns[pc + 1], tuple(range(start, start + count))
    unit = insns[pc]
    count = (unit >> 12) & 0xF
    third = insns[pc + 2]
    regs = (third & 0xF, (third >> 4) & 0xF,
            (third >> 8) & 0xF, (third >> 12) & 0xF,
            (unit >> 8) & 0xF)
    return insns[pc + 1], regs[:count]


def invoke_regs(insn: Insn):
    """(method_index, [arg registers]) for an invoke insn"""
    idx, regs = _invoke_regs_at(insn.units, 0, insn.op)
    return idx, list(regs)


def scan_invokes(insns):
    """([(pc, op, method_idx, regs)], invoke_custom_count)

    the call-graph builder only needs invokes, decoding every
    instruction into an Insn object for that was most of
    Analyzer.__init__ on a big apk. same walk, no objects.
    truncated tail instruction ends the scan, like decode()."""
    out = []
    custom = 0
    pc, n, lengths = 0, len(insns), _LENGTHS
    while pc < n:
        unit = insns[pc]
        op = unit & 0xFF
        if op == 0 and unit >> 8 in (1, 2, 3):
            size = _payload_size(insns, pc, n, unit >> 8)
            if size is None:
                break
            pc += max(size, 1)
            continue
        length = lengths[op]
        if pc + length > n:
            break
        if op in INVOKE_OPS:
            idx, regs = _invoke_regs_at(insns, pc, op)
            out.append((pc, op, idx, regs))
        elif op in INVOKE_CUSTOM_OPS:
            custom += 1
        pc += length
    return out, custom


def const_string_refs(insns):
    """[(pc, string_idx)] for const-string[/jumbo], no Insns"""
    out = []
    pc, n, lengths = 0, len(insns), _LENGTHS
    while pc < n:
        unit = insns[pc]
        op = unit & 0xFF
        if op == 0 and unit >> 8 in (1, 2, 3):
            size = _payload_size(insns, pc, n, unit >> 8)
            if size is None:
                break
            pc += max(size, 1)
            continue
        length = lengths[op]
        if pc + length > n:
            break
        if op == 0x1A:
            out.append((pc, insns[pc + 1]))
        elif op == 0x1B:
            out.append((pc, insns[pc + 1] | (insns[pc + 2] << 16)))
        pc += length
    return out
