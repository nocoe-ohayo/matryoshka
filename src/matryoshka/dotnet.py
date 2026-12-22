"""dotnet assemblies, first pass.

rea drives a real decompiler for .net. this is the other end:
parse the pe cli header + ecma-335 metadata myself (tables,
#strings/#us/#blob heaps), walk il tokens, and print the same
shape as the apk/jar reports -- entry -> dangerous call, who
calls who, pinvoke imports, user strings with urls/secrets
redacted. no ilspy, no mono, zero deps.

it is not a decompiler and the il walk is token-level: call /
callvirt / newobj / ldftn targets resolve, locals and the
operand stack are not modelled, so a path says "reachable",
never "tainted". reflection and dynamic call sites are counted
as blind spots instead of guessed.
"""

from __future__ import annotations

import re
import struct
from collections import deque
from pathlib import Path

MAX_TYPES = 20000
MAX_METHODS = 60000
MAX_IL_BYTES = 64 * 1024 * 1024


class DotnetError(Exception):
    pass


# --- ecma-335 table schemas (II.22) -------------------------------
# column kinds: u8/u16/u32, str/guid/blob heap index,
# ("idx", table), ("coded", name)
_TABLES = {
    0: ("Module", ["u16", "str", "guid", "guid", "guid"]),
    1: ("TypeRef", [("coded", "ResolutionScope"), "str", "str"]),
    2: ("TypeDef", ["u32", "str", "str",
                    ("coded", "TypeDefOrRef"),
                    ("idx", 4), ("idx", 6)]),
    3: ("FieldPtr", [("idx", 4)]),
    4: ("Field", ["u16", "str", "blob"]),
    5: ("MethodPtr", [("idx", 6)]),
    6: ("MethodDef", ["u32", "u16", "u16", "str", "blob",
                      ("idx", 8)]),
    7: ("ParamPtr", [("idx", 8)]),
    8: ("Param", ["u16", "u16", "str"]),
    9: ("InterfaceImpl", [("idx", 2),
                          ("coded", "TypeDefOrRef")]),
    10: ("MemberRef", [("coded", "MemberRefParent"), "str", "blob"]),
    11: ("Constant", ["u16", ("coded", "HasConstant"), "blob"]),
    12: ("CustomAttribute", [("coded", "HasCustomAttribute"),
                             ("coded", "CustomAttributeType"),
                             "blob"]),
    13: ("FieldMarshal", [("coded", "HasFieldMarshal"), "blob"]),
    14: ("DeclSecurity", ["u16", ("coded", "HasDeclSecurity"),
                          "blob"]),
    15: ("ClassLayout", ["u16", "u32", ("idx", 2)]),
    16: ("FieldLayout", ["u32", ("idx", 4)]),
    17: ("StandAloneSig", ["blob"]),
    18: ("EventMap", [("idx", 2), ("idx", 20)]),
    19: ("EventPtr", [("idx", 20)]),
    20: ("Event", ["u16", "str", ("coded", "TypeDefOrRef")]),
    21: ("PropertyMap", [("idx", 2), ("idx", 23)]),
    22: ("PropertyPtr", [("idx", 23)]),
    23: ("Property", ["u16", "str", "blob"]),
    24: ("MethodSemantics", ["u16", ("idx", 6),
                             ("coded", "HasSemantics")]),
    25: ("MethodImpl", [("idx", 2),
                        ("coded", "MethodDefOrRef"),
                        ("coded", "MethodDefOrRef")]),
    26: ("ModuleRef", ["str"]),
    27: ("TypeSpec", ["blob"]),
    28: ("ImplMap", ["u16", ("coded", "MemberForwarded"), "str",
                     ("idx", 26)]),
    29: ("FieldRVA", ["u32", ("idx", 4)]),
    30: ("ENCLog", ["u32", "u32"]),
    31: ("ENCMap", ["u32"]),
    32: ("Assembly", ["u32", "u16", "u16", "u16", "u16", "u32",
                      "blob", "str", "str"]),
    33: ("AssemblyProcessor", ["u32"]),
    34: ("AssemblyOS", ["u32", "u32", "u32"]),
    35: ("AssemblyRef", ["u16", "u16", "u16", "u16", "u32",
                         "blob", "str", "str", "blob"]),
    36: ("AssemblyRefProcessor", ["u32", ("idx", 35)]),
    37: ("AssemblyRefOS", ["u32", "u32", "u32", ("idx", 35)]),
    38: ("File", ["u32", "str", "blob"]),
    39: ("ExportedType", ["u32", "u32", "str", "str",
                          ("coded", "Implementation")]),
    40: ("ManifestResource", ["u32", "u32", "str",
                              ("coded", "Implementation")]),
    41: ("NestedClass", [("idx", 2), ("idx", 2)]),
    42: ("GenericParam", ["u16", "u16",
                          ("coded", "TypeOrMethodDef"), "str"]),
    43: ("MethodSpec", [("coded", "MethodDefOrRef"), "blob"]),
    44: ("GenericParamConstraint",
         [("idx", 42), ("coded", "TypeDefOrRef")]),
}

_CODED = {
    "TypeDefOrRef": ([2, 1, 27], 2),
    "HasConstant": ([4, 8, 23], 2),
    "HasCustomAttribute": (
        [6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32,
         35, 38, 39, 40, 42, 44, 43], 5),
    "HasFieldMarshal": ([4, 8], 1),
    "HasDeclSecurity": ([2, 6, 32], 2),
    "MemberRefParent": ([2, 1, 26, 6, 27], 3),
    "HasSemantics": ([20, 23], 1),
    "MethodDefOrRef": ([6, 10], 1),
    "MemberForwarded": ([4, 6], 1),
    "Implementation": ([38, 35, 39], 2),
    "CustomAttributeType": ([None, None, 6, 10, None], 3),
    "ResolutionScope": ([0, 26, 35, 1], 2),
    "TypeOrMethodDef": ([2, 6], 1),
}


def _compressed(data, pos):
    """ecma compressed unsigned int -> (value, next_pos)."""
    if pos >= len(data):
        raise DotnetError("compressed int past end of heap")
    b0 = data[pos]
    if b0 & 0x80 == 0:
        return b0, pos + 1
    if b0 & 0xC0 == 0x80:
        if pos + 2 > len(data):
            raise DotnetError("truncated compressed int")
        return ((b0 & 0x3F) << 8) | data[pos + 1], pos + 2
    if b0 & 0xE0 == 0xC0:
        if pos + 4 > len(data):
            raise DotnetError("truncated compressed int")
        return (struct.unpack_from(">I", data, pos)[0]
                & 0x1FFFFFFF), pos + 4
    raise DotnetError(f"bad compressed int lead byte {b0:#x}")


class _Pe:
    def __init__(self, blob):
        if len(blob) < 64 or blob[:2] != b"MZ":
            raise DotnetError("not a pe file (no MZ header)")
        e_lfanew, = struct.unpack_from("<I", blob, 0x3C)
        if (e_lfanew + 24 > len(blob)
                or blob[e_lfanew:e_lfanew + 4] != b"PE\0\0"):
            raise DotnetError("not a pe file (no PE signature)")
        coff = e_lfanew + 4
        (self.machine, nsections, self.timestamp, _s, _n,
         opt_size, self.characteristics) = struct.unpack_from(
            "<HHIIIHH", blob, coff)
        opt = coff + 20
        if opt + 2 > len(blob):
            raise DotnetError("truncated pe optional header")
        magic, = struct.unpack_from("<H", blob, opt)
        if magic == 0x20B:
            self.bits = 64
        elif magic == 0x10B:
            self.bits = 32
        else:
            raise DotnetError(f"bad optional header magic {magic:#x}")
        dirs_at = opt + (112 if self.bits == 64 else 96)
        self.dirs = []
        for i in range(16):
            pos = dirs_at + i * 8
            if pos + 8 <= len(blob) and pos + 8 <= opt + opt_size:
                self.dirs.append(struct.unpack_from("<II", blob, pos))
            else:
                self.dirs.append((0, 0))
        self.sections = []
        sect_at = opt + opt_size
        for i in range(min(nsections, 96)):
            pos = sect_at + i * 40
            if pos + 40 > len(blob):
                break
            name = blob[pos:pos + 8].split(b"\0")[0].decode(
                "utf-8", "replace")
            vsize, vaddr, raw_size, raw_off = struct.unpack_from(
                "<IIII", blob, pos + 8)
            self.sections.append({
                "name": name, "virtual_size": vsize,
                "virtual_address": vaddr, "raw_size": raw_size,
                "raw_offset": raw_off})
        self.blob = blob

    def rva2off(self, rva):
        for s in self.sections:
            span = max(s["virtual_size"], s["raw_size"])
            if s["virtual_address"] <= rva < s["virtual_address"] + span:
                off = s["raw_offset"] + (rva - s["virtual_address"])
                return off if off < len(self.blob) else None
        return rva if 0 <= rva < len(self.blob) else None

    def slice_rva(self, rva, size):
        off = self.rva2off(rva)
        if off is None:
            return None
        return self.blob[off:off + size]


class _Metadata:
    def __init__(self, data):
        # data = metadata root .. end of metadata directory
        if len(data) < 16 or data[:4] != b"BSJB":
            raise DotnetError("no BSJB metadata signature, "
                              "not a managed assembly?")
        _sig, self.major, self.minor, _res, ver_len = \
            struct.unpack_from("<IHHII", data, 0)
        pos = 16
        if pos + ver_len + 4 > len(data):
            raise DotnetError("truncated metadata root")
        self.version = data[pos:pos + ver_len].split(b"\0")[0] \
            .decode("utf-8", "replace")
        pos += (ver_len + 3) & ~3
        _flags, nstreams = struct.unpack_from("<HH", data, pos)
        pos += 4
        self.streams = {}
        for _ in range(min(nstreams, 32)):
            if pos + 8 > len(data):
                raise DotnetError("truncated stream header")
            off, size = struct.unpack_from("<II", data, pos)
            pos += 8
            end = data.find(b"\0", pos)
            if end < 0 or end - pos > 64:
                raise DotnetError("bad stream name")
            name = data[pos:end].decode("ascii", "replace")
            pos += ((end - pos + 1) + 3) & ~3
            if off + size > len(data):
                # lying stream size: clamp, say so upstream
                size = max(0, len(data) - off)
            self.streams[name] = data[off:off + size]
        self.data = data
        self._parse_tables()

    # heaps ------------------------------------------------------
    def string(self, idx):
        heap = self.streams.get("#Strings", b"")
        if idx <= 0 or idx >= len(heap):
            return ""
        end = heap.find(b"\0", idx)
        if end < 0:
            end = len(heap)
        return heap[idx:end].decode("utf-8", "replace")

    def blob_bytes(self, idx):
        heap = self.streams.get("#Blob", b"")
        if idx <= 0 or idx >= len(heap):
            return b""
        try:
            size, pos = _compressed(heap, idx)
        except DotnetError:
            return b""
        return heap[pos:pos + size]

    def guid(self, idx):
        heap = self.streams.get("#GUID", b"")
        if idx <= 0:
            return None
        pos = (idx - 1) * 16
        if pos + 16 > len(heap):
            return None
        g = heap[pos:pos + 16]
        d1, d2, d3 = struct.unpack_from("<IHH", g, 0)
        return (f"{d1:08x}-{d2:04x}-{d3:04x}-"
                f"{g[8]:02x}{g[9]:02x}-" + g[10:].hex())

    def user_string(self, idx):
        heap = self.streams.get("#US", b"")
        if idx <= 0 or idx >= len(heap):
            return ""
        try:
            size, pos = _compressed(heap, idx)
        except DotnetError:
            return ""
        raw = heap[pos:pos + size]
        if raw:
            raw = raw[:-1]        # terminal flag byte
        return raw.decode("utf-16-le", "replace")

    def all_user_strings(self, limit=20000):
        heap = self.streams.get("#US", b"")
        out, pos = [], 1
        while pos < len(heap) and len(out) < limit:
            try:
                size, start = _compressed(heap, pos)
            except DotnetError:
                break
            if size <= 0 or start + size > len(heap):
                break
            raw = heap[start:start + size - 1] if size else b""
            out.append(raw.decode("utf-16-le", "replace"))
            pos = start + size
        return out

    # tables -----------------------------------------------------
    def _parse_tables(self):
        stream = None
        for name in ("#~", "#-"):
            if name in self.streams:
                stream = self.streams[name]
                self.tables_stream = name
                break
        if stream is None:
            raise DotnetError("no #~ tables stream")
        if len(stream) < 24:
            raise DotnetError("truncated #~ stream")
        (_res, self.table_major, self.table_minor, heap_sizes,
         _r, valid, _sorted) = struct.unpack_from(
            "<IBBBBQQ", stream, 0)
        self.heap_sizes = heap_sizes
        self.row_counts = {}
        pos = 24
        for tid in range(64):
            if valid >> tid & 1:
                if pos + 4 > len(stream):
                    raise DotnetError("truncated table row counts")
                self.row_counts[tid], = struct.unpack_from(
                    "<I", stream, pos)
                pos += 4
        unknown = [t for t in self.row_counts if t not in _TABLES]
        if unknown:
            raise DotnetError(
                f"unknown metadata tables {unknown}, cannot "
                "compute row sizes")
        self.rows = {}
        for tid in sorted(self.row_counts):
            count = self.row_counts[tid]
            cols = _TABLES[tid][1]
            widths = [self._col_width(c) for c in cols]
            row_size = sum(widths)
            rows = []
            for _ in range(count):
                if pos + row_size > len(stream):
                    raise DotnetError(
                        f"table {_TABLES[tid][0]} runs past "
                        "the #~ stream")
                row, p = [], pos
                for col, w in zip(cols, widths):
                    row.append(int.from_bytes(
                        stream[p:p + w], "little"))
                    p += w
                rows.append(row)
                pos = p
            self.rows[tid] = rows

    def _col_width(self, col):
        if col == "u8":
            return 1
        if col == "u16":
            return 2
        if col == "u32":
            return 4
        if col == "str":
            return 4 if self.heap_sizes & 1 else 2
        if col == "guid":
            return 4 if self.heap_sizes & 2 else 2
        if col == "blob":
            return 4 if self.heap_sizes & 4 else 2
        kind, arg = col
        if kind == "idx":
            return 2 if self.row_counts.get(arg, 0) < 65536 else 4
        tables, bits = _CODED[arg]
        biggest = max((self.row_counts.get(t, 0)
                       for t in tables if t is not None),
                      default=0)
        return 2 if biggest < (1 << (16 - bits)) else 4

    def coded(self, name, value):
        """coded index -> (table_id, rid) or (None, 0)."""
        tables, bits = _CODED[name]
        tag = value & ((1 << bits) - 1)
        rid = value >> bits
        if tag >= len(tables) or tables[tag] is None:
            return None, rid
        return tables[tag], rid

    def row(self, tid, rid):
        rows = self.rows.get(tid) or []
        if 1 <= rid <= len(rows):
            return rows[rid - 1]
        return None


# --- dangerous member refs ---------------------------------------
# (type suffix, method) -> (category, severity). matched on the
# memberref parent type name, which is all metadata gives us.
_SINKS = {
    ("System.Diagnostics.Process", "Start"):
        ("command exec", "critical"),
    ("System.Reflection.Assembly", "Load"):
        ("dynamic load", "high"),
    ("System.Reflection.Assembly", "LoadFrom"):
        ("dynamic load", "high"),
    ("System.Reflection.Assembly", "LoadFile"):
        ("dynamic load", "high"),
    ("System.Reflection.Assembly", "UnsafeLoadFrom"):
        ("dynamic load", "high"),
    ("System.Activator", "CreateInstance"):
        ("dynamic instantiate", "medium"),
    ("System.Runtime.Serialization.Formatters.Binary."
     "BinaryFormatter", "Deserialize"):
        ("deserialization", "critical"),
    ("System.Runtime.Serialization.Formatters.Binary."
     "BinaryFormatter", "UnsafeDeserialize"):
        ("deserialization", "critical"),
    ("System.Runtime.Serialization.NetDataContractSerializer",
     "ReadObject"): ("deserialization", "high"),
    ("System.Runtime.Serialization.Formatters.Soap."
     "SoapFormatter", "Deserialize"):
        ("deserialization", "critical"),
    ("System.Web.UI.ObjectStateFormatter", "Deserialize"):
        ("deserialization", "critical"),
    ("System.Web.UI.LosFormatter", "Deserialize"):
        ("deserialization", "critical"),
    ("System.Xml.Serialization.XmlSerializer", "Deserialize"):
        ("deserialization", "high"),
    ("System.Runtime.Serialization.DataContractSerializer",
     "ReadObject"): ("deserialization", "high"),
    ("Newtonsoft.Json.JsonConvert", "DeserializeObject"):
        ("deserialization", "medium"),
    ("System.Data.SqlClient.SqlCommand", "ExecuteNonQuery"):
        ("sql", "high"),
    ("System.Data.SqlClient.SqlCommand", "ExecuteReader"):
        ("sql", "high"),
    ("System.Data.SqlClient.SqlCommand", "ExecuteScalar"):
        ("sql", "high"),
    ("Microsoft.Data.SqlClient.SqlCommand", "ExecuteNonQuery"):
        ("sql", "high"),
    ("System.Net.WebClient", "DownloadString"):
        ("network download", "high"),
    ("System.Net.WebClient", "DownloadData"):
        ("network download", "high"),
    ("System.Net.WebClient", "DownloadFile"):
        ("network download", "high"),
    ("System.Net.WebClient", "UploadData"):
        ("network upload", "medium"),
    ("System.Net.WebClient", "UploadString"):
        ("network upload", "medium"),
    ("System.Net.Sockets.Socket", "Connect"):
        ("network", "medium"),
    ("System.Net.Sockets.TcpListener", "Start"):
        ("network listen", "medium"),
    ("System.IO.File", "WriteAllBytes"):
        ("file write", "medium"),
    ("System.IO.File", "WriteAllText"):
        ("file write", "medium"),
    ("System.IO.File", "Delete"): ("file delete", "medium"),
    ("Microsoft.Win32.Registry", "SetValue"):
        ("registry write", "medium"),
    ("System.Runtime.InteropServices.Marshal",
     "GetDelegateForFunctionPointer"):
        ("native delegate", "high"),
    ("System.Runtime.InteropServices.Marshal",
     "PtrToStructure"): ("native marshal", "medium"),
    ("System.Reflection.MethodInfo", "Invoke"):
        ("reflection invoke", "high"),
    ("System.Reflection.MethodBase", "Invoke"):
        ("reflection invoke", "high"),
    ("System.Type", "GetType"): ("reflection", "medium"),
    ("System.Management.Automation.PowerShell", "AddScript"):
        ("powershell", "critical"),
    ("System.Management.Automation.PowerShell", "Invoke"):
        ("powershell", "high"),
    ("System.Xml.XmlDocument", "Load"): ("xml load", "medium"),
    ("System.Xml.Xsl.XslCompiledTransform", "Load"):
        ("xslt load", "high"),
    ("System.Net.WebRequest", "Create"): ("network", "medium"),
    ("System.Net.Http.HttpClient", "GetStringAsync"):
        ("network", "low"),
    ("System.Net.Http.HttpClient", "PostAsync"):
        ("network", "low"),
    ("System.Security.Cryptography.DES", "Create"):
        ("weak crypto", "medium"),
    ("System.Security.Cryptography.MD5", "Create"):
        ("weak hash", "low"),
    ("System.Security.Cryptography.SHA1", "Create"):
        ("weak hash", "low"),
}
# ctor sinks: newobj on these types is the interesting bit
_CTOR_SINKS = {
    "System.Diagnostics.ProcessStartInfo":
        ("command exec setup", "high"),
    "System.Data.SqlClient.SqlCommand": ("sql", "high"),
    "Microsoft.Data.SqlClient.SqlCommand": ("sql", "high"),
    "System.Reflection.Emit.DynamicMethod":
        ("dynamic codegen", "high"),
    "System.CodeDom.Compiler.CodeDomProvider":
        ("dynamic compile", "high"),
}
_DANGEROUS_PINVOKE = {
    "VirtualAlloc", "VirtualAllocEx", "VirtualProtect",
    "CreateRemoteThread", "WriteProcessMemory",
    "NtAllocateVirtualMemory", "NtWriteVirtualMemory",
    "QueueUserAPC", "SetWindowsHookEx", "ShellExecute",
    "ShellExecuteEx", "WinExec", "URLDownloadToFile",
    "InternetOpenUrl", "CryptDecrypt", "RtlMoveMemory",
}

# il operand sizes. token = 4-byte metadata token.
_TOKEN_OPS = {0x26, 0x27, 0x28, 0x6F, 0x70, 0x71, 0x72, 0x73,
              0x74, 0x75, 0x79, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F,
              0x80, 0x81, 0x8C, 0x8D, 0x8F, 0xA3, 0xA4, 0xA5,
              0xC2, 0xC6, 0xD0}
# note: 0x26 is pop in real il; jmp/call/calli are 27/28/29.
_TOKEN_OPS = {0x27, 0x28, 0x29, 0x6F, 0x70, 0x71, 0x72, 0x73,
              0x74, 0x75, 0x79, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F,
              0x80, 0x81, 0x8C, 0x8D, 0x8F, 0xA3, 0xA4, 0xA5,
              0xC2, 0xC6, 0xD0}
_CALL_OPS = {0x28: "call", 0x29: "calli", 0x6F: "callvirt",
             0x73: "newobj", 0x27: "jmp"}
_FE_TOKEN_OPS = {0x06, 0x07, 0x15, 0x16, 0x1C}   # ldftn etc
_FE_U16_OPS = {0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E}
_FE_U8_OPS = {0x12, 0x19}                        # unaligned, no.


def _scan_il(code):
    """-> (calls, strings, reflection-ish count, bad_offset)

    calls: [(offset, opname, token)], strings: [(offset, token)]
    token-level only, on purpose.
    """
    calls, strings, dyn = [], [], 0
    pos, n = 0, len(code)
    while pos < n:
        start = pos
        op = code[pos]
        pos += 1
        if op == 0xFE:
            if pos >= n:
                return calls, strings, dyn, start
            op2 = code[pos]
            pos += 1
            if op2 in _FE_TOKEN_OPS:
                if pos + 4 > n:
                    return calls, strings, dyn, start
                token, = struct.unpack_from("<I", code, pos)
                pos += 4
                if op2 in (0x06, 0x07):
                    calls.append((start, "ldftn", token))
            elif op2 in _FE_U16_OPS:
                pos += 2
            elif op2 in _FE_U8_OPS:
                pos += 1
            elif op2 in (0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
                         0x0F, 0x11, 0x13, 0x14, 0x17, 0x18,
                         0x1A, 0x1D, 0x1E):
                pass
            else:
                return calls, strings, dyn, start
            continue
        if op in _TOKEN_OPS:
            if pos + 4 > n:
                return calls, strings, dyn, start
            token, = struct.unpack_from("<I", code, pos)
            pos += 4
            if op == 0x72:
                strings.append((start, token))
            elif op in _CALL_OPS:
                calls.append((start, _CALL_OPS[op], token))
                if op == 0x29:
                    dyn += 1          # calli: target unknown
            continue
        if 0x0E <= op <= 0x13 or op == 0x1F:
            pos += 1                  # short var / ldc.i4.s
        elif op in (0x20, 0x22):
            pos += 4
        elif op in (0x21, 0x23):
            pos += 8
        elif 0x2B <= op <= 0x37 or op == 0xDD:
            pos += 1                  # short branch / leave.s
        elif 0x38 <= op <= 0x44 or op == 0xDE:
            pos += 4                  # long branch / leave
        elif op == 0x45:              # switch
            if pos + 4 > n:
                return calls, strings, dyn, start
            count, = struct.unpack_from("<I", code, pos)
            pos += 4 + 4 * count
        elif op <= 0xE0:
            pass                      # no-operand majority
        else:
            return calls, strings, dyn, start
        if pos > n:
            return calls, strings, dyn, start
    return calls, strings, dyn, None


_URL_RX = re.compile(r"https?://[^\s\"'<>\)\]]+")
_SECRET_RX = re.compile(
    r"(?i)\b(api[_-]?key|secret|access[_-]?token|password|"
    r"passwd)\b\s*[:=]\s*[\"']?([A-Za-z0-9_./+=-]{8,})")


def _redact(value):
    return value[:4] + f"…({len(value)} chars)" \
        if len(value) > 8 else value[:2] + "…"


def analyze_dotnet(path, limit=100):
    p = Path(path)
    blob = p.read_bytes()
    return parse_dotnet(blob, p.name, limit=limit)


def parse_dotnet(blob, name="app.exe", limit=100):
    pe = _Pe(blob)
    warnings = []
    cli_rva, cli_size = pe.dirs[14]
    if not cli_rva:
        raise DotnetError(
            "pe has no cli header (data directory 14), "
            "native binary, not a .net assembly")
    cli = pe.slice_rva(cli_rva, max(cli_size, 72))
    if not cli or len(cli) < 72:
        raise DotnetError("cli header points outside the file")
    (_cb, rt_major, rt_minor, meta_rva, meta_size, cli_flags,
     entry_token, res_rva, res_size, sn_rva, sn_size) = \
        struct.unpack_from("<IHHIIIIIIII", cli, 0)
    meta_blob = pe.slice_rva(meta_rva, meta_size)
    if not meta_blob:
        raise DotnetError("metadata directory points outside "
                          "the file")
    md = _Metadata(meta_blob)

    # names -------------------------------------------------------
    def type_name(tid, rid):
        row = md.row(tid, rid)
        if row is None:
            return f"<{tid}:{rid}>"
        if tid == 1:
            ns, nm = md.string(row[2]), md.string(row[1])
        elif tid == 2:
            ns, nm = md.string(row[2]), md.string(row[1])
        elif tid == 27:
            return "<typespec>"
        elif tid == 26:
            return md.string(row[0])
        else:
            return f"<{tid}:{rid}>"
        return f"{ns}.{nm}" if ns else nm

    def parent_name(coded_value):
        tid, rid = md.coded("MemberRefParent", coded_value)
        if tid == 6:
            return "<method>"
        return type_name(tid, rid) if tid is not None else "?"

    types = []
    typedefs = md.rows.get(2) or []
    methoddefs = md.rows.get(6) or []
    for i, row in enumerate(typedefs[:MAX_TYPES]):
        flags = row[0]
        m_start = row[5]
        m_end = (typedefs[i + 1][5] if i + 1 < len(typedefs)
                 else len(methoddefs) + 1)
        types.append({
            "rid": i + 1,
            "name": type_name(2, i + 1),
            "flags": flags,
            "public": (flags & 7) in (1, 2),
            "interface": bool(flags & 0x20),
            "abstract": bool(flags & 0x80),
            "sealed": bool(flags & 0x100),
            "method_start": m_start,
            "method_count": max(0, m_end - m_start),
            "extends": None,
        })
        tid, rid = md.coded("TypeDefOrRef", row[3])
        if tid is not None and rid:
            types[-1]["extends"] = type_name(tid, rid)

    # owner lookup that does not trust empty ranges
    def method_owner(rid):
        best = None
        for t in types:
            if t["method_start"] <= rid < \
                    t["method_start"] + t["method_count"]:
                best = t["name"]
        return best or "?"

    methods = []
    for i, row in enumerate(methoddefs[:MAX_METHODS]):
        rva, impl_flags, flags = row[0], row[1], row[2]
        mname = md.string(row[3])
        owner = method_owner(i + 1)
        methods.append({
            "rid": i + 1, "name": mname,
            "full": f"{owner}.{mname}",
            "rva": rva, "impl_flags": impl_flags,
            "flags": flags,
            "public": (flags & 7) == 6,
            "static": bool(flags & 0x10),
            "pinvoke": bool(impl_flags & 0x2000),
            "internal_call": bool(impl_flags & 0x1000),
            "native": bool(impl_flags & 1),
            "calls": [], "strings": [], "il_size": 0,
        })

    memberrefs = []
    for i, row in enumerate(md.rows.get(10) or []):
        parent = parent_name(row[0])
        mname = md.string(row[1])
        memberrefs.append({
            "rid": i + 1, "parent": parent, "name": mname,
            "full": f"{parent}.{mname}",
        })

    # pinvoke imports ---------------------------------------------
    pinvokes = []
    pinvoke_by_method = {}
    for row in md.rows.get(28) or []:
        _map_flags, forwarded, import_name, scope = row
        tid, rid = md.coded("MemberForwarded", forwarded)
        dll = ""
        mref = md.row(26, scope)
        if mref:
            dll = md.string(mref[0])
        entry = {"dll": dll, "import": md.string(import_name),
                 "method_rid": rid if tid == 6 else None}
        pinvokes.append(entry)
        if tid == 6:
            pinvoke_by_method[rid] = entry

    # il walk ------------------------------------------------------
    total_il = 0
    bad_methods = 0
    dyn_calls = 0
    for m in methods:
        if not m["rva"] or m["pinvoke"]:
            continue
        off = pe.rva2off(m["rva"])
        if off is None or off >= len(blob):
            warnings.append(f"{m['full']}: rva outside file")
            continue
        first = blob[off]
        if first & 3 == 2:                    # tiny header
            size = first >> 2
            code = blob[off + 1:off + 1 + size]
        elif first & 3 == 3:                  # fat header
            if off + 12 > len(blob):
                bad_methods += 1
                continue
            _flags_size, _maxstack, size = struct.unpack_from(
                "<HHI", blob, off)
            header = (_flags_size >> 12) * 4
            code = blob[off + header:off + header + size]
        else:
            bad_methods += 1
            continue
        total_il += len(code)
        if total_il > MAX_IL_BYTES:
            warnings.append("il scan capped at 64mb")
            break
        calls, strings, dyn, bad = _scan_il(code)
        dyn_calls += dyn
        if bad is not None:
            bad_methods += 1
        m["il_size"] = len(code)
        m["calls"] = [{"offset": o, "op": op, "token": tok}
                      for o, op, tok in calls]
        m["strings"] = [md.user_string(tok & 0xFFFFFF)
                        for _o, tok in strings
                        if tok >> 24 == 0x70]

    # sinks + call graph ------------------------------------------
    def sink_for_memberref(mr, op):
        hit = _SINKS.get((mr["parent"], mr["name"]))
        if hit:
            return hit
        if mr["name"] == ".ctor" and mr["parent"] in _CTOR_SINKS:
            return _CTOR_SINKS[mr["parent"]]
        return None

    sinks_by_method = {}       # rid -> [sink dict]
    edges = {}                 # rid -> [rid]
    reflection_calls = 0
    for m in methods:
        outs, hits = [], []
        for c in m["calls"]:
            token, op = c["token"], c["op"]
            table, rid = token >> 24, token & 0xFFFFFF
            if table == 0x06 and 1 <= rid <= len(methods):
                outs.append(rid)
                pv = pinvoke_by_method.get(rid)
                if pv and pv["import"] in _DANGEROUS_PINVOKE:
                    hits.append({
                        "sink": f"{pv['dll']}!{pv['import']}",
                        "category": "dangerous pinvoke",
                        "severity": "high",
                        "holder": m["full"],
                        "il_offset": c["offset"]})
            elif table == 0x0A and 1 <= rid <= len(memberrefs):
                mr = memberrefs[rid - 1]
                if "Reflection" in mr["parent"] or \
                        mr["name"] in ("Invoke", "GetType",
                                       "CreateInstance"):
                    reflection_calls += 1
                hit = sink_for_memberref(mr, op)
                if hit:
                    hits.append({
                        "sink": mr["full"], "category": hit[0],
                        "severity": hit[1], "holder": m["full"],
                        "il_offset": c["offset"],
                        "strings": m["strings"][:4]})
            elif table == 0x2B:      # MethodSpec: generic call
                row = md.row(43, rid)
                if row:
                    tid, mrid = md.coded("MethodDefOrRef", row[0])
                    if tid == 6 and 1 <= mrid <= len(methods):
                        outs.append(mrid)
                    elif tid == 10 and 1 <= mrid <= len(memberrefs):
                        mr = memberrefs[mrid - 1]
                        hit = sink_for_memberref(mr, op)
                        if hit:
                            hits.append({
                                "sink": mr["full"],
                                "category": hit[0],
                                "severity": hit[1],
                                "holder": m["full"],
                                "il_offset": c["offset"],
                                "strings": m["strings"][:4]})
        edges[m["rid"]] = sorted(set(outs))
        if hits:
            sinks_by_method[m["rid"]] = hits

    # entries: entry point, .cctor, Main, public methods of
    # public types (library surface). capped, and labelled.
    entries = []
    entry_rid = None
    if entry_token >> 24 == 0x06:
        entry_rid = entry_token & 0xFFFFFF
        if 1 <= entry_rid <= len(methods):
            entries.append((entry_rid, "entry point"))
    for m in methods:
        if m["name"] in (".cctor", "Main") \
                and m["rid"] != entry_rid:
            entries.append((m["rid"],
                            "static ctor" if m["name"] == ".cctor"
                            else "Main"))
    # public api is the entry surface of a library. an exe
    # already told us where it starts; treating every public
    # method as an entry would make dead code look reachable
    # and hide the real main -> helper chain.
    public_types = {t["name"] for t in types if t["public"]}
    for m in methods if entry_rid is None else []:
        if len(entries) >= 500:
            break
        if m["public"] and m["full"].rsplit(".", 1)[0] \
                in public_types and m["name"] not in (".ctor",):
            if all(m["rid"] != r for r, _k in entries):
                entries.append((m["rid"], "public api"))

    # bfs from each entry, keep shortest path to each sink holder
    paths = []
    reached_holders = set()
    sev_rank = {"critical": 4, "high": 3, "medium": 2,
                "low": 1, "info": 0}
    for start, kind in entries:
        prev = {start: None}
        queue = deque([start])
        while queue:
            cur = queue.popleft()
            for nxt in edges.get(cur, []):
                if nxt not in prev:
                    prev[nxt] = cur
                    queue.append(nxt)
        for holder_rid, hits in sinks_by_method.items():
            if holder_rid not in prev:
                continue
            chain, cur = [], holder_rid
            while cur is not None:
                chain.append(methods[cur - 1]["full"])
                cur = prev[cur]
            chain.reverse()
            for hit in hits:
                paths.append({
                    "entry": methods[start - 1]["full"],
                    "entry_kind": kind,
                    "path": chain,
                    "sink": hit["sink"],
                    "category": hit["category"],
                    "severity": hit["severity"],
                    "holder": hit["holder"],
                    "il_offset": hit["il_offset"],
                    "strings": hit.get("strings") or [],
                    "tainted": False,
                })
                reached_holders.add(holder_rid)
    # one row per (sink, holder): shortest chain wins
    best = {}
    for p in paths:
        key = (p["sink"], p["holder"])
        if key not in best or len(p["path"]) < len(best[key]["path"]):
            best[key] = p
    paths = sorted(best.values(),
                   key=lambda p: (-sev_rank[p["severity"]],
                                  len(p["path"]), p["sink"]))
    unreachable = []
    for holder_rid, hits in sinks_by_method.items():
        if holder_rid not in reached_holders:
            for hit in hits:
                unreachable.append(hit)
    unreachable.sort(key=lambda h: -sev_rank[h["severity"]])

    # assembly identity, refs, attributes, resources --------------
    assembly = None
    arow = md.row(32, 1)
    if arow:
        assembly = {
            "name": md.string(arow[7]),
            "version": ".".join(str(arow[i]) for i in (1, 2, 3, 4)),
            "culture": md.string(arow[8]),
            "flags": arow[5],
            "public_key_bytes": len(md.blob_bytes(arow[6])),
        }
    assembly_refs = []
    for row in md.rows.get(35) or []:
        assembly_refs.append({
            "name": md.string(row[6]),
            "version": ".".join(str(row[i]) for i in range(4)),
            "culture": md.string(row[7]),
            "public_key_token": md.blob_bytes(row[5]).hex() or None,
        })
    module_row = md.row(0, 1)
    attributes = []
    for row in md.rows.get(12) or []:
        tid, rid = md.coded("CustomAttributeType", row[1])
        attr_name = None
        if tid == 10 and 1 <= rid <= len(memberrefs):
            attr_name = memberrefs[rid - 1]["parent"]
        elif tid == 6 and 1 <= rid <= len(methods):
            attr_name = methods[rid - 1]["full"].rsplit(".", 1)[0]
        if not attr_name:
            continue
        value = md.blob_bytes(row[2])
        strings = []
        if value[:2] == b"\x01\x00":     # prolog
            pos = 2
            for _ in range(4):
                if pos >= len(value):
                    break
                try:
                    size, start = _compressed(value, pos)
                except DotnetError:
                    break
                if size == 0xFFFFFFFF or start + size > len(value):
                    break
                text = value[start:start + size].decode(
                    "utf-8", "replace")
                if text and all(ch.isprintable() or ch in " \t"
                                for ch in text):
                    strings.append(text)
                    pos = start + size
                else:
                    break
        attributes.append({"type": attr_name, "strings": strings})
    resources = []
    for row in md.rows.get(40) or []:
        resources.append({"name": md.string(row[2]),
                          "offset": row[0], "flags": row[1],
                          "public": not (row[1] & 2)})
    exported_types = []
    for row in md.rows.get(39) or []:
        ns, nm = md.string(row[3]), md.string(row[2])
        exported_types.append(f"{ns}.{nm}" if ns else nm)

    user_strings = md.all_user_strings()
    urls, secrets = [], []
    for text in user_strings:
        for m in _URL_RX.finditer(text):
            urls.append(m.group().rstrip(".,;:"))
        for m in _SECRET_RX.finditer(text):
            secrets.append(f"{m.group(1).lower()}: "
                           + _redact(m.group(2)))
    urls = sorted(set(urls))
    secrets = sorted(set(secrets))

    short_names = [t for t in types
                   if len(t["name"].rsplit(".", 1)[-1]) <= 2
                   and t["name"] != "<Module>"]
    obfuscated = bool(types) and len(short_names) > \
        max(4, len(types) // 2)

    findings = []
    def find(sev, kind, detail):
        findings.append({"severity": sev, "kind": kind,
                         "detail": detail})
    if cli_flags & 8:
        find("info", "strong-name-signed",
             "cli header says strong name signed "
             f"({sn_size} bytes); signature not verified")
    if not (cli_flags & 1):
        find("medium", "mixed-mode",
             "ILONLY flag clear: native code in the assembly, "
             "il walk sees only part of it")
    if obfuscated:
        find("medium", "obfuscated-names",
             f"{len(short_names)}/{len(types)} type names are "
             "<=2 chars, looks obfuscated/renamed")
    for attr in attributes:
        short = attr["type"].rsplit(".", 1)[-1]
        if short == "DebuggableAttribute":
            find("low", "debug-build",
                 "DebuggableAttribute present")
        elif short == "ObfuscationAttribute":
            find("medium", "obfuscation-attribute",
                 "ObfuscationAttribute present")
        elif short == "InternalsVisibleToAttribute":
            find("low", "internals-visible-to",
                 ", ".join(attr["strings"]) or "friend assembly")
        elif short == "TargetFrameworkAttribute" and attr["strings"]:
            find("info", "target-framework", attr["strings"][0])
    for pv in pinvokes:
        if pv["import"] in _DANGEROUS_PINVOKE:
            find("high", "dangerous-pinvoke",
                 f"{pv['dll']}!{pv['import']}")
    if secrets:
        find("high", "secret-shaped-strings",
             f"{len(secrets)} in #US heap (redacted)")
    if bad_methods:
        warnings.append(
            f"{bad_methods} method bodies did not decode "
            "cleanly, their calls may be missing")

    return {
        "name": name,
        "kind": "dotnet",
        "size": len(blob),
        "pe": {"machine": pe.machine, "bits": pe.bits,
               "timestamp": pe.timestamp,
               "is_dll": bool(pe.characteristics & 0x2000),
               "sections": [s["name"] for s in pe.sections]},
        "runtime": f"{rt_major}.{rt_minor}",
        "metadata_version": md.version,
        "cli_flags": cli_flags,
        "il_only": bool(cli_flags & 1),
        "strong_name_signed": bool(cli_flags & 8),
        "entry_point": (methods[entry_rid - 1]["full"]
                        if entry_rid and
                        1 <= entry_rid <= len(methods) else None),
        "module": md.string(module_row[1]) if module_row else None,
        "module_guid": md.guid(module_row[2]) if module_row else None,
        "assembly": assembly,
        "assembly_refs": assembly_refs[:limit],
        "counts": {
            "types": len(types), "methods": len(methods),
            "member_refs": len(memberrefs),
            "pinvokes": len(pinvokes),
            "user_strings": len(user_strings),
            "resources": len(resources),
            "paths": len(paths),
            "unreachable_sinks": len(unreachable),
            "il_bytes": total_il,
        },
        "types": [{k: t[k] for k in
                   ("name", "public", "interface", "abstract",
                    "sealed", "method_count", "extends")}
                  for t in types[:limit]],
        "methods": [{k: m[k] for k in
                     ("full", "public", "static", "pinvoke",
                      "il_size")}
                    for m in methods[:limit]],
        "pinvokes": pinvokes[:limit],
        "attributes": attributes[:limit],
        "resources": resources[:limit],
        "exported_types": exported_types[:limit],
        "paths": paths[:limit],
        "unreachable_sinks": unreachable[:limit],
        "urls": urls[:limit],
        "secrets_redacted": secrets[:limit],
        "findings": findings,
        "blind_spots": {
            "reflection_calls": reflection_calls,
            "calli_sites": dyn_calls,
            "undecodable_methods": bad_methods,
            "note": "token-level il walk, no operand-stack "
                    "taint: paths are reachable, not tainted. "
                    "reflection/dynamic/native code not followed",
        },
        "warnings": warnings,
        "error": None,
    }
