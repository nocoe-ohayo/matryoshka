"""build a tiny managed pe byte by byte, no csc/mono needed.

one assembly, Program.Main -> Helper -> Process.Start("calc"),
a Dead method nobody calls that also starts a process, and a
pinvoke to kernel32!VirtualAlloc. enough to prove the metadata
tables, #us heap and il token walk line up.
"""

import struct


def _compressed(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x4000:
        return struct.pack(">H", n | 0x8000)
    return struct.pack(">I", n | 0xC0000000)


class _Heap:
    def __init__(self):
        self.data = bytearray(b"\0")
        self.cache = {"": 0}

    def add(self, text):
        if text in self.cache:
            return self.cache[text]
        off = len(self.data)
        self.data += text.encode() + b"\0"
        self.cache[text] = off
        return off


class _BlobHeap:
    def __init__(self):
        self.data = bytearray(b"\0")

    def add(self, blob):
        off = len(self.data)
        self.data += _compressed(len(blob)) + blob
        return off


def _user_strings(strings):
    heap = bytearray(b"\0")
    offsets = {}
    for text in strings:
        offsets[text] = len(heap)
        raw = text.encode("utf-16-le") + b"\0"
        heap += _compressed(len(raw)) + raw
    return bytes(heap), offsets


def _pad4(data):
    return data + b"\0" * (-len(data) % 4)


def build_assembly():
    strings = _Heap()
    blobs = _BlobHeap()
    sig = blobs.add(b"\x00\x00\x01")          # dummy signature
    pubkey = blobs.add(b"\x01\x02\x03\x04")
    attr_blob = blobs.add(
        b"\x01\x00" + _compressed(len(b".NETCoreApp,Version=v8.0"))
        + b".NETCoreApp,Version=v8.0" + b"\x00\x00")
    us_heap, us_off = _user_strings(
        ["calc", "https://example.com/x api_key= hunter2hunter2"])

    # il bodies, tiny headers. tokens: methoddef rid in 0x06..,
    # memberref 0x0a.., user string 0x70..
    def tiny(code):
        assert len(code) < 64
        return bytes([(len(code) << 2) | 2]) + code

    main_il = tiny(b"\x28\x02\x00\x00\x06\x2a")        # call Helper
    helper_il = tiny(
        b"\x72" + struct.pack("<I", 0x70000000 | us_off["calc"])
        + b"\x28\x01\x00\x00\x0a\x26\x2a")             # Process.Start
    dead_il = tiny(
        b"\x72" + struct.pack("<I", 0x70000000
                              | us_off["https://example.com/x "
                                       "api_key= hunter2hunter2"])
        + b"\x28\x01\x00\x00\x0a\x26\x2a")
    bodies = [main_il, helper_il, dead_il]

    # section layout: cli header, il bodies, metadata root.
    # rvas are section-relative + 0x1000.
    section_rva = 0x1000
    body_offsets = []
    pos = 72
    for body in bodies:
        body_offsets.append(pos)
        pos += len(body)
    meta_offset = (pos + 3) & ~3

    # metadata tables. coded indexes, heap indexes all 2 bytes
    # (small heaps, few rows).
    s = strings.add
    # resolution scope: assemblyref rid1 -> tag2 => (1<<2)|2
    scope = (1 << 2) | 2
    # memberref parent: typeref rid -> tag1 => (rid<<3)|1
    def parent(rid):
        return (rid << 3) | 1
    # extends: typeref rid1 -> tag1 => (1<<2)|1
    extends = (1 << 2) | 1
    tables = {
        0: [struct.pack("<HHHHH", 0, s("app.exe"), 1, 0, 0)],
        1: [  # TypeRef
            struct.pack("<HHH", scope, s("Object"), s("System")),
            struct.pack("<HHH", scope, s("Process"),
                        s("System.Diagnostics")),
            struct.pack("<HHH", scope,
                        s("TargetFrameworkAttribute"),
                        s("System.Runtime.Versioning")),
        ],
        2: [  # TypeDef: <Module>, Program (methods 1..4)
            struct.pack("<IHHHHH", 0, s("<Module>"), s(""),
                        0, 1, 1),
            struct.pack("<IHHHHH", 1, s("Program"), s("App"),
                        extends, 1, 1),
        ],
        6: [  # MethodDef Main, Helper, Dead, VirtualAlloc
            struct.pack("<IHHHHH", section_rva + body_offsets[0],
                        0, 0x96, s("Main"), sig, 1),
            struct.pack("<IHHHHH", section_rva + body_offsets[1],
                        0, 0x96, s("Helper"), sig, 1),
            struct.pack("<IHHHHH", section_rva + body_offsets[2],
                        0, 0x96, s("Dead"), sig, 1),
            struct.pack("<IHHHHH", 0, 0x2000, 0x96,
                        s("VirtualAlloc"), sig, 1),
        ],
        10: [  # MemberRef Process.Start, TargetFramework..ctor
            struct.pack("<HHH", parent(2), s("Start"), sig),
            struct.pack("<HHH", parent(3), s(".ctor"), sig),
        ],
        12: [  # CustomAttribute on assembly (tag 14? no:
               # HasCustomAttribute assembly=14), type memberref
               # tag3 => (2<<3)|3
            struct.pack("<HHH", (1 << 5) | 14, (2 << 3) | 3,
                        attr_blob),
        ],
        26: [struct.pack("<H", s("kernel32"))],       # ModuleRef
        28: [  # ImplMap: memberforwarded methoddef rid4 tag1
            struct.pack("<HHHH", 0, (4 << 1) | 1,
                        s("VirtualAlloc"), 1),
        ],
        32: [struct.pack("<IHHHHIHHH", 0x8004, 1, 2, 3, 4, 0,
                         pubkey, s("app"), s(""))],
        35: [struct.pack("<HHHHIHHHH", 8, 0, 0, 0, 0, pubkey,
                         s("System.Runtime"), s(""), 0)],
        40: [struct.pack("<IIHH", 0, 1, s("app.resources"), 0)],
    }
    valid = 0
    for tid in tables:
        valid |= 1 << tid
    tables_stream = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1,
                                valid, 0)
    for tid in sorted(tables):
        tables_stream += struct.pack("<I", len(tables[tid]))
    for tid in sorted(tables):
        for row in tables[tid]:
            tables_stream += row

    streams = [
        ("#~", tables_stream),
        ("#Strings", bytes(strings.data)),
        ("#US", us_heap),
        ("#Blob", bytes(blobs.data)),
        ("#GUID", bytes(range(16))),
    ]
    version = b"v4.0.30319\0"
    root_header_len = 16 + ((len(version) + 3) & ~3) + 4
    stream_headers_len = sum(
        8 + ((len(name) + 1 + 3) & ~3) for name, _ in streams)
    data_start = root_header_len + stream_headers_len
    offsets, cursor = [], data_start
    for _name, data in streams:
        offsets.append(cursor)
        cursor += (len(data) + 3) & ~3
    metadata = struct.pack("<IHHII", 0x424A5342, 1, 1, 0,
                           len(version))
    metadata += _pad4(version)
    metadata += struct.pack("<HH", 0, len(streams))
    for (name, data), off in zip(streams, offsets):
        metadata += struct.pack("<II", off, len(data))
        metadata += _pad4(name.encode() + b"\0")
    for _name, data in streams:
        metadata += _pad4(data)

    cli = struct.pack(
        "<IHHIIIIIIII", 72, 2, 5,
        section_rva + meta_offset, len(metadata),
        1 | 8,                       # ILONLY | STRONGNAMESIGNED
        0x06000001,                  # entry: Main
        0, 0, 0, 16)
    cli += b"\0" * (72 - len(cli))
    section = bytearray(cli)
    for body in bodies:
        section += body
    section += b"\0" * (meta_offset - len(section))
    section += metadata

    # pe32 wrapper, one .text section at raw 0x200
    raw_ptr = 0x200
    opt_size = 224
    dos = bytearray(0x80)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, opt_size,
                       0x0102)
    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x10B)          # PE32
    struct.pack_into("<I", opt, 16, section_rva)   # entry rva
    struct.pack_into("<I", opt, 28, 0x400000)      # image base
    struct.pack_into("<I", opt, 92, 16)            # num dirs
    # data directory 14 = cli header
    struct.pack_into("<II", opt, 96 + 14 * 8, section_rva, 72)
    sect = struct.pack("<8sIIIIIIHHI", b".text\0\0\0",
                       len(section), section_rva,
                       len(section), raw_ptr,
                       0, 0, 0, 0, 0x60000020)
    headers = bytes(dos) + b"PE\0\0" + coff + bytes(opt) + sect
    headers += b"\0" * (raw_ptr - len(headers))
    return headers + bytes(section)
