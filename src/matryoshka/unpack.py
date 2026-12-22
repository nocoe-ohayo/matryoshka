"""recursive unpacking + embedded-file carving, binwalk style.

give it a blob (or a path), get back a tree dict. containers get
opened in memory -- nothing ever touches disk -- and their members
get opened too, down to max_depth. leaf nodes still get scanned
for embedded signatures (an elf hiding in a firmware image, a zip
appended to a pe, ...) and for high-entropy regions, which is
usually packed/encrypted payload.

node shape, every node, root included:

    {name, format, size, sha256, entropy, depth, truncated,
     error, children: [...], findings: [...]}

findings are small dicts with a "kind": signature (carved hit,
with offset+format), high_entropy, limit, path_traversal,
symlink, encrypted, unsupported, trailing_data, expansion_ratio,
duplicate_name, carved, error, ... everything is json-safe.

safety, since these files are hostile until proven otherwise:
member names are never used as paths (we don't extract), but
traversal-y names still get flagged and sanitised in the tree so
a downstream consumer can't hurt itself. decompression is
streamed against hard caps -- max_total bounds the sum of every
unpacked payload byte in the tree (nested copies count again,
that's the work a bomb makes you do), max_single bounds one
member, max_members bounds the node count. declared sizes in
headers are never trusted for allocation. carved windows into a
parent blob don't count against max_total (the bytes were already
there), but whatever unpacks out of them does.

bad input doesn't raise. missing file, corrupt zip, lying
headers, wrong argument types: you get a node with "error" set
to a sentence a human can read, no traceback, no exception class
names. formats we can recognise but stdlib can't decode (7z,
rar, squashfs, zstd, cab) come back as leaves with an
"unsupported" finding instead of a guess.
"""

from __future__ import annotations

import bz2
import hashlib
import io
import lzma
import math
import os
import struct
import tarfile
import zipfile
import zlib
from collections import Counter

__all__ = [
    "UnpackError",
    "unpack_tree",
    "carve_signatures",
    "detect_format",
    "shannon_entropy",
    "high_entropy_regions",
    "flatten_tree",
]


class UnpackError(ValueError):
    pass


# formats we can actually open with stdlib (+ hand-rolled parsers)
_OPENABLE = {"zip", "apk", "jar", "aar", "ipa", "tar", "gzip",
             "bz2", "xz", "lzma", "zlib", "cpio", "ar", "uimage"}
# recognised, but no decoder here. leaf + finding, no pretending.
_NO_DECODER = {"7z", "rar", "squashfs", "zstd", "cab", "lz4"}
# naturally high entropy, a region finding would just be noise
_COMPRESSED = {"zip", "apk", "jar", "aar", "ipa", "gzip", "bz2",
               "xz", "lzma", "zlib", "7z", "rar", "zstd", "lz4",
               "cab", "squashfs", "png", "jpeg", "gif"}
# a container's own internal headers aren't "embedded files"
_FAMILY = {
    "zip": {"zip"}, "apk": {"zip"}, "jar": {"zip"}, "aar": {"zip"},
    "ipa": {"zip"}, "tar": {"tar"}, "gzip": {"gzip"},
    "bz2": {"bz2"}, "xz": {"xz"}, "cpio": {"cpio"}, "ar": {"ar"},
    "uimage": {"uimage"},
}
_MAX_CARVE_FINDINGS = 256
_MAX_CARVED_CHILDREN = 4
_MAX_CANDIDATES = 8192        # per signature, stops \x7fELF spam
_CHUNK = 64 << 10


# ---------------------------------------------------------------- misc

def _clean(text, cap=300):
    if not isinstance(text, str):
        text = str(text)
    # zip names can carry surrogates from cp437 decoding; those
    # blow up json encoding downstream, so flatten them here
    text = text.encode("utf-8", "replace").decode("utf-8")
    text = "".join(c if c >= " " or c in "\t" else "?" for c in text)
    return text[:cap]


def _sanitise_name(name):
    """member name -> display name that can't traverse anywhere.
    returns (clean_name, problems) where problems lists what was
    wrong with the original."""
    problems = []
    raw = _clean(name or "")
    norm = raw.replace("\\", "/")
    if norm.startswith("/") or (len(norm) > 2 and norm[1] == ":"
                                 and norm[2] == "/"):
        problems.append("absolute_path")
    parts = []
    for part in norm.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if "path_traversal" not in problems:
                problems.append("path_traversal")
            continue
        if len(part) == 2 and part[1] == ":" and part[0].isalpha():
            continue                      # windows drive, drop it
        parts.append(part)
    clean = "/".join(parts) or "unnamed"
    return clean, problems


def shannon_entropy(data):
    """bits per byte, 0..8. empty input is 0.0, not an error."""
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes) or not data:
        return 0.0
    n = len(data)
    # + 0.0 turns the -0.0 a single-symbol input gives into 0.0
    return -sum((c / n) * math.log2(c / n)
                for c in Counter(data).values()) + 0.0


def high_entropy_regions(data, window=4096, threshold=7.5):
    """merge adjacent windows at/above threshold entropy.
    returns [{offset, length, entropy}] with entropy = the
    hottest window in the region. window grows for big inputs
    so this stays O(n) with a bounded window count."""
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes) or len(data) < 1024:
        return []
    if not isinstance(window, int) or isinstance(window, bool) \
            or window < 256:
        window = 4096
    while len(data) // window > 4096:
        window *= 2
    window = min(window, len(data))
    regions = []
    start = None
    hottest = 0.0
    off = 0
    while off < len(data):
        seg = data[off:off + window]
        if len(seg) < 512 and start is None:
            break            # tail too small to judge on its own
        ent = shannon_entropy(seg)
        if ent >= threshold:
            if start is None:
                start, hottest = off, ent
            else:
                hottest = max(hottest, ent)
        elif start is not None:
            regions.append({"offset": start, "length": off - start,
                            "entropy": round(hottest, 3)})
            start = None
        off += window
    if start is not None:
        regions.append({"offset": start, "length": len(data) - start,
                        "entropy": round(hottest, 3)})
    return regions[:32]


# ------------------------------------------------------- format sniffing

def _tar_checksum_ok(data, off=0):
    if len(data) < off + 512:
        return False
    hdr = data[off:off + 512]
    field = hdr[148:156].split(b"\0")[0].strip()
    try:
        stored = int(field, 8)
    except ValueError:
        return False
    unsigned = sum(hdr[:148]) + 8 * 0x20 + sum(hdr[156:])
    signed = sum(b if b < 128 else b - 256 for b in hdr[:148]) \
        + 8 * 0x20 \
        + sum(b if b < 128 else b - 256 for b in hdr[156:])
    return stored in (unsigned, signed)


def _is_tar(data, off=0):
    if len(data) < off + 512:
        return False
    magic = data[off + 257:off + 263]
    if magic in (b"ustar\0", b"ustar "):
        return True
    # pre-posix v7 tar has no magic, checksum + plausible fields
    # is all we get. size must be octal, typeflag a known byte.
    if not _tar_checksum_ok(data, off):
        return False
    size_field = data[off + 124:off + 136].split(b"\0")[0].strip()
    try:
        int(size_field or b"0", 8)
    except ValueError:
        return False
    return data[off + 156:off + 157] in b"01234567xLgK\0" \
        and bool(data[off:off + 100].split(b"\0")[0].strip())


def _zlib_header_ok(data, off=0):
    if len(data) < off + 2:
        return False
    cmf, flg = data[off], data[off + 1]
    if cmf & 0x0F != 8:                  # compression method deflate
        return False
    if cmf >> 4 > 7:                    # window bigger than 32k
        return False
    if ((cmf << 8) | flg) % 31 != 0:    # header check bits
        return False
    return True


def detect_format(data, name=None):
    """magic first, filename only as a tiebreak (.lzma alone
    format has no magic worth trusting). returns a short string;
    "unknown" and "text" are honest answers too."""
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes):
        return "unknown"
    if not data:
        return "empty"
    ext = ""
    if isinstance(name, str) and "." in name:
        ext = name.rsplit(".", 1)[-1].lower()
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return {"apk": "apk", "jar": "jar", "aar": "aar",
                "ipa": "ipa"}.get(ext, "zip")
    if data[:3] == b"\x1f\x8b\x08":
        return "gzip"
    if data[:3] == b"BZh" and data[3:4] in b"123456789":
        return "bz2"
    if data[:6] == b"\xfd7zXZ\0":
        return "xz"
    if data[:6] == b"7z\xbc\xaf'\x1c":
        return "7z"
    if data[:7] == b"Rar!\x1a\x07\x00" or \
            data[:8] == b"Rar!\x1a\x07\x01\x00":
        return "rar"
    if data[:4] == b"\x28\xb5\x2f\xfd":
        return "zstd"
    if data[:4] == b"\x04\x22\x4d\x18":
        return "lz4"
    if data[:8] in (b"!<arch>\n", b"!<thin>\n"):
        return "ar"
    if data[:6] in (b"070701", b"070702"):
        return "cpio"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:2] == b"MZ":
        return "pe" if _pe_detail(data, 0) else "mz"
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
                    b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "mach-o"
    if data[:4] == b"\xca\xfe\xba\xbe":
        detail = _cafebabe_detail(data, 0)
        return detail["_format"] if detail else "unknown"
    if data[:4] == b"dex\n" and len(data) >= 8 and data[7] == 0:
        return "dex"
    if data[:16] == b"SQLite format 3\0":
        return "sqlite"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if data[:3] == b"\xff\xd8\xff":
        return "jpeg"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if data[:5] == b"%PDF-":
        return "pdf"
    if data[:4] in (b"hsqs", b"sqsh"):
        return "squashfs"
    if data[:4] == b"\x27\x05\x19\x56":
        return "uimage"
    if data[:4] == b"\xd0\x0d\xfe\xed":
        return "dtb"
    if data[:4] == b"\0asm":
        return "wasm"
    if data[:4] == b"MSCF":
        return "cab"
    if data[:4] == b"RIFF" and data[8:12] in (b"WEBP", b"WAVE",
                                               b"AVI "):
        return "riff"
    if _is_tar(data):
        return "tar"
    if ext == "lzma" and len(data) >= 13:
        return "lzma"
    if _zlib_header_ok(data) and not (data[1] & 0x20):
        # weak magic, so only at offset 0 and never carved for.
        # if the inflate fails we say so in the node error.
        return "zlib"
    sample = data[:4096]
    if b"\0" not in sample:
        printable = sum(1 for b in sample
                        if b in b"\t\n\r" or 0x20 <= b < 0x7F
                        or b >= 0x80)
        if printable >= len(sample) * 0.95:
            return "text"
    return "unknown"


# ------------------------------------------------------------- carving
# every validator returns a detail dict or None. the signature
# alone is never enough -- header fields have to make sense too,
# that's what keeps random/compressed data from lighting up.

def _elf_detail(data, off):
    if len(data) < off + 20:
        return None
    cls, encoding, version = data[off + 4], data[off + 5], data[off + 6]
    if cls not in (1, 2) or encoding not in (1, 2) or version != 1:
        return None
    endian = "<" if encoding == 1 else ">"
    e_type, e_machine = struct.unpack_from(endian + "HH", data, off + 16)
    if e_type > 4 and not 0xFE00 <= e_type <= 0xFFFF:
        return None
    if e_machine > 260:
        return None
    ehsize_off = off + (52 if cls == 1 else 64) - 12
    if len(data) >= ehsize_off + 2:
        ehsize = struct.unpack_from(endian + "H", data, ehsize_off)[0]
        if ehsize not in (0, 52 if cls == 1 else 64):
            return None
    return {"class": 32 if cls == 1 else 64, "machine": e_machine,
            "type": e_type}


_PE_MACHINES = {0x8664, 0x14C, 0xAA64, 0x1C0, 0x1C4, 0x200, 0x5032,
                0x5064, 0x5128, 0x6232, 0x6264}


def _pe_detail(data, off):
    if len(data) < off + 0x40 or data[off:off + 2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", data, off + 0x3C)[0]
    # pe header has to sit after the dos stub and inside the blob;
    # random MZ bytes almost never survive this
    if e_lfanew < 0x40 or off + e_lfanew + 24 > len(data):
        return None
    if data[off + e_lfanew:off + e_lfanew + 4] != b"PE\0\0":
        return None
    machine, sections = struct.unpack_from(
        "<HH", data, off + e_lfanew + 4)
    if machine not in _PE_MACHINES or not 1 <= sections <= 96:
        return None
    opt_size = struct.unpack_from("<H", data, off + e_lfanew + 20)[0]
    if opt_size > 1024:
        return None
    return {"machine": hex(machine), "sections": sections,
            "pe_offset": e_lfanew}


def _zip_detail(data, off):
    if data[off:off + 4] == b"PK\x05\x06":     # empty archive eocd
        if len(data) < off + 22:
            return None
        comment = struct.unpack_from("<H", data, off + 20)[0]
        if off + 22 + comment > len(data):
            return None
        return {"empty": True}
    if len(data) < off + 30:
        return None
    (version, flags, method) = struct.unpack_from("<HHH", data, off + 4)
    name_len, extra_len = struct.unpack_from("<HH", data, off + 26)
    if version > 63 or flags & 0xC000:         # reserved flag bits
        return None
    if method not in (0, 8, 9, 12, 14, 93, 95, 98):
        return None
    if not 1 <= name_len <= 1024 or extra_len > 65535:
        return None
    if off + 30 + name_len + extra_len > len(data):
        return None
    name = data[off + 30:off + 30 + name_len]
    if b"\0" in name or not all(0x20 <= b < 0x7F or b >= 0x80
                                for b in name):
        return None
    return {"method": method,
            "member": _clean(name.decode("utf-8", "replace"), 120)}


def _gzip_detail(data, off):
    if len(data) < off + 10 or data[off + 2] != 8:
        return None
    if data[off + 3] & 0xE0:                   # reserved flag bits
        return None
    return {}


def _bz2_detail(data, off):
    # first block header is pi in hex, 48 bits. very distinctive.
    if len(data) < off + 10 or data[off + 3:off + 4] not in b"123456789":
        return None
    if data[off + 4:off + 10] != b"\x31\x41\x59\x26\x53\x59":
        return None
    return {"block_size_100k": data[off + 3] - 0x30}


def _xz_detail(data, off):
    if len(data) < off + 12:
        return None
    flags = data[off + 6:off + 8]
    stored = struct.unpack_from("<I", data, off + 8)[0]
    if zlib.crc32(flags) & 0xFFFFFFFF != stored:
        return None
    if flags[0] != 0 or flags[1] > 0x0F:
        return None
    return {}


def _7z_detail(data, off):
    if len(data) < off + 8 or data[off + 6] != 0:
        return None
    return {"version": f"{data[off + 6]}.{data[off + 7]}"}


def _rar_detail(data, off):
    if data[off:off + 7] == b"Rar!\x1a\x07\x00":
        return {"version": 4}
    if data[off:off + 8] == b"Rar!\x1a\x07\x01\x00":
        return {"version": 5}
    return None


def _pdf_detail(data, off):
    if len(data) < off + 8:
        return None
    ver = data[off + 5:off + 8]
    if len(ver) == 3 and ver[0:1].isdigit() and ver[1:2] == b"." \
            and ver[2:3].isdigit():
        return {"version": ver.decode("ascii")}
    return None


def _png_detail(data, off):
    # sig + ihdr chunk, crc included. basically unforgeable by
    # accident, which is the point.
    if len(data) < off + 33:
        return None
    length = struct.unpack_from(">I", data, off + 8)[0]
    if length != 13 or data[off + 12:off + 16] != b"IHDR":
        return None
    width, height = struct.unpack_from(">II", data, off + 16)
    depth, colour, comp, filt, interlace = data[off + 24:off + 29]
    if not (0 < width < 1 << 31 and 0 < height < 1 << 31):
        return None
    if depth not in (1, 2, 4, 8, 16) or colour not in (0, 2, 3, 4, 6):
        return None
    if comp != 0 or filt != 0 or interlace not in (0, 1):
        return None
    stored = struct.unpack_from(">I", data, off + 29)[0]
    if zlib.crc32(data[off + 12:off + 29]) & 0xFFFFFFFF != stored:
        return None
    return {"width": width, "height": height}


def _jpeg_detail(data, off):
    if len(data) < off + 6:
        return None
    marker = data[off + 3]
    if marker not in (0xE0, 0xE1, 0xE2, 0xEE, 0xDB, 0xC0, 0xC2):
        return None
    seg_len = struct.unpack_from(">H", data, off + 4)[0]
    if seg_len < 2 or off + 4 + seg_len > len(data):
        return None
    if marker == 0xE0 and data[off + 6:off + 11] != b"JFIF\0":
        return None
    if marker == 0xE1 and data[off + 6:off + 10] not in (b"Exif",
                                                          b"http"):
        return None
    return {}


def _sqlite_detail(data, off):
    if len(data) < off + 100:
        return None
    page = struct.unpack_from(">H", data, off + 16)[0]
    if page == 1:
        page = 65536
    if page < 512 or page & (page - 1):
        return None
    if data[off + 18] not in (1, 2) or data[off + 19] not in (1, 2):
        return None
    # payload fractions are fixed constants in the spec
    if data[off + 21:off + 24] != bytes([64, 32, 32]):
        return None
    pages = struct.unpack_from(">I", data, off + 28)[0]
    return {"page_size": page, "pages": pages}


def _dex_detail(data, off):
    if len(data) < off + 112:
        return None
    version = data[off + 4:off + 7]
    if not version.isdigit() or not 35 <= int(version) <= 45:
        return None
    file_size, header_size = struct.unpack_from("<II", data, off + 32)
    endian = struct.unpack_from("<I", data, off + 40)[0]
    if header_size != 112 or endian not in (0x12345678, 0x78563412):
        return None
    if file_size < 112 or off + file_size > len(data) + (1 << 20):
        return None
    return {"version": version.decode("ascii"), "file_size": file_size}


def _squashfs_detail(data, off):
    if len(data) < off + 96:
        return None
    endian = "<" if data[off:off + 4] == b"hsqs" else ">"
    (_inodes, _mtime, block_size, _frags, comp, block_log,
     _flags, _ids, major, minor) = struct.unpack_from(
        endian + "IIIIHHHHHH", data, off + 4)
    bytes_used = struct.unpack_from(endian + "Q", data, off + 40)[0]
    if major != 4 or minor != 0:
        return None
    if block_size < 4096 or block_size > (1 << 20) \
            or block_size & (block_size - 1):
        return None
    if (1 << block_log) != block_size or not 1 <= comp <= 6:
        return None
    if bytes_used < 96 or off + bytes_used > len(data) + (1 << 20):
        return None
    return {"block_size": block_size, "compression": comp,
            "bytes_used": bytes_used}


def _uimage_detail(data, off):
    if len(data) < off + 64:
        return None
    hcrc, _time, size = struct.unpack_from(">III", data, off + 4)
    header = bytearray(data[off:off + 64])
    header[4:8] = b"\0\0\0\0"
    if zlib.crc32(bytes(header)) & 0xFFFFFFFF != hcrc:
        return None
    if off + 64 + size > len(data):
        return None
    return {"payload_size": size, "os": data[off + 28],
            "arch": data[off + 29], "type": data[off + 30],
            "compression": data[off + 31]}


def _dtb_detail(data, off):
    if len(data) < off + 40:
        return None
    total, off_struct, _off_str, _rsv, version = \
        struct.unpack_from(">IIIII", data, off + 4)
    if total < 40 or off + total > len(data) + (1 << 20):
        return None
    if off_struct >= total or not 1 <= version <= 17:
        return None
    return {"total_size": total, "version": version}


def _macho_detail(data, off):
    if len(data) < off + 28:
        return None
    magic = data[off:off + 4]
    endian = "<" if magic in (b"\xce\xfa\xed\xfe",
                              b"\xcf\xfa\xed\xfe") else ">"
    cputype, _sub, _filetype, ncmds, sizeofcmds = \
        struct.unpack_from(endian + "IIIII", data, off + 4)
    if cputype & 0xFF not in (7, 12, 18) and cputype not in (
            0x01000007, 0x0100000C, 0x01000012):
        return None
    if ncmds > 512 or off + 28 + sizeofcmds > len(data) + (1 << 20):
        return None
    return {"cputype": hex(cputype), "ncmds": ncmds}


def _cafebabe_detail(data, off):
    # mach-o fat and java class share the magic. fat: small arch
    # count. class: major version 45..70 after minor.
    if len(data) < off + 8:
        return None
    nfat = struct.unpack_from(">I", data, off + 4)[0]
    minor, major = struct.unpack_from(">HH", data, off + 4)
    if 45 <= major <= 70 and minor < 0xFFFF and nfat > 32:
        return {"_format": "java-class", "major": major}
    if 1 <= nfat <= 32 and len(data) >= off + 8 + nfat * 20:
        return {"_format": "mach-o", "fat_arches": nfat}
    return None


def _cpio_detail(data, off):
    if len(data) < off + 110:
        return None
    fields = data[off + 6:off + 110]
    if any(c not in b"0123456789abcdefABCDEF" for c in fields):
        return None
    namesize = int(data[off + 94:off + 102], 16)
    if not 1 <= namesize <= 4096 or off + 110 + namesize > len(data):
        return None
    return {}


def _ar_detail(data, off):
    if len(data) < off + 68:
        return None
    if data[off + 58:off + 60] != b"`\n":
        return None
    size_field = data[off + 48:off + 58].strip()
    if not size_field.isdigit():
        return None
    return {}


def _tar_detail(data, off):
    # needle is "ustar" at off+257, caller backs off for us
    if not _is_tar(data, off) or not _tar_checksum_ok(data, off):
        return None
    name = data[off:off + 100].split(b"\0")[0]
    return {"member": _clean(name.decode("utf-8", "replace"), 120)}


def _zstd_detail(data, off):
    if len(data) < off + 6:
        return None
    if data[off + 4] & 0x03:      # reserved bits in frame header
        return None
    return {}


def _cab_detail(data, off):
    if len(data) < off + 36:
        return None
    if data[off + 4:off + 8] != b"\0\0\0\0":
        return None
    size = struct.unpack_from("<I", data, off + 8)[0]
    if size < 36 or off + size > len(data) + (1 << 20):
        return None
    return {"cabinet_size": size}


def _riff_detail(data, off):
    if len(data) < off + 12:
        return None
    size = struct.unpack_from("<I", data, off + 4)[0]
    if size < 4 or off + 8 + size > len(data) + (1 << 20):
        return None
    return {"form": data[off + 8:off + 12].decode("ascii", "replace")}


def _gif_detail(data, off):
    if len(data) < off + 13:
        return None
    width, height = struct.unpack_from("<HH", data, off + 6)
    if not width or not height:
        return None
    return {"width": width, "height": height}


def _wasm_detail(data, off):
    if len(data) < off + 8:
        return None
    if struct.unpack_from("<I", data, off + 4)[0] != 1:
        return None
    return {}


# (needle, format, validator, needle_is_at_this_offset_in_header)
_SIGNATURES = [
    (b"\x7fELF", "elf", _elf_detail, 0),
    (b"MZ", "pe", _pe_detail, 0),
    (b"PK\x03\x04", "zip", _zip_detail, 0),
    (b"PK\x05\x06", "zip", _zip_detail, 0),
    (b"\x1f\x8b\x08", "gzip", _gzip_detail, 0),
    (b"BZh", "bz2", _bz2_detail, 0),
    (b"\xfd7zXZ\0", "xz", _xz_detail, 0),
    (b"7z\xbc\xaf'\x1c", "7z", _7z_detail, 0),
    (b"Rar!\x1a\x07", "rar", _rar_detail, 0),
    (b"%PDF-", "pdf", _pdf_detail, 0),
    (b"\x89PNG\r\n\x1a\n", "png", _png_detail, 0),
    (b"\xff\xd8\xff", "jpeg", _jpeg_detail, 0),
    (b"GIF8", "gif", _gif_detail, 0),
    (b"SQLite format 3\0", "sqlite", _sqlite_detail, 0),
    (b"dex\n", "dex", _dex_detail, 0),
    (b"hsqs", "squashfs", _squashfs_detail, 0),
    (b"sqsh", "squashfs", _squashfs_detail, 0),
    (b"\x27\x05\x19\x56", "uimage", _uimage_detail, 0),
    (b"\xd0\x0d\xfe\xed", "dtb", _dtb_detail, 0),
    (b"\xfe\xed\xfa\xcf", "mach-o", _macho_detail, 0),
    (b"\xcf\xfa\xed\xfe", "mach-o", _macho_detail, 0),
    (b"\xfe\xed\xfa\xce", "mach-o", _macho_detail, 0),
    (b"\xce\xfa\xed\xfe", "mach-o", _macho_detail, 0),
    (b"\xca\xfe\xba\xbe", "mach-o", _cafebabe_detail, 0),
    (b"07070", "cpio", _cpio_detail, 0),
    (b"!<arch>\n", "ar", _ar_detail, 0),
    (b"ustar", "tar", _tar_detail, 257),
    (b"\x28\xb5\x2f\xfd", "zstd", _zstd_detail, 0),
    (b"\x04\x22\x4d\x18", "lz4", lambda d, o: {}, 0),
    (b"MSCF", "cab", _cab_detail, 0),
    (b"RIFF", "riff", _riff_detail, 0),
    (b"\0asm", "wasm", _wasm_detail, 0),
]


def _carve(data, limit):
    hits = []
    seen = set()
    truncated = False
    for needle, fmt, validate, backoff in _SIGNATURES:
        pos = 0
        examined = 0
        while True:
            idx = data.find(needle, pos)
            if idx < 0:
                break
            pos = idx + 1
            examined += 1
            if examined > _MAX_CANDIDATES:
                truncated = True
                break
            off = idx - backoff
            if off < 0:
                continue
            try:
                detail = validate(data, off)
            except Exception:
                detail = None
            if detail is None:
                continue
            real_fmt = detail.pop("_format", fmt)
            if (off, real_fmt) in seen:
                continue
            seen.add((off, real_fmt))
            hit = {"offset": off, "format": real_fmt}
            hit.update(detail)
            hits.append(hit)
            if len(hits) >= limit:
                truncated = True
                break
        if len(hits) >= limit:
            break
    hits.sort(key=lambda h: (h["offset"], h["format"]))
    return hits[:limit], truncated


def carve_signatures(data, limit=256):
    """scan a blob for embedded files, binwalk style. returns
    [{offset, format, ...detail}] sorted by offset, offset 0
    included. every hit passed header-field validation, not
    just a magic match. bad input returns []."""
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes) or not data:
        return []
    if not isinstance(limit, int) or isinstance(limit, bool) \
            or limit < 1:
        limit = 256
    hits, _trunc = _carve(data, limit)
    return hits


# ---------------------------------------------------------------- budget

class _Budget:
    def __init__(self, max_total, max_single, max_members, max_depth):
        self.total_left = max_total
        self.max_single = max_single
        self.members_left = max_members
        self.max_depth = max_depth

    def cap(self):
        """bytes the next member may expand to"""
        return max(0, min(self.max_single, self.total_left))

    def take_member(self):
        if self.members_left <= 0:
            return False
        self.members_left -= 1
        return True

    def spend(self, n):
        self.total_left = max(0, self.total_left - n)


def _finding(kind, **kw):
    out = {"kind": kind}
    out.update(kw)
    return out


def _name_problems(findings, raw_name, clean_name, problems):
    for problem in problems:
        findings.append(_finding(problem, name=_clean(raw_name)))


# ------------------------------------------------------- stream decoding

_STREAM_MAGIC = {"gzip": b"\x1f\x8b", "bz2": b"BZh",
                 "xz": b"\xfd7zXZ\0"}


def _new_decompressor(kind):
    if kind == "gzip":
        return zlib.decompressobj(31)
    if kind == "zlib":
        return zlib.decompressobj(15)
    if kind == "bz2":
        return bz2.BZ2Decompressor()
    if kind == "xz":
        return lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
    if kind == "lzma":
        return lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    raise UnpackError(f"no stream decoder for {kind}")


def _stream_decompress(kind, data, cap):
    """decompress one (or concatenated) stream, output capped.
    returns dict(out, truncated, trailing, error, streams).
    never allocates past cap+1 however loud the header lies."""
    out = bytearray()
    rest = data
    streams = 0
    error = None
    truncated = False
    trailing = 0
    while True:
        streams += 1
        decomp = _new_decompressor(kind)
        chunk = rest
        rest = b""
        while True:
            want = cap + 1 - len(out)
            if want <= 0:
                truncated = True
                break
            try:
                piece = decomp.decompress(chunk, want)
            except Exception as exc:      # zlib.error, OSError, ...
                error = f"corrupt {kind} stream: {_clean(exc, 160)}"
                break
            out += piece
            if decomp.eof:
                rest = decomp.unused_data
                break
            tail = getattr(decomp, "unconsumed_tail", b"")
            if tail:
                chunk = tail
                continue
            if getattr(decomp, "needs_input", True) is False:
                chunk = b""
                continue
            # fed it everything, it wants more: stream is cut off
            error = f"truncated {kind} stream"
            truncated = True
            break
        if error or truncated:
            break
        if not rest:
            break
        magic = _STREAM_MAGIC.get(kind)
        if magic and rest.startswith(magic):
            continue                      # concatenated member
        trailing = len(rest)
        break
    if len(out) > cap:
        del out[cap:]
        truncated = True
    return {"out": bytes(out), "truncated": truncated,
            "trailing": trailing, "error": error, "streams": streams}


def _read_capped(stream, cap):
    """read up to cap+1 bytes from a member stream.
    returns (data, truncated, error)."""
    out = bytearray()
    error = None
    try:
        while len(out) <= cap:
            piece = stream.read(min(_CHUNK, cap + 1 - len(out)))
            if not piece:
                break
            out += piece
    except Exception as exc:
        error = _clean(exc, 160)
    truncated = len(out) > cap
    return bytes(out[:cap]), truncated, error


# ------------------------------------------------------------ containers
# each opener takes (node, data, depth, budget, opts) and fills
# node["children"] / node["findings"] / node["error"]. openers
# return True if the container parsed, even if some members
# were refused -- that distinction drives carve suppression.

def _add_child(node, name, data, depth, budget, opts, **kw):
    child = _build_node(name, data, depth + 1, budget, opts, **kw)
    node["children"].append(child)
    return child


def _placeholder(node, name, depth, budget, opts, fmt, error,
                 findings=None):
    if not budget.take_member():
        return None
    child = _build_node(name, b"", depth + 1, budget, opts,
                        fmt_override=fmt, error=error,
                        extra_findings=findings, recurse=False)
    node["children"].append(child)
    return child


def _limit_finding(node, which, detail):
    node["findings"].append(_finding("limit", limit=which,
                                     detail=detail))


def _ratio_finding(node, expanded, compressed):
    if compressed > 0 and expanded > (1 << 20) \
            and expanded > compressed * 100:
        node["findings"].append(_finding(
            "expansion_ratio", expanded=expanded,
            compressed=compressed,
            ratio=round(expanded / compressed, 1)))


def _open_zip(node, data, depth, budget, opts):
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        infos = archive.infolist()
    except Exception as exc:
        node["error"] = f"cannot open zip: {_clean(exc, 160)}"
        return False
    names = [info.filename for info in infos]
    # content beats extension for apk/jar flavour
    if "AndroidManifest.xml" in names and "classes.jar" in names:
        node["format"] = "aar"
    elif "AndroidManifest.xml" in names:
        node["format"] = "apk"
    elif "META-INF/MANIFEST.MF" in names and node["format"] == "zip":
        node["format"] = "jar"
    elif any(n.startswith("Payload/") and ".app/" in n for n in names):
        node["format"] = "ipa"
    expanded = sum(info.file_size for info in infos)
    _ratio_finding(node, expanded, len(data))
    seen_names = set()
    for index, info in enumerate(infos):
        raw_name = info.filename
        if raw_name.endswith("/"):
            continue                      # directory entry
        clean_name, problems = _sanitise_name(raw_name)
        findings = []
        _name_problems(findings, raw_name, clean_name, problems)
        if raw_name in seen_names:
            node["findings"].append(_finding(
                "duplicate_name", name=_clean(raw_name)))
        seen_names.add(raw_name)
        if not budget.take_member():
            _limit_finding(node, "max_members",
                           f"stopped at member {index} of "
                           f"{len(infos)}")
            break
        if info.flag_bits & 0x1:
            findings.append(_finding("encrypted",
                                     declared_size=info.file_size))
            child = _build_node(
                clean_name, b"", depth + 1, budget, opts,
                fmt_override="unknown", extra_findings=findings,
                error="encrypted zip member, not opened",
                recurse=False)
            node["children"].append(child)
            continue
        mode = (info.external_attr >> 16) & 0o170000
        if info.create_system == 3 and mode == 0o120000:
            target = b""
            try:
                with archive.open(info) as stream:
                    target, _t, _e = _read_capped(stream, 4096)
            except Exception:
                pass
            findings.append(_finding(
                "symlink",
                target=_clean(target.decode("utf-8", "replace"))))
            child = _build_node(clean_name, b"", depth + 1, budget,
                                opts, fmt_override="symlink",
                                extra_findings=findings,
                                recurse=False)
            node["children"].append(child)
            continue
        if info.compress_type not in (zipfile.ZIP_STORED,
                                      zipfile.ZIP_DEFLATED,
                                      zipfile.ZIP_BZIP2,
                                      zipfile.ZIP_LZMA):
            findings.append(_finding(
                "unsupported", detail="zip compression method "
                f"{info.compress_type}",
                declared_size=info.file_size))
            child = _build_node(
                clean_name, b"", depth + 1, budget, opts,
                fmt_override="unknown", extra_findings=findings,
                error=f"unsupported zip method {info.compress_type}",
                recurse=False)
            node["children"].append(child)
            continue
        cap = budget.cap()
        if cap <= 0:
            budget.members_left += 1      # didn't actually add one
            _limit_finding(node, "max_total",
                           f"budget spent before member "
                           f"{_clean(raw_name, 80)}")
            break
        try:
            with archive.open(info) as stream:
                payload, truncated, read_error = _read_capped(
                    stream, cap)
        except Exception as exc:
            payload, truncated = b"", False
            read_error = _clean(exc, 160)
        budget.spend(len(payload))
        if truncated:
            findings.append(_finding(
                "limit", limit="max_single_or_total",
                declared_size=info.file_size, kept=len(payload)))
        if read_error:
            findings.append(_finding("error", detail=read_error))
        if not truncated and not read_error \
                and len(payload) != info.file_size:
            findings.append(_finding(
                "truncated", declared_size=info.file_size,
                got=len(payload)))
        child = _build_node(clean_name, payload, depth + 1, budget,
                            opts, extra_findings=findings,
                            truncated=truncated,
                            error=read_error if not payload else None)
        node["children"].append(child)
    return True


def _open_tar(node, data, depth, budget, opts):
    try:
        archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:")
    except Exception as exc:
        node["error"] = f"cannot open tar: {_clean(exc, 160)}"
        return False
    parsed_any = False
    index = 0
    try:
        for member in archive:
            index += 1
            if member.isdir():
                continue
            clean_name, problems = _sanitise_name(member.name)
            findings = []
            _name_problems(findings, member.name, clean_name, problems)
            if member.issym() or member.islnk():
                kind = "symlink" if member.issym() else "hardlink"
                _c, link_problems = _sanitise_name(member.linkname)
                _name_problems(findings, member.linkname, _c,
                               link_problems)
                findings.append(_finding(
                    kind, target=_clean(member.linkname)))
                if _placeholder(node, clean_name, depth, budget,
                                opts, kind, None, findings) is None:
                    _limit_finding(node, "max_members",
                                   "member cap reached")
                    break
                parsed_any = True
                continue
            if not member.isfile():
                findings.append(_finding(
                    "special_file", typeflag=_clean(
                        member.type.decode("ascii", "replace"), 8)))
                if _placeholder(node, clean_name, depth, budget,
                                opts, "special", None,
                                findings) is None:
                    _limit_finding(node, "max_members",
                                   "member cap reached")
                    break
                parsed_any = True
                continue
            if not budget.take_member():
                _limit_finding(node, "max_members",
                               "member cap reached in tar")
                break
            cap = budget.cap()
            if cap <= 0:
                budget.members_left += 1
                _limit_finding(node, "max_total",
                               "budget spent inside tar")
                break
            stream = archive.extractfile(member)
            if stream is None:
                payload, truncated, read_error = b"", False, \
                    "tar member has no readable data"
            else:
                payload, truncated, read_error = _read_capped(
                    stream, cap)
            budget.spend(len(payload))
            if truncated:
                findings.append(_finding(
                    "limit", limit="max_single_or_total",
                    declared_size=member.size, kept=len(payload)))
            if read_error:
                findings.append(_finding("error", detail=read_error))
            child = _build_node(
                clean_name, payload, depth + 1, budget, opts,
                extra_findings=findings, truncated=truncated,
                error=read_error if not payload else None)
            node["children"].append(child)
            parsed_any = True
    except Exception as exc:
        msg = f"tar stream broke after {index} members: " \
              f"{_clean(exc, 160)}"
        if parsed_any or node["children"]:
            node["findings"].append(_finding("error", detail=msg))
        else:
            node["error"] = msg
            return False
    return True


def _stream_child_name(node_name, kind, data):
    base = node_name.rsplit("/", 1)[-1]
    if kind == "gzip":
        # FNAME field in the header is the original filename
        if len(data) > 10 and data[3] & 0x08:
            pos = 10
            if data[3] & 0x04 and len(data) > pos + 2:   # FEXTRA
                xlen = struct.unpack_from("<H", data, pos)[0]
                pos += 2 + xlen
            end = data.find(b"\0", pos)
            if 0 < end - pos <= 255:
                fname = data[pos:end].decode("utf-8", "replace")
                clean, _p = _sanitise_name(fname)
                if clean != "unnamed":
                    return clean
        if base.endswith(".tgz"):
            return base[:-4] + ".tar"
    for suffix in (".gz", ".bz2", ".xz", ".lzma", ".zz", ".zlib"):
        if base.lower().endswith(suffix) and len(base) > len(suffix):
            return base[:-len(suffix)]
    if base in ("blob", "unnamed") or "." not in base:
        return base + ".out" if base != "blob" else "payload"
    return base + ".out"


def _open_stream(node, data, depth, budget, opts):
    kind = node["format"]
    if not budget.take_member():
        _limit_finding(node, "max_members", "member cap reached")
        return True
    cap = budget.cap()
    if cap <= 0:
        budget.members_left += 1
        _limit_finding(node, "max_total",
                       "no budget left to decompress")
        return True
    result = _stream_decompress(kind, data, cap)
    payload = result["out"]
    budget.spend(len(payload))
    _ratio_finding(node, len(payload), len(data))
    findings = []
    if result["streams"] > 1:
        findings.append(_finding("concatenated_streams",
                                 streams=result["streams"]))
    if result["truncated"] and not result["error"]:
        findings.append(_finding("limit",
                                 limit="max_single_or_total",
                                 kept=len(payload)))
    if result["trailing"]:
        node["findings"].append(_finding(
            "trailing_data", bytes=result["trailing"],
            offset=len(data) - result["trailing"]))
    if result["error"] and not payload:
        budget.members_left += 1
        node["error"] = result["error"]
        return False
    if result["error"]:
        findings.append(_finding("error", detail=result["error"]))
    child = _build_node(_stream_child_name(node["name"], kind, data),
                        payload, depth + 1, budget, opts,
                        extra_findings=findings,
                        truncated=result["truncated"])
    node["children"].append(child)
    return True


def _open_cpio(node, data, depth, budget, opts):
    pos = 0
    parsed_any = False
    while pos + 110 <= len(data):
        header = data[pos:pos + 110]
        if header[:6] not in (b"070701", b"070702"):
            break
        try:
            fields = [int(header[6 + i * 8:14 + i * 8], 16)
                      for i in range(13)]
        except ValueError:
            break
        (_ino, mode, _uid, _gid, _nlink, _mtime, filesize,
         _devmaj, _devmin, _rdevmaj, _rdevmin, namesize,
         check) = fields
        if not 1 <= namesize <= 4096:
            node["findings"].append(_finding(
                "error", detail=f"cpio namesize {namesize} at "
                f"offset {pos} is nonsense, stopping"))
            break
        name_start = pos + 110
        name_end = name_start + namesize
        if name_end > len(data):
            node["findings"].append(_finding(
                "truncated", detail="cpio name runs past end"))
            break
        raw_name = data[name_start:name_end].split(b"\0")[0] \
            .decode("utf-8", "replace")
        data_start = (name_end + 3) & ~3
        if raw_name == "TRAILER!!!":
            parsed_any = True
            pos = data_start
            break
        available = max(0, len(data) - data_start)
        take = min(filesize, available)
        payload_all = data[data_start:data_start + take]
        file_type = mode & 0o170000
        clean_name, problems = _sanitise_name(raw_name)
        findings = []
        _name_problems(findings, raw_name, clean_name, problems)
        if file_type == 0o040000:
            pass                          # directory, no child
        elif file_type == 0o120000:
            findings.append(_finding(
                "symlink",
                target=_clean(payload_all.decode("utf-8",
                                                 "replace"))))
            if _placeholder(node, clean_name, depth, budget, opts,
                            "symlink", None, findings) is None:
                _limit_finding(node, "max_members",
                               "member cap reached in cpio")
                return True
        elif file_type not in (0o100000, 0):
            findings.append(_finding("special_file",
                                     mode=oct(mode)))
            if _placeholder(node, clean_name, depth, budget, opts,
                            "special", None, findings) is None:
                _limit_finding(node, "max_members",
                               "member cap reached in cpio")
                return True
        else:
            if not budget.take_member():
                _limit_finding(node, "max_members",
                               "member cap reached in cpio")
                return True
            cap = budget.cap()
            if cap <= 0 and filesize:
                budget.members_left += 1
                _limit_finding(node, "max_total",
                               "budget spent inside cpio")
                return True
            truncated = filesize > cap or take < filesize
            payload = payload_all[:cap]
            budget.spend(len(payload))
            if truncated:
                findings.append(_finding(
                    "limit" if filesize > cap else "truncated",
                    declared_size=filesize, kept=len(payload)))
            if header[:6] == b"070702" and take == filesize \
                    and sum(payload_all) & 0xFFFFFFFF != check:
                findings.append(_finding(
                    "error", detail="cpio crc check mismatch"))
            child = _build_node(clean_name, payload, depth + 1,
                                budget, opts,
                                extra_findings=findings,
                                truncated=truncated)
            node["children"].append(child)
        parsed_any = True
        pos = (data_start + filesize + 3) & ~3
        if take < filesize:
            break                         # ran off the end
    if not parsed_any:
        node["error"] = "cannot open cpio: no valid newc header"
        return False
    if pos and len(data) - pos > 512:
        # padding after TRAILER!!! is normal, a lot of it isn't
        tail = data[pos:]
        if tail.strip(b"\0"):
            node["findings"].append(_finding(
                "trailing_data", bytes=len(tail), offset=pos))
    return True


def _open_ar(node, data, depth, budget, opts):
    if data[:8] == b"!<thin>\n":
        node["findings"].append(_finding(
            "unsupported",
            detail="thin archive, members live in external files"))
        return True
    pos = 8
    string_table = b""
    parsed_any = False
    while pos + 60 <= len(data):
        header = data[pos:pos + 60]
        if header[58:60] != b"`\n":
            break
        raw_name = header[:16].decode("utf-8", "replace").strip()
        size_field = header[48:58].strip()
        if not size_field.isdigit():
            break
        size = int(size_field)
        data_start = pos + 60
        available = max(0, len(data) - data_start)
        take = min(size, available)
        payload_all = data[data_start:data_start + take]
        parsed_any = True
        # gnu long names: "//" is the string table, "/123" points
        # into it, "/" alone is the symbol table. bsd: "#1/12"
        # means the first 12 payload bytes are the name.
        if raw_name == "//":
            string_table = payload_all
        elif raw_name == "/":
            pass                          # symbol table, metadata
        else:
            if raw_name.startswith("/") and raw_name[1:].isdigit() \
                    and string_table:
                start = int(raw_name[1:])
                end = string_table.find(b"/\n", start)
                if end < 0:
                    end = string_table.find(b"\n", start)
                if end > start:
                    raw_name = string_table[start:end] \
                        .decode("utf-8", "replace")
            elif raw_name.startswith("#1/") \
                    and raw_name[3:].isdigit():
                name_len = int(raw_name[3:])
                raw_name = payload_all[:name_len] \
                    .decode("utf-8", "replace")
                payload_all = payload_all[name_len:]
                take = max(0, take - name_len)
                size = max(0, size - name_len)
            elif raw_name.endswith("/"):
                raw_name = raw_name[:-1]  # gnu adds a trailing /
            clean_name, problems = _sanitise_name(raw_name)
            findings = []
            _name_problems(findings, raw_name, clean_name, problems)
            if not budget.take_member():
                _limit_finding(node, "max_members",
                               "member cap reached in ar")
                return True
            cap = budget.cap()
            if cap <= 0 and size:
                budget.members_left += 1
                _limit_finding(node, "max_total",
                               "budget spent inside ar")
                return True
            truncated = size > cap or take < size
            payload = payload_all[:cap]
            budget.spend(len(payload))
            if truncated:
                findings.append(_finding(
                    "limit" if size > cap else "truncated",
                    declared_size=size, kept=len(payload)))
            child = _build_node(clean_name, payload, depth + 1,
                                budget, opts,
                                extra_findings=findings,
                                truncated=truncated)
            node["children"].append(child)
        pos = data_start + size + (size & 1)
        if take < size:
            node["findings"].append(_finding(
                "truncated", detail="ar member runs past end"))
            break
    if not parsed_any:
        node["error"] = "cannot open ar: no valid member header"
        return False
    return True


def _open_uimage(node, data, depth, budget, opts):
    detail = _uimage_detail(data, 0)
    if detail is None:
        node["error"] = "uimage header crc mismatch or payload " \
                        "runs past end"
        return False
    _hcrc, _time, size, load, entry, dcrc = \
        struct.unpack_from(">IIIIII", data, 4)
    name = data[32:64].split(b"\0")[0].decode("utf-8", "replace")
    node["findings"].append(_finding(
        "uimage_header", image_name=_clean(name),
        load_address=hex(load), entry_point=hex(entry), **detail))
    payload_all = data[64:64 + size]
    if zlib.crc32(payload_all) & 0xFFFFFFFF != dcrc:
        node["findings"].append(_finding(
            "error", detail="uimage payload crc mismatch"))
    if not budget.take_member():
        _limit_finding(node, "max_members", "member cap reached")
        return True
    cap = budget.cap()
    if cap <= 0 and size:
        budget.members_left += 1
        _limit_finding(node, "max_total", "no budget for payload")
        return True
    truncated = size > cap
    payload = payload_all[:cap]
    budget.spend(len(payload))
    findings = []
    if truncated:
        findings.append(_finding("limit",
                                 limit="max_single_or_total",
                                 declared_size=size,
                                 kept=len(payload)))
    clean, _p = _sanitise_name(name)
    child_name = clean if clean != "unnamed" else "payload"
    child = _build_node(child_name, payload, depth + 1, budget,
                        opts, extra_findings=findings,
                        truncated=truncated)
    node["children"].append(child)
    return True


_OPENERS = {
    "zip": _open_zip, "apk": _open_zip, "jar": _open_zip,
    "aar": _open_zip, "ipa": _open_zip, "tar": _open_tar,
    "gzip": _open_stream, "bz2": _open_stream, "xz": _open_stream,
    "lzma": _open_stream, "zlib": _open_stream,
    "cpio": _open_cpio, "ar": _open_ar, "uimage": _open_uimage,
}


# ------------------------------------------------------------ node build

def _build_node(name, data, depth, budget, opts, fmt_override=None,
                extra_findings=None, error=None, truncated=False,
                recurse=True):
    fmt = fmt_override or detect_format(data, name)
    node = {
        "name": _clean(name) or "unnamed",
        "format": fmt,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "entropy": round(shannon_entropy(data), 4),
        "depth": depth,
        "truncated": bool(truncated),
        "error": error,
        "children": [],
        "findings": list(extra_findings or []),
    }
    if not data:
        return node

    # extension says container, magic disagrees: worth a note,
    # somebody renamed something (or it's corrupt)
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    ext_fmt = {"zip": "zip", "apk": "zip", "jar": "zip",
               "tar": "tar", "gz": "gzip", "bz2": "bz2",
               "xz": "xz", "cpio": "cpio"}.get(ext)
    if ext_fmt and fmt not in _FAMILY.get(ext_fmt, {ext_fmt}) \
            and fmt != ext_fmt and fmt_override is None:
        node["findings"].append(_finding(
            "format_mismatch",
            detail=f"name suggests {ext_fmt}, magic says {fmt}"))

    unpacked = False
    if recurse and not truncated and fmt in _OPENABLE:
        if depth >= budget.max_depth:
            node["findings"].append(_finding(
                "limit", limit="max_depth",
                detail=f"{fmt} at depth {depth} not opened"))
        else:
            try:
                unpacked = _OPENERS[fmt](node, data, depth, budget,
                                         opts)
            except Exception as exc:
                # openers are supposed to catch their own mess;
                # this is the belt to their braces
                node["error"] = node["error"] or \
                    f"cannot open {fmt}: {_clean(exc, 160)}"
                unpacked = False
    elif fmt in _NO_DECODER:
        node["findings"].append(_finding(
            "unsupported",
            detail=f"{fmt} recognised, no decoder in stdlib"))

    # carved signatures. a container that opened fine doesn't get
    # its own internal headers reported back at it.
    hits = []
    if opts["carve"]:
        hits, carve_truncated = _carve(data, _MAX_CARVE_FINDINGS)
        family = _FAMILY.get(fmt, {fmt})
        for hit in hits:
            if hit["offset"] == 0 and hit["format"] in family:
                continue
            if unpacked and hit["format"] in family:
                continue
            finding = {"kind": "signature"}
            finding.update(hit)
            node["findings"].append(finding)
        if carve_truncated:
            node["findings"].append(_finding(
                "limit", limit="carve_findings",
                detail="signature scan hit its cap"))
    else:
        hits, _t = _carve(data, 64) if recurse else ([], False)

    # high-entropy regions, except where that's just what the
    # format looks like
    if fmt not in _COMPRESSED and len(data) >= 1024:
        for region in high_entropy_regions(data):
            node["findings"].append(_finding(
                "high_entropy", hint="packed, encrypted or "
                "compressed region", **region))

    # binwalk move: a leaf blob with a container buried in it
    # gets that container opened as a carved child. only from
    # leaves -- an opened container's members are already here,
    # carving them again would double-count.
    if recurse and not unpacked and not truncated \
            and depth < budget.max_depth:
        carved = 0
        for hit in hits:
            if carved >= _MAX_CARVED_CHILDREN:
                break
            if hit["offset"] <= 0 or hit["format"] not in _OPENABLE:
                continue
            if hit.get("empty"):
                continue          # empty zip eocd, nothing inside
            if not budget.take_member():
                _limit_finding(node, "max_members",
                               "member cap reached before carved "
                               "child")
                break
            carved += 1
            ext = {"gzip": ".gz", "bz2": ".bz2", "xz": ".xz",
                   "zip": ".zip", "tar": ".tar",
                   "cpio": ".cpio", "ar": ".a"}.get(hit["format"], "")
            child_name = f"carved-{hit['format']}@{hit['offset']:#x}" \
                + ext
            child = _build_node(
                child_name, data[hit["offset"]:], depth + 1,
                budget, opts,
                extra_findings=[_finding("carved",
                                         offset=hit["offset"],
                                         format=hit["format"])])
            node["children"].append(child)
    return node


def _error_node(name, error, size=0):
    return {"name": _clean(name) or "unnamed", "format": "unknown",
            "size": size, "sha256": None, "entropy": 0.0,
            "depth": 0, "truncated": False, "error": error,
            "children": [], "findings": [_finding("error",
                                                  detail=error)]}


def unpack_tree(path_or_bytes, *, name=None, max_depth=4,
                max_total=64 << 20, max_single=32 << 20,
                max_members=2000, max_input=256 << 20, carve=True):
    """unpack a file/blob recursively, return the tree dict.

    path_or_bytes: bytes-like, or a str/PathLike path to read.
    name: display name for bytes input (also feeds format
    tiebreaks like .lzma). limits: max_depth nesting levels
    below the root, max_total expanded bytes across the whole
    tree, max_single per member, max_members total children,
    max_input refuse-to-read cap for the root blob itself.
    carve=False skips signature findings (carved children still
    get opened, that's the unpacking half of the job).

    never raises for bad input -- check node["error"]."""
    label = name if isinstance(name, str) and name else "blob"
    for param, value, minimum in (
            ("max_depth", max_depth, 0), ("max_total", max_total, 1),
            ("max_single", max_single, 1),
            ("max_members", max_members, 0),
            ("max_input", max_input, 1)):
        if not isinstance(value, int) or isinstance(value, bool) \
                or value < minimum:
            return _error_node(
                label, f"{param} must be an int >= {minimum}")
    if name is not None and not isinstance(name, str):
        return _error_node("blob", "name must be a string")

    if isinstance(path_or_bytes, (bytearray, memoryview)):
        data = bytes(path_or_bytes)
    elif isinstance(path_or_bytes, bytes):
        data = path_or_bytes
    elif isinstance(path_or_bytes, (str, os.PathLike)):
        path = os.fspath(path_or_bytes)
        if name is None:
            label = os.path.basename(path) or path
        try:
            if os.path.isdir(path):
                return _error_node(label, f"is a directory: {path}")
            with open(path, "rb") as handle:
                size = os.fstat(handle.fileno()).st_size
                if size > max_input:
                    return _error_node(
                        label, f"input is {size} bytes, over "
                        f"max_input {max_input}", size=size)
                data = handle.read(max_input + 1)
        except FileNotFoundError:
            return _error_node(label, f"no such file: {path}")
        except OSError as exc:
            return _error_node(label, f"cannot read {path}: "
                               f"{_clean(exc.strerror or exc, 120)}")
        if len(data) > max_input:
            return _error_node(label, f"input over max_input "
                               f"{max_input}", size=len(data))
    else:
        return _error_node(
            label, "expected bytes or a path, got "
            f"{type(path_or_bytes).__name__}")

    if len(data) > max_input:
        return _error_node(label, f"input is {len(data)} bytes, "
                           f"over max_input {max_input}",
                           size=len(data))
    budget = _Budget(max_total, max_single, max_members, max_depth)
    opts = {"carve": bool(carve)}
    # root name is the caller's own label, keep it recognisable;
    # only member names get the full sanitise treatment
    root_name = _clean(label) if label != "blob" else "blob"
    return _build_node(root_name, data, 0, budget, opts)


def flatten_tree(tree):
    """[(path, node), ...] depth-first, root path is its name.
    handy for "show me every elf anywhere in this thing"."""
    out = []

    def walk(node, prefix):
        path = f"{prefix}/{node['name']}" if prefix else node["name"]
        out.append((path, node))
        for child in node["children"]:
            walk(child, path)

    if isinstance(tree, dict) and "name" in tree:
        walk(tree, "")
    return out
