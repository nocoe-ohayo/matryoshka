"""elf / arsc / apk-aab container parsing, zero deps.

the dex side already lives in dex.py + analysis.py, this is the
other half of an apk: native libs, resources.arsc, and just enough
bundle structure to know what kind of file somebody handed us.

everything here is defensive on purpose. these files come from
random apks, half of them are obfuscated and the other half are
just corrupt, so truncated tables turn into warnings where we can
still say something useful, and FormatsError where we can't.
"""

from __future__ import annotations

import ipaddress
import os
import plistlib
import re
import struct
import zipfile
from collections import Counter
from io import BytesIO
from pathlib import Path

__all__ = [
    "FormatsError",
    "parse_elf",
    "elf_strings",
    "parse_arsc",
    "bundle_info",
    "inspect_target",
    "list_native",
    "read_resources",
    "parse_macho",
    "parse_pe",
    "inspect_ipa",
    "parse_pcap",
    "analyze_js",
]


class FormatsError(ValueError):
    pass


# caps. generous for real apps, small enough that a zip bomb or a
# lying header doesn't take the process with it.
_MAX_SYMBOLS = 200_000
_MAX_SECTIONS = 10_000
_MAX_PHDRS = 10_000
_MAX_POOL_STRINGS = 500_000
_MAX_ARSC_ENTRIES = 20_000          # returned entries, count goes higher
_MAX_ARSC_EXAMINED = 2_000_000
_MAX_ZIP_ENTRIES = 20_000
_MAX_ZIP_TOTAL = 2 << 30            # declared uncompressed bytes
_MAX_SO_BYTES = 64 << 20
_MAX_ARSC_BYTES = 128 << 20
_MAX_MANIFEST_BYTES = 16 << 20
_MAX_INNER_APK = 256 << 20
_MAX_NATIVE = 256
_MAX_LISTED = 1_000                 # dex/assets listings etc


def _check_blob(blob, what="blob"):
    if isinstance(blob, (bytearray, memoryview)):
        return bytes(blob)
    if not isinstance(blob, bytes):
        raise FormatsError(f"{what} must be bytes, got {type(blob).__name__}")
    return blob


# ---------------------------------------------------------------- strings

_ASCII_RE = re.compile(rb"[\x20-\x7e]+")
# lookbehind stops a utf16 run from swallowing the last char of an
# ascii string sitting right before it ("...world\0w\0i\0..." would
# otherwise come out as "dwide...")
_UTF16LE_RE = re.compile(rb"(?<![\x20-\x7e])(?:[\x20-\x7e]\x00)+")


def elf_strings(blob, min_len=4, limit=1000, pattern=None):
    """printable strings, ascii + utf16le, deduped in file order.

    pattern is a plain substring filter (not regex, people pass
    things like "http" and regex metachars would just bite them).
    works on any blob really, the name is historical.
    """
    blob = _check_blob(blob)
    min_len = max(1, int(min_len))
    if limit is not None and limit <= 0:
        return []
    found = []  # (offset, text), merged after both scans
    for m in _ASCII_RE.finditer(blob):
        if m.end() - m.start() >= min_len:
            found.append((m.start(), m.group().decode("ascii")))
    for m in _UTF16LE_RE.finditer(blob):
        raw = m.group()
        if len(raw) // 2 >= min_len:
            found.append((m.start(), raw.decode("utf-16-le", "replace")))
    found.sort(key=lambda t: t[0])
    out, seen = [], set()
    for _, s in found:
        if s in seen:
            continue
        if pattern is not None and pattern not in s:
            continue
        seen.add(s)
        out.append(s)
        if limit is not None and len(out) >= limit:
            break
    return out


# ---------------------------------------------------------------- elf

_MACHINES = {
    0: "none", 2: "sparc", 3: "x86", 8: "mips", 10: "mips",
    20: "ppc", 21: "ppc64", 40: "arm", 43: "sparcv9", 50: "ia64",
    62: "x86_64", 75: "vax", 88: "m88k", 106: "blackfin",
    140: "tilepro", 164: "hexagon", 165: "mips", 183: "arm64",
    188: "tilegx", 191: "arc", 224: "amdgpu", 243: "riscv64",
    247: "bpf", 252: "csky", 258: "loongarch64",
}
_ETYPE = {0: "none", 1: "rel", 2: "exec", 3: "shared", 4: "core"}
_BIND = {0: "local", 1: "global", 2: "weak", 10: "gnu_unique"}
_STYPE = {0: "notype", 1: "object", 2: "func", 3: "section",
          4: "file", 5: "common", 6: "tls", 10: "ifunc"}
_VIS = {0: "default", 1: "internal", 2: "hidden", 3: "protected"}

# dynamic tags we care about
_DT_NULL, _DT_NEEDED, _DT_HASH, _DT_STRTAB, _DT_SYMTAB = 0, 1, 4, 5, 6
_DT_STRSZ, _DT_SYMENT, _DT_SONAME = 10, 11, 14
_DT_RPATH, _DT_RUNPATH = 15, 29
_DT_GNU_HASH = 0x6FFFFEF5


def _cstr(blob, off, end=None):
    if off is None or off < 0 or off >= len(blob):
        return None
    if end is None or end > len(blob):
        end = len(blob)
    stop = blob.find(b"\x00", off, end)
    if stop < 0:
        stop = end
    return blob[off:stop].decode("utf-8", "replace")


def _elf_head(blob):
    """ident + type/machine, enough to say arch without a full parse"""
    if len(blob) < 20 or blob[:4] != b"\x7fELF":
        raise FormatsError("not an elf file (bad magic)")
    ei_class, ei_data = blob[4], blob[5]
    if ei_class not in (1, 2):
        raise FormatsError(f"bad elf class {ei_class}")
    if ei_data not in (1, 2):
        raise FormatsError(f"bad elf data encoding {ei_data}")
    bits = 64 if ei_class == 2 else 32
    endian = "little" if ei_data == 1 else "big"
    pre = "<" if ei_data == 1 else ">"
    e_type, e_machine = struct.unpack_from(pre + "HH", blob, 16)
    arch = _MACHINES.get(e_machine, f"machine-{e_machine}")
    if arch == "riscv64" and bits == 32:
        arch = "riscv"
    if arch == "loongarch64" and bits == 32:
        arch = "loongarch"
    return bits, endian, pre, e_type, e_machine, arch


def parse_elf(blob, name="lib.so"):
    blob = _check_blob(blob)
    if len(blob) < 52:  # smallest header is elf32's 52
        # still let _elf_head complain about magic first if it's junk
        _elf_head(blob) if len(blob) >= 20 else None
        raise FormatsError("elf file too short / truncated header")
    bits, endian, pre, e_type, e_machine, arch = _elf_head(blob)
    warnings = []

    if bits == 64:
        if len(blob) < 64:
            raise FormatsError("truncated elf64 header")
        (_ver, entry, phoff, shoff, _flags, _ehsize, phentsize, phnum,
         shentsize, shnum, shstrndx) = struct.unpack_from(pre + "IQQQIHHHHHH", blob, 20)
    else:
        (_ver, entry, phoff, shoff, _flags, _ehsize, phentsize, phnum,
         shentsize, shnum, shstrndx) = struct.unpack_from(pre + "IIIIIHHHHHH", blob, 20)

    # ---- sections first, dynamic parsing leans on them as fallback
    shdr_size = 64 if bits == 64 else 40

    def read_shdr(i):
        off = shoff + i * (shentsize or shdr_size)
        if off < 0 or off + shdr_size > len(blob):
            return None
        if bits == 64:
            v = struct.unpack_from(pre + "IIQQQQIIQQ", blob, off)
        else:
            v = struct.unpack_from(pre + "IIIIIIIIII", blob, off)
        keys = ("name_off", "type", "flags", "addr", "offset", "size",
                "link", "info", "align", "entsize")
        return dict(zip(keys, v))

    sections = []
    if shoff:
        if shentsize and shentsize < shdr_size:
            warnings.append(f"weird shentsize {shentsize}, ignoring sections")
        else:
            first = read_shdr(0)
            # extended numbering, because 64k sections wasn't enough
            if first is not None:
                if shnum == 0:
                    shnum = first["size"]
                if shstrndx == 0xFFFF:
                    shstrndx = first["link"]
            if phnum == 0xFFFF and first is not None:
                phnum = first["info"]
            if shnum > _MAX_SECTIONS:
                warnings.append(f"section count {shnum} capped")
                shnum = _MAX_SECTIONS
            for i in range(shnum):
                sh = read_shdr(i)
                if sh is None:
                    warnings.append("section header table truncated")
                    break
                sections.append(sh)
            # names, best effort
            if 0 <= shstrndx < len(sections):
                tab = sections[shstrndx]
                tab_end = min(len(blob), tab["offset"] + tab["size"])
                for sh in sections:
                    sh["name"] = _cstr(blob, tab["offset"] + sh["name_off"],
                                       tab_end) or ""
            for sh in sections:
                sh.setdefault("name", "")

    def section_by_name(want):
        for sh in sections:
            if sh.get("name") == want:
                return sh
        return None

    # ---- program headers
    phdr_size = 56 if bits == 64 else 32
    loads, dyn_off, dyn_size, interp = [], None, 0, None
    if phoff and phnum:
        if phentsize and phentsize < phdr_size:
            warnings.append(f"weird phentsize {phentsize}, ignoring phdrs")
        else:
            if phnum > _MAX_PHDRS:
                warnings.append(f"phdr count {phnum} capped")
                phnum = _MAX_PHDRS
            for i in range(phnum):
                off = phoff + i * (phentsize or phdr_size)
                if off + phdr_size > len(blob):
                    warnings.append("program header table truncated")
                    break
                if bits == 64:
                    p_type, _pf, p_off, p_va, _pa, p_filesz = \
                        struct.unpack_from(pre + "IIQQQQ", blob, off)
                else:
                    p_type, p_off, p_va, _pa, p_filesz = \
                        struct.unpack_from(pre + "IIIII", blob, off)
                if p_type == 1:      # PT_LOAD
                    loads.append((p_va, p_off, p_filesz))
                elif p_type == 2:    # PT_DYNAMIC
                    dyn_off, dyn_size = p_off, p_filesz
                elif p_type == 3:    # PT_INTERP
                    interp = _cstr(blob, p_off, p_off + p_filesz)

    def v2o(addr):
        # virtual addr -> file offset. most .so files map vaddr==offset
        # for the first load, but don't rely on it.
        for va, off, filesz in loads:
            if va <= addr < va + filesz:
                return off + (addr - va)
        if 0 <= addr < len(blob):
            return addr  # relocatable / hand-rolled fixture, take it
        return None

    # ---- dynamic entries
    if dyn_off is None:
        sh = section_by_name(".dynamic")
        if sh is not None:
            dyn_off, dyn_size = sh["offset"], sh["size"]
    dyn = {}       # tag -> value, last one wins except needed
    needed_offs = []
    if dyn_off is not None:
        ent = 16 if bits == 64 else 8
        fmt = pre + ("qQ" if bits == 64 else "iI")
        n = (dyn_size // ent) if dyn_size else 4096
        for i in range(min(n, 8192)):
            off = dyn_off + i * ent
            if off + ent > len(blob):
                warnings.append("dynamic table truncated")
                break
            tag, val = struct.unpack_from(fmt, blob, off)
            if tag == _DT_NULL:
                break
            if tag == _DT_NEEDED:
                needed_offs.append(val)
            else:
                dyn[tag] = val

    strtab_off = v2o(dyn[_DT_STRTAB]) if _DT_STRTAB in dyn else None
    strtab_end = None
    if strtab_off is not None and _DT_STRSZ in dyn:
        strtab_end = min(len(blob), strtab_off + dyn[_DT_STRSZ])

    def dyn_str(off):
        if strtab_off is None:
            return None
        return _cstr(blob, strtab_off + off, strtab_end)

    needed = [s for s in (dyn_str(o) for o in needed_offs[:1000]) if s]
    soname = dyn_str(dyn[_DT_SONAME]) if _DT_SONAME in dyn else None
    runpath = None
    for tag in (_DT_RUNPATH, _DT_RPATH):
        if tag in dyn:
            runpath = dyn_str(dyn[tag])
            break

    # ---- how many dynamic symbols? hash tables know, sections know,
    # otherwise guess from whatever table sits after symtab.
    syment = dyn.get(_DT_SYMENT) or (24 if bits == 64 else 16)
    if syment < (24 if bits == 64 else 16):
        syment = 24 if bits == 64 else 16
    symtab_off = v2o(dyn[_DT_SYMTAB]) if _DT_SYMTAB in dyn else None
    counts = []

    if _DT_HASH in dyn:
        hoff = v2o(dyn[_DT_HASH])
        if hoff is not None and hoff + 8 <= len(blob):
            _nbucket, nchain = struct.unpack_from(pre + "II", blob, hoff)
            if 0 < nchain <= _MAX_SYMBOLS:
                counts.append(nchain)
    if _DT_GNU_HASH in dyn:
        goff = v2o(dyn[_DT_GNU_HASH])
        cnt = _gnu_hash_count(blob, goff, bits, pre)
        if cnt:
            counts.append(cnt)
    dynsym_sh = section_by_name(".dynsym")
    if dynsym_sh is not None and dynsym_sh["entsize"]:
        counts.append(dynsym_sh["size"] // dynsym_sh["entsize"])

    symbols = []
    if symtab_off is not None and symtab_off < len(blob):
        room = (len(blob) - symtab_off) // syment
        if counts:
            count = min(max(counts), room, _MAX_SYMBOLS)
        else:
            # no hash, no sections. next table after symtab bounds it.
            after = [o for o in (strtab_off,
                                 v2o(dyn[_DT_HASH]) if _DT_HASH in dyn else None,
                                 dyn_off) if o is not None and o > symtab_off]
            count = ((min(after) - symtab_off) // syment) if after else room
            count = min(count, _MAX_SYMBOLS)
            if count:
                warnings.append("symbol count guessed (no hash table)")
        symbols = _read_symbols(blob, symtab_off, count, syment, bits, pre,
                                lambda o: dyn_str(o))
    if not symbols:
        # fallback: .dynsym, then .symtab (unstripped / relocatable)
        for sec_name in (".dynsym", ".symtab"):
            sh = section_by_name(sec_name)
            if sh is None or not sh["size"]:
                continue
            entsize = sh["entsize"] or syment
            str_sh = sections[sh["link"]] if 0 <= sh["link"] < len(sections) else None
            if str_sh is None:
                continue
            s_off, s_end = str_sh["offset"], min(
                len(blob), str_sh["offset"] + str_sh["size"])
            count = min(sh["size"] // entsize, _MAX_SYMBOLS)
            symbols = _read_symbols(
                blob, sh["offset"], count, entsize, bits, pre,
                lambda o, a=s_off, b=s_end: _cstr(blob, a + o, b))
            if symbols:
                break

    exports, imports, jni = [], [], []
    for s in symbols:
        nm = s["name"]
        if s["defined"]:
            if s["bind"] != "local" and s["visibility"] in ("default", "protected"):
                if nm not in exports:
                    exports.append(nm)
        elif s["bind"] != "local":
            if nm not in imports:
                imports.append(nm)
        if nm.startswith("Java_") or nm in ("JNI_OnLoad", "JNI_OnUnload"):
            if nm not in jni:
                jni.append(nm)

    return {
        "name": name,
        "arch": arch,
        "machine": e_machine,
        "bits": bits,
        "endian": endian,
        "type": _ETYPE.get(e_type, f"type-{e_type}"),
        "entry": entry,
        "soname": soname,
        "needed": needed,
        "interpreter": interp,
        "runpath": runpath,
        "symbols": symbols,
        "symbol_count": len(symbols),
        "exports": exports,
        "imports": imports,
        "jni": jni,
        "strings_count": len(elf_strings(blob, limit=100_000)),
        "size": len(blob),
        "warnings": warnings,
        "error": None,
    }


def _gnu_hash_count(blob, off, bits, pre):
    # walk buckets -> highest chain, that's the symbol count.
    # fiddly format, every offset gets checked before trusting it.
    if off is None or off + 16 > len(blob):
        return None
    nbuckets, symoffset, bloom_size, _shift = struct.unpack_from(
        pre + "IIII", blob, off)
    if not (0 < nbuckets <= 1_000_000) or bloom_size > 1_000_000:
        return None
    word = 8 if bits == 64 else 4
    buckets_off = off + 16 + bloom_size * word
    if buckets_off + nbuckets * 4 > len(blob):
        return None
    buckets = struct.unpack_from(pre + f"{nbuckets}I", blob, buckets_off)
    top = max(buckets) if buckets else 0
    if top < symoffset:
        return symoffset or None
    chain_off = buckets_off + nbuckets * 4
    idx = top
    while idx <= _MAX_SYMBOLS:
        pos = chain_off + (idx - symoffset) * 4
        if pos + 4 > len(blob):
            return None
        val, = struct.unpack_from(pre + "I", blob, pos)
        idx += 1
        if val & 1:
            break
    return idx if idx <= _MAX_SYMBOLS else None


def _read_symbols(blob, off, count, entsize, bits, pre, name_of):
    out = []
    for i in range(count):
        pos = off + i * entsize
        if pos + (24 if bits == 64 else 16) > len(blob):
            break
        if bits == 64:
            name_off, info, other, shndx, value, size = \
                struct.unpack_from(pre + "IBBHQQ", blob, pos)
        else:
            name_off, value, size, info, other, shndx = \
                struct.unpack_from(pre + "IIIBBH", blob, pos)
        if not name_off:
            continue  # the null symbol, and section symbols w/o names
        nm = name_of(name_off)
        if not nm:
            continue
        out.append({
            "name": nm,
            "bind": _BIND.get(info >> 4, str(info >> 4)),
            "type": _STYPE.get(info & 0xF, str(info & 0xF)),
            "defined": shndx != 0,
            "size": size,
            "value": value,
            "visibility": _VIS.get(other & 3, str(other & 3)),
        })
    return out


# ------------------------------------------------------- android string pool
# shared shape between arsc and binary xml. wrote our own instead of
# importing analysis._string_pool, circular import waiting to happen.

def _pool_len8(blob, pos, end):
    if pos >= end:
        raise FormatsError("string pool truncated")
    b = blob[pos]
    if b & 0x80:
        if pos + 1 >= end:
            raise FormatsError("string pool truncated")
        return ((b & 0x7F) << 8) | blob[pos + 1], pos + 2
    return b, pos + 1


def _string_pool(blob, off, chunk_size=None):
    """ResStringPool at off -> list[str]. chunk_size bounds it if known."""
    if off + 28 > len(blob):
        raise FormatsError("string pool truncated")
    ctype, header_size, size = struct.unpack_from("<HHI", blob, off)
    if ctype != 0x0001:
        raise FormatsError(f"expected string pool chunk, got 0x{ctype:04x}")
    if chunk_size is not None:
        size = min(size, chunk_size)
    end = min(len(blob), off + size) if size >= 28 else len(blob)
    count, _styles, flags, strings_start, _styles_start = \
        struct.unpack_from("<IIIII", blob, off + 8)
    if count > _MAX_POOL_STRINGS:
        raise FormatsError(f"string pool count {count} is nonsense")
    utf8 = bool(flags & 0x100)
    offsets_at = off + header_size
    if offsets_at + count * 4 > end:
        raise FormatsError("string pool offsets truncated")
    offsets = struct.unpack_from(f"<{count}I", blob, offsets_at) if count else ()
    base = off + strings_start
    out = []
    for rel in offsets:
        pos = base + rel
        if pos >= end:
            out.append("")
            continue
        try:
            if utf8:
                _ulen, pos = _pool_len8(blob, pos, end)   # utf16 len, skip
                blen, pos = _pool_len8(blob, pos, end)
                raw = blob[pos:min(end, pos + blen)]
                out.append(raw.decode("utf-8", "replace"))
            else:
                if pos + 2 > end:
                    out.append("")
                    continue
                ln, = struct.unpack_from("<H", blob, pos)
                pos += 2
                if ln & 0x8000:
                    if pos + 2 > end:
                        out.append("")
                        continue
                    ln2, = struct.unpack_from("<H", blob, pos)
                    pos += 2
                    ln = ((ln & 0x7FFF) << 16) | ln2
                raw = blob[pos:min(end, pos + ln * 2)]
                out.append(raw.decode("utf-16-le", "replace"))
        except FormatsError:
            out.append("")
    return out


def _chunks(blob, start, end):
    """yield (type, header_size, size, offset) for sibling chunks"""
    pos = start
    seen = 0
    while pos + 8 <= end and seen < 100_000:
        ctype, header_size, size = struct.unpack_from("<HHI", blob, pos)
        if size < 8 or header_size < 8 or header_size > size:
            break
        if pos + size > end:
            # last chunk claims more than we have, hand it over clamped
            yield ctype, header_size, end - pos, pos
            break
        yield ctype, header_size, size, pos
        pos += size
        seen += 1


# ---------------------------------------------------------------- arsc

_VALUE_TYPES = {
    0x00: "null", 0x01: "reference", 0x02: "attribute", 0x03: "string",
    0x04: "float", 0x05: "dimension", 0x06: "fraction",
    0x10: "int", 0x11: "hex", 0x12: "bool",
    0x1C: "color", 0x1D: "color", 0x1E: "color", 0x1F: "color",
}


def _res_value(dtype, data, strings):
    if dtype == 0x00:
        return None
    if dtype == 0x01:
        return f"@0x{data:08x}"
    if dtype == 0x02:
        return f"?0x{data:08x}"
    if dtype == 0x03:
        return strings[data] if 0 <= data < len(strings) else None
    if dtype == 0x04:
        return struct.unpack("<f", struct.pack("<I", data))[0]
    if dtype == 0x10:
        return struct.unpack("<i", struct.pack("<I", data))[0]
    if dtype == 0x12:
        return bool(data)
    if 0x1C <= dtype <= 0x1F:
        return f"#{data:08x}"
    return data  # hex / dimension / fraction / whatever, raw is honest


def _config_locale(blob, off, size):
    # ResTable_config: size, mcc, mnc, language[2], country[2], ...
    if size < 12 or off + 12 > len(blob):
        return ""
    lang = blob[off + 8:off + 10]
    country = blob[off + 10:off + 12]

    def two(raw):
        # packed form has the high bit set, we don't decode that,
        # plain ascii covers basically every real locale
        if all(0x61 <= c <= 0x7A or 0x41 <= c <= 0x5A for c in raw):
            return raw.decode("ascii")
        return ""

    lang, country = two(lang), two(country)
    if lang and country:
        return f"{lang}-{country}"
    return lang


def parse_arsc(blob):
    blob = _check_blob(blob)
    if len(blob) < 12:
        raise FormatsError("resources.arsc too short")
    ctype, header_size, size = struct.unpack_from("<HHI", blob, 0)
    if ctype != 0x0002:
        raise FormatsError(f"not a resources.arsc (chunk type 0x{ctype:04x})")
    end = min(len(blob), size) if size >= 12 else len(blob)
    warnings = []
    if size > len(blob):
        warnings.append("arsc size field past end of file, clamped")

    global_strings = []
    packages = []
    types_by_key = {}     # (pkg_id, type_id) -> dict + _indices set
    entries = []
    entries_count = 0
    examined = 0
    configs_count = 0
    locales = set()
    libraries = []

    for ctype, hsize, csize, off in _chunks(blob, header_size, end):
        if ctype == 0x0001 and not global_strings:
            try:
                global_strings = _string_pool(blob, off, csize)
            except FormatsError as e:
                warnings.append(f"global string pool: {e}")
        elif ctype == 0x0200:  # package
            pkg, pkg_entries, n = _parse_package(
                blob, off, csize, hsize, global_strings,
                types_by_key, warnings)
            packages.append(pkg)
            entries_count += n
            # keep the first _MAX_ARSC_ENTRIES, count the rest
            room = _MAX_ARSC_ENTRIES - len(entries)
            if room > 0:
                entries.extend(pkg_entries[:room])
            configs_count += pkg.pop("_configs", 0)
            locales.update(pkg.pop("_locales", ()))
            libraries.extend(pkg.pop("_libraries", ()))
            examined += n
            if examined > _MAX_ARSC_EXAMINED:
                warnings.append("entry cap hit, stopped early")
                break
        # anything else at table level: skip, future chunk types exist

    types = []
    for (_pkg_id, _tid), t in sorted(types_by_key.items()):
        indices = t.pop("_indices")
        t["entry_count"] = max(t["entry_count"], len(indices))
        t["defined_count"] = len(indices)
        types.append(t)
    for p in packages:
        p["type_count"] = sum(1 for (pid, _t) in types_by_key
                               if pid == p["id"]) or p["type_count"]

    return {
        "kind": "arsc",
        "packages": packages,
        "types": types,
        "entries": entries,
        "entries_count": entries_count,
        "entries_truncated": entries_count > len(entries),
        "strings_count": len(global_strings),
        "strings": global_strings[:_MAX_LISTED],
        "locales": sorted(locales),
        "locales_count": len(locales),
        "configs_count": configs_count,
        "libraries": libraries,
        "warnings": warnings,
    }


def _parse_package(blob, off, size, hsize, global_strings, types_by_key,
                   warnings):
    end = min(len(blob), off + size)
    if off + 288 > end and off + 16 > end:
        raise FormatsError("package chunk truncated")
    pkg_id, = struct.unpack_from("<I", blob, off + 8)
    name_raw = blob[off + 12:off + 12 + 256]
    name = name_raw.decode("utf-16-le", "replace").split("\x00")[0]
    type_strings_off = key_strings_off = 0
    if off + 288 <= end:
        type_strings_off, _lpt, key_strings_off = struct.unpack_from(
            "<III", blob, off + 268)

    type_strings, key_strings = [], []
    # pools live at the offsets the header points at, grab them first
    # so type chunks below can resolve names regardless of order
    for rel, which in ((type_strings_off, "type"), (key_strings_off, "key")):
        if rel and off + rel + 8 <= end:
            try:
                pool = _string_pool(blob, off + rel, end - (off + rel))
            except FormatsError as e:
                warnings.append(f"{which} string pool: {e}")
                pool = []
            if which == "type":
                type_strings = pool
            else:
                key_strings = pool

    entries, defined = [], set()
    configs, locales, libraries = 0, set(), []
    spec_type_ids = set()

    for ctype, chsize, csize, coff in _chunks(blob, off + hsize, end):
        if ctype == 0x0202:  # type spec: id + how many entries exist
            if coff + 16 > end:
                continue
            tid = blob[coff + 8]
            entry_count, = struct.unpack_from("<I", blob, coff + 12)
            spec_type_ids.add(tid)
            t = _type_slot(types_by_key, pkg_id, tid, type_strings, name)
            t["entry_count"] = max(t["entry_count"],
                                   min(entry_count, _MAX_ARSC_EXAMINED))
        elif ctype == 0x0201:  # type: actual entries for one config
            if coff + 20 > end:
                continue
            tid, flags = blob[coff + 8], blob[coff + 9]
            entry_count, entries_start = struct.unpack_from(
                "<II", blob, coff + 12)
            configs += 1
            loc = ""
            # config sits right after the fixed 20 byte part
            cfg_size = chsize - 20
            if cfg_size >= 4 and coff + 24 <= end:
                real_cfg, = struct.unpack_from("<I", blob, coff + 20)
                loc = _config_locale(blob, coff + 20,
                                     min(cfg_size, real_cfg or cfg_size))
                if loc:
                    locales.add(loc)
            t = _type_slot(types_by_key, pkg_id, tid, type_strings, name)
            t["entry_count"] = max(t["entry_count"],
                                   min(entry_count, _MAX_ARSC_EXAMINED))
            tname = t["name"]
            got = _type_entries(
                blob, coff, csize, chsize, flags, entry_count,
                entries_start, key_strings, global_strings)
            for index, ename, value, vtype in got:
                defined.add((tid, index))
                t["_indices"].add(index)
                entries.append({
                    "package": name,
                    "package_id": pkg_id,
                    "type": tname,
                    "type_id": tid,
                    "name": ename,
                    "index": index,
                    "id": (pkg_id << 24) | (tid << 16) | index,
                    "value": value,
                    "value_type": vtype,
                    "locale": loc,
                })
        elif ctype == 0x0203:  # library: id -> package name mappings
            if coff + 12 > end:
                continue
            count, = struct.unpack_from("<I", blob, coff + 8)
            pos = coff + chsize
            for _ in range(min(count, 1000)):
                if pos + 260 > end:
                    break
                lib_id, = struct.unpack_from("<I", blob, pos)
                lib_name = blob[pos + 4:pos + 260].decode(
                    "utf-16-le", "replace").split("\x00")[0]
                libraries.append({"id": lib_id, "name": lib_name})
                pos += 260
        # string pools already handled, overlayable etc: ignore

    pkg = {
        "id": pkg_id,
        "name": name,
        "type_count": len(spec_type_ids) or len(
            {tid for tid, _i in defined}),
        "entry_count": len(defined),
        "_configs": configs,
        "_locales": locales,
        "_libraries": libraries,
    }
    return pkg, entries, len(defined)


def _type_slot(types_by_key, pkg_id, tid, type_strings, pkg_name):
    key = (pkg_id, tid)
    if key not in types_by_key:
        tname = (type_strings[tid - 1]
                 if 1 <= tid <= len(type_strings) else f"type{tid}")
        types_by_key[key] = {
            "id": tid, "name": tname, "package": pkg_name,
            "package_id": pkg_id, "entry_count": 0, "_indices": set(),
        }
    return types_by_key[key]


def _type_entries(blob, coff, csize, hsize, flags, entry_count,
                  entries_start, key_strings, global_strings):
    """one type chunk -> [(index, name, value, value_type)]"""
    end = min(len(blob), coff + csize)
    sparse = bool(flags & 0x01)
    offset16 = bool(flags & 0x02)
    entry_count = min(entry_count, _MAX_ARSC_EXAMINED)
    offsets_at = coff + hsize
    pairs = []  # (index, offset from entries_start)
    if sparse:
        for i in range(entry_count):
            pos = offsets_at + i * 4
            if pos + 4 > end:
                break
            idx, off16 = struct.unpack_from("<HH", blob, pos)
            pairs.append((idx, off16 * 4))
    elif offset16:
        for i in range(entry_count):
            pos = offsets_at + i * 2
            if pos + 2 > end:
                break
            off16, = struct.unpack_from("<H", blob, pos)
            if off16 != 0xFFFF:
                pairs.append((i, off16 * 4))
    else:
        for i in range(entry_count):
            pos = offsets_at + i * 4
            if pos + 4 > end:
                break
            off32, = struct.unpack_from("<I", blob, pos)
            if off32 != 0xFFFFFFFF:
                pairs.append((i, off32))

    out = []
    for index, rel in pairs:
        pos = coff + entries_start + rel
        if pos + 8 > end:
            continue
        esize, eflags, key = struct.unpack_from("<HHI", blob, pos)
        ename = (key_strings[key] if 0 <= key < len(key_strings)
                 else f"entry{index}")
        vpos = pos + max(esize, 8)
        if eflags & 0x0001:  # complex: bag/style, just summarize it
            parent = count = 0
            if pos + 16 <= end:
                parent, count = struct.unpack_from("<II", blob, pos + 8)
            out.append((index, ename,
                        {"parent": parent, "count": count}, "complex"))
            continue
        if vpos + 8 > end:
            continue
        _vsize, _res0, dtype, data = struct.unpack_from("<HBBI", blob, vpos)
        out.append((index, ename, _res_value(dtype, data, global_strings),
                    _VALUE_TYPES.get(dtype, f"type-0x{dtype:02x}")))
    return out


# ------------------------------------------------------------- manifest bits

_PKG_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")


def _guess_package(strings):
    for s in strings:
        if _PKG_RE.match(s) and not s.startswith(("android.", "java.",
                                                  "kotlin.", "androidx.")):
            return s
    return None


def _axml_manifest(blob):
    """binary xml: string pool + <manifest package=...> attributes"""
    if len(blob) < 8:
        raise FormatsError("manifest too short")
    ctype, hsize, size = struct.unpack_from("<HHI", blob, 0)
    if ctype != 0x0003:
        raise FormatsError("not binary xml")
    end = min(len(blob), size) if size >= 8 else len(blob)
    strings, attrs = [], {}
    for ctype, chsize, csize, off in _chunks(blob, hsize, end):
        if ctype == 0x0001 and not strings:
            strings = _string_pool(blob, off, csize)
        elif ctype == 0x0102 and strings:  # start element
            if off + 36 > end:
                continue
            _ns, name_idx = struct.unpack_from("<II", blob, off + 16)
            el = strings[name_idx] if name_idx < len(strings) else ""
            if el != "manifest":
                continue
            attr_start, attr_size, attr_count = struct.unpack_from(
                "<HHH", blob, off + 24)
            base = off + 16 + attr_start
            for i in range(min(attr_count, 256)):
                pos = base + i * (attr_size or 20)
                if pos + 20 > end:
                    break
                _ans, aname, raw = struct.unpack_from("<III", blob, pos)
                _vs, _r, dtype, data = struct.unpack_from(
                    "<HBBI", blob, pos + 12)
                key = strings[aname] if aname < len(strings) else ""
                if not key:
                    continue
                if raw != 0xFFFFFFFF and raw < len(strings):
                    attrs[key] = strings[raw]
                else:
                    attrs[key] = _res_value(dtype, data, strings)
            break
    return {
        "format": "axml",
        "package": attrs.get("package") or _guess_package(strings),
        "version_code": attrs.get("versionCode"),
        "version_name": attrs.get("versionName"),
        "attributes": attrs,
        "strings_count": len(strings),
    }


def _proto_manifest(blob):
    # aab manifests are protobuf (aapt2 proto xml). no schema here,
    # just pull the printable strings, package is one of them.
    strings = elf_strings(blob, min_len=3, limit=2000)
    return {
        "format": "protobuf",
        "package": _guess_package(strings),
        "strings": strings,
        "strings_count": len(strings),
    }


def _manifest_info(blob):
    if len(blob) >= 2 and struct.unpack_from("<H", blob, 0)[0] == 0x0003:
        return _axml_manifest(blob)
    if blob.lstrip()[:1] == b"<":  # plain text xml, happens in dirs
        text = blob.decode("utf-8", "replace")
        m = re.search(r'package\s*=\s*"([^"]+)"', text)
        return {"format": "xml", "package": m.group(1) if m else None,
                "strings_count": 0}
    return _proto_manifest(blob)


# --------------------------------------------------------------- containers

_ABI_ARCH = {
    "arm64-v8a": "arm64", "armeabi-v7a": "arm", "armeabi": "arm",
    "x86_64": "x86_64", "x86": "x86", "mips64": "mips64",
    "mips": "mips", "riscv64": "riscv64",
}


def _arch_from_path(path):
    for part in Path(path).parts:
        if part in _ABI_ARCH:
            return _ABI_ARCH[part]
    return "unknown"


def _native_entry(path, size, head):
    arch = _arch_from_path(path)
    bits = None
    if head:
        try:
            bits, _e, _p, _t, _m, arch = _elf_head(head)
        except FormatsError:
            pass
    entry = {"path": path, "arch": arch, "size": size}
    if bits:
        entry["bits"] = bits
    return entry


def _read_capped(read_fn, cap, what):
    data = read_fn(cap + 1)
    if len(data) > cap:
        raise FormatsError(f"{what} bigger than {cap} bytes, refusing")
    return data


def _zip_read(zf, info, cap):
    if info.file_size > cap:
        raise FormatsError(
            f"{info.filename} is {info.file_size} bytes, over cap {cap}")
    with zf.open(info) as fh:
        return _read_capped(fh.read, cap, info.filename)


def _zip_head(zf, info, n=64):
    try:
        with zf.open(info) as fh:
            return fh.read(n)
    except Exception:
        return b""


def _arsc_summary(blob, path):
    parsed = parse_arsc(blob)
    return {
        "path": path,
        "packages": parsed["packages"],
        "package_count": len(parsed["packages"]),
        "types_count": len(parsed["types"]),
        "entries_count": parsed["entries_count"],
        "strings_count": parsed["strings_count"],
        "locales": parsed["locales"],
        "configs_count": parsed["configs_count"],
    }


def _empty_info(kind, path):
    return {
        "kind": kind,
        "path": str(path),
        "name": Path(path).name,
        "dex": [],
        "native": [],
        "resources": False,
        "resources_path": None,
        "manifest": None,
        "modules": [],
        "assets": [],
        "assets_count": 0,
        "entries_count": 0,
        "total_size": 0,
        "warnings": [],
    }


def bundle_info(path):
    p = Path(path)
    if not p.exists():
        raise FormatsError(f"no such file: {path}")
    if p.is_dir():
        return _dir_info(p)
    if zipfile.is_zipfile(p):
        with zipfile.ZipFile(p) as zf:
            return _zip_info(zf, p)
    suffix = p.suffix.lower()
    if suffix in (".apk", ".aab", ".xapk", ".apks", ".zip", ".ipa"):
        raise FormatsError(f"{p.name} claims to be {suffix} but isn't a zip")
    return _file_info(p)


inspect_target = bundle_info


def _file_info(p):
    size = p.stat().st_size
    with open(p, "rb") as fh:
        head = fh.read(64)
    info = _empty_info("file", p)
    info["entries_count"] = 1
    info["total_size"] = size
    suffix = p.suffix.lower()
    if head[:4] in _MACHO_MAGICS or head[:4] in _FAT_MAGICS \
            or suffix in (".dylib", ".macho"):
        info["kind"] = "macho"
        try:
            with open(p, "rb") as fh:
                parsed = parse_macho(
                    _read_capped(fh.read, _MAX_SO_BYTES, p.name),
                    name=p.name)
            parsed.pop("symbols", None)
            parsed.pop("slices", None)
            info["macho"] = parsed
            info["native"] = [_native_entry(p.name, size, b"")]
            info["native"][0]["arch"] = parsed["arch"]
        except Exception as e:
            info["warnings"].append(str(e))
    elif head[:2] == b"MZ" or suffix in (".exe", ".dll", ".sys"):
        info["kind"] = "pe"
        try:
            with open(p, "rb") as fh:
                parsed = parse_pe(
                    _read_capped(fh.read, _MAX_SO_BYTES, p.name),
                    name=p.name)
            info["pe"] = parsed
            info["native"] = [{"path": p.name, "arch": parsed["arch"],
                               "size": size}]
        except Exception as e:
            info["warnings"].append(str(e))
    elif head[:4] in _PCAP_MAGICS or head[:4] == b"\x0a\x0d\x0d\x0a" \
            or suffix in (".pcap", ".pcapng", ".cap"):
        info["kind"] = "pcap"
        try:
            info["pcap"] = parse_pcap(p)
            info["kind"] = info["pcap"]["kind"]
        except Exception as e:
            info["warnings"].append(str(e))
    elif suffix == ".asar":
        info["kind"] = "asar"
        try:
            from .asar import analyze_asar
            parsed = analyze_asar(p)
            # the file list can be thousands of rows; info is
            # the summary, `matryoshka asar` has the rest
            parsed.pop("files", None)
            info["asar"] = parsed
            info["entries_count"] = \
                (parsed.get("counts") or {}).get("files", 0)
            if parsed.get("error"):
                info["warnings"].append(parsed["error"])
        except Exception as e:
            info["warnings"].append(str(e))
    elif suffix in (".js", ".mjs", ".cjs"):
        info["kind"] = "js"
        try:
            info["js"] = analyze_js(p)
        except Exception as e:
            info["warnings"].append(str(e))
    elif head[:4] == b"\x7fELF" or suffix == ".so":
        info["kind"] = "so"
        info["native"] = [_native_entry(p.name, size, head)]
    elif head[:4] == b"\xca\xfe\xba\xbe" or suffix == ".class":
        info["kind"] = "class"
    elif head[:4] == b"dex\n" or p.suffix.lower() == ".dex":
        info["kind"] = "dex"
        info["dex"] = [p.name]
    elif (len(head) >= 2 and struct.unpack_from("<H", head, 0)[0] == 0x0002) \
            or p.name == "resources.arsc":
        info["kind"] = "arsc"
        info["resources_path"] = p.name
        try:
            with open(p, "rb") as fh:
                blob = _read_capped(fh.read, _MAX_ARSC_BYTES, p.name)
            info["resources"] = _arsc_summary(blob, p.name)
        except (FormatsError, OSError) as e:
            info["resources"] = True
            info["warnings"].append(str(e))
    elif p.name == "AndroidManifest.xml":
        info["kind"] = "manifest"
        try:
            with open(p, "rb") as fh:
                info["manifest"] = _manifest_info(
                    _read_capped(fh.read, _MAX_MANIFEST_BYTES, p.name))
        except (FormatsError, OSError) as e:
            info["warnings"].append(str(e))
    return info


def _zip_info(zf, p, prefix=""):
    infos = zf.infolist()
    info = _empty_info("zip", p)
    info["entries_count"] = len(infos)
    info["total_size"] = sum(i.file_size for i in infos)
    if len(infos) > _MAX_ZIP_ENTRIES:
        info["warnings"].append(
            f"{len(infos)} entries, only scanning first {_MAX_ZIP_ENTRIES}")
        infos = infos[:_MAX_ZIP_ENTRIES]
    if info["total_size"] > _MAX_ZIP_TOTAL:
        info["warnings"].append("declared uncompressed size is huge "
                                 "(zip bomb?), reading stays capped")
    files = [i for i in infos if not i.is_dir()]
    names = [i.filename for i in files]
    name_set = set(names)
    by_name = {i.filename: i for i in files}
    suffix = p.suffix.lower() if isinstance(p, Path) else ""

    if suffix == ".ipa" or any(
            re.match(r"Payload/[^/]+\.app/Info\.plist$", n) for n in names):
        return _ipa_info(zf, p)

    inner_apks = [n for n in names if n.lower().endswith(".apk")]
    has_base_manifest = any(
        re.match(r"[^/]+/manifest/AndroidManifest\.xml$", n) for n in names)
    has_root_manifest = "AndroidManifest.xml" in name_set

    if suffix == ".aab" or "BundleConfig.pb" in name_set or \
            (has_base_manifest and any(n.endswith("resources.pb")
                                       for n in names)):
        kind = "aab"
    elif suffix == ".apks" or "toc.pb" in name_set:
        kind = "apks"
    elif suffix == ".xapk" or ("manifest.json" in name_set and inner_apks):
        kind = "xapk"
    elif suffix == ".apk" or has_root_manifest:
        kind = "apk"
    elif suffix in (".jar", ".war", ".ear") or (
            "META-INF/MANIFEST.MF" in name_set
            and any(n.endswith(".class") for n in names)):
        kind = suffix[1:] if suffix in (".jar", ".war", ".ear") \
            else "jar"
    else:
        kind = "zip"
    info["kind"] = kind

    def show(n):
        return f"{prefix}{n}" if prefix else n

    info["dex"] = [show(n) for n in names
                   if n.lower().endswith(".dex")][:_MAX_LISTED]
    natives = [i for i in files if i.filename.lower().endswith(".so")]
    if len(natives) > _MAX_NATIVE:
        info["warnings"].append(f"{len(natives)} native libs, listing "
                                 f"first {_MAX_NATIVE}")
    info["native"] = [_native_entry(show(i.filename), i.file_size,
                                    _zip_head(zf, i))
                      for i in natives[:_MAX_NATIVE]]
    assets = [n for n in names if "/assets/" in n or n.startswith("assets/")]
    info["assets"] = [show(n) for n in assets[:_MAX_LISTED]]
    info["assets_count"] = len(assets)

    # modules
    if kind == "aab":
        mods = []
        for n in names:
            m = re.match(r"([^/]+)/(manifest/AndroidManifest\.xml|"
                         r"resources\.pb|dex/)", n)
            if m and m.group(1) not in mods and m.group(1) != "META-INF":
                mods.append(m.group(1))
        mods.sort(key=lambda m: (m != "base", m))
        info["modules"] = mods
    elif kind in ("xapk", "apks"):
        info["modules"] = [show(n) for n in inner_apks]
        info["inner_apks"] = info["modules"]

    # manifest: root for apk, base/manifest for aab, whatever exists else
    manifest_name = None
    if has_root_manifest:
        manifest_name = "AndroidManifest.xml"
    elif "base/manifest/AndroidManifest.xml" in name_set:
        manifest_name = "base/manifest/AndroidManifest.xml"
    else:
        for n in names:
            if n.endswith("/manifest/AndroidManifest.xml"):
                manifest_name = n
                break
    if manifest_name:
        try:
            blob = _zip_read(zf, by_name[manifest_name], _MAX_MANIFEST_BYTES)
            man = _manifest_info(blob)
            man["path"] = show(manifest_name)
            info["manifest"] = man
        except Exception as e:  # bad manifest shouldn't sink the listing
            info["warnings"].append(f"manifest: {e}")

    # resources: arsc we can summarize, resources.pb just note it
    arsc_name = next((n for n in names
                      if n == "resources.arsc"
                      or n.endswith("/resources.arsc")), None)
    pb_name = next((n for n in names if n.endswith("resources.pb")), None)
    if arsc_name:
        info["resources_path"] = show(arsc_name)
        try:
            blob = _zip_read(zf, by_name[arsc_name], _MAX_ARSC_BYTES)
            info["resources"] = _arsc_summary(blob, show(arsc_name))
        except Exception as e:
            info["resources"] = True
            info["warnings"].append(f"resources.arsc: {e}")
    elif pb_name:
        info["resources"] = True
        info["resources_path"] = show(pb_name)
        info["resources_kind"] = "protobuf"

    # xapk/apks: peek inside the apks, aggregate dex/native/manifest
    if kind in ("xapk", "apks") and inner_apks:
        # base apk first, it's the one with the real manifest
        inner_apks.sort(key=lambda n: ("base" not in n.lower(), n))
        total_inner = 0
        for n in inner_apks[:64]:
            try:
                blob = _zip_read(zf, by_name[n], _MAX_INNER_APK)
            except Exception as e:
                info["warnings"].append(f"{n}: {e}")
                continue
            total_inner += len(blob)
            if total_inner > _MAX_ZIP_TOTAL:
                info["warnings"].append("inner apks too big, stopped")
                break
            try:
                with zipfile.ZipFile(BytesIO(blob)) as inner:
                    sub = _zip_info(inner, Path(n), prefix=f"{n}!/")
            except Exception as e:
                info["warnings"].append(f"{n}: {e}")
                continue
            info["dex"].extend(sub["dex"])
            info["native"].extend(sub["native"])
            info["assets"].extend(sub["assets"])
            info["assets_count"] += sub["assets_count"]
            info["warnings"].extend(sub["warnings"])
            if info["manifest"] is None and sub["manifest"]:
                info["manifest"] = sub["manifest"]
            if not info["resources"] and sub["resources"]:
                info["resources"] = sub["resources"]
                info["resources_path"] = sub["resources_path"]
        info["dex"] = info["dex"][:_MAX_LISTED]
        info["native"] = info["native"][:_MAX_NATIVE]

    # who signed it. summary only here, `matryoshka signing`
    # has the full report. zf.fp is the apk itself (a BytesIO
    # for an inner apk out of an xapk), and the signing parser
    # seeks around in it; zipfile seeks per entry anyway.
    if kind in ("apk", "aab") and getattr(zf, "fp", None):
        try:
            from .apksig import (analyze_signing_stream,
                                 signing_summary)
            fh = zf.fp
            fh.seek(0, 2)
            report = analyze_signing_stream(
                fh, fh.tell(), Path(p).name if p else "app.apk")
            info["signing"] = signing_summary(report)
        except Exception as e:
            info["warnings"].append(f"signing: {e}")
    return info


def _dir_info(p):
    info = _empty_info("dir", p)
    rel_files = []  # (rel posix path, full path, size)
    for root, dirs, files in os.walk(p, followlinks=False):
        dirs[:] = [d for d in dirs
                   if not os.path.islink(os.path.join(root, d))]
        for fn in files:
            full = Path(root) / fn
            if full.is_symlink():
                continue
            try:
                size = full.stat().st_size
            except OSError:
                continue
            rel_files.append((full.relative_to(p).as_posix(), full, size))
            if len(rel_files) >= _MAX_ZIP_ENTRIES:
                info["warnings"].append("too many files, listing capped")
                break
    rel_files.sort(key=lambda t: t[0])
    info["entries_count"] = len(rel_files)
    info["total_size"] = sum(s for _r, _f, s in rel_files)
    names = [r for r, _f, _s in rel_files]
    by_rel = {r: (f, s) for r, f, s in rel_files}

    info["dex"] = [n for n in names
                   if n.lower().endswith(".dex")][:_MAX_LISTED]
    natives = [(r, f, s) for r, f, s in rel_files
               if r.lower().endswith(".so")]
    for rel, full, size in natives[:_MAX_NATIVE]:
        try:
            with open(full, "rb") as fh:
                head = fh.read(64)
        except OSError:
            head = b""
        info["native"].append(_native_entry(rel, size, head))
    assets = [n for n in names if "/assets/" in n or n.startswith("assets/")]
    info["assets"], info["assets_count"] = assets[:_MAX_LISTED], len(assets)

    mods = []
    for n in names:
        m = re.match(r"([^/]+)/(manifest/AndroidManifest\.xml|"
                     r"resources\.pb|dex/)", n)
        if m and m.group(1) not in mods:
            mods.append(m.group(1))
    info["modules"] = sorted(mods, key=lambda m: (m != "base", m))

    manifest_rel = next(
        (n for n in ("AndroidManifest.xml",
                     "base/manifest/AndroidManifest.xml") if n in by_rel),
        next((n for n in names
              if n.endswith("/manifest/AndroidManifest.xml")), None))
    if manifest_rel:
        try:
            with open(by_rel[manifest_rel][0], "rb") as fh:
                man = _manifest_info(
                    _read_capped(fh.read, _MAX_MANIFEST_BYTES, manifest_rel))
            man["path"] = manifest_rel
            info["manifest"] = man
        except Exception as e:
            info["warnings"].append(f"manifest: {e}")

    arsc_rel = next((n for n in names if n == "resources.arsc"
                     or n.endswith("/resources.arsc")), None)
    pb_rel = next((n for n in names if n.endswith("resources.pb")), None)
    if arsc_rel:
        info["resources_path"] = arsc_rel
        try:
            with open(by_rel[arsc_rel][0], "rb") as fh:
                blob = _read_capped(fh.read, _MAX_ARSC_BYTES, arsc_rel)
            info["resources"] = _arsc_summary(blob, arsc_rel)
        except Exception as e:
            info["resources"] = True
            info["warnings"].append(f"resources.arsc: {e}")
    elif pb_rel:
        info["resources"] = True
        info["resources_path"] = pb_rel
        info["resources_kind"] = "protobuf"
    return info


# ------------------------------------------------------------ native listing

def list_native(path):
    """parse_elf summary (+path, +size) for every .so we can find.

    one bad lib inside an apk gives an {path, error} entry instead
    of killing the whole list. a single bad .so raises, same as
    parse_elf would.
    """
    p = Path(path)
    if not p.exists():
        raise FormatsError(f"no such file: {path}")
    if p.is_dir():
        out = []
        for root, dirs, files in os.walk(p, followlinks=False):
            dirs[:] = [d for d in dirs
                       if not os.path.islink(os.path.join(root, d))]
            for fn in sorted(files):
                if not fn.lower().endswith(".so"):
                    continue
                full = Path(root) / fn
                if full.is_symlink():
                    continue
                out.append(_native_from_file(
                    full, full.relative_to(p).as_posix()))
                if len(out) >= _MAX_NATIVE:
                    return out
        return out
    if zipfile.is_zipfile(p):
        with zipfile.ZipFile(p) as zf:
            return _native_from_zip(zf, "")
    # single file, presumably a .so
    with open(p, "rb") as fh:
        blob = _read_capped(fh.read, _MAX_SO_BYTES, p.name)
    result = parse_elf(blob, name=p.name)
    result["path"] = str(p)
    return [result]


def _native_from_file(full, rel):
    try:
        with open(full, "rb") as fh:
            blob = _read_capped(fh.read, _MAX_SO_BYTES, rel)
        result = parse_elf(blob, name=Path(rel).name)
    except Exception as e:
        return {"path": rel, "name": Path(rel).name,
                "size": full.stat().st_size if full.exists() else 0,
                "error": str(e)}
    result["path"] = rel
    return result


def _native_from_zip(zf, prefix):
    out = []
    for info in zf.infolist()[:_MAX_ZIP_ENTRIES]:
        if len(out) >= _MAX_NATIVE:
            break
        name = info.filename
        if info.is_dir():
            continue
        if name.lower().endswith(".apk") and not prefix:
            # xapk/apks: one level of nesting, no deeper
            try:
                blob = _zip_read(zf, info, _MAX_INNER_APK)
                with zipfile.ZipFile(BytesIO(blob)) as inner:
                    out.extend(_native_from_zip(inner, f"{name}!/"))
            except Exception as e:
                out.append({"path": name, "error": str(e)})
            continue
        if not name.lower().endswith(".so"):
            continue
        shown = f"{prefix}{name}"
        try:
            blob = _zip_read(zf, info, _MAX_SO_BYTES)
            result = parse_elf(blob, name=Path(name).name)
            result["path"] = shown
            out.append(result)
        except Exception as e:
            out.append({"path": shown, "name": Path(name).name,
                        "size": info.file_size, "error": str(e)})
    return out[:_MAX_NATIVE]


# ---------------------------------------------------------------- resources

def read_resources(path):
    """arsc -> parse_arsc dict. aab resources.pb -> protobuf strings."""
    p = Path(path)
    if not p.exists():
        raise FormatsError(f"no such file: {path}")

    if p.is_file() and not zipfile.is_zipfile(p):
        with open(p, "rb") as fh:
            head = fh.read(2)
        if head == b"\x02\x00" or p.name == "resources.arsc" \
                or p.suffix.lower() == ".arsc":
            with open(p, "rb") as fh:
                blob = _read_capped(fh.read, _MAX_ARSC_BYTES, p.name)
            result = parse_arsc(blob)
            result["path"] = str(p)
            return result
        if p.name == "resources.pb" or p.suffix.lower() == ".pb":
            with open(p, "rb") as fh:
                blob = _read_capped(fh.read, _MAX_ARSC_BYTES, p.name)
            return _proto_resources(blob, str(p))
        raise FormatsError(f"{p.name} doesn't look like arsc/resources.pb")

    if p.is_dir():
        found = {}
        for root, dirs, files in os.walk(p, followlinks=False):
            dirs[:] = [d for d in dirs
                       if not os.path.islink(os.path.join(root, d))]
            for fn in files:
                if fn in ("resources.arsc", "resources.pb"):
                    full = Path(root) / fn
                    rel = full.relative_to(p).as_posix()
                    # root / base first, they win over feature modules
                    rank = (0 if rel == fn else
                            1 if rel.startswith("base/") else 2, rel)
                    if fn not in found or rank < found[fn][0]:
                        found[fn] = (rank, full, rel)
        if "resources.arsc" in found:
            _rank, full, rel = found["resources.arsc"]
            with open(full, "rb") as fh:
                blob = _read_capped(fh.read, _MAX_ARSC_BYTES, rel)
            result = parse_arsc(blob)
            result["path"] = rel
            return result
        if "resources.pb" in found:
            _rank, full, rel = found["resources.pb"]
            with open(full, "rb") as fh:
                blob = _read_capped(fh.read, _MAX_ARSC_BYTES, rel)
            return _proto_resources(blob, rel)
        raise FormatsError(f"no resources.arsc/resources.pb under {path}")

    with zipfile.ZipFile(p) as zf:
        return _resources_from_zip(zf, "")


def _proto_resources(blob, path):
    strings = elf_strings(blob, min_len=3, limit=5000)
    return {"kind": "protobuf", "path": path, "strings": strings,
            "strings_count": len(strings)}


def _resources_from_zip(zf, prefix):
    files = [i for i in zf.infolist()[:_MAX_ZIP_ENTRIES] if not i.is_dir()]
    arsc = [i for i in files if i.filename == "resources.arsc"
            or i.filename.endswith("/resources.arsc")]
    if arsc:
        arsc.sort(key=lambda i: (i.filename != "resources.arsc",
                                 not i.filename.startswith("base/"),
                                 i.filename))
        blob = _zip_read(zf, arsc[0], _MAX_ARSC_BYTES)
        result = parse_arsc(blob)
        result["path"] = f"{prefix}{arsc[0].filename}"
        return result
    pb = [i for i in files if i.filename.endswith("resources.pb")]
    if pb:
        pb.sort(key=lambda i: (not i.filename.startswith("base/"),
                               i.filename))
        blob = _zip_read(zf, pb[0], _MAX_ARSC_BYTES)
        return _proto_resources(blob, f"{prefix}{pb[0].filename}")
    # xapk/apks, look in the inner apks (base first)
    inners = [i for i in files if i.filename.lower().endswith(".apk")]
    inners.sort(key=lambda i: ("base" not in i.filename.lower(),
                               i.filename))
    for info in inners[:64]:
        try:
            blob = _zip_read(zf, info, _MAX_INNER_APK)
            with zipfile.ZipFile(BytesIO(blob)) as inner:
                return _resources_from_zip(inner, f"{info.filename}!/")
        except FormatsError:
            continue
    raise FormatsError("no resources.arsc/resources.pb in this bundle")


# ---------------------------------------------------------------- mach-o
# ios/mac side. same deal as elf: header, load commands, symtab,
# don't trust any offset until it's been bounds checked.

_MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce": (32, "big"), b"\xce\xfa\xed\xfe": (32, "little"),
    b"\xfe\xed\xfa\xcf": (64, "big"), b"\xcf\xfa\xed\xfe": (64, "little"),
}
_FAT_MAGICS = {b"\xca\xfe\xba\xbe": (False, "big"),
               b"\xbe\xba\xfe\xca": (False, "little"),
               b"\xca\xfe\xba\xbf": (True, "big"),
               b"\xbf\xba\xfe\xca": (True, "little")}
_CPU = {
    7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64",
    0x0200000C: "arm64_32", 18: "ppc", 0x01000012: "ppc64",
    14: "sparc", 15: "mips", 0x0100000F: "mips64",
}
_MACHO_TYPE = {
    1: "object", 2: "exec", 3: "fvmlib", 4: "core", 5: "preload",
    6: "dylib", 7: "dylinker", 8: "bundle", 9: "dylib_stub",
    10: "dsym", 11: "kext",
}
_LC_NAMES = {
    0x1: "LC_SEGMENT", 0x2: "LC_SYMTAB", 0x3: "LC_SYMSEG",
    0x4: "LC_THREAD", 0x5: "LC_UNIXTHREAD", 0x6: "LC_LOADFVMLIB",
    0x7: "LC_IDFVMLIB", 0x8: "LC_IDENT", 0x9: "LC_FVMFILE",
    0xA: "LC_PREPAGE", 0xB: "LC_DYSYMTAB", 0xC: "LC_LOAD_DYLIB",
    0xD: "LC_ID_DYLIB", 0xE: "LC_LOAD_DYLINKER", 0xF: "LC_ID_DYLINKER",
    0x10: "LC_PREBOUND_DYLIB", 0x11: "LC_ROUTINES", 0x12: "LC_SUB_FRAMEWORK",
    0x13: "LC_SUB_UMBRELLA", 0x14: "LC_SUB_CLIENT", 0x15: "LC_SUB_LIBRARY",
    0x16: "LC_TWOLEVEL_HINTS", 0x17: "LC_PREBIND_CKSUM",
    0x18: "LC_LOAD_WEAK_DYLIB", 0x19: "LC_SEGMENT_64",
    0x1A: "LC_ROUTINES_64", 0x1B: "LC_UUID", 0x1C: "LC_RPATH",
    0x1D: "LC_CODE_SIGNATURE", 0x1E: "LC_SEGMENT_SPLIT_INFO",
    0x1F: "LC_REEXPORT_DYLIB", 0x20: "LC_LAZY_LOAD_DYLIB",
    0x21: "LC_ENCRYPTION_INFO", 0x22: "LC_DYLD_INFO", 0x24: "LC_VERSION_MIN_MACOSX",
    0x25: "LC_VERSION_MIN_IPHONEOS", 0x26: "LC_FUNCTION_STARTS",
    0x27: "LC_DYLD_ENVIRONMENT", 0x28: "LC_MAIN", 0x29: "LC_DATA_IN_CODE",
    0x2A: "LC_SOURCE_VERSION", 0x2B: "LC_DYLIB_CODE_SIGN_DRS",
    0x2C: "LC_ENCRYPTION_INFO_64", 0x2D: "LC_LINKER_OPTION",
    0x2E: "LC_LINKER_OPTIMIZATION_HINT", 0x2F: "LC_VERSION_MIN_TVOS",
    0x30: "LC_VERSION_MIN_WATCHOS", 0x32: "LC_BUILD_VERSION",
    0x33: "LC_DYLD_EXPORTS_TRIE", 0x34: "LC_DYLD_CHAINED_FIXUPS",
    0x35: "LC_FILESET_ENTRY",
}
_DYLIB_CMDS = {0xC, 0xD, 0x18, 0x1F, 0x20, 0x23}  # load/id/weak/reexport...

# code signature superblob. all big-endian, whatever the mach-o
# itself is. parsed, never verified: no hash recomputation, no
# cert chain, no cms signature check. a present signature here
# means "these bytes are in the file", not "apple trusts this".
_CS_SUPERBLOB = 0xFADE0CC0
_CS_BLOB_NAMES = {
    0xFADE0C00: "requirement", 0xFADE0C01: "requirements",
    0xFADE0C02: "code_directory", 0xFADE0CC0: "superblob",
    0xFADE0CC1: "detached_signature", 0xFADE0B01: "cms_signature",
    0xFADE7171: "entitlements", 0xFADE7172: "der_entitlements",
    0xFADE8181: "launch_constraint", 0xFADE8182: "launch_constraint",
    0xFADE8183: "launch_constraint", 0xFADE8184: "library_constraint",
}
_CS_SLOT_NAMES = {
    0: "code_directory", 1: "info", 2: "requirements",
    3: "resource_dir", 4: "application_specific",
    5: "entitlements", 7: "der_entitlements",
    8: "launch_constraint_self", 9: "launch_constraint_parent",
    10: "launch_constraint_responsible", 11: "library_constraint",
    0x10000: "cms_signature", 0x10001: "identification",
    0x10002: "ticket",
}
_CS_HASH_TYPES = {1: "sha1", 2: "sha256", 3: "sha256_truncated",
                  4: "sha384", 5: "sha512"}
_CS_FLAGS = {
    0x1: "valid", 0x2: "adhoc", 0x4: "get_task_allow",
    0x8: "installer", 0x10: "forced_lv", 0x20: "invalid_allowed",
    0x100: "hard", 0x200: "kill", 0x400: "check_expiration",
    0x800: "restrict", 0x1000: "enforcement", 0x2000: "require_lv",
    0x4000: "entitlements_validated", 0x8000: "nvram_unrestricted",
    0x10000: "runtime", 0x20000: "linker_signed",
    0x10000000: "exec_set_hard", 0x20000000: "exec_set_kill",
    0x40000000: "exec_set_enforcement",
    0x80000000: "exec_inherit_sip",
}
# pkcs7 signedData oid, der encoded, as it sits in a cms blob
_PKCS7_SIGNED_DATA_OID = bytes.fromhex("06092a864886f70d010702")


def _plist_jsonable(value, depth=0):
    """entitlement values as plain json shapes, capped"""
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if depth > 6:
        return "..."
    if isinstance(value, (list, tuple)):
        return [_plist_jsonable(v, depth + 1) for v in value[:100]]
    if isinstance(value, dict):
        return {str(k): _plist_jsonable(v, depth + 1)
                for k, v in list(value.items())[:200]}
    if isinstance(value, (bytes, bytearray)):
        return {"data_bytes": len(value)}
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def _parse_code_directory(blob, off, size, warnings):
    """one code directory blob -> summary dict or None.
    header fields are version-gated, read only what the
    version says is there and what fits in the blob."""
    if size < 44 or off + 44 > len(blob):
        warnings.append("code directory truncated")
        return None
    (magic, length, version, flags, hash_off, ident_off,
     n_special, n_code, code_limit) = struct.unpack_from(
        ">IIIIIIIII", blob, off)
    hash_size, hash_type, platform, page_log2 = struct.unpack_from(
        ">BBBB", blob, off + 36)
    end = min(len(blob), off + max(length, 44), off + size)
    out = {
        "version": f"{version:#x}" if version else version,
        "version_raw": version,
        "flags": flags,
        "flag_names": [name for bit, name in sorted(_CS_FLAGS.items())
                       if flags & bit],
        "adhoc": bool(flags & 0x2),
        "runtime": bool(flags & 0x10000),
        "hash_type": hash_type,
        "hash_type_name": _CS_HASH_TYPES.get(
            hash_type, f"hash-type-{hash_type}"),
        "hash_size": hash_size,
        "page_size": (1 << page_log2) if page_log2 < 31 else None,
        "n_code_slots": n_code,
        "n_special_slots": n_special,
        "code_limit": code_limit,
        "platform": platform,
        "ident": None,
        "team_id": None,
    }
    if ident_off and off + ident_off < end:
        out["ident"] = _cstr(blob, off + ident_off, end)
    # team id offset only exists from version 0x20200, and sits
    # after the scatter offset word from 0x20100
    if version >= 0x20200 and off + 52 <= end:
        team_off, = struct.unpack_from(">I", blob, off + 48)
        if team_off and off + team_off < end:
            out["team_id"] = _cstr(blob, off + team_off, end)
    if version >= 0x20400 and off + 88 <= end:
        exec_flags, = struct.unpack_from(">Q", blob, off + 80)
        out["exec_seg_flags"] = exec_flags
    # hash slots: special slots sit before hash_off, code slots
    # after it. count what actually fits, a lying n_code_slots
    # is worth saying out loud.
    if hash_size and hash_off:
        fits = max(0, (end - (off + hash_off)) // hash_size)
        if fits < n_code:
            warnings.append(
                f"code directory claims {n_code} code slots, "
                f"only {fits} hashes fit in the blob")
    return out


def _parse_code_signature(blob, dataoff, datasize):
    """LC_CODE_SIGNATURE payload -> summary. present=False when
    there is no load command at all (caller passes None)."""
    out = {
        "present": True,
        "verified": False,
        "note": "parsed only, signature not verified",
        "offset": dataoff,
        "size": datasize,
        "adhoc": None,
        "blob_count": 0,
        "blobs": [],
        "code_directory": None,
        "alternate_code_directories": [],
        "entitlements": None,
        "entitlements_format": None,
        "entitlements_keys": [],
        "der_entitlements": {"present": False, "size": 0,
                             "parsed": False},
        "requirements": {"present": False, "size": 0, "strings": []},
        "cms_signature": {"present": False, "size": 0,
                          "looks_like_pkcs7": False},
        "warnings": [],
    }
    warnings = out["warnings"]
    if dataoff is None or datasize is None or datasize < 12 \
            or dataoff < 0 or dataoff + 12 > len(blob):
        warnings.append("LC_CODE_SIGNATURE points outside the file")
        return out
    end = min(len(blob), dataoff + datasize)
    magic, length, count = struct.unpack_from(">III", blob, dataoff)
    if magic != _CS_SUPERBLOB:
        warnings.append(
            f"code signature magic {magic:#x} is not a superblob")
        return out
    if length > datasize:
        warnings.append("superblob length exceeds LC_CODE_SIGNATURE "
                        "size, reading what fits")
    if count > 256:
        warnings.append(f"superblob blob count {count} capped")
        count = 256
    out["blob_count"] = count
    ent_formats = []
    for i in range(count):
        pos = dataoff + 12 + i * 8
        if pos + 8 > end:
            warnings.append("superblob index truncated")
            break
        slot, rel = struct.unpack_from(">II", blob, pos)
        slot_name = _CS_SLOT_NAMES.get(slot)
        if slot_name is None and 0x1000 <= slot < 0x10000:
            slot_name = "alternate_code_directory"
        entry = {"slot": slot, "slot_name": slot_name or f"slot-{slot}",
                 "offset": dataoff + rel, "size": None,
                 "magic": None, "magic_name": None}
        out["blobs"].append(entry)
        at = dataoff + rel
        if rel < 12 or at + 8 > end:
            warnings.append(f"blob slot {slot} points outside "
                            "the superblob")
            continue
        bmagic, blen = struct.unpack_from(">II", blob, at)
        entry["magic"] = bmagic
        entry["magic_name"] = _CS_BLOB_NAMES.get(
            bmagic, f"magic-{bmagic:#x}")
        if blen < 8 or at + blen > end:
            warnings.append(f"blob slot {slot} length {blen} "
                            "does not fit, clamped")
            blen = max(8, end - at)
        entry["size"] = blen
        body = blob[at + 8:at + blen]
        if bmagic == 0xFADE0C02 or slot == 0 or \
                entry["slot_name"] == "alternate_code_directory":
            cd = _parse_code_directory(blob, at, blen, warnings)
            if cd is not None:
                if slot == 0 and out["code_directory"] is None:
                    out["code_directory"] = cd
                else:
                    out["alternate_code_directories"].append(cd)
        elif bmagic == 0xFADE7171 or slot == 5:
            ent_formats.append("xml")
            data = _plist_info(body)
            if data is None:
                # some signers pad the xml, find the plist inside
                start = body.find(b"<?xml")
                stop = body.rfind(b"</plist>")
                if start >= 0 and stop > start:
                    data = _plist_info(body[start:stop + 8])
            if data is None:
                warnings.append("entitlements blob is not a "
                                "readable xml plist")
            else:
                out["entitlements"] = _plist_jsonable(data)
                out["entitlements_keys"] = sorted(data.keys())
        elif bmagic == 0xFADE7172 or slot == 7:
            ent_formats.append("der")
            out["der_entitlements"] = {
                "present": True, "size": blen, "parsed": False,
                "note": "der entitlements recognised, not decoded",
            }
        elif bmagic in (0xFADE0C00, 0xFADE0C01) or slot == 2:
            out["requirements"] = {
                "present": True, "size": blen,
                "strings": elf_strings(body, min_len=4, limit=20),
            }
        elif bmagic == 0xFADE0B01 or slot == 0x10000:
            out["cms_signature"] = {
                "present": True, "size": blen,
                "looks_like_pkcs7": bool(
                    body[:1] == b"\x30"
                    and _PKCS7_SIGNED_DATA_OID in body),
            }
    if ent_formats:
        out["entitlements_format"] = "+".join(
            dict.fromkeys(ent_formats))
    cd = out["code_directory"]
    if cd is not None:
        out["adhoc"] = cd["adhoc"]
    return out


def parse_macho(blob, name="binary"):
    blob = _check_blob(blob)
    if len(blob) < 4:
        raise FormatsError("mach-o too short")
    magic = blob[:4]
    if magic in _FAT_MAGICS:
        return _parse_fat(blob, name)
    if magic not in _MACHO_MAGICS:
        raise FormatsError("not a mach-o file (bad magic)")
    bits, endian = _MACHO_MAGICS[magic]
    pre = "<" if endian == "little" else ">"
    hdr = 32 if bits == 64 else 28
    if len(blob) < hdr:
        raise FormatsError("truncated mach-o header")
    (_magic, cpu, subtype, filetype, ncmds, sizeofcmds, flags) = \
        struct.unpack_from(pre + "IIIIIII", blob, 0)
    arch = _CPU.get(cpu, f"cpu-{cpu:#x}")
    warnings = []
    if ncmds > 4096:
        warnings.append(f"ncmds {ncmds} capped")
        ncmds = 4096

    segments, sections, dylibs, rpaths, commands = [], [], [], [], []
    install_name = uuid = entry = None
    encrypted = None
    code_sig_cmd = None  # (dataoff, datasize) from LC_CODE_SIGNATURE
    symbols = []
    pos = hdr
    cmds_end = min(len(blob), hdr + sizeofcmds) if sizeofcmds else len(blob)
    for _ in range(ncmds):
        if pos + 8 > cmds_end:
            warnings.append("load commands truncated")
            break
        cmd, cmdsize = struct.unpack_from(pre + "II", blob, pos)
        if cmdsize < 8 or pos + cmdsize > len(blob) + 8:
            warnings.append(f"bad cmdsize {cmdsize} at {pos:#x}, stopping")
            break
        base_cmd = cmd & ~0x80000000  # strip LC_REQ_DYLD
        commands.append(_LC_NAMES.get(base_cmd, f"LC_0x{base_cmd:x}"))
        end = min(len(blob), pos + cmdsize)

        def cmd_str(off_field_pos):
            # dylib/rpath style: u32 offset from command start, then cstr
            if off_field_pos + 4 > end:
                return None
            rel, = struct.unpack_from(pre + "I", blob, off_field_pos)
            if rel >= cmdsize:
                return None
            return _cstr(blob, pos + rel, end)

        if base_cmd in (0x1, 0x19):  # segment / segment_64
            seg = _macho_segment(blob, pos, cmdsize, bits, pre, base_cmd)
            if seg:
                segments.append(seg)
                sections.extend(seg["sections"])
        elif base_cmd in _DYLIB_CMDS:
            lib = cmd_str(pos + 8)
            if lib:
                if base_cmd == 0xD:
                    install_name = lib
                else:
                    dylibs.append(lib)
        elif base_cmd == 0x1C:  # rpath
            rp = cmd_str(pos + 8)
            if rp:
                rpaths.append(rp)
        elif base_cmd == 0x1B and pos + 24 <= end:  # uuid
            raw = blob[pos + 8:pos + 24].hex()
            uuid = (f"{raw[:8]}-{raw[8:12]}-{raw[12:16]}-"
                    f"{raw[16:20]}-{raw[20:]}")
        elif base_cmd == 0x28 and pos + 16 <= end:  # main
            entry, = struct.unpack_from(pre + "Q", blob, pos + 8)
        elif base_cmd in (0x21, 0x2C) and pos + 20 <= end:
            cryptid, = struct.unpack_from(pre + "I", blob, pos + 16)
            encrypted = bool(cryptid)
        elif base_cmd == 0x1D and pos + 16 <= end:  # code signature
            code_sig_cmd = struct.unpack_from(pre + "II", blob, pos + 8)
        elif base_cmd == 0x2 and pos + 24 <= end:  # symtab
            symoff, nsyms, stroff, strsize = struct.unpack_from(
                pre + "IIII", blob, pos + 8)
            symbols = _macho_symbols(blob, symoff, nsyms, stroff,
                                     strsize, bits, pre, warnings)
        pos += cmdsize

    exports, imports = [], []
    for s in symbols:
        target = exports if s["defined"] else imports
        if s["bind"] == "global" and s["name"] not in target:
            target.append(s["name"])

    return {
        "name": name,
        "kind": "macho",
        "fat": False,
        "arch": arch,
        "cpu_type": cpu,
        "cpu_subtype": subtype,
        "bits": bits,
        "endian": endian,
        "type": _MACHO_TYPE.get(filetype, f"type-{filetype}"),
        "flags": flags,
        "load_commands": commands,
        "segments": segments,
        "sections": sections,
        "dylibs": dylibs,
        "install_name": install_name,
        "rpaths": rpaths,
        "uuid": uuid,
        "entry": entry,
        "encrypted": encrypted,
        "code_signature": _parse_code_signature(blob, *code_sig_cmd)
        if code_sig_cmd else {
            "present": False, "verified": False,
            "note": "no LC_CODE_SIGNATURE, unsigned or stripped",
            "adhoc": None, "entitlements": None,
            "entitlements_keys": [], "code_directory": None,
            "cms_signature": {"present": False, "size": 0,
                              "looks_like_pkcs7": False},
            "warnings": [],
        },
        "symbols": symbols,
        "symbol_count": len(symbols),
        "exports": exports,
        "imports": imports,
        "strings_count": len(elf_strings(blob, limit=100_000)),
        "size": len(blob),
        "warnings": warnings,
        "error": None,
    }


def _macho_segment(blob, pos, cmdsize, bits, pre, base_cmd):
    end = min(len(blob), pos + cmdsize)
    if base_cmd == 0x19:  # 64
        if pos + 72 > end:
            return None
        (_c, _s, segname, vmaddr, vmsize, fileoff, filesize,
         _maxp, _initp, nsects, _flags) = struct.unpack_from(
            pre + "II16sQQQQIIII", blob, pos)
        sect_at, sect_size = pos + 72, 80
    else:
        if pos + 56 > end:
            return None
        (_c, _s, segname, vmaddr, vmsize, fileoff, filesize,
         _maxp, _initp, nsects, _flags) = struct.unpack_from(
            pre + "II16sIIIIIIII", blob, pos)
        sect_at, sect_size = pos + 56, 68
    segname = segname.split(b"\x00")[0].decode("utf-8", "replace")
    sects = []
    for i in range(min(nsects, 1024)):
        sp = sect_at + i * sect_size
        if sp + sect_size > end:
            break
        if bits == 64:
            sname, _sg, addr, size, offset = struct.unpack_from(
                pre + "16s16sQQI", blob, sp)
        else:
            sname, _sg, addr, size, offset = struct.unpack_from(
                pre + "16s16sIII", blob, sp)
        sects.append({
            "name": sname.split(b"\x00")[0].decode("utf-8", "replace"),
            "segment": segname, "addr": addr, "size": size,
            "offset": offset,
        })
    return {"name": segname, "vmaddr": vmaddr, "vmsize": vmsize,
            "fileoff": fileoff, "filesize": filesize,
            "nsects": nsects, "sections": sects}


def _macho_symbols(blob, symoff, nsyms, stroff, strsize, bits, pre,
                   warnings):
    if nsyms > _MAX_SYMBOLS:
        warnings.append(f"symbol count {nsyms} capped")
        nsyms = _MAX_SYMBOLS
    ent = 16 if bits == 64 else 12
    str_end = min(len(blob), stroff + strsize)
    out = []
    for i in range(nsyms):
        pos = symoff + i * ent
        if pos + ent > len(blob):
            warnings.append("symtab truncated")
            break
        if bits == 64:
            strx, n_type, n_sect, _desc, value = struct.unpack_from(
                pre + "IBBHQ", blob, pos)
        else:
            strx, n_type, n_sect, _desc, value = struct.unpack_from(
                pre + "IBBHI", blob, pos)
        if not strx:
            continue
        nm = _cstr(blob, stroff + strx, str_end)
        if not nm:
            continue
        if n_type & 0xE0:
            continue  # stab debug entries, noise for our purposes
        ntype = n_type & 0x0E
        defined = ntype != 0x00  # N_UNDF is the import case
        out.append({
            "name": nm,
            "bind": "global" if n_type & 0x01 else "local",
            "type": {0: "undf", 2: "abs", 0xA: "indr", 0xC: "pbud",
                     0xE: "sect"}.get(ntype, str(ntype)),
            "defined": defined,
            "value": value,
            "section": n_sect,
        })
    return out


def _parse_fat(blob, name):
    fat64, endian = _FAT_MAGICS[blob[:4]]
    pre = "<" if endian == "little" else ">"
    if len(blob) < 8:
        raise FormatsError("truncated fat mach-o header")
    narch, = struct.unpack_from(pre + "I", blob, 4)
    if narch > 64:
        raise FormatsError(f"fat arch count {narch} is nonsense")
    ent = 32 if fat64 else 20
    slices, warnings = [], []
    for i in range(narch):
        pos = 8 + i * ent
        if pos + ent > len(blob):
            warnings.append("fat arch table truncated")
            break
        if fat64:
            cpu, subtype, offset, size, _align = struct.unpack_from(
                pre + "IIQQI", blob, pos)
        else:
            cpu, subtype, offset, size, _align = struct.unpack_from(
                pre + "IIIII", blob, pos)
        if offset + size > len(blob) or size == 0:
            warnings.append(f"slice {i} ({_CPU.get(cpu, cpu)}) "
                            "points outside the file")
            continue
        try:
            sl = parse_macho(blob[offset:offset + size], name=name)
        except FormatsError as e:
            warnings.append(f"slice {i}: {e}")
            continue
        sl["offset"] = offset
        slices.append(sl)
    if not slices:
        raise FormatsError("fat mach-o with no readable slices")
    first = slices[0]
    dylibs, exports = [], []
    for sl in slices:
        for d in sl["dylibs"]:
            if d not in dylibs:
                dylibs.append(d)
        for e in sl["exports"]:
            if e not in exports:
                exports.append(e)
    return {
        "name": name,
        "kind": "macho",
        "fat": True,
        "arch": first["arch"],
        "arches": [s["arch"] for s in slices],
        "bits": first["bits"],
        "endian": first["endian"],
        "type": first["type"],
        "slices": slices,
        "load_commands": first["load_commands"],
        "segments": first["segments"],
        "sections": first["sections"],
        "dylibs": dylibs,
        "install_name": first["install_name"],
        "rpaths": first["rpaths"],
        "uuid": first["uuid"],
        "entry": first["entry"],
        "encrypted": first["encrypted"],
        "code_signature": first.get("code_signature"),
        "symbols": first["symbols"],
        "symbol_count": sum(s["symbol_count"] for s in slices),
        "exports": exports,
        "imports": first["imports"],
        "strings_count": len(elf_strings(blob, limit=100_000)),
        "size": len(blob),
        "warnings": warnings,
        "error": None,
    }


# ---------------------------------------------------------------- pe
# windows side, for the dll/exe that shows up in some bundle.

_PE_MACHINES = {
    0x14C: "x86", 0x8664: "x86_64", 0x1C0: "arm", 0x1C4: "armv7",
    0xAA64: "arm64", 0x200: "ia64", 0x5032: "riscv32",
    0x5064: "riscv64", 0x6232: "loongarch32", 0x6264: "loongarch64",
    0x1F0: "ppc", 0x166: "mips",
}
_PE_SUBSYSTEM = {1: "native", 2: "windows_gui", 3: "windows_console",
                 5: "os2_console", 7: "posix_console", 9: "windows_ce_gui",
                 10: "efi_application", 16: "windows_boot_application"}


def parse_pe(blob, name="file.exe"):
    blob = _check_blob(blob)
    if len(blob) < 64 or blob[:2] != b"MZ":
        raise FormatsError("not a pe file (no MZ header)")
    e_lfanew, = struct.unpack_from("<I", blob, 0x3C)
    if e_lfanew + 24 > len(blob) or blob[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise FormatsError("not a pe file (no PE signature)")
    coff = e_lfanew + 4
    (machine, nsections, timestamp, _symtab, _nsyms, opt_size,
     characteristics) = struct.unpack_from("<HHIIIHH", blob, coff)
    opt = coff + 20
    if opt + 2 > len(blob):
        raise FormatsError("truncated pe optional header")
    opt_magic, = struct.unpack_from("<H", blob, opt)
    if opt_magic == 0x20B:
        bits = 64
    elif opt_magic == 0x10B:
        bits = 32
    else:
        raise FormatsError(f"bad pe optional header magic {opt_magic:#x}")
    warnings = []
    if nsections > 96:
        warnings.append(f"section count {nsections} capped")
        nsections = 96

    def opt_u32(off):
        return struct.unpack_from("<I", blob, opt + off)[0] \
            if opt + off + 4 <= len(blob) else 0

    entry_rva = opt_u32(16)
    image_base = (struct.unpack_from("<Q", blob, opt + 24)[0]
                  if bits == 64 and opt + 32 <= len(blob) else opt_u32(28))
    subsystem = (struct.unpack_from("<H", blob, opt + 68)[0]
                 if opt + 70 <= len(blob) else 0)
    dll_chars = (struct.unpack_from("<H", blob, opt + 70)[0]
                 if opt + 72 <= len(blob) else 0)
    dirs_at = opt + (112 if bits == 64 else 96)
    dirs = []
    for i in range(16):
        pos = dirs_at + i * 8
        if pos + 8 <= len(blob) and pos + 8 <= opt + opt_size:
            dirs.append(struct.unpack_from("<II", blob, pos))
        else:
            dirs.append((0, 0))

    sections = []
    sect_at = opt + opt_size
    for i in range(nsections):
        pos = sect_at + i * 40
        if pos + 40 > len(blob):
            warnings.append("section table truncated")
            break
        raw_name = blob[pos:pos + 8]
        vsize, vaddr, raw_size, raw_off = struct.unpack_from(
            "<IIII", blob, pos + 8)
        chars, = struct.unpack_from("<I", blob, pos + 36)
        sections.append({
            "name": raw_name.split(b"\x00")[0].decode("utf-8", "replace"),
            "virtual_size": vsize, "virtual_address": vaddr,
            "raw_size": raw_size, "raw_offset": raw_off,
            "characteristics": chars,
        })

    def rva2off(rva):
        for s in sections:
            span = max(s["virtual_size"], s["raw_size"])
            if s["virtual_address"] <= rva < s["virtual_address"] + span:
                return s["raw_offset"] + (rva - s["virtual_address"])
        return rva if 0 <= rva < len(blob) else None

    imports, import_dlls = _pe_imports(blob, dirs[1][0], rva2off, bits,
                                        warnings)
    exports, export_name = _pe_exports(blob, dirs[0][0], rva2off, warnings)
    resources = _pe_resources(blob, dirs[2][0], dirs[2][1], rva2off,
                              warnings)
    # certificate directory value is a file offset, not an rva
    certificate = _pe_certificate(blob, dirs[4][0], dirs[4][1])
    warnings.extend(certificate["warnings"])
    is_dll = bool(characteristics & 0x2000)

    return {
        "name": name,
        "kind": "pe",
        "arch": _PE_MACHINES.get(machine, f"machine-{machine:#x}"),
        "machine": machine,
        "bits": bits,
        "endian": "little",
        "type": "dll" if is_dll else "exec",
        "is_dll": is_dll,
        "timestamp": timestamp,
        "entry": entry_rva,
        "entry_va": image_base + entry_rva if entry_rva else None,
        "image_base": image_base,
        "subsystem": _PE_SUBSYSTEM.get(subsystem, str(subsystem)),
        "characteristics": characteristics,
        "dll_characteristics": dll_chars,
        "sections": sections,
        "imports": imports,
        "import_dlls": import_dlls,
        "exports": exports,
        "export_name": export_name,
        "resources": resources,
        "certificate": certificate,
        "strings_count": len(elf_strings(blob, limit=100_000)),
        "size": len(blob),
        "warnings": warnings,
        "error": None,
    }


def _pe_imports(blob, dir_rva, rva2off, bits, warnings):
    imports, dlls = [], []
    if not dir_rva:
        return imports, dlls
    pos = rva2off(dir_rva)
    if pos is None:
        warnings.append("import directory points outside the file")
        return imports, dlls
    thunk_size = 8 if bits == 64 else 4
    ordinal_flag = 1 << (63 if bits == 64 else 31)
    total_funcs = 0
    for _ in range(512):
        if pos + 20 > len(blob):
            warnings.append("import descriptors truncated")
            break
        oft, _ts, _fwd, name_rva, ft = struct.unpack_from(
            "<IIIII", blob, pos)
        pos += 20
        if oft == 0 and name_rva == 0 and ft == 0:
            break
        name_off = rva2off(name_rva)
        dll = _cstr(blob, name_off) if name_off is not None else None
        dll = dll or f"dll@{name_rva:#x}"
        dlls.append(dll)
        funcs = []
        thunk_rva = oft or ft
        tpos = rva2off(thunk_rva) if thunk_rva else None
        if tpos is not None:
            for _ in range(10_000):
                if tpos + thunk_size > len(blob) or total_funcs > 50_000:
                    break
                val = int.from_bytes(blob[tpos:tpos + thunk_size], "little")
                tpos += thunk_size
                if val == 0:
                    break
                total_funcs += 1
                if val & ordinal_flag:
                    funcs.append(f"#{val & 0xFFFF}")
                else:
                    hn = rva2off(val & 0x7FFFFFFF)
                    fn = _cstr(blob, hn + 2) if hn is not None else None
                    funcs.append(fn or f"func@{val:#x}")
        imports.append({"dll": dll, "functions": funcs})
    return imports, dlls


def _pe_exports(blob, dir_rva, rva2off, warnings):
    if not dir_rva:
        return [], None
    pos = rva2off(dir_rva)
    if pos is None or pos + 40 > len(blob):
        warnings.append("export directory points outside the file")
        return [], None
    (_chars, _ts, _maj, _min, name_rva, _base, _nfuncs, nnames,
     _addr_funcs, addr_names, _addr_ords) = struct.unpack_from(
        "<IIHHIIIIIII", blob, pos)
    name_off = rva2off(name_rva)
    export_name = _cstr(blob, name_off) if name_off is not None else None
    exports = []
    names_pos = rva2off(addr_names)
    if names_pos is not None:
        for i in range(min(nnames, 50_000)):
            p = names_pos + i * 4
            if p + 4 > len(blob):
                break
            str_rva, = struct.unpack_from("<I", blob, p)
            soff = rva2off(str_rva)
            nm = _cstr(blob, soff) if soff is not None else None
            if nm:
                exports.append(nm)
    return exports, export_name


# pe resources + certificate table. the manifest in .rsrc is
# where requestedExecutionLevel hides, version info is where
# the real product name hides, and the certificate directory is
# a file offset, not an rva, which everyone gets wrong once.
# authenticode is reported, never verified, same as mach-o.
_PE_RESOURCE_TYPES = {
    1: "cursor", 2: "bitmap", 3: "icon", 4: "menu", 5: "dialog",
    6: "string_table", 7: "font_dir", 8: "font", 9: "accelerator",
    10: "rcdata", 11: "message_table", 12: "group_cursor",
    14: "group_icon", 16: "version", 17: "dlg_include",
    19: "plug_and_play", 20: "vxd", 21: "ani_cursor",
    22: "ani_icon", 23: "html", 24: "manifest",
}
_PE_LANGUAGES = {
    0: "neutral", 0x409: "en-US", 0x804: "zh-CN", 0x404: "zh-TW",
    0x411: "ja-JP", 0x412: "ko-KR", 0x407: "de-DE", 0x40C: "fr-FR",
    0x410: "it-IT", 0x40A: "es-ES", 0x416: "pt-BR", 0x419: "ru-RU",
}
_WIN_CERT_TYPES = {
    1: "x509", 2: "pkcs_signed_data", 3: "reserved",
    4: "ts_stack_signed", 0xEF0: "efi_pkcs7", 0xEF1: "efi_guid",
    0xEF2: "efi_pkcs115",
}


def _pe_resource_name(blob, base, rel):
    """utf16 name string at base+rel: u16 length, then chars"""
    pos = base + rel
    if pos + 2 > len(blob):
        return None
    n, = struct.unpack_from("<H", blob, pos)
    raw = blob[pos + 2:pos + 2 + min(n, 512) * 2]
    return raw.decode("utf-16-le", "replace")


def _pe_manifest_info(data):
    text = None
    for enc in ("utf-8-sig", "utf-16"):
        try:
            text = data.decode(enc)
            break
        except (UnicodeDecodeError, ValueError):
            continue
    if text is None:
        text = data.decode("utf-8", "replace")
    out = {"present": True, "size": len(data),
           "requested_execution_level": None, "ui_access": None,
           "assembly_name": None, "assembly_version": None,
           "supported_os": [], "dpi_aware": None,
           "xml": text[:4096], "xml_truncated": len(text) > 4096}
    m = re.search(r"requestedExecutionLevel[^>]*"
                  r"level\s*=\s*[\"']([^\"']+)[\"']", text)
    if m:
        out["requested_execution_level"] = m.group(1)
    m = re.search(r"requestedExecutionLevel[^>]*"
                  r"uiAccess\s*=\s*[\"']([^\"']+)[\"']", text)
    if m:
        out["ui_access"] = m.group(1).lower() == "true"
    m = re.search(r"assemblyIdentity[^>]*"
                  r"name\s*=\s*[\"']([^\"']+)[\"']", text)
    if m:
        out["assembly_name"] = m.group(1)
    m = re.search(r"assemblyIdentity[^>]*"
                  r"version\s*=\s*[\"']([^\"']+)[\"']", text)
    if m:
        out["assembly_version"] = m.group(1)
    out["supported_os"] = re.findall(
        r"supportedOS[^>]*Id\s*=\s*[\"'](\{[^\"']+\})[\"']",
        text)[:16]
    m = re.search(r"<dpiAware[^>]*>([^<]+)</dpiAware>", text)
    if m:
        out["dpi_aware"] = m.group(1).strip()
    return out


def _version_node(data, pos, end, depth, strings, fixed):
    """one VS_VERSIONINFO node, children walked recursively.
    lengths come from the file, so every step is bounds-checked
    and a bad node just stops that branch."""
    if depth > 8 or pos + 6 > end:
        return
    length, value_len, vtype = struct.unpack_from("<HHH", data, pos)
    if length < 6 or pos + length > end + 3:
        return
    node_end = min(end, pos + length)
    key_at = pos + 6
    stop = key_at
    while stop + 2 <= node_end and data[stop:stop + 2] != b"\x00\x00":
        stop += 2
    key = data[key_at:stop].decode("utf-16-le", "replace")
    value_at = (stop + 2 + 3) & ~3
    if vtype == 1:  # text value, value_len counts utf16 chars
        value_bytes = value_len * 2
    else:
        value_bytes = value_len
    value = data[value_at:value_at + value_bytes]
    if key == "VS_VERSION_INFO" and len(value) >= 52:
        sig, _sv, fv_ms, fv_ls, pv_ms, pv_ls = struct.unpack_from(
            "<IIIIII", value, 0)
        if sig == 0xFEEF04BD:
            fixed["file_version"] = (
                f"{fv_ms >> 16}.{fv_ms & 0xFFFF}."
                f"{fv_ls >> 16}.{fv_ls & 0xFFFF}")
            fixed["product_version"] = (
                f"{pv_ms >> 16}.{pv_ms & 0xFFFF}."
                f"{pv_ls >> 16}.{pv_ls & 0xFFFF}")
    elif vtype == 1 and key and key not in (
            "StringFileInfo", "VarFileInfo") \
            and not re.fullmatch(r"[0-9a-fA-F]{8}", key):
        text = value.decode("utf-16-le", "replace").rstrip("\x00")
        if text and len(strings) < 128:
            strings.setdefault(key, text)
    child = (value_at + value_bytes + 3) & ~3
    while child + 6 <= node_end:
        clen, = struct.unpack_from("<H", data, child)
        if clen < 6:
            break
        _version_node(data, child, node_end, depth + 1,
                      strings, fixed)
        child += (clen + 3) & ~3


def _pe_version_info(data):
    strings, fixed = {}, {}
    _version_node(data, 0, len(data), 0, strings, fixed)
    if not strings and not fixed:
        return None
    out = {"strings": strings}
    out.update(fixed)
    return out


def _pe_resources(blob, dir_rva, dir_size, rva2off, warnings):
    out = {"present": bool(dir_rva), "entry_count": 0,
           "types": {}, "entries": [], "truncated": False,
           "manifest": None, "version_info": None,
           "warnings": []}
    if not dir_rva:
        return out
    base = rva2off(dir_rva)
    if base is None or base + 16 > len(blob):
        out["warnings"].append(
            "resource directory points outside the file")
        return out
    seen_dirs = set()
    data_entries = []  # (type_id/type_name, name, lang_id, entry)

    def walk(rel, path, depth):
        if depth > 8 or len(data_entries) >= 10_000:
            out["truncated"] = True
            return
        pos = base + rel
        if rel in seen_dirs or pos + 16 > len(blob):
            out["warnings"].append("resource directory loop or "
                                   "truncated directory")
            return
        seen_dirs.add(rel)
        named, ids = struct.unpack_from("<HH", blob, pos + 12)
        total = named + ids
        if total > 4096:
            out["warnings"].append(
                f"resource entry count {total} capped")
            total = 4096
            out["truncated"] = True
        for i in range(total):
            epos = pos + 16 + i * 8
            if epos + 8 > len(blob):
                out["warnings"].append("resource entries truncated")
                return
            name_field, target = struct.unpack_from("<II", blob, epos)
            if name_field & 0x80000000:
                label = _pe_resource_name(
                    blob, base, name_field & 0x7FFFFFFF)
            else:
                label = name_field & 0xFFFF
            if target & 0x80000000:
                walk(target & 0x7FFFFFFF, path + [label], depth + 1)
            else:
                dpos = base + target
                if dpos + 16 > len(blob):
                    out["warnings"].append(
                        "resource data entry truncated")
                    continue
                data_entries.append((path + [label], dpos))

    walk(0, [], 0)
    for path, dpos in data_entries:
        data_rva, size, codepage, _res = struct.unpack_from(
            "<IIII", blob, dpos)
        type_id = path[0] if path else None
        type_name = _PE_RESOURCE_TYPES.get(type_id) \
            if isinstance(type_id, int) else type_id
        lang_id = path[2] if len(path) > 2 and \
            isinstance(path[2], int) else None
        entry = {
            "type": type_name or f"type-{type_id}",
            "type_id": type_id if isinstance(type_id, int) else None,
            "name": path[1] if len(path) > 1 else None,
            "language": _PE_LANGUAGES.get(lang_id,
                                          f"lang-{lang_id:#x}"
                                          if lang_id is not None
                                          else None),
            "lang_id": lang_id,
            "size": size,
            "rva": data_rva,
            "codepage": codepage,
        }
        out["entries"].append(entry)
        out["types"][entry["type"]] = \
            out["types"].get(entry["type"], 0) + 1
        # manifest + version info get read, the rest is listed.
        # size is file-claimed, cap the read.
        if entry["type"] in ("manifest", "version") and \
                size <= (1 << 20):
            doff = rva2off(data_rva)
            if doff is not None and doff < len(blob):
                data = blob[doff:doff + size]
                if entry["type"] == "manifest" and \
                        out["manifest"] is None:
                    out["manifest"] = _pe_manifest_info(data)
                elif entry["type"] == "version" and \
                        out["version_info"] is None:
                    out["version_info"] = _pe_version_info(data)
    out["entry_count"] = len(out["entries"])
    if out["warnings"]:
        warnings.extend(out["warnings"])
    return out


def _pe_certificate(blob, offset, size):
    """certificate directory: offset is a file offset, not an
    rva. entries are 8-byte aligned WIN_CERTIFICATE records."""
    out = {"present": bool(offset and size), "verified": False,
           "note": "parsed only, authenticode not verified",
           "offset": offset or None, "size": size or 0,
           "authenticode_present": False, "entries": [],
           "warnings": []}
    if not offset or not size:
        return out
    if offset < 0 or offset + 8 > len(blob):
        out["warnings"].append(
            "certificate table points outside the file")
        return out
    end = min(len(blob), offset + size)
    pos = offset
    while pos + 8 <= end and len(out["entries"]) < 64:
        length, revision, cert_type = struct.unpack_from(
            "<IHH", blob, pos)
        if length < 8 or pos + length > end + 7:
            out["warnings"].append(
                f"certificate entry length {length} does not fit")
            break
        body = blob[pos + 8:pos + length]
        entry = {
            "length": length,
            "revision": revision,
            "revision_name": {0x100: "1.0", 0x200: "2.0"}.get(
                revision, f"rev-{revision:#x}"),
            "type": cert_type,
            "type_name": _WIN_CERT_TYPES.get(
                cert_type, f"type-{cert_type:#x}"),
            "looks_like_pkcs7": bool(
                body[:1] == b"\x30"
                and _PKCS7_SIGNED_DATA_OID in body),
        }
        out["entries"].append(entry)
        if cert_type == 2:
            out["authenticode_present"] = True
        pos += (length + 7) & ~7
    return out


# ---------------------------------------------------------------- ipa

def _plist_info(blob):
    try:
        data = plistlib.loads(blob)
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def _code_signature_summary(sig):
    """compact code signature for ipa/framework listings, the
    full entitlements stay in parse_macho / analyze_binary"""
    if not sig:
        return {"present": False, "verified": False}
    cd = sig.get("code_directory") or {}
    return {
        "present": sig.get("present", False),
        "verified": False,
        "adhoc": sig.get("adhoc"),
        "ident": cd.get("ident"),
        "team_id": cd.get("team_id"),
        "hash_type_name": cd.get("hash_type_name"),
        "entitlements_format": sig.get("entitlements_format"),
        "entitlements_keys": sig.get("entitlements_keys", []),
        "cms_present": (sig.get("cms_signature") or {}).get(
            "present", False),
        "warnings": sig.get("warnings", []),
    }


def _macho_summary(blob, path):
    try:
        parsed = parse_macho(blob, name=Path(path).name)
    except FormatsError as e:
        return {"path": path, "error": str(e)}
    return {
        "path": path,
        "arch": parsed["arch"],
        "arches": parsed.get("arches", [parsed["arch"]]),
        "bits": parsed["bits"],
        "type": parsed["type"],
        "fat": parsed["fat"],
        "uuid": parsed["uuid"],
        "encrypted": parsed["encrypted"],
        "dylibs": parsed["dylibs"],
        "exports_count": len(parsed["exports"]),
        "imports_count": len(parsed["imports"]),
        "install_name": parsed["install_name"],
        "code_signature": _code_signature_summary(
            parsed.get("code_signature")),
    }


def inspect_ipa(path):
    p = Path(path)
    if not p.exists():
        raise FormatsError(f"no such file: {path}")
    if not zipfile.is_zipfile(p):
        raise FormatsError(f"{p.name} isn't a zip, so it isn't an ipa")
    with zipfile.ZipFile(p) as zf:
        return _ipa_info(zf, p)


def _ipa_info(zf, p):
    infos = zf.infolist()
    info = _empty_info("ipa", p)
    info["entries_count"] = len(infos)
    info["total_size"] = sum(i.file_size for i in infos)
    if len(infos) > _MAX_ZIP_ENTRIES:
        info["warnings"].append(
            f"{len(infos)} entries, only scanning first {_MAX_ZIP_ENTRIES}")
        infos = infos[:_MAX_ZIP_ENTRIES]
    if info["total_size"] > _MAX_ZIP_TOTAL:
        info["warnings"].append("declared uncompressed size is huge "
                                 "(zip bomb?), reading stays capped")
    files = [i for i in infos if not i.is_dir()]
    names = [i.filename for i in files]
    by_name = {i.filename: i for i in files}

    # Payload/<App>.app/ is the whole game, everything hangs off it
    app_dir = None
    for n in names:
        m = re.match(r"(Payload/[^/]+\.app)/", n)
        if m:
            app_dir = m.group(1)
            break
    if app_dir is None:
        raise FormatsError("no Payload/*.app in this zip, not an ipa")
    info["app"] = app_dir
    info["app_name"] = Path(app_dir).stem

    plist = None
    plist_name = f"{app_dir}/Info.plist"
    if plist_name in by_name:
        try:
            blob = _zip_read(zf, by_name[plist_name], _MAX_MANIFEST_BYTES)
            plist = _plist_info(blob)
            if plist is None:
                info["warnings"].append("Info.plist didn't parse")
        except Exception as e:
            info["warnings"].append(f"Info.plist: {e}")
    else:
        info["warnings"].append("no Info.plist in .app")
    if plist:
        info["bundle_id"] = plist.get("CFBundleIdentifier")
        info["display_name"] = (plist.get("CFBundleDisplayName")
                                or plist.get("CFBundleName"))
        info["version"] = plist.get("CFBundleShortVersionString")
        info["build"] = plist.get("CFBundleVersion")
        info["executable"] = plist.get("CFBundleExecutable")
        info["min_os"] = plist.get("MinimumOSVersion")
        info["plist"] = {k: v for k, v in plist.items()
                         if isinstance(v, (str, int, float, bool))}
        info["manifest"] = {
            "format": "plist",
            "package": info["bundle_id"],
            "version_name": info["version"],
            "path": plist_name,
        }

    # main executable, name comes from the plist, fall back to app name
    exe_name = (plist or {}).get("CFBundleExecutable") or info["app_name"]
    exe_path = f"{app_dir}/{exe_name}"
    if exe_path in by_name:
        try:
            blob = _zip_read(zf, by_name[exe_path], _MAX_SO_BYTES)
            info["macho"] = _macho_summary(blob, exe_path)
            if "arch" in info["macho"]:
                info["native"] = [{
                    "path": exe_path, "arch": info["macho"]["arch"],
                    "size": by_name[exe_path].file_size,
                }]
        except Exception as e:
            info["warnings"].append(f"executable: {e}")
            info["macho"] = {"path": exe_path, "error": str(e)}
    else:
        info["warnings"].append(f"executable {exe_path} not in ipa")
        info["macho"] = None

    # frameworks + loose dylibs
    frameworks = []
    seen_fw = set()
    for n in names:
        m = re.match(re.escape(app_dir) +
                     r"/Frameworks/([^/]+)\.framework/", n)
        if m and m.group(1) not in seen_fw:
            seen_fw.add(m.group(1))
            fw = {"name": m.group(1),
                  "path": f"{app_dir}/Frameworks/{m.group(1)}.framework"}
            binary = f"{fw['path']}/{m.group(1)}"
            if binary in by_name:
                try:
                    blob = _zip_read(zf, by_name[binary], _MAX_SO_BYTES)
                    fw.update(_macho_summary(blob, binary))
                    fw["path"] = f"{app_dir}/Frameworks/" \
                                 f"{m.group(1)}.framework"
                    fw["binary"] = binary
                except Exception as e:
                    fw["error"] = str(e)
            frameworks.append(fw)
            if len(frameworks) >= _MAX_NATIVE:
                break
    info["frameworks"] = frameworks
    info["dylibs"] = [n for n in names
                      if n.lower().endswith(".dylib")][:_MAX_LISTED]
    info["extensions"] = sorted({
        m.group(1) for n in names
        for m in [re.match(re.escape(app_dir) +
                           r"/PlugIns/([^/]+)\.appex/", n)] if m})

    # provisioning profile: CMS blob with a plist buried in it
    prov_name = f"{app_dir}/embedded.mobileprovision"
    info["provisioning"] = None
    if prov_name in by_name:
        try:
            blob = _zip_read(zf, by_name[prov_name], _MAX_MANIFEST_BYTES)
            info["provisioning"] = _provisioning_info(blob, prov_name)
        except Exception as e:
            info["warnings"].append(f"mobileprovision: {e}")
    return info


def _provisioning_info(blob, path):
    out = {"path": path, "strings": elf_strings(blob, min_len=4,
                                                limit=200)}
    start = blob.find(b"<?xml")
    stop = blob.find(b"</plist>")
    if start >= 0 and stop > start:
        data = _plist_info(blob[start:stop + len(b"</plist>")])
        if data:
            ent = data.get("Entitlements") or {}
            out["name"] = data.get("Name")
            out["team"] = data.get("TeamIdentifier")
            out["app_id"] = ent.get("application-identifier")
            out["entitlements"] = {
                k: v for k, v in ent.items()
                if isinstance(v, (str, int, bool))}
            exp = data.get("ExpirationDate")
            out["expiration"] = exp.isoformat() if hasattr(
                exp, "isoformat") else exp
            out["provisioned_devices"] = len(
                data.get("ProvisionedDevices") or [])
    return out


# ---------------------------------------------------------------- pcap
# just enough packet decoding to answer "what was this app talking
# to": dns names, http hosts/paths, tls sni, who/where counts.

_MAX_PACKETS = 200_000
_MAX_PCAP_BYTES = 256 << 20
_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", "us"), b"\xa1\xb2\xc3\xd4": (">", "us"),
    b"\x4d\x3c\xb2\xa1": ("<", "ns"), b"\xa1\xb2\x3c\x4d": (">", "ns"),
}
_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ",
                 b"OPTIONS ", b"PATCH ", b"CONNECT ")


def parse_pcap(source):
    """path or bytes -> summary dict. packets themselves aren't kept,
    only the counts/names people actually ask about."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        blob = bytes(source)
        name = "capture.pcap"
    else:
        p = Path(source)
        if not p.exists():
            raise FormatsError(f"no such file: {source}")
        if p.stat().st_size > _MAX_PCAP_BYTES:
            raise FormatsError("pcap bigger than cap, refusing")
        blob = p.read_bytes()
        name = p.name
    if len(blob) < 24:
        raise FormatsError("pcap too short")
    stats = _PcapStats()
    warnings = []
    if blob[:4] == b"\x0a\x0d\x0d\x0a":
        kind, linktypes = _parse_pcapng(blob, stats, warnings)
    elif blob[:4] in _PCAP_MAGICS:
        kind, linktypes = _parse_pcap_classic(blob, stats, warnings)
    else:
        raise FormatsError("not a pcap/pcapng file (bad magic)")
    return stats.summary(kind, name, linktypes, warnings)


class _PcapStats:
    def __init__(self):
        self.packets = 0
        self.bytes = 0
        self.protocols = Counter()
        self.src_ips, self.dst_ips = Counter(), Counter()
        self.src_ports, self.dst_ports = Counter(), Counter()
        self.dns = []            # {name, type}
        self._dns_seen = set()
        self.http = []           # {method, host, path}
        self.tls_sni = []
        self._sni_seen = set()
        self.first_ts = self.last_ts = None

    def summary(self, kind, name, linktypes, warnings):
        def top(counter, n=20):
            return {str(k): v for k, v in counter.most_common(n)}
        return {
            "kind": kind,
            "name": name,
            "packets": self.packets,
            "bytes": self.bytes,
            "linktypes": linktypes,
            "protocols": dict(self.protocols.most_common()),
            "src_ips": top(self.src_ips),
            "dst_ips": top(self.dst_ips),
            "src_ports": top(self.src_ports),
            "dst_ports": top(self.dst_ports),
            "dns": self.dns[:1000],
            "dns_queries": [d["name"] for d in self.dns[:1000]],
            "http": self.http[:1000],
            "http_hosts": sorted({h["host"] for h in self.http
                                  if h.get("host")}),
            "tls_sni": self.tls_sni[:1000],
            "first_ts": self.first_ts,
            "last_ts": self.last_ts,
            "warnings": warnings,
            "error": None,
        }

    def packet(self, data, linktype, ts=None):
        self.packets += 1
        self.bytes += len(data)
        if ts is not None:
            if self.first_ts is None or ts < self.first_ts:
                self.first_ts = ts
            if self.last_ts is None or ts > self.last_ts:
                self.last_ts = ts
        payload, ethertype = _strip_link(data, linktype)
        if payload is None:
            self.protocols["other"] += 1
            return
        if ethertype == 0x0806:
            self.protocols["arp"] += 1
            return
        if ethertype == 0x0800 or (ethertype is None and payload
                                   and payload[0] >> 4 == 4):
            self._ipv4(payload)
        elif ethertype == 0x86DD or (ethertype is None and payload
                                     and payload[0] >> 4 == 6):
            self._ipv6(payload)
        else:
            self.protocols["other"] += 1

    def _ipv4(self, pkt):
        if len(pkt) < 20:
            self.protocols["malformed"] += 1
            return
        self.protocols["ipv4"] += 1
        ihl = (pkt[0] & 0x0F) * 4
        if ihl < 20 or ihl > len(pkt):
            self.protocols["malformed"] += 1
            return
        proto = pkt[9]
        frag = struct.unpack_from(">H", pkt, 6)[0]
        src = str(ipaddress.IPv4Address(pkt[12:16]))
        dst = str(ipaddress.IPv4Address(pkt[16:20]))
        self.src_ips[src] += 1
        self.dst_ips[dst] += 1
        if frag & 0x3FFF:  # MF set or fragment offset, no L4 header here
            self.protocols["fragment"] += 1
            return
        self._l4(proto, pkt[ihl:])

    def _ipv6(self, pkt):
        if len(pkt) < 40:
            self.protocols["malformed"] += 1
            return
        self.protocols["ipv6"] += 1
        nxt = pkt[6]
        src = str(ipaddress.IPv6Address(pkt[8:24]))
        dst = str(ipaddress.IPv6Address(pkt[24:40]))
        self.src_ips[src] += 1
        self.dst_ips[dst] += 1
        pos = 40
        # walk the common extension headers, give up on the rest
        while nxt in (0, 43, 60) and pos + 2 <= len(pkt):
            nxt, hdr_len = pkt[pos], (pkt[pos + 1] + 1) * 8
            pos += hdr_len
        if nxt == 44:  # fragment
            self.protocols["fragment"] += 1
            return
        self._l4(nxt, pkt[pos:])

    def _l4(self, proto, seg):
        if proto == 6:  # tcp
            self.protocols["tcp"] += 1
            if len(seg) < 20:
                return
            sport, dport = struct.unpack_from(">HH", seg, 0)
            self.src_ports[sport] += 1
            self.dst_ports[dport] += 1
            offset = (seg[12] >> 4) * 4
            payload = seg[offset:] if 20 <= offset <= len(seg) else b""
            if payload:
                self._app_payload(payload, sport, dport, tcp=True)
        elif proto == 17:  # udp
            self.protocols["udp"] += 1
            if len(seg) < 8:
                return
            sport, dport = struct.unpack_from(">HH", seg, 0)
            self.src_ports[sport] += 1
            self.dst_ports[dport] += 1
            payload = seg[8:]
            if payload:
                self._app_payload(payload, sport, dport, tcp=False)
        elif proto in (1, 58):
            self.protocols["icmp"] += 1
        else:
            self.protocols[f"ip-proto-{proto}"] += 1

    def _app_payload(self, payload, sport, dport, tcp):
        ports = (sport, dport)
        if 53 in ports or 5353 in ports:
            body = payload[2:] if tcp and len(payload) > 2 else payload
            if self._dns(body):
                self.protocols["dns"] += 1
                return
        if tcp and payload.startswith(_HTTP_METHODS):
            if self._http(payload):
                self.protocols["http"] += 1
                return
        if tcp and len(payload) > 5 and payload[0] == 0x16 \
                and payload[1] == 0x03:
            self.protocols["tls"] += 1
            sni = _tls_sni(payload)
            if sni and sni not in self._sni_seen:
                self._sni_seen.add(sni)
                self.tls_sni.append(sni)
            return
        if 443 in ports and tcp:
            self.protocols["tls"] += 1
        elif 80 in ports or 8080 in ports:
            self.protocols["http"] += 1

    def _dns(self, msg):
        if len(msg) < 12:
            return False
        _id, _flags, qdcount = struct.unpack_from(">HHH", msg, 0)
        if qdcount == 0 or qdcount > 64:
            return False
        pos = 12
        got = False
        for _ in range(qdcount):
            name, pos = _dns_name(msg, pos)
            if name is None or pos + 4 > len(msg):
                break
            qtype, _qclass = struct.unpack_from(">HH", msg, pos)
            pos += 4
            got = True
            key = (name, qtype)
            if name and key not in self._dns_seen and len(self.dns) < 5000:
                self._dns_seen.add(key)
                self.dns.append({"name": name, "type": _DNS_TYPES.get(
                    qtype, qtype)})
        return got

    def _http(self, payload):
        head = payload[:8192].split(b"\r\n\r\n")[0]
        lines = head.split(b"\r\n")
        if not lines:
            return False
        parts = lines[0].split(b" ")
        if len(parts) < 2:
            return False
        method = parts[0].decode("ascii", "replace")
        path = parts[1].decode("utf-8", "replace")[:2048]
        host = None
        for line in lines[1:]:
            if line.lower().startswith(b"host:"):
                host = line[5:].strip().decode("utf-8", "replace")
                break
        if host is None and "://" in path:  # absolute-form, proxies
            host = path.split("://", 1)[1].split("/")[0]
        if len(self.http) < 5000:
            self.http.append({"method": method, "host": host,
                              "path": path})
        return True


_DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR",
              15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}


def _dns_name(msg, pos, depth=0):
    labels, jumped, next_pos = [], False, None
    while pos < len(msg):
        ln = msg[pos]
        if ln == 0:
            return ".".join(labels), (next_pos if jumped else pos + 1)
        if ln & 0xC0 == 0xC0:
            if pos + 2 > len(msg) or depth > 8:
                return None, pos
            if not jumped:
                next_pos = pos + 2
            jumped = True
            pos = ((ln & 0x3F) << 8) | msg[pos + 1]
            depth += 1
            continue
        if ln & 0xC0 or pos + 1 + ln > len(msg):
            return None, pos
        labels.append(msg[pos + 1:pos + 1 + ln].decode("utf-8", "replace"))
        pos += 1 + ln
        if len(labels) > 64:
            return None, pos
    return None, pos


def _tls_sni(payload):
    # record -> handshake -> client hello -> extensions -> server_name.
    # every length is checked, tls parsers are where bugs go to party.
    try:
        if len(payload) < 5 or payload[0] != 0x16:
            return None
        rec_len, = struct.unpack_from(">H", payload, 3)
        body = payload[5:5 + rec_len]
        if len(body) < 4 or body[0] != 0x01:  # not client hello
            return None
        hs_len = int.from_bytes(body[1:4], "big")
        hello = body[4:4 + hs_len]
        pos = 2 + 32  # version + random
        if pos >= len(hello):
            return None
        pos += 1 + hello[pos]  # session id
        if pos + 2 > len(hello):
            return None
        cs_len, = struct.unpack_from(">H", hello, pos)
        pos += 2 + cs_len
        if pos >= len(hello):
            return None
        pos += 1 + hello[pos]  # compression methods
        if pos + 2 > len(hello):
            return None
        ext_len, = struct.unpack_from(">H", hello, pos)
        pos += 2
        ext_end = min(len(hello), pos + ext_len)
        while pos + 4 <= ext_end:
            etype, elen = struct.unpack_from(">HH", hello, pos)
            pos += 4
            if pos + elen > ext_end:
                return None
            if etype == 0:  # server_name
                data = hello[pos:pos + elen]
                if len(data) < 5:
                    return None
                # list len(2) + name type(1) + name len(2) + name
                nlen, = struct.unpack_from(">H", data, 3)
                return data[5:5 + nlen].decode("utf-8", "replace") or None
            pos += elen
    except (struct.error, IndexError):
        return None
    return None


def _strip_link(data, linktype):
    """-> (ip packet, ethertype or None). None payload = don't know."""
    if linktype == 1:  # ethernet
        if len(data) < 14:
            return None, None
        ethertype, = struct.unpack_from(">H", data, 12)
        pos = 14
        while ethertype in (0x8100, 0x88A8):  # vlan tags
            if pos + 4 > len(data):
                return None, None
            ethertype, = struct.unpack_from(">H", data, pos + 2)
            pos += 4
        return data[pos:], ethertype
    if linktype in (12, 101):  # raw ip
        return data, None
    if linktype == 0:  # bsd loopback, 4 byte family header
        return data[4:], None
    if linktype == 113:  # linux cooked v1
        if len(data) < 16:
            return None, None
        ethertype, = struct.unpack_from(">H", data, 14)
        return data[16:], ethertype
    if linktype == 276:  # linux cooked v2
        if len(data) < 20:
            return None, None
        ethertype, = struct.unpack_from(">H", data, 0)
        return data[20:], ethertype
    return None, None


def _parse_pcap_classic(blob, stats, warnings):
    pre, _res = _PCAP_MAGICS[blob[:4]]
    _maj, _min, _tz, _sig, _snap, linktype = struct.unpack_from(
        pre + "HHIIII", blob, 4)
    pos = 24
    while pos + 16 <= len(blob):
        if stats.packets >= _MAX_PACKETS:
            warnings.append(f"packet cap {_MAX_PACKETS} hit")
            break
        ts_sec, ts_frac, incl, _orig = struct.unpack_from(
            pre + "IIII", blob, pos)
        pos += 16
        if incl > len(blob) - pos:
            warnings.append("last packet truncated")
            incl = len(blob) - pos
        ts = ts_sec + ts_frac / (1e9 if _res == "ns" else 1e6)
        stats.packet(blob[pos:pos + incl], linktype, ts)
        pos += incl
    return "pcap", [linktype]


def _parse_pcapng(blob, stats, warnings):
    pos, endian, linktypes = 0, "<", []
    interfaces = []  # linktype per interface id, resets each section
    while pos + 12 <= len(blob):
        if stats.packets >= _MAX_PACKETS:
            warnings.append(f"packet cap {_MAX_PACKETS} hit")
            break
        block_type_raw = blob[pos:pos + 4]
        if block_type_raw == b"\x0a\x0d\x0d\x0a":
            # section header, byte order magic decides endianness
            if pos + 16 > len(blob):
                break
            bom = blob[pos + 8:pos + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise FormatsError("pcapng byte order magic is wrong")
            interfaces = []
            block_type = 0x0A0D0D0A
        else:
            block_type, = struct.unpack_from(endian + "I", blob, pos)
        length, = struct.unpack_from(endian + "I", blob, pos + 4)
        if length < 12 or pos + length > len(blob):
            warnings.append("pcapng block truncated / bad length")
            break
        body = blob[pos + 8:pos + length - 4]
        if block_type == 0x00000001 and len(body) >= 8:  # interface desc
            linktype, _res, _snap = struct.unpack_from(
                endian + "HHI", body, 0)
            interfaces.append(linktype)
            if linktype not in linktypes:
                linktypes.append(linktype)
        elif block_type == 0x00000006 and len(body) >= 20:  # enhanced pkt
            if_id, ts_hi, ts_lo, cap_len, _pkt_len = struct.unpack_from(
                endian + "IIIII", body, 0)
            data = body[20:20 + cap_len]
            linktype = (interfaces[if_id] if if_id < len(interfaces)
                        else 1)
            ts = ((ts_hi << 32) | ts_lo) / 1e6  # default resolution us
            stats.packet(data, linktype, ts)
        elif block_type == 0x00000003 and len(body) >= 4:  # simple pkt
            pkt_len, = struct.unpack_from(endian + "I", body, 0)
            linktype = interfaces[0] if interfaces else 1
            stats.packet(body[4:4 + pkt_len], linktype)
        elif block_type == 0x00000002 and len(body) >= 20:  # old pkt block
            if_id, _drops, ts_hi, ts_lo, cap_len = struct.unpack_from(
                endian + "HHIII", body, 0)
            linktype = (interfaces[if_id] if if_id < len(interfaces)
                        else 1)
            ts = ((ts_hi << 32) | ts_lo) / 1e6
            stats.packet(body[20:20 + cap_len], linktype, ts)
        pos += length
    return "pcapng", linktypes


# ---------------------------------------------------------------- js bundle
# regex archaeology on minified bundles. secrets come out redacted,
# always, no exceptions for "but it's just a test key".

_JS_URL_RE = re.compile(r"\b(?:https?|wss?)://[^\s\"'`<>\)\]\}\\]+")
_JS_PATH_RE = re.compile(
    r"""["'`](/(?:api|v\d+|graphql|rest|auth|oauth|users?|admin)"""
    r"""(?:/[A-Za-z0-9_\-.~%{}:$]*)?)["'`]""")
_JS_CALL_RE = re.compile(
    r"""(?:fetch|axios(?:\.\w+)?|\$\.(?:get|post|ajax)|"""
    r"""XMLHttpRequest|got|ky|request)\s*\(\s*["'`]([^"'`]{1,300})["'`]""")
_JS_STRING_RE = re.compile(r"""["'`](?:\\.|[^"'`\\\n]){0,500}["'`]""")
_SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("github_token", re.compile(
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36,}\b|"
        r"\bgithub_pat_[0-9A-Za-z_]{22,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("stripe_key", re.compile(r"\b[sr]k_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    ("jwt", re.compile(
        r"\beyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\."
        r"[0-9A-Za-z_-]{5,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"\bBearer\s+([0-9A-Za-z\-._~+/]{20,}=*)")),
    ("generic_secret", re.compile(
        r"""(?i)\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|"""
        r"""auth[_-]?token|client[_-]?secret)\b["']?\s*[:=]\s*"""
        r"""["']([^"']{8,200})["']""")),
]
_FRAMEWORKS = {
    "react": [r"React\.createElement", r"react-dom", r"__REACT",
              r"jsx-runtime", r"ReactDOM", r"""["']react(?:-dom)?["']""",
              r"react\.production", r"react\.development"],
    "vue": [r"Vue\.createApp", r"__VUE__", r"createApp\(", r"data-v-",
            r"vue-router", r"defineComponent"],
    "angular": [r"@angular/", r"ngModule", r"ɵɵdefine", r"platformBrowser",
                r"zone\.js"],
    "webpack": [r"__webpack_require__", r"webpackJsonp", r"webpackChunk",
                r"__webpack_modules__"],
    "next": [r"__NEXT_DATA__", r"next/router", r"/_next/"],
    "nuxt": [r"__NUXT__", r"nuxt"],
    "svelte": [r"svelte", r"__svelte"],
    "jquery": [r"jQuery", r"\$\.ajax", r"jquery"],
    "vite": [r"__vite", r"import\.meta\.hot", r"/@vite/"],
    "rollup": [r"__rollup", r"rollup"],
    "esbuild": [r"__esbuild", r"esbuild"],
    "tailwind": [r"tailwindcss", r"--tw-"],
    "three": [r"THREE\.", r"three\.module"],
    "lodash": [r"lodash", r"_\.debounce", r"_\.throttle"],
}


def _redact(secret):
    if len(secret) <= 8:
        return secret[:2] + "…"
    return secret[:4] + "…" + secret[-2:]


def analyze_js(source):
    """text, bytes, or a path to a .js file -> bundle summary"""
    name = None
    if isinstance(source, (bytes, bytearray)):
        text = bytes(source).decode("utf-8", "replace")
    elif isinstance(source, Path) or (
            isinstance(source, str) and "\n" not in source
            and len(source) < 4096 and os.path.isfile(source)):
        p = Path(source)
        if p.stat().st_size > (32 << 20):
            raise FormatsError("js file bigger than cap, refusing")
        text = p.read_text("utf-8", "replace")
        name = p.name
    elif isinstance(source, str):
        text = source
    else:
        raise FormatsError("analyze_js wants text, bytes, or a path")
    if len(text) > (32 << 20):
        text = text[:32 << 20]

    urls, seen = [], set()
    for m in _JS_URL_RE.finditer(text):
        url = m.group().rstrip(".,;:")
        if url not in seen:
            seen.add(url)
            urls.append(url)
            if len(urls) >= 1000:
                break

    endpoints, ep_seen = [], set()

    def add_endpoint(ep):
        ep = ep.strip()
        if ep and ep not in ep_seen and len(ep) <= 300:
            ep_seen.add(ep)
            endpoints.append(ep)

    for m in _JS_CALL_RE.finditer(text):
        add_endpoint(m.group(1))
    for m in _JS_PATH_RE.finditer(text):
        add_endpoint(m.group(1))
    for url in urls:  # path part of absolute urls counts too
        path = re.sub(r"^(?:https?|wss?)://[^/]+", "", url)
        if path.startswith("/"):
            add_endpoint(path.split("?")[0])

    secrets, secret_seen = [], set()
    for kind, pattern in _SECRET_PATTERNS:
        for m in pattern.finditer(text):
            raw = m.group(1) if m.groups() and m.group(1) else m.group()
            preview = _redact(raw)
            if (kind, preview) in secret_seen:
                continue
            secret_seen.add((kind, preview))
            secrets.append({
                "type": kind,
                "preview": preview,
                "line": text.count("\n", 0, m.start()) + 1,
            })
            if len(secrets) >= 200:
                break

    sm = re.search(r"//#\s*sourceMappingURL=(\S+)", text)
    source_map = None
    if sm:
        target = sm.group(1)
        inline = target.startswith("data:")
        source_map = {
            "inline": inline,
            "url": (target[:60] + "…") if inline else target[:500],
        }

    frameworks, fingerprints = [], {}
    for fw, patterns in _FRAMEWORKS.items():
        hits = [pat for pat in patterns if re.search(pat, text)]
        if hits:
            frameworks.append(fw)
            fingerprints[fw] = hits

    strings = _JS_STRING_RE.findall(text)
    return {
        "kind": "js",
        "name": name,
        "size": len(text.encode("utf-8", "replace")),
        "chars": len(text),
        "lines": text.count("\n") + 1 if text else 0,
        "urls": urls,
        "endpoints": endpoints[:1000],
        "secrets": secrets,
        "has_source_map": source_map is not None,
        "source_map": source_map,
        "frameworks": frameworks,
        "fingerprints": fingerprints,
        "stats": {
            "functions": len(re.findall(r"\bfunction\b", text)),
            "arrow_functions": text.count("=>"),
            "classes": len(re.findall(r"\bclass\s+\w", text)),
            "strings": len(strings),
            "string_chars": sum(len(s) for s in strings),
            "longest_string": max((len(s) for s in strings), default=0),
        },
        "warnings": [],
        "error": None,
    }
