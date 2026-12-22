"""go binaries, first pass.

a stripped go binary is not stripped. the pclntab the runtime
needs for tracebacks carries every function name, the file
table carries the build machine's source paths, and the
buildinfo blob carries the go version, the module, every
dependency with its version, and the build settings. strip(1)
takes the symtab and leaves all of that. so: read it myself.

pclntab go1.16+ (the pcHeader with offsets), buildinfo inline
and pointer forms, sections from elf/pe/mach-o when they are
there and a validated magic scan when they are not (pe and
mach-o go binaries hide the tables inside .text/__text with
no section name worth trusting anyway).

not a decompiler and not garble-proof: names are whatever the
linker left, obfuscated builds will show obfuscated names.
go1.2-1.15 pclntab has no offset header, that gets detected
and said out loud instead of half-parsed. module sums are
reported, not verified against the checksum db.
"""

from __future__ import annotations

import re
import struct
from pathlib import Path

MAX_FILE = 512 * 1024 * 1024
MAX_FUNCS = 1_000_000
MAX_NAME = 4096
MAX_SCAN_CANDIDATES = 64

# pclntab magic -> layout generation
_MAGICS = {
    0xFFFFFFF1: "go1.20+",
    0xFFFFFFF0: "go1.18/1.19",
    0xFFFFFFFA: "go1.16/1.17",
    0xFFFFFFFB: "go1.2-1.15",
}
_BUILDINFO_MAGIC = b"\xff Go buildinf:"

# packages that change what you go read first. presence only,
# a linked package is not a called package, output says so.
_INTERESTING = {
    "os/exec": "spawns processes",
    "plugin": "loads .so plugins at runtime",
    "net/http": "http client and/or server",
    "net/rpc": "rpc server/client",
    "crypto/tls": "tls, check verify settings in code",
    "unsafe": "unsafe pointer work",
    "runtime/cgo": "cgo, native code linked in",
    "embed": "embedded files in the binary",
    "encoding/gob": "gob decoding of untrusted data?",
    "reflect": "reflection, call graph gets fuzzy",
    "syscall": "raw syscalls",
    "os/user": "user lookup",
    "net": "raw sockets/dns",
}

_HOME_RX = re.compile(r"^(/home/[^/]+|/Users/[^/]+|"
                      r"[A-Za-z]:\\Users\\[^\\]+)/")


class GoError(Exception):
    pass


def _cstr(blob, off, end):
    if off < 0 or off >= end or off >= len(blob):
        return None
    stop = blob.find(b"\0", off, min(end, off + MAX_NAME))
    if stop < 0:
        return None
    return blob[off:stop].decode("utf-8", "replace")


# ---------------------------------------------------------- sections
# just enough elf/pe/mach-o to find .gopclntab / .go.buildinfo
# and to map a virtual address back to a file offset. the full
# parsers live in formats.py, this one only needs the table.

def _elf_sections(blob):
    if len(blob) < 52 or blob[:4] != b"\x7fELF":
        return None
    bits = 64 if blob[4] == 2 else 32
    pre = "<" if blob[5] == 1 else ">"
    try:
        if bits == 64:
            shoff, = struct.unpack_from(pre + "Q", blob, 0x28)
            shentsize, shnum, shstrndx = struct.unpack_from(
                pre + "HHH", blob, 0x3A)
        else:
            shoff, = struct.unpack_from(pre + "I", blob, 0x20)
            shentsize, shnum, shstrndx = struct.unpack_from(
                pre + "HHH", blob, 0x2E)
    except struct.error:
        return []
    size = 64 if bits == 64 else 40
    shentsize = shentsize or size
    if not shoff or shentsize < size or shnum > 8192:
        return []

    def shdr(i):
        off = shoff + i * shentsize
        if off + size > len(blob):
            return None
        if bits == 64:
            v = struct.unpack_from(pre + "IIQQQQ", blob, off)
        else:
            v = struct.unpack_from(pre + "IIIIII", blob, off)
        return {"name_off": v[0], "addr": v[3],
                "offset": v[4], "size": v[5]}

    raw = [shdr(i) for i in range(shnum)]
    raw = [s for s in raw if s]
    if 0 <= shstrndx < len(raw):
        tab = raw[shstrndx]
        end = min(len(blob), tab["offset"] + tab["size"])
        for s in raw:
            s["name"] = _cstr(blob, tab["offset"] + s["name_off"],
                              end) or ""
    for s in raw:
        s.setdefault("name", "")
    return raw


def _pe_sections(blob):
    if len(blob) < 0x40 or blob[:2] != b"MZ":
        return None
    try:
        pe_off, = struct.unpack_from("<I", blob, 0x3C)
        if blob[pe_off:pe_off + 4] != b"PE\0\0":
            return []
        nsec, = struct.unpack_from("<H", blob, pe_off + 6)
        opt_size, = struct.unpack_from("<H", blob, pe_off + 20)
        magic, = struct.unpack_from("<H", blob, pe_off + 24)
        image_base = struct.unpack_from(
            "<Q" if magic == 0x20B else "<I",
            blob, pe_off + 24 + (24 if magic == 0x20B else 28))[0]
    except (struct.error, IndexError):
        return []
    out = []
    pos = pe_off + 24 + opt_size
    for i in range(min(nsec, 96)):
        off = pos + i * 40
        if off + 40 > len(blob):
            break
        name = blob[off:off + 8].split(b"\0")[0].decode(
            "ascii", "replace")
        vsize, vaddr, raw_size, raw_off = struct.unpack_from(
            "<IIII", blob, off + 8)
        out.append({"name": name, "addr": image_base + vaddr,
                    "offset": raw_off,
                    "size": min(raw_size, vsize or raw_size)})
    return out


def _macho_sections(blob, base=0):
    magic = blob[base:base + 4]
    if magic in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        # fat: first slice only, said in the note. go fat
        # binaries are rare, lipo'd app bundles are the case.
        pre = ">" if magic == b"\xca\xfe\xba\xbe" else "<"
        try:
            narch, = struct.unpack_from(pre + "I", blob, base + 4)
            if not 0 < narch <= 16:
                return []
            off, = struct.unpack_from(pre + "I", blob, base + 16)
        except struct.error:
            return []
        return _macho_sections(blob, base + off)
    if magic == b"\xcf\xfa\xed\xfe":
        bits, pre = 64, "<"
    elif magic == b"\xce\xfa\xed\xfe":
        bits, pre = 32, "<"
    elif magic == b"\xfe\xed\xfa\xcf":
        bits, pre = 64, ">"
    elif magic == b"\xfe\xed\xfa\xce":
        bits, pre = 32, ">"
    else:
        return None
    hdr = 32 if bits == 64 else 28
    try:
        ncmds, = struct.unpack_from(pre + "I", blob, base + 16)
    except struct.error:
        return []
    out, pos = [], base + hdr
    for _ in range(min(ncmds, 4096)):
        if pos + 8 > len(blob):
            break
        cmd, cmdsize = struct.unpack_from(pre + "II", blob, pos)
        if cmdsize < 8 or pos + cmdsize > len(blob):
            break
        base_cmd = cmd & ~0x80000000
        if base_cmd in (0x1, 0x19):
            seg_hdr = 72 if bits == 64 else 56
            if pos + seg_hdr <= len(blob):
                nsects, = struct.unpack_from(
                    pre + "I", blob, pos + seg_hdr - 8)
                sect_size = 80 if bits == 64 else 68
                for i in range(min(nsects, 512)):
                    soff = pos + seg_hdr + i * sect_size
                    if soff + sect_size > len(blob):
                        break
                    sect = blob[soff:soff + 16].split(b"\0")[0]
                    seg = blob[soff + 16:soff + 32].split(b"\0")[0]
                    if bits == 64:
                        addr, size = struct.unpack_from(
                            pre + "QQ", blob, soff + 32)
                        offset, = struct.unpack_from(
                            pre + "I", blob, soff + 48)
                    else:
                        addr, size, offset = struct.unpack_from(
                            pre + "III", blob, soff + 32)
                    out.append({
                        "name": sect.decode("ascii", "replace"),
                        "segment": seg.decode("ascii", "replace"),
                        "addr": addr, "size": size,
                        "offset": base + offset})
        pos += cmdsize
    return out


def _container(blob):
    """-> (kind, sections) sections may be [] (stripped pe etc)"""
    for kind, fn in (("elf", _elf_sections), ("pe", _pe_sections),
                     ("mach-o", _macho_sections)):
        sections = fn(blob)
        if sections is not None:
            return kind, sections
    return "unknown", []


def _va_to_off(sections, va, blob_len):
    for s in sections:
        if s["addr"] and s["addr"] <= va < s["addr"] + s["size"]:
            off = s["offset"] + (va - s["addr"])
            if 0 <= off < blob_len:
                return off
    return None


# --------------------------------------------------------- buildinfo

def _uvarint(blob, pos):
    result = shift = 0
    for _ in range(10):
        if pos >= len(blob):
            return None, pos
        byte = blob[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
    return None, pos


def _parse_modinfo(text):
    info = {"path": None, "module": None, "deps": [],
            "build_settings": {}, "replaced": []}
    for line in text.split("\n"):
        parts = line.split("\t")
        if not parts or not parts[0]:
            continue
        kind = parts[0]
        if kind == "path" and len(parts) > 1:
            info["path"] = parts[1]
        elif kind == "mod" and len(parts) > 2:
            info["module"] = {"path": parts[1],
                              "version": parts[2],
                              "sum": parts[3] if len(parts) > 3
                              else None}
        elif kind == "dep" and len(parts) > 2:
            info["deps"].append({
                "path": parts[1], "version": parts[2],
                "sum": parts[3] if len(parts) > 3 else None})
        elif kind == "=>" and len(parts) > 2:
            # replacement for the dep/mod line above it
            info["replaced"].append(
                {"path": parts[1],
                 "version": parts[2] if len(parts) > 2 else None})
            if info["deps"]:
                info["deps"][-1]["replaced_by"] = parts[1]
        elif kind == "build" and len(parts) > 1:
            key, _, value = parts[1].partition("=")
            info["build_settings"][key] = value
    return info


def _clean_modinfo(raw):
    # modinfo is framed: 0x30, 16 bytes of checksum-ish stuff,
    # the text, then "\n" + 16 more. find the text, keep it.
    text = raw.decode("utf-8", "replace")
    start = min((i for i in (text.find("path\t"),
                              text.find("mod\t"),
                              text.find("dep\t")) if i >= 0),
                default=0)
    text = text[start:]
    lines = [ln for ln in text.split("\n")
             if ln.split("\t")[0] in ("path", "mod", "dep", "=>",
                                      "build")]
    return "\n".join(lines)


def _parse_buildinfo(blob, sections, warnings):
    at = blob.find(_BUILDINFO_MAGIC)
    if at < 0:
        return None
    if at + 16 > len(blob):
        warnings.append("buildinfo header truncated")
        return None
    ptr_size, flags = blob[at + 14], blob[at + 15]
    if ptr_size not in (4, 8):
        warnings.append(f"buildinfo ptrSize {ptr_size} implausible")
        return {"offset": at, "error": "bad ptrSize"}
    endian = ">" if flags & 1 else "<"
    result = {"offset": at, "ptr_size": ptr_size,
              "inlined": bool(flags & 2), "go_version": None}
    if flags & 2:
        # inline strings sit after the two reserved pointer
        # slots, uvarint length + bytes, version then modinfo
        pos = at + 16 + 2 * ptr_size
        for key in ("go_version", "_modinfo"):
            length, pos = _uvarint(blob, pos)
            if length is None or length > 4 * 1024 * 1024 or \
                    pos + length > len(blob):
                warnings.append("buildinfo inline string "
                                "truncated/implausible")
                return result
            raw = blob[pos:pos + length]
            pos += length
            if key == "go_version":
                result[key] = raw.decode("utf-8", "replace")
            else:
                result.update(_parse_modinfo(_clean_modinfo(raw)))
        return result
    # pointer form: two *string, each a (ptr, len) header
    fmt = endian + ("Q" if ptr_size == 8 else "I")
    for i, key in enumerate(("go_version", "_modinfo")):
        slot = at + 16 + i * ptr_size
        if slot + ptr_size > len(blob):
            break
        header_va, = struct.unpack_from(fmt, blob, slot)
        header_off = _va_to_off(sections, header_va, len(blob))
        if header_off is None or \
                header_off + 2 * ptr_size > len(blob):
            warnings.append("buildinfo pointer form, string "
                            "header not mappable to a file "
                            "offset (stripped?)")
            return result
        str_va, = struct.unpack_from(fmt, blob, header_off)
        str_len, = struct.unpack_from(
            fmt, blob, header_off + ptr_size)
        str_off = _va_to_off(sections, str_va, len(blob))
        if str_off is None or str_len > 4 * 1024 * 1024 or \
                str_off + str_len > len(blob):
            warnings.append("buildinfo string not mappable/"
                            "implausible length")
            return result
        raw = blob[str_off:str_off + str_len]
        if key == "go_version":
            result[key] = raw.decode("utf-8", "replace")
        else:
            result.update(_parse_modinfo(_clean_modinfo(raw)))
    return result


# ---------------------------------------------------------- pclntab

def _pclntab_header(blob, at):
    """validate + parse a pcHeader at `at`, None if it lies"""
    if at + 8 > len(blob):
        return None
    for pre in ("<", ">"):
        magic, = struct.unpack_from(pre + "I", blob, at)
        if magic not in _MAGICS:
            continue
        if blob[at + 4] or blob[at + 5]:
            return None
        min_lc, ptr_size = blob[at + 6], blob[at + 7]
        if min_lc not in (1, 2, 4) or ptr_size not in (4, 8):
            return None
        generation = _MAGICS[magic]
        if generation == "go1.2-1.15":
            return {"offset": at, "generation": generation,
                    "min_lc": min_lc, "ptr_size": ptr_size,
                    "endian": pre, "legacy": True}
        # uintptr fields after the 8-byte prefix; 1.18+ has
        # textStart, 1.16 does not
        fields = ("nfunc", "nfiles") + \
            (("text_start",) if generation != "go1.16/1.17"
             else ()) + \
            ("funcname_off", "cu_off", "filetab_off",
             "pctab_off", "pcln_off")
        fmt = pre + ("Q" if ptr_size == 8 else "I") * len(fields)
        end = at + 8 + struct.calcsize(fmt)
        if end > len(blob):
            return None
        values = struct.unpack_from(fmt, blob, at + 8)
        head = dict(zip(fields, values))
        head.setdefault("text_start", None)
        offsets = [head[k] for k in ("funcname_off", "cu_off",
                                     "filetab_off", "pctab_off",
                                     "pcln_off")]
        if offsets != sorted(offsets) or \
                not 0 < head["nfunc"] <= MAX_FUNCS or \
                head["nfiles"] > MAX_FUNCS or \
                at + offsets[-1] >= len(blob):
            return None
        # functab must fit: (nfunc+1) pairs, u32s on 1.18+,
        # uintptrs on 1.16
        pair = 8 if generation != "go1.16/1.17" else 2 * ptr_size
        if at + head["pcln_off"] + (head["nfunc"] + 1) * pair \
                > len(blob):
            return None
        head.update({"offset": at, "generation": generation,
                     "min_lc": min_lc, "ptr_size": ptr_size,
                     "endian": pre, "legacy": False})
        return head
    return None


def _find_pclntab(blob, sections):
    for s in sections:
        if s["name"] in (".gopclntab", "__gopclntab"):
            head = _pclntab_header(blob, s["offset"])
            if head:
                head["found_via"] = f"section {s['name']}"
                return head
    # pe/mach-o/stripped: scan for the magic, validate hard,
    # a random f1 ff ff ff in .text should not survive this
    needles = [struct.pack("<I", m) for m in _MAGICS] + \
              [struct.pack(">I", m) for m in _MAGICS]
    candidates = []
    for needle in needles:
        pos = blob.find(needle)
        while pos >= 0 and len(candidates) < MAX_SCAN_CANDIDATES:
            candidates.append(pos)
            pos = blob.find(needle, pos + 1)
    for at in sorted(candidates):
        head = _pclntab_header(blob, at)
        if head:
            head["found_via"] = "magic scan (no section name)"
            return head
    return None


def _split_package(name):
    # pkg is up to the first dot after the last slash, with
    # the gopkg.in/yaml.v3 style version segment skipped
    slash = name.rfind("/")
    dot = name.find(".", slash + 1)
    if dot < 0:
        return name, ""
    tail = name[dot + 1:]
    if re.match(r"v\d+(\.|$)", tail):
        dot2 = name.find(".", dot + 1)
        if dot2 > 0:
            return name[:dot2], name[dot2 + 1:]
    return name[:dot], name[dot + 1:]


def _parse_pclntab(blob, head, limit, warnings):
    at, pre = head["offset"], head["endian"]
    ptr_size = head["ptr_size"]
    gen116 = head["generation"] == "go1.16/1.17"
    pair_fmt = pre + ("II" if not gen116 else
                      ("QQ" if ptr_size == 8 else "II"))
    pair = struct.calcsize(pair_fmt)
    functab = at + head["pcln_off"]
    funcname = at + head["funcname_off"]
    funcname_end = at + head["cu_off"]

    entries = []
    for i in range(head["nfunc"] + 1):
        entry, funcoff = struct.unpack_from(
            pair_fmt, blob, functab + i * pair)
        entries.append((entry, funcoff))

    functions, packages = [], {}
    bad_names = 0
    for i in range(head["nfunc"]):
        entry, funcoff = entries[i]
        size = entries[i + 1][0] - entry
        if size < 0:
            size = None
        record = functab + funcoff
        # _func: entryoff/entry, then nameoff int32
        nameoff_at = record + (ptr_size if gen116 else 4)
        if nameoff_at + 4 > len(blob):
            bad_names += 1
            continue
        nameoff, = struct.unpack_from(pre + "i", blob, nameoff_at)
        name = _cstr(blob, funcname + nameoff, funcname_end)
        if not name:
            bad_names += 1
            continue
        pkg, _short = _split_package(name)
        packages[pkg] = packages.get(pkg, 0) + 1
        if len(functions) < max(limit, 0) or pkg == "main":
            va = entry if gen116 or not head["text_start"] \
                else head["text_start"] + entry
            functions.append({"name": name, "package": pkg,
                              "entry": va, "size": size})
    if bad_names:
        warnings.append(f"{bad_names} functab entries had an "
                        "unreadable name, skipped")

    # filetab is plain nul-terminated source paths
    files = []
    region = blob[at + head["filetab_off"]:at + head["pctab_off"]]
    for raw in region.split(b"\0"):
        if raw and len(raw) <= MAX_NAME:
            files.append(raw.decode("utf-8", "replace"))
        if len(files) > MAX_FUNCS:
            break
    return functions, packages, files


# ------------------------------------------------------------- main

def analyze_go(path, limit=100):
    p = Path(path)
    return parse_go(p.read_bytes(), p.name, limit=limit)


def parse_go(blob, name="binary", limit=100):
    if len(blob) > MAX_FILE:
        raise GoError("file over 512mb cap")
    kind, sections = _container(blob)
    warnings = []
    buildinfo = _parse_buildinfo(blob, sections, warnings)
    head = _find_pclntab(blob, sections)
    if buildinfo is None and head is None:
        raise GoError("no go buildinfo and no pclntab found "
                      "(not a go binary, or packed/obfuscated "
                      "past recognition)")

    findings = []

    def find(sev, kind_, detail):
        findings.append({"severity": sev, "kind": kind_,
                         "detail": detail})

    functions, packages, files = [], {}, []
    pclntab = None
    if head is not None:
        pclntab = {k: head[k] for k in
                   ("offset", "generation", "min_lc", "ptr_size",
                    "found_via") if k in head}
        if head["legacy"]:
            warnings.append(
                "go1.2-1.15 pclntab: detected, function table "
                "not parsed (no offset header in that layout)")
            pclntab["functions"] = None
        else:
            if not head["text_start"]:
                # pie/relocated builds leave textStart 0 in
                # the file, the runtime fills it in. the
                # .text section address is the same base.
                for s in sections:
                    if s["name"] in (".text", "__text") \
                            and s["addr"]:
                        head["text_start"] = s["addr"]
                        break
            functions, packages, files = _parse_pclntab(
                blob, head, limit, warnings)
            pclntab.update({
                "functions": head["nfunc"],
                "files": head["nfiles"],
                "text_start": head["text_start"],
                "packages": len(packages),
            })
    else:
        warnings.append("buildinfo present but no pclntab "
                        "found, function names unavailable")

    interesting = [{"package": pkg, "functions": packages[pkg],
                    "why": why}
                   for pkg, why in sorted(_INTERESTING.items())
                   if pkg in packages]
    for item in interesting:
        if item["package"] in ("os/exec", "plugin"):
            find("medium", "interesting-package",
                 f"{item['package']} linked "
                 f"({item['functions']} functions): "
                 f"{item['why']}. linked is not called, "
                 "go look")

    settings = (buildinfo or {}).get("build_settings") or {}
    if settings.get("CGO_ENABLED") == "1":
        find("low", "cgo-enabled",
             "CGO_ENABLED=1, native code is linked in and "
             "the go function list does not cover it")
    if settings.get("vcs.modified") == "true":
        find("low", "vcs-modified",
             "built from a dirty working tree "
             "(vcs.modified=true)")
    replaced = (buildinfo or {}).get("replaced") or []
    if replaced:
        find("medium", "module-replaced",
             "module replacements: " + ", ".join(
                 r["path"] for r in replaced[:10]))
    home_files = [f for f in files if _HOME_RX.match(f)]
    if home_files:
        find("low", "build-paths-leak",
             f"{len(home_files)} source paths carry the "
             f"builder's home dir, e.g. {home_files[0]} "
             "(no -trimpath)")

    main_funcs = [f for f in functions
                  if f["package"] == "main"]
    top_packages = [{"package": pkg, "functions": count}
                    for pkg, count in sorted(
                        packages.items(), key=lambda kv: -kv[1])
                    [:limit]]
    return {
        "name": name, "kind": "go", "container": kind,
        "size": len(blob),
        "buildinfo": buildinfo,
        "pclntab": pclntab,
        "counts": {
            "functions": (head or {}).get("nfunc")
            if head and not head["legacy"] else None,
            "packages": len(packages) or None,
            "source_files": len(files) or None,
            "deps": len((buildinfo or {}).get("deps") or []),
        },
        "main_functions": main_funcs[:limit],
        "functions_sample": functions[:limit],
        "top_packages": top_packages,
        "interesting_packages": interesting,
        "source_files_sample": files[:limit],
        "findings": findings,
        "warnings": warnings,
        "error": None,
        "note": "names/deps/paths are what the linker left in "
                "pclntab+buildinfo, strip does not remove "
                "them; linked package != called package; "
                "module sums reported, not verified; "
                "obfuscated (garble) names stay obfuscated; "
                "fat mach-o reads the first slice only",
    }
