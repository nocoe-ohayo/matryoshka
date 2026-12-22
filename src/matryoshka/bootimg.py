"""android boot images, first pass.

firmware is the other thing rea lists. a boot.img is not hard,
it is just undocumented-feeling: header v0-v4, vendor_boot
v3/v4 with its ramdisk table and bootconfig, avb footer, a
vbmeta with descriptors. parse those myself, sniff what the
kernel/ramdisk/dtb sections actually are, open the ramdisk
cpio (gzip/xz/bz2 via stdlib, lz4 said out loud as not
decoded) and read the props that matter. cmdline flags that
change the security story -- selinux=permissive,
verifiedbootstate=orange, debuggable -- come out as findings.

nothing here verifies avb signatures. footer/descriptors are
reported, the chain of trust is not checked, and the output
says so.
"""

from __future__ import annotations

import bz2
import gzip
import lzma
import re
import struct
from pathlib import Path

MAX_RAMDISK_ENTRIES = 20000
MAX_DECOMPRESSED = 128 * 1024 * 1024


class BootError(Exception):
    pass


def _align(n, page):
    return (n + page - 1) // page * page if page else n


def _cstr(raw):
    return raw.split(b"\0")[0].decode("utf-8", "replace")


def _os_version(value):
    if not value:
        return None
    a = value >> 25 & 0x7F
    b = value >> 18 & 0x7F
    c = value >> 11 & 0x7F
    year = (value >> 4 & 0x7F) + 2000
    month = value & 0xF
    return {"version": f"{a}.{b}.{c}",
            "patch_level": f"{year}-{month:02d}" if month else None}


def _sniff(data):
    if not data:
        return "empty"
    if data[:8] == b"ANDROID!":
        return "boot image"
    if data[:8] == b"VNDRBOOT":
        return "vendor boot image"
    if data[:4] == b"AVB0":
        return "vbmeta"
    if data[:4] == b"\xd0\x0d\xfe\xed":
        return "dtb"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if data[:6] == b"\xfd7zXZ\0":
        return "xz"
    if data[:3] == b"BZh":
        return "bzip2"
    if data[:4] == b"\x02\x21\x4c\x18":
        return "lz4 legacy"
    if data[:4] == b"\x04\x22\x4d\x18":
        return "lz4 frame"
    if data[:6] in (b"070701", b"070702"):
        return "cpio newc"
    if data[:6] == b"070707":
        return "cpio odc"
    if len(data) > 60 and data[56:60] == b"ARM\x64":
        return "arm64 Image"
    if len(data) > 0x28 and \
            struct.unpack_from("<I", data, 0x24)[0] == 0x016F2818:
        return "zImage"
    if data[:2] == b"MZ":
        return "pe/efi stub"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:4] == b"CrAU":
        return "chromeos kernel"
    return "unknown"


def _dtb_info(data):
    if len(data) < 40 or data[:4] != b"\xd0\x0d\xfe\xed":
        return None
    (magic, totalsize, off_struct, off_strings, off_rsvmap,
     version, last_comp, _boot_cpuid, size_strings,
     size_struct) = struct.unpack_from(">10I", data, 0)
    info = {"totalsize": totalsize, "version": version,
            "struct_size": size_struct,
            "strings_size": size_strings,
            "truncated": totalsize > len(data)}
    # model/compatible live in the strings block as plain text;
    # a full fdt walk is unpack's job, here just surface them
    strings = data[off_strings:off_strings + size_strings] \
        if off_strings < len(data) else b""
    words = [w.decode("utf-8", "replace")
             for w in strings.split(b"\0") if len(w) > 3]
    info["string_hints"] = words[:20]
    return info


def _parse_cpio(data):
    """newc cpio -> entries, and small text files worth reading."""
    entries, texts = [], {}
    pos, n = 0, len(data)
    while pos + 110 <= n and len(entries) < MAX_RAMDISK_ENTRIES:
        if data[pos:pos + 6] not in (b"070701", b"070702"):
            break
        try:
            fields = [int(data[pos + 6 + i * 8:
                               pos + 14 + i * 8], 16)
                      for i in range(13)]
        except ValueError:
            break
        (_ino, mode, _uid, _gid, _nlink, _mtime, filesize,
         _maj, _min, _rmaj, _rmin, namesize, _check) = fields
        name_at = pos + 110
        if namesize <= 0 or name_at + namesize > n:
            break
        name = _cstr(data[name_at:name_at + namesize])
        data_at = _align(name_at + namesize, 4)
        if data_at + filesize > n:
            break
        if name == "TRAILER!!!":
            break
        entries.append({"name": name, "size": filesize,
                        "mode": oct(mode),
                        "type": ("dir" if mode & 0o170000 == 0o040000
                                 else "symlink"
                                 if mode & 0o170000 == 0o120000
                                 else "file")})
        base = name.rsplit("/", 1)[-1]
        if base in ("prop.default", "default.prop", "build.prop") \
                and filesize <= 256 * 1024:
            texts[name] = data[data_at:data_at + filesize] \
                .decode("utf-8", "replace")
        pos = _align(data_at + filesize, 4)
    return entries, texts


def _ramdisk_info(data, limit):
    fmt = _sniff(data)
    info = {"format": fmt, "size": len(data), "entries": [],
            "entry_count": 0, "props": {}, "note": None}
    raw = None
    try:
        if fmt == "gzip":
            raw = gzip.decompress(data[:MAX_DECOMPRESSED])
        elif fmt == "xz":
            raw = lzma.decompress(data[:MAX_DECOMPRESSED])
        elif fmt == "bzip2":
            raw = bz2.decompress(data[:MAX_DECOMPRESSED])
        elif fmt == "cpio newc":
            raw = data
    except Exception as exc:            # corrupt ramdisk is data
        info["note"] = f"decompress failed: {exc}"
        return info
    if raw is None:
        if fmt.startswith("lz4"):
            info["note"] = ("lz4 ramdisk not decoded (no lz4 in "
                            "stdlib), entries not listed")
        return info
    if len(raw) > MAX_DECOMPRESSED:
        info["note"] = "decompressed ramdisk capped"
        raw = raw[:MAX_DECOMPRESSED]
    info["decompressed_size"] = len(raw)
    entries, texts = _parse_cpio(raw)
    info["entry_count"] = len(entries)
    info["entries"] = entries[:limit]
    info["init_files"] = [e["name"] for e in entries
                          if e["name"].rsplit("/", 1)[-1]
                          .startswith("init")][:20]
    info["rc_files"] = sum(1 for e in entries
                           if e["name"].endswith(".rc"))
    props = {}
    for text in texts.values():
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                props[k.strip()] = v.strip()
    interesting = {k: v for k, v in props.items()
                   if k.startswith(("ro.debuggable", "ro.secure",
                                    "ro.adb.", "ro.build.type",
                                    "ro.build.fingerprint",
                                    "ro.product.", "persist.sys.usb",
                                    "ro.boot."))}
    info["props"] = interesting
    info["props_total"] = len(props)
    return info


def _cmdline_findings(cmdline, findings):
    params = {}
    for token in cmdline.split():
        if "=" in token:
            k, v = token.split("=", 1)
            params[k] = v
        else:
            params[token] = True
    def find(sev, kind, detail):
        findings.append({"severity": sev, "kind": kind,
                         "detail": detail})
    if params.get("selinux") == "permissive":
        find("high", "selinux-permissive",
             "cmdline selinux=permissive")
    state = params.get("androidboot.verifiedbootstate")
    if state in ("orange", "red", "yellow"):
        find("high" if state != "yellow" else "medium",
             "verified-boot-state",
             f"androidboot.verifiedbootstate={state}")
    if params.get("androidboot.veritymode") in ("logging",
                                                "disabled"):
        find("medium", "verity-mode",
             "androidboot.veritymode="
             + str(params["androidboot.veritymode"]))
    if params.get("androidboot.debuggable") == "1" or \
            params.get("ro.debuggable") == "1":
        find("medium", "debuggable",
             "cmdline says debuggable")
    if "skip_initramfs" in params:
        find("info", "skip-initramfs",
             "skip_initramfs: system-as-root boot")
    if params.get("init"):
        find("info", "custom-init",
             f"init={params['init']}")
    return params


def _avb_footer(blob):
    if len(blob) < 64:
        return None
    foot = blob[-64:]
    if foot[:4] != b"AVBf":
        return None
    major, minor, orig_size, vbmeta_off, vbmeta_size = \
        struct.unpack_from(">IIQQQ", foot, 4)
    return {"version": f"{major}.{minor}",
            "original_image_size": orig_size,
            "vbmeta_offset": vbmeta_off,
            "vbmeta_size": vbmeta_size,
            "note": "footer reported, signature not verified"}


def _section(blob, name, offset, size, limit, warnings):
    if size == 0:
        return {"name": name, "offset": offset, "size": 0,
                "format": "empty"}
    if offset >= len(blob):
        warnings.append(f"{name} section starts past end of file")
        return {"name": name, "offset": offset, "size": size,
                "format": "missing", "truncated": True}
    data = blob[offset:offset + size]
    sec = {"name": name, "offset": offset, "size": size,
           "format": _sniff(data),
           "truncated": len(data) < size}
    if sec["truncated"]:
        warnings.append(f"{name} section truncated: "
                        f"{len(data)}/{size} bytes present")
    if name in ("ramdisk", "vendor_ramdisk") or \
            name.startswith("ramdisk:"):
        sec["ramdisk"] = _ramdisk_info(data, limit)
    if sec["format"] == "dtb" or name == "dtb":
        sec["dtb"] = _dtb_info(data)
    return sec


def _parse_boot(blob, name, limit):
    if len(blob) < 48:
        raise BootError("truncated boot header")
    warnings, findings = [], []
    (kernel_size, kernel_addr, ramdisk_size, ramdisk_addr,
     second_size, second_addr, tags_addr, page_size,
     header_version) = struct.unpack_from("<9I", blob, 8)
    # v0 has no header_version/os_version split worth trusting:
    # the field at 40 is header_version from v1 on, and v0/v1/v2
    # share the long header. v3+ is a different, shorter header.
    sections = []
    if header_version >= 3:
        (kernel_size, ramdisk_size, os_version, header_size) = \
            struct.unpack_from("<4I", blob, 8)
        header_version, = struct.unpack_from("<I", blob, 40)
        cmdline = _cstr(blob[44:44 + 1536])
        page_size = 4096
        signature_size = 0
        if header_version >= 4 and len(blob) >= 1584:
            signature_size, = struct.unpack_from("<I", blob, 1580)
        header = {"header_version": header_version,
                  "header_size": header_size,
                  "page_size": page_size,
                  "os_version": _os_version(os_version),
                  "signature_size": signature_size}
        off = page_size
        sections.append(_section(blob, "kernel", off,
                                 kernel_size, limit, warnings))
        off += _align(kernel_size, page_size)
        sections.append(_section(blob, "ramdisk", off,
                                 ramdisk_size, limit, warnings))
        off += _align(ramdisk_size, page_size)
        if signature_size:
            sections.append(_section(blob, "signature", off,
                                     signature_size, limit,
                                     warnings))
        kind = "init_boot" if kernel_size == 0 else "boot"
    else:
        if page_size == 0 or page_size > 65536:
            warnings.append(f"implausible page_size {page_size}, "
                            "assuming 2048")
            page_size = 2048
        os_version, = struct.unpack_from("<I", blob, 44)
        board = _cstr(blob[48:64])
        cmdline = _cstr(blob[64:64 + 512])
        extra = _cstr(blob[64 + 512 + 32:64 + 512 + 32 + 1024])
        if extra:
            cmdline = (cmdline + " " + extra).strip()
        image_id = blob[576:608].hex()
        header = {"header_version": header_version,
                  "page_size": page_size, "board": board,
                  "os_version": _os_version(os_version),
                  "kernel_addr": hex(kernel_addr),
                  "ramdisk_addr": hex(ramdisk_addr),
                  "second_addr": hex(second_addr),
                  "tags_addr": hex(tags_addr),
                  "id_sha1": image_id[:40]}
        off = page_size
        sections.append(_section(blob, "kernel", off,
                                 kernel_size, limit, warnings))
        off += _align(kernel_size, page_size)
        sections.append(_section(blob, "ramdisk", off,
                                 ramdisk_size, limit, warnings))
        off += _align(ramdisk_size, page_size)
        if second_size:
            sections.append(_section(blob, "second", off,
                                     second_size, limit, warnings))
            off += _align(second_size, page_size)
        if header_version >= 1 and len(blob) >= 1648:
            dtbo_size, dtbo_off = struct.unpack_from("<IQ", blob,
                                                     1632)
            header["header_size"], = struct.unpack_from(
                "<I", blob, 1644)
            if dtbo_size:
                sections.append(_section(
                    blob, "recovery_dtbo", dtbo_off, dtbo_size,
                    limit, warnings))
        if header_version >= 2 and len(blob) >= 1660:
            dtb_size, dtb_addr = struct.unpack_from("<IQ", blob,
                                                    1648)
            header["dtb_addr"] = hex(dtb_addr)
            if dtb_size:
                # dtb sits after recovery_dtbo in the image
                dtb_off = off
                if header_version >= 1:
                    dsz, doff = struct.unpack_from("<IQ", blob,
                                                   1632)
                    if dsz:
                        dtb_off = doff + _align(dsz, page_size)
                sections.append(_section(blob, "dtb", dtb_off,
                                         dtb_size, limit,
                                         warnings))
        kind = "boot"
        if header_version == 0:
            findings.append({
                "severity": "low", "kind": "header-v0",
                "detail": "boot header v0, pre-treble era layout"})
    params = _cmdline_findings(cmdline, findings)
    footer = _avb_footer(blob)
    if footer is None:
        findings.append({
            "severity": "medium", "kind": "no-avb-footer",
            "detail": "no AVB hash footer at end of image "
                      "(unsigned, or footer stripped)"})
    for sec in sections:
        rd = sec.get("ramdisk") or {}
        props = rd.get("props") or {}
        if props.get("ro.debuggable") == "1":
            findings.append({
                "severity": "high", "kind": "debuggable-prop",
                "detail": "ramdisk prop.default ro.debuggable=1"})
        if props.get("ro.secure") == "0":
            findings.append({
                "severity": "high", "kind": "insecure-prop",
                "detail": "ramdisk prop.default ro.secure=0"})
        if rd.get("note"):
            warnings.append(f"{sec['name']}: {rd['note']}")
    return {
        "name": name, "kind": kind, "size": len(blob),
        "header": header, "cmdline": cmdline,
        "cmdline_params": params, "sections": sections,
        "avb_footer": footer, "findings": findings,
        "warnings": warnings, "error": None,
        "note": "avb reported, not verified; ramdisk lz4 not "
                "decoded; dtb strings hinted, not walked",
    }


def _parse_vendor_boot(blob, name, limit):
    if len(blob) < 2112:
        raise BootError("truncated vendor_boot header")
    warnings, findings = [], []
    (header_version, page_size, kernel_addr, ramdisk_addr,
     ramdisk_size) = struct.unpack_from("<5I", blob, 8)
    cmdline = _cstr(blob[28:28 + 2048])
    tags_addr, = struct.unpack_from("<I", blob, 2076)
    board = _cstr(blob[2080:2096])
    header_size, dtb_size = struct.unpack_from("<II", blob, 2096)
    dtb_addr, = struct.unpack_from("<Q", blob, 2104)
    header = {"header_version": header_version,
              "page_size": page_size, "board": board,
              "kernel_addr": hex(kernel_addr),
              "ramdisk_addr": hex(ramdisk_addr),
              "tags_addr": hex(tags_addr),
              "header_size": header_size,
              "dtb_addr": hex(dtb_addr)}
    if page_size == 0 or page_size > 65536:
        warnings.append(f"implausible page_size {page_size}, "
                        "assuming 4096")
        page_size = 4096
    sections = []
    off = _align(header_size or 2112, page_size)
    ramdisk_off = off
    sections.append(_section(blob, "vendor_ramdisk", off,
                             ramdisk_size, limit, warnings))
    off += _align(ramdisk_size, page_size)
    if dtb_size:
        sections.append(_section(blob, "dtb", off, dtb_size,
                                 limit, warnings))
        off += _align(dtb_size, page_size)
    ramdisk_table = []
    bootconfig = None
    if header_version >= 4 and len(blob) >= 2128:
        (table_size, entry_num, entry_size,
         bootconfig_size) = struct.unpack_from("<4I", blob, 2112)
        header.update({
            "ramdisk_table_size": table_size,
            "ramdisk_table_entries": entry_num,
            "bootconfig_size": bootconfig_size})
        for i in range(min(entry_num, 256)):
            pos = off + i * entry_size
            if entry_size < 44 or pos + 44 > len(blob):
                warnings.append("ramdisk table entry truncated")
                break
            rsize, roff, rtype = struct.unpack_from("<3I", blob,
                                                    pos)
            rname = _cstr(blob[pos + 12:pos + 44])
            board_id = []
            if entry_size >= 108 and pos + 108 <= len(blob):
                board_id = list(struct.unpack_from(
                    "<16I", blob, pos + 44))
            types = {0: "none", 1: "platform", 2: "recovery",
                     3: "dlkm"}
            entry = {"name": rname, "size": rsize,
                     "offset": roff,
                     "type": types.get(rtype, str(rtype)),
                     "board_id": [b for b in board_id if b]}
            ramdisk_table.append(entry)
            if rsize:
                sections.append(_section(
                    blob, f"ramdisk:{rname or i}",
                    ramdisk_off + roff, rsize, limit, warnings))
        off += _align(table_size, page_size)
        if bootconfig_size:
            raw = blob[off:off + bootconfig_size]
            bootconfig = _parse_bootconfig(raw)
            if bootconfig and bootconfig.get("params"):
                _cmdline_findings(
                    " ".join(f"{k}={v}" for k, v in
                             bootconfig["params"].items()),
                    findings)
    params = _cmdline_findings(cmdline, findings)
    footer = _avb_footer(blob)
    if footer is None:
        findings.append({
            "severity": "medium", "kind": "no-avb-footer",
            "detail": "no AVB hash footer at end of image"})
    return {
        "name": name, "kind": "vendor_boot", "size": len(blob),
        "header": header, "cmdline": cmdline,
        "cmdline_params": params, "sections": sections,
        "ramdisk_table": ramdisk_table,
        "bootconfig": bootconfig,
        "avb_footer": footer, "findings": findings,
        "warnings": warnings, "error": None,
        "note": "avb reported, not verified; ramdisk lz4 not "
                "decoded",
    }


def _parse_bootconfig(raw):
    # params text, then trailer: size u32, checksum u32,
    # magic "#BOOTCONFIG\n" (12 bytes), all little-endian
    if len(raw) < 20:
        return {"params": {}, "error": "too short"}
    size, checksum = struct.unpack_from("<II", raw, len(raw) - 20)
    magic = raw[-12:]
    if magic != b"#BOOTCONFIG\n":
        return {"params": {},
                "error": "no #BOOTCONFIG trailer magic"}
    body = raw[:size] if 0 < size <= len(raw) - 20 else \
        raw[:-20]
    params = {}
    for line in body.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            params[k.strip()] = v.strip().strip('"')
    return {"params": params, "size": size,
            "checksum": hex(checksum),
            "note": "checksum reported, not verified"}


_AVB_ALGORITHMS = {0: "none", 1: "sha256_rsa2048",
                   2: "sha256_rsa4096", 3: "sha256_rsa8192",
                   4: "sha512_rsa2048", 5: "sha512_rsa4096",
                   6: "sha512_rsa8192"}


def _parse_vbmeta(blob, name, limit):
    if len(blob) < 256:
        raise BootError("truncated vbmeta header")
    warnings, findings = [], []
    fields = struct.unpack_from(">4sIIQQIQQQQQQQQQQQII48s", blob, 0)
    (_magic, major, minor, auth_size, aux_size, algorithm,
     hash_off, hash_size, sig_off, sig_size, pk_off, pk_size,
     _pkm_off, _pkm_size, desc_off, desc_size, rollback,
     flags, rollback_loc, release) = fields
    header = {
        "version": f"{major}.{minor}",
        "algorithm": _AVB_ALGORITHMS.get(algorithm,
                                         str(algorithm)),
        "authentication_block_size": auth_size,
        "auxiliary_block_size": aux_size,
        "rollback_index": rollback,
        "rollback_index_location": rollback_loc,
        "flags": flags,
        "release": _cstr(release),
        "public_key_size": pk_size,
    }
    if flags & 1:
        findings.append({
            "severity": "high", "kind": "avb-verification-disabled",
            "detail": "vbmeta flags bit0: hashtree/verification "
                      "disabled"})
    if flags & 2:
        findings.append({
            "severity": "high", "kind": "avb-verification-disabled",
            "detail": "vbmeta flags bit1: verification disabled"})
    if algorithm == 0:
        findings.append({
            "severity": "high", "kind": "avb-unsigned",
            "detail": "algorithm NONE, vbmeta is unsigned"})
    # descriptors live in the auxiliary block, after the
    # 256-byte header and the authentication block
    aux_at = 256 + auth_size
    desc_at = aux_at + desc_off
    descriptors = []
    pos, end = desc_at, min(desc_at + desc_size, len(blob))
    while pos + 16 <= end and len(descriptors) < 512:
        tag, following = struct.unpack_from(">QQ", blob, pos)
        body = blob[pos + 16:pos + 16 + following]
        entry = {"tag": tag}
        try:
            if tag == 0 and len(body) >= 16:
                ksize, vsize = struct.unpack_from(">QQ", body, 0)
                entry["kind"] = "property"
                entry["key"] = _cstr(body[16:16 + ksize])
                entry["value"] = _cstr(
                    body[16 + ksize + 1:
                         16 + ksize + 1 + vsize])
            elif tag == 1:
                entry["kind"] = "hashtree"
                if len(body) >= 72:
                    (dm_verity, image_size, tree_off, tree_size) \
                        = struct.unpack_from(">IQQQ", body, 0)
                    entry["dm_verity_version"] = dm_verity
                    entry["image_size"] = image_size
                    entry["tree_size"] = tree_size
                    # partition_name sits after the fixed
                    # hashtree fields + hash_algorithm[32]
                    entry["partition"] = _cstr(body[88:120])
            elif tag == 2:
                entry["kind"] = "hash"
                if len(body) >= 24:
                    entry["image_size"], = struct.unpack_from(
                        ">Q", body, 0)
                    entry["partition"] = _cstr(body[40:72])
            elif tag == 3 and len(body) >= 8:
                flags_c, ksize = struct.unpack_from(">II", body, 0)
                entry["kind"] = "kernel_cmdline"
                entry["flags"] = flags_c
                entry["cmdline"] = _cstr(body[8:8 + ksize])
                _cmdline_findings(entry["cmdline"], findings)
            elif tag == 4 and len(body) >= 40:
                entry["kind"] = "chain_partition"
                entry["rollback_index_location"], = \
                    struct.unpack_from(">I", body, 0)
                entry["partition"] = _cstr(body[4:36])
            else:
                entry["kind"] = f"tag-{tag}"
        except (struct.error, IndexError):
            entry["error"] = "descriptor body truncated"
        descriptors.append(entry)
        step = 16 + ((following + 15) // 16 * 16)
        if step <= 0:
            break
        pos += step
    if desc_size and not descriptors:
        warnings.append("descriptor block present but none parsed")
    return {
        "name": name, "kind": "vbmeta", "size": len(blob),
        "header": header, "descriptors": descriptors[:limit],
        "descriptor_count": len(descriptors),
        "findings": findings, "warnings": warnings,
        "error": None,
        "note": "descriptors reported, signatures and hash "
                "trees not verified",
    }


def analyze_boot(path, limit=100):
    p = Path(path)
    return parse_boot(p.read_bytes(), p.name, limit=limit)


def parse_boot(blob, name="boot.img", limit=100):
    if blob[:8] == b"ANDROID!":
        return _parse_boot(blob, name, limit)
    if blob[:8] == b"VNDRBOOT":
        return _parse_vendor_boot(blob, name, limit)
    if blob[:4] == b"AVB0":
        return _parse_vbmeta(blob, name, limit)
    raise BootError(
        "no ANDROID!/VNDRBOOT/AVB0 magic, not a boot, "
        "vendor_boot or vbmeta image")
