import datetime
import io
import plistlib
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from matryoshka.formats import (  # noqa: E402
    FormatsError, analyze_js, bundle_info, elf_strings, inspect_ipa,
    inspect_target, list_native, parse_arsc, parse_elf, parse_macho,
    parse_pcap, parse_pe, read_resources,
)

# ------------------------------------------------------------- elf builder
# hand rolled, just enough elf64 for the parser to chew on. vaddr==offset
# everywhere, one PT_LOAD covering the file, one PT_DYNAMIC.

SYMBOLS = [
    # name, bind, type, shndx, size, visibility
    ("", 0, 0, 0, 0, 0),
    ("printf", 1, 2, 0, 0, 0),                      # import
    ("Java_com_x_Main_run", 1, 2, 1, 42, 0),        # jni export
    ("JNI_OnLoad", 1, 2, 1, 16, 0),
    ("helper_local", 0, 2, 1, 8, 0),                # not exported
    ("weak_thing", 2, 1, 1, 4, 0),                  # weak object export
    ("hidden_thing", 1, 2, 1, 8, 2),                # hidden, no export
]
NEEDED = ["liblog.so", "libc.so"]
SONAME = "libx.so"


def _align(n, a):
    return (n + a - 1) // a * a


def make_elf64(gnu_hash=False, sections=True, machine=183):
    dynstr = b"\x00"
    str_off = {}
    for s in NEEDED + [SONAME] + [s[0] for s in SYMBOLS if s[0]]:
        if s not in str_off:
            str_off[s] = len(dynstr)
            dynstr += s.encode() + b"\x00"
    shstr = b"\x00.dynsym\x00.dynstr\x00.dynamic\x00.hash\x00.shstrtab\x00"
    sh_name = {n: shstr.index(n.encode())
               for n in (".dynsym", ".dynstr", ".dynamic", ".hash",
                          ".shstrtab")}

    ehdr_size, phdr_size, n_phdr = 64, 56, 2
    dynstr_off = ehdr_size + phdr_size * n_phdr
    hash_off = _align(dynstr_off + len(dynstr), 8)
    if gnu_hash:
        # nbuckets, symoffset, bloom_size, shift + bloom + bucket + chain
        chain = []
        for i in range(1, len(SYMBOLS)):
            v = i * 2
            if i == len(SYMBOLS) - 1:
                v |= 1
            chain.append(v)
        hash_blob = struct.pack("<IIII", 1, 1, 1, 5) + b"\x00" * 8 \
            + struct.pack("<I", 1) + struct.pack(f"<{len(chain)}I", *chain)
    else:
        hash_blob = struct.pack("<II", 1, len(SYMBOLS)) + b"\x00" * 8
    dynsym_off = _align(hash_off + len(hash_blob), 8)
    dynsym = b""
    for i, (nm, bind, typ, shndx, size, vis) in enumerate(SYMBOLS):
        dynsym += struct.pack(
            "<IBBHQQ", str_off.get(nm, 0), (bind << 4) | typ, vis, shndx,
            0x1000 + i * 16 if shndx else 0, size)
    dynamic_off = dynsym_off + len(dynsym)
    dyn_entries = [(1, str_off[n]) for n in NEEDED]
    dyn_entries += [(14, str_off[SONAME]),
                    (0x6FFFFEF5 if gnu_hash else 4, hash_off),
                    (5, dynstr_off), (6, dynsym_off),
                    (10, len(dynstr)), (11, 24), (0, 0)]
    dynamic = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)
    shstr_off = dynamic_off + len(dynamic)
    shoff = _align(shstr_off + len(shstr), 8) if sections else 0
    n_shdr = 6 if sections else 0
    total = (shoff + n_shdr * 64) if sections else shstr_off + len(shstr)

    blob = bytearray(total)
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    blob[0:64] = ident + struct.pack(
        "<HHIQQQIHHHHHH", 3, machine, 1, 0x1234, ehdr_size, shoff, 0,
        ehdr_size, phdr_size, n_phdr, 64 if sections else 0, n_shdr,
        5 if sections else 0)
    # PT_LOAD then PT_DYNAMIC
    blob[64:120] = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total, total,
                               0x1000)
    blob[120:176] = struct.pack("<IIQQQQQQ", 2, 4, dynamic_off,
                                dynamic_off, dynamic_off, len(dynamic),
                                len(dynamic), 8)
    blob[dynstr_off:dynstr_off + len(dynstr)] = dynstr
    blob[hash_off:hash_off + len(hash_blob)] = hash_blob
    blob[dynsym_off:dynsym_off + len(dynsym)] = dynsym
    blob[dynamic_off:dynamic_off + len(dynamic)] = dynamic
    blob[shstr_off:shstr_off + len(shstr)] = shstr
    if sections:
        def shdr(name, typ, flags, addr, off, size, link, info, entsize):
            return struct.pack("<IIQQQQIIQQ", sh_name.get(name, 0), typ,
                               flags, addr, off, size, link, info, 8, entsize)
        shdrs = [
            bytes(64),
            shdr(".dynsym", 11, 2, dynsym_off, dynsym_off, len(dynsym),
                 2, 1, 24),
            shdr(".dynstr", 3, 2, dynstr_off, dynstr_off, len(dynstr),
                 0, 0, 0),
            shdr(".dynamic", 6, 3, dynamic_off, dynamic_off, len(dynamic),
                 2, 0, 16),
            shdr(".hash", 5, 2, hash_off, hash_off, len(hash_blob),
                 1, 0, 4),
            shdr(".shstrtab", 3, 0, 0, shstr_off, len(shstr), 0, 0, 0),
        ]
        for i, s in enumerate(shdrs):
            blob[shoff + i * 64:shoff + (i + 1) * 64] = s
    return bytes(blob)


def make_elf32(machine=40, big_endian=False, e_type=1):
    pre = ">" if big_endian else "<"
    ident = b"\x7fELF" + bytes([1, 2 if big_endian else 1, 1, 0]) \
        + b"\x00" * 8
    return ident + struct.pack(pre + "HHIIIIIHHHHHH", e_type, machine, 1,
                               0x8000, 0, 0, 0, 52, 32, 0, 40, 0, 0)


# ------------------------------------------------------------ arsc builder

def _pad4(b):
    return b + b"\x00" * (-len(b) % 4)


def string_pool(strings, utf8=True):
    data, offsets = b"", []
    for s in strings:
        offsets.append(len(data))
        if utf8:
            raw = s.encode()
            assert len(s) < 128 and len(raw) < 128
            data += bytes([len(s), len(raw)]) + raw + b"\x00"
        else:
            data += struct.pack("<H", len(s)) + s.encode("utf-16-le") \
                + b"\x00\x00"
    header_size = 28
    size = header_size + 4 * len(strings) + len(data)
    out = struct.pack("<HHIIIIII", 0x0001, header_size, _align(size, 4),
                      len(strings), 0, 0x100 if utf8 else 0,
                      header_size + 4 * len(strings), 0)
    out += b"".join(struct.pack("<I", o) for o in offsets) + data
    return _pad4(out)


def _chunk(ctype, header_extra, body):
    header_size = 8 + len(header_extra)
    size = header_size + len(body)
    return _pad4(struct.pack("<HHI", ctype, header_size, _align(size, 4))
                 + header_extra + body)


def _config(lang=b"en", country=b"US"):
    cfg = struct.pack("<IHH", 36, 0, 0) + lang + country
    return cfg + b"\x00" * (36 - len(cfg))


def type_chunk(tid, entries, entry_count=None, lang=b"en", country=b"US",
               sparse=False):
    # entries: {index: (key_idx, dtype, data)}
    if entry_count is None:
        entry_count = max(entries) + 1 if entries else 0
    blobs, rel = {}, 0
    for idx in sorted(entries):
        key, dtype, data = entries[idx]
        blobs[idx] = (rel, struct.pack("<HHI", 8, 0, key)
                      + struct.pack("<HBBI", 8, 0, dtype, data))
        rel += 16
    header_size = 8 + 12 + 36
    if sparse:
        offsets = b"".join(struct.pack("<HH", idx, blobs[idx][0] // 4)
                           for idx in sorted(entries))
        n_offsets = len(entries)
    else:
        offsets = b"".join(
            struct.pack("<I", blobs[i][0]) if i in blobs
            else struct.pack("<I", 0xFFFFFFFF)
            for i in range(entry_count))
        n_offsets = entry_count
    entries_start = header_size + len(offsets)
    extra = struct.pack("<BBHII", tid, 0x01 if sparse else 0, 0,
                        n_offsets, entries_start) + _config(lang, country)
    body = offsets + b"".join(blobs[i][1] for i in sorted(entries))
    return _chunk(0x0201, extra, body)


def make_arsc():
    global_pool = string_pool(["hello app", "second string"], utf8=False)
    type_pool = string_pool(["string", "bool", "integer"])
    key_pool = string_pool(["app_name", "subtitle", "enabled", "count",
                            "link"])
    specs = b"".join(
        _chunk(0x0202, struct.pack("<BBHI", tid, 0, 0, n), b"\x00" * (4 * n))
        for tid, n in ((1, 2), (2, 1), (3, 2)))
    types = b"".join([
        type_chunk(1, {0: (0, 0x03, 0), 1: (1, 0x03, 1)}),
        # same type again under another locale, like real arsc files
        type_chunk(1, {0: (0, 0x03, 1)}, lang=b"fr", country=b"FR"),
        type_chunk(2, {0: (2, 0x12, 1)}),
        type_chunk(3, {0: (3, 0x10, (-5) & 0xFFFFFFFF),
                       1: (4, 0x01, 0x7F010000)}),
    ])
    body = type_pool + key_pool + specs + types
    name = "com.example.app".encode("utf-16-le")
    name += b"\x00" * (256 - len(name))
    extra = struct.pack("<I", 0x7F) + name + struct.pack(
        "<IIIII", 288, 0, 288 + len(type_pool), 0, 0)
    package = _chunk(0x0200, extra, body)
    total = 12 + len(global_pool) + len(package)
    header = struct.pack("<HHII", 0x0002, 12, total, 1)
    return header + global_pool + package


# ------------------------------------------------------------ axml builder

def make_axml(package="com.example.app"):
    strings = ["manifest", "package", package, "versionCode",
               "versionName", "1.0"]
    pool = string_pool(strings)
    # start element: node header + attrExt + 3 attrs
    attrs = b""
    for name_idx, raw_idx, dtype, data in (
            (1, 2, 0x03, 2),                 # package
            (3, 0xFFFFFFFF, 0x10, 7),        # versionCode
            (4, 5, 0x03, 5)):                # versionName
        attrs += struct.pack("<IIIHBBI", 0xFFFFFFFF, name_idx, raw_idx,
                             8, 0, dtype, data)
    extra = struct.pack("<II", 0, 0)  # line, comment
    attr_ext = struct.pack("<IIHHHHHH", 0xFFFFFFFF, 0, 20, 20, 3, 0, 0, 0)
    element = _chunk(0x0102, extra, attr_ext + attrs)
    total = 8 + len(pool) + len(element)
    return struct.pack("<HHI", 0x0003, 8, total) + pool + element


FAKE_DEX = b"dex\n035\x00" + b"\x00" * 100


def make_apk_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", make_axml())
        zf.writestr("classes.dex", FAKE_DEX)
        zf.writestr("classes2.dex", FAKE_DEX)
        zf.writestr("lib/arm64-v8a/libx.so", make_elf64())
        zf.writestr("lib/armeabi-v7a/liby.so", make_elf32())
        zf.writestr("lib/arm64-v8a/libbroken.so", b"not an elf at all....")
        zf.writestr("resources.arsc", make_arsc())
        zf.writestr("assets/data.txt", "hi")
    return buf.getvalue()


def make_aab_bytes():
    buf = io.BytesIO()
    proto_manifest = b"\x0a\x0fcom.example.aab\x12\x05hello\x1a\x03app"
    resources_pb = b"\x0a\x08app_name\x12\x09hello app\x1a\x07enabled"
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("BundleConfig.pb", b"\x08\x01")
        zf.writestr("base/manifest/AndroidManifest.xml", proto_manifest)
        zf.writestr("base/dex/classes.dex", FAKE_DEX)
        zf.writestr("base/lib/arm64-v8a/libx.so", make_elf64())
        zf.writestr("base/resources.pb", resources_pb)
        zf.writestr("base/assets/note.txt", "x")
        zf.writestr("feature1/manifest/AndroidManifest.xml", proto_manifest)
        zf.writestr("feature1/dex/classes.dex", FAKE_DEX)
    return buf.getvalue()


class ElfTest(unittest.TestCase):
    def test_elf64_arm64(self):
        info = parse_elf(make_elf64(), name="libx.so")
        self.assertEqual(info["name"], "libx.so")
        self.assertEqual(info["arch"], "arm64")
        self.assertEqual(info["bits"], 64)
        self.assertEqual(info["endian"], "little")
        self.assertEqual(info["type"], "shared")
        self.assertEqual(info["entry"], 0x1234)
        self.assertEqual(info["soname"], "libx.so")
        self.assertEqual(info["needed"], NEEDED)
        self.assertEqual(info["jni"], ["Java_com_x_Main_run", "JNI_OnLoad"])
        self.assertIn("Java_com_x_Main_run", info["exports"])
        self.assertIn("weak_thing", info["exports"])
        self.assertNotIn("helper_local", info["exports"])
        self.assertNotIn("hidden_thing", info["exports"])
        self.assertEqual(info["imports"], ["printf"])
        by_name = {s["name"]: s for s in info["symbols"]}
        self.assertEqual(by_name["Java_com_x_Main_run"]["size"], 42)
        self.assertTrue(by_name["Java_com_x_Main_run"]["defined"])
        self.assertFalse(by_name["printf"]["defined"])
        self.assertEqual(by_name["printf"]["bind"], "global")
        self.assertEqual(by_name["printf"]["type"], "func")
        self.assertGreater(info["strings_count"], 0)

    def test_gnu_hash_count_no_sections(self):
        # no sections, no DT_HASH: count has to come from gnu hash chain
        info = parse_elf(make_elf64(gnu_hash=True, sections=False))
        names = [s["name"] for s in info["symbols"]]
        self.assertEqual(len(names), len(SYMBOLS) - 1)
        self.assertIn("hidden_thing", names)

    def test_elf32_arm_and_mips_be(self):
        arm = parse_elf(make_elf32(machine=40))
        self.assertEqual((arm["arch"], arm["bits"], arm["type"]),
                         ("arm", 32, "rel"))
        mips = parse_elf(make_elf32(machine=8, big_endian=True, e_type=2))
        self.assertEqual((mips["arch"], mips["endian"], mips["type"]),
                         ("mips", "big", "exec"))
        self.assertEqual(mips["symbols"], [])

    def test_bad_elf(self):
        for blob in (b"", b"nope, not elf, move along please......",
                     b"\x7fELF" + b"\x02\x01" + b"\x00" * 10,
                     b"\x7fELF" + bytes([9, 1]) + b"\x00" * 60):
            with self.assertRaises(FormatsError):
                parse_elf(blob)
        # FormatsError is a ValueError, callers can catch either
        with self.assertRaises(ValueError):
            parse_elf(b"junk junk junk junk junk junk junk junk junk junk")

    def test_truncated_tables_dont_crash(self):
        blob = make_elf64()[:200]  # header + phdrs, tables cut off
        info = parse_elf(blob)
        self.assertEqual(info["arch"], "arm64")

    def test_strings(self):
        blob = (b"\x00\x01hello world\x00hello world\x00"
                + "wide text here".encode("utf-16-le") + b"\x00\x00"
                + b"ab\x00https://example.com/x\x00")
        out = elf_strings(blob)
        self.assertIn("hello world", out)
        self.assertIn("wide text here", out)
        self.assertIn("https://example.com/x", out)
        self.assertEqual(out.count("hello world"), 1)  # deduped
        self.assertNotIn("ab", out)                    # under min_len
        self.assertEqual(elf_strings(blob, pattern="https"),
                         ["https://example.com/x"])
        self.assertEqual(len(elf_strings(blob, limit=1)), 1)
        self.assertEqual(elf_strings(blob, limit=0), [])


class ArscTest(unittest.TestCase):
    def test_parse(self):
        info = parse_arsc(make_arsc())
        self.assertEqual(info["strings_count"], 2)
        self.assertEqual(len(info["packages"]), 1)
        pkg = info["packages"][0]
        self.assertEqual((pkg["id"], pkg["name"]), (0x7F, "com.example.app"))
        self.assertEqual(pkg["type_count"], 3)
        self.assertEqual(pkg["entry_count"], 5)  # distinct, fr dup aside
        types = {t["name"]: t for t in info["types"]}
        self.assertEqual(types["string"]["entry_count"], 2)
        self.assertEqual(types["bool"]["id"], 2)
        self.assertEqual(info["entries_count"], 5)
        self.assertEqual(info["locales"], ["en-US", "fr-FR"])
        self.assertEqual(info["configs_count"], 4)
        by_name = {}
        for e in info["entries"]:
            by_name.setdefault(e["name"], e)
        self.assertEqual(by_name["app_name"]["value"], "hello app")
        self.assertEqual(by_name["app_name"]["id"], 0x7F010000)
        self.assertEqual(by_name["app_name"]["type"], "string")
        self.assertEqual(by_name["app_name"]["package"], "com.example.app")
        self.assertEqual(by_name["enabled"]["value"], True)
        self.assertEqual(by_name["count"]["value"], -5)
        self.assertEqual(by_name["link"]["value"], "@0x7f010000")
        fr = [e for e in info["entries"] if e["locale"] == "fr-FR"]
        self.assertEqual(fr[0]["value"], "second string")

    def test_sparse_type(self):
        # rebuild with one sparse type chunk, entry at index 5
        global_pool = string_pool(["v"], utf8=False)
        type_pool = string_pool(["string"])
        key_pool = string_pool(["only"])
        types = type_chunk(1, {5: (0, 0x03, 0)}, sparse=True)
        body = type_pool + key_pool + types
        name = "com.x".encode("utf-16-le")
        name += b"\x00" * (256 - len(name))
        extra = struct.pack("<I", 0x7F) + name + struct.pack(
            "<IIIII", 288, 0, 288 + len(type_pool), 0, 0)
        package = _chunk(0x0200, extra, body)
        blob = struct.pack("<HHII", 0x0002, 12,
                           12 + len(global_pool) + len(package), 1) \
            + global_pool + package
        info = parse_arsc(blob)
        self.assertEqual(info["entries_count"], 1)
        self.assertEqual(info["entries"][0]["index"], 5)
        self.assertEqual(info["entries"][0]["id"], 0x7F010005)
        self.assertEqual(info["entries"][0]["value"], "v")

    def test_bad_arsc(self):
        for blob in (b"", b"\x03\x00\x08\x00" + b"\x00" * 20,
                     b"definitely not arsc........"):
            with self.assertRaises(FormatsError):
                parse_arsc(blob)


class BundleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, data):
        p = self.dir / name
        p.write_bytes(data)
        return p

    def test_apk(self):
        p = self.write("app.apk", make_apk_bytes())
        info = bundle_info(p)
        self.assertEqual(info["kind"], "apk")
        self.assertEqual(info["dex"], ["classes.dex", "classes2.dex"])
        archs = {n["path"]: n["arch"] for n in info["native"]}
        self.assertEqual(archs["lib/arm64-v8a/libx.so"], "arm64")
        self.assertEqual(archs["lib/armeabi-v7a/liby.so"], "arm")
        self.assertEqual(info["manifest"]["package"], "com.example.app")
        self.assertEqual(info["manifest"]["version_code"], 7)
        self.assertEqual(info["manifest"]["format"], "axml")
        self.assertEqual(info["resources"]["entries_count"], 5)
        self.assertEqual(info["resources"]["package_count"], 1)
        self.assertEqual(info["assets"], ["assets/data.txt"])
        self.assertEqual(info["entries_count"], 8)
        self.assertGreater(info["total_size"], 0)
        self.assertEqual(inspect_target(p)["kind"], "apk")

    def test_aab(self):
        p = self.write("app.aab", make_aab_bytes())
        info = bundle_info(p)
        self.assertEqual(info["kind"], "aab")
        self.assertEqual(info["modules"], ["base", "feature1"])
        self.assertIn("base/dex/classes.dex", info["dex"])
        self.assertEqual(info["native"][0]["path"],
                         "base/lib/arm64-v8a/libx.so")
        self.assertEqual(info["native"][0]["arch"], "arm64")
        self.assertTrue(info["resources"])
        self.assertEqual(info["resources_path"], "base/resources.pb")
        self.assertEqual(info["manifest"]["format"], "protobuf")
        self.assertEqual(info["manifest"]["package"], "com.example.aab")
        self.assertIn("hello", info["manifest"]["strings"])

    def test_xapk_and_apks(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("manifest.json", "{}")
            zf.writestr("base.apk", make_apk_bytes())
        p = self.write("app.xapk", buf.getvalue())
        info = bundle_info(p)
        self.assertEqual(info["kind"], "xapk")
        self.assertEqual(info["modules"], ["base.apk"])
        self.assertIn("base.apk!/classes.dex", info["dex"])
        self.assertEqual(info["manifest"]["package"], "com.example.app")

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("toc.pb", b"\x08\x01")
            zf.writestr("base-master.apk", make_apk_bytes())
        p = self.write("app.apks", buf.getvalue())
        self.assertEqual(bundle_info(p)["kind"], "apks")

    def test_plain_zip_dex_so_arsc(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("readme.txt", "hi")
        self.assertEqual(bundle_info(self.write("x.zip", buf.getvalue()))
                         ["kind"], "zip")
        self.assertEqual(bundle_info(self.write("classes.dex", FAKE_DEX))
                         ["kind"], "dex")
        so = bundle_info(self.write("libx.so", make_elf64()))
        self.assertEqual(so["kind"], "so")
        self.assertEqual(so["native"][0]["arch"], "arm64")
        arsc = bundle_info(self.write("resources.arsc", make_arsc()))
        self.assertEqual(arsc["kind"], "arsc")
        self.assertEqual(arsc["resources"]["strings_count"], 2)

    def test_dir(self):
        root = self.dir / "extracted"
        (root / "lib" / "arm64-v8a").mkdir(parents=True)
        (root / "assets").mkdir()
        (root / "AndroidManifest.xml").write_bytes(make_axml())
        (root / "classes.dex").write_bytes(FAKE_DEX)
        (root / "lib" / "arm64-v8a" / "libx.so").write_bytes(make_elf64())
        (root / "resources.arsc").write_bytes(make_arsc())
        (root / "assets" / "a.txt").write_text("hi")
        info = bundle_info(root)
        self.assertEqual(info["kind"], "dir")
        self.assertEqual(info["dex"], ["classes.dex"])
        self.assertEqual(info["native"][0]["arch"], "arm64")
        self.assertEqual(info["manifest"]["package"], "com.example.app")
        self.assertEqual(info["entries_count"], 5)

    def test_bad_targets(self):
        with self.assertRaises(FormatsError):
            bundle_info(self.dir / "missing.apk")
        fake = self.write("fake.apk", b"this is not a zip, sorry........")
        with self.assertRaises(FormatsError):
            bundle_info(fake)

    def test_list_native(self):
        apk = self.write("app.apk", make_apk_bytes())
        libs = list_native(apk)
        by_path = {lib["path"]: lib for lib in libs}
        good = by_path["lib/arm64-v8a/libx.so"]
        self.assertEqual(good["arch"], "arm64")
        self.assertEqual(good["soname"], "libx.so")
        self.assertIn("Java_com_x_Main_run", good["jni"])
        self.assertIn("error", by_path["lib/arm64-v8a/libbroken.so"])
        self.assertEqual(by_path["lib/armeabi-v7a/liby.so"]["arch"], "arm")

        aab = self.write("app.aab", make_aab_bytes())
        self.assertEqual(list_native(aab)[0]["path"],
                         "base/lib/arm64-v8a/libx.so")

        so = self.write("libx.so", make_elf64())
        self.assertEqual(list_native(so)[0]["arch"], "arm64")
        bad = self.write("bad.so", b"junk junk junk junk junk junk junk")
        with self.assertRaises(FormatsError):
            list_native(bad)

        root = self.dir / "libs"
        (root / "arm64-v8a").mkdir(parents=True)
        (root / "arm64-v8a" / "libx.so").write_bytes(make_elf64())
        self.assertEqual(list_native(root)[0]["path"], "arm64-v8a/libx.so")

    def test_read_resources(self):
        apk = self.write("app.apk", make_apk_bytes())
        res = read_resources(apk)
        self.assertEqual(res["kind"], "arsc")
        self.assertEqual(res["entries_count"], 5)

        aab = self.write("app.aab", make_aab_bytes())
        res = read_resources(aab)
        self.assertEqual(res["kind"], "protobuf")
        self.assertIn("app_name", res["strings"])
        self.assertIn("hello app", res["strings"])

        arsc = self.write("resources.arsc", make_arsc())
        self.assertEqual(read_resources(arsc)["packages"][0]["id"], 0x7F)

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("classes.dex", FAKE_DEX)
        bare = self.write("bare.apk", buf.getvalue())
        with self.assertRaises(FormatsError):
            read_resources(bare)




# ----------------------------------------------------------- mach-o builder

def _pad8(b):
    return b + b"\x00" * (-len(b) % 8)


def _dylib_cmd(cmd, name):
    raw = _pad8(name.encode() + b"\x00")
    return struct.pack("<IIIIII", cmd, 24 + len(raw), 24, 2, 0x10000,
                       0x10000) + raw


def make_macho64(cpu=0x0100000C):
    strtab = b"\x00_main\x00_printf\x00_local\x00"
    str_off = {"_main": 1, "_printf": 7, "_local": 15}
    symbols = b"".join([
        struct.pack("<IBBHQ", str_off["_main"], 0x0F, 1, 0, 0x1000),
        struct.pack("<IBBHQ", str_off["_printf"], 0x01, 0, 0, 0),
        struct.pack("<IBBHQ", str_off["_local"], 0x0E, 1, 0, 0x1010),
    ])
    # commands first with placeholder symtab offsets, fix up after
    seg_text = struct.pack(
        "<II16sQQQQIIII", 0x19, 72 + 80, b"__TEXT", 0, 0x4000, 0,
        0x4000, 7, 5, 1, 0) + struct.pack(
        "<16s16sQQIIIIIIII", b"__text", b"__TEXT", 0x1000, 0x100, 0x100,
        2, 0, 0, 0x80000400, 0, 0, 0)
    seg_data = struct.pack(
        "<II16sQQQQIIII", 0x19, 72, b"__DATA", 0x4000, 0x4000, 0x4000,
        0x100, 3, 3, 0, 0)
    uuid_cmd = struct.pack("<II", 0x1B, 24) + bytes(range(16))
    rpath_cmd = struct.pack("<III", 0x8000001C, 12 + len(_pad8(
        b"@executable_path/Frameworks\x00")), 12) + _pad8(
        b"@executable_path/Frameworks\x00")
    main_cmd = struct.pack("<IIQQ", 0x80000028, 24, 0x100, 0)
    cmds = [seg_text, seg_data,
            _dylib_cmd(0xC, "/usr/lib/libSystem.B.dylib"),
            _dylib_cmd(0x80000018, "@rpath/Foo.framework/Foo"),
            _dylib_cmd(0xD, "@rpath/libx.dylib"),
            uuid_cmd, rpath_cmd, main_cmd]
    symtab_cmd_size = 24
    header_size = 32
    cmds_size = sum(len(c) for c in cmds) + symtab_cmd_size
    symoff = header_size + cmds_size
    stroff = symoff + len(symbols)
    symtab_cmd = struct.pack("<IIIIII", 0x2, symtab_cmd_size, symoff, 3,
                             stroff, len(strtab))
    cmds.append(symtab_cmd)
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, cpu, 0, 6, len(cmds),
                         cmds_size, 0x200085, 0)
    # magic as little-endian u32 lands as cf fa ed fe on disk, good
    return header + b"".join(cmds) + symbols + strtab


def make_macho32():
    cmds = _dylib_cmd(0xC, "/usr/lib/libSystem.B.dylib")
    header = struct.pack("<IIIIIII", 0xFEEDFACE, 12, 9, 2, 1, len(cmds), 0)
    return header + cmds


def make_fat():
    arm = make_macho64(cpu=0x0100000C)
    x64 = make_macho64(cpu=0x01000007)
    header_size = 8 + 2 * 20
    arm_off = _align(header_size, 8)
    x64_off = _align(arm_off + len(arm), 8)
    blob = bytearray(x64_off + len(x64))
    blob[0:8] = struct.pack(">II", 0xCAFEBABE, 2)
    blob[8:28] = struct.pack(">IIIII", 0x0100000C, 0, arm_off, len(arm), 3)
    blob[28:48] = struct.pack(">IIIII", 0x01000007, 3, x64_off, len(x64), 3)
    blob[arm_off:arm_off + len(arm)] = arm
    blob[x64_off:x64_off + len(x64)] = x64
    return bytes(blob)


class MachoTest(unittest.TestCase):
    def test_macho64(self):
        info = parse_macho(make_macho64(), name="libx.dylib")
        self.assertEqual(info["arch"], "arm64")
        self.assertEqual(info["bits"], 64)
        self.assertEqual(info["type"], "dylib")
        self.assertFalse(info["fat"])
        self.assertIn("/usr/lib/libSystem.B.dylib", info["dylibs"])
        self.assertIn("@rpath/Foo.framework/Foo", info["dylibs"])
        self.assertEqual(info["install_name"], "@rpath/libx.dylib")
        self.assertEqual(info["rpaths"], ["@executable_path/Frameworks"])
        self.assertEqual(info["uuid"],
                         "00010203-0405-0607-0809-0a0b0c0d0e0f")
        self.assertEqual(info["entry"], 0x100)
        seg_names = [s["name"] for s in info["segments"]]
        self.assertEqual(seg_names, ["__TEXT", "__DATA"])
        self.assertEqual(info["sections"][0]["name"], "__text")
        self.assertIn("LC_SEGMENT_64", info["load_commands"])
        self.assertEqual(info["exports"], ["_main"])
        self.assertEqual(info["imports"], ["_printf"])
        self.assertGreater(info["strings_count"], 0)

    def test_macho32_and_fat(self):
        info = parse_macho(make_macho32())
        self.assertEqual((info["arch"], info["bits"], info["type"]),
                         ("arm", 32, "exec"))
        fat = parse_macho(make_fat())
        self.assertTrue(fat["fat"])
        self.assertEqual(fat["arches"], ["arm64", "x86_64"])
        self.assertEqual(len(fat["slices"]), 2)
        self.assertIn("/usr/lib/libSystem.B.dylib", fat["dylibs"])

    def test_bad_macho(self):
        for blob in (b"", b"\x7fELF" + b"\x00" * 60, b"junk" * 20):
            with self.assertRaises(FormatsError):
                parse_macho(blob)


# -------------------------------------------------- code signature builder

def _cs_blob(magic, body):
    return struct.pack(">II", magic, 8 + len(body)) + body


def _code_directory(ident=b"com.example.app", team=b"ABCDE12345",
                    hash_type=2, hash_size=32, flags=0x10302,
                    n_code=3, n_special=2):
    # version 0x20400 header: base 44 + scatter + team offset +
    # spare3/codeLimit64 + exec segment triple = 88 bytes, then
    # ident, team, special-slot hashes, code-slot hashes.
    ident_off = 88
    team_off = ident_off + len(ident) + 1
    hash_off = team_off + len(team) + 1 + n_special * hash_size
    total = hash_off + n_code * hash_size
    blob = bytearray(total)
    struct.pack_into(">IIIIIIIII", blob, 0, 0xFADE0C02, total,
                     0x20400, flags, hash_off, ident_off, n_special,
                     n_code, 0x8000)
    struct.pack_into(">BBBB", blob, 36, hash_size, hash_type, 0, 14)
    struct.pack_into(">I", blob, 48, team_off)
    struct.pack_into(">Q", blob, 80, 1)  # exec seg flags: main binary
    blob[ident_off:ident_off + len(ident)] = ident
    blob[team_off:team_off + len(team)] = team
    return bytes(blob)


def make_signed_macho(flags=0x10302):
    entitlements = plistlib.dumps({
        "application-identifier": "ABCDE12345.com.example.app",
        "com.apple.developer.team-identifier": "ABCDE12345",
        "get-task-allow": True,
        "keychain-access-groups": ["ABCDE12345.com.example.app"],
    })
    blobs = [
        (0, _code_directory(flags=flags)),
        (2, _cs_blob(0xFADE0C01,
                     b"\x00\x00\x00\x06com.example.app\x00"
                     b"anchor apple generic\x00")),
        (5, _cs_blob(0xFADE7171, entitlements)),
        (7, _cs_blob(0xFADE7172, b"\x30\x0c\x02\x01\x01\x04\x07"
                                 b"derjunk")),
        (0x1000, _code_directory(hash_type=1, hash_size=20,
                                 flags=0x2)),
        (0x10000, _cs_blob(0xFADE0B01,
                           b"\x30\x82\x01\x00" + bytes.fromhex(
                               "06092a864886f70d010702") + b"cmsjunk")),
    ]
    index_size = 12 + 8 * len(blobs)
    offsets, pos = [], index_size
    for _slot, blob in blobs:
        offsets.append(pos)
        pos += len(blob)
    superblob = struct.pack(">III", 0xFADE0CC0, pos, len(blobs))
    superblob += b"".join(struct.pack(">II", slot, off)
                           for (slot, _b), off in zip(blobs, offsets))
    superblob += b"".join(b for _s, b in blobs)

    seg = struct.pack("<II16sQQQQIIII", 0x19, 72, b"__TEXT", 0,
                      0x4000, 0, 0x4000, 7, 5, 0, 0)
    sig_off = 0x400
    sig_cmd = struct.pack("<IIII", 0x1D, 16, sig_off, len(superblob))
    cmds = seg + sig_cmd
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2,
                         2, len(cmds), 0x200085, 0)
    blob = bytearray(sig_off + len(superblob))
    blob[0:32] = header
    blob[32:32 + len(cmds)] = cmds
    blob[sig_off:] = superblob
    return bytes(blob)


class CodeSignatureTest(unittest.TestCase):
    def test_signed_macho(self):
        info = parse_macho(make_signed_macho(), name="Test")
        self.assertIn("LC_CODE_SIGNATURE", info["load_commands"])
        sig = info["code_signature"]
        self.assertTrue(sig["present"])
        self.assertFalse(sig["verified"])
        self.assertTrue(sig["adhoc"])
        self.assertEqual(sig["blob_count"], 6)
        cd = sig["code_directory"]
        self.assertEqual(cd["ident"], "com.example.app")
        self.assertEqual(cd["team_id"], "ABCDE12345")
        self.assertEqual(cd["hash_type_name"], "sha256")
        self.assertEqual(cd["hash_size"], 32)
        self.assertEqual(cd["page_size"], 16384)
        self.assertEqual(cd["n_code_slots"], 3)
        self.assertEqual(cd["n_special_slots"], 2)
        self.assertIn("adhoc", cd["flag_names"])
        self.assertIn("runtime", cd["flag_names"])
        self.assertTrue(cd["runtime"])
        alt = sig["alternate_code_directories"]
        self.assertEqual(len(alt), 1)
        self.assertEqual(alt[0]["hash_type_name"], "sha1")
        ent = sig["entitlements"]
        self.assertEqual(ent["application-identifier"],
                         "ABCDE12345.com.example.app")
        self.assertTrue(ent["get-task-allow"])
        self.assertEqual(ent["keychain-access-groups"],
                         ["ABCDE12345.com.example.app"])
        self.assertEqual(sig["entitlements_format"], "xml+der")
        self.assertIn("get-task-allow", sig["entitlements_keys"])
        self.assertTrue(sig["der_entitlements"]["present"])
        self.assertFalse(sig["der_entitlements"]["parsed"])
        self.assertTrue(sig["requirements"]["present"])
        self.assertIn("com.example.app",
                      sig["requirements"]["strings"])
        self.assertTrue(sig["cms_signature"]["present"])
        self.assertTrue(sig["cms_signature"]["looks_like_pkcs7"])
        self.assertEqual(sig["warnings"], [])

    def test_not_adhoc(self):
        sig = parse_macho(make_signed_macho(flags=0x10000))[
            "code_signature"]
        self.assertFalse(sig["adhoc"])
        self.assertNotIn("adhoc", sig["code_directory"]["flag_names"])

    def test_unsigned_macho(self):
        sig = parse_macho(make_macho64())["code_signature"]
        self.assertFalse(sig["present"])
        self.assertFalse(sig["verified"])
        self.assertIsNone(sig["code_directory"])

    def test_malformed_signature_never_crashes(self):
        blob = bytearray(make_signed_macho())
        blob[0x400:0x404] = b"junk"  # superblob magic gone
        sig = parse_macho(bytes(blob))["code_signature"]
        self.assertTrue(sig["present"])
        self.assertTrue(sig["warnings"])
        blob = bytearray(make_signed_macho())
        # LC_CODE_SIGNATURE dataoff way outside the file
        struct.pack_into("<I", blob, 32 + 72 + 8, 0x7FFFFFFF)
        sig = parse_macho(bytes(blob))["code_signature"]
        self.assertTrue(sig["present"])
        self.assertTrue(sig["warnings"])

    def test_ipa_carries_signature_summary(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("Payload/Test.app/Info.plist",
                        plistlib.dumps({
                            "CFBundleIdentifier": "com.example.app",
                            "CFBundleExecutable": "Test"}))
            zf.writestr("Payload/Test.app/Test", make_signed_macho())
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "test.ipa"
            p.write_bytes(buf.getvalue())
            info = inspect_ipa(p)
        sig = info["macho"]["code_signature"]
        self.assertTrue(sig["present"])
        self.assertTrue(sig["adhoc"])
        self.assertEqual(sig["team_id"], "ABCDE12345")
        self.assertEqual(sig["hash_type_name"], "sha256")
        self.assertIn("get-task-allow", sig["entitlements_keys"])
        self.assertTrue(sig["cms_present"])
        self.assertFalse(sig["verified"])


# --------------------------------------------------------------- pe builder

def make_pe():
    rdata = bytearray(0x400)
    base_rva = 0x2000

    def put_str(off, s):
        rdata[off:off + len(s) + 1] = s.encode() + b"\x00"
        return base_rva + off

    # exports at 0x00, names etc after
    export_name_rva = put_str(0x80, "libx.dll")
    foo_rva = put_str(0x90, "Foo")
    bar_rva = put_str(0x98, "Bar")
    struct.pack_into("<II", rdata, 0xA0, foo_rva, bar_rva)   # name ptrs
    struct.pack_into("<HH", rdata, 0xA8, 0, 1)               # ordinals
    struct.pack_into("<II", rdata, 0xB0, 0x1000, 0x1010)     # functions
    struct.pack_into("<IIHHIIIIIII", rdata, 0, 0, 0, 0, 0,
                     export_name_rva, 1, 2, 2,
                     base_rva + 0xB0, base_rva + 0xA0, base_rva + 0xA8)
    # imports at 0x100: one descriptor + null
    dll_name_rva = put_str(0x180, "KERNEL32.dll")
    hint_name_off = 0x1A0
    struct.pack_into("<H", rdata, hint_name_off, 0)
    put_str(hint_name_off + 2, "CreateFileW")
    ilt_off, iat_off = 0x140, 0x160
    for table in (ilt_off, iat_off):
        struct.pack_into("<QQQ", rdata, table,
                         base_rva + hint_name_off,
                         (1 << 63) | 42, 0)
    struct.pack_into("<IIIII", rdata, 0x100, base_rva + ilt_off, 0, 0,
                     dll_name_rva, base_rva + iat_off)

    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<I", opt, 16, 0x1000)                  # entry rva
    struct.pack_into("<Q", opt, 24, 0x140000000)             # image base
    struct.pack_into("<H", opt, 68, 3)                       # subsystem
    struct.pack_into("<I", opt, 108, 16)                     # num dirs
    struct.pack_into("<II", opt, 112, base_rva, 40)          # export dir
    struct.pack_into("<II", opt, 120, base_rva + 0x100, 40)  # import dir

    def section(name, vsize, vaddr, raw_size, raw_off):
        return struct.pack("<8sIIIIIIHHI", name, vsize, vaddr, raw_size,
                           raw_off, 0, 0, 0, 0, 0x60000020)

    headers = bytearray(0x200)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", headers, 0x84, 0x8664, 2, 1700000000,
                     0, 0, 240, 0x2022)  # dll + executable + large addr
    headers[0x98:0x98 + 240] = opt
    sect_at = 0x98 + 240
    headers[sect_at:sect_at + 40] = section(b".text", 0x100, 0x1000,
                                            0x200, 0x200)
    headers[sect_at + 40:sect_at + 80] = section(b".rdata", 0x400, 0x2000,
                                                 0x400, 0x400)
    return bytes(headers) + b"\x90" * 0x200 + bytes(rdata)


class PeTest(unittest.TestCase):
    def test_pe64_dll(self):
        info = parse_pe(make_pe(), name="libx.dll")
        self.assertEqual(info["arch"], "x86_64")
        self.assertEqual(info["bits"], 64)
        self.assertEqual(info["type"], "dll")
        self.assertTrue(info["is_dll"])
        self.assertEqual(info["entry"], 0x1000)
        self.assertEqual(info["image_base"], 0x140000000)
        self.assertEqual(info["subsystem"], "windows_console")
        self.assertEqual([s["name"] for s in info["sections"]],
                         [".text", ".rdata"])
        self.assertEqual(info["import_dlls"], ["KERNEL32.dll"])
        self.assertEqual(info["imports"][0]["functions"],
                         ["CreateFileW", "#42"])
        self.assertEqual(info["exports"], ["Foo", "Bar"])
        self.assertEqual(info["export_name"], "libx.dll")

    def test_bad_pe(self):
        for blob in (b"", b"MZ" + b"\x00" * 100, b"junk" * 30):
            with self.assertRaises(FormatsError):
                parse_pe(blob)


# ------------------------------------------- pe resources/cert builder

def _version_node(key, value=b"", vtype=0, children=()):
    # value is bytes for binary nodes, str for text nodes
    if isinstance(value, str):
        raw = value.encode("utf-16-le") + b"\x00\x00"
        value_len = len(value) + 1
    else:
        raw = value
        value_len = len(value)
    body = struct.pack("<HHH", 0, value_len, vtype)
    body += key.encode("utf-16-le") + b"\x00\x00"
    body += b"\x00" * (-len(body) % 4)
    body += raw
    body += b"\x00" * (-len(body) % 4)
    for child in children:
        body += child
        body += b"\x00" * (-len(body) % 4)
    return struct.pack("<H", len(body)) + body[2:]


def _make_version_info():
    fixed = struct.pack("<IIIIII", 0xFEEF04BD, 0x10000,
                        (1 << 16) | 2, (3 << 16) | 4,
                        (5 << 16) | 6, (7 << 16) | 8) + bytes(28)
    table = _version_node("040904b0", children=[
        _version_node("CompanyName", "Example Corp", vtype=1),
        _version_node("FileDescription", "Example App", vtype=1),
        _version_node("ProductName", "Example", vtype=1),
        _version_node("OriginalFilename", "example.exe", vtype=1),
        _version_node("FileVersion", "1.2.3.4", vtype=1),
    ])
    return _version_node("VS_VERSION_INFO", fixed, children=[
        _version_node("StringFileInfo", children=[table]),
        _version_node("VarFileInfo", children=[
            _version_node("Translation",
                          struct.pack("<HH", 0x409, 0x4B0))]),
    ])


_MANIFEST_XML = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.2.3.4" name="Example.App"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security><requestedPrivileges>
      <requestedExecutionLevel level="requireAdministrator"
                               uiAccess="false"/>
    </requestedPrivileges></security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings><dpiAware>true/pm</dpiAware></windowsSettings>
  </application>
</assembly>
"""


def make_pe_with_resources():
    # tree: type -> name -> language -> data
    leaves = {
        "manifest": _MANIFEST_XML,
        "version": _make_version_info(),
        "rcdata": b"hello resource",
    }
    tree = [
        (24, [(1, [(0x409, "manifest")])]),
        (16, [(1, [(0x409, "version")])]),
        (10, [("MYDATA", [(0, "rcdata")])]),
    ]
    rsrc_rva = 0x2000
    # lay out directories first, then data entries, name strings,
    # then the data itself. offsets are from the resource start.
    dirs = []          # (entries, offset) in walk order
    data_entry_at = {}
    name_at = {}

    def count_dirs(node):
        dirs.append(node)
        for _label, sub in node:
            if isinstance(sub, list):
                count_dirs(sub)
    count_dirs(tree)
    pos = 0
    dir_offsets = {}
    for node in dirs:
        dir_offsets[id(node)] = pos
        pos += 16 + 8 * len(node)
    for key in leaves:
        data_entry_at[key] = pos
        pos += 16
    for node in dirs:
        for label, _sub in node:
            if isinstance(label, str) and label not in name_at:
                name_at[label] = pos
                pos += 2 + 2 * len(label)
    pos = (pos + 3) & ~3
    data_at = {}
    for key, blob in leaves.items():
        data_at[key] = pos
        pos += len(blob)
        pos = (pos + 3) & ~3
    rsrc = bytearray(pos)
    for node in dirs:
        at = dir_offsets[id(node)]
        named = sum(1 for label, _ in node if isinstance(label, str))
        struct.pack_into("<IIHHHH", rsrc, at, 0, 0, 0, 0, named,
                         len(node) - named)
        for i, (label, sub) in enumerate(node):
            name_field = (0x80000000 | name_at[label]) \
                if isinstance(label, str) else label
            target = (0x80000000 | dir_offsets[id(sub)]) \
                if isinstance(sub, list) else data_entry_at[sub]
            struct.pack_into("<II", rsrc, at + 16 + i * 8,
                             name_field, target)
    for key, blob in leaves.items():
        struct.pack_into("<IIII", rsrc, data_entry_at[key],
                         rsrc_rva + data_at[key], len(blob), 0, 0)
        rsrc[data_at[key]:data_at[key] + len(blob)] = blob
    for label, at in name_at.items():
        struct.pack_into("<H", rsrc, at, len(label))
        rsrc[at + 2:at + 2 + 2 * len(label)] = \
            label.encode("utf-16-le")

    # certificate table after the sections, file offset not rva
    rsrc_raw_off = 0x400
    cert_off = rsrc_raw_off + ((len(rsrc) + 7) & ~7)
    pkcs7 = b"\x30\x82\x01\x00" + bytes.fromhex(
        "06092a864886f70d010702") + b"authenticode-junk"
    cert1 = struct.pack("<IHH", 8 + len(pkcs7), 0x200, 2) + pkcs7
    cert1 += b"\x00" * (-len(cert1) % 8)
    x509 = b"\x30\x03\x02\x01\x01"
    cert2 = struct.pack("<IHH", 8 + len(x509), 0x200, 1) + x509
    cert2 += b"\x00" * (-len(cert2) % 8)
    cert_table = cert1 + cert2

    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<I", opt, 16, 0x1000)
    struct.pack_into("<Q", opt, 24, 0x140000000)
    struct.pack_into("<H", opt, 68, 3)
    struct.pack_into("<I", opt, 108, 16)
    struct.pack_into("<II", opt, 112 + 2 * 8, rsrc_rva, len(rsrc))
    struct.pack_into("<II", opt, 112 + 4 * 8, cert_off,
                     len(cert_table))

    def section(name, vsize, vaddr, raw_size, raw_off, chars):
        return struct.pack("<8sIIIIIIHHI", name, vsize, vaddr,
                           raw_size, raw_off, 0, 0, 0, 0, chars)
    headers = bytearray(0x200)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", headers, 0x84, 0x8664, 2,
                     1700000000, 0, 0, 240, 0x22)
    headers[0x98:0x98 + 240] = opt
    sect_at = 0x98 + 240
    headers[sect_at:sect_at + 40] = section(
        b".text", 0x100, 0x1000, 0x200, 0x200, 0x60000020)
    headers[sect_at + 40:sect_at + 80] = section(
        b".rsrc", len(rsrc), rsrc_rva, (len(rsrc) + 0x1FF) & ~0x1FF,
        rsrc_raw_off, 0x40000040)
    blob = bytearray(cert_off + len(cert_table))
    blob[0:0x200] = headers
    blob[0x200:0x400] = b"\x90" * 0x200
    blob[rsrc_raw_off:rsrc_raw_off + len(rsrc)] = rsrc
    blob[cert_off:] = cert_table
    return bytes(blob)


class PeResourcesTest(unittest.TestCase):
    def test_resource_tree(self):
        info = parse_pe(make_pe_with_resources(), name="example.exe")
        res = info["resources"]
        self.assertTrue(res["present"])
        self.assertEqual(res["entry_count"], 3)
        self.assertEqual(res["types"],
                         {"manifest": 1, "version": 1, "rcdata": 1})
        by_type = {e["type"]: e for e in res["entries"]}
        self.assertEqual(by_type["manifest"]["type_id"], 24)
        self.assertEqual(by_type["manifest"]["language"], "en-US")
        self.assertEqual(by_type["manifest"]["lang_id"], 0x409)
        self.assertEqual(by_type["manifest"]["size"],
                         len(_MANIFEST_XML))
        self.assertEqual(by_type["rcdata"]["name"], "MYDATA")
        self.assertEqual(by_type["rcdata"]["language"], "neutral")
        self.assertEqual(res["warnings"], [])

    def test_manifest_and_version_info(self):
        res = parse_pe(make_pe_with_resources())["resources"]
        man = res["manifest"]
        self.assertEqual(man["requested_execution_level"],
                         "requireAdministrator")
        self.assertFalse(man["ui_access"])
        self.assertEqual(man["assembly_name"], "Example.App")
        self.assertEqual(man["assembly_version"], "1.2.3.4")
        self.assertEqual(man["supported_os"],
                         ["{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"])
        self.assertEqual(man["dpi_aware"], "true/pm")
        ver = res["version_info"]
        self.assertEqual(ver["file_version"], "1.2.3.4")
        self.assertEqual(ver["product_version"], "5.6.7.8")
        self.assertEqual(ver["strings"]["CompanyName"],
                         "Example Corp")
        self.assertEqual(ver["strings"]["OriginalFilename"],
                         "example.exe")
        self.assertNotIn("Translation", ver["strings"])

    def test_certificate_table(self):
        cert = parse_pe(make_pe_with_resources())["certificate"]
        self.assertTrue(cert["present"])
        self.assertFalse(cert["verified"])
        self.assertTrue(cert["authenticode_present"])
        self.assertEqual(len(cert["entries"]), 2)
        first, second = cert["entries"]
        self.assertEqual(first["type_name"], "pkcs_signed_data")
        self.assertEqual(first["revision_name"], "2.0")
        self.assertTrue(first["looks_like_pkcs7"])
        self.assertEqual(second["type_name"], "x509")
        self.assertEqual(cert["warnings"], [])

    def test_no_resources_no_certificate(self):
        info = parse_pe(make_pe(), name="libx.dll")
        self.assertFalse(info["resources"]["present"])
        self.assertEqual(info["resources"]["entry_count"], 0)
        self.assertIsNone(info["resources"]["manifest"])
        self.assertFalse(info["certificate"]["present"])
        self.assertFalse(info["certificate"]["authenticode_present"])

    def test_malformed_dirs_never_crash(self):
        blob = bytearray(make_pe_with_resources())
        # resource directory rva outside the file (dirs at opt+112,
        # opt at 0x98, resource is index 2)
        struct.pack_into("<I", blob, 0x98 + 112 + 2 * 8, 0x7FFF0000)
        # certificate offset outside the file (index 4)
        struct.pack_into("<I", blob, 0x98 + 112 + 4 * 8, 0x7FFFFFFF)
        info = parse_pe(bytes(blob))
        self.assertTrue(info["resources"]["warnings"])
        self.assertTrue(info["certificate"]["warnings"])
        self.assertFalse(info["certificate"]["authenticode_present"])

    def test_mcp_analyze_binary_carries_resources(self):
        from matryoshka.mcp import handle
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "example.exe"
            p.write_bytes(make_pe_with_resources())
            resp = handle({"jsonrpc": "2.0", "id": 1,
                           "method": "tools/call",
                           "params": {"name": "analyze_binary",
                                      "arguments": {"path": str(p)}}})
        text = resp["result"]["content"][0]["text"]
        self.assertIn("requireAdministrator", text)
        self.assertIn("authenticode_present", text)


# -------------------------------------------------------------- ipa builder

def make_ipa_bytes():
    plist = {
        "CFBundleIdentifier": "com.example.ios",
        "CFBundleName": "Test",
        "CFBundleDisplayName": "Test App",
        "CFBundleShortVersionString": "1.2.3",
        "CFBundleVersion": "42",
        "CFBundleExecutable": "Test",
        "MinimumOSVersion": "16.0",
    }
    prov_plist = plistlib.dumps({
        "Name": "Test Profile",
        "TeamIdentifier": ["ABCDE12345"],
        "ExpirationDate": datetime.datetime(2027, 1, 1),
        "Entitlements": {
            "application-identifier": "ABCDE12345.com.example.ios",
            "get-task-allow": True,
        },
        "ProvisionedDevices": ["udid-1", "udid-2"],
    })
    prov = b"\x30\x82cms-junk" + prov_plist + b"\x00signature-junk"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("Payload/Test.app/Info.plist",
                    plistlib.dumps(plist, fmt=plistlib.FMT_BINARY))
        zf.writestr("Payload/Test.app/Test", make_fat())
        zf.writestr("Payload/Test.app/embedded.mobileprovision", prov)
        zf.writestr("Payload/Test.app/Frameworks/Foo.framework/Foo",
                    make_macho64())
        zf.writestr("Payload/Test.app/Frameworks/Foo.framework/Info.plist",
                    plistlib.dumps({"CFBundleIdentifier": "com.x.foo"}))
        zf.writestr("Payload/Test.app/PlugIns/Share.appex/Info.plist",
                    plistlib.dumps({"CFBundleIdentifier": "com.x.share"}))
        zf.writestr("Payload/Test.app/Assets.car", b"car!")
    return buf.getvalue()


class IpaTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_ipa(self):
        p = self.dir / "test.ipa"
        p.write_bytes(make_ipa_bytes())
        info = inspect_ipa(p)
        self.assertEqual(info["kind"], "ipa")
        self.assertEqual(info["app"], "Payload/Test.app")
        self.assertEqual(info["bundle_id"], "com.example.ios")
        self.assertEqual(info["display_name"], "Test App")
        self.assertEqual(info["version"], "1.2.3")
        self.assertEqual(info["build"], "42")
        self.assertEqual(info["min_os"], "16.0")
        self.assertEqual(info["macho"]["arches"], ["arm64", "x86_64"])
        self.assertIn("/usr/lib/libSystem.B.dylib", info["macho"]["dylibs"])
        self.assertEqual(info["frameworks"][0]["name"], "Foo")
        self.assertEqual(info["frameworks"][0]["arch"], "arm64")
        self.assertEqual(info["extensions"], ["Share"])
        prov = info["provisioning"]
        self.assertEqual(prov["team"], ["ABCDE12345"])
        self.assertEqual(prov["app_id"], "ABCDE12345.com.example.ios")
        self.assertEqual(prov["provisioned_devices"], 2)
        self.assertTrue(prov["expiration"].startswith("2027-01-01"))
        # inspect_target routes ipa zips here too
        self.assertEqual(inspect_target(p)["kind"], "ipa")

    def test_bad_ipa(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("readme.txt", "hi")
        p = self.dir / "x.ipa"
        p.write_bytes(buf.getvalue())
        with self.assertRaises(FormatsError):
            inspect_ipa(p)


# ------------------------------------------------------------- pcap builder

def _eth(payload, ethertype=0x0800):
    return b"\xaa" * 6 + b"\xbb" * 6 + struct.pack(">H", ethertype) + payload


def _ipv4(proto, payload, src=(10, 0, 0, 2), dst=(93, 184, 216, 34)):
    total = 20 + len(payload)
    hdr = struct.pack(">BBHHHBBH", 0x45, 0, total, 1, 0, 64, proto, 0)
    return hdr + bytes(src) + bytes(dst) + payload


def _udp(sport, dport, payload):
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def _tcp(sport, dport, payload):
    return struct.pack(">HHIIHHHH", sport, dport, 1, 0, 5 << 12,
                       8192, 0, 0) + payload


def _dns_query(name, qtype=1):
    qname = b"".join(bytes([len(part)]) + part.encode()
                     for part in name.split(".")) + b"\x00"
    return struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) \
        + qname + struct.pack(">HH", qtype, 1)


def _tls_client_hello(sni):
    name = sni.encode()
    server_name = struct.pack(">H", len(name) + 3) + b"\x00" \
        + struct.pack(">H", len(name)) + name
    ext = struct.pack(">HH", 0, len(server_name)) + server_name
    hello = struct.pack(">H", 0x0303) + b"\x11" * 32 \
        + b"\x00" + struct.pack(">H", 2) + b"\x13\x01" \
        + b"\x01\x00" + struct.pack(">H", len(ext)) + ext
    handshake = b"\x01" + len(hello).to_bytes(3, "big") + hello
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def sample_packets():
    return [
        _eth(_ipv4(17, _udp(53000, 53, _dns_query("example.com")),
                   dst=(8, 8, 8, 8))),
        _eth(_ipv4(6, _tcp(51000, 80,
                           b"GET /api/users?page=1 HTTP/1.1\r\n"
                           b"Host: api.example.com\r\n\r\n"))),
        _eth(_ipv4(6, _tcp(51001, 443,
                           _tls_client_hello("secure.example.com")))),
        _eth(b"\x00" * 28, ethertype=0x0806),  # arp
    ]


def make_pcap():
    out = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, pkt in enumerate(sample_packets()):
        out += struct.pack("<IIII", 1700000000 + i, 0, len(pkt), len(pkt))
        out += pkt
    return out


def make_pcapng():
    def block(btype, body):
        length = 12 + _align(len(body), 4)
        return struct.pack("<II", btype, length) + _pad4(body) \
            + struct.pack("<I", length)

    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(0x00000001, struct.pack("<HHI", 1, 0, 65535))
    out = shb + idb
    for i, pkt in enumerate(sample_packets()[:2]):
        ts = (1700000000 + i) * 1_000_000
        body = struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF,
                           len(pkt), len(pkt)) + pkt
        out += block(0x00000006, body)
    return out


class PcapTest(unittest.TestCase):
    def check_common(self, info, packets):
        self.assertEqual(info["packets"], packets)
        self.assertIn("example.com", info["dns_queries"])
        self.assertEqual(info["dns"][0]["type"], "A")
        self.assertEqual(info["http"][0]["method"], "GET")
        self.assertEqual(info["http"][0]["host"], "api.example.com")
        self.assertTrue(info["http"][0]["path"].startswith("/api/users"))
        self.assertGreaterEqual(info["protocols"]["ipv4"], 2)
        self.assertIn("53", info["dst_ports"])
        self.assertIn("10.0.0.2", info["src_ips"])

    def test_pcap_bytes(self):
        info = parse_pcap(make_pcap())
        self.assertEqual(info["kind"], "pcap")
        self.check_common(info, 4)
        self.assertEqual(info["tls_sni"], ["secure.example.com"])
        self.assertEqual(info["protocols"]["arp"], 1)
        self.assertEqual(info["protocols"]["tls"], 1)
        self.assertIn("443", info["dst_ports"])

    def test_pcapng_and_path(self):
        info = parse_pcap(make_pcapng())
        self.assertEqual(info["kind"], "pcapng")
        self.check_common(info, 2)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "x.pcap"
            p.write_bytes(make_pcap())
            self.assertEqual(parse_pcap(p)["packets"], 4)
            self.assertEqual(inspect_target(p)["kind"], "pcap")

    def test_bad_pcap(self):
        with self.assertRaises(FormatsError):
            parse_pcap(b"not a capture, not at all, move along....")


# ------------------------------------------------------------------ js test

JS_SAMPLE = """
// bundle
const React = require('react');
__webpack_require__(123);
function load() { return fetch('/api/login', {method: 'POST'}); }
const go = async () => axios.get("/v1/users");
const cfg = {api_key: "supersecretvalue123", base: "https://api.example.com/v2/items"};
const aws = "AKIAIOSFODNN7EXAMPLE";
const jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart";
class Widget {}
//# sourceMappingURL=main.js.map
"""


class JsTest(unittest.TestCase):
    def test_analyze(self):
        info = analyze_js(JS_SAMPLE)
        self.assertEqual(info["kind"], "js")
        self.assertIn("https://api.example.com/v2/items", info["urls"])
        self.assertIn("/api/login", info["endpoints"])
        self.assertIn("/v1/users", info["endpoints"])
        self.assertIn("/v2/items", info["endpoints"])
        self.assertIn("react", info["frameworks"])
        self.assertIn("webpack", info["frameworks"])
        self.assertTrue(info["has_source_map"])
        self.assertEqual(info["source_map"]["url"], "main.js.map")
        self.assertFalse(info["source_map"]["inline"])
        kinds = {s["type"] for s in info["secrets"]}
        self.assertIn("aws_access_key", kinds)
        self.assertIn("generic_secret", kinds)
        self.assertIn("jwt", kinds)
        # redacted: the full secret must not appear anywhere
        blob = repr(info)
        self.assertNotIn("supersecretvalue123", blob)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", blob)
        self.assertGreaterEqual(info["stats"]["functions"], 1)
        self.assertGreaterEqual(info["stats"]["arrow_functions"], 1)
        self.assertEqual(info["stats"]["classes"], 1)
        self.assertGreater(info["stats"]["strings"], 0)

    def test_vue_angular_and_path(self):
        vue = analyze_js("Vue.createApp({}).mount('#app'); __VUE__ = true;")
        self.assertIn("vue", vue["frameworks"])
        ng = analyze_js("import {Component} from '@angular/core'; ngModule")
        self.assertIn("angular", ng["frameworks"])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "main.js"
            p.write_text(JS_SAMPLE)
            self.assertEqual(analyze_js(p)["name"], "main.js")
            target = inspect_target(p)
            self.assertEqual(target["kind"], "js")
            self.assertIn("react", target["js"]["frameworks"])


class InspectKindsTest(unittest.TestCase):
    def test_macho_pe_kinds(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "libx.dylib").write_bytes(make_macho64())
            info = inspect_target(d / "libx.dylib")
            self.assertEqual(info["kind"], "macho")
            self.assertEqual(info["macho"]["arch"], "arm64")
            (d / "libx.dll").write_bytes(make_pe())
            info = inspect_target(d / "libx.dll")
            self.assertEqual(info["kind"], "pe")
            self.assertEqual(info["pe"]["exports"], ["Foo", "Bar"])

if __name__ == "__main__":
    unittest.main()
