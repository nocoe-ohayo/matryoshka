import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import random
import struct
import sys
import tarfile
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from matryoshka.unpack import (  # noqa: E402
    carve_signatures, detect_format, flatten_tree,
    high_entropy_regions, shannon_entropy, unpack_tree,
)


def make_zip(members, compression=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as z:
        for name, data in members:
            z.writestr(name, data)
    return buf.getvalue()


def make_tar(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def kinds(node):
    return [f["kind"] for f in node["findings"]]


def find_node(tree, name):
    for _path, node in flatten_tree(tree):
        if node["name"] == name:
            return node
    raise AssertionError(f"no node named {name!r} in "
                         f"{[n['name'] for _p, n in flatten_tree(tree)]}")


def make_elf():
    ehdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    ehdr += struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0x1000,
                        64, 0, 0, 64, 56, 0, 64, 0, 0)
    return ehdr + b"\xc0\x03\x5f\xd6" * 16


def make_pe():
    blob = bytearray(0x400)
    blob[0:2] = b"MZ"
    struct.pack_into("<I", blob, 0x3C, 0x80)
    blob[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", blob, 0x84, 0x8664, 1, 0, 0, 0,
                     240, 0)
    return bytes(blob)


def make_png(width=3, height=5):
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    chunk = b"IHDR" + ihdr
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + chunk \
        + struct.pack(">I", zlib.crc32(chunk) & 0xFFFFFFFF)


def make_sqlite():
    hdr = bytearray(100)
    hdr[:16] = b"SQLite format 3\0"
    struct.pack_into(">H", hdr, 16, 4096)
    hdr[18] = hdr[19] = 1
    hdr[21], hdr[22], hdr[23] = 64, 32, 32
    struct.pack_into(">I", hdr, 28, 7)
    return bytes(hdr) + b"\0" * 3996


def make_dex():
    hdr = bytearray(112)
    hdr[:8] = b"dex\n035\0"
    struct.pack_into("<II", hdr, 32, 112, 112)      # file/header size
    struct.pack_into("<I", hdr, 40, 0x12345678)     # endian tag
    return bytes(hdr)


def make_squashfs():
    sb = bytearray(96)
    sb[:4] = b"hsqs"
    struct.pack_into("<IIIIHHHHHH", sb, 4, 10, 0, 131072, 0,
                     4, 17, 0, 0, 4, 0)   # xz comp, 128k blocks
    struct.pack_into("<Q", sb, 40, 96)
    return bytes(sb)


def make_uimage(payload, name=b"kernel"):
    hdr = bytearray(64)
    struct.pack_into(">IIIIII", hdr, 0, 0x27051956, 0, 0,
                     len(payload), 0x8000, 0x8000)
    struct.pack_into(">I", hdr, 24,
                     zlib.crc32(payload) & 0xFFFFFFFF)
    hdr[28:32] = bytes([5, 2, 2, 1])      # linux, arm, kernel, gzip
    hdr[32:32 + len(name)] = name
    struct.pack_into(">I", hdr, 4,
                     zlib.crc32(bytes(hdr)) & 0xFFFFFFFF)
    return bytes(hdr) + payload


def make_cpio(members, crc=False):
    out = bytearray()
    for name, data, mode in members:
        name_b = name.encode() + b"\0"
        fields = [1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0,
                  len(name_b), sum(data) & 0xFFFFFFFF if crc else 0]
        out += b"070702" if crc else b"070701"
        out += b"".join(b"%08x" % f for f in fields)
        out += name_b
        while len(out) % 4:
            out += b"\0"
        out += data
        while len(out) % 4:
            out += b"\0"
    trailer = b"TRAILER!!!\0"
    fields = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(trailer), 0]
    out += b"070702" if crc else b"070701"
    out += b"".join(b"%08x" % f for f in fields)
    out += trailer
    while len(out) % 4:
        out += b"\0"
    return bytes(out)


def make_ar(members):
    out = bytearray(b"!<arch>\n")
    for name, data in members:
        header = (name.ljust(16) + "0".ljust(12) + "0".ljust(6)
                  + "0".ljust(6) + "100644".ljust(8)
                  + str(len(data)).ljust(10) + "`\n")
        out += header.encode()
        out += data
        if len(data) % 2:
            out += b"\n"
    return bytes(out)


class NestedTest(unittest.TestCase):
    def test_zip_tar_gz_text(self):
        inner = b"hello inner world " * 10
        gz = gzip.compress(inner)
        tar = make_tar([("inner.txt.gz", gz)])
        blob = make_zip([("a/b.tar", tar), ("readme.txt", b"hi")])
        tree = unpack_tree(blob, name="outer.zip")
        self.assertIsNone(tree["error"])
        self.assertEqual(tree["format"], "zip")
        self.assertEqual(tree["sha256"],
                         hashlib.sha256(blob).hexdigest())
        self.assertEqual(tree["size"], len(blob))
        tar_node = find_node(tree, "a/b.tar")
        self.assertEqual(tar_node["format"], "tar")
        gz_node = find_node(tree, "inner.txt.gz")
        self.assertEqual(gz_node["format"], "gzip")
        text = find_node(tree, "inner.txt")
        self.assertEqual(text["format"], "text")
        self.assertEqual(text["size"], len(inner))
        self.assertEqual(text["depth"], 3)
        self.assertEqual(text["children"], [])
        json.dumps(tree)                  # whole tree is json-safe

    def test_apk_and_jar_flavour(self):
        apk = make_zip([("AndroidManifest.xml", b"\x03\0" * 8),
                        ("classes.dex", make_dex())])
        tree = unpack_tree(apk)           # no name hint at all
        self.assertEqual(tree["format"], "apk")
        self.assertEqual(find_node(tree, "classes.dex")["format"],
                         "dex")
        jar = make_zip([("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n")])
        self.assertEqual(unpack_tree(jar)["format"], "jar")

    def test_single_streams(self):
        payload = make_tar([("x.txt", b"data data")])
        for kind, blob, fname in (
                ("gzip", gzip.compress(payload), "x.tar.gz"),
                ("bz2", bz2.compress(payload), "x.tar.bz2"),
                ("xz", lzma.compress(payload), "x.tar.xz"),
                ("zlib", zlib.compress(payload), "x.tar.zz")):
            tree = unpack_tree(blob, name=fname)
            self.assertEqual(tree["format"], kind, fname)
            self.assertEqual(tree["children"][0]["format"], "tar",
                             fname)
            self.assertEqual(find_node(tree, "x.txt")["size"], 9)
        # .lzma alone format only via the name, no magic to trust
        blob = lzma.compress(payload, format=lzma.FORMAT_ALONE)
        tree = unpack_tree(blob, name="x.tar.lzma")
        self.assertEqual(tree["format"], "lzma")
        self.assertEqual(tree["children"][0]["format"], "tar")

    def test_gzip_multimember_and_fname(self):
        buf = io.BytesIO()
        with gzip.GzipFile(filename="orig.txt", mode="wb",
                           fileobj=buf, mtime=0) as g:
            g.write(b"first ")
        blob = buf.getvalue() + gzip.compress(b"second")
        tree = unpack_tree(blob, name="whatever.gz")
        child = tree["children"][0]
        self.assertEqual(child["name"], "orig.txt")
        self.assertEqual(child["size"], len(b"first second"))
        self.assertIn("concatenated_streams", kinds(child))

    def test_gzip_trailing_data(self):
        blob = gzip.compress(b"payload") + b"JUNKJUNK"
        tree = unpack_tree(blob, name="a.gz")
        self.assertEqual(tree["children"][0]["size"], 7)
        trailing = [f for f in tree["findings"]
                    if f["kind"] == "trailing_data"]
        self.assertEqual(trailing[0]["bytes"], 8)

    def test_cpio_newc(self):
        blob = make_cpio([
            ("init", b"#!/bin/sh\n", 0o100755),
            ("etc/hostname", b"box\n", 0o100644),
            ("link", b"/init", 0o120777),
            ("dev/console", b"", 0o020600),
        ], crc=True)
        tree = unpack_tree(blob, name="initramfs.cpio")
        self.assertEqual(tree["format"], "cpio")
        self.assertIsNone(tree["error"])
        self.assertEqual(find_node(tree, "init")["size"], 10)
        link = find_node(tree, "link")
        self.assertEqual(link["format"], "symlink")
        self.assertEqual(link["findings"][-1]["target"], "/init")
        self.assertEqual(find_node(tree, "dev/console")["format"],
                         "special")

    def test_ar_and_deb_shape(self):
        data_tar_gz = gzip.compress(make_tar([("usr/bin/x", b"ELF!")]))
        blob = make_ar([("debian-binary/", b"2.0\n"),
                        ("data.tar.gz/", data_tar_gz)])
        tree = unpack_tree(blob, name="pkg.deb")
        self.assertEqual(tree["format"], "ar")
        self.assertEqual(find_node(tree, "debian-binary")["format"],
                         "text")
        self.assertEqual(find_node(tree, "usr/bin/x")["size"], 4)
        thin = unpack_tree(b"!<thin>\n", name="lib.a")
        self.assertIn("unsupported", kinds(thin))

    def test_ar_gnu_long_name(self):
        long_name = "a-very-long-member-name.o"
        table = (long_name + "/\n").encode()
        blob = make_ar([("//", table), ("/0", b"objbytes")])
        tree = unpack_tree(blob, name="lib.a")
        self.assertEqual(tree["children"][0]["name"], long_name)

    def test_uimage_gzip_payload(self):
        blob = make_uimage(gzip.compress(b"kernel-bytes" * 4))
        tree = unpack_tree(blob, name="uImage")
        self.assertEqual(tree["format"], "uimage")
        self.assertIn("uimage_header", kinds(tree))
        payload = tree["children"][0]
        self.assertEqual(payload["name"], "kernel")
        self.assertEqual(payload["format"], "gzip")
        self.assertEqual(payload["children"][0]["size"], 48)

    def test_depth_limit(self):
        blob = b"core"
        for _ in range(6):
            blob = make_zip([("inner.zip", blob)])
        tree = unpack_tree(blob, name="nest.zip", max_depth=2)
        depths = [n["depth"] for _p, n in flatten_tree(tree)]
        self.assertEqual(max(depths), 2)
        deepest = [n for _p, n in flatten_tree(tree)
                   if n["depth"] == 2][0]
        self.assertEqual(deepest["children"], [])
        self.assertIn("limit", kinds(deepest))
        # depth 0: root info only, no children at all
        tree = unpack_tree(blob, name="nest.zip", max_depth=0)
        self.assertEqual(tree["children"], [])


class CarveTest(unittest.TestCase):
    def test_offsets(self):
        elf, png, sqlite, dex = (make_elf(), make_png(),
                                 make_sqlite(), make_dex())
        blob = b"\0" * 100 + elf + b"\xAA" * 37 + png \
            + b"\0" * 13 + sqlite + dex
        hits = {(h["format"], h["offset"])
                for h in carve_signatures(blob)}
        self.assertIn(("elf", 100), hits)
        self.assertIn(("png", 100 + len(elf) + 37), hits)
        sqlite_off = 100 + len(elf) + 37 + len(png) + 13
        self.assertIn(("sqlite", sqlite_off), hits)
        self.assertIn(("dex", sqlite_off + len(sqlite)), hits)
        png_hit = [h for h in carve_signatures(blob)
                   if h["format"] == "png"][0]
        self.assertEqual((png_hit["width"], png_hit["height"]), (3, 5))

    def test_pe_and_squashfs_and_zip(self):
        blob = b"FW!" + make_pe() + make_squashfs() \
            + make_zip([("a.txt", b"hi")], zipfile.ZIP_STORED)
        hits = carve_signatures(blob)
        by_format = {}
        for hit in hits:
            by_format.setdefault(hit["format"], []).append(hit)
        self.assertEqual(by_format["pe"][0]["offset"], 3)
        self.assertEqual(by_format["pe"][0]["machine"], "0x8664")
        self.assertEqual(by_format["squashfs"][0]["offset"],
                         3 + len(make_pe()))
        self.assertTrue(by_format["zip"])

    def test_near_misses_rejected(self):
        cases = []
        elf = bytearray(make_elf())
        elf[4] = 9                                  # bad elf class
        cases.append(bytes(elf))
        pe = bytearray(make_pe())
        struct.pack_into("<I", pe, 0x3C, 0x7FFFFFFF)  # e_lfanew lies
        cases.append(bytes(pe))
        cases.append(b"MZ" + b"\0" * 200)           # mz, no pe at all
        png = bytearray(make_png())
        png[-1] ^= 0xFF                             # ihdr crc broken
        cases.append(bytes(png))
        sqlite = bytearray(make_sqlite())
        struct.pack_into(">H", sqlite, 16, 1000)    # page not pow2
        cases.append(bytes(sqlite))
        dex = bytearray(make_dex())
        struct.pack_into("<I", dex, 40, 0xDEADBEEF)  # endian tag
        cases.append(bytes(dex))
        cases.append(b"\x1f\x8b\x08\xe0" + b"\0" * 20)  # gzip rsvd flags
        xz = bytearray(lzma.compress(b"x"))
        xz[8] ^= 0xFF                               # stream flags crc
        cases.append(bytes(xz))
        squash = bytearray(make_squashfs())
        struct.pack_into("<I", squash, 12, 12345)   # block size
        cases.append(bytes(squash))
        cases.append(b"PK\x03\x04" + b"\xff" * 40)  # zip header junk
        for blob in cases:
            self.assertEqual(carve_signatures(blob), [],
                             blob[:16])

    def test_random_data_stays_quiet(self):
        rng = random.Random(42)
        blob = bytes(rng.randrange(256) for _ in range(256 << 10))
        hits = carve_signatures(blob)
        # 3-byte signatures can collide by chance, validators
        # should keep this at basically zero, not dozens
        self.assertLessEqual(len(hits), 2)

    def test_embedded_zip_becomes_carved_child(self):
        inner = make_zip([("secret.txt", b"found me")])
        blob = b"\x00" * 512 + inner
        tree = unpack_tree(blob, name="firmware.bin")
        sig = [f for f in tree["findings"] if f["kind"] == "signature"
               and f["format"] == "zip"]
        self.assertEqual(sig[0]["offset"], 512)
        self.assertEqual(find_node(tree, "secret.txt")["size"], 8)
        carved = tree["children"][0]
        self.assertIn("carved", kinds(carved))
        # carve=False: no signature findings, child still opened
        tree = unpack_tree(blob, name="firmware.bin", carve=False)
        self.assertNotIn("signature", kinds(tree))
        self.assertEqual(find_node(tree, "secret.txt")["size"], 8)

    def test_unsupported_formats_are_honest_leaves(self):
        for blob, fmt in ((b"7z\xbc\xaf'\x1c\x00\x04" + b"\0" * 24,
                           "7z"),
                          (b"Rar!\x1a\x07\x01\x00" + b"\0" * 24,
                           "rar"),
                          (make_squashfs(), "squashfs"),
                          (b"\x28\xb5\x2f\xfd\x00" + b"\0" * 24,
                           "zstd")):
            tree = unpack_tree(blob, name="blob")
            self.assertEqual(tree["format"], fmt)
            self.assertEqual(tree["children"], [])
            self.assertIn("unsupported", kinds(tree))


class SafetyTest(unittest.TestCase):
    def test_zip_bomb_capped(self):
        blob = make_zip([("zeros", b"\0" * (5 << 20))])
        self.assertLess(len(blob), 64 << 10)
        tree = unpack_tree(blob, name="bomb.zip",
                           max_total=1 << 20, max_single=1 << 20)
        child = tree["children"][0]
        self.assertEqual(child["size"], 1 << 20)
        self.assertTrue(child["truncated"])
        self.assertIn("expansion_ratio", kinds(tree))
        self.assertIn("limit", kinds(child))

    def test_nested_bomb_total_budget(self):
        blob = make_zip([("zeros", b"\0" * (4 << 20))])
        for _ in range(3):
            blob = make_zip([("inner.zip", blob)])
        tree = unpack_tree(blob, name="bomb.zip",
                           max_total=2 << 20, max_depth=8)
        expanded = sum(n["size"] for _p, n in flatten_tree(tree)) \
            - tree["size"]
        # every unpacked payload byte counts, nested copies too
        self.assertLessEqual(expanded, 2 << 20)

    def test_gzip_bomb_capped(self):
        blob = gzip.compress(b"\0" * (8 << 20))
        tree = unpack_tree(blob, name="bomb.gz",
                           max_total=1 << 20, max_single=1 << 20)
        child = tree["children"][0]
        self.assertEqual(child["size"], 1 << 20)
        self.assertTrue(child["truncated"])

    def test_member_cap(self):
        blob = make_zip([(f"f{i}.txt", b"x") for i in range(50)],
                        zipfile.ZIP_STORED)
        tree = unpack_tree(blob, name="many.zip", max_members=10)
        self.assertEqual(len(tree["children"]), 10)
        self.assertIn("limit", kinds(tree))

    def test_path_traversal_flagged_and_sanitised(self):
        blob = make_zip([("../../etc/passwd", b"root"),
                         ("/abs/path.txt", b"a"),
                         ("ok.txt", b"b")], zipfile.ZIP_STORED)
        tree = unpack_tree(blob, name="evil.zip")
        names = [c["name"] for c in tree["children"]]
        self.assertEqual(names, ["etc/passwd", "abs/path.txt",
                                 "ok.txt"])
        self.assertIn("path_traversal",
                      kinds(find_node(tree, "etc/passwd")))
        self.assertIn("absolute_path",
                      kinds(find_node(tree, "abs/path.txt")))

    def test_tar_symlink_and_device(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            link = tarfile.TarInfo("link")
            link.type = tarfile.SYMTYPE
            link.linkname = "../../etc/shadow"
            t.addfile(link)
            dev = tarfile.TarInfo("dev/null")
            dev.type = tarfile.CHRTYPE
            dev.devmajor, dev.devminor = 1, 3
            t.addfile(dev)
            info = tarfile.TarInfo("real.txt")
            info.size = 3
            t.addfile(info, io.BytesIO(b"abc"))
        tree = unpack_tree(buf.getvalue(), name="x.tar")
        link = find_node(tree, "link")
        self.assertEqual(link["format"], "symlink")
        self.assertIn("path_traversal", kinds(link))
        self.assertEqual(find_node(tree, "dev/null")["format"],
                         "special")
        self.assertEqual(find_node(tree, "real.txt")["size"], 3)

    def test_encrypted_and_unsupported_method(self):
        blob = bytearray(make_zip([("a.txt", b"hello")],
                                  zipfile.ZIP_STORED))
        # flip the encrypted flag in local + central headers;
        # zipfile writes no encryption, so fake the flag bits
        local = blob.find(b"PK\x03\x04")
        central = blob.find(b"PK\x01\x02")
        struct.pack_into("<H", blob, local + 6, 0x1)
        struct.pack_into("<H", blob, central + 8, 0x1)
        tree = unpack_tree(bytes(blob), name="enc.zip")
        child = tree["children"][0]
        self.assertIn("encrypted", kinds(child))
        self.assertIsNotNone(child["error"])

        blob = bytearray(make_zip([("a.txt", b"hello")],
                                  zipfile.ZIP_STORED))
        central = blob.find(b"PK\x01\x02")
        struct.pack_into("<H", blob, central + 10, 99)
        tree = unpack_tree(bytes(blob), name="weird.zip")
        self.assertIn("unsupported", kinds(tree["children"][0]))

    def test_duplicate_names(self):
        blob = make_zip([("a.txt", b"1"), ("a.txt", b"2")],
                        zipfile.ZIP_STORED)
        tree = unpack_tree(blob, name="dup.zip")
        self.assertEqual(len(tree["children"]), 2)
        self.assertIn("duplicate_name", kinds(tree))


class EntropyTest(unittest.TestCase):
    def test_entropy_values(self):
        self.assertEqual(shannon_entropy(b""), 0.0)
        self.assertEqual(shannon_entropy(b"\0" * 1000), 0.0)
        # and not -0.0, which prints ugly in the tree
        self.assertEqual(repr(shannon_entropy(b"x")), "0.0")
        rng = random.Random(7)
        blob = bytes(rng.randrange(256) for _ in range(65536))
        self.assertGreater(shannon_entropy(blob), 7.9)
        self.assertLess(shannon_entropy(b"hello world " * 100), 4.0)

    def test_high_entropy_region_found_and_merged(self):
        rng = random.Random(11)
        packed = bytes(rng.randrange(256) for _ in range(16384))
        blob = b"\0" * 8192 + packed + b"\0" * 8192
        regions = high_entropy_regions(blob)
        self.assertEqual(len(regions), 1)
        self.assertEqual(regions[0]["offset"], 8192)
        self.assertEqual(regions[0]["length"], 16384)
        self.assertGreater(regions[0]["entropy"], 7.5)
        # and it surfaces as a finding on an unknown blob...
        tree = unpack_tree(blob, name="fw.bin")
        hot = [f for f in tree["findings"]
               if f["kind"] == "high_entropy"]
        self.assertEqual(len(hot), 1)
        self.assertEqual(hot[0]["offset"], 8192)
        # ...but not on a zip, where high entropy is just tuesday
        zipped = make_zip([("rand.bin", packed)])
        tree = unpack_tree(zipped, name="x.zip")
        self.assertNotIn("high_entropy", kinds(tree))


class BadInputTest(unittest.TestCase):
    def test_clean_errors_no_traceback(self):
        for blob, name in ((b"PK\x03\x04garbage", "x.zip"),
                           (b"\x1f\x8b\x08junk", "x.gz"),
                           (b"070701" + b"zz" * 60, "x.cpio"),
                           (b"!<arch>\n" + b"junk", "x.a")):
            tree = unpack_tree(blob, name=name)
            self.assertIsNotNone(tree["error"], name)
            self.assertNotRegex(
                tree["error"],
                r"^(ValueError|BadZipFile|struct\.error|"
                r"IndexError|KeyError|OverflowError|EOFError):")
            json.dumps(tree)

    def test_bad_arguments(self):
        for args, kw in (((123,), {}), ((None,), {}),
                         ((b"x",), {"max_depth": -1}),
                         ((b"x",), {"max_total": "lots"}),
                         ((b"x",), {"max_members": True}),
                         ((b"x",), {"name": 42}),
                         (("/nonexistent/nope.zip",), {})):
            tree = unpack_tree(*args, **kw)
            self.assertIsNotNone(tree["error"], (args, kw))
            self.assertEqual(tree["children"], [])
        with tempfile.TemporaryDirectory() as tmp:
            tree = unpack_tree(tmp)
            self.assertIn("directory", tree["error"])
            path = os.path.join(tmp, "a.zip")
            Path(path).write_bytes(make_zip([("a.txt", b"hi")]))
            tree = unpack_tree(path)
            self.assertEqual(tree["name"], "a.zip")
            self.assertEqual(tree["format"], "zip")
            tree = unpack_tree(path, max_input=4)
            self.assertIn("max_input", tree["error"])

    def test_empty_and_text_and_mismatch(self):
        tree = unpack_tree(b"")
        self.assertEqual(tree["format"], "empty")
        self.assertIsNone(tree["error"])
        tree = unpack_tree(b"just some text\n" * 10, name="x.zip")
        self.assertEqual(tree["format"], "text")
        self.assertIn("format_mismatch", kinds(tree))

    def test_detect_format_table(self):
        cases = [
            (make_zip([("a", b"b")]), "zip"),
            (gzip.compress(b"x"), "gzip"),
            (bz2.compress(b"x"), "bz2"),
            (lzma.compress(b"x"), "xz"),
            (zlib.compress(b"x"), "zlib"),
            (make_tar([("a", b"b")]), "tar"),
            (make_cpio([("a", b"b", 0o100644)]), "cpio"),
            (make_ar([("a.o", b"b")]), "ar"),
            (make_elf(), "elf"), (make_pe(), "pe"),
            (make_png(), "png"), (make_sqlite(), "sqlite"),
            (make_dex(), "dex"), (make_squashfs(), "squashfs"),
            (make_uimage(b"x"), "uimage"),
            (b"%PDF-1.7\n", "pdf"), (b"", "empty"),
            (b"\x01\x02\x03", "unknown"),
        ]
        for blob, fmt in cases:
            self.assertEqual(detect_format(blob), fmt, fmt)

    def test_fuzz_mutations_never_raise(self):
        rng = random.Random(99)
        seeds = [make_zip([("a.tar", make_tar([("x.gz",
                                                gzip.compress(b"y"))]))]),
                 make_cpio([("init", b"data", 0o100755)]),
                 make_ar([("a.o", b"obj")]),
                 make_uimage(gzip.compress(b"kernel")),
                 gzip.compress(b"hello" * 100)]
        for seed in seeds:
            for _ in range(250):
                blob = bytearray(seed)
                for _ in range(rng.randrange(1, 16)):
                    if not blob:
                        break
                    blob[rng.randrange(len(blob))] = rng.randrange(256)
                if rng.random() < 0.3 and len(blob) > 8:
                    blob = blob[:rng.randrange(1, len(blob))]
                tree = unpack_tree(bytes(blob), name="fuzz.bin",
                                   max_total=1 << 20, max_depth=3)
                self.assertIsInstance(tree, dict)
                json.dumps(tree)
                for _path, node in flatten_tree(tree):
                    self.assertIn("sha256", node)
                    self.assertGreaterEqual(node["entropy"], 0.0)


if __name__ == "__main__":
    unittest.main()
