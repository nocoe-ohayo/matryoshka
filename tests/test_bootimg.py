import gzip
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from matryoshka.bootimg import BootError, parse_boot


def align(n, page=4096):
    return (n + page - 1) // page * page


def cpio(entries):
    out = bytearray()
    for name, data, mode in entries:
        name_b = name.encode() + b"\0"
        fields = [1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0,
                  len(name_b), 0]
        out += b"070701" + b"".join(b"%08x" % f for f in fields)
        out += name_b
        out += b"\0" * (-len(out) % 4)
        out += data
        out += b"\0" * (-len(out) % 4)
    out += cpio_trailer()
    return bytes(out)


def cpio_trailer():
    name_b = b"TRAILER!!!\0"
    fields = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(name_b), 0]
    out = b"070701" + b"".join(b"%08x" % f for f in fields)
    out += name_b
    out += b"\0" * (-len(out) % 4)
    return out


def ramdisk():
    return gzip.compress(cpio([
        ("init", b"\x7fELF fake", 0o100755),
        ("init.rc", b"on init\n", 0o100644),
        ("prop.default",
         b"ro.debuggable=1\nro.secure=1\nro.build.type=userdebug\n",
         0o100644),
    ]))


def dtb():
    strings = b"model\0compatible\0Test Board\0"
    header = struct.pack(">10I", 0xD00DFEED, 40 + len(strings),
                         40, 40, 40, 17, 16, 0,
                         len(strings), 0)
    return header + strings


def avb_footer(orig_size):
    return struct.pack(">4sIIQQQ", b"AVBf", 1, 0, orig_size,
                       orig_size, 4096) + b"\0" * 28


def boot_v4(with_footer=True):
    kernel = bytearray(512)
    kernel[56:60] = b"ARM\x64"
    rd = ramdisk()
    cmdline = (b"console=tty0 selinux=permissive "
               b"androidboot.verifiedbootstate=orange")
    os_version = (13 << 25) | (0 << 18) | (0 << 11) \
        | ((2024 - 2000) << 4) | 5
    header = bytearray(1584)
    header[:8] = b"ANDROID!"
    struct.pack_into("<4I", header, 8, len(kernel), len(rd),
                     os_version, 1584)
    struct.pack_into("<I", header, 40, 4)
    header[44:44 + len(cmdline)] = cmdline
    img = bytearray(header)
    img += b"\0" * (4096 - len(img))
    img += kernel + b"\0" * (align(len(kernel)) - len(kernel))
    img += rd + b"\0" * (align(len(rd)) - len(rd))
    if with_footer:
        img += avb_footer(len(img))
    return bytes(img)


def vendor_boot_v4():
    rd = ramdisk()
    page = 4096
    header_size = 2128
    table_entry = struct.pack("<3I", len(rd), 0, 1)
    table_entry += b"platform\0".ljust(32, b"\0")
    table_entry += struct.pack("<16I", *([0] * 16))
    assert len(table_entry) == 108
    bootconfig_body = (b"androidboot.hardware=testboard\n"
                       b"androidboot.verifiedbootstate=green\n")
    bootconfig = bootconfig_body + struct.pack(
        "<II", len(bootconfig_body), 0x1234) + b"#BOOTCONFIG\n"
    header = bytearray(header_size)
    header[:8] = b"VNDRBOOT"
    struct.pack_into("<5I", header, 8, 4, page, 0x10000000,
                     0x11000000, len(rd))
    cmdline = b"androidboot.hardware=testboard"
    header[28:28 + len(cmdline)] = cmdline
    struct.pack_into("<I", header, 2076, 0x12000000)
    header[2080:2084] = b"test"
    d = dtb()
    struct.pack_into("<IIQ", header, 2096, header_size, len(d),
                     0x13000000)
    struct.pack_into("<4I", header, 2112, len(table_entry), 1,
                     108, len(bootconfig))
    img = bytearray(header)
    img += b"\0" * (align(header_size, page) - len(img))
    img += rd + b"\0" * (align(len(rd), page) - len(rd))
    img += d + b"\0" * (align(len(d), page) - len(d))
    img += table_entry
    img += b"\0" * (align(len(table_entry), page)
                    - len(table_entry))
    img += bootconfig
    img += b"\0" * (align(len(bootconfig), page)
                    - len(bootconfig))
    return bytes(img)


def vbmeta():
    # one kernel-cmdline descriptor + one property descriptor
    cmd = b"selinux=permissive"
    body1 = struct.pack(">II", 0, len(cmd)) + cmd + b"\0"
    desc1 = struct.pack(">QQ", 3, len(body1)) + body1
    desc1 += b"\0" * (-len(desc1) % 16)
    key, value = b"com.example.test", b"yes"
    body2 = struct.pack(">QQ", len(key), len(value)) \
        + key + b"\0" + value + b"\0"
    desc2 = struct.pack(">QQ", 0, len(body2)) + body2
    desc2 += b"\0" * (-len(desc2) % 16)
    descriptors = desc1 + desc2
    aux = descriptors
    header = struct.pack(
        ">4sIIQQIQQQQQQQQQQQII48s",
        b"AVB0", 1, 0, 0, len(aux), 1,
        0, 32, 32, 256, 0, 1032, 0, 0,
        0, len(descriptors), 7, 0, 1,
        b"avbtool 1.0".ljust(48, b"\0"))
    header = header.ljust(256, b"\0")
    return header + aux


class BootTest(unittest.TestCase):
    def test_boot_v4(self):
        r = parse_boot(boot_v4(), "boot.img")
        self.assertEqual(r["kind"], "boot")
        self.assertEqual(r["header"]["header_version"], 4)
        self.assertEqual(r["header"]["os_version"]["version"],
                         "13.0.0")
        self.assertEqual(r["header"]["os_version"]["patch_level"],
                         "2024-05")
        secs = {s["name"]: s for s in r["sections"]}
        self.assertEqual(secs["kernel"]["format"], "arm64 Image")
        self.assertEqual(secs["ramdisk"]["format"], "gzip")
        rd = secs["ramdisk"]["ramdisk"]
        self.assertEqual(rd["entry_count"], 3)
        self.assertIn("init", rd["init_files"])
        self.assertEqual(rd["props"]["ro.debuggable"], "1")
        kinds = {f["kind"] for f in r["findings"]}
        self.assertIn("selinux-permissive", kinds)
        self.assertIn("verified-boot-state", kinds)
        self.assertIn("debuggable-prop", kinds)
        self.assertIsNotNone(r["avb_footer"])
        self.assertEqual(r["avb_footer"]["version"], "1.0")
        json.dumps(r)

    def test_boot_no_footer_flagged(self):
        r = parse_boot(boot_v4(with_footer=False), "boot.img")
        self.assertIsNone(r["avb_footer"])
        self.assertIn("no-avb-footer",
                      {f["kind"] for f in r["findings"]})

    def test_vendor_boot_v4(self):
        r = parse_boot(vendor_boot_v4(), "vendor_boot.img")
        self.assertEqual(r["kind"], "vendor_boot")
        self.assertEqual(r["header"]["board"], "test")
        self.assertEqual(len(r["ramdisk_table"]), 1)
        self.assertEqual(r["ramdisk_table"][0]["name"],
                         "platform")
        self.assertEqual(r["ramdisk_table"][0]["type"],
                         "platform")
        secs = {s["name"]: s for s in r["sections"]}
        self.assertEqual(secs["dtb"]["format"], "dtb")
        self.assertIn("Test Board",
                      secs["dtb"]["dtb"]["string_hints"])
        self.assertEqual(
            r["bootconfig"]["params"]["androidboot.hardware"],
            "testboard")
        json.dumps(r)

    def test_vbmeta(self):
        r = parse_boot(vbmeta(), "vbmeta.img")
        self.assertEqual(r["kind"], "vbmeta")
        self.assertEqual(r["header"]["algorithm"],
                         "sha256_rsa2048")
        self.assertEqual(r["header"]["rollback_index"], 7)
        kinds = [d["kind"] for d in r["descriptors"]]
        self.assertEqual(kinds, ["kernel_cmdline", "property"])
        self.assertEqual(r["descriptors"][1]["key"],
                         "com.example.test")
        self.assertIn("selinux-permissive",
                      {f["kind"] for f in r["findings"]})

    def test_garbage_rejected(self):
        with self.assertRaises(BootError):
            parse_boot(b"\0" * 4096, "x.img")
        with self.assertRaises(BootError):
            parse_boot(b"ANDROID!" + b"\0" * 10, "x.img")

    def test_cli_and_mcp(self):
        from matryoshka.cli import main
        from matryoshka.mcp import TOOLS, handle
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "boot.img"
            p.write_bytes(boot_v4())
            self.assertEqual(main(["boot", str(p)]), 0)
            self.assertEqual(main([str(p)]), 0)   # bare .img
            self.assertEqual(len(TOOLS), 34)
            resp = handle({"jsonrpc": "2.0", "id": 1,
                           "method": "tools/call",
                           "params": {"name": "analyze_boot",
                                      "arguments":
                                          {"path": str(p)}}})
            self.assertIn("selinux-permissive",
                          resp["result"]["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
