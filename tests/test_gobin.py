import io
import json
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from matryoshka.gobin import GoError, _split_package, parse_go

FUNCS = [
    ("runtime.main", 0x1000),
    ("main.main", 0x1100),
    ("main.helper", 0x1180),
    ("os/exec.Command", 0x1200),
    ("gopkg.in/yaml.v3.Unmarshal", 0x1300),
    ("github.com/x/y.(*T).Run", 0x1400),
]
FILES = ["/home/nocoe/proj/main.go",
         "/usr/local/go/src/runtime/proc.go"]


def build_pclntab(generation="1.20"):
    names = b""
    nameoffs = []
    for name, _ in FUNCS:
        nameoffs.append(len(names))
        names += name.encode() + b"\0"
    filetab = b"".join(f.encode() + b"\0" for f in FILES)
    cutab = struct.pack("<II", 0, 0)
    pctab = b"\x00" * 16
    if generation == "1.16":
        magic, header_fields = 0xFFFFFFFA, 7
    else:
        magic, header_fields = 0xFFFFFFF1, 8
    header_size = 8 + header_fields * 8
    funcname_off = header_size
    cu_off = funcname_off + len(names)
    filetab_off = cu_off + len(cutab)
    pctab_off = filetab_off + len(filetab)
    pcln_off = pctab_off + len(pctab)
    # functab pairs, then _func records
    pair_size = 16 if generation == "1.16" else 8
    records_at = (len(FUNCS) + 1) * pair_size
    functab = b""
    records = b""
    for i, ((name, entry), nameoff) in enumerate(
            zip(FUNCS, nameoffs)):
        funcoff = records_at + len(records)
        if generation == "1.16":
            functab += struct.pack("<QQ", 0x400000 + entry,
                                   funcoff)
            records += struct.pack("<Qi", 0x400000 + entry,
                                   nameoff) + b"\0" * 32
        else:
            functab += struct.pack("<II", entry, funcoff)
            records += struct.pack("<Iii", entry, nameoff, 0) \
                + b"\0" * 28
    end_entry = FUNCS[-1][1] + 0x80
    if generation == "1.16":
        functab += struct.pack("<QQ", 0x400000 + end_entry, 0)
        fields = [len(FUNCS), len(FILES), funcname_off, cu_off,
                  filetab_off, pctab_off, pcln_off]
    else:
        functab += struct.pack("<II", end_entry, 0)
        fields = [len(FUNCS), len(FILES), 0x400000,
                  funcname_off, cu_off, filetab_off, pctab_off,
                  pcln_off]
    header = struct.pack("<I", magic) + bytes([0, 0, 1, 8]) \
        + struct.pack("<" + "Q" * len(fields), *fields)
    return header + names + cutab + filetab + pctab \
        + functab + records


def build_buildinfo():
    modinfo = (
        "path\tgithub.com/nocoe/proj/cmd/app\n"
        "mod\tgithub.com/nocoe/proj\tv1.2.3\t\n"
        "dep\tgithub.com/foo/bar\tv0.9.0\th1:abc=\n"
        "dep\tgithub.com/old/lib\tv1.0.0\th1:def=\n"
        "=>\t../local/lib\t\n"
        "build\t-buildmode=exe\n"
        "build\tCGO_ENABLED=1\n"
        "build\tGOOS=linux\n"
        "build\tvcs.modified=true\n")
    raw_mod = b"0" + b"\x01" * 16 + modinfo.encode() \
        + b"\n" + b"\x02" * 16

    def inline(raw):
        # uvarint length, small enough for one/two bytes here
        n = len(raw)
        if n < 128:
            return bytes([n]) + raw
        return bytes([(n & 0x7F) | 0x80, n >> 7]) + raw

    return b"\xff Go buildinf:" + bytes([8, 2]) + b"\0" * 16 \
        + inline(b"go1.22.0") + inline(raw_mod)


def build_elf():
    """elf64 with .gopclntab + .go.buildinfo + .shstrtab"""
    pclntab = build_pclntab()
    buildinfo = build_buildinfo()
    shstr = b"\0.gopclntab\0.go.buildinfo\0.shstrtab\0"
    ehdr_size = 64
    pcln_at = ehdr_size
    bi_at = pcln_at + len(pclntab)
    shstr_at = bi_at + len(buildinfo)
    shoff = shstr_at + len(shstr)
    names_at = {".gopclntab": 1, ".go.buildinfo": 12,
                ".shstrtab": 26}

    def shdr(name, addr, offset, size):
        return struct.pack("<IIQQQQIIQQ",
                           names_at.get(name, 0), 1, 0, addr,
                           offset, size, 0, 0, 8, 0)

    ehdr = bytearray(64)
    ehdr[:4] = b"\x7fELF"
    ehdr[4], ehdr[5], ehdr[6] = 2, 1, 1
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16,
                     2, 0x3E, 1, 0x401000, 0, shoff, 0,
                     64, 0, 0, 64, 4, 3)
    sections = b"\0" * 64 \
        + shdr(".gopclntab", 0x500000, pcln_at, len(pclntab)) \
        + shdr(".go.buildinfo", 0x600000, bi_at, len(buildinfo)) \
        + shdr(".shstrtab", 0, shstr_at, len(shstr))
    return bytes(ehdr) + pclntab + buildinfo + shstr + sections


class GoTest(unittest.TestCase):
    def test_elf_sections_and_buildinfo(self):
        r = parse_go(build_elf(), "app")
        self.assertEqual(r["container"], "elf")
        self.assertEqual(r["pclntab"]["found_via"],
                         "section .gopclntab")
        self.assertEqual(r["counts"]["functions"], len(FUNCS))
        self.assertEqual(r["counts"]["source_files"], 2)
        bi = r["buildinfo"]
        self.assertEqual(bi["go_version"], "go1.22.0")
        self.assertEqual(bi["path"],
                         "github.com/nocoe/proj/cmd/app")
        self.assertEqual(bi["module"]["version"], "v1.2.3")
        self.assertEqual(len(bi["deps"]), 2)
        self.assertEqual(bi["deps"][1]["replaced_by"],
                         "../local/lib")
        self.assertEqual(bi["build_settings"]["CGO_ENABLED"],
                         "1")
        main = [f["name"] for f in r["main_functions"]]
        self.assertEqual(main, ["main.main", "main.helper"])
        self.assertEqual(r["main_functions"][0]["entry"],
                         0x400000 + 0x1100)
        self.assertEqual(r["main_functions"][0]["size"], 0x80)
        pkgs = {p["package"] for p in r["top_packages"]}
        self.assertIn("gopkg.in/yaml.v3", pkgs)
        self.assertIn("github.com/x/y", pkgs)
        kinds = {f["kind"] for f in r["findings"]}
        self.assertIn("interesting-package", kinds)   # os/exec
        self.assertIn("cgo-enabled", kinds)
        self.assertIn("module-replaced", kinds)
        self.assertIn("build-paths-leak", kinds)
        self.assertIn("vcs-modified", kinds)
        json.dumps(r)

    def test_magic_scan_fallback(self):
        # no container at all, tables buried in junk like a pe
        blob = b"MZ" + b"\x90" * 500 + build_pclntab() \
            + build_buildinfo()
        r = parse_go(blob, "app.exe")
        self.assertIn("magic scan", r["pclntab"]["found_via"])
        self.assertEqual(r["counts"]["functions"], len(FUNCS))
        self.assertEqual(r["buildinfo"]["go_version"],
                         "go1.22.0")

    def test_go116_layout(self):
        blob = b"\x7fELF" + b"\0" * 100 + build_pclntab("1.16")
        r = parse_go(blob, "old")
        self.assertEqual(r["pclntab"]["generation"],
                         "go1.16/1.17")
        self.assertEqual(r["counts"]["functions"], len(FUNCS))
        self.assertEqual(r["main_functions"][0]["entry"],
                         0x400000 + 0x1100)

    def test_legacy_pclntab_detected_not_parsed(self):
        blob = struct.pack("<I", 0xFFFFFFFB) \
            + bytes([0, 0, 1, 8]) + b"\0" * 64 \
            + build_buildinfo()
        r = parse_go(blob, "ancient")
        self.assertEqual(r["pclntab"]["generation"],
                         "go1.2-1.15")
        self.assertIsNone(r["counts"]["functions"])
        self.assertTrue(any("not parsed" in w
                            for w in r["warnings"]))
        self.assertEqual(r["buildinfo"]["go_version"],
                         "go1.22.0")

    def test_not_go_and_corrupt(self):
        with self.assertRaises(GoError):
            parse_go(b"\x7fELF" + b"\0" * 200, "ls")
        with self.assertRaises(GoError):
            parse_go(b"hello world, no tables here", "x")
        # magic with lying header must not validate
        lying = struct.pack("<I", 0xFFFFFFF1) \
            + bytes([0, 0, 1, 8]) \
            + struct.pack("<8Q", 10**9, 1, 0, 8, 9, 10, 11, 12)
        with self.assertRaises(GoError):
            parse_go(lying, "lying")
        # truncated real table: partial, no crash
        blob = build_elf()[:200]
        try:
            r = parse_go(blob, "cut")
            json.dumps(r)
        except GoError:
            pass

    def test_split_package(self):
        self.assertEqual(_split_package("main.main"),
                         ("main", "main"))
        self.assertEqual(
            _split_package("gopkg.in/yaml.v3.Unmarshal"),
            ("gopkg.in/yaml.v3", "Unmarshal"))
        self.assertEqual(
            _split_package("github.com/x/y.(*T).Run"),
            ("github.com/x/y", "(*T).Run"))
        self.assertEqual(_split_package("runtime/cgo._cgo_x"),
                         ("runtime/cgo", "_cgo_x"))

    def test_cli_and_mcp(self):
        from matryoshka.cli import main
        from matryoshka.mcp import TOOLS, handle
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "app"
            p.write_bytes(build_elf())
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(["go", str(p)]), 0)
            self.assertIn("go1.22.0", out.getvalue())
            self.assertIn("main.main", out.getvalue())
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    main(["go", str(p), "--json"]), 0)
            self.assertEqual(main(["go", str(p) + ".nope"]), 1)
            names = [t["name"] for t in TOOLS]
            self.assertIn("analyze_go", names)
            reply = handle({
                "jsonrpc": "2.0", "id": 1,
                "method": "tools/call",
                "params": {"name": "analyze_go",
                           "arguments": {"path": str(p)}}})
            self.assertFalse(reply["result"]["isError"])
            data = json.loads(
                reply["result"]["content"][0]["text"])
            self.assertEqual(data["counts"]["functions"],
                             len(FUNCS))


if __name__ == "__main__":
    unittest.main()
