import os
import random
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).parent))

from matryoshka.native_xref import analyze_native_xrefs  # noqa: E402
from test_disasm import make_elf  # noqa: E402

# make_elf layout: .text at 0x1000 (vaddr == file offset), entry
# there, JNI_OnLoad symbol over the whole code blob, helper
# symbol at 0x1008 with size 8. the fixtures below are built
# around that instead of fighting it.


def by_addr(result):
    return {f["addr"]: f for f in result["functions"]}


class XrefTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, name, blob):
        p = Path(self.tmp.name) / name
        p.write_bytes(blob)
        return str(p)

    def test_arm64_discovery_and_adrp_add_string(self):
        code = struct.pack(
            "<IIIIII",
            0x94000004,   # 0x1000 bl 0x1010 (no symbol there)
            0xD65F03C0,   # 0x1004 ret
            0x90000000,   # 0x1008 helper: adrp x0, 0x1000
            0x91006000,   # 0x100c add x0, x0, #0x18
            0xD503201F,   # 0x1010 nop
            0xD65F03C0)   # 0x1014 ret
        code += b"hello xref\0\0"          # string at 0x1018
        r = analyze_native_xrefs(self.write("libfoo.so",
                                            make_elf(code)))
        self.assertIsNone(r["error"], r)
        self.assertEqual(r["arch"], "arm64")
        self.assertEqual(r["entry"], 0x1000)
        funcs = by_addr(r)
        self.assertEqual(sorted(funcs), [0x1000, 0x1008, 0x1010])
        entry = funcs[0x1000]
        self.assertEqual(entry["source"], "entry")
        self.assertEqual(entry["name"], "JNI_OnLoad")
        self.assertEqual([c["addr"] for c in entry["calls"]],
                         [0x1010])
        found = funcs[0x1010]
        self.assertEqual(found["source"], "discovered")
        self.assertEqual(found["name"], "sub_1010")
        self.assertEqual(found["callers"], [0x1000])
        self.assertEqual(found["size"], 8)
        helper = funcs[0x1008]
        self.assertEqual(helper["source"], "symbol")
        self.assertEqual(helper["size"], 8)
        self.assertEqual(helper["strings"],
                         [{"addr": 0x1018, "text": "hello xref"}])
        self.assertEqual(len(r["string_xrefs"]), 1)
        xref = r["string_xrefs"][0]
        self.assertEqual(xref["text"], "hello xref")
        self.assertEqual(xref["xrefs"][0]["function"], 0x1008)
        self.assertEqual(xref["xrefs"][0]["site"], 0x100C)
        self.assertEqual(r["stats"]["discovered"], 1)
        self.assertFalse(r["stats"]["truncated"])

    def test_arm64_adrp_ldr_got_string(self):
        code = struct.pack(
            "<IIIIII",
            0x94000004,   # bl 0x1010
            0xD65F03C0,   # ret
            0x90000000,   # helper: adrp x0, 0x1000
            0xF9401000,   # ldr x0, [x0, #0x20]  (got slot 0x1020)
            0xD503201F,   # nop
            0xD65F03C0)   # ret
        code = code.ljust(0x20, b"\0")
        code += struct.pack("<Q", 0x1028)     # slot -> string
        code += b"got string here\0"
        r = analyze_native_xrefs(self.write("libfoo.so",
                                            make_elf(code)))
        self.assertIsNone(r["error"], r)
        helper = by_addr(r)[0x1008]
        self.assertEqual(helper["strings"],
                         [{"addr": 0x1028,
                           "text": "got string here"}])

    def test_x86_rip_relative_string_and_call(self):
        code = (bytes.fromhex("488d3d19000000")  # lea -> 0x1020
                + b"\x90"                        # 0x1007 nop
                + bytes.fromhex("e80b000000")    # helper: call
                + b"\xc3" + b"\x90" * 10        # ret, pad
                + bytes.fromhex("488d3501000000")  # lea -> 0x1020
                + b"\xc3")                       # 0x101f ret
        code += b"x86 string here\0"           # 0x1020
        r = analyze_native_xrefs(
            self.write("prog", make_elf(code, "x86_64")))
        self.assertIsNone(r["error"], r)
        self.assertEqual(r["arch"], "x86_64")
        funcs = by_addr(r)
        self.assertEqual(sorted(funcs), [0x1000, 0x1008, 0x1018])
        self.assertEqual(funcs[0x1000]["strings"],
                         [{"addr": 0x1020,
                           "text": "x86 string here"}])
        self.assertEqual(funcs[0x1018]["source"], "discovered")
        self.assertEqual(funcs[0x1018]["callers"], [0x1008])
        self.assertEqual(funcs[0x1018]["strings"][0]["addr"],
                         0x1020)
        xref = r["string_xrefs"][0]
        self.assertEqual({x["function"] for x in xref["xrefs"]},
                         {0x1000, 0x1018})

    def test_x86_loop_cfg_blocks_and_edges(self):
        code = bytes.fromhex(
            "90" * 8 +             # entry body, falls into helper
            "e805000000"           # 0x1008 helper: call 0x1012
            "c3"                   # ret
            "90909090"             # pad to 0x1012
            "31c0"                 # 0x1012 xor eax, eax
            "ffc0"                 # 0x1014 inc eax
            "83f803"               # 0x1016 cmp eax, 3
            "75f9"                 # 0x1019 jne 0x1014
            "c3")                  # ret
        r = analyze_native_xrefs(
            self.write("prog", make_elf(code, "x86_64")))
        self.assertIsNone(r["error"], r)
        func = by_addr(r)[0x1012]
        self.assertEqual(func["callers"], [0x1008])
        self.assertGreaterEqual(len(func["blocks"]), 2)
        self.assertTrue(any(e["kind"] == "branch"
                            and e["target"] == 0x1014
                            for e in func["edges"]))
        self.assertTrue(any(e["kind"] == "fallthrough"
                            for e in func["edges"]))

    def test_tail_jump_out_of_symbol_function(self):
        # helper is 8 bytes: jmp to a discovered function, ret
        # padding after it so the tail target isn't helper itself
        code = bytes.fromhex(
            "90" * 8 +
            "eb06"                 # 0x1008 helper: jmp 0x1010
            "c3" + "90" * 5 +
            "31c0c3")              # 0x1010 xor eax, eax; ret
        r = analyze_native_xrefs(
            self.write("prog", make_elf(code, "x86_64")))
        self.assertIsNone(r["error"], r)
        funcs = by_addr(r)
        self.assertIn(0x1010, funcs)
        self.assertEqual(funcs[0x1010]["source"], "discovered")
        tail = [c for c in funcs[0x1008]["calls"]
                if c["addr"] == 0x1010]
        self.assertEqual(len(tail), 1)
        self.assertEqual(tail[0]["kind"], "tail")
        self.assertEqual(funcs[0x1010]["callers"], [0x1008])

    def test_apk_lib_pick(self):
        code = struct.pack("<II", 0x94000001, 0xD65F03C0)
        code += struct.pack("<II", 0xD503201F, 0xD65F03C0)
        apk = Path(self.tmp.name) / "app.apk"
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("lib/x86_64/libfoo.so",
                       make_elf(b"\x55\x48\x89\xe5\xc3", "x86_64"))
            z.writestr("lib/arm64-v8a/libfoo.so", make_elf(code))
        r = analyze_native_xrefs(str(apk))
        self.assertIsNone(r["error"], r)
        self.assertEqual(r["arch"], "arm64")
        self.assertTrue(r["name"].endswith("libfoo.so"))
        r = analyze_native_xrefs(str(apk), lib="x86_64")
        self.assertEqual(r["arch"], "x86_64")
        r = analyze_native_xrefs(str(apk), lib="nope")
        self.assertIsNotNone(r["error"])
        self.assertEqual(r["functions"], [])

    def test_bytes_input_and_max_insns_cap(self):
        code = struct.pack("<IIII", 0x94000004, 0xD65F03C0,
                           0xD503201F, 0xD65F03C0)
        code += struct.pack("<II", 0xD503201F, 0xD65F03C0)
        blob = make_elf(code)
        r = analyze_native_xrefs(blob)
        self.assertIsNone(r["error"], r)
        self.assertEqual(r["name"], "<bytes>")
        r = analyze_native_xrefs(blob, max_insns=2)
        self.assertIsNone(r["error"], r)
        self.assertTrue(r["stats"]["truncated"])
        self.assertLessEqual(r["stats"]["instructions"], 2)
        self.assertTrue(any("max_insns" in w
                            for w in r["warnings"]))

    def test_bad_inputs_are_error_dicts(self):
        for path, kw in [
                ("/nonexistent/nope.so", {}),
                (self.tmp.name, {}),
                (self.write("junk.so", b"\x7fELF" + b"\0" * 10), {}),
                (self.write("junk.bin", b"hello world"), {}),
                (self.write("empty", b""), {}),
                ("/bin/ls", {"max_insns": 0}),
                ("/bin/ls", {"max_insns": "lots"}),
                ("/bin/ls", {"max_insns": True}),
                ("/bin/ls", {"lib": 123}),
        ]:
            r = analyze_native_xrefs(path, **kw)
            self.assertIsNotNone(r["error"], (path, kw, r))
            self.assertEqual(r["functions"], [])
            self.assertEqual(r["imports"], [])
            self.assertEqual(r["string_xrefs"], [])

    def test_mutated_elf_never_tracebacks(self):
        rng = random.Random(7)
        blob = make_elf(struct.pack(
            "<IIII", 0xA9BF7BFD, 0x94000001, 0xD503201F,
            0xD65F03C0) + struct.pack("<II", 0xD503201F,
                                      0xD65F03C0))
        for _ in range(60):
            mutated = bytearray(blob)
            for _ in range(rng.randrange(1, 40)):
                mutated[rng.randrange(len(mutated))] = \
                    rng.randrange(256)
            cut = rng.randrange(1, len(mutated) + 1)
            r = analyze_native_xrefs(bytes(mutated[:cut]),
                                     max_insns=5000)
            self.assertIn("error", r)
            self.assertIn("functions", r)
            addrs = [f["addr"] for f in r["functions"]]
            self.assertEqual(addrs, sorted(addrs))


class RealSampleTest(unittest.TestCase):
    def test_system_binary(self):
        # /bin/ls on some runners is a tiny wrapper with 3
        # functions, python is huge and truncates. take the
        # first system binary that is a fair sample.
        r = None
        for path in ("/bin/ls", "/bin/cat", "/usr/bin/head",
                     "/bin/echo", sys.executable):
            if not os.path.exists(path):
                continue
            cand = analyze_native_xrefs(path)
            if cand["error"] is None and cand["stats"]["functions"] > 10 \
                    and not cand["stats"]["truncated"]:
                r = cand
                break
        if r is None:
            self.skipTest("no fair system binary sample")
        self.assertIsNone(r["error"], r)
        stats = r["stats"]
        self.assertGreater(stats["functions"], 10)
        self.assertGreater(stats["discovered"], 5)
        self.assertGreater(stats["instructions"], 1000)
        self.assertGreater(stats["plt_calls"], 10)
        self.assertGreater(stats["strings"], 5)
        self.assertFalse(stats["truncated"])
        # imports are sorted most-called first and named, plt.got
        # stubs included, not stub_xxxx placeholders
        called = [i for i in r["imports"] if i["calls"]]
        self.assertTrue(called)
        self.assertEqual([i["calls"] for i in called],
                         sorted((i["calls"] for i in called),
                                reverse=True))
        if r["arch"] == "x86_64":
            self.assertFalse(any(i["name"].startswith("stub_")
                                 for i in called))
            # main is found through lea in _start, below entry
            self.assertLess(min(f["addr"] for f in r["functions"]),
                            r["entry"])
        # every caller/callee edge is symmetric
        funcs = by_addr(r)
        for f in r["functions"]:
            for call in f["calls"]:
                if call["addr"] in funcs:
                    self.assertIn(f["addr"],
                                  funcs[call["addr"]]["callers"])


if __name__ == "__main__":
    unittest.main()
