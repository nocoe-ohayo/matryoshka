import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from matryoshka.wasm import parse_wasm


def uleb(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def name(s):
    raw = s.encode()
    return uleb(len(raw)) + raw


def section(sid, payload):
    return bytes([sid]) + uleb(len(payload)) + payload


def vec(items):
    return uleb(len(items)) + b"".join(items)


def build_module():
    types = section(1, vec([b"\x60\x00\x00",
                            b"\x60\x01\x7f\x01\x7f"]))
    imports = section(2, vec([
        name("env") + name("log") + b"\x00" + uleb(1),
        name("wasi_snapshot_preview1") + name("fd_write")
        + b"\x00" + uleb(0),
        name("env") + name("memory") + b"\x02\x00\x01",
    ]))
    funcs = section(3, vec([uleb(0)]))
    exports = section(7, vec([
        name("run") + b"\x00" + uleb(2),
        name("memory") + b"\x02" + uleb(0),
    ]))
    code_body = uleb(0) + b"\x0b"  # no locals, end
    code = section(10, vec([uleb(len(code_body)) + code_body]))
    blob = b"hello http://example.com/x api_key= hunter2\x00"
    data = section(11, vec([b"\x00\x41\x00\x0b"
                            + uleb(len(blob)) + blob]))
    names = section(0, name("name")
                    + b"\x00" + uleb(len(name("mymod")))
                    + name("mymod")
                    + b"\x01" + uleb(len(vec([uleb(2)
                                              + name("run_impl")])))
                    + vec([uleb(2) + name("run_impl")]))
    producers = section(0, name("producers") + vec([
        name("language") + vec([name("Rust") + name("1.80")])]))
    return (b"\x00asm\x01\x00\x00\x00" + types + imports + funcs
            + exports + code + data + names + producers)


class WasmTests(unittest.TestCase):
    def test_full_module(self):
        r = parse_wasm(build_module(), "m.wasm")
        self.assertNotIn("error", r)
        self.assertEqual(r["counts"]["imports"], 3)
        self.assertEqual(r["counts"]["functions"], 1)
        self.assertEqual(r["module_name"], "mymod")
        self.assertFalse(r["stripped"])
        self.assertEqual(r["function_names"], {"2": "run_impl"})
        self.assertEqual(r["producers"]["language"][0]["name"],
                         "Rust")
        self.assertIn("http://example.com/x", r["urls"])
        self.assertEqual(r["secret_shaped"], 1)
        kinds = {f["kind"] for f in r["findings"]}
        self.assertIn("wasi", kinds)
        self.assertIn("memory-exported", kinds)
        self.assertIn("cleartext-url", kinds)
        # secret value itself is in data strings, but findings
        # must not quote it
        for f in r["findings"]:
            self.assertNotIn("hunter2", f["detail"])

    def test_bad_magic(self):
        r = parse_wasm(b"not wasm at all")
        self.assertIn("error", r)

    def test_lying_section_size_keeps_partial(self):
        mod = build_module()
        # chop the tail: last section now overruns
        r = parse_wasm(mod[:-3])
        self.assertIn("error", r)
        self.assertGreater(len(r["sections"]), 3)

    def test_huge_count_rejected(self):
        payload = uleb(50_000_000)
        mod = b"\x00asm\x01\x00\x00\x00" + section(3, payload)
        r = parse_wasm(mod)
        self.assertIn("error", r)

    def test_empty_module(self):
        r = parse_wasm(b"\x00asm\x01\x00\x00\x00")
        self.assertNotIn("error", r)
        self.assertEqual(r["counts"]["functions"], 0)
        self.assertTrue(r["stripped"])


if __name__ == "__main__":
    unittest.main()
