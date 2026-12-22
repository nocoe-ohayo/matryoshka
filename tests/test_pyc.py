import importlib.util
import io
import json
import marshal
import struct
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from matryoshka.pyc import PycError, analyze_pyc, parse_pyc

SRC = '''
import os, subprocess, base64
URL = "https://example.com/x"
API = "api_key= abcdefgh12345678"
BLOB = "QUJD" * 100
RAW = b"\\x00" * 600

def run(cmd, x=[1, 2], y=(3, 4)):
    """doc"""
    return eval(cmd) + os.system(cmd) + base64.b64decode(BLOB)

class T:
    def m(self, a=1.5, b={1, 2}, c={"k": None}, d=10**40):
        return f"hi {URL} {a}"

async def agen():
    yield 1
'''


def make_pyc(src=SRC, filename="/home/nocoe/app.py",
             hash_based=False):
    code = compile(src, filename, "exec")
    if hash_based:
        header = importlib.util.MAGIC_NUMBER \
            + struct.pack("<I", 0x3) + b"\x11" * 8
    else:
        header = importlib.util.MAGIC_NUMBER \
            + struct.pack("<III", 0, 1700000000, len(src))
    return header + marshal.dumps(code)


def oracle_qualnames(code, out=None):
    out = [] if out is None else out
    # co_qualname is 3.11+, before that the pyc only has the name
    out.append(getattr(code, "co_qualname", code.co_name))
    for const in code.co_consts:
        if hasattr(const, "co_name"):
            oracle_qualnames(const, out)
    return out


class PycTest(unittest.TestCase):
    def test_real_compiled_pyc(self):
        r = parse_pyc(make_pyc(), "app.pyc")
        self.assertEqual(r["header"]["python"],
                         f"{sys.version_info.major}."
                         f"{sys.version_info.minor}")
        self.assertFalse(r["header"]["hash_based"])
        self.assertEqual(r["header"]["source_size"], len(SRC))
        # own parser vs the real code object tree
        oracle = oracle_qualnames(
            compile(SRC, "/home/nocoe/app.py", "exec"))
        mine = [c["qualname"] for c in r["code_objects"]]
        self.assertEqual(sorted(mine), sorted(oracle))
        run = [c for c in r["code_objects"]
               if c["qualname"] == "run"][0]
        self.assertIn("eval", run["names"])
        self.assertIn("system", run["names"])
        self.assertEqual(run["varnames"], ["cmd", "x", "y"])
        self.assertEqual(r["hosts"], {"example.com": 1})
        self.assertEqual(len(r["secrets_redacted"]), 1)
        self.assertNotIn("abcdefgh12345678",
                         json.dumps(r))
        kinds = {f["kind"] for f in r["findings"]}
        self.assertIn("dangerous-name", kinds)
        self.assertIn("secret-shaped-consts", kinds)
        self.assertIn("embedded-blob-consts", kinds)
        self.assertIn("build-paths-leak", kinds)
        self.assertEqual(r["counts"]["long_bytes_consts"], 1)
        self.assertEqual(r["counts"]["base64_consts"], 1)
        json.dumps(r)

    def test_hash_based_header(self):
        r = parse_pyc(make_pyc(hash_based=True), "app.pyc")
        self.assertTrue(r["header"]["hash_based"])
        self.assertTrue(r["header"]["check_source"])
        self.assertEqual(r["header"]["source_hash"],
                         "11" * 8)

    def test_zipapp(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "app.pyz"
            with zipfile.ZipFile(p, "w") as zf:
                zf.writestr("__main__.py", "import app\n")
                zf.writestr("app.pyc", make_pyc())
                zf.writestr("broken.pyc", b"junkjunkjunkjunk")
            r = analyze_pyc(p)
            self.assertEqual(r["kind"], "zipapp")
            self.assertTrue(r["has_main"])
            self.assertEqual(r["counts"]["pyc"], 2)
            self.assertEqual(r["counts"]["py"], 1)
            self.assertEqual(len(r["modules"]), 1)
            self.assertTrue(any("broken.pyc" in w
                                for w in r["warnings"]))
            json.dumps(r)

    def test_corrupt_and_wrong_magic(self):
        with self.assertRaises(PycError):
            parse_pyc(b"not a pyc at all......", "x.pyc")
        # unknown magic
        blob = struct.pack("<H", 9999) + b"\r\n" + b"\0" * 12
        with self.assertRaises(PycError):
            parse_pyc(blob, "x.pyc")
        # 2.7 magic, recognised and refused
        blob = struct.pack("<H", 62211) + b"\r\n" + b"\0" * 12
        with self.assertRaises(PycError) as ctx:
            parse_pyc(blob, "x.pyc")
        self.assertIn("2.7", str(ctx.exception))
        # truncated marshal
        with self.assertRaises(PycError):
            parse_pyc(make_pyc()[:40], "x.pyc")
        # marshal payload that is not code
        blob = importlib.util.MAGIC_NUMBER \
            + struct.pack("<III", 0, 0, 0) \
            + marshal.dumps({"not": "code"})
        with self.assertRaises(PycError):
            parse_pyc(blob, "x.pyc")
        # trailing appended data is a warning, not a crash
        r = parse_pyc(make_pyc() + b"APPENDED", "x.pyc")
        self.assertTrue(any("trailing" in w
                            for w in r["warnings"]))

    def test_cli_and_mcp(self):
        from matryoshka.cli import main
        from matryoshka.mcp import TOOLS, handle
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "app.pyc"
            p.write_bytes(make_pyc())
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(["pyc", str(p)]), 0)
                self.assertEqual(main([str(p)]), 0)  # bare .pyc
            self.assertIn("run", out.getvalue())
            self.assertEqual(main(["pyc", str(p) + ".nope"]), 1)
            names = [t["name"] for t in TOOLS]
            self.assertIn("analyze_pyc", names)
            self.assertEqual(len(TOOLS), 35)
            reply = handle({
                "jsonrpc": "2.0", "id": 1,
                "method": "tools/call",
                "params": {"name": "analyze_pyc",
                           "arguments": {"path": str(p)}}})
            self.assertFalse(reply["result"]["isError"])
            data = json.loads(
                reply["result"]["content"][0]["text"])
            self.assertEqual(data["kind"], "pyc")


if __name__ == "__main__":
    unittest.main()
