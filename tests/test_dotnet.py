import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).parent))

from dotnetbuild import build_assembly
from matryoshka.dotnet import DotnetError, parse_dotnet


class DotnetTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blob = build_assembly()
        cls.r = parse_dotnet(cls.blob, "app.exe")

    def test_identity(self):
        r = self.r
        self.assertEqual(r["kind"], "dotnet")
        self.assertEqual(r["assembly"]["name"], "app")
        self.assertEqual(r["assembly"]["version"], "1.2.3.4")
        self.assertEqual(r["entry_point"], "App.Program.Main")
        self.assertTrue(r["il_only"])
        self.assertTrue(r["strong_name_signed"])
        self.assertEqual(r["metadata_version"], "v4.0.30319")
        self.assertEqual(r["assembly_refs"][0]["name"],
                         "System.Runtime")

    def test_types_and_methods(self):
        types = {t["name"]: t for t in self.r["types"]}
        self.assertEqual(types["App.Program"]["method_count"], 4)
        self.assertEqual(types["App.Program"]["extends"],
                         "System.Object")
        self.assertTrue(types["App.Program"]["public"])
        methods = {m["full"]: m for m in self.r["methods"]}
        self.assertTrue(
            methods["App.Program.VirtualAlloc"]["pinvoke"])
        self.assertGreater(methods["App.Program.Helper"]["il_size"], 0)

    def test_entry_to_exec_path(self):
        self.assertEqual(len(self.r["paths"]), 1)
        p = self.r["paths"][0]
        self.assertEqual(p["path"], ["App.Program.Main",
                                     "App.Program.Helper"])
        self.assertEqual(p["sink"],
                         "System.Diagnostics.Process.Start")
        self.assertEqual(p["severity"], "critical")
        self.assertEqual(p["strings"], ["calc"])
        self.assertFalse(p["tainted"])   # reachable, said plainly

    def test_dead_sink_unreachable(self):
        un = self.r["unreachable_sinks"]
        self.assertEqual(len(un), 1)
        self.assertEqual(un[0]["holder"], "App.Program.Dead")

    def test_pinvoke_and_findings(self):
        self.assertEqual(self.r["pinvokes"],
                         [{"dll": "kernel32",
                           "import": "VirtualAlloc",
                           "method_rid": 4}])
        kinds = {f["kind"] for f in self.r["findings"]}
        self.assertIn("dangerous-pinvoke", kinds)
        self.assertIn("target-framework", kinds)
        self.assertIn("secret-shaped-strings", kinds)

    def test_user_strings_redacted(self):
        self.assertEqual(self.r["urls"],
                         ["https://example.com/x"])
        self.assertEqual(len(self.r["secrets_redacted"]), 1)
        self.assertNotIn("hunter2hunter2",
                         json.dumps(self.r["secrets_redacted"]))
        self.assertEqual(self.r["counts"]["user_strings"], 2)
        self.assertEqual(self.r["resources"][0]["name"],
                         "app.resources")

    def test_native_pe_rejected(self):
        blob = bytearray(self.blob)
        # zero the cli data directory (opt at 0x80+4+20, dirs +96)
        struct.pack_into("<II", blob, 0x80 + 24 + 96 + 14 * 8, 0, 0)
        with self.assertRaises(DotnetError):
            parse_dotnet(bytes(blob), "native.exe")

    def test_garbage_rejected(self):
        with self.assertRaises(DotnetError):
            parse_dotnet(b"not a pe at all", "x.exe")
        with self.assertRaises(DotnetError):
            parse_dotnet(b"MZ" + b"\0" * 200, "x.exe")

    def test_cli_and_mcp(self):
        from matryoshka.cli import main
        from matryoshka.mcp import TOOLS, handle
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "app.exe"
            p.write_bytes(self.blob)
            self.assertEqual(main(["dotnet", str(p)]), 0)
            self.assertEqual(main(["dotnet", str(p), "--json"]), 0)
            self.assertEqual(main(["dotnet", str(p) + ".nope"]), 1)
            names = [t["name"] for t in TOOLS]
            self.assertIn("analyze_dotnet", names)
            self.assertEqual(len(TOOLS), 34)
            resp = handle({"jsonrpc": "2.0", "id": 1,
                           "method": "tools/call",
                           "params": {"name": "analyze_dotnet",
                                      "arguments":
                                          {"path": str(p)}}})
            text = resp["result"]["content"][0]["text"]
            self.assertIn("Process.Start", text)


if __name__ == "__main__":
    unittest.main()
