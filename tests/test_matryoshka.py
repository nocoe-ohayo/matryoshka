import io
import json
import struct
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from axml_builder import build_axml  # noqa: E402
from dexbuild import build_dex, invoke35c, method_index, string_index  # noqa: E402

from matryoshka import analyze  # noqa: E402
from matryoshka.analysis import parse_manifest_exported  # noqa: E402
from matryoshka.cli import main, render_mermaid, render_text  # noqa: E402
from matryoshka.dex import DexError, decode, invoke_regs, parse_dex  # noqa: E402

EXTRA = [
    ("Landroid/content/Intent;", "getStringExtra",
     "(Ljava/lang/String;)Ljava/lang/String;"),
    ("Ljava/lang/Runtime;", "exec",
     "(Ljava/lang/String;)Ljava/lang/Process;"),
    ("Landroid/webkit/WebView;", "loadUrl", "(Ljava/lang/String;)V"),
    ("Ljava/lang/Class;", "forName",
     "(Ljava/lang/String;)Ljava/lang/Class;"),
]
STRINGS = ["cmd", "https://example.com"]


def main_classes():
    return [
        {"descriptor": "Lcom/x/Main;", "super": "Landroid/app/Activity;",
         "methods": [{"name": "onCreate", "proto": "(Landroid/os/Bundle;)V",
                      "access": 0x1, "registers": 6, "ins": 2,
                      "insns": [0x000E]}]},
        {"descriptor": "Lcom/x/Helper;", "super": "Ljava/lang/Object;",
         "methods": [{"name": "run", "proto": "(Ljava/lang/String;)V",
                      "access": 0x9, "registers": 4, "ins": 1,
                      "insns": [0x000E]}]},
        {"descriptor": "Lcom/x/Dead;", "super": "Ljava/lang/Object;",
         "methods": [{"name": "never", "proto": "()V", "access": 0x9,
                      "registers": 3, "ins": 0, "insns": [0x000E]}]},
    ]


def make_dex():
    classes = main_classes()
    kw = dict(extra_methods=EXTRA, extra_strings=STRINGS)
    get_extra = method_index(classes, *EXTRA[0], **kw)
    exec_idx = method_index(classes, *EXTRA[1], **kw)
    load_idx = method_index(classes, *EXTRA[2], **kw)
    forname_idx = method_index(classes, *EXTRA[3], **kw)
    run_idx = method_index(classes, "Lcom/x/Helper;", "run",
                           "(Ljava/lang/String;)V", **kw)
    cmd = string_index(classes, "cmd", **kw)
    url = string_index(classes, "https://example.com", **kw)
    # onCreate: v4=this v5=bundle. fake intent in v0, key in v1,
    # tainted string lands v2, helper(v2). also const url -> loadUrl
    # (reachable, not tainted) and a forName (blind spot).
    classes[0]["methods"][0]["insns"] = (
        [0x011A, cmd]
        + invoke35c(0x6E, get_extra, [0, 1]) + [0x020C]
        + invoke35c(0x71, run_idx, [2])
        + [0x011A, url]
        + invoke35c(0x6E, load_idx, [0, 1])
        + invoke35c(0x71, forname_idx, [1]) + [0x030C]
        + [0x000E])
    # Helper.run: v3 = param. exec(v3) on a fake runtime in v0.
    classes[1]["methods"][0]["insns"] = (
        invoke35c(0x6E, exec_idx, [0, 3]) + [0x010C, 0x000E])
    # Dead.never: exec with a constant, nobody calls it.
    classes[2]["methods"][0]["insns"] = (
        [0x011A, url] + invoke35c(0x6E, exec_idx, [0, 1])
        + [0x020C, 0x000E])
    return build_dex(classes, **kw)


def write_apk(td, dexes, manifest=None):
    apk = Path(td) / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        if manifest:
            zf.writestr("AndroidManifest.xml", manifest)
        for i, dex in enumerate(dexes):
            name = "classes.dex" if i == 0 else f"classes{i + 1}.dex"
            zf.writestr(name, dex)
    return apk


class DexParseTest(unittest.TestCase):
    def test_parse_roundtrip(self):
        dex = parse_dex(make_dex())
        names = {m.ref.name for m in dex.defined}
        self.assertEqual(names, {"onCreate", "run", "never"})
        self.assertEqual(dex.supers["Lcom/x/Main;"],
                         "Landroid/app/Activity;")

    def test_bad_magic(self):
        with self.assertRaises(DexError):
            parse_dex(b"nope" + b"\x00" * 200)

    def test_truncated(self):
        with self.assertRaises(DexError):
            parse_dex(make_dex()[:80])

    def test_decode_skips_payloads(self):
        # packed-switch payload (3 units of payload header + data)
        # then return-void; decode must land on the return.
        insns = [0x0100, 0, 0, 0, 0x000E]
        got = [(i.pc, i.op) for i in decode(insns)]
        self.assertEqual(got, [(4, 0x0E)])

    def test_invoke_range_regs(self):
        insns = [0x74 | (3 << 8), 7, 10]
        (insn,) = list(decode(insns))
        self.assertEqual(invoke_regs(insn), (7, [10, 11, 12]))


class AnalysisTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.apk = write_apk(self.td.name, [make_dex()])
        self.report = analyze(str(self.apk))

    def tearDown(self):
        self.td.cleanup()

    def test_tainted_exec_path(self):
        tainted = [p for p in self.report.paths if p.tainted]
        self.assertEqual(len(tainted), 1)
        p = tainted[0]
        self.assertEqual(p.hit.sink.name, "exec")
        self.assertEqual(p.hit.severity, "critical")
        self.assertEqual([s.name for s in p.steps], ["onCreate", "run"])
        self.assertTrue(any("getStringExtra" in s
                            for s in p.hit.origins))

    def test_const_loadurl_reachable_not_tainted(self):
        hits = [p for p in self.report.paths
                if p.hit.sink.name == "loadUrl"]
        self.assertEqual(len(hits), 1)
        self.assertFalse(hits[0].tainted)

    def test_unreachable_sink_listed(self):
        names = [h.method.name for h in self.report.unreachable_sinks]
        self.assertIn("never", names)

    def test_reflection_counted(self):
        self.assertEqual(self.report.reflection_calls, 1)

    def test_entry_is_lifecycle(self):
        self.assertIn("com.x.Main.onCreate",
                      [e.pretty() for e in self.report.entries])

    def test_json_shape(self):
        d = json.loads(json.dumps(self.report.to_dict()))
        self.assertEqual(d["dex_files"], ["classes.dex"])
        self.assertTrue(d["paths"][0]["hit"]["tainted"])

    def test_text_and_mermaid(self):
        text = render_text(self.report)
        self.assertIn("TAINTED", text)
        self.assertIn("blind spot", text)
        self.assertIn("graph LR", render_mermaid(self.report))

    def test_max_depth_cuts_path(self):
        report = analyze(str(self.apk), max_depth=0)
        self.assertFalse(any(p.hit.sink.name == "exec"
                             for p in report.paths))

    def test_cli_fail_on(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main([str(self.apk), "--fail-on", "critical"])
        self.assertEqual(code, 2)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([str(self.apk), "--json"]), 0)

    def test_cli_bad_target(self):
        err = io.StringIO()
        with redirect_stderr(err):
            code = main([str(Path(self.td.name) / "nope.apk")])
        self.assertEqual(code, 1)


class ManifestTest(unittest.TestCase):
    def test_exported_explicit_and_filter(self):
        tree = ("manifest", {"package": "com.x"}, [
            ("application", {}, [
                ("activity", {"name": ".Main", "exported": True}, []),
                ("activity", {"name": ".Hidden", "exported": False}, []),
                ("receiver", {"name": "com.x.R"}, [
                    ("intent-filter", {}, [])]),
                ("service", {"name": ".Svc"}, []),
            ])])
        got = parse_manifest_exported(build_axml(tree))
        self.assertEqual(sorted(got), ["Lcom/x/Main;", "Lcom/x/R;"])

    def test_exported_entry_kind(self):
        tree = ("manifest", {"package": "com.x"}, [
            ("application", {}, [
                ("activity", {"name": ".Main", "exported": True}, [])])])
        with tempfile.TemporaryDirectory() as td:
            apk = write_apk(td, [make_dex()], build_axml(tree))
            report = analyze(str(apk))
        self.assertEqual(report.exported, ["com.x.Main"])
        kinds = {p.entry_kind for p in report.paths}
        self.assertIn("exported", kinds)


class MultiDexTest(unittest.TestCase):
    def test_two_dex_apk(self):
        with tempfile.TemporaryDirectory() as td:
            apk = write_apk(td, [make_dex(), make_dex()])
            report = analyze(str(apk))
        self.assertEqual(report.dex_files,
                         ["classes.dex", "classes2.dex"])
        # first dex wins, same as ART shadowing
        self.assertEqual(report.methods, 3)

    def test_directory_of_dex(self):
        with tempfile.TemporaryDirectory() as td:
            Path(td, "classes.dex").write_bytes(make_dex())
            report = analyze(td)
        self.assertTrue(any(p.tainted for p in report.paths))

    def test_apk_without_dex(self):
        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "empty.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("readme.txt", "hi")
            with self.assertRaises(DexError):
                analyze(str(apk))

    def test_broken_second_dex_warns_not_dies(self):
        with tempfile.TemporaryDirectory() as td:
            apk = write_apk(td, [make_dex(), b"dex\n999\x00" + b"\x00" * 200])
            report = analyze(str(apk))
        self.assertEqual(len(report.dex_files), 1)
        self.assertTrue(report.warnings)


class FlowTest(unittest.TestCase):
    """field stash, return summary, subclass override"""

    def _report(self, classes, extra=EXTRA, strings=STRINGS, fields=()):
        kw = dict(extra_methods=extra, extra_strings=strings,
                  extra_fields=fields)
        dex = build_dex(classes, **kw)
        with tempfile.TemporaryDirectory() as td:
            return analyze(str(write_apk(td, [dex]))), kw

    def test_return_summary_carries_taint(self):
        classes = main_classes()
        kw = dict(extra_methods=EXTRA, extra_strings=STRINGS)
        get_extra = method_index(classes, *EXTRA[0], **kw)
        exec_idx = method_index(classes, *EXTRA[1], **kw)
        run_idx = method_index(classes, "Lcom/x/Helper;", "run",
                               "(Ljava/lang/String;)V", **kw)
        cmd = string_index(classes, "cmd", **kw)
        # helper returns its param instead of exec-ing it; caller
        # execs the result. summary has to carry the taint back.
        classes[1]["methods"][0].update(
            proto="(Ljava/lang/String;)Ljava/lang/String;")
        # proto changed, indices changed, redo them
        kw = dict(extra_methods=EXTRA, extra_strings=STRINGS)
        get_extra = method_index(classes, *EXTRA[0], **kw)
        exec_idx = method_index(classes, *EXTRA[1], **kw)
        run_idx = method_index(classes, "Lcom/x/Helper;", "run",
                               "(Ljava/lang/String;)Ljava/lang/String;",
                               **kw)
        cmd = string_index(classes, "cmd", **kw)
        classes[0]["methods"][0]["insns"] = (
            [0x011A, cmd] + invoke35c(0x6E, get_extra, [0, 1])
            + [0x020C] + invoke35c(0x71, run_idx, [2]) + [0x030C]
            + invoke35c(0x6E, exec_idx, [0, 3]) + [0x010C, 0x000E])
        classes[1]["methods"][0]["insns"] = [0x0311]  # return-object v3
        report, _ = self._report(classes)
        tainted = [p for p in report.paths if p.tainted]
        self.assertEqual(len(tainted), 1)
        self.assertEqual(tainted[0].hit.sink.name, "exec")

    def test_subclass_override_is_reached(self):
        classes = [
            {"descriptor": "Lcom/x/Main;",
             "super": "Landroid/app/Activity;",
             "methods": [{"name": "onCreate",
                          "proto": "(Landroid/os/Bundle;)V",
                          "access": 0x1, "registers": 6, "ins": 2,
                          "insns": [0x000E]}]},
            {"descriptor": "Lcom/x/Base;", "super": "Ljava/lang/Object;",
             "methods": [{"name": "handle",
                          "proto": "(Ljava/lang/String;)V",
                          "access": 0x401, "registers": 2, "ins": 2}]},
            {"descriptor": "Lcom/x/Sub;", "super": "Lcom/x/Base;",
             "methods": [{"name": "handle",
                          "proto": "(Ljava/lang/String;)V",
                          "access": 0x1, "registers": 4, "ins": 2,
                          "insns": [0x000E]}]},
        ]
        kw = dict(extra_methods=EXTRA, extra_strings=STRINGS)
        get_extra = method_index(classes, *EXTRA[0], **kw)
        exec_idx = method_index(classes, *EXTRA[1], **kw)
        handle_idx = method_index(classes, "Lcom/x/Base;", "handle",
                                  "(Ljava/lang/String;)V", **kw)
        cmd = string_index(classes, "cmd", **kw)
        classes[0]["methods"][0]["insns"] = (
            [0x011A, cmd] + invoke35c(0x6E, get_extra, [0, 1])
            + [0x020C] + invoke35c(0x6E, handle_idx, [0, 2])
            + [0x000E])
        # Sub.handle: v2=this v3=param, exec(param)
        classes[2]["methods"][0]["insns"] = (
            invoke35c(0x6E, exec_idx, [0, 3]) + [0x010C, 0x000E])
        report, _ = self._report(classes)
        tainted = [p for p in report.paths if p.tainted]
        self.assertEqual(len(tainted), 1)
        self.assertEqual(tainted[0].steps[-1].owner, "Lcom/x/Sub;")

    def test_field_stash_carries_taint(self):
        from dexbuild import field_index
        classes = main_classes()
        classes[1]["fields"] = [("stash", "Ljava/lang/String;", 0x9)]
        kw = dict(extra_methods=EXTRA, extra_strings=STRINGS)
        get_extra = method_index(classes, *EXTRA[0], **kw)
        exec_idx = method_index(classes, *EXTRA[1], **kw)
        run_idx = method_index(classes, "Lcom/x/Helper;", "run",
                               "(Ljava/lang/String;)V", **kw)
        stash = field_index(classes, "Lcom/x/Helper;", "stash",
                            "Ljava/lang/String;", **kw)
        cmd = string_index(classes, "cmd", **kw)
        # onCreate: source -> sput-object stash, then run("x")
        classes[0]["methods"][0]["insns"] = (
            [0x011A, cmd] + invoke35c(0x6E, get_extra, [0, 1])
            + [0x020C, 0x0267, stash, 0x011A, cmd]
            + invoke35c(0x71, run_idx, [1]) + [0x000E])
        # run: sget-object v1, stash; exec(v1)
        classes[1]["methods"][0]["insns"] = (
            [0x0162, stash] + invoke35c(0x6E, exec_idx, [0, 1])
            + [0x020C, 0x000E])
        report, _ = self._report(classes)
        self.assertTrue(any(p.tainted for p in report.paths))

    def test_mutated_dex_never_crashes_weird(self):
        import random
        rng = random.Random(42)
        blob = bytearray(make_dex())
        for _ in range(400):
            mutated = bytearray(blob)
            for _ in range(rng.randint(1, 8)):
                mutated[rng.randrange(len(mutated))] = rng.randrange(256)
            try:
                parse_dex(bytes(mutated))
            except DexError:
                pass


class PolishTest(unittest.TestCase):
    def test_opcode_lengths_switch_and_filled(self):
        insns = [0x0124, 0, 0, 0x012A, 0, 0, 0x00FA, 0, 0,
                 0x00FE, 0, 0, 0, 0x000E]
        got = [(i.pc, i.op) for i in decode(insns)]
        self.assertEqual(got, [(0, 0x24), (3, 0x2A), (6, 0xFA),
                               (9, 0xFE), (13, 0x0E)])

    def test_corrupt_apk_is_clean_error(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "x.apk"
            bad.write_text("hello")
            with redirect_stderr(io.StringIO()):
                self.assertEqual(main([str(bad)]), 1)

    def test_html_and_mcp(self):
        from matryoshka.cli import render_html
        from matryoshka.mcp import handle
        with tempfile.TemporaryDirectory() as td:
            apk = write_apk(td, [make_dex()])
            report = analyze(str(apk))
            page = render_html(report)
            self.assertIn("TAINTED", page)
            self.assertIn("blind spots", page)
            from test_disasm import make_elf
            elf = str(Path(td) / "libx.so")
            Path(elf).write_bytes(make_elf(
                struct.pack("<II", 0xD65F03C0, 0xD65F03C0)))
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["funcs", elf]), 0)
            self.assertIn("functions", out.getvalue())
            reply = handle({"jsonrpc": "2.0", "id": 1,
                            "method": "tools/list"})
            names = [t["name"] for t in reply["result"]["tools"]]
            self.assertIn("analyze_apk", names)
            reply = handle({"jsonrpc": "2.0", "id": 2,
                            "method": "tools/call",
                            "params": {"name": "tainted_paths",
                                       "arguments": {
                                           "path": str(apk)}}})
            self.assertFalse(reply["result"]["isError"])
            data = json.loads(
                reply["result"]["content"][0]["text"])
            self.assertTrue(data["paths"])
            self.assertTrue(all(p["hit"]["tainted"]
                                for p in data["paths"]))

    def test_native_blob_relative_dir(self):
        # relative dir path used to fail every legit entry
        import os
        from matryoshka.mcp import _native_blob
        with tempfile.TemporaryDirectory() as td:
            lib = Path(td) / "lib" / "arm64"
            lib.mkdir(parents=True)
            (lib / "libx.so").write_bytes(b"\x7fELFfake")
            cwd = os.getcwd()
            os.chdir(td)
            try:
                self.assertEqual(
                    _native_blob(".", "lib/arm64/libx.so"),
                    b"\x7fELFfake")
                with self.assertRaises(DexError):
                    _native_blob(".", "../outside.so")
            finally:
                os.chdir(cwd)

    def test_mermaid_escapes_names(self):
        with tempfile.TemporaryDirectory() as td:
            apk = write_apk(td, [make_dex()])
            out = render_mermaid(analyze(str(apk)))
            self.assertNotIn("<init>", out)


class BrowseTest(unittest.TestCase):
    def browser(self, td):
        from matryoshka.browse import Browser
        return Browser(str(write_apk(td, [make_dex()])))

    def test_classes_methods_strings_search(self):
        with tempfile.TemporaryDirectory() as td:
            b = self.browser(td)
            names = [c["name"] for c in b.classes()]
            self.assertIn("com.x.Main", names)
            self.assertEqual([c["name"] for c in b.classes("helper")],
                             ["com.x.Helper"])
            run = b.methods("run")
            self.assertEqual(run[0]["class"], "com.x.Helper")
            hits = b.strings("example.com", with_xrefs=True)
            self.assertTrue(hits and hits[0]["xrefs"])
            found = b.search("helper")
            self.assertTrue(found["classes"] and found["methods"])

    def test_show_xrefs_class_info(self):
        with tempfile.TemporaryDirectory() as td:
            b = self.browser(td)
            shown = b.show("com.x.Helper.run")
            self.assertIn("exec", shown["pseudocode"])
            self.assertIn("not jadx", shown["pseudocode"])
            self.assertTrue(any("onCreate" in c
                                for c in shown["callers"]))
            xr = b.xrefs("string:cmd")
            self.assertTrue(xr["xrefs"])
            info = b.class_info("com.x.Main")
            self.assertEqual(info["super"], "android.app.Activity")
            with self.assertRaises(DexError):
                b.show("com.x.Nope.nah")
            with self.assertRaises(DexError):
                b.classes("[bad", regex=True)

    def test_cli_subcommands_and_mcp_tools(self):
        from matryoshka.mcp import handle
        with tempfile.TemporaryDirectory() as td:
            apk = str(write_apk(td, [make_dex()]))
            for argv in (["classes", apk], ["methods", apk, "run"],
                         ["strings", apk, "cmd", "--xrefs"],
                         ["search", apk, "helper"],
                         ["class", apk, "com.x.Main"],
                         ["show", apk, "com.x.Helper.run"],
                         ["xrefs", apk, "com.x.Helper.run"],
                         ["unpack", apk],
                         ["classes", apk, "--json"]):
                with redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(main(argv), 0, argv)
                self.assertTrue(out.getvalue().strip(), argv)
            reply = handle({"jsonrpc": "2.0", "id": 1,
                            "method": "tools/list"})
            names = [t["name"] for t in reply["result"]["tools"]]
            self.assertEqual(len(names), 30)
            self.assertIn("diff_targets", names)
            self.assertIn("native_xrefs", names)
            self.assertIn("unpack_tree", names)
            from test_disasm import make_elf
            elf = str(Path(td) / "libx.so")
            Path(elf).write_bytes(make_elf(
                struct.pack("<II", 0xD65F03C0, 0xD65F03C0)))
            for tool, args in (
                    ("list_classes", {"path": apk}),
                    ("search_strings", {"path": apk,
                                        "pattern": "cmd"}),
                    ("show_method", {"path": apk,
                                     "query": "com.x.Helper.run"}),
                    ("xrefs", {"path": apk, "query": "string:cmd"}),
                    ("unpack_tree", {"path": apk}),
                    ("native_xrefs", {"path": elf})):
                reply = handle({"jsonrpc": "2.0", "id": 2,
                                "method": "tools/call",
                                "params": {"name": tool,
                                           "arguments": args}})
                self.assertFalse(reply["result"]["isError"], tool)

    def test_skill_ships(self):
        root = Path(__file__).parent.parent
        skill = (root / "skills/matryoshka/SKILL.md").read_text()
        self.assertIn("name: matryoshka", skill)
        self.assertIn("matryoshka mcp", skill)
        plugin = json.loads(
            (root / ".claude-plugin/plugin.json").read_text())
        self.assertEqual(plugin["name"], "matryoshka")


if __name__ == "__main__":
    unittest.main()
