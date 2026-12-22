import io
import random
import json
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
import test_formats  # noqa: E402

from matryoshka.cli import main  # noqa: E402
from matryoshka.dex import DexError  # noqa: E402
from matryoshka.diff import diff_targets, parse_manifest_detail  # noqa: E402
from matryoshka.mcp import TOOLS, handle  # noqa: E402

EXTRA = [
    ("Landroid/content/Intent;", "getStringExtra",
     "(Ljava/lang/String;)Ljava/lang/String;"),
    ("Ljava/lang/Runtime;", "exec",
     "(Ljava/lang/String;)Ljava/lang/Process;"),
    ("Landroid/webkit/WebView;", "loadUrl", "(Ljava/lang/String;)V"),
]
OLD_STRINGS = ["cmd", "https://old.example.com", "label-old",
               "label-new"]
NEW_STRINGS = OLD_STRINGS + [
    "https://new.example.net/hook?token=hunter2secret",
    "AKIAIOSFODNN7EXAMPLE",
]


def build_version(new=False, escalate=False):
    """old: loadUrl(const), Helper.run does nothing.
    new: extra -> Helper.run -> exec, plus the usual churn.
    escalate=True: Helper.run already execs its param in both,
    old passes a constant, new passes the intent extra."""
    strings = NEW_STRINGS if new else OLD_STRINGS
    kw = dict(extra_methods=EXTRA, extra_strings=strings)
    classes = [
        {"descriptor": "Lcom/x/Base;", "super": "Ljava/lang/Object;",
         "methods": []},
        {"descriptor": "Lcom/x/Iface;", "super": "Ljava/lang/Object;",
         "access": 0x601, "methods": []},
        {"descriptor": "Lcom/x/Main;",
         "super": "Landroid/app/Activity;",
         "interfaces": ["Lcom/x/Iface;"] if new else [],
         "methods": [{"name": "onCreate",
                      "proto": "(Landroid/os/Bundle;)V",
                      "access": 0x1, "registers": 6, "ins": 2,
                      "insns": [0x000E]}]},
        {"descriptor": "Lcom/x/Helper;",
         "super": "Lcom/x/Base;" if new else "Ljava/lang/Object;",
         "fields": [("count", "J" if new else "I", 0x1)]
         + ([("title", "Ljava/lang/String;", 0x1)] if new else []),
         "methods": [{"name": "run",
                      "proto": "(Ljava/lang/String;)V",
                      "access": 0x9, "registers": 4, "ins": 1,
                      "insns": [0x000E]}]},
        {"descriptor": "Lcom/x/Util;", "super": "Ljava/lang/Object;",
         "methods": [
             {"name": "keep", "proto": "()V", "access": 0x9,
              "registers": 2, "ins": 0,
              # const/4 v0, #1 (old) / #2 (new); return-void
              "insns": [0x2012 if new else 0x1012, 0x000E]},
             {"name": "newName" if new else "oldName",
              "proto": "()V", "access": 0x9, "registers": 2,
              "ins": 0,
              "insns": [0x1012, 0x2112, 0x10B0, 0x000E]},
             {"name": "label", "proto": "()Ljava/lang/String;",
              "access": 0x9, "registers": 2, "ins": 0,
              "insns": [0x000E]},
         ]},
    ]
    if new:
        classes.append(
            {"descriptor": "Lcom/x/Fresh;",
             "super": "Ljava/lang/Object;",
             "methods": [{"name": "go", "proto": "()V",
                          "access": 0x9, "registers": 2, "ins": 0,
                          "insns": [0x000E]}]})
    else:
        classes.append(
            {"descriptor": "Lcom/x/Gone;",
             "super": "Ljava/lang/Object;",
             "methods": [{"name": "bye", "proto": "()V",
                          "access": 0x9, "registers": 2, "ins": 0,
                          "insns": [0x000E]}]})
    get_extra = method_index(classes, *EXTRA[0], **kw)
    exec_idx = method_index(classes, *EXTRA[1], **kw)
    load_idx = method_index(classes, *EXTRA[2], **kw)
    run_idx = method_index(classes, "Lcom/x/Helper;", "run",
                           "(Ljava/lang/String;)V", **kw)
    cmd = string_index(classes, "cmd", **kw)
    url = string_index(classes, "https://old.example.com", **kw)
    label = string_index(
        classes, "label-new" if new else "label-old", **kw)
    main_insns = [0x011A, url] + invoke35c(0x6E, load_idx, [0, 1])
    if new or escalate:
        if new:
            main_insns += ([0x011A, cmd]
                           + invoke35c(0x6E, get_extra, [0, 1])
                           + [0x020C]
                           + invoke35c(0x71, run_idx, [2]))
        else:
            main_insns += invoke35c(0x71, run_idx, [1])
    main_insns.append(0x000E)
    classes[2]["methods"][0]["insns"] = main_insns
    if new or escalate:
        # Helper.run: exec(v3 param)
        classes[3]["methods"][0]["insns"] = (
            invoke35c(0x6E, exec_idx, [0, 3]) + [0x010C, 0x000E])
    classes[4]["methods"][2]["insns"] = [0x001A, label, 0x000F]
    return build_dex(classes, **kw)


def manifest(new=False):
    children = [
        ("uses-sdk", {"minSdkVersion": 24,
                      "targetSdkVersion": 34 if new else 33}, []),
        ("uses-permission",
         {"name": "android.permission.INTERNET"}, []),
    ]
    if new:
        children += [
            ("uses-permission",
             {"name": "android.permission.SEND_SMS"}, []),
            ("uses-permission",
             {"name": "android.permission.FOREGROUND_SERVICE"}, []),
        ]
    app_children = [
        ("activity", {"name": ".Main", "exported": True}, [
            ("intent-filter", {}, [
                ("action",
                 {"name": "android.intent.action.MAIN"}, []),
                ("category",
                 {"name": "android.intent.category.LAUNCHER"}, []),
                ("data", {"scheme": "https",
                          "host": "new.example.net" if new
                          else "old.example.com"}, []),
            ])]),
        ("activity", {"name": ".Hidden", "exported": bool(new)}, []),
    ]
    if new:
        app_children.append(
            ("provider", {"name": ".P", "exported": True,
                          "authorities": "com.x.p"}, []))
    children.append(("application",
                     {"debuggable": bool(new),
                      "usesCleartextTraffic": False},
                     app_children))
    return build_axml((
        "manifest",
        {"package": "com.x", "versionCode": 2 if new else 1,
         "versionName": "1.1" if new else "1.0"},
        children))


def write_apk(td, name, new=False, escalate=False, extra=None):
    apk = Path(td) / name
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest(new))
        zf.writestr("classes.dex", build_version(new, escalate))
        zf.writestr("assets/config.txt", "new" if new else "old")
        zf.writestr("lib/arm64-v8a/libx.so",
                    test_formats.make_elf64())
        if new:
            zf.writestr("added.txt", "hi")
            zf.writestr("lib/arm64-v8a/libnew.so",
                        test_formats.make_elf64())
        else:
            zf.writestr("removed.txt", "bye")
        for arcname, blob in (extra or {}).items():
            zf.writestr(arcname, blob)
    return apk


class DiffTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.old = write_apk(self.td.name, "old.apk")
        self.new = write_apk(self.td.name, "new.apk", new=True)
        self.d = diff_targets(str(self.old), str(self.new))

    def tearDown(self):
        self.td.cleanup()

    def test_manifest_and_findings(self):
        man = self.d["manifest"]
        self.assertEqual(man["package"],
                         {"old": "com.x", "new": "com.x"})
        self.assertEqual(man["version_code"],
                         {"old": 1, "new": 2})
        self.assertEqual(man["target_sdk"],
                         {"old": 33, "new": 34})
        self.assertIn("android.permission.SEND_SMS",
                      man["permissions"]["added"])
        self.assertTrue(man["application_changed"]["debuggable"]
                        ["new"])
        comps = man["components"]
        self.assertEqual([c["name"] for c in comps["added"]],
                         ["com.x.P"])
        self.assertTrue(comps["added"][0]["exported"])
        changed = {c["name"]: c["changed"]
                   for c in comps["changed"]}
        self.assertEqual(changed["com.x.Hidden"]["exported"],
                         {"old": False, "new": True})
        self.assertIn("https://new.example.net",
                      man["deep_links"]["added"])
        kinds = {(f["severity"], f["kind"])
                 for f in self.d["findings"]}
        self.assertIn(("critical", "new tainted path"), kinds)
        self.assertIn(("high", "new permission"), kinds)
        self.assertIn(("high", "component became exported"), kinds)
        self.assertIn(("high", "debuggable turned on"), kinds)
        self.assertIn(("medium", "new native lib"), kinds)
        self.assertIn(("info", "new host"), kinds)
        # severity-sorted, critical first
        self.assertEqual(self.d["findings"][0]["severity"],
                         "critical")

    def test_new_tainted_path(self):
        rows = self.d["paths"]["new"]
        tainted = [r for r in rows if r["tainted"]]
        self.assertEqual(len(tainted), 1)
        self.assertEqual(tainted[0]["sink"],
                         "java.lang.Runtime.exec")
        self.assertEqual(tainted[0]["entry"], "com.x.Main.onCreate")
        self.assertTrue(any("getStringExtra" in s
                            for s in tainted[0]["sources"]))
        self.assertEqual(self.d["summary"]["tainted_paths"],
                         {"old": 0, "new": 1, "delta": 1})

    def test_methods_classes_fields(self):
        m = self.d["methods"]
        changed = {r["method"]: r for r in m["changed"]}
        # literal-only change: same shape
        self.assertTrue(changed["com.x.Util.keep"]["same_shape"])
        # const-string to a different string: shape really moved
        self.assertFalse(changed["com.x.Util.label"]["same_shape"])
        self.assertFalse(changed["com.x.Helper.run"]["same_shape"])
        self.assertGreaterEqual(m["changed_same_shape"], 1)
        renames = {(r["old"], r["new"])
                   for r in m["possible_renames"]}
        self.assertIn(("com.x.Util.oldName", "com.x.Util.newName"),
                      renames)
        self.assertIn("com.x.Fresh", self.d["classes"]["added"])
        self.assertIn("com.x.Gone", self.d["classes"]["removed"])
        class_changed = {r["class"]: r["changed"]
                         for r in self.d["classes"]["changed"]}
        self.assertEqual(class_changed["com.x.Helper"]["super"],
                         {"old": "java.lang.Object",
                          "new": "com.x.Base"})
        self.assertIn("com.x.Iface",
                      class_changed["com.x.Main"]["interfaces"]
                      ["new"])
        type_changed = self.d["fields"]["type_changed"]
        self.assertEqual(type_changed[0]["field"],
                         "com.x.Helper.count")
        self.assertEqual((type_changed[0]["old_type"],
                          type_changed[0]["new_type"]), ("I", "J"))
        sim = self.d["similarity"]
        self.assertTrue(0 < sim["methods_jaccard"] < 1)
        self.assertIsNotNone(
            sim["common_methods_same_shape_pct"])

    def test_strings_redacted_and_interesting(self):
        inter = self.d["strings"]["added_interesting"]
        self.assertIn("new.example.net", inter["hosts"])
        self.assertTrue(any("token=[redacted]" in u
                            for u in inter["urls"]))
        self.assertEqual(inter["secrets"][0]["type"],
                         "aws_access_key")
        blob = json.dumps(self.d)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", blob)
        self.assertNotIn("hunter2secret", blob)

    def test_files_and_native(self):
        f = self.d["files"]
        self.assertIn("added.txt", f["added"])
        self.assertIn("removed.txt", f["removed"])
        changed = {c["name"]: c["kind"] for c in f["changed"]}
        self.assertEqual(changed["classes.dex"], "dex")
        self.assertEqual(changed["assets/config.txt"], "assets")
        self.assertEqual(changed["AndroidManifest.xml"],
                         "manifest")
        nat = self.d["native"]
        self.assertEqual(nat["added"],
                         ["lib/arm64-v8a/libnew.so"])
        self.assertEqual(nat["changed_total"], 0)

    def test_native_exports_changed(self):
        old_symbols = test_formats.SYMBOLS
        try:
            test_formats.SYMBOLS = old_symbols + [
                ("Java_com_x_New_go", 1, 2, 1, 8, 0)]
            newer = write_apk(self.td.name, "newer.apk", new=True)
        finally:
            test_formats.SYMBOLS = old_symbols
        d = diff_targets(str(self.new), str(newer))
        changed = {c["path"]: c for c in d["native"]["changed"]}
        lib = changed["lib/arm64-v8a/libx.so"]
        self.assertIn("Java_com_x_New_go", lib["exports_added"])

    def test_identical_is_quiet(self):
        d = diff_targets(str(self.old), str(self.old))
        self.assertEqual(d["findings"], [])
        self.assertEqual(d["paths"]["new_total"], 0)
        self.assertEqual(d["methods"]["changed_total"], 0)
        self.assertEqual(d["methods"]["unchanged"],
                         d["methods"]["common"])
        self.assertEqual(d["similarity"]["classes_jaccard"], 1.0)
        self.assertEqual(d["files"]["changed_total"], 0)

    def test_escalation_and_reverse(self):
        old = write_apk(self.td.name, "esc-old.apk", escalate=True)
        new = write_apk(self.td.name, "esc-new.apk", new=True)
        d = diff_targets(str(old), str(new))
        self.assertEqual(d["paths"]["escalated_total"], 1)
        self.assertEqual(
            d["paths"]["escalated"][0]["sink"],
            "java.lang.Runtime.exec")
        self.assertFalse(any(r["sink"] == "java.lang.Runtime.exec"
                             for r in d["paths"]["new"]))
        back = diff_targets(str(new), str(old))
        self.assertEqual(back["paths"]["deescalated_total"], 1)

    def test_limit_caps_lists_not_totals_or_findings(self):
        d = diff_targets(str(self.old), str(self.new), limit=1)
        self.assertLessEqual(len(d["strings"]["added"]), 1)
        self.assertGreater(d["strings"]["added_total"], 1)
        self.assertTrue(any(f["kind"] == "new tainted path"
                            for f in d["findings"]))

    def test_bare_dex_pair(self):
        old = Path(self.td.name) / "old.dex"
        new = Path(self.td.name) / "new.dex"
        old.write_bytes(build_version(False))
        new.write_bytes(build_version(True))
        d = diff_targets(str(old), str(new))
        self.assertIsNone(d["manifest"])
        self.assertEqual(d["paths"]["new_total"], 1)
        self.assertEqual(d["files"]["added_total"], 0)

    def test_proto_manifest_permissions_heuristic(self):
        def aab(name, perms):
            path = Path(self.td.name) / name
            blob = b"".join(bytes([len(p)]) + p.encode()
                            for p in perms)
            with zipfile.ZipFile(path, "w") as zf:
                zf.writestr("base/manifest/AndroidManifest.xml",
                            blob)
                zf.writestr("base/dex/classes.dex",
                            build_version(False))
            return path
        old = aab("old.aab", ["android.permission.INTERNET"])
        new = aab("new.aab", ["android.permission.INTERNET",
                              "android.permission.CAMERA"])
        d = diff_targets(str(old), str(new))
        self.assertTrue(d["manifest"]["permissions_heuristic"])
        self.assertIn("android.permission.CAMERA",
                      d["manifest"]["permissions"]["added"])
        self.assertIsNone(d["manifest"]["components"])

    def test_bad_targets(self):
        with self.assertRaises(DexError):
            diff_targets(str(self.old),
                         str(Path(self.td.name) / "nope.apk"))
        empty = Path(self.td.name) / "empty.apk"
        with zipfile.ZipFile(empty, "w") as zf:
            zf.writestr("readme.txt", "hi")
        with self.assertRaises(DexError):
            diff_targets(str(self.old), str(empty))


class ManifestDetailTest(unittest.TestCase):
    def test_exported_resolution(self):
        detail = parse_manifest_detail(manifest(new=True))
        by_name = {c["name"]: c for c in detail["components"]}
        self.assertTrue(by_name["com.x.Main"]["exported"])
        self.assertTrue(by_name["com.x.P"]["exported"])
        self.assertEqual(by_name["com.x.Main"]["actions"],
                         ["android.intent.action.MAIN"])
        self.assertEqual(detail["permissions"],
                         ["android.permission.FOREGROUND_SERVICE",
                          "android.permission.INTERNET",
                          "android.permission.SEND_SMS"])

    def test_not_axml(self):
        self.assertIsNone(parse_manifest_detail(b"\x0a\x03abc"))

    def test_mutated_manifest_never_crashes(self):
        # found by fuzzing: a mutated package/scheme attr came
        # back as an int and the name join blew up
        blob = manifest(new=True)
        rng = random.Random(7)
        for _ in range(500):
            b = bytearray(blob)
            for _ in range(rng.randint(1, 12)):
                b[rng.randrange(len(b))] = rng.randrange(256)
            if rng.random() < 0.3:
                b = b[:rng.randrange(len(b))]
            parse_manifest_detail(bytes(b))


class CliMcpTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.old = write_apk(self.td.name, "old.apk")
        self.new = write_apk(self.td.name, "new.apk", new=True)

    def tearDown(self):
        self.td.cleanup()

    def test_cli_text_json_fail_on_new(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["diff", str(self.old), str(self.new)])
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn("look here first", text)
        self.assertIn("new tainted path", text)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", text)
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["diff", str(self.old), str(self.new),
                         "--json", "--fail-on-new", "critical"])
        self.assertEqual(code, 2)
        json.loads(out.getvalue())
        with redirect_stdout(io.StringIO()):
            code = main(["diff", str(self.old), str(self.old),
                         "--fail-on-new", "low"])
        self.assertEqual(code, 0)
        with redirect_stderr(io.StringIO()):
            code = main(["diff", str(self.old), "/nope.apk"])
        self.assertEqual(code, 1)

    def test_mcp_tool(self):
        self.assertEqual(len(TOOLS), 33)
        self.assertIn("diff_targets", [t["name"] for t in TOOLS])
        reply = handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "diff_targets",
                       "arguments": {"old_path": str(self.old),
                                     "new_path": str(self.new),
                                     "limit": 5}}})
        self.assertFalse(reply["result"]["isError"])
        data = json.loads(reply["result"]["content"][0]["text"])
        self.assertEqual(data["paths"]["new_total"], 1)
        bad = handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "diff_targets",
                       "arguments": {"old_path": str(self.old)}}})
        self.assertTrue(bad["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
