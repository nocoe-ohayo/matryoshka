import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from dexbuild import (build_dex, invoke35c, method_index,  # noqa: E402
                      string_index, type_index)

from matryoshka.browse import Browser  # noqa: E402
from matryoshka.decompile import decompile_method  # noqa: E402


def texts(classes, **kw):
    """build dex, decompile every defined method -> {name: text}"""
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "classes.dex"
        path.write_bytes(build_dex(classes, **kw))
        browser = Browser(str(path))
        out = {}
        for key, m in browser._defined.items():
            out[m.ref.name] = decompile_method(
                browser, m, browser._dex_of[key])
        return out


def one(method, **kw):
    classes = [{"descriptor": "Lcom/x/A;", "methods": [method]}]
    return texts(classes, **kw)[method["name"]]


def static(name, proto, insns, registers=3, ins=1):
    return {"name": name, "proto": proto, "access": 0x9,
            "registers": registers, "ins": ins, "insns": insns}


class DecompileTest(unittest.TestCase):
    def test_header_and_if_else(self):
        # if (p0 != 0) return 2; else return 1;
        out = one(static("pick", "(I)I", [
            0x0239, 0x0004,          # if-nez v2, +4
            0x1012, 0x000F,          # const/4 v0, 1; return v0
            0x2012, 0x000F]))        # const/4 v0, 2; return v0
        self.assertIn("structured pseudocode", out)
        self.assertIn("goto+label fallback", out)
        self.assertIn("not jadx", out)
        self.assertIn("try-catch is not restored", out)
        self.assertIn("public static int com.x.A.pick(int p0) {", out)
        self.assertIn("if (p0 != 0) {", out)
        self.assertIn("} else {", out)
        self.assertIn("return 2;", out)
        self.assertIn("return 1;", out)
        self.assertNotIn("goto", out.split("registers are reused")[1])

    def test_if_without_else(self):
        # v0 = p0; if (p0 < 0) v0 = 0; return v0;
        out = one(static("clamp", "(I)I", [
            0x2001,                  # move v0, v2
            0x023B, 0x0003,          # if-gez v2, +3
            0x0012,                  # const/4 v0, 0
            0x000F]))                # return v0
        self.assertIn("if (p0 < 0) {", out)
        self.assertNotIn("else", out)
        self.assertIn("return v0;", out)

    def test_while(self):
        # v0 = 0; v1 = 0; while (v1 < p0) { v0 += v1; v1 += 1; }
        out = one(static("sum", "(I)I", [
            0x0012, 0x0112,          # const/4 v0, 0; const/4 v1, 0
            0x3135, 0x0006,          # head: if-ge v1, v3, +6
            0x10B0,                  # add-int/2addr v0, v1
            0x01D8, 0x0101,          # add-int/lit8 v1, v1, 1
            0xFB28,                  # goto head
            0x000F], registers=4))   # return v0
        self.assertIn("while (v1 < p0) {", out)
        self.assertIn("v0 += v1;", out)
        self.assertIn("v1 = v1 + 1;", out)
        self.assertNotIn("goto L_", out)

    def test_loop_break(self):
        # v0 = 0; loop { v0 += 1; if (v0 >= p0) break; } return v0;
        out = one(static("count", "(I)I", [
            0x0012,                  # const/4 v0, 0
            0x00D8, 0x0100,          # head: add-int/lit8 v0, v0, 1
            0x2035, 0x0003,          # if-ge v0, v2, +3
            0xFC28,                  # goto head
            0x000F]))                # return v0
        self.assertIn("loop {", out)
        self.assertIn("if (v0 >= p0) {", out)
        self.assertIn("break;", out)
        self.assertNotIn("goto L_", out)

    def test_switch(self):
        # packed-switch p0, keys 0/1, default returns 99
        out = one(static("classify", "(I)I", [
            0x022B, 0x000A, 0x0000,  # packed-switch v2, +10
            0x0013, 99, 0x000F,      # default: const/16 v0, 99; ret
            0x1012, 0x000F,          # case 0: return 1
            0x2012, 0x000F,          # case 1: return 2
            0x0100, 2, 0, 0, 6, 0, 8, 0]))   # payload
        self.assertIn("switch (p0) {", out)
        self.assertIn("case 0:", out)
        self.assertIn("case 1:", out)
        self.assertIn("default:", out)
        self.assertIn("return 99;", out)
        self.assertNotIn("goto L_", out)

    def test_const_string_inline_and_move_result(self):
        extra = [("Lcom/x/Helper;", "run",
                  "(Ljava/lang/String;)Ljava/lang/String;")]
        classes = [{"descriptor": "Lcom/x/A;", "methods": [
            static("greet", "()Ljava/lang/String;", [0x000E],
                   registers=2, ins=0)]}]
        kw = dict(extra_methods=extra, extra_strings=["hi"])
        run = method_index(classes, *extra[0], **kw)
        hi = string_index(classes, "hi", **kw)
        classes[0]["methods"][0]["insns"] = (
            [0x001A, hi]                     # const-string v0, "hi"
            + invoke35c(0x71, run, [0])      # invoke-static run(v0)
            + [0x010C, 0x0111])              # move-result v1; ret v1
        out = texts(classes, **kw)["greet"]
        self.assertIn('v1 = com.x.Helper.run("hi");', out)
        self.assertNotIn("v0 =", out)

    def test_move_inline(self):
        out = one(static("five", "()I", [
            0x5012,                  # const/4 v0, 5
            0x0101,                  # move v1, v0
            0x010F], registers=2, ins=0))    # return v1
        self.assertIn("return 5;", out)
        self.assertNotIn("v0", out.split("{", 1)[1])

    def test_new_init_merged(self):
        extra = [("Ljava/lang/StringBuilder;", "<init>", "(I)V")]
        classes = [{"descriptor": "Lcom/x/A;", "methods": [
            static("make", "()Ljava/lang/StringBuilder;", [0x000E],
                   registers=2, ins=0)]}]
        kw = dict(extra_methods=extra)
        init = method_index(classes, *extra[0], **kw)
        sb = type_index(classes, "Ljava/lang/StringBuilder;", **kw)
        classes[0]["methods"][0]["insns"] = (
            [0x0022, sb,                     # new-instance v0, SB
             0x7112]                         # const/4 v1, 7
            + invoke35c(0x70, init, [0, 1])  # invoke-direct <init>
            + [0x0011])                      # return-object v0
        out = texts(classes, **kw)["make"]
        self.assertIn("v0 = new java.lang.StringBuilder(7);", out)
        self.assertNotIn("<init>", out)

    def test_goto_fallback_two_loop_exits(self):
        # loop with two different exits: break can't say where
        # it lands, so this stays goto+label and loses nothing
        out = one(static("weird", "(I)I", [
            0x0012,                  # const/4 v0, 0
            0x0238, 0x0007,          # head: if-eqz v2, +7
            0x00D8, 0x0100,          # v0 = v0 + 1
            0x003C, 0x0004,          # if-gtz v0, +4
            0xFA28,                  # goto head
            0x000F,                  # return v0
            0x7012, 0x000F]))        # const/4 v0, 7; return v0
        self.assertIn("goto L_0001;", out)
        self.assertIn("L_0001:", out)
        self.assertIn("return 7;", out)
        self.assertIn("return v0;", out)

    def test_this_and_param_names(self):
        out = one({"name": "get", "proto": "(I)I", "access": 0x1,
                   "registers": 3, "ins": 2, "insns": [0x020F]})
        self.assertIn("// v1 = this, v2 = p0", out)
        self.assertIn("public int com.x.A.get(int p0) {", out)
        self.assertIn("return p0;", out)

    def test_abstract(self):
        out = one({"name": "abs", "proto": "(I)I", "access": 0x401,
                   "registers": 2, "ins": 1, "insns": [0x000E]})
        self.assertIn("public abstract int com.x.A.abs(int p0);",
                      out)
        self.assertIn("no code (abstract)", out)


    def test_whole_class(self):
        classes = [{"descriptor": "Lcom/x/A;", "methods": [
            static("one", "()I", [0x1012, 0x000F], registers=1,
                   ins=0),
            static("two", "()I", [0x2012, 0x000F], registers=1,
                   ins=0)]}]
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "classes.dex"
            path.write_bytes(build_dex(classes))
            out = Browser(str(path)).decompile("com.x.A")
        self.assertEqual(out["class"], "com.x.A")
        self.assertEqual(out["method_count"], 2)
        self.assertIn("com.x.A.one", out["decompiled"])
        self.assertIn("com.x.A.two", out["decompiled"])
        self.assertFalse(out["methods_truncated"])


if __name__ == "__main__":
    unittest.main()
