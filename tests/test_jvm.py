import io
import json
import os
import random
import struct
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__),
                                "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from jvmbuild import ClassBuilder, annotations_attr, bootstrap_attr
from matryoshka.jvm import JvmError, analyze_jar, parse_class


def ref(op, idx):
    return bytes([op]) + struct.pack(">H", idx)


def ldc(idx):
    return bytes([0x12, idx]) if idx < 256 \
        else b"\x13" + struct.pack(">H", idx)


def helper_class():
    b = ClassBuilder("com/x/Helper")
    get_runtime = b.cp.methodref(
        "java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;")
    exec_ref = b.cp.methodref(
        "java/lang/Runtime", "exec",
        "(Ljava/lang/String;)Ljava/lang/Process;")
    # static run(String): Runtime.getRuntime().exec(arg)
    code = ref(0xB8, get_runtime) + b"\x2a" + ref(0xB6, exec_ref) \
        + b"\x57\xb1"
    b.method("run", "(Ljava/lang/String;)V", code=code,
             line_table=[(0, 7)])
    # static shout(String) -> String: return arg, via a field
    # round trip would need an instance; keep it simple:
    # StringBuilder append chain
    sb_new = b.cp.class_("java/lang/StringBuilder")
    sb_init = b.cp.methodref("java/lang/StringBuilder", "<init>",
                             "()V")
    sb_append = b.cp.methodref(
        "java/lang/StringBuilder", "append",
        "(Ljava/lang/String;)Ljava/lang/StringBuilder;")
    sb_tostr = b.cp.methodref("java/lang/StringBuilder",
                              "toString", "()Ljava/lang/String;")
    prefix = b.cp.string("cmd: ")
    code = ref(0xBB, sb_new) + b"\x59" + ref(0xB7, sb_init) \
        + ldc(prefix) + ref(0xB6, sb_append) \
        + b"\x2a" + ref(0xB6, sb_append) \
        + ref(0xB6, sb_tostr) + b"\xb0"
    b.method("shout", "(Ljava/lang/String;)Ljava/lang/String;",
             code=code, max_stack=3)
    return b.build()


def main_class():
    b = ClassBuilder("com/x/Main")
    run = b.cp.methodref("com/x/Helper", "run",
                         "(Ljava/lang/String;)V")
    shout = b.cp.methodref(
        "com/x/Helper", "shout",
        "(Ljava/lang/String;)Ljava/lang/String;")
    # main(args): Helper.run(Helper.shout(args[0]))
    code = b"\x2a\x03\x32" + ref(0xB8, shout) + ref(0xB8, run) \
        + b"\xb1"
    b.method("main", "([Ljava/lang/String;)V", code=code)
    return b.build()


def dead_class():
    b = ClassBuilder("com/x/Dead")
    get_runtime = b.cp.methodref(
        "java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;")
    exec_ref = b.cp.methodref(
        "java/lang/Runtime", "exec",
        "(Ljava/lang/String;)Ljava/lang/Process;")
    ls = b.cp.string("ls -la")
    code = ref(0xB8, get_runtime) + ldc(ls) \
        + ref(0xB6, exec_ref) + b"\x57\xb1"
    b.method("never", "()V", code=code)
    return b.build()


def servlet_class():
    b = ClassBuilder(
        "com/x/GoServlet",
        super_name="javax/servlet/http/HttpServlet")
    get_param = b.cp.interfaceref(
        "javax/servlet/http/HttpServletRequest", "getParameter",
        "(Ljava/lang/String;)Ljava/lang/String;")
    cmd = b.cp.string("cmd")
    pb = b.cp.class_("java/lang/ProcessBuilder")
    pb_init = b.cp.methodref("java/lang/ProcessBuilder", "<init>",
                             "([Ljava/lang/String;)V")
    pb_start = b.cp.methodref("java/lang/ProcessBuilder", "start",
                              "()Ljava/lang/Process;")
    string_cls = b.cp.class_("java/lang/String")
    # doGet(req, res): String c = req.getParameter("cmd");
    # new ProcessBuilder(new String[]{c}).start();
    code = b"\x2b" + ldc(cmd) \
        + bytes([0xB9]) + struct.pack(">HBB", get_param, 2, 0) \
        + b"\x4d" \
        + ref(0xBB, pb) + b"\x59" \
        + b"\x04" + ref(0xBD, string_cls) + b"\x59\x03\x2c\x53" \
        + ref(0xB7, pb_init) \
        + ref(0xB6, pb_start) + b"\x57\xb1"
    b.method(
        "doGet",
        "(Ljavax/servlet/http/HttpServletRequest;"
        "Ljavax/servlet/http/HttpServletResponse;)V",
        code=code, flags=0x0001, max_stack=6, max_locals=4)
    b.attr("RuntimeVisibleAnnotations", lambda cp: annotations_attr(
        cp, {"Ljavax/servlet/annotation/WebServlet;": {
            "urlPatterns": ("array", [("s", "/go")])}}))
    return b.build()


def controller_class():
    b = ClassBuilder("com/x/Api")
    stmt_exec = b.cp.interfaceref(
        "java/sql/Statement", "executeQuery",
        "(Ljava/lang/String;)Ljava/sql/ResultSet;")
    # search(String q, Statement st): st.executeQuery(q)
    code = b"\x2c\x2b" + bytes([0xB9]) \
        + struct.pack(">HBB", stmt_exec, 2, 0) + b"\x57\xb1"
    b.method("search",
             "(Ljava/lang/String;Ljava/sql/Statement;)V",
             code=code, flags=0x0001, max_locals=3,
             annotations={
                 "Lorg/springframework/web/bind/annotation/"
                 "GetMapping;": {"value": ("s", "/search")}})
    b.attr("RuntimeVisibleAnnotations", lambda cp: annotations_attr(
        cp, {
            "Lorg/springframework/web/bind/annotation/"
            "RestController;": {},
            "Lorg/springframework/web/bind/annotation/"
            "RequestMapping;": {"value": ("s", "/api")},
        }))
    return b.build()


def crypto_class():
    b = ClassBuilder("com/x/Crypto")
    md = b.cp.methodref(
        "java/security/MessageDigest", "getInstance",
        "(Ljava/lang/String;)Ljava/security/MessageDigest;")
    cipher = b.cp.methodref(
        "javax/crypto/Cipher", "getInstance",
        "(Ljava/lang/String;)Ljavax/crypto/Cipher;")
    strong = b.cp.string("SHA-256")
    code = ldc(b.cp.string("MD5")) + ref(0xB8, md) + b"\x57" \
        + ldc(b.cp.string("DES/ECB/PKCS5Padding")) \
        + ref(0xB8, cipher) + b"\x57" \
        + ldc(strong) + ref(0xB8, md) + b"\x57\xb1"
    b.method("hash", "()V", code=code)
    return b.build()


def lambda_class():
    b = ClassBuilder("com/x/Lam")
    # private static lambda$main$0(String): exec it
    get_runtime = b.cp.methodref(
        "java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;")
    exec_ref = b.cp.methodref(
        "java/lang/Runtime", "exec",
        "(Ljava/lang/String;)Ljava/lang/Process;")
    code = ref(0xB8, get_runtime) + b"\x2a" \
        + ref(0xB6, exec_ref) + b"\x57\xb1"
    b.method("lambda$main$0", "(Ljava/lang/String;)V", code=code,
             flags=0x100A)
    # bootstrap: LambdaMetafactory.metafactory with impl handle
    metafactory = b.cp.methodref(
        "java/lang/invoke/LambdaMetafactory", "metafactory",
        "(Ljava/lang/invoke/MethodHandles$Lookup;"
        "Ljava/lang/String;Ljava/lang/invoke/MethodType;"
        "Ljava/lang/invoke/MethodType;"
        "Ljava/lang/invoke/MethodHandle;"
        "Ljava/lang/invoke/MethodType;)"
        "Ljava/lang/invoke/CallSite;")
    impl = b.cp.methodref("com/x/Lam", "lambda$main$0",
                          "(Ljava/lang/String;)V")
    impl_handle = b.cp.methodhandle(6, impl)
    bsm_handle = b.cp.methodhandle(6, metafactory)
    sam_type = b.cp.methodtype("(Ljava/lang/Object;)V")
    indy = b.cp.invokedynamic(
        0, "accept", "(Ljava/lang/String;)"
        "Ljava/util/function/Consumer;")
    b.attr("BootstrapMethods",
           bootstrap_attr([(bsm_handle, [sam_type, impl_handle,
                                         sam_type])]))
    # main(args): invokedynamic accept(args[0]) -> Consumer, pop
    code = b"\x2a\x03\x32" \
        + bytes([0xBA]) + struct.pack(">HH", indy, 0) \
        + b"\x57\xb1"
    b.method("main", "([Ljava/lang/String;)V", code=code)
    return b.build()


def make_jar(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


class JarCase(unittest.TestCase):
    def analyze(self, entries, suffix=".jar"):
        fd, path = tempfile.mkstemp(suffix=suffix)
        with os.fdopen(fd, "wb") as fh:
            fh.write(entries if isinstance(entries, bytes)
                     else make_jar(entries))
        self.addCleanup(os.unlink, path)
        return analyze_jar(path)


class TestTaint(JarCase):
    def test_main_to_exec_tainted_through_helper(self):
        r = self.analyze({
            "META-INF/MANIFEST.MF":
                "Manifest-Version: 1.0\nMain-Class: com.x.Main\n\n",
            "com/x/Main.class": main_class(),
            "com/x/Helper.class": helper_class(),
            "com/x/Dead.class": dead_class(),
        })
        self.assertIsNone(r["error"])
        self.assertEqual(r["main_class"], "com.x.Main")
        tainted = [p for p in r["paths"] if p["tainted"]]
        self.assertEqual(len(tainted), 1)
        p = tainted[0]
        self.assertEqual(p["sink"], "java.lang.Runtime.exec")
        self.assertEqual(p["sources"], ["command line args"])
        self.assertEqual(p["path"], ["com.x.Main.main",
                                     "com.x.Helper.run"])
        self.assertEqual(p["line"], 7)
        # dead constant exec is unreachable, not a path
        unreach = [u for u in r["unreachable_sinks"]
                   if u["holder"] == "com.x.Dead.never"]
        self.assertEqual(len(unreach), 1)

    def test_servlet_param_to_processbuilder(self):
        r = self.analyze({"com/x/GoServlet.class": servlet_class()})
        self.assertIn({"method": "ANY", "path": "/go",
                       "handler": "com.x.GoServlet",
                       "via": "@WebServlet"}, r["endpoints"])
        sinks = {p["sink"]: p for p in r["paths"]}
        self.assertTrue(
            sinks["java.lang.ProcessBuilder.<init>"]["tainted"])
        # start() reads the object the constructor filled
        self.assertTrue(
            sinks["java.lang.ProcessBuilder.start"]["tainted"])
        self.assertEqual(
            sinks["java.lang.ProcessBuilder.start"]["sources"],
            ["http request"])

    def test_spring_endpoint_param_to_sql(self):
        r = self.analyze({"com/x/Api.class": controller_class()})
        self.assertEqual(r["endpoints"][0]["method"], "GET")
        self.assertEqual(r["endpoints"][0]["path"], "/api/search")
        p = r["paths"][0]
        self.assertEqual(p["category"], "sql")
        self.assertTrue(p["tainted"])
        self.assertEqual(p["entry_kind"], "web handler")

    def test_lambda_capture_taint(self):
        r = self.analyze({"com/x/Lam.class": lambda_class()})
        tainted = [p for p in r["paths"] if p["tainted"]]
        self.assertEqual(len(tainted), 1)
        self.assertIn("com.x.Lam.lambda$main$0",
                      tainted[0]["path"])

    def test_weak_crypto_only_when_constant(self):
        b = ClassBuilder("com/x/Boot")
        hash_ref = b.cp.methodref("com/x/Crypto", "hash", "()V")
        b.method("main", "([Ljava/lang/String;)V",
                 code=ref(0xB8, hash_ref) + b"\xb1")
        r = self.analyze({"com/x/Boot.class": b.build(),
                          "com/x/Crypto.class": crypto_class()})
        weak = [p for p in r["paths"]
                if p["category"] == "weak crypto"]
        # MD5 + DES/ECB flagged, SHA-256 not
        self.assertEqual(len(weak), 2)
        self.assertTrue(all(p["constant"] for p in weak))


class TestContainer(JarCase):
    def test_spring_boot_nested(self):
        dep = make_jar({
            "META-INF/maven/org.example/dep/pom.properties":
                "groupId=org.example\nartifactId=dep\n"
                "version=1.2.3\n",
            "com/x/Helper.class": helper_class(),
            "com/x/Main.class": dead_class(),  # shadowed copy
        })
        r = self.analyze({
            "META-INF/MANIFEST.MF":
                "Manifest-Version: 1.0\n"
                "Main-Class: org.springframework.boot.loader."
                "launch.JarLauncher\n"
                "Start-Class: com.x.Main\n\n",
            "BOOT-INF/classes/com/x/Main.class": main_class(),
            "BOOT-INF/lib/dep-1.2.3.jar": dep,
            "BOOT-INF/classes/application.properties":
                "api_key=supersecretvalue123\n"
                "url=https://example.com/hook\n",
            "META-INF/TEST.SF": "Signature-Version: 1.0\n",
            "META-INF/TEST.RSA": b"\x30\x00",
            "../evil.class": dead_class(),
            "lib/native.so": b"\x7fELF",
            "META-INF/versions/17/com/x/Main.class": main_class(),
        })
        self.assertEqual(r["start_class"], "com.x.Main")
        self.assertTrue(r["signed"])
        self.assertEqual(r["counts"]["nested_archives"], 1)
        self.assertEqual(r["dependencies"][0]["artifact"], "dep")
        self.assertEqual(r["dependencies"][0]["version"], "1.2.3")
        self.assertEqual(r["counts"]["duplicate_classes"], 1)
        self.assertEqual(r["multi_release_classes"], 1)
        self.assertIn("https://example.com/hook", r["urls"])
        self.assertTrue(r["secrets"])
        # secret value never comes back
        self.assertNotIn("supersecretvalue123",
                         json.dumps(r))
        kinds = [f["kind"] for f in r["findings"]]
        self.assertIn("traversal entry", kinds)
        # taint still works across the nested jar boundary
        self.assertEqual(r["tainted_total"], 1)

    def test_war_web_xml_and_services(self):
        r = self.analyze({
            "WEB-INF/web.xml":
                "<web-app><servlet><servlet-name>go</servlet-name>"
                "<servlet-class>com.x.GoServlet</servlet-class>"
                "</servlet><servlet-mapping>"
                "<servlet-name>go</servlet-name>"
                "<url-pattern>/go</url-pattern>"
                "</servlet-mapping></web-app>",
            "WEB-INF/classes/com/x/GoServlet.class":
                servlet_class(),
            "META-INF/services/com.x.Plugin":
                "# comment\ncom.x.GoServlet\n",
        }, suffix=".war")
        self.assertEqual(r["kind"], "war")
        paths = [e["path"] for e in r["endpoints"]]
        self.assertIn("/go", paths)
        self.assertEqual(r["services"]["com.x.Plugin"],
                         ["com.x.GoServlet"])

    def test_bare_class_and_garbage(self):
        r = self.analyze(main_class(), suffix=".class")
        self.assertEqual(r["kind"], "class")
        self.assertEqual(r["counts"]["classes"], 1)
        r = self.analyze(b"not a jar at all", suffix=".jar")
        self.assertIsNotNone(r["error"])
        self.assertEqual(r["counts"]["classes"], 0)


class TestClassParser(unittest.TestCase):
    def test_long_double_slot_and_mutf8(self):
        b = ClassBuilder("com/x/Odd")
        b.cp.long_(0x1122334455667788)
        s = b.cp.string("nul\x00here and \U0001F600")
        code = ldc(s) + b"\x57\xb1"
        b.method("m", "()V", code=code)
        cls = parse_class(b.build())
        self.assertIn("nul\x00here and \U0001F600",
                      cls.cp_strings)

    def test_module_info(self):
        b = ClassBuilder("module-info", super_name=None,
                         flags=0x8000)
        def module_blob(cp):
            out = struct.pack(">HHH", cp.module("com.x.app"),
                              0, cp.utf8("1.0"))
            out += struct.pack(">H", 1)
            out += struct.pack(">HHH", cp.module("java.base"),
                               0x8000, 0)
            out += struct.pack(">H", 1)          # exports
            out += struct.pack(">HHH", cp.package("com/x"), 0, 0)
            out += struct.pack(">H", 0)          # opens
            out += struct.pack(">H", 0)          # uses
            out += struct.pack(">H", 0)          # provides
            return out
        b.attr("Module", module_blob)
        cls = parse_class(b.build())
        self.assertEqual(cls.module["name"], "com.x.app")
        self.assertEqual(cls.module["requires"], ["java.base"])
        self.assertEqual(cls.module["exports"][0]["package"],
                         "com/x")

    def test_switch_and_wide_decode(self):
        b = ClassBuilder("com/x/Sw")
        # tableswitch default+2 cases, then wide iload, return
        code = b"\x03"                    # iconst_0
        sw_pc = len(code)
        pad = (4 - ((sw_pc + 1) % 4)) % 4
        body = struct.pack(">iii", 20, 0, 1) \
            + struct.pack(">ii", 20, 20)
        code += b"\xaa" + b"\x00" * pad + body
        code += b"\xc4\x15\x01\x00"       # wide iload 256
        code += b"\x57\xb1"
        b.method("m", "()V", code=code, max_locals=300)
        cls = parse_class(b.build())
        m = cls.methods[0]
        self.assertTrue(m.decode_ok)
        ops = [ins[1] for ins in m.insns]
        self.assertIn(0xAA, ops)
        self.assertIn(0xC4, ops)

    def test_malformed_classes(self):
        with self.assertRaises(JvmError):
            parse_class(b"\xca\xfe\xba\xbe\x00")
        with self.assertRaises(JvmError):
            parse_class(b"NOPE" + b"\x00" * 20)
        good = bytearray(main_class())
        # unknown constant pool tag
        bad = bytearray(good)
        bad[10] = 99
        with self.assertRaises(JvmError):
            parse_class(bytes(bad))

    def test_fuzz_mutations_never_crash_analyze(self):
        base = make_jar({
            "com/x/Main.class": main_class(),
            "com/x/Helper.class": helper_class(),
            "com/x/GoServlet.class": servlet_class(),
        })
        rng = random.Random(20261223)
        for trial in range(60):
            blob = bytearray(base)
            for _ in range(rng.randint(1, 40)):
                blob[rng.randrange(len(blob))] = rng.randrange(256)
            fd, path = tempfile.mkstemp(suffix=".jar")
            with os.fdopen(fd, "wb") as fh:
                fh.write(bytes(blob))
            try:
                r = analyze_jar(path)   # must return, not raise
                json.dumps(r)
            finally:
                os.unlink(path)


class TestCliMcp(JarCase):
    def test_cli_and_mcp(self):
        from matryoshka.cli import main as cli_main
        from matryoshka.mcp import TOOLS, handle
        entries = {"com/x/Main.class": main_class(),
                   "com/x/Helper.class": helper_class()}
        fd, path = tempfile.mkstemp(suffix=".jar")
        with os.fdopen(fd, "wb") as fh:
            fh.write(make_jar(entries))
        self.addCleanup(os.unlink, path)
        self.assertEqual(cli_main(["jar", path]), 0)
        self.assertEqual(cli_main([path]), 0)   # bare .jar routes
        self.assertEqual(len(TOOLS), 37)
        reply = handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "analyze_jar",
                       "arguments": {"path": path}}})
        data = json.loads(
            reply["result"]["content"][0]["text"])
        self.assertEqual(data["tainted_total"], 1)


if __name__ == "__main__":
    unittest.main()
