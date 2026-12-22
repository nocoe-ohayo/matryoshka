#!/usr/bin/env python3
"""build a deliberately vulnerable apk, then run matryoshka on it.

this is a teaching sample written for this repo. it is not a real
app, not captured from anywhere, and it does not install or run on
a phone (no signing, no resources, the .so is a hand-built elf
header with one ret in it). the point is only that the dex +
manifest + native lib are real enough for the analyzer, so the
paths it prints are the paths that are actually in there:

  MainActivity (exported)
    intent extra "cmd" -> Helper.run -> Runtime.exec      TAINTED
    Maintenance.ping -> Runtime.exec("ping ...")          constant
    Sync.check -> URL("https://api.example.invalid/...")  hardcoded
  DeepLinkActivity (exported, https deep link)
    uri query param "url" -> WebView.loadUrl              TAINTED
  LegacyDebug.wipe -> Runtime.exec("rm -rf ...")          unreachable
  lib/arm64-v8a/libdemo.so exports
    Java_com_example_vulndemo_Native_exec, imports system

run from a repo checkout (it borrows the dex/axml builders from
tests/, no install needed):

    python3 examples/vuln-demo/build_demo.py

writes vuln-demo.apk + expected-output.txt next to this script,
prints the report, and asserts the tainted paths are really
there. if an assert fires the demo and the analyzer disagree,
which is exactly the kind of thing worth knowing.
"""

import struct
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "src"))

from axml_builder import build_axml          # noqa: E402
from dexbuild import (build_dex, invoke35c,  # noqa: E402
                      method_index, string_index, type_index)

from matryoshka import analyze               # noqa: E402
from matryoshka.cli import render_text       # noqa: E402
from matryoshka.formats import list_native   # noqa: E402

PKG = "Lcom/example/vulndemo/"
ENDPOINT = "https://api.example.invalid/v1/collect"

EXTRA = [
    ("Landroid/app/Activity;", "getIntent",
     "()Landroid/content/Intent;"),
    ("Landroid/content/Intent;", "getStringExtra",
     "(Ljava/lang/String;)Ljava/lang/String;"),
    ("Landroid/content/Intent;", "getData", "()Landroid/net/Uri;"),
    ("Landroid/net/Uri;", "getQueryParameter",
     "(Ljava/lang/String;)Ljava/lang/String;"),
    ("Ljava/lang/Runtime;", "exec",
     "(Ljava/lang/String;)Ljava/lang/Process;"),
    ("Landroid/webkit/WebView;", "loadUrl", "(Ljava/lang/String;)V"),
    ("Ljava/net/URL;", "<init>", "(Ljava/lang/String;)V"),
    ("Ljava/net/URL;", "openConnection",
     "()Ljava/net/URLConnection;"),
]
STRINGS = ["cmd", "url", "ping -c 1 127.0.0.1",
           "rm -rf /data/local/tmp/demo", ENDPOINT]


def classes():
    def on_create():
        return {"name": "onCreate", "proto": "(Landroid/os/Bundle;)V",
                "access": 0x1, "registers": 8, "ins": 2,
                "insns": [0x000E]}

    def stat(name, proto="()V", registers=4, ins=0):
        return {"name": name, "proto": proto, "access": 0x9,
                "registers": registers, "ins": ins,
                "insns": [0x000E]}

    return [
        {"descriptor": PKG + "MainActivity;",
         "super": "Landroid/app/Activity;", "methods": [on_create()]},
        {"descriptor": PKG + "DeepLinkActivity;",
         "super": "Landroid/app/Activity;", "methods": [on_create()]},
        {"descriptor": PKG + "Helper;", "super": "Ljava/lang/Object;",
         "methods": [stat("run", "(Ljava/lang/String;)V", 6, 1)]},
        {"descriptor": PKG + "Maintenance;",
         "super": "Ljava/lang/Object;", "methods": [stat("ping")]},
        {"descriptor": PKG + "Sync;", "super": "Ljava/lang/Object;",
         "methods": [stat("check", registers=5)]},
        {"descriptor": PKG + "LegacyDebug;",
         "super": "Ljava/lang/Object;", "methods": [stat("wipe")]},
        # the java side of the jni export in libdemo.so. nobody
        # calls it, it is here so the symbol has a counterpart.
        {"descriptor": PKG + "Native;", "super": "Ljava/lang/Object;",
         "methods": [{"name": "exec",
                      "proto": "(Ljava/lang/String;)I",
                      "access": 0x109}]}  # public static native
    ]


def build_dex_bytes():
    cls = classes()
    kw = dict(extra_methods=EXTRA, extra_strings=STRINGS)

    def m(owner, name, proto):
        return method_index(cls, owner, name, proto, **kw)

    def s(text):
        return string_index(cls, text, **kw)

    get_intent = m(*EXTRA[0])
    get_extra = m(*EXTRA[1])
    get_data = m(*EXTRA[2])
    get_param = m(*EXTRA[3])
    exec_idx = m(*EXTRA[4])
    load_idx = m(*EXTRA[5])
    url_init = m(*EXTRA[6])
    url_open = m(*EXTRA[7])
    run_idx = m(PKG + "Helper;", "run", "(Ljava/lang/String;)V")
    ping_idx = m(PKG + "Maintenance;", "ping", "()V")
    check_idx = m(PKG + "Sync;", "check", "()V")
    url_type = type_index(cls, "Ljava/net/URL;", **kw)

    # MainActivity.onCreate: v6=this, v7=bundle.
    # cmd = getIntent().getStringExtra("cmd"); Helper.run(cmd);
    cls[0]["methods"][0]["insns"] = (
        invoke35c(0x6E, get_intent, [6]) + [0x000C]        # -> v0
        + [0x011A, s("cmd")]
        + invoke35c(0x6E, get_extra, [0, 1]) + [0x020C]    # -> v2
        + invoke35c(0x71, run_idx, [2])
        + invoke35c(0x71, ping_idx, [])
        + invoke35c(0x71, check_idx, [])
        + [0x000E])

    # DeepLinkActivity.onCreate: url param of the deep link
    # goes straight into the webview.
    cls[1]["methods"][0]["insns"] = (
        invoke35c(0x6E, get_intent, [6]) + [0x000C]
        + invoke35c(0x6E, get_data, [0]) + [0x000C]
        + [0x011A, s("url")]
        + invoke35c(0x6E, get_param, [0, 1]) + [0x020C]
        + invoke35c(0x6E, load_idx, [3, 2])   # v3 = fake webview
        + [0x000E])

    # Helper.run: v5 is the parameter. v4 is a fake Runtime.
    cls[2]["methods"][0]["insns"] = (
        invoke35c(0x6E, exec_idx, [4, 5]) + [0x000C, 0x000E])

    # Maintenance.ping: same sink, constant argument. this is
    # the contrast case, reachable but not tainted.
    cls[3]["methods"][0]["insns"] = (
        [0x011A, s("ping -c 1 127.0.0.1")]
        + invoke35c(0x6E, exec_idx, [0, 1]) + [0x020C, 0x000E])

    # Sync.check: hardcoded endpoint, opened on every launch.
    cls[4]["methods"][0]["insns"] = (
        [0x0022, url_type]                     # new-instance v0
        + [0x011A, s(ENDPOINT)]
        + invoke35c(0x70, url_init, [0, 1])
        + invoke35c(0x6E, url_open, [0]) + [0x020C, 0x000E])

    # LegacyDebug.wipe: nobody calls this.
    cls[5]["methods"][0]["insns"] = (
        [0x011A, s("rm -rf /data/local/tmp/demo")]
        + invoke35c(0x6E, exec_idx, [0, 1]) + [0x020C, 0x000E])

    return build_dex(cls, **kw)


def build_manifest():
    tree = ("manifest", {"package": "com.example.vulndemo"}, [
        ("uses-permission",
         {"name": "android.permission.INTERNET"}, []),
        ("application", {"label": "vulndemo"}, [
            ("activity", {"name": ".MainActivity", "exported": True}, [
                ("intent-filter", {}, [
                    ("action",
                     {"name": "android.intent.action.MAIN"}, []),
                    ("category",
                     {"name": "android.intent.category.LAUNCHER"}, []),
                ])]),
            ("activity",
             {"name": ".DeepLinkActivity", "exported": True}, [
                ("intent-filter", {}, [
                    ("action",
                     {"name": "android.intent.action.VIEW"}, []),
                    ("category",
                     {"name": "android.intent.category.DEFAULT"}, []),
                    ("category",
                     {"name": "android.intent.category.BROWSABLE"}, []),
                    ("data", {"scheme": "https",
                              "host": "example.invalid"}, []),
                ])]),
        ])])
    return build_axml(tree)


def build_libdemo_so():
    """smallest honest arm64 .so: elf64 header, one PT_LOAD, one
    PT_DYNAMIC, .dynsym/.dynstr/.text/.shstrtab sections.

    exports Java_com_example_vulndemo_Native_exec (a single ret),
    imports system, soname libdemo.so. built by hand here so the
    script needs no compiler. vaddr == file offset everywhere,
    which keeps the dynamic entries trivially correct.
    """
    dynstr = b"\x00libdemo.so\x00" \
        b"Java_com_example_vulndemo_Native_exec\x00system\x00" \
        b"https://api.example.invalid/native\x00"
    off_soname = 1
    off_jni = dynstr.index(b"Java_")
    off_system = dynstr.index(b"system")
    shstr = b"\x00.dynsym\x00.dynstr\x00.dynamic\x00.text\x00.shstrtab\x00"

    ehsize, phentsize, phnum = 64, 56, 2
    text_off = ehsize + phentsize * phnum
    text = struct.pack("<I", 0xD65F03C0)      # ret
    dynsym_off = text_off + len(text)
    # null symbol, the jni export (defined, .text), system (undef)
    dynsym = b"\x00" * 24
    dynsym += struct.pack("<IBBHQQ", off_jni, 0x12, 0, 4,
                          text_off, len(text))
    dynsym += struct.pack("<IBBHQQ", off_system, 0x12, 0, 0, 0, 0)
    dynstr_off = dynsym_off + len(dynsym)
    dynamic_off = dynstr_off + len(dynstr)
    dynamic_off += -dynamic_off % 8
    dynamic = b"".join(struct.pack("<qQ", tag, val) for tag, val in [
        (14, off_soname),          # DT_SONAME
        (6, dynsym_off),           # DT_SYMTAB
        (5, dynstr_off),           # DT_STRTAB
        (10, len(dynstr)),         # DT_STRSZ
        (11, 24),                  # DT_SYMENT
        (0, 0),                    # DT_NULL
    ])
    shstr_off = dynamic_off + len(dynamic)
    shoff = shstr_off + len(shstr)
    shoff += -shoff % 8
    total = shoff + 6 * 64

    blob = bytearray(total)
    # e_ident: elf64, little endian, current version, sysv abi
    blob[0:16] = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    struct.pack_into("<HHIQQQIHHHHHH", blob, 16,
                     3,            # ET_DYN
                     183,          # EM_AARCH64
                     1, 0, ehsize, shoff, 0,
                     ehsize, phentsize, phnum, 64, 6, 5)
    # PT_LOAD over the whole file, r-x
    struct.pack_into("<IIQQQQQQ", blob, ehsize,
                     1, 5, 0, 0, 0, total, total, 0x1000)
    # PT_DYNAMIC, rw
    struct.pack_into("<IIQQQQQQ", blob, ehsize + phentsize,
                     2, 6, dynamic_off, dynamic_off, dynamic_off,
                     len(dynamic), len(dynamic), 8)
    blob[text_off:text_off + len(text)] = text
    blob[dynsym_off:dynsym_off + len(dynsym)] = dynsym
    blob[dynstr_off:dynstr_off + len(dynstr)] = dynstr
    blob[dynamic_off:dynamic_off + len(dynamic)] = dynamic
    blob[shstr_off:shstr_off + len(shstr)] = shstr

    def shdr(i, name, typ, flags, addr, off, size, link, info,
             align, entsize):
        struct.pack_into("<IIQQQQIIQQ", blob, shoff + i * 64,
                         shstr.index(name) if name else 0,
                         typ, flags, addr, off, size, link, info,
                         align, entsize)

    # section 0 is the null section, already zeroed
    shdr(1, b".dynsym", 11, 2, dynsym_off, dynsym_off,
         len(dynsym), 2, 1, 8, 24)          # link=dynstr, info=1
    shdr(2, b".dynstr", 3, 2, dynstr_off, dynstr_off,
         len(dynstr), 0, 0, 1, 0)
    shdr(3, b".dynamic", 6, 3, dynamic_off, dynamic_off,
         len(dynamic), 2, 0, 8, 16)
    shdr(4, b".text", 1, 6, text_off, text_off, len(text),
         0, 0, 4, 0)
    shdr(5, b".shstrtab", 3, 0, 0, shstr_off, len(shstr),
         0, 0, 1, 0)
    return bytes(blob)


def main():
    apk = HERE / "vuln-demo.apk"
    with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", build_manifest())
        zf.writestr("classes.dex", build_dex_bytes())
        zf.writestr("lib/arm64-v8a/libdemo.so", build_libdemo_so())

    report = analyze(str(apk))
    # stable first line, expected-output.txt should not depend
    # on where the checkout lives
    text = render_text(report).replace(str(apk), "vuln-demo.apk", 1)

    libs = list_native(str(apk))
    assert len(libs) == 1 and not libs[0].get("error"), libs
    lib = libs[0]
    text += (
        f"\nnative: {lib['path']} ({lib['arch']}, {lib['bits']}bit)\n"
        f"  exports: {', '.join(lib['exports'])}\n"
        f"  imports: {', '.join(lib['imports'])}\n")

    print(text)
    (HERE / "expected-output.txt").write_text(text + "\n")

    # the demo is only worth anything if these stay true
    tainted = [p for p in report.paths if p.tainted]
    by_sink = {p.hit.sink.name: p for p in tainted}
    assert set(by_sink) == {"exec", "loadUrl"}, \
        [p.hit.sink.pretty() for p in tainted]
    assert by_sink["exec"].hit.severity == "critical"
    assert [s.name for s in by_sink["exec"].steps] == \
        ["onCreate", "run"]
    assert any("getStringExtra" in o
               for o in by_sink["exec"].hit.origins)
    assert any("getQueryParameter" in o
               for o in by_sink["loadUrl"].hit.origins)
    assert report.exported == [
        "com.example.vulndemo.DeepLinkActivity",
        "com.example.vulndemo.MainActivity"], report.exported
    # constant exec: reachable, not tainted. that distinction
    # is the whole demo, so pin it down.
    ping = [p for p in report.paths
            if p.hit.method.name == "ping"]
    assert len(ping) == 1 and not ping[0].tainted
    assert [h.method.name for h in report.unreachable_sinks] == \
        ["wipe"]
    assert lib["arch"] == "arm64"
    assert "Java_com_example_vulndemo_Native_exec" in lib["exports"]
    assert "system" in lib["imports"]
    print(f"ok: {len(tainted)} tainted paths, wrote {apk.name} "
          f"and expected-output.txt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
