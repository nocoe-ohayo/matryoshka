#!/usr/bin/env python3
"""how often is TAINTED wrong? measured, not vibes.

builds a labelled corpus of tiny dex files with the byte-level
builder from tests/dexbuild.py, runs analyze() on each one, and
scores the TAINTED verdict against the label. a case is one
entry method (usually an exported-ish activity onCreate, no
manifest, lifecycle entry) plus whatever helpers it needs, and
exactly one sink of interest, so "any tainted path" is the
prediction and there is no ambiguity about which sink fired.

labels are security semantics, not "what the tool does":
logging a screen name extra is labelled benign even though
Log.* is a sink in the rule list, and a replaceAll-sanitized
command is labelled benign even though the analyzer has no
sanitizer model. those show up as false positives, which is
the point of measuring. same the other way: taint that only
survives through a collection or a field written from a
parameter is labelled vulnerable, and if the analyzer misses
it that is a false negative with a name.

three blind-spot cases (reflection, native, invoke-custom)
are reported separately and kept out of the headline numbers.
the readme already says paths through those are invisible;
counting them as ordinary misses would just re-measure a
documented limitation. everything else counts, including
the depth cap and the dispatch cap.

    python3 bench/false_positives.py            # tables + misses
    python3 bench/false_positives.py --markdown # full docs/benchmark.md

synthetic corpus, hand-labelled by the same person who wrote
the rules. that makes the numbers a regression tripwire and a
map of known weak spots, not a real-world accuracy claim.
"""

import sys
import tempfile
import zipfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "src"))

from dexbuild import (build_dex, field_index, invoke35c,  # noqa: E402
                      method_index, string_index, type_index)

from matryoshka import __version__, analyze  # noqa: E402

MAIN = "Lcom/bench/Main;"
HELPER = "Lcom/bench/Helper;"
ACT = "Landroid/app/Activity;"
INTENT = "Landroid/content/Intent;"
STRING = "Ljava/lang/String;"

# register conventions, so the case bodies stay readable.
# main onCreate: 8 regs, v6=this, v7=bundle, scratch v0-v5.
#   sources land in v2 (v0/v1 are their scratch), v5 is the
#   fake sink receiver and must stay clean, because the taint
#   pass counts the receiver as an argument like any other.
# static helper(String): 6 regs, v5=param, v4=fake receiver.
# instance helper(String): 7 regs, v5=this, v6=param, v4=recv.


class B:
    """collect classes/methods, resolve symbolic ops at build.

    body ops are tuples: ("const", reg, "text"),
    ("invoke", opcode, (owner, name, proto), [regs]),
    ("result", reg), ("new", reg, type), field/array ops,
    ("return",), or a raw int unit. indices depend only on
    the declarations, so bodies can reference helpers that
    are declared after them.
    """

    def __init__(self):
        self.classes = {}          # desc -> dict for dexbuild
        self.bodies = {}           # (desc, name, proto) -> ops
        self.extra_methods = set()
        self.extra_strings = set()

    def cls(self, desc, super_desc="Ljava/lang/Object;", fields=()):
        if desc not in self.classes:
            self.classes[desc] = {
                "descriptor": desc, "super": super_desc,
                "fields": list(fields), "methods": []}
        elif fields:
            self.classes[desc]["fields"] = list(fields)
        return self

    def method(self, desc, name, proto, access, registers, ins,
               body):
        self.cls(desc)
        self.classes[desc]["methods"].append({
            "name": name, "proto": proto, "access": access,
            "registers": registers, "ins": ins,
            "insns": [0x000E]})
        self.bodies[(desc, name, proto)] = body
        return self

    def main(self, body):
        self.cls(MAIN, ACT)
        return self.method(MAIN, "onCreate",
                           "(Landroid/os/Bundle;)V", 0x1, 8, 2, body)

    def helper(self, body, name="run", proto="(Ljava/lang/String;)V",
               access=0x9, registers=6, ins=1, fields=()):
        self.cls(HELPER, fields=fields)
        return self.method(HELPER, name, proto, access,
                           registers, ins, body)

    def extra(self, owner, name, proto):
        self.extra_methods.add((owner, name, proto))
        return self

    def build(self):
        classes = list(self.classes.values())
        # gather refs first, indices are computed from these
        for body in self.bodies.values():
            for op in body:
                if not isinstance(op, tuple):
                    continue
                if op[0] == "const":
                    self.extra_strings.add(op[2])
                elif op[0] in ("invoke", "invoke-range"):
                    self.extra_methods.add(op[2])
                elif op[0] in ("new-array", "filled-array"):
                    # the array type needs a proto somewhere or
                    # dexbuild never puts it in the type table
                    self.extra_methods.add(
                        ("Ljava/lang/ProcessBuilder;", "<init>",
                         "([Ljava/lang/String;)V"))
        kw = dict(extra_methods=sorted(self.extra_methods),
                  extra_strings=sorted(self.extra_strings))

        def units(body):
            out = []
            for op in body:
                if isinstance(op, int):
                    out.append(op)
                    continue
                kind = op[0]
                if kind == "const":
                    out += [0x1A | op[1] << 8,
                            string_index(classes, op[2], **kw)]
                elif kind == "const4":
                    out.append(0x12 | (op[2] & 0xF) << 12
                               | op[1] << 8)
                elif kind == "const16":
                    out += [0x13 | op[1] << 8, op[2] & 0xFFFF]
                elif kind == "move":
                    out.append(0x07 | op[2] << 12 | op[1] << 8)
                elif kind == "result":
                    out.append(0x0C | op[1] << 8)
                elif kind == "invoke":
                    out += invoke35c(
                        op[1],
                        method_index(classes, *op[2], **kw), op[3])
                elif kind == "invoke-range":
                    # op, ref, first reg, count
                    out += [op[1] | op[4] << 8,
                            method_index(classes, *op[2], **kw),
                            op[3]]
                elif kind == "new":
                    out += [0x22 | op[1] << 8,
                            type_index(classes, op[2], **kw)]
                elif kind == "new-array":
                    out += [0x23 | op[1] << 8 | op[2] << 12,
                            type_index(classes, op[3], **kw)]
                elif kind == "filled-array":
                    out += invoke35c(
                        0x24, type_index(classes, op[2], **kw),
                        op[1])
                elif kind == "check-cast":
                    out += [0x1F | op[1] << 8,
                            type_index(classes, op[2], **kw)]
                elif kind in ("sget", "sput"):
                    code = 0x62 if kind == "sget" else 0x67
                    out += [code | op[1] << 8,
                            field_index(classes, *op[2], **kw)]
                elif kind in ("iget", "iput"):
                    code = 0x54 if kind == "iget" else 0x5B
                    out += [code | op[1] << 8 | op[2] << 12,
                            field_index(classes, *op[3], **kw)]
                elif kind == "aput":
                    out += [0x4D | op[1] << 8, op[2] | op[3] << 8]
                elif kind == "aget":
                    out += [0x46 | op[1] << 8, op[2] | op[3] << 8]
                elif kind == "if-eqz":
                    out += [0x38 | op[1] << 8, op[2] & 0xFFFF]
                elif kind == "return":
                    out.append(0x000E)
                elif kind == "return-obj":
                    out.append(0x11 | op[1] << 8)
                elif kind == "return-int":
                    out.append(0x0F | op[1] << 8)
                else:
                    raise ValueError(f"bad op {op!r}")
            return out

        for cls in classes:
            for m in cls["methods"]:
                body = self.bodies.get(
                    (cls["descriptor"], m["name"], m["proto"]))
                if body is not None:
                    m["insns"] = units(body)
        return build_dex(classes, **kw)


# ---- sources: land a tainted string in v2 unless told otherwise ----

def s_extra(key="cmd", dest=2):
    return [("const", 1, key),
            ("invoke", 0x6E, (INTENT, "getStringExtra",
                              "(Ljava/lang/String;)Ljava/lang/String;"),
             [0, 1]),
            ("result", dest)]


def s_intent_extra(key="cmd", dest=2):
    # getIntent() first, the way real code does it
    return [("invoke", 0x6E, (ACT, "getIntent",
                              "()Landroid/content/Intent;"), [6]),
            ("result", 0)] + s_extra(key, dest)


def s_bundle(dest=2):
    return [("const", 1, "k"),
            ("invoke", 0x6E, ("Landroid/os/Bundle;", "getString",
                              "(Ljava/lang/String;)Ljava/lang/String;"),
             [7, 1]),
            ("result", dest)]


def s_extras_bundle(dest=2):
    return [("invoke", 0x6E, (ACT, "getIntent",
                              "()Landroid/content/Intent;"), [6]),
            ("result", 0),
            ("invoke", 0x6E, (INTENT, "getExtras",
                              "()Landroid/os/Bundle;"), [0]),
            ("result", 0),
            ("const", 1, "k"),
            ("invoke", 0x6E, ("Landroid/os/Bundle;", "getString",
                              "(Ljava/lang/String;)Ljava/lang/String;"),
             [0, 1]),
            ("result", dest)]


def s_uri(method="getQueryParameter", dest=2):
    ops = [("invoke", 0x6E, (ACT, "getIntent",
                             "()Landroid/content/Intent;"), [6]),
           ("result", 0),
           ("invoke", 0x6E, (INTENT, "getData",
                             "()Landroid/net/Uri;"), [0]),
           ("result", 0)]
    if method == "getQueryParameter":
        ops += [("const", 1, "url"),
                ("invoke", 0x6E,
                 ("Landroid/net/Uri;", method,
                  "(Ljava/lang/String;)Ljava/lang/String;"), [0, 1])]
    else:
        ops += [("invoke", 0x6E,
                 ("Landroid/net/Uri;", method,
                  "()Ljava/lang/String;"), [0])]
    return ops + [("result", dest)]


def s_prefs(dest=2):
    return [("const", 0, "prefs"), ("const4", 1, 0),
            ("invoke", 0x6E,
             ("Landroid/content/Context;", "getSharedPreferences",
              "(Ljava/lang/String;I)"
              "Landroid/content/SharedPreferences;"), [6, 0, 1]),
            ("result", 0),
            ("const", 1, "k"), ("const", 3, "default"),
            ("invoke", 0x6E,
             ("Landroid/content/SharedPreferences;", "getString",
              "(Ljava/lang/String;Ljava/lang/String;)"
              "Ljava/lang/String;"), [0, 1, 3]),
            ("result", dest)]


def s_edittext(dest=2):
    return [("invoke", 0x6E, ("Landroid/widget/EditText;", "getText",
                              "()Landroid/text/Editable;"), [0]),
            ("result", 0),
            ("invoke", 0x6E, ("Ljava/lang/CharSequence;", "toString",
                              "()Ljava/lang/String;"), [0]),
            ("result", dest)]


# ---- sinks: arg reg, receiver reg (clean), see conventions above ----

def k_exec(arg=2, recv=5):
    return [("invoke", 0x6E, ("Ljava/lang/Runtime;", "exec",
                              "(Ljava/lang/String;)Ljava/lang/Process;"),
             [recv, arg]),
            ("result", 0), ("return",)]


def k_loadurl(arg=2, recv=5):
    return [("invoke", 0x6E, ("Landroid/webkit/WebView;", "loadUrl",
                              "(Ljava/lang/String;)V"), [recv, arg]),
            ("return",)]


def k_const_sink(sink_ops, text="id"):
    return [("const", 2, text)] + sink_ops


CASES = []   # (name, label, category, pattern, note, builder_fn)
BLIND = []


def case(name, label, category, note, fn, pattern=""):
    CASES.append((name, label, category, pattern, note, fn))


def blind(name, note, fn):
    BLIND.append((name, note, fn))


# ---- positives: data really reaches the sink -------------------------

def _pos_exec_helper():
    b = B()
    b.main(s_intent_extra() + [
        ("invoke", 0x71, (HELPER, "run", "(Ljava/lang/String;)V"),
         [2]), ("return",)])
    b.helper(k_exec(arg=5, recv=4))
    return b


case("extra -> helper -> exec", True, "command exec",
     "the canonical one", _pos_exec_helper)


def _pos_bundle_exec():
    b = B()
    b.main(s_bundle() + k_exec())
    return b


case("bundle -> exec direct", True, "command exec",
     "onCreate bundle argument", _pos_bundle_exec)


def _pos_uri_loadurl():
    b = B()
    b.main(s_uri() + k_loadurl())
    return b


case("uri query -> loadUrl", True, "webview load",
     "deep link url parameter", _pos_uri_loadurl)


def _pos_prefs_loadurl_helper():
    b = B()
    b.main(s_prefs() + [
        ("invoke", 0x71, (HELPER, "run", "(Ljava/lang/String;)V"),
         [2]), ("return",)])
    b.helper(k_loadurl(arg=5, recv=4))
    return b


case("prefs -> helper -> loadUrl", True, "webview load",
     "stored value is still attacker-shaped", _pos_prefs_loadurl_helper)


def _pos_edittext_exec():
    b = B()
    b.main(s_edittext() + k_exec())
    return b


case("edittext -> exec", True, "command exec",
     "user typed it, still a command sink", _pos_edittext_exec)


def _pos_return_summary():
    b = B()
    b.main(s_intent_extra() + [
        ("invoke", 0x71, (HELPER, "id",
                          "(Ljava/lang/String;)Ljava/lang/String;"),
         [2]),
        ("result", 2)] + k_exec())
    b.helper([("return-obj", 5)], name="id",
             proto="(Ljava/lang/String;)Ljava/lang/String;")
    return b


case("extra -> id() return -> exec", True, "command exec",
     "return summary carries taint back", _pos_return_summary)


def _pos_static_field():
    b = B()
    b.main(s_intent_extra() + [
        ("sput", 2, (HELPER, "stash", STRING)),
        ("invoke", 0x71, (HELPER, "run", "()V"), []),
        ("return",)])
    b.helper([("sget", 1, (HELPER, "stash", STRING))]
             + k_exec(arg=1, recv=0),
             proto="()V", registers=4, ins=0,
             fields=[("stash", STRING, 0x9)])
    return b


case("extra -> static field -> exec", True, "command exec",
     "field stash written from a source", _pos_static_field)


def _pos_instance_field():
    b = B()
    b.main(s_intent_extra() + [
        ("iput", 2, 3, (HELPER, "stash", STRING)),
        ("invoke", 0x6E, (HELPER, "go", "()V"), [3]),
        ("return",)])
    b.helper([("iget", 1, 4, (HELPER, "stash", STRING))]
             + k_exec(arg=1, recv=0),
             name="go", proto="()V", access=0x1, registers=5, ins=1,
             fields=[("stash", STRING, 0x1)])
    return b


case("extra -> instance field -> exec", True, "command exec",
     "same, instance field", _pos_instance_field)


def _pos_stringbuilder():
    b = B()
    b.main(s_intent_extra() + [
        ("new", 3, "Ljava/lang/StringBuilder;"),
        ("invoke", 0x70, ("Ljava/lang/StringBuilder;", "<init>",
                          "()V"), [3]),
        ("const", 4, "sh -c "),
        ("invoke", 0x6E, ("Ljava/lang/StringBuilder;", "append",
                          "(Ljava/lang/String;)"
                          "Ljava/lang/StringBuilder;"), [3, 4]),
        ("result", 3),
        ("invoke", 0x6E, ("Ljava/lang/StringBuilder;", "append",
                          "(Ljava/lang/String;)"
                          "Ljava/lang/StringBuilder;"), [3, 2]),
        ("result", 3),
        ("invoke", 0x6E, ("Ljava/lang/StringBuilder;", "toString",
                          "()Ljava/lang/String;"), [3]),
        ("result", 2)] + k_exec())
    return b


case("extra -> StringBuilder -> exec", True, "command exec",
     "append result is used, pass-through", _pos_stringbuilder)


def _pos_concat_format():
    b = B()
    b.main(s_intent_extra() + [
        ("const", 3, "run %s"),
        ("invoke", 0x71, (STRING, "format",
                          "(Ljava/lang/String;[Ljava/lang/Object;)"
                          "Ljava/lang/String;"), [3, 2]),
        ("result", 2)] + k_exec())
    return b


case("extra -> String.format -> exec", True, "command exec",
     "external call pass-through", _pos_concat_format)


def _pos_array():
    b = B()
    b.main(s_intent_extra() + [
        ("const4", 3, 1),
        ("new-array", 3, 3, "[Ljava/lang/String;"),
        ("const4", 4, 0),
        ("aput", 2, 3, 4),
        ("aget", 2, 3, 4)] + k_exec())
    return b


case("extra -> String[] aput/aget -> exec", True, "command exec",
     "array element round trip", _pos_array)


def _pos_list():
    b = B()
    b.main(s_intent_extra() + [
        ("new", 3, "Ljava/util/ArrayList;"),
        ("invoke", 0x70, ("Ljava/util/ArrayList;", "<init>", "()V"),
         [3]),
        ("invoke", 0x6E, ("Ljava/util/ArrayList;", "add",
                          "(Ljava/lang/Object;)Z"), [3, 2]),
        ("result", 4),
        ("const4", 4, 0),
        ("invoke", 0x6E, ("Ljava/util/ArrayList;", "get",
                          "(I)Ljava/lang/Object;"), [3, 4]),
        ("result", 2),
        ("check-cast", 2, STRING)] + k_exec())
    return b


case("extra -> ArrayList add/get -> exec", True, "command exec",
     "add() returns boolean, so the receiver never gets tainted",
     _pos_list, pattern="collection round trip")


def _pos_override():
    b = B()
    base, sub = "Lcom/bench/Base;", "Lcom/bench/Sub;"
    b.main(s_intent_extra() + [
        ("invoke", 0x6E, (base, "handle", "(Ljava/lang/String;)V"),
         [3, 2]), ("return",)])
    b.cls(base)
    b.method(base, "handle", "(Ljava/lang/String;)V", 0x401, 2, 2,
             [("return",)])
    b.cls(sub, base)
    b.method(sub, "handle", "(Ljava/lang/String;)V", 0x1, 7, 2,
             k_exec(arg=6, recv=4))
    return b


case("extra -> subclass override -> exec", True, "command exec",
     "virtual dispatch to the override", _pos_override)


def _pos_interface():
    b = B()
    iface, impl = "Lcom/bench/Iface;", "Lcom/bench/Impl;"
    b.main(s_intent_extra() + [
        ("invoke", 0x72, (iface, "handle", "(Ljava/lang/String;)V"),
         [3, 2]), ("return",)])
    b.classes[iface] = {"descriptor": iface,
                        "super": "Ljava/lang/Object;",
                        "access": 0x601, "fields": [], "methods": []}
    b.method(iface, "handle", "(Ljava/lang/String;)V", 0x401, 2, 2,
             [("return",)])
    b.classes[impl] = {"descriptor": impl,
                       "super": "Ljava/lang/Object;",
                       "interfaces": [iface], "fields": [],
                       "methods": []}
    b.method(impl, "handle", "(Ljava/lang/String;)V", 0x1, 7, 2,
             k_exec(arg=6, recv=4))
    return b


case("extra -> interface impl -> exec", True, "command exec",
     "interface dispatch", _pos_interface)


def _pos_two_hop():
    b = B()
    b.main(s_intent_extra() + [
        ("invoke", 0x71, (HELPER, "a", "(Ljava/lang/String;)V"),
         [2]), ("return",)])
    b.helper([("invoke", 0x71, (HELPER, "b",
                                "(Ljava/lang/String;)V"), [5]),
              ("return",)], name="a")
    b.helper(k_exec(arg=5, recv=4), name="b")
    return b


case("extra -> helper -> helper -> exec", True, "command exec",
     "two hops of parameter passing", _pos_two_hop)


def _pos_cursor_sql():
    b = B()
    b.main([("const4", 1, 0),
            ("invoke", 0x6E, ("Landroid/database/Cursor;", "getString",
                              "(I)Ljava/lang/String;"), [0, 1]),
            ("result", 2),
            ("invoke", 0x6E,
             ("Landroid/database/sqlite/SQLiteDatabase;", "execSQL",
              "(Ljava/lang/String;)V"), [5, 2]),
            ("return",)])
    return b


case("cursor -> execSQL", True, "sql",
     "database content into sql", _pos_cursor_sql)


def _pos_readline_file():
    b = B()
    b.main([("invoke", 0x6E, ("Ljava/io/BufferedReader;", "readLine",
                              "()Ljava/lang/String;"), [0]),
            ("result", 2),
            ("new", 3, "Ljava/io/FileOutputStream;"),
            ("invoke", 0x70, ("Ljava/io/FileOutputStream;", "<init>",
                              "(Ljava/lang/String;)V"), [3, 2]),
            ("return",)])
    return b


case("readLine -> FileOutputStream path", True, "file write",
     "path from a stream", _pos_readline_file)


def _pos_env_loadurl():
    b = B()
    b.main([("const", 1, "TARGET_URL"),
            ("invoke", 0x71, ("Ljava/lang/System;", "getenv",
                              "(Ljava/lang/String;)Ljava/lang/String;"),
             [1]),
            ("result", 2)] + k_loadurl())
    return b


case("getenv -> loadUrl", True, "webview load",
     "environment as source", _pos_env_loadurl)


def _pos_clip_sms():
    # sendTextMessage is receiver + 5 args, needs invoke-range.
    # layout: v0 manager, v1 dest, v2 null, v3 message, v4/v5 null
    b = B()
    b.main([("invoke", 0x6E,
             ("Landroid/content/ClipboardManager;", "getPrimaryClip",
              "()Landroid/content/ClipData;"), [0]),
            ("result", 0),
            ("const4", 1, 0),
            ("invoke", 0x6E, ("Landroid/content/ClipData;", "getItemAt",
                              "(I)Landroid/content/ClipData$Item;"),
             [0, 1]),
            ("result", 0),
            ("invoke", 0x6E,
             ("Landroid/content/ClipData$Item;", "getText",
              "()Ljava/lang/CharSequence;"), [0]),
            ("result", 3),
            ("check-cast", 3, STRING),
            ("const4", 0, 0),
            ("const", 1, "+15551234567"),
            ("const4", 2, 0), ("const4", 4, 0), ("const4", 5, 0),
            ("invoke-range", 0x74,
             ("Landroid/telephony/SmsManager;", "sendTextMessage",
              "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;"
              "Landroid/app/PendingIntent;"
              "Landroid/app/PendingIntent;)V"), 0, 6),
            ("return",)])
    return b


case("clipboard -> sms body", True, "sms",
     "clipboard text sent as sms", _pos_clip_sms)


def _pos_datastring_evaljs():
    b = B()
    b.main([("invoke", 0x6E, (ACT, "getIntent",
                              "()Landroid/content/Intent;"), [6]),
            ("result", 0),
            ("invoke", 0x6E, (INTENT, "getDataString",
                              "()Ljava/lang/String;"), [0]),
            ("result", 2),
            ("const4", 3, 0),
            ("invoke", 0x6E,
             ("Landroid/webkit/WebView;", "evaluateJavascript",
              "(Ljava/lang/String;Landroid/webkit/ValueCallback;)V"),
             [5, 2, 3]),
            ("return",)])
    return b


case("dataString -> evaluateJavascript", True, "webview js",
     "whole uri as script", _pos_datastring_evaljs)


def _intent_with_extra(arg=2):
    return [("new", 3, INTENT),
            ("invoke", 0x70, (INTENT, "<init>", "()V"), [3]),
            ("const", 4, "payload"),
            ("invoke", 0x6E, (INTENT, "putExtra",
                              "(Ljava/lang/String;Ljava/lang/String;)"
                              "Landroid/content/Intent;"), [3, 4, arg]),
            ("result", 3)]


def _pos_extras_start():
    b = B()
    b.main(s_extras_bundle() + _intent_with_extra() + [
        ("invoke", 0x6E, ("Landroid/content/Context;",
                          "startActivity",
                          "(Landroid/content/Intent;)V"), [5, 3]),
        ("return",)])
    return b


case("extras bundle -> putExtra -> startActivity", True,
     "component launch", "forwarding the payload onwards",
     _pos_extras_start)


def _pos_uri_dexloader():
    b = B()
    b.main(s_uri() + [
        ("new", 3, "Ldalvik/system/DexClassLoader;"),
        ("const", 4, "/data/data/com.example/cache"),
        ("const4", 0, 0), ("const4", 1, 0),
        ("invoke", 0x70,
         ("Ldalvik/system/DexClassLoader;", "<init>",
          "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;"
          "Ljava/lang/ClassLoader;)V"), [3, 2, 4, 0, 1]),
        ("return",)])
    return b


case("uri query -> DexClassLoader path", True, "dynamic code",
     "loading code from a link parameter", _pos_uri_dexloader)


def _pos_prefs_load():
    b = B()
    b.main(s_prefs() + [
        ("invoke", 0x71, ("Ljava/lang/System;", "load",
                          "(Ljava/lang/String;)V"), [2]),
        ("return",)])
    return b


case("prefs -> System.load", True, "dynamic code",
     "native lib path from prefs", _pos_prefs_load)


def _pos_extra_socket():
    b = B()
    b.main(s_intent_extra("host") + [
        ("new", 3, "Ljava/net/Socket;"),
        ("const16", 4, 4444),
        ("invoke", 0x70, ("Ljava/net/Socket;", "<init>",
                          "(Ljava/lang/String;I)V"), [3, 2, 4]),
        ("return",)])
    return b


case("extra -> Socket host", True, "network",
     "connect where the intent says", _pos_extra_socket)


def _pos_extra_urlconn():
    b = B()
    b.main(s_intent_extra("url") + [
        ("new", 3, "Ljava/net/URL;"),
        ("invoke", 0x70, ("Ljava/net/URL;", "<init>",
                          "(Ljava/lang/String;)V"), [3, 2]),
        ("invoke", 0x6E, ("Ljava/net/URL;", "openConnection",
                          "()Ljava/net/URLConnection;"), [3]),
        ("result", 0), ("return",)])
    return b


case("extra -> URL.openConnection", True, "network",
     "receiver tainted by its constructor", _pos_extra_urlconn)


def _pos_extra_log_token():
    b = B()
    b.main(s_intent_extra("token") + [
        ("const", 3, "auth"),
        ("invoke", 0x71, ("Landroid/util/Log;", "d",
                          "(Ljava/lang/String;Ljava/lang/String;)I"),
         [3, 2]),
        ("result", 0), ("return",)])
    return b


case("extra token -> Log.d", True, "log leak",
     "a token in logcat is a leak", _pos_extra_log_token)


def _pos_provider_delete():
    # query(Uri, ...) on an exported provider: the uri is an
    # entry argument, no getter call needed
    b = B()
    prov = "Lcom/bench/Provider;"
    b.cls(prov, "Landroid/content/ContentProvider;")
    b.method(prov, "query",
             "(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;"
             "[Ljava/lang/String;Ljava/lang/String;)"
             "Landroid/database/Cursor;",
             0x1, 10, 6,
             [("const4", 1, 0), ("const4", 2, 0),
              ("invoke", 0x6E,
               ("Landroid/content/ContentResolver;", "delete",
                "(Landroid/net/Uri;Ljava/lang/String;"
                "[Ljava/lang/String;)I"), [3, 5, 1, 2]),
              ("result", 0), ("const4", 0, 0), ("return-obj", 0)])
    return b


case("provider query uri -> resolver.delete", True, "provider write",
     "entry argument taint", _pos_provider_delete)


def _pos_receiver_exec():
    b = B()
    recv = "Lcom/bench/Receiver;"
    b.cls(recv, "Landroid/content/BroadcastReceiver;")
    # onReceive: v5=this, v6=context, v7=intent
    b.method(recv, "onReceive",
             "(Landroid/content/Context;Landroid/content/Intent;)V",
             0x1, 8, 3,
             [("const", 1, "cmd"),
              ("invoke", 0x6E,
               (INTENT, "getStringExtra",
                "(Ljava/lang/String;)Ljava/lang/String;"), [7, 1]),
              ("result", 2)] + k_exec(arg=2, recv=4))
    return b


case("broadcast extra -> exec", True, "command exec",
     "receiver entry point", _pos_receiver_exec)


def _pos_service_broadcast():
    b = B()
    svc = "Lcom/bench/Service;"
    b.cls(svc, "Landroid/app/Service;")
    # onStartCommand: v4=this, v5=intent, v6/v7 ints
    b.method(svc, "onStartCommand",
             "(Landroid/content/Intent;II)I", 0x1, 8, 4,
             [("const", 1, "payload"),
              ("invoke", 0x6E,
               (INTENT, "getStringExtra",
                "(Ljava/lang/String;)Ljava/lang/String;"), [5, 1]),
              ("result", 2)] + _intent_with_extra() + [
              ("invoke", 0x6E,
               ("Landroid/content/Context;", "sendBroadcast",
                "(Landroid/content/Intent;)V"), [0, 3]),
              ("const4", 0, 1), ("return-int", 0)])
    return b


case("service extra -> sendBroadcast", True, "component launch",
     "service entry point", _pos_service_broadcast)


def _pos_fragment_loaddata():
    b = B()
    frag = "Lcom/bench/Frag;"
    b.cls(frag, "Landroidx/fragment/app/Fragment;")
    # onCreateView: v5=this, scratch v0-v4
    b.method(frag, "onCreateView",
             "(Landroid/view/LayoutInflater;Landroid/view/ViewGroup;"
             "Landroid/os/Bundle;)Landroid/view/View;",
             0x1, 9, 4,
             [("invoke", 0x6E,
               ("Landroidx/fragment/app/Fragment;", "getArguments",
                "()Landroid/os/Bundle;"), [5]),
              ("result", 0),
              ("const", 1, "html"),
              ("invoke", 0x6E,
               ("Landroid/os/Bundle;", "getString",
                "(Ljava/lang/String;)Ljava/lang/String;"), [0, 1]),
              ("result", 2),
              ("const", 3, "text/html"), ("const", 4, "utf-8"),
              ("invoke", 0x6E,
               ("Landroid/webkit/WebView;", "loadData",
                "(Ljava/lang/String;Ljava/lang/String;"
                "Ljava/lang/String;)V"), [1, 2, 3, 4]),
              ("const4", 0, 0), ("return-obj", 0)])
    return b


case("fragment arguments -> loadData", True, "webview load",
     "fragment entry, arguments bundle", _pos_fragment_loaddata)


def _pos_extra_rawquery():
    b = B()
    b.main(s_intent_extra("q") + [
        ("const4", 3, 0),
        ("invoke", 0x6E,
         ("Landroid/database/sqlite/SQLiteDatabase;", "rawQuery",
          "(Ljava/lang/String;[Ljava/lang/String;)"
          "Landroid/database/Cursor;"), [5, 2, 3]),
        ("result", 0), ("return",)])
    return b


case("extra -> rawQuery", True, "sql",
     "query string from intent", _pos_extra_rawquery)


def _pos_extra_filewriter():
    b = B()
    b.main(s_intent_extra("path") + [
        ("new", 3, "Ljava/io/FileWriter;"),
        ("invoke", 0x70, ("Ljava/io/FileWriter;", "<init>",
                          "(Ljava/lang/String;)V"), [3, 2]),
        ("return",)])
    return b


case("extra -> FileWriter path", True, "file write",
     "write where the intent says", _pos_extra_filewriter)


def _pos_extra_deser():
    b = B()
    b.main(s_intent_extra("blob") + [
        ("invoke", 0x6E, (STRING, "getBytes", "()[B"), [2]),
        ("result", 2),
        ("new", 3, "Ljava/io/ByteArrayInputStream;"),
        ("invoke", 0x70, ("Ljava/io/ByteArrayInputStream;", "<init>",
                          "([B)V"), [3, 2]),
        ("new", 4, "Ljava/io/ObjectInputStream;"),
        ("invoke", 0x70, ("Ljava/io/ObjectInputStream;", "<init>",
                          "(Ljava/io/InputStream;)V"), [4, 3]),
        ("invoke", 0x6E, ("Ljava/io/ObjectInputStream;", "readObject",
                          "()Ljava/lang/Object;"), [4]),
        ("result", 0), ("return",)])
    return b


case("extra bytes -> readObject", True, "deserialization",
     "taint through two stream constructors", _pos_extra_deser)


def _pos_extra_processbuilder():
    b = B()
    b.main(s_intent_extra() + [
        ("const4", 3, 1),
        ("new-array", 3, 3, "[Ljava/lang/String;"),
        ("const4", 4, 0),
        ("aput", 2, 3, 4),
        ("new", 0, "Ljava/lang/ProcessBuilder;"),
        ("invoke", 0x70, ("Ljava/lang/ProcessBuilder;", "<init>",
                          "([Ljava/lang/String;)V"), [0, 3]),
        ("return",)])
    return b


case("extra -> ProcessBuilder(String[])", True, "command exec",
     "array argument to the constructor", _pos_extra_processbuilder)


def _pos_pathseg_return_loadurl():
    b = B()
    b.main(s_uri("getLastPathSegment") + [
        ("invoke", 0x71, (HELPER, "id",
                          "(Ljava/lang/String;)Ljava/lang/String;"),
         [2]),
        ("result", 2)] + k_loadurl())
    b.helper([("return-obj", 5)], name="id",
             proto="(Ljava/lang/String;)Ljava/lang/String;")
    return b


case("uri path segment -> id() -> loadUrl", True, "webview load",
     "path segment is attacker text too",
     _pos_pathseg_return_loadurl)


def _pos_bundle_setresult():
    b = B()
    b.main(s_bundle() + _intent_with_extra() + [
        ("const4", 4, -1),
        ("invoke", 0x6E, (ACT, "setResult",
                          "(ILandroid/content/Intent;)V"), [6, 4, 3]),
        ("return",)])
    return b


case("bundle -> setResult intent", True, "result leak",
     "handing data back to the caller", _pos_bundle_setresult)


def _pos_field_via_param():
    b = B()
    b.main(s_intent_extra() + [
        ("invoke", 0x71, (HELPER, "stashIt",
                          "(Ljava/lang/String;)V"), [2]),
        ("invoke", 0x71, (HELPER, "go", "()V"), []),
        ("return",)])
    b.helper([("sput", 5, (HELPER, "stash", STRING)), ("return",)],
             name="stashIt",
             fields=[("stash", STRING, 0x9)])
    b.helper([("sget", 1, (HELPER, "stash", STRING))]
             + k_exec(arg=1, recv=0),
             name="go", proto="()V", registers=4, ins=0)
    return b


case("extra -> stashIt(param) field -> exec", True, "command exec",
     "only resolved source bits stick to fields, a parameter "
     "bit does not", _pos_field_via_param,
     pattern="field written from a parameter")


def _pos_filled_array():
    b = B()
    b.main(s_intent_extra() + [
        ("filled-array", [2], "[Ljava/lang/String;"),
        ("result", 3),
        ("const4", 4, 0),
        ("aget", 2, 3, 4)] + k_exec())
    return b


case("extra -> filled-new-array -> exec", True, "command exec",
     "filled-new-array result is treated as clean",
     _pos_filled_array, pattern="filled-new-array")


def _pos_deep_chain():
    b = B()
    depth = 14
    b.main(s_intent_extra() + [
        ("invoke", 0x71, (HELPER, "h0", "(Ljava/lang/String;)V"),
         [2]), ("return",)])
    for i in range(depth):
        if i == depth - 1:
            body = k_exec(arg=5, recv=4)
        else:
            body = [("invoke", 0x71,
                     (HELPER, f"h{i + 1}", "(Ljava/lang/String;)V"),
                     [5]), ("return",)]
        b.helper(body, name=f"h{i}")
    return b


case("extra -> 14 helpers -> exec", True, "command exec",
     "past the default --max-depth 12", _pos_deep_chain,
     pattern="depth cap")


def _pos_dispatch_cap():
    b = B()
    iface = "Lcom/bench/Iface;"
    b.main(s_intent_extra() + [
        ("invoke", 0x72, (iface, "handle", "(Ljava/lang/String;)V"),
         [3, 2]), ("return",)])
    b.classes[iface] = {"descriptor": iface,
                        "super": "Ljava/lang/Object;",
                        "access": 0x601, "fields": [], "methods": []}
    b.method(iface, "handle", "(Ljava/lang/String;)V", 0x401, 2, 2,
             [("return",)])
    for i in range(25):
        impl = f"Lcom/bench/Impl{i};"
        b.classes[impl] = {"descriptor": impl,
                           "super": "Ljava/lang/Object;",
                           "interfaces": [iface], "fields": [],
                           "methods": []}
        body = k_exec(arg=6, recv=4) if i == 7 else [("return",)]
        b.method(impl, "handle", "(Ljava/lang/String;)V", 0x1, 7, 2,
                 body)
    return b


case("extra -> 1 of 25 impls -> exec", True, "command exec",
     "dispatch to >24 implementations is treated as unknown",
     _pos_dispatch_cap, pattern="dispatch cap")


def _pos_string_list_extra():
    b = B()
    b.main([("invoke", 0x6E, (ACT, "getIntent",
                              "()Landroid/content/Intent;"), [6]),
            ("result", 0),
            ("const", 1, "cmds"),
            ("invoke", 0x6E,
             (INTENT, "getStringArrayListExtra",
              "(Ljava/lang/String;)Ljava/util/ArrayList;"), [0, 1]),
            ("result", 2),
            ("const4", 3, 0),
            ("invoke", 0x6E, ("Ljava/util/ArrayList;", "get",
                              "(I)Ljava/lang/Object;"), [2, 3]),
            ("result", 2),
            ("check-cast", 2, STRING)] + k_exec())
    return b


case("string list extra -> get(0) -> exec", True, "command exec",
     "source returns the whole list tainted",
     _pos_string_list_extra)


def _pos_uri_tostring():
    b = B()
    b.main([("invoke", 0x6E, (ACT, "getIntent",
                              "()Landroid/content/Intent;"), [6]),
            ("result", 0),
            ("invoke", 0x6E, (INTENT, "getData",
                              "()Landroid/net/Uri;"), [0]),
            ("result", 0),
            ("invoke", 0x6E, ("Landroid/net/Uri;", "toString",
                              "()Ljava/lang/String;"), [0]),
            ("result", 2)] + k_loadurl())
    return b


case("uri.toString -> loadUrl", True, "webview load",
     "the uri itself is the url", _pos_uri_tostring)


def _pos_prefs_set():
    b = B()
    b.main([("const", 0, "prefs"), ("const4", 1, 0),
            ("invoke", 0x6E,
             ("Landroid/content/Context;", "getSharedPreferences",
              "(Ljava/lang/String;I)"
              "Landroid/content/SharedPreferences;"), [6, 0, 1]),
            ("result", 0),
            ("const", 1, "cmds"), ("const4", 3, 0),
            ("invoke", 0x6E,
             ("Landroid/content/SharedPreferences;", "getStringSet",
              "(Ljava/lang/String;Ljava/util/Set;)Ljava/util/Set;"),
             [0, 1, 3]),
            ("result", 2),
            ("invoke", 0x72, ("Ljava/util/Set;", "iterator",
                              "()Ljava/util/Iterator;"), [2]),
            ("result", 2),
            ("invoke", 0x72, ("Ljava/util/Iterator;", "next",
                              "()Ljava/lang/Object;"), [2]),
            ("result", 2),
            ("check-cast", 2, STRING)] + k_exec())
    return b


case("prefs string set -> iterator -> exec", True, "command exec",
     "pass-through chain over interface calls", _pos_prefs_set)


# ---- negatives: constant, unreachable, harmless, sanitized -----------

def _neg_const(body):
    def make():
        b = B()
        b.main(body)
        return b
    return make


case("constant exec", False, "command exec", "fixed command",
     _neg_const(k_const_sink(k_exec())))
case("constant loadUrl", False, "webview load", "fixed url",
     _neg_const(k_const_sink(k_loadurl(),
                             "https://example.com/help")))
case("constant evaluateJavascript", False, "webview js",
     "fixed script",
     _neg_const([("const", 2, "window.scrollTo(0,0)"),
                 ("const4", 3, 0),
                 ("invoke", 0x6E,
                  ("Landroid/webkit/WebView;", "evaluateJavascript",
                   "(Ljava/lang/String;"
                   "Landroid/webkit/ValueCallback;)V"), [5, 2, 3]),
                 ("return",)]))
case("constant file write", False, "file write", "fixed path",
     _neg_const([("const", 2, "/data/data/com.example/cache.bin"),
                 ("new", 3, "Ljava/io/FileOutputStream;"),
                 ("invoke", 0x70,
                  ("Ljava/io/FileOutputStream;", "<init>",
                   "(Ljava/lang/String;)V"), [3, 2]),
                 ("return",)]))
case("constant execSQL", False, "sql", "fixed statement",
     _neg_const([("const", 2, "DELETE FROM cache"),
                 ("invoke", 0x6E,
                  ("Landroid/database/sqlite/SQLiteDatabase;",
                   "execSQL", "(Ljava/lang/String;)V"), [5, 2]),
                 ("return",)]))
case("constant rawQuery", False, "sql", "fixed query",
     _neg_const([("const", 2, "SELECT * FROM notes"),
                 ("const4", 3, 0),
                 ("invoke", 0x6E,
                  ("Landroid/database/sqlite/SQLiteDatabase;",
                   "rawQuery",
                   "(Ljava/lang/String;[Ljava/lang/String;)"
                   "Landroid/database/Cursor;"), [5, 2, 3]),
                 ("result", 0), ("return",)]))
case("constant DexClassLoader", False, "dynamic code",
     "bundled dex path",
     _neg_const([("const", 2, "/data/data/com.example/plugin.dex"),
                 ("new", 3, "Ldalvik/system/DexClassLoader;"),
                 ("const", 4, "/data/data/com.example/cache"),
                 ("const4", 0, 0), ("const4", 1, 0),
                 ("invoke", 0x70,
                  ("Ldalvik/system/DexClassLoader;", "<init>",
                   "(Ljava/lang/String;Ljava/lang/String;"
                   "Ljava/lang/String;Ljava/lang/ClassLoader;)V"),
                  [3, 2, 4, 0, 1]),
                 ("return",)]))
case("constant System.load", False, "dynamic code",
     "bundled lib path",
     _neg_const([("const", 2, "/data/data/com.example/libx.so"),
                 ("invoke", 0x71, ("Ljava/lang/System;", "load",
                                   "(Ljava/lang/String;)V"), [2]),
                 ("return",)]))
case("constant socket host", False, "network", "fixed host",
     _neg_const([("const", 2, "api.example.com"),
                 ("new", 3, "Ljava/net/Socket;"),
                 ("const16", 4, 443),
                 ("invoke", 0x70, ("Ljava/net/Socket;", "<init>",
                                   "(Ljava/lang/String;I)V"),
                  [3, 2, 4]),
                 ("return",)]))
case("constant URL connection", False, "network", "fixed endpoint",
     _neg_const([("const", 2, "https://api.example.com/v1"),
                 ("new", 3, "Ljava/net/URL;"),
                 ("invoke", 0x70, ("Ljava/net/URL;", "<init>",
                                   "(Ljava/lang/String;)V"), [3, 2]),
                 ("invoke", 0x6E, ("Ljava/net/URL;", "openConnection",
                                   "()Ljava/net/URLConnection;"),
                  [3]),
                 ("result", 0), ("return",)]))


def _neg_const_start():
    b = B()
    b.main([("const", 2, "home")] + _intent_with_extra() + [
        ("invoke", 0x6E, ("Landroid/content/Context;",
                          "startActivity",
                          "(Landroid/content/Intent;)V"), [5, 3]),
        ("return",)])
    return b


case("constant intent extra -> startActivity", False,
     "component launch", "own navigation", _neg_const_start)


def _dead(body, main_body=None):
    def make():
        b = B()
        b.main(main_body or [("return",)])
        b.cls("Lcom/bench/Dead;")
        b.method("Lcom/bench/Dead;", "never", "()V", 0x9, 6, 0, body)
        return b
    return make


case("unreachable constant exec", False, "command exec",
     "dead code, listed separately not as a path",
     _dead([("const", 1, "rm -rf /tmp/x")] + k_exec(arg=1, recv=0)))
case("unreachable extra -> loadUrl", False, "webview load",
     "source and sink both in dead code",
     _dead(s_extra("url") + k_loadurl(arg=2, recv=5)))
case("unreachable extra -> file write", False, "file write",
     "dead code again",
     _dead(s_extra("path") + [
         ("new", 3, "Ljava/io/FileOutputStream;"),
         ("invoke", 0x70, ("Ljava/io/FileOutputStream;", "<init>",
                           "(Ljava/lang/String;)V"), [3, 2]),
         ("return",)]))
case("dead exec + reachable constant loadUrl", False, "webview load",
     "the reachable sink is constant, the tainted one is dead",
     _dead(s_extra() + k_exec(),
           main_body=k_const_sink(k_loadurl(),
                                  "https://example.com/")))


def _neg_helper_ignores():
    b = B()
    b.main(s_intent_extra() + [
        ("invoke", 0x71, (HELPER, "run", "(Ljava/lang/String;)V"),
         [2]), ("return",)])
    b.helper([("const", 1, "id")] + k_exec(arg=1, recv=0))
    return b


case("extra -> helper that execs a constant", False, "command exec",
     "parameter never reaches the sink", _neg_helper_ignores)


def _neg_helper_overwrites():
    b = B()
    b.main(s_intent_extra() + [
        ("invoke", 0x71, (HELPER, "run", "(Ljava/lang/String;)V"),
         [2]), ("return",)])
    b.helper([("const", 5, "id")] + k_exec(arg=5, recv=4))
    return b


case("extra -> helper overwrites param -> exec", False,
     "command exec", "register kill inside the helper",
     _neg_helper_overwrites)


def _neg_return_const():
    b = B()
    b.main(s_intent_extra() + [
        ("invoke", 0x71, (HELPER, "pick",
                          "(Ljava/lang/String;)Ljava/lang/String;"),
         [2]),
        ("result", 2)] + k_exec())
    b.helper([("const", 0, "id"), ("return-obj", 0)], name="pick",
             proto="(Ljava/lang/String;)Ljava/lang/String;")
    return b


case("extra -> pick() returns constant -> exec", False,
     "command exec", "summary has no parameter in it",
     _neg_return_const)


def _neg_overwrite():
    b = B()
    b.main(s_intent_extra() + [("const", 2, "id")] + k_exec())
    return b


case("extra overwritten by constant -> exec", False, "command exec",
     "same register, killed before the sink", _neg_overwrite)


def _neg_guard_const():
    b = B()
    b.main(s_intent_extra("action") + [
        ("const", 3, "go"),
        ("invoke", 0x6E, (STRING, "equals",
                          "(Ljava/lang/Object;)Z"), [2, 3]),
        ("result", 4),
        ("if-eqz", 4, 6),
        ("const", 2, "id")] + k_exec())
    return b


case("extra equals check, then constant exec", False, "command exec",
     "the extra only gates a fixed command", _neg_guard_const)


def _neg_set_text():
    b = B()
    b.main(s_intent_extra("title") + [
        ("invoke", 0x6E, ("Landroid/widget/TextView;", "setText",
                          "(Ljava/lang/CharSequence;)V"), [5, 2]),
        ("return",)])
    return b


case("extra -> TextView.setText", False, "none",
     "displaying text is not a sink", _neg_set_text)


def _neg_toast():
    b = B()
    b.main(s_intent_extra("msg") + [
        ("const4", 3, 0),
        ("invoke", 0x71, ("Landroid/widget/Toast;", "makeText",
                          "(Landroid/content/Context;"
                          "Ljava/lang/CharSequence;I)"
                          "Landroid/widget/Toast;"), [6, 2, 3]),
        ("result", 4),
        ("invoke", 0x6E, ("Landroid/widget/Toast;", "show", "()V"),
         [4]),
        ("return",)])
    return b


case("extra -> Toast", False, "none", "showing a toast",
     _neg_toast)


def _neg_length_then_const():
    b = B()
    b.main(s_intent_extra() + [
        ("invoke", 0x6E, (STRING, "length", "()I"), [2]),
        ("result", 3),
        ("const", 2, "id")] + k_exec())
    return b


case("extra length check, then constant exec", False, "command exec",
     "only the length was read", _neg_length_then_const)


def _neg_json():
    b = B()
    b.main(s_intent_extra("name") + [
        ("new", 3, "Lorg/json/JSONObject;"),
        ("invoke", 0x70, ("Lorg/json/JSONObject;", "<init>", "()V"),
         [3]),
        ("const", 4, "name"),
        ("invoke", 0x6E, ("Lorg/json/JSONObject;", "put",
                          "(Ljava/lang/String;Ljava/lang/Object;)"
                          "Lorg/json/JSONObject;"), [3, 4, 2]),
        ("result", 3), ("return",)])
    return b


case("extra -> JSONObject.put", False, "none",
     "building a json object, no sink", _neg_json)


def _neg_prefs_write():
    b = B()
    b.main(s_intent_extra("name") + [
        ("const", 4, "name"),
        ("invoke", 0x72,
         ("Landroid/content/SharedPreferences$Editor;", "putString",
          "(Ljava/lang/String;Ljava/lang/String;)"
          "Landroid/content/SharedPreferences$Editor;"), [3, 4, 2]),
        ("result", 3),
        ("invoke", 0x72,
         ("Landroid/content/SharedPreferences$Editor;", "apply",
          "()V"), [3]),
        ("return",)])
    return b


case("extra -> prefs editor putString", False, "none",
     "storing it is not itself a sink here", _neg_prefs_write)


def _neg_log_screen():
    b = B()
    b.main(s_intent_extra("screen") + [
        ("const", 3, "nav"),
        ("invoke", 0x71, ("Landroid/util/Log;", "d",
                          "(Ljava/lang/String;Ljava/lang/String;)I"),
         [3, 2]),
        ("result", 0), ("return",)])
    return b


case("extra screen name -> Log.d", False, "log leak",
     "not every logged extra is a secret, the rule cannot tell",
     _neg_log_screen, pattern="log rule has no sensitivity model")


def _neg_log_tag():
    b = B()
    b.main(s_intent_extra("screen") + [
        ("const", 3, "opened"),
        ("invoke", 0x71, ("Landroid/util/Log;", "d",
                          "(Ljava/lang/String;Ljava/lang/String;)I"),
         [2, 3]),
        ("result", 0), ("return",)])
    return b


case("extra as Log tag, constant message", False, "log leak",
     "taint in the tag position counts the same as the message",
     _neg_log_tag, pattern="argument position not distinguished")


def _neg_replaceall():
    b = B()
    b.main(s_intent_extra() + [
        ("const", 3, "[^a-z ]"), ("const", 4, ""),
        ("invoke", 0x6E, (STRING, "replaceAll",
                          "(Ljava/lang/String;Ljava/lang/String;)"
                          "Ljava/lang/String;"), [2, 3, 4]),
        ("result", 2)] + k_exec())
    return b


case("extra -> replaceAll strip -> exec", False, "command exec",
     "sanitized, but there is no sanitizer model",
     _neg_replaceall, pattern="sanitizer not modelled")


def _neg_urlencode():
    b = B()
    b.main(s_uri() + [
        ("const", 3, "UTF-8"),
        ("invoke", 0x71, ("Ljava/net/URLEncoder;", "encode",
                          "(Ljava/lang/String;Ljava/lang/String;)"
                          "Ljava/lang/String;"), [2, 3]),
        ("result", 2),
        ("const", 3, "https://example.com/search?q="),
        ("invoke", 0x6E, (STRING, "concat",
                          "(Ljava/lang/String;)Ljava/lang/String;"),
         [3, 2]),
        ("result", 2)] + k_loadurl())
    return b


case("uri param -> URLEncoder.encode -> loadUrl", False,
     "webview load", "encoded into a fixed-host url",
     _neg_urlencode, pattern="sanitizer not modelled")


def _neg_htmlencode():
    b = B()
    b.main(s_intent_extra("html") + [
        ("invoke", 0x71, ("Landroid/text/TextUtils;", "htmlEncode",
                          "(Ljava/lang/String;)Ljava/lang/String;"),
         [2]),
        ("result", 2),
        ("const", 3, "text/html"), ("const", 4, "utf-8"),
        ("invoke", 0x6E, ("Landroid/webkit/WebView;", "loadData",
                          "(Ljava/lang/String;Ljava/lang/String;"
                          "Ljava/lang/String;)V"), [5, 2, 3, 4]),
        ("return",)])
    return b


case("extra -> htmlEncode -> loadData", False, "webview load",
     "escaped before loading", _neg_htmlencode,
     pattern="sanitizer not modelled")


def _neg_parseint():
    b = B()
    b.main(s_intent_extra("count") + [
        ("invoke", 0x71, ("Ljava/lang/Integer;", "parseInt",
                          "(Ljava/lang/String;)I"), [2]),
        ("result", 3),
        ("invoke", 0x71, (STRING, "valueOf",
                          "(I)Ljava/lang/String;"), [3]),
        ("result", 2)] + k_exec())
    return b


case("extra -> parseInt -> valueOf -> exec", False, "command exec",
     "only digits survive that round trip", _neg_parseint,
     pattern="sanitizer not modelled")


def _neg_allowlist():
    b = B()
    b.main(s_intent_extra() + [
        ("invoke", 0x71, (HELPER, "clean",
                          "(Ljava/lang/String;)Ljava/lang/String;"),
         [2]),
        ("result", 2)] + k_exec())
    # if (s.equals("id")) return s; return "id";
    b.helper([("const", 0, "id"),
              ("invoke", 0x6E, (STRING, "equals",
                                "(Ljava/lang/Object;)Z"), [5, 0]),
              ("result", 1),
              ("if-eqz", 1, 3),
              ("return-obj", 5),
              ("const", 0, "id"),
              ("return-obj", 0)],
             name="clean",
             proto="(Ljava/lang/String;)Ljava/lang/String;")
    return b


case("extra -> allowlist clean() -> exec", False, "command exec",
     "branch-insensitive: the return summary still has the param",
     _neg_allowlist, pattern="branch-insensitive summary")


def _neg_host_check():
    b = B()
    b.main(s_uri() + [
        ("const", 3, "https://example.com/"),
        ("invoke", 0x6E, (STRING, "startsWith",
                          "(Ljava/lang/String;)Z"), [2, 3]),
        ("result", 4),
        ("if-eqz", 4, 8),
        ("return",)] + k_loadurl())
    return b


case("uri param host-checked -> loadUrl", False, "webview load",
     "the check is a branch, taint does not do branches",
     _neg_host_check, pattern="branch-insensitive")


def _neg_other_field():
    b = B()
    b.main(s_intent_extra() + [
        ("sput", 2, (HELPER, "stash", STRING)),
        ("invoke", 0x71, (HELPER, "go", "()V"), []),
        ("return",)])
    b.helper([("sget", 1, (HELPER, "other", STRING))]
             + k_exec(arg=1, recv=0),
             name="go", proto="()V", registers=4, ins=0,
             fields=[("stash", STRING, 0x9),
                     ("other", STRING, 0x9)])
    return b


case("extra -> field A, exec reads field B", False, "command exec",
     "field taint is per-field", _neg_other_field)


def _neg_request_code():
    b = B()
    b.main(s_intent_extra("code") + [
        ("invoke", 0x71, ("Ljava/lang/Integer;", "parseInt",
                          "(Ljava/lang/String;)I"), [2]),
        ("result", 4),
        ("new", 3, INTENT),
        ("invoke", 0x70, (INTENT, "<init>", "()V"), [3]),
        ("invoke", 0x6E, (ACT, "startActivityForResult",
                          "(Landroid/content/Intent;I)V"), [6, 3, 4]),
        ("return",)])
    return b


case("constant intent, extra as request code", False,
     "component launch",
     "taint in a harmless argument position",
     _neg_request_code, pattern="argument position not distinguished")


def _neg_tainted_elsewhere():
    b = B()
    b.main(s_intent_extra("title") + [
        ("invoke", 0x6E, ("Landroid/widget/TextView;", "setText",
                          "(Ljava/lang/CharSequence;)V"), [5, 2]),
        ("const", 3, "id")] + k_exec(arg=3, recv=5))
    return b


case("extra to setText, constant exec beside it", False,
     "command exec", "taint in the method is not taint in the sink",
     _neg_tainted_elsewhere)


def _neg_return_const_loadurl():
    b = B()
    b.main(s_uri() + [
        ("invoke", 0x71, (HELPER, "pick",
                          "(Ljava/lang/String;)Ljava/lang/String;"),
         [2]),
        ("result", 2)] + k_loadurl())
    b.helper([("const", 0, "https://example.com/"),
              ("return-obj", 0)], name="pick",
             proto="(Ljava/lang/String;)Ljava/lang/String;")
    return b


case("uri param -> pick() returns constant -> loadUrl", False,
     "webview load", "same as the exec version, webview flavour",
     _neg_return_const_loadurl)


# ---- blind spots: reported, not scored --------------------------------

def _blind_reflection():
    b = B()
    b.main(s_intent_extra() + [
        ("const", 3, "java.lang.Runtime"),
        ("invoke", 0x71, ("Ljava/lang/Class;", "forName",
                          "(Ljava/lang/String;)Ljava/lang/Class;"),
         [3]),
        ("result", 3),
        ("const", 4, "exec"),
        ("invoke", 0x6E, ("Ljava/lang/Class;", "getMethod",
                          "(Ljava/lang/String;[Ljava/lang/Class;)"
                          "Ljava/lang/reflect/Method;"), [3, 4]),
        ("result", 3),
        ("invoke", 0x6E, ("Ljava/lang/reflect/Method;", "invoke",
                          "(Ljava/lang/Object;[Ljava/lang/Object;)"
                          "Ljava/lang/Object;"), [3, 4, 2]),
        ("result", 0), ("return",)])
    return b


blind("extra -> reflection Method.invoke",
      "invoke itself is a sink and flags, the exec behind it "
      "is invisible", _blind_reflection)


def _blind_native():
    b = B()
    b.main(s_intent_extra() + [
        ("invoke", 0x71, (HELPER, "nativeExec",
                          "(Ljava/lang/String;)I"), [2]),
        ("result", 0), ("return",)])
    b.helper([("return",)], name="nativeExec",
             proto="(Ljava/lang/String;)I", access=0x109,
             registers=2, ins=1)
    return b


blind("extra -> native method",
      "whatever the .so does with it is not analyzed",
      _blind_native)


def _blind_invoke_custom():
    b = B()
    # invoke-custom {v2}, callsite@0, then return. the lambda
    # body that would exec is behind the call site.
    b.main(s_intent_extra() + [
        0x10FA, 0, 0x0002, ("return",)])
    return b


blind("extra -> invoke-custom (lambda)",
      "call site target is counted as a blind spot, not followed",
      _blind_invoke_custom)


# ---- runner ------------------------------------------------------------

def run_case(fn):
    dex = fn().build()
    with tempfile.TemporaryDirectory() as td:
        apk = Path(td) / "case.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("classes.dex", dex)
        report = analyze(str(apk))
    tainted = [p for p in report.paths if p.tainted]
    return bool(tainted), tainted, report


def score():
    rows = []
    for name, label, category, pattern, note, fn in CASES:
        predicted, tainted, _report = run_case(fn)
        if label and predicted:
            verdict = "TP"
        elif label:
            verdict = "FN"
        elif predicted:
            verdict = "FP"
        else:
            verdict = "TN"
        rows.append({
            "name": name, "label": label, "category": category,
            "pattern": pattern, "note": note,
            "predicted": predicted, "verdict": verdict,
            "sinks": sorted({p.hit.sink.pretty() for p in tainted}),
        })
    blind_rows = []
    for name, note, fn in BLIND:
        predicted, tainted, report = run_case(fn)
        blind_rows.append({
            "name": name, "note": note, "predicted": predicted,
            "sinks": sorted({p.hit.sink.pretty() for p in tainted}),
            "reflection_calls": report.reflection_calls,
        })
    return rows, blind_rows


def _counts(rows):
    out = {k: 0 for k in ("TP", "FP", "FN", "TN")}
    for r in rows:
        out[r["verdict"]] += 1
    return out


def _rates(c):
    precision = c["TP"] / (c["TP"] + c["FP"]) \
        if c["TP"] + c["FP"] else 0.0
    recall = c["TP"] / (c["TP"] + c["FN"]) \
        if c["TP"] + c["FN"] else 0.0
    fpr = c["FP"] / (c["FP"] + c["TN"]) if c["FP"] + c["TN"] else 0.0
    return precision, recall, fpr


def tables(rows):
    c = _counts(rows)
    precision, recall, fpr = _rates(c)
    lines = [
        f"cases: {len(rows)} "
        f"({sum(r['label'] for r in rows)} vulnerable, "
        f"{sum(not r['label'] for r in rows)} benign)",
        "",
        "| TP | FP | FN | TN | precision | recall | "
        "false positive rate |",
        "|---:|---:|---:|---:|---:|---:|---:|",
        f"| {c['TP']} | {c['FP']} | {c['FN']} | {c['TN']} "
        f"| {precision:.3f} | {recall:.3f} | {fpr:.3f} |",
        "",
        "by sink category (the category the case was built "
        "around, `none` means no sink should fire at all):",
        "",
        "| category | cases | TP | FP | FN | TN | precision | "
        "recall |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    by_cat = defaultdict(list)
    for r in rows:
        by_cat[r["category"]].append(r)
    for category in sorted(by_cat):
        sub = by_cat[category]
        sc = _counts(sub)
        sp, sr, _ = _rates(sc)
        # a category with no positive predictions has no
        # precision to report, say so instead of printing 0.000
        prec = f"{sp:.3f}" if sc["TP"] + sc["FP"] else "-"
        rec = f"{sr:.3f}" if sc["TP"] + sc["FN"] else "-"
        lines.append(
            f"| {category} | {len(sub)} | {sc['TP']} | {sc['FP']} "
            f"| {sc['FN']} | {sc['TN']} | {prec} | {rec} |")
    return "\n".join(lines), c


def misses(rows):
    lines = []
    for verdict, title in (("FP", "false positives"),
                           ("FN", "false negatives")):
        bad = [r for r in rows if r["verdict"] == verdict]
        lines.append(f"{title} ({len(bad)}):")
        if not bad:
            lines.append("- none")
        for r in bad:
            pattern = f" [{r['pattern']}]" if r["pattern"] else ""
            lines.append(f"- {r['name']}{pattern}: {r['note']}")
        lines.append("")
    return "\n".join(lines).rstrip()


def blind_table(blind_rows):
    lines = ["| case | tainted path? | sink flagged | note |",
             "|---|---|---|---|"]
    for r in blind_rows:
        lines.append(
            f"| {r['name']} | {'yes' if r['predicted'] else 'no'} "
            f"| {', '.join(r['sinks']) or '-'} | {r['note']} |")
    return "\n".join(lines)


def markdown(rows, blind_rows):
    table, c = tables(rows)
    precision, recall, fpr = _rates(c)
    pos = sum(r["label"] for r in rows)
    return f"""# benchmark: how often is TAINTED wrong

short answer on this corpus: precision {precision:.3f},
recall {recall:.3f}, false positive rate {fpr:.3f}.
the long answer is below, including why those numbers
should not be quoted without the caveats.

## method

`bench/false_positives.py` builds {len(rows)} tiny dex files
byte by byte (the same builder the tests use,
`tests/dexbuild.py`), wraps each in an apk with no manifest,
and runs `analyze()` with default settings. each case is one
entry method, usually an activity `onCreate`, plus the
helpers it needs, and exactly one sink of interest. the
prediction is "a TAINTED path exists". reachable-but-not-
tainted and unreachable sinks count as negative predictions,
because TAINTED is the claim being measured.

labels are security semantics, written before looking at
what the tool says. a sanitized command is benign, logging
a screen name is benign, taint that survives a collection
round trip is vulnerable. where the tool disagrees with the
label, that is a false positive or false negative below,
with the reason named.

## corpus

{pos} vulnerable, {len(rows) - pos} benign. positives cover
intent extras, bundles, uri parameters, prefs, edittext,
clipboard, cursor, stream and environment sources, flowing
directly, through helpers, return values, fields, arrays,
string builders and subclass/interface dispatch, into exec,
webview, sql, file, sms, network, dynamic code,
deserialization, component launch, provider write, result
and log sinks. negatives cover constant arguments for the
same sinks, dead code, source data going to harmless apis,
register overwrites, guards that only gate a constant, and
the sanitized/validated shapes a real app would have.

## results

matryoshka {__version__}, default `--max-depth`.

{table}

## where it is wrong

{misses(rows)}

the patterns are not surprises, they are the design showing:
no sanitizer model, no branch sensitivity, argument position
inside a sink call is not distinguished, and a few
propagation shapes (collections, fields written from a
parameter, filled-new-array) lose the taint. the log sink
fires on any source data because it cannot know which
extras are secrets. treat a low-severity TAINTED log line
as "look", not "leak".

## blind spots, not scored

reflection, native code and invoke-custom are documented
blind spots, so these three are reported separately instead
of being folded into recall:

{blind_table(blind_rows)}

## honest limits of this benchmark

this is a synthetic corpus, hand-built and hand-labelled by
the same person who wrote the source/sink rules, with cases
shaped around what the analyzer claims to do. it will
flatter the tool compared to real apks: no obfuscation, no
packing, no multi-dex libraries, no weird control flow, one
sink per case, and labels that are clean in a way real code
is not. it is not a real-app benchmark and the numbers are
not an accuracy claim about anybody's apk.

what it is good for: catching regressions when the taint
pass changes, and keeping the known false positive /
false negative shapes written down with names instead of
rediscovering them per report. if a case here starts
passing or failing differently, that is a behaviour change
worth explaining in the commit.

## rerun

```
python3 bench/false_positives.py            # tables + misses
python3 bench/false_positives.py --markdown > docs/benchmark.md
```

no network, no sample apks, runs in seconds. if the numbers
in this file and a fresh run disagree, the fresh run is
right and this file needs regenerating.
"""


def main(argv):
    rows, blind_rows = score()
    if "--markdown" in argv:
        print(markdown(rows, blind_rows))
        return 0
    table, _c = tables(rows)
    print(table)
    print()
    print(misses(rows))
    print()
    print("blind spots (not scored):")
    print(blind_table(blind_rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
