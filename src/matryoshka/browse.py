"""poke around an apk/dex without running the taint pass.

the analyze side answers "is there a path", this side answers
dumber questions people actually ask first: what classes are in
here, where is that string used, show me this method, who calls
it. same parser, same call graph (Analyzer builds edges in its
constructor), no dataflow, so opening a big apk stays fast-ish.
strings are the exception: searching them decodes every string
in every dex once and caches it on the DexFile, that's the price.

everything returns plain dicts/lists of str/int/bool so cli and
mcp can json it without knowing dex internals. names in dicts are
raw (untrusted dex, could contain control chars -- json escaping
is the caller's friend); pseudocode escapes them itself because
that one is meant for a terminal.
"""

from __future__ import annotations

import re
import unicodedata
from collections import Counter, defaultdict

from .analysis import Analyzer, load_target
from .dex import (INVOKE_OPS, DexError, const_string_refs, decode,
                  invoke_regs, parse_proto)

_DISPATCH_OPS = {0x6E, 0x72, 0x74, 0x78, 0xFE, 0xFF}
_INVOKE_STATIC = {0x71, 0x77}
_MAX_XREFS = 200          # per string query, then we say truncated
_MAX_XREFS_EACH = 50      # per string in strings(with_xrefs=True)
_MAX_PSEUDO_LINES = 4000


def _clamp_limit(limit):
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        raise DexError(f"bad limit {limit!r}")
    return max(1, min(1000, limit))


def _matcher(pattern, regex):
    """pattern -> predicate(text). substring, case-insensitive,
    or re.search (also case-insensitive, use (?-i) to opt out)."""
    if pattern is None or pattern == "":
        return lambda text: True
    if not isinstance(pattern, str):
        raise DexError(f"bad pattern {pattern!r}")
    if regex:
        if len(pattern) > 1000:
            raise DexError("regex too long")
        try:
            rx = re.compile(pattern, re.IGNORECASE)
        except re.error as e:
            raise DexError(f"bad regex: {e}")
        return lambda text: bool(rx.search(text))
    needle = pattern.lower()
    return lambda text: needle in text.lower()


_PRIMITIVES = {"V": "void", "Z": "boolean", "B": "byte", "C": "char",
               "S": "short", "I": "int", "J": "long", "F": "float",
               "D": "double"}


def pretty_type(desc):
    """Ljava/lang/String; -> java.lang.String, [B -> byte[]"""
    if not desc:
        return "?"
    dims = 0
    while desc.startswith("["):
        dims += 1
        desc = desc[1:]
    if desc.startswith("L") and desc.endswith(";") and len(desc) > 2:
        base = desc[1:-1].replace("/", ".")
    else:
        base = _PRIMITIVES.get(desc, desc)
    return base + "[]" * dims


def pretty_class(desc):
    return pretty_type(desc)


_ACCESS_COMMON = [(0x0001, "public"), (0x0002, "private"),
                  (0x0004, "protected"), (0x0008, "static"),
                  (0x0010, "final")]
_ACCESS_KIND = {
    "method": [(0x0020, "synchronized"), (0x0040, "bridge"),
               (0x0080, "varargs"), (0x0100, "native"),
               (0x0400, "abstract"), (0x0800, "strictfp"),
               (0x1000, "synthetic"), (0x10000, "constructor"),
               (0x20000, "declared-synchronized")],
    "field": [(0x0040, "volatile"), (0x0080, "transient"),
              (0x1000, "synthetic"), (0x4000, "enum")],
    # 0x20 on a class is ACC_SUPER, true for everything modern,
    # saying it out loud helps nobody. known-but-skipped below.
    "class": [(0x0200, "interface"), (0x0400, "abstract"),
              (0x1000, "synthetic"), (0x2000, "annotation"),
              (0x4000, "enum")],
}
_ACCESS_SKIP = {"class": 0x0020}


def access_flags(access, kind="method"):
    """0x9 -> ['public', 'static']. unknown bits stay visible
    as hex instead of silently vanishing."""
    out, known = [], _ACCESS_SKIP.get(kind, 0)
    for bit, word in _ACCESS_COMMON + _ACCESS_KIND.get(kind, []):
        known |= bit
        if access & bit:
            out.append(word)
    if not access & 0x7:
        out.insert(0, "package-private")
    leftover = access & ~known
    if leftover:
        out.append(f"0x{leftover:x}")
    return out


def _esc(text, cap=200):
    """make untrusted dex text safe to print: escape control
    chars (terminal injection is a real thing with crafted
    strings), quotes, backslashes. cap long values."""
    if len(text) > cap:
        text = text[:cap] + "…"
    out = []
    for ch in text:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") \
                or ord(ch) == 0x7F:
            out.append(f"\\u{ord(ch):04x}" if ord(ch) <= 0xFFFF
                       else f"\\U{ord(ch):08x}")
        else:
            out.append(ch)
    return "".join(out)


class Browser:
    def __init__(self, path):
        try:
            dexes, exported, warnings = load_target(path)
        except OSError as e:
            raise DexError(str(e))
        if not dexes:
            why = "; ".join(warnings)
            raise DexError("no readable dex in there"
                           + (f" ({why})" if why else ""))
        self.path = str(path)
        self.dexes = dexes
        self.warnings = warnings
        self.exported_descriptors = set(exported)
        self.exported = sorted(pretty_class(c) for c in exported)
        self.dex_files = [d.name for d in dexes]
        self._exported = exported
        # the Analyzer (call graph edges) is built lazily: listing
        # classes/methods/strings doesn't need edges, and on a
        # big apk building them was most of Browser() -- which
        # every mcp list_* call paid. show/xrefs build it once.
        self._an = None
        # defined methods, first dex wins like ART shadowing,
        # same rule Analyzer uses
        self._defined = {}
        self._dex_of = {}
        for dex in dexes:
            for m in dex.defined:
                if m.ref.key() not in self._defined:
                    self._defined[m.ref.key()] = m
                    self._dex_of[m.ref.key()] = dex
        self._by_owner = defaultdict(list)
        for m in self._defined.values():
            self._by_owner[m.ref.owner].append(m)
        self._decoded_cache = {}
        self._sorted_classes = None
        self._sorted_methods = None
        self._sorted_strings = None
        self._by_pretty = None

        # class table, first dex wins like ART shadowing. a class
        # with no methods still shows up, it was in class_defs.
        self._classes = {}     # desc -> dict(access, super, ...)
        for dex in dexes:
            for desc, access in dex.classes.items():
                self._classes.setdefault(desc, {
                    "access": access,
                    "super": dex.supers.get(desc),
                    "interfaces": list(dex.interfaces.get(desc, ())),
                    "dex": dex.name,
                })
        self._method_count = Counter(
            m.ref.owner for m in self._defined.values())
        self._fields = defaultdict(list)   # owner -> [DefinedField]
        seen_classes = set()
        for dex in dexes:
            fresh = {d for d in dex.classes if d not in seen_classes}
            for f in dex.defined_fields:
                if f.owner in fresh:
                    self._fields[f.owner].append(f)
            seen_classes |= set(dex.classes)
        self._callers = None    # built with the Analyzer
        self._string_index = None   # value -> [count, dex_count]

    @property
    def an(self):
        if self._an is None:
            self._an = Analyzer(self.dexes, self._exported)
            self._callers = defaultdict(set)
            for caller, targets in self._an.edges.items():
                for target in targets:
                    self._callers[target].add(caller)
        return self._an

    @an.setter
    def an(self, value):
        self._an = value

    def _decoded(self, m):
        got = self._decoded_cache.get(m.ref.key())
        if got is None:
            got = list(decode(m.insns))
            self._decoded_cache[m.ref.key()] = got
        return got

    # -- small dict builders -------------------------------------------
    def _class_dict(self, desc):
        info = self._classes[desc]
        flags = access_flags(info["access"], "class")
        return {
            "name": pretty_class(desc),
            "descriptor": desc,
            "super": pretty_class(info["super"])
                     if info["super"] else None,
            "super_descriptor": info["super"],
            "interfaces": [pretty_class(i)
                           for i in info["interfaces"]],
            "access": " ".join(flags),
            "access_flags": flags,
            "method_count": self._method_count.get(desc, 0),
            "field_count": len(self._fields.get(desc, ())),
            "exported": desc in self.exported_descriptors,
            "dex": info["dex"],
        }

    def _method_dict(self, m):
        flags = access_flags(m.access, "method")
        return {
            "class": pretty_class(m.ref.owner),
            "class_descriptor": m.ref.owner,
            "name": m.ref.name,
            "proto": m.ref.proto,
            "signature": m.ref.pretty() + m.ref.proto,
            "descriptor": f"{m.ref.owner}->{m.ref.name}{m.ref.proto}",
            "access": " ".join(flags),
            "access_flags": flags,
            "insns": len(m.insns),
            "instructions": len(self._decoded(m)),
            "dex": m.dex_name,
        }

    @staticmethod
    def _field_dict(f):
        flags = access_flags(f.access, "field")
        return {
            "name": f.name,
            "type": pretty_type(f.type),
            "type_descriptor": f.type,
            "access": " ".join(flags),
            "access_flags": flags,
            "static": bool(f.access & 0x8),
        }

    # -- listing / searching -------------------------------------------
    def classes(self, pattern=None, limit=100, regex=False):
        match = _matcher(pattern, regex)
        limit = _clamp_limit(limit)
        if self._sorted_classes is None:
            # (descriptor, pretty) sorted once; re-sorting 47k
            # classes and re-prettying each per call was silly
            self._sorted_classes = sorted(
                ((desc, pretty_class(desc))
                 for desc in self._classes),
                key=lambda t: t[1])
        out = []
        for desc, pretty in self._sorted_classes:
            if match(pretty) or match(desc):
                out.append(self._class_dict(desc))
                if len(out) >= limit:
                    break
        return out

    def methods(self, pattern=None, limit=100, regex=False):
        match = _matcher(pattern, regex)
        limit = _clamp_limit(limit)
        if self._sorted_methods is None:
            self._sorted_methods = sorted(
                self._defined.values(),
                key=lambda m: m.ref.pretty() + m.ref.proto)
        out = []
        for m in self._sorted_methods:
            if match(m.ref.pretty()) \
                    or match(m.ref.pretty() + m.ref.proto) \
                    or match(f"{m.ref.owner}->{m.ref.name}"):
                out.append(self._method_dict(m))
                if len(out) >= limit:
                    break
        return out

    def _strings(self):
        """value -> [occurrences in string tables, dexes it is in].
        first call decodes everything, later calls are dict hits."""
        if self._string_index is None:
            index = {}
            for dex in self.dexes:
                in_this_dex = set()
                for value in dex.all_strings():
                    entry = index.setdefault(value, [0, 0])
                    entry[0] += 1
                    if value not in in_this_dex:
                        in_this_dex.add(value)
                        entry[1] += 1
            self._string_index = index
        return self._string_index

    def string_values(self):
        """every distinct string value, unsorted. for callers
        (mcp endpoints) that scan all of them themselves and
        don't want the shortest-first listing order."""
        return list(self._strings())

    def strings(self, pattern=None, limit=100, regex=False,
                with_xrefs=False):
        match = _matcher(pattern, regex)
        limit = _clamp_limit(limit)
        index = self._strings()
        if self._sorted_strings is None:
            # shortest first: searching "https://" should surface
            # the url itself, not a 400-char banner mentioning one.
            # sorted once, 140k strings re-sorted per call hurt.
            self._sorted_strings = sorted(
                index, key=lambda v: (len(v), v))
        out = []
        for value in self._sorted_strings:
            if not match(value):
                continue
            count, dex_count = index[value]
            entry = {"value": value, "count": count,
                     "dex_count": dex_count}
            out.append(entry)
            if len(out) >= limit:
                break
        if with_xrefs and out:
            found = self._string_xrefs(
                {e["value"] for e in out}, _MAX_XREFS_EACH)
            for entry in out:
                refs, total = found.get(entry["value"], ([], 0))
                entry["xrefs"] = refs
                entry["xref_count"] = total
                entry["xrefs_truncated"] = total > len(refs)
        return out

    def search(self, query, limit=100):
        """substring, case-insensitive, across all three. limit
        applies per category, not to the total."""
        if not query or not isinstance(query, str):
            raise DexError("empty search query")
        return {
            "classes": self.classes(query, limit),
            "methods": self.methods(query, limit),
            "strings": self.strings(query, limit),
        }

    def _string_xrefs(self, wanted, cap_each):
        """scan const-string/const-string/jumbo in every defined
        method for the wanted values. returns value -> (refs,
        total) with refs capped, total honest."""
        found = {v: [[], 0] for v in wanted}
        for key, m in self._defined.items():
            dex = self._dex_of[key]
            for pc, idx in const_string_refs(m.insns):
                if idx >= len(dex.strings):
                    continue
                value = dex.string_at(idx)
                slot = found.get(value)
                if slot is None:
                    continue
                slot[1] += 1
                if len(slot[0]) < cap_each:
                    slot[0].append({
                        "method": m.ref.pretty() + m.ref.proto,
                        "pc": pc,
                    })
        return {v: (refs, total) for v, (refs, total) in found.items()}

    # -- resolving a query to one class / one method --------------------
    def _find_class(self, query):
        if not query or not isinstance(query, str):
            raise DexError("empty class query")
        query = query.strip()
        # exact descriptor or exact pretty name wins outright,
        # even if a substring search would find a crowd
        if query in self._classes:
            return query
        if self._by_pretty is None:
            self._by_pretty = {pretty_class(d): d
                               for d in self._classes}
        if query in self._by_pretty:
            return self._by_pretty[query]
        low = query.lower()
        hits = [d for d in self._classes
                if low in pretty_class(d).lower()
                or low in d.lower()]
        # suffix match (Helper, x.Helper) is a much stronger
        # signal than some class merely containing the text
        suffix = [d for d in hits
                  if pretty_class(d).lower() == low
                  or pretty_class(d).lower().endswith("." + low)]
        if len(suffix) == 1:
            return suffix[0]
        if len(hits) == 1:
            return hits[0]
        if not hits:
            raise DexError(f"no class matching {query!r}")
        cand = sorted(pretty_class(d) for d in hits)
        shown = ", ".join(cand[:20])
        more = f", and {len(cand) - 20} more" if len(cand) > 20 else ""
        raise DexError(
            f"{len(cand)} classes match {query!r}: {shown}{more}")

    def _find_method(self, query, proto=None):
        """accepts com.x.Helper.run, Lcom/x/Helper;->run, Helper.run
        or just run, each optionally with (proto)return glued on
        or passed separately. ambiguous is an error with the
        candidates listed, guessing would be worse."""
        if not query or not isinstance(query, str):
            raise DexError("empty method query")
        query = query.strip()
        if "(" in query:
            glued = query[query.index("("):]
            query = query[:query.index("(")]
            if proto is None:
                proto = glued
        defined = list(self._defined.values())
        if "->" in query:
            owner, _, name = query.partition("->")
            hits = [m for m in defined
                    if m.ref.owner == owner and m.ref.name == name]
        elif query.startswith("L") and ";" in query:
            owner, _, rest = query.partition(";")
            owner, name = owner + ";", rest.lstrip(".")
            hits = [m for m in defined
                    if m.ref.owner == owner and m.ref.name == name]
        else:
            exact = [m for m in defined if m.ref.pretty() == query]
            if exact:
                hits = exact
            else:
                hits = [m for m in defined
                        if m.ref.name == query
                        or m.ref.pretty().endswith("." + query)]
            if not hits:
                # last resort, case-insensitive substring, so
                # "helper.run" typed lazily still lands somewhere
                low = query.lower()
                hits = [m for m in defined
                        if low in m.ref.pretty().lower()]
        if proto is not None:
            hits = [m for m in hits if m.ref.proto == proto]
        if not hits:
            raise DexError(f"no method matching {query!r}"
                           + (f" with proto {proto}" if proto else ""))
        if len(hits) > 1:
            cand = sorted(m.ref.pretty() + m.ref.proto for m in hits)
            shown = ", ".join(cand[:20])
            more = f", and {len(cand) - 20} more" \
                if len(cand) > 20 else ""
            raise DexError(
                f"{len(cand)} methods match {query!r}, "
                f"add a proto to pick one: {shown}{more}")
        return hits[0]

    def class_info(self, query):
        desc = self._find_class(query)
        out = self._class_dict(desc)
        fields = sorted(self._fields.get(desc, ()),
                        key=lambda f: (not f.access & 0x8, f.name))
        out["fields"] = [self._field_dict(f) for f in fields]
        methods = list(self._by_owner.get(desc, ()))
        methods.sort(key=lambda m: (m.ref.name, m.ref.proto))
        out["methods"] = [self._method_dict(m) for m in methods]
        return out

    # -- call graph neighbours ------------------------------------------
    def _sig(self, key):
        m = self._defined[key]
        return m.ref.pretty() + m.ref.proto

    def _callees(self, m):
        """(resolved defined callees, external refs) as signature
        strings. external = invoke target we have no body for:
        framework, library, or dispatch so wide resolve() gave up
        on it (see Analyzer.resolve, capped at 24 overrides)."""
        key = m.ref.key()
        dex = self._dex_of[key]
        an = self.an
        inside = sorted(self._sig(k)
                        for k in an.edges.get(key, ()))
        outside = set()
        for _pc, op, idx, _regs in an._invokes.get(key, ()):
            if idx >= len(dex.methods):
                continue
            ref = dex.methods[idx]
            if not an.resolve(ref, op in _DISPATCH_OPS):
                outside.add(ref.pretty() + ref.proto)
        return inside, sorted(outside)

    def _callers_of(self, m):
        self.an     # builds _callers along with the edges
        return sorted(self._sig(k)
                      for k in self._callers.get(m.ref.key(), ()))

    def show(self, query, proto=None):
        m = self._find_method(query, proto)
        dex = self._dex_of[m.ref.key()]
        callees, external = self._callees(m)
        strings_used, seen_strings = [], set()
        fields, seen_fields = [], set()
        for insn in self._decoded(m):
            if insn.op in (0x1A, 0x1B):
                idx = insn.units[1] if insn.op == 0x1A else \
                    insn.units[1] | (insn.units[2] << 16)
                if idx < len(dex.strings):
                    value = dex.string_at(idx)
                    if value not in seen_strings:
                        seen_strings.add(value)
                        strings_used.append(value)
            elif 0x52 <= insn.op <= 0x6D:
                idx = insn.units[1]
                if idx >= len(dex.fields):
                    continue
                ref = dex.fields[idx]
                kind = "write" if insn.op >= 0x59 and \
                    not 0x60 <= insn.op <= 0x66 else "read"
                # iget 52-58 read, iput 59-5f write,
                # sget 60-66 read, sput 67-6d write. the test
                # above is that, written once instead of twice.
                if (ref.key(), kind) in seen_fields:
                    continue
                seen_fields.add((ref.key(), kind))
                fields.append({
                    "field": pretty_class(ref.owner) + "." + ref.name,
                    "owner": pretty_class(ref.owner),
                    "owner_descriptor": ref.owner,
                    "name": ref.name,
                    "type": pretty_type(ref.type),
                    "type_descriptor": ref.type,
                    "kind": kind,
                })
        out = self._method_dict(m)
        out.update({
            "registers": m.registers,
            "ins": m.ins,
            "pseudocode": self._pseudocode(m, dex),
            "callers": self._callers_of(m),
            "callees": callees,
            "callees_external": external,
            "strings_used": strings_used[:200],
            "strings_used_truncated": len(strings_used) > 200,
            "fields_accessed": fields[:200],
            "fields_accessed_truncated": len(fields) > 200,
        })
        return out

    def decompile(self, query, proto=None):
        """structured version of show: if/while/switch restored
        where the cfg shape is clear, goto+label where it is
        not. still registers, still not jadx, try-catch is not
        restored because code_item tries are not parsed."""
        from .decompile import decompile_method
        # exact class name wins over method substring matching,
        # com.x.Helper is a class, com.x.Helper.run is a method
        if self._by_pretty is None:
            self._by_pretty = {pretty_class(d): d
                               for d in self._classes}
        exact_class = proto is None and isinstance(query, str) \
            and (query.strip() in self._classes
                 or query.strip() in self._by_pretty)
        try:
            if exact_class:
                raise DexError("class query")
            m = self._find_method(query, proto)
        except DexError:
            if proto is not None:
                raise
            # not a method, maybe a class: decompile the whole
            # class, capped, because that is what people type
            # after show tells them which class to open
            desc = self._find_class(query)
            methods = sorted(self._by_owner.get(desc, ()),
                             key=lambda x: (x.ref.name,
                                            x.ref.proto))
            shown = methods[:200]
            parts, rows = [], []
            for mm in shown:
                text = decompile_method(
                    self, mm, self._dex_of[mm.ref.key()])
                parts.append(text)
                rows.append({
                    "signature": mm.ref.pretty() + mm.ref.proto,
                    "decompiled": text,
                })
            return {
                "class": pretty_class(desc),
                "class_descriptor": desc,
                "method_count": len(methods),
                "methods": rows,
                "methods_truncated": len(methods) > len(shown),
                "decompiled": "\n\n".join(parts),
            }
        dex = self._dex_of[m.ref.key()]
        out = self._method_dict(m)
        out.update({
            "registers": m.registers,
            "ins": m.ins,
            "decompiled": decompile_method(self, m, dex),
        })
        return out

    def xrefs(self, query):
        """method query -> callers/callees. "string:xxx" -> who
        loads that string. string match is exact if the exact
        value exists, else case-insensitive substring over all
        string values (that's what people typing it mean)."""
        if isinstance(query, str) and query.startswith("string:"):
            want = query[len("string:"):]
            if not want:
                raise DexError("empty string query")
            index = self._strings()
            if want in index:
                matched = [want]
            else:
                low = want.lower()
                matched = sorted(v for v in index
                                 if low in v.lower())
            if not matched:
                raise DexError(f"no string matching {want!r}")
            shown = matched[:100]
            found = self._string_xrefs(set(shown), _MAX_XREFS)
            refs, total = [], 0
            for value in shown:
                got, n = found.get(value, ([], 0))
                total += n
                for ref in got:
                    if len(refs) < _MAX_XREFS:
                        refs.append({**ref, "value": value})
            return {
                "kind": "string",
                "query": want,
                "strings": shown,
                "strings_truncated": len(matched) > len(shown),
                "xrefs": refs,
                "xref_count": total,
                "truncated": total > len(refs),
            }
        m = self._find_method(query)
        callees, external = self._callees(m)
        return {
            "kind": "method",
            "signature": m.ref.pretty() + m.ref.proto,
            "descriptor": f"{m.ref.owner}->{m.ref.name}{m.ref.proto}",
            "class": pretty_class(m.ref.owner),
            "name": m.ref.name,
            "proto": m.ref.proto,
            "callers": self._callers_of(m),
            "callees": callees,
            "callees_external": external,
        }

    # -- pseudocode ------------------------------------------------------
    # register-level rendering, one statement per instruction,
    # move-result folded into the invoke that produced it. this
    # is not jadx and doesn't pretend: no variable recovery, no
    # if/else restructuring, branches are gotos with labels.
    def _pseudocode(self, m, dex):
        params, ret = parse_proto(m.ref.proto)
        flags = " ".join(access_flags(m.access, "method"))
        param_names = [f"p{i}" for i in range(len(params))]
        sig = (f"{flags} {_esc(pretty_type(ret))} "
               f"{_esc(m.ref.pretty())}("
               + ", ".join(f"{_esc(pretty_type(t))} {name}"
                           for t, name in zip(params, param_names))
               + ")")
        lines = ["// pseudocode: bytecode with nicer names, "
                 "not jadx output"]
        # parameter registers live at the top of the frame
        labels = {}
        if m.registers and m.ins:
            start = m.registers - m.ins
            types = ([] if m.is_static else [m.ref.owner]) + params
            names = ([] if m.is_static else ["this"]) + param_names
            reg = start
            for name, t in zip(names, types):
                if 0 <= reg < m.registers:
                    labels.setdefault(reg, name)
                    if t in ("J", "D") and reg + 1 < m.registers:
                        labels.setdefault(reg + 1, name)
                reg += 2 if t in ("J", "D") else 1
            if labels:
                lines.append("// " + ", ".join(
                    f"v{r} = {labels[r]}" for r in sorted(labels)))
        lines.append(sig + " {")
        decoded = self._decoded(m)
        if not decoded:
            why = "abstract" if m.access & 0x400 else \
                "native" if m.access & 0x100 else "empty"
            lines.append(f"    // no code ({why})")
            lines.append("}")
            return "\n".join(lines)

        def reg(r):
            return labels.get(r, f"v{r}")

        # branch targets get labels, but only ones that land on
        # a real instruction, corrupt offsets just print as-is
        pcs = {i.pc for i in decoded}
        targets = set()
        for insn in decoded:
            target = _branch_target(insn)
            if target is not None and target in pcs:
                targets.add(target)
            if insn.op in (0x2B, 0x2C):
                for _key, tgt in _switch_cases(m, insn)[0]:
                    if tgt in pcs:
                        targets.add(tgt)

        shown = 0
        i = 0
        while i < len(decoded):
            insn = decoded[i]
            if shown >= _MAX_PSEUDO_LINES:
                lines.append(f"    // ... truncated, "
                             f"{len(decoded) - i} more instructions")
                break
            if insn.pc in targets:
                lines.append(f"  L_{insn.pc:04x}:")
            # invoke + move-result is one statement in any sane
            # reading, fold them. same for filled-new-array.
            nxt = decoded[i + 1] if i + 1 < len(decoded) else None
            if (insn.op in INVOKE_OPS or insn.op in (0x24, 0x25)) \
                    and nxt is not None and nxt.op in (0x0A, 0x0B, 0x0C):
                expr = self._expr(insn, dex, reg)
                lines.append(f"  /*{insn.pc:04x}*/ "
                             f"{reg(nxt.a)} = {expr};")
                i += 2
            else:
                stmts = self._stmt(m, insn, dex, reg)
                lines.append(f"  /*{insn.pc:04x}*/ {stmts[0]}")
                # switch bodies: keep the pc column empty so the
                # cases line up under their switch
                for stmt in stmts[1:]:
                    lines.append(f"{' ' * 11}{stmt}")
                i += 1
            shown += 1
        lines.append("}")
        return "\n".join(lines)

    def _type_at(self, dex, idx):
        if idx < len(dex.types):
            return _esc(pretty_type(dex.types[idx]))
        return f"type@{idx}"

    def _field_at(self, dex, idx):
        if idx < len(dex.fields):
            ref = dex.fields[idx]
            return ref, _esc(pretty_class(ref.owner)), _esc(ref.name)
        return None, f"field@{idx}", ""

    def _expr(self, insn, dex, reg):
        """invoke / filled-new-array as an expression string"""
        if insn.op in (0x24, 0x25):          # filled-new-array
            if insn.op == 0x24:
                _idx, regs = invoke_regs(insn)  # same 35c layout
            else:
                count, start = insn.a, insn.units[2]
                regs = list(range(start, start + count))
            base = self._type_at(dex, insn.units[1])
            if base.endswith("[]"):
                base = base[:-2]
            return (f"new {base}[]{{"
                    + ", ".join(reg(r) for r in regs) + "}")
        idx, regs = invoke_regs(insn)
        if idx >= len(dex.methods):
            return (f"method@{idx}("
                    + ", ".join(reg(r) for r in regs) + ")")
        ref = dex.methods[idx]
        proto = ref.proto
        if insn.op in (0xFE, 0xFF) and len(insn.units) > 3 \
                and insn.units[3] < len(dex.protos):
            proto = dex.protos[insn.units[3]]   # polymorphic sig
        params, _ret = parse_proto(proto)
        types = ([] if insn.op in _INVOKE_STATIC
                 else [ref.owner]) + params
        # wide args eat two registers, show them once
        args, pos = [], 0
        for t in types:
            args.append(reg(regs[pos]) if pos < len(regs) else "?")
            pos += 2 if t in ("J", "D") else 1
        if not types:      # proto we couldn't make sense of
            args = [reg(r) for r in regs]
        name = _esc(ref.name)
        if insn.op in _INVOKE_STATIC:
            call = (f"{_esc(pretty_class(ref.owner))}.{name}("
                    + ", ".join(args) + ")")
        else:
            receiver = args[0] if args else "?"
            call = f"{receiver}.{name}(" + ", ".join(args[1:]) + ")"
        if insn.op in (0x70, 0x76):
            call += " /* invoke-direct */"
        elif insn.op in (0x72, 0x78):
            call += " /* invoke-interface */"
        elif insn.op in (0xFE, 0xFF):
            call += " /* invoke-polymorphic */"
        return call

    def _stmt(self, m, insn, dex, reg):
        """one instruction -> list of statement strings (switch
        is the only one that needs several lines)"""
        op, a, units = insn.op, insn.a, insn.units
        lo, hi = a & 0xF, a >> 4          # 12x nibbles: dst, src
        b = units[1] if len(units) > 1 else 0

        if op == 0x00:
            return ["nop;"]
        if op in (0x01, 0x04, 0x07):      # move /-wide /-object
            return [f"{reg(lo)} = {reg(hi)};"]
        if op in (0x02, 0x05, 0x08):      # move/from16
            return [f"{reg(a)} = {reg(b)};"]
        if op in (0x03, 0x06, 0x09):      # move/16
            return [f"{reg(units[1])} = {reg(units[2])};"]
        if op in (0x0A, 0x0B, 0x0C):      # move-result, unmerged
            return [f"{reg(a)} = <result>;"]
        if op == 0x0D:
            return [f"{reg(a)} = <exception>;"]
        if op == 0x0E:
            return ["return;"]
        if op in (0x0F, 0x10, 0x11):
            return [f"return {reg(a)};"]
        if op == 0x12:                    # const/4
            return [f"{reg(lo)} = {_s4(hi)};"]
        if op in (0x13, 0x16):            # const/16, const-wide/16
            return [f"{reg(a)} = {_s16(b)};"]
        if op in (0x14, 0x17):            # const, const-wide/32
            return [f"{reg(a)} = {_s32(units[1], units[2])};"]
        if op == 0x15:                    # const/high16
            return [f"{reg(a)} = {b << 16} /* 0x{b:04x}0000 */;"]
        if op == 0x18:                    # const-wide
            value = units[1] | units[2] << 16 | \
                units[3] << 32 | units[4] << 48
            if value >= 1 << 63:
                value -= 1 << 64
            return [f"{reg(a)} = {value}L;"]
        if op == 0x19:                    # const-wide/high16
            return [f"{reg(a)} = {b << 48}L;"]
        if op in (0x1A, 0x1B):            # const-string[/jumbo]
            idx = b if op == 0x1A else b | units[2] << 16
            if idx < len(dex.strings):
                return [f'{reg(a)} = "{_esc(dex.string_at(idx))}";']
            return [f"{reg(a)} = string@{idx};"]
        if op == 0x1C:                    # const-class
            return [f"{reg(a)} = {self._type_at(dex, b)}.class;"]
        if op == 0x1D:
            return [f"monitor-enter {reg(a)};"]
        if op == 0x1E:
            return [f"monitor-exit {reg(a)};"]
        if op == 0x1F:                    # check-cast
            return [f"{reg(a)} = ({self._type_at(dex, b)}) {reg(a)};"]
        if op == 0x20:                    # instance-of
            return [f"{reg(lo)} = {reg(hi)} instanceof "
                    f"{self._type_at(dex, b)};"]
        if op == 0x21:                    # array-length
            return [f"{reg(lo)} = {reg(hi)}.length;"]
        if op == 0x22:                    # new-instance
            return [f"{reg(a)} = new {self._type_at(dex, b)};"]
        if op == 0x23:                    # new-array
            base = self._type_at(dex, b)
            if base.endswith("[]"):
                base = base[:-2]
            return [f"{reg(lo)} = new {base}[{reg(hi)}];"]
        if op in (0x24, 0x25):            # filled-new-array, unmerged
            return [self._expr(insn, dex, reg) + ";"]
        if op == 0x26:                    # fill-array-data
            return [_fill_array(m, insn, reg)]
        if op == 0x27:
            return [f"throw {reg(a)};"]
        if op in (0x28, 0x29, 0x2A):      # goto[/16|/32]
            return [f"goto {_label(_branch_target(insn))};"]
        if op in (0x2B, 0x2C):            # packed/sparse-switch
            cases, note = _switch_cases(m, insn)
            kind = "packed" if op == 0x2B else "sparse"
            if note:
                return [f"switch ({reg(a)}) {{ ... }} "
                        f"/* {kind}-switch, {note} */"]
            out = [f"switch ({reg(a)}) {{ /* {kind}-switch */"]
            for key, target in cases[:256]:
                out.append(f"    case {key}: "
                           f"goto {_label(target)};")
            if len(cases) > 256:
                out.append(f"    // ... {len(cases) - 256} "
                           "more cases")
            out.append("    default: /* fallthrough */")
            out.append("}")
            return out
        if 0x2D <= op <= 0x31:            # cmp*
            name = ("cmpl-float", "cmpg-float", "cmpl-double",
                    "cmpg-double", "cmp-long")[op - 0x2D]
            return [f"{reg(a)} = {name}({reg(b & 0xFF)}, "
                    f"{reg(b >> 8)});"]
        if 0x32 <= op <= 0x37:            # if-test
            cmp_op = ("==", "!=", "<", ">=", ">", "<=")[op - 0x32]
            return [f"if ({reg(lo)} {cmp_op} {reg(hi)}) "
                    f"goto {_label(_branch_target(insn))};"]
        if 0x38 <= op <= 0x3D:            # if-testz
            cmp_op = ("== 0", "!= 0", "< 0", ">= 0",
                      "> 0", "<= 0")[op - 0x38]
            return [f"if ({reg(a)} {cmp_op}) "
                    f"goto {_label(_branch_target(insn))};"]
        if 0x44 <= op <= 0x4A:            # aget*
            return [f"{reg(a)} = {reg(b & 0xFF)}[{reg(b >> 8)}];"]
        if 0x4B <= op <= 0x51:            # aput*
            return [f"{reg(b & 0xFF)}[{reg(b >> 8)}] = {reg(a)};"]
        if 0x52 <= op <= 0x58:            # iget*
            _ref, _owner, name = self._field_at(dex, b)
            return [f"{reg(lo)} = {reg(hi)}.{name};"]
        if 0x59 <= op <= 0x5F:            # iput*
            _ref, _owner, name = self._field_at(dex, b)
            return [f"{reg(hi)}.{name} = {reg(lo)};"]
        if 0x60 <= op <= 0x66:            # sget*
            _ref, owner, name = self._field_at(dex, b)
            return [f"{reg(a)} = {owner}.{name};"]
        if 0x67 <= op <= 0x6D:            # sput*
            _ref, owner, name = self._field_at(dex, b)
            return [f"{owner}.{name} = {reg(a)};"]
        if op in INVOKE_OPS:
            return [self._expr(insn, dex, reg) + ";"]
        if op in (0xFA, 0xFB):            # invoke-custom[/range]
            if op == 0xFA:
                _site, regs = invoke_regs(insn)
            else:
                regs = list(range(units[2], units[2] + a))
            return [f"invoke-custom callsite@{b}("
                    + ", ".join(reg(r) for r in regs) + ");"]
        if op == 0xFC:
            return [f"{reg(a)} = method-handle@{b};"]
        if op == 0xFD:
            proto = dex.protos[b] if b < len(dex.protos) else "?"
            return [f"{reg(a)} = method-type@{b} "
                    f"/* {_esc(proto)} */;"]
        if 0x7B <= op <= 0x8F:            # unop
            return [_UNOPS[op - 0x7B].format(dst=reg(lo),
                                             src=reg(hi)) + ";"]
        if 0x90 <= op <= 0xAF:            # binop
            symbol = _binop_symbol(op - 0x90)
            return [f"{reg(a)} = {reg(b & 0xFF)} {symbol} "
                    f"{reg(b >> 8)};"]
        if 0xB0 <= op <= 0xCF:            # binop/2addr
            symbol = _binop_symbol(op - 0xB0)
            return [f"{reg(lo)} {symbol}= {reg(hi)};"]
        if 0xD0 <= op <= 0xD7:            # binop/lit16
            lit = _s16(b)
            if op == 0xD1:                # rsub: literal minus reg
                return [f"{reg(lo)} = {lit} - {reg(hi)};"]
            symbol = ("+", "-", "*", "/", "%", "&", "|",
                      "^")[op - 0xD0]
            return [f"{reg(lo)} = {reg(hi)} {symbol} {lit};"]
        if 0xD8 <= op <= 0xE2:            # binop/lit8
            lit = _s8(b >> 8)
            if op == 0xD9:
                return [f"{reg(a)} = {lit} - {reg(b & 0xFF)};"]
            symbol = ("+", "-", "*", "/", "%", "&", "|", "^",
                      "<<", ">>", ">>>")[op - 0xD8]
            return [f"{reg(a)} = {reg(b & 0xFF)} {symbol} {lit};"]
        # unused/reserved opcode, or something newer than us.
        # raw units, no crash, reader can look it up.
        raw = " ".join(f"{u:04x}" for u in units)
        return [f"op_{op:02x} {raw};"]


_UNOPS = [
    "{dst} = -{src}", "{dst} = ~{src}",          # neg/not int
    "{dst} = -{src}", "{dst} = ~{src}",          # neg/not long
    "{dst} = -{src}", "{dst} = -{src}",          # neg float/double
    "{dst} = (long) {src}", "{dst} = (float) {src}",
    "{dst} = (double) {src}",                     # int-to-*
    "{dst} = (int) {src}", "{dst} = (float) {src}",
    "{dst} = (double) {src}",                     # long-to-*
    "{dst} = (int) {src}", "{dst} = (long) {src}",
    "{dst} = (double) {src}",                     # float-to-*
    "{dst} = (int) {src}", "{dst} = (long) {src}",
    "{dst} = (float) {src}",                      # double-to-*
    "{dst} = (byte) {src}", "{dst} = (char) {src}",
    "{dst} = (short) {src}",
]


def _binop_symbol(offset):
    # int block 11 ops, long block 11, float 5, double 5,
    # same order each time: add sub mul div rem [and or xor
    # shl shr ushr]
    symbols = ("+", "-", "*", "/", "%", "&", "|", "^",
               "<<", ">>", ">>>")
    if offset < 22:
        return symbols[offset % 11]
    return symbols[(offset - 22) % 5]


def _s4(value):
    return value - 16 if value >= 8 else value


def _s8(value):
    return value - 256 if value >= 128 else value


def _s16(value):
    return value - 65536 if value >= 32768 else value


def _s32(lo, hi):
    value = lo | hi << 16
    return value - (1 << 32) if value >= 1 << 31 else value


def _label(pc):
    return f"L_{pc:04x}" if pc is not None and pc >= 0 else f"L_{pc}"


def _branch_target(insn):
    if len(insn.units) < 2 and insn.op != 0x28:
        return None                       # truncated, don't crash
    if insn.op == 0x28:                   # goto, s8 in high byte
        return insn.pc + _s8(insn.a)
    if insn.op in (0x29,) or 0x32 <= insn.op <= 0x3D:
        return insn.pc + _s16(insn.units[1])
    if insn.op == 0x2A:                   # goto/32
        return insn.pc + _s32(insn.units[1], insn.units[2])
    return None


def _switch_cases(m, insn):
    """[(key, target_pc)] from the payload, or ([], why_not).
    payload offsets are relative to the switch instruction,
    keys/targets are s32s hiding in u16 pairs."""
    insns = m.insns
    payload = insn.pc + _s32(insn.units[1], insn.units[2])
    if not 0 <= payload < len(insns):
        return [], "payload out of bounds"
    ident = insns[payload]
    if payload + 1 >= len(insns):
        return [], "payload truncated"
    size = insns[payload + 1]
    if size > 100_000:
        return [], f"payload claims {size} cases, not trusting it"
    def s32_at(pos):
        return _s32(insns[pos], insns[pos + 1])
    cases = []
    if insn.op == 0x2B:                   # packed: first_key, then
        if ident != 0x0100 or payload + 4 + 2 * size > len(insns):
            return [], "payload unreadable"
        first_key = s32_at(payload + 2)
        for i in range(size):
            cases.append((first_key + i,
                          insn.pc + s32_at(payload + 4 + 2 * i)))
    else:                                 # sparse: keys, then targets
        if ident != 0x0200 or payload + 2 + 4 * size > len(insns):
            return [], "payload unreadable"
        for i in range(size):
            cases.append((s32_at(payload + 2 + 2 * i),
                          insn.pc + s32_at(payload + 2 + 2 * size
                                           + 2 * i)))
    return cases, None


def _fill_array(m, insn, reg):
    insns = m.insns
    payload = insn.pc + _s32(insn.units[1], insn.units[2])
    head = f"fill-array-data {reg(insn.a)}"
    if not 0 <= payload + 3 < len(insns) \
            or insns[payload] != 0x0300:
        return head + " /* payload unreadable */;"
    width = insns[payload + 1]
    count = insns[payload + 2] | insns[payload + 3] << 16
    if width not in (1, 2, 4, 8) or count > 16:
        return f"{head} /* {count} elements, {width} bytes each */;"
    data = b"".join(u.to_bytes(2, "little")
                    for u in insns[payload + 4:
                                   payload + 4 + (width * count + 1) // 2])
    values = [int.from_bytes(data[i * width:(i + 1) * width],
                             "little", signed=True)
              for i in range(count) if (i + 1) * width <= len(data)]
    return f"{reg(insn.a)} = {{{', '.join(map(str, values))}}};" \
        " /* fill-array-data */"
