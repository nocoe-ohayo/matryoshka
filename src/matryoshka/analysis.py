"""entry -> ... -> dangerous api, with the data actually followed.

two passes that feed each other:
  call graph   who can reach whom, entries are lifecycle methods
               (exported components first if the manifest says so)
  taint        registers, roughly. sources are intent/bundle/prefs
               reads, sinks are exec/loadUrl/startActivity and
               friends. method summaries say "param 1 comes back
               out" or "param 0 lands in exec", iterated to a
               fixpoint so helper methods don't hide the flow.

it's an over-approximation on purpose. a path here means "go read
these methods in this order", not "proven exploitable". reflection
and native code are counted and reported as blind spots instead of
pretending they don't exist.
"""

from __future__ import annotations

import lzma
import re
import struct
import zipfile
import zlib
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path

from .dex import (INVOKE_OPS, INVOKE_STATIC, NO_INDEX, DexError, MethodRef,
                  decode, invoke_regs, parse_dexes, parse_proto,
                  scan_invokes)

# ---- sources: where attacker-ish data enters ------------------------------
# (owner, name) exact, plus name-only patterns for getters on
# intent/bundle shaped things. owner check matters: getString on
# SharedPreferences is a source, getString on a StringBuilder isn't
# a thing, but getText on anything is user input.
_SOURCE_EXACT = {
    ("Landroid/content/Intent;", "getStringExtra"),
    ("Landroid/content/Intent;", "getCharSequenceExtra"),
    ("Landroid/content/Intent;", "getParcelableExtra"),
    ("Landroid/content/Intent;", "getSerializableExtra"),
    ("Landroid/content/Intent;", "getBundleExtra"),
    ("Landroid/content/Intent;", "getData"),
    ("Landroid/content/Intent;", "getDataString"),
    ("Landroid/content/Intent;", "getAction"),
    ("Landroid/os/Bundle;", "getString"),
    ("Landroid/os/Bundle;", "getCharSequence"),
    ("Landroid/os/Bundle;", "getParcelable"),
    ("Landroid/os/Bundle;", "getSerializable"),
    ("Landroid/os/Bundle;", "getBundle"),
    ("Landroid/net/Uri;", "getQueryParameter"),
    ("Landroid/net/Uri;", "getLastPathSegment"),
    ("Landroid/net/Uri;", "getPathSegments"),
    ("Landroid/net/Uri;", "getFragment"),
    ("Landroid/content/SharedPreferences;", "getString"),
    ("Landroid/content/SharedPreferences;", "getStringSet"),
    ("Landroid/widget/EditText;", "getText"),
    ("Landroid/widget/TextView;", "getText"),
    ("Landroid/content/ClipData$Item;", "getText"),
    ("Landroid/webkit/WebView;", "getUrl"),
    ("Landroid/content/Intent;", "getExtras"),
    ("Landroid/content/Intent;", "getStringArrayExtra"),
    ("Landroid/content/Intent;", "getStringArrayListExtra"),
    ("Landroid/app/Activity;", "getIntent"),
    ("Landroid/content/Context;", "getSharedPreferences"),
    ("Landroid/net/Uri;", "getQueryParameters"),
    ("Landroid/net/Uri;", "getPath"),
    ("Landroid/net/Uri;", "toString"),
    ("Landroid/content/ClipboardManager;", "getPrimaryClip"),
    ("Landroid/database/Cursor;", "getString"),
    ("Landroid/os/Bundle;", "getStringArrayList"),
    ("Landroidx/fragment/app/Fragment;", "getArguments"),
    ("Landroid/app/Fragment;", "getArguments"),
    ("Ljava/io/BufferedReader;", "readLine"),
    ("Ljava/util/Scanner;", "nextLine"),
    ("Ljava/lang/System;", "getenv"),
    ("Landroid/content/ContentResolver;", "query"),
}
_SOURCE_NAME_RE = re.compile(
    r"^get(String|CharSequence|Parcelable|Serializable|Bundle)?Extra$")

# ---- sinks: (owner, name) -> (category, severity) --------------------------
_SINKS = {
    ("Ljava/lang/Runtime;", "exec"): ("command exec", "critical"),
    ("Ljava/lang/ProcessBuilder;", "start"): ("command exec", "critical"),
    ("Landroid/webkit/WebView;", "loadUrl"): ("webview load", "high"),
    ("Landroid/webkit/WebView;", "loadData"): ("webview load", "high"),
    ("Landroid/webkit/WebView;", "loadDataWithBaseURL"): ("webview load", "high"),
    ("Landroid/webkit/WebView;", "evaluateJavascript"): ("webview js", "high"),
    ("Landroid/webkit/WebView;", "addJavascriptInterface"): ("webview bridge", "medium"),
    ("Ldalvik/system/DexClassLoader;", "<init>"): ("dynamic code", "high"),
    ("Ldalvik/system/InMemoryDexClassLoader;", "<init>"): ("dynamic code", "high"),
    ("Ldalvik/system/PathClassLoader;", "<init>"): ("dynamic code", "medium"),
    ("Ljava/lang/System;", "load"): ("dynamic code", "medium"),
    ("Ljava/lang/Runtime;", "load"): ("dynamic code", "medium"),
    ("Ljava/io/ObjectInputStream;", "readObject"): ("deserialization", "high"),
    ("Landroid/content/Context;", "startActivity"): ("component launch", "medium"),
    ("Landroid/content/Context;", "startService"): ("component launch", "medium"),
    ("Landroid/content/Context;", "sendBroadcast"): ("component launch", "medium"),
    ("Landroid/app/Activity;", "startActivity"): ("component launch", "medium"),
    ("Landroid/app/Activity;", "startActivityForResult"): ("component launch", "medium"),
    ("Landroid/telephony/SmsManager;", "sendTextMessage"): ("sms", "high"),
    ("Landroid/telephony/SmsManager;", "sendMultipartTextMessage"): ("sms", "high"),
    ("Ljava/net/Socket;", "<init>"): ("network", "medium"),
    ("Ljava/net/URL;", "openConnection"): ("network", "medium"),
    ("Ljava/net/URL;", "openStream"): ("network", "medium"),
    ("Landroid/util/Log;", "d"): ("log leak", "low"),
    ("Landroid/util/Log;", "e"): ("log leak", "low"),
    ("Landroid/util/Log;", "i"): ("log leak", "low"),
    ("Landroid/util/Log;", "v"): ("log leak", "low"),
    ("Landroid/util/Log;", "w"): ("log leak", "low"),
    ("Ljava/io/FileOutputStream;", "<init>"): ("file write", "medium"),
    ("Ljava/io/FileWriter;", "<init>"): ("file write", "medium"),
    ("Landroid/content/ContentResolver;", "delete"): ("provider write", "medium"),
    ("Landroid/content/ContentResolver;", "update"): ("provider write", "medium"),
    ("Landroid/content/ContentResolver;", "insert"): ("provider write", "medium"),
    ("Landroid/app/Activity;", "setResult"): ("result leak", "medium"),
    ("Ljavax/crypto/Cipher;", "doFinal"): ("crypto", "low"),
    ("Landroid/database/sqlite/SQLiteDatabase;", "execSQL"): ("sql", "high"),
    ("Landroid/database/sqlite/SQLiteDatabase;", "rawQuery"): ("sql", "high"),
    ("Ljava/lang/ProcessBuilder;", "<init>"): ("command exec", "critical"),
    ("Landroid/content/Context;", "startActivities"): ("component launch", "medium"),
    ("Landroid/app/PendingIntent;", "send"): ("component launch", "medium"),
    ("Landroid/webkit/WebView;", "loadDataWithBaseURL"): ("webview load", "high"),
    ("Ljava/lang/reflect/Method;", "invoke"): ("reflection invoke", "medium"),
    ("Ldalvik/system/DexClassLoader;", "loadClass"): ("dynamic code", "high"),
    ("Ljava/io/File;", "delete"): ("file delete", "low"),
    ("Landroid/content/Context;", "sendOrderedBroadcast"): ("component launch", "medium"),
    ("Landroid/telephony/SmsManager;", "sendDataMessage"): ("sms", "high"),
    ("Ljava/net/HttpURLConnection;", "connect"): ("network", "low"),
    ("Landroid/app/NotificationManager;", "notify"): ("notification", "low"),
}
# name-only sinks where the owner is usually a subclass
_SINK_NAMES = {
    "loadUrl": ("webview load", "high"),
    "evaluateJavascript": ("webview js", "high"),
    "execSQL": ("sql", "high"),
    "rawQuery": ("sql", "high"),
}

_REFLECTION = {
    ("Ljava/lang/Class;", "forName"),
    ("Ljava/lang/reflect/Method;", "invoke"),
    ("Ljava/lang/ClassLoader;", "loadClass"),
    ("Ljava/lang/Class;", "getMethod"),
    ("Ljava/lang/Class;", "getDeclaredMethod"),
    ("Ljava/lang/Class;", "getField"),
    ("Ljava/lang/Class;", "getDeclaredField"),
    ("Ljava/lang/Class;", "newInstance"),
    ("Ljava/lang/reflect/Constructor;", "newInstance"),
    ("Ljava/lang/reflect/Field;", "get"),
    ("Ljava/lang/reflect/Field;", "set"),
}

_LIFECYCLE = {
    "onCreate", "onStart", "onResume", "onPause", "onStop",
    "onDestroy", "onReceive", "onHandleIntent", "onStartCommand",
    "onBind", "onNewIntent", "onActivityResult", "onCreateView",
    "onViewCreated", "onAttach", "query", "insert", "update",
    "delete", "getType", "call", "onMessageReceived",
    "doWork", "onHandleWork", "onClick", "onReceive",
    "onMessageReceived", "onNotificationPosted",
}
_COMPONENT_SUPERS = (
    "Landroid/app/Activity;", "Landroidx/appcompat/app/AppCompatActivity;",
    "Landroid/app/Service;", "Landroid/content/BroadcastReceiver;",
    "Landroid/content/ContentProvider;", "Landroid/app/Application;",
    "Landroidx/fragment/app/Fragment;", "Landroid/app/Fragment;",
    "Lcom/google/firebase/messaging/FirebaseMessagingService;",
    "Landroidx/activity/ComponentActivity;",
    "Landroidx/lifecycle/LifecycleService;",
    "Landroidx/work/ListenableWorker;",
    "Landroidx/work/Worker;",
    "Landroid/service/notification/NotificationListenerService;",
    "Landroid/accessibilityservice/AccessibilityService;",
    "Landroid/inputmethodservice/InputMethodService;",
    "Landroid/service/wallpaper/WallpaperService;",
    "Landroid/app/job/JobService;",
    "Landroidx/appcompat/app/AppCompatDialogFragment;",
)

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_COMPONENT_SET = frozenset(_COMPONENT_SUPERS)
# invoke-virtual / invoke-interface (+range forms): the runtime
# class picks the override, not the class named in the ref
_DISPATCH_OPS = {0x6E, 0x72, 0x74, 0x78, 0xFE, 0xFF}


def _is_source(ref: MethodRef) -> bool:
    if (ref.owner, ref.name) in _SOURCE_EXACT:
        return True
    return ref.owner == "Landroid/content/Intent;" and \
        bool(_SOURCE_NAME_RE.match(ref.name))


def _sink_of(ref: MethodRef):
    hit = _SINKS.get((ref.owner, ref.name))
    if hit:
        return hit
    # subclass receivers: MyWebView.loadUrl still counts, but only
    # for names that basically only exist on the dangerous class
    return _SINK_NAMES.get(ref.name)


@dataclass
class SinkHit:
    method: MethodRef          # defined method containing the call
    sink: MethodRef            # the dangerous api
    category: str
    severity: str
    origins: frozenset = frozenset()   # resolved source labels
    pc: int = 0
    param_origins: frozenset = frozenset()  # ("param", i) pre-resolve

    @property
    def tainted(self):
        return bool(self.origins)


@dataclass
class VulnPath:
    entry: MethodRef
    entry_kind: str
    steps: list                # [MethodRef, ...] entry..holder
    hit: SinkHit

    @property
    def tainted(self):
        return self.hit.tainted


@dataclass
class Report:
    target: str
    dex_files: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    classes: int = 0
    methods: int = 0
    entries: list = field(default_factory=list)
    paths: list = field(default_factory=list)
    unreachable_sinks: list = field(default_factory=list)
    reflection_calls: int = 0
    capped_dispatch: int = 0
    exported: list = field(default_factory=list)
    deep_hits: int = 0

    def to_dict(self):
        def hit_dict(h):
            return {
                "in": h.method.pretty(),
                "sink": h.sink.pretty(),
                "category": h.category,
                "severity": h.severity,
                "tainted": h.tainted,
                "pc": h.pc,
                "sources": sorted(str(o) for o in h.origins),
            }
        return {
            "target": self.target,
            "dex_files": self.dex_files,
            "classes": self.classes,
            "methods": self.methods,
            "exported_components": self.exported,
            "entries": [e.pretty() for e in self.entries],
            "reflection_calls": self.reflection_calls,
            "deep_hits_beyond_max_depth": self.deep_hits,
            "capped_dispatch": self.capped_dispatch,
            "warnings": self.warnings,
            "paths": [{
                "entry": p.entry.pretty(),
                "entry_kind": p.entry_kind,
                "steps": [s.pretty() for s in p.steps],
                "hit": hit_dict(p.hit),
            } for p in self.paths],
            "unreachable_sinks": [hit_dict(h)
                                  for h in self.unreachable_sinks],
        }


class Analyzer:
    def __init__(self, dexes, exported=()):
        self.dexes = dexes
        self.exported = set(exported)      # class descriptors
        self.defined = {}                  # key -> DefinedMethod
        self.supers = {}
        self.interfaces = defaultdict(set)
        for dex in dexes:
            for cls, sup in dex.supers.items():
                self.supers.setdefault(cls, sup)
            for cls, ifaces in dex.interfaces.items():
                self.interfaces[cls].update(ifaces)
            for m in dex.defined:
                # multi-dex shadowing: first dex wins, like ART
                self.defined.setdefault(m.ref.key(), m)
        self._by_name_proto = defaultdict(list)
        for m in self.defined.values():
            self._by_name_proto[(m.ref.name, m.ref.proto)].append(m)
        # owner -> every defined class under it. resolve() used to
        # ask ancestors() per candidate, millions of times.
        self._anc_cache = {}
        self._descendants = defaultdict(set)
        for cls in {m.ref.owner for m in self.defined.values()}:
            for anc in self.ancestors(cls):
                self._descendants[anc].add(cls)
        self.edges = defaultdict(set)      # key -> {key}
        self.hits = defaultdict(list)      # key -> [SinkHit]
        self.summaries = {}                # key -> frozenset origins
        self.field_taint = {}
        self.reflection_calls = 0
        self.capped_dispatch = 0
        self._source_bits = {}
        self._bit_labels = {}
        self._reachable_cache = None
        self._entries_cache = None
        self._resolve_cache = {}
        self._capped_refs = set()
        # sink/source answers per method ref. without these,
        # every invoke in every taint round walked the ancestor
        # set and built throwaway MethodRefs to ask the same
        # question millions of times. that was the profile.
        self._sink_cache = {}
        self._source_cache = {}
        self._component_cache = {}
        self._programs = {}    # key -> compiled taint program
        # decoded Insns are lazy now (browse show/xrefs ask for
        # one method at a time). decoding all 3.8M instructions
        # up front just to find the invokes was pure waste;
        # scan_invokes walks the units without objects.
        self._decoded = {}
        self._dex_of = {}
        self._invokes = {}   # key -> [(pc, op, method_idx, regs)]
        for dex in dexes:
            for m in dex.defined:
                if self.defined.get(m.ref.key()) is m:
                    invokes, custom = scan_invokes(m.insns)
                    self._invokes[m.ref.key()] = invokes
                    self._dex_of[m.ref.key()] = dex
                    # invoke-custom (lambdas) hides its target in
                    # a call-site, count it as a blind spot
                    self.reflection_calls += custom
        self._build_edges()

    def decoded(self, key):
        """[Insn] for one defined method, decoded on demand"""
        got = self._decoded.get(key)
        if got is None:
            got = list(decode(self.defined[key].insns))
            self._decoded[key] = got
        return got

    # -- hierarchy ------------------------------------------------------
    def ancestors(self, cls):
        if cls in self._anc_cache:
            return self._anc_cache[cls]
        seen, stack = set(), [cls]
        while stack:
            cur = stack.pop()
            if cur in seen or len(seen) > 256:
                continue
            seen.add(cur)
            if cur in self.supers:
                stack.append(self.supers[cur])
            stack.extend(self.interfaces.get(cur, ()))
        self._anc_cache[cls] = seen
        return seen

    def resolve(self, ref: MethodRef, dispatch=False):
        """defined methods this invoke can land on"""
        cache_key = (ref.key(), dispatch)
        if cache_key in self._resolve_cache:
            return self._resolve_cache[cache_key]
        exact = self.defined.get(ref.key())
        if exact is None:
            # ref names the receiver class, impl may live in a
            # superclass (MyActivity.startActivity and friends)
            for anc in self.ancestors(ref.owner):
                cand = self.defined.get((anc, ref.name, ref.proto))
                if cand is not None:
                    exact = cand
                    break
        if ref.owner == "Ljava/lang/Object;" and ref.name in (
                "toString", "hashCode", "equals", "clone",
                "wait", "notify", "notifyAll", "getClass"):
            out = []   # every class has these, edges to all of
                       # them is 11M edges of pure noise
        elif exact and not dispatch:
            out = [exact]
        else:
            # virtual/interface: exact impl plus every override in
            # a subclass. no exact (abstract/interface ref) is the
            # same search without the head start.
            under = self._descendants.get(ref.owner, ())
            out = [cand for cand in
                   self._by_name_proto.get((ref.name, ref.proto), ())
                   if cand.ref.owner in under]
            # identity, not `exact not in out`: DefinedMethod
            # __eq__ compares the whole insns tuple
            if exact is not None and \
                    all(cand is not exact for cand in out):
                out.append(exact)
            if len(out) > 24:
                # iterator/click-listener style dispatch. picking
                # 24 of 1986 would be lying, treat as unknown and
                # say so in the report instead.
                self._capped_refs.add(ref.key())
                out = []
        self._resolve_cache[cache_key] = out
        return out

    def sink_of(self, ref):
        key = ref.key()
        if key in self._sink_cache:
            return self._sink_cache[key]
        hit = _sink_of(ref)
        if not hit:
            for anc in self.ancestors(ref.owner):
                hit = _SINKS.get((anc, ref.name))
                if hit:
                    break
        self._sink_cache[key] = hit
        return hit

    def is_source(self, ref):
        key = ref.key()
        if key in self._source_cache:
            return self._source_cache[key]
        hit = _is_source(ref)
        if not hit:
            # same check _is_source does, without building a
            # MethodRef per ancestor to ask it
            name = ref.name
            for anc in self.ancestors(ref.owner):
                if (anc, name) in _SOURCE_EXACT or (
                        anc == "Landroid/content/Intent;"
                        and _SOURCE_NAME_RE.match(name)):
                    hit = True
                    break
        self._source_cache[key] = hit
        return hit

    def _build_edges(self):
        resolve, edges = self.resolve, self.edges
        capped_refs = self._capped_refs
        for key, dex in self._dex_of.items():
            methods = dex.methods
            out = None
            for _pc, op, idx, _regs in self._invokes.get(key, ()):
                if idx >= len(methods):
                    continue
                ref = methods[idx]
                if (ref.owner, ref.name) in _REFLECTION:
                    self.reflection_calls += 1
                targets = resolve(ref, op in _DISPATCH_OPS)
                if ref.key() in capped_refs:
                    self.capped_dispatch += 1
                if targets:
                    if out is None:
                        out = edges[key]
                    for target in targets:
                        out.add(target.ref.key())

    # -- taint ------------------------------------------------------------
    def _param_regs(self, m):
        """[(register, param_index, type)] receiver is param -1... no,
        receiver counts as arg0 for summary mapping, so index it 0
        and shift real params by one for non-static. summaries speak
        in invoke-arg positions, that's the deal."""
        params, _ret = parse_proto(m.ref.proto)
        types = ([] if m.is_static else [m.ref.owner]) + params
        start = m.registers - m.ins
        out, reg = [], start
        for i, t in enumerate(types):
            out.append((reg, i, t))
            reg += 2 if t in ("J", "D") else 1
        return out

    # origins as bitmask: bits 0-15 = param index, 16+ = interned
    # source labels. sets of tuples were the whole slowdown.
    def _source_bit(self, label):
        if label not in self._source_bits:
            self._source_bits[label] = 1 << (16 + len(self._source_bits))
            self._bit_labels[self._source_bits[label]] = label
        return self._source_bits[label]

    # taint programs: a method gets compiled once into a tuple
    # of small ops with everything that doesn't change between
    # rounds already resolved (invoke targets, sink/source,
    # field keys, wide-arg grouping). rounds then just push
    # bitmasks around. before this, every round re-decoded,
    # re-resolved and re-asked sink_of/is_source per invoke,
    # 12 rounds deep on a real apk.
    # op codes: 0 move, 1 move-result, 2 zero, 3 return,
    # 4 pending=0, 5 aput, 6 iget, 7 iput, 8 sget, 9 sput,
    # 10 binop, 11 binop/2addr, 12 invoke
    def _compile(self, m, dex):
        key = m.ref.key()
        got = self._programs.get(key)
        if got is not None:
            return got
        prog = []
        append = prog.append
        field_reads = set()
        fields, methods = dex.fields, dex.methods
        for insn in decode(m.insns):
            op, a = insn.op, insn.a
            if op in (0x01, 0x04, 0x07) or 0x7B <= op <= 0x8F \
                    or 0xD0 <= op <= 0xE2:
                append((0, a & 0xF, a >> 4))
            elif op in (0x02, 0x05, 0x08):
                append((0, a, insn.b))
            elif op in (0x03, 0x06, 0x09):
                append((0, insn.units[1], insn.units[2]))
            elif op in (0x0A, 0x0B, 0x0C):
                append((1, a))
            elif op == 0x0D or op in (
                    0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
                    0x19, 0x1A, 0x1B, 0x1C, 0x22) \
                    or op in (0x20, 0x21, 0x23):
                append((2, a))
            elif op in (0x0F, 0x10, 0x11):
                append((3, a))
            elif op in (0x24, 0x25):
                append((4,))    # filled-new-array, consts only-ish
            elif 0x44 <= op <= 0x4A:
                append((0, a, insn.b & 0xFF))
            elif 0x4B <= op <= 0x51:
                append((5, insn.b & 0xFF, a))
            elif 0x52 <= op <= 0x58:
                fk = fields[insn.b].key() \
                    if insn.b < len(fields) else None
                if fk is not None:
                    field_reads.add(fk)
                append((6, a & 0xF, a >> 4, fk))
            elif 0x59 <= op <= 0x5F:
                if insn.b < len(fields):
                    append((7, a & 0xF, fields[insn.b].key()))
            elif 0x60 <= op <= 0x66:
                if insn.b < len(fields):
                    fk = fields[insn.b].key()
                    field_reads.add(fk)
                    append((8, a, fk))
                else:
                    append((2, a))
            elif 0x67 <= op <= 0x6D:
                if insn.b < len(fields):
                    append((9, a, fields[insn.b].key()))
            elif 0x90 <= op <= 0xAF:
                append((10, a, insn.b & 0xFF, insn.b >> 8))
            elif 0xB0 <= op <= 0xCF:
                append((11, a & 0xF, a >> 4))
            elif op in INVOKE_OPS:
                append((12, self._invoke_info(insn, dex, methods)))
            # everything else (branches, cmp, monitor, throw,
            # check-cast, invoke-custom, const-method-handle,
            # unused) moves no taint we track. same as before.
        params = tuple((reg, 1 << idx)
                       for reg, idx, _t in self._param_regs(m)
                       if idx < 16)
        got = (tuple(prog), frozenset(field_reads), params)
        self._programs[key] = got
        return got

    def _invoke_info(self, insn, dex, methods):
        op = insn.op
        idx, arg_regs = invoke_regs(insn)
        if idx >= len(methods):
            return None     # pending = 0, nothing else happens
        ref = methods[idx]
        # wide args eat two registers, summaries speak logical
        # arg index. group the physical regs per logical arg.
        param_types, ret = parse_proto(ref.proto)
        types = ([] if op in INVOKE_STATIC else [ref.owner]) \
            + param_types
        groups, pi = [], 0
        for t in types:
            if t in ("J", "D"):
                groups.append(tuple(
                    r for r in arg_regs[pi:pi + 2]))
                pi += 2
            else:
                groups.append(tuple(arg_regs[pi:pi + 1]))
                pi += 1
        if not groups:
            groups = [(r,) for r in arg_regs]
        sink = self.sink_of(ref)
        if ret == "V":
            # mutating call: intent.setData(tainted), new
            # ProcessBuilder(tainted), list.add(x). the object
            # itself is tainted now, so a later
            # startActivity(intent)/pb.start() sees it. callsites
            # still recorded, sink-in-callee needs them.
            targets = tuple(t.ref.key() for t in
                            self.resolve(ref, op in _DISPATCH_OPS))
            mutate = op not in INVOKE_STATIC and bool(arg_regs)
            return (ref, insn.pc, sink, tuple(groups),
                    arg_regs[0] if mutate else -1, 0, targets)
        if self.is_source(ref):
            return (ref, insn.pc, sink, tuple(groups), -1, 1,
                    self._source_bit(ref.pretty()))
        targets = tuple(t.ref.key() for t in
                         self.resolve(ref, op in _DISPATCH_OPS))
        return (ref, insn.pc, sink, tuple(groups), -1, 2, targets)

    def _taint_method(self, m, dex):
        prog, _reads, params = self._compile(m, dex)
        regs = dict(params)
        get = regs.get
        hits = []          # (sink_ref, category, severity, mask, pc)
        callsites = []
        field_changed = set()
        field_taint = self.field_taint
        summaries = self.summaries
        pending = 0
        returns = 0
        for ins in prog:
            code = ins[0]
            if code == 12:
                info = ins[1]
                if info is None:
                    pending = 0
                    continue
                ref, pc, sink, groups, first, kind, payload = info
                arg_masks = []
                flat = 0
                for group in groups:
                    mask = 0
                    for r in group:
                        mask |= get(r, 0)
                    arg_masks.append(mask)
                    flat |= mask
                if sink:
                    hits.append((ref, sink[0], sink[1], flat, pc))
                if kind == 0:               # void
                    pending = 0
                    if first >= 0:
                        regs[first] = get(first, 0) | flat
                    if payload:
                        arg_tuple = tuple(arg_masks)
                        for tgt in payload:
                            callsites.append((tgt, arg_tuple))
                elif kind == 1:             # source
                    pending = payload
                elif payload:               # defined callee(s)
                    arg_tuple = tuple(arg_masks)
                    out = 0
                    for tgt in payload:
                        callsites.append((tgt, arg_tuple))
                        summary = summaries.get(tgt, 0)
                        out |= summary & ~0xFFFF
                        bits, i = summary & 0xFFFF, 0
                        while bits:
                            if bits & 1 and i < len(arg_masks):
                                out |= arg_masks[i]
                            bits >>= 1
                            i += 1
                    pending = out
                else:                       # external, pass through
                    pending = flat
            elif code == 0:
                regs[ins[1]] = get(ins[2], 0)
            elif code == 2:
                regs[ins[1]] = 0
            elif code == 1:
                regs[ins[1]] = pending
            elif code == 10:
                regs[ins[1]] = get(ins[2], 0) | get(ins[3], 0)
            elif code == 11:
                dst = ins[1]
                regs[dst] = get(dst, 0) | get(ins[2], 0)
            elif code == 6:
                mask = get(ins[2], 0)
                if ins[3] is not None:
                    mask |= field_taint.get(ins[3], 0)
                regs[ins[1]] = mask
            elif code == 8:
                regs[ins[1]] = field_taint.get(ins[2], 0)
            elif code == 7 or code == 9:
                # only resolved source bits stick to fields, a
                # param bit would be meaningless in another method
                fk = ins[2]
                new = field_taint.get(fk, 0) | \
                    (get(ins[1], 0) & ~0xFFFF)
                if new != field_taint.get(fk, 0):
                    field_taint[fk] = new
                    field_changed.add(fk)
            elif code == 3:
                returns |= get(ins[1], 0)
            elif code == 5:
                arr = ins[1]
                regs[arr] = get(arr, 0) | get(ins[2], 0)
            else:                           # code 4
                pending = 0
        return returns, hits, callsites, field_changed

    def _reachable(self):
        if self._reachable_cache is not None:
            return self._reachable_cache
        entries = self.entries()
        seen = {m.ref.key() for m, _k in entries}
        queue = deque(seen)
        while queue:
            key = queue.popleft()
            for nxt in self.edges.get(key, ()):
                if nxt not in seen:
                    seen.add(nxt)
                    queue.append(nxt)
        self._reachable_cache = seen
        return seen

    def run_taint(self, rounds=12):
        # only entry-reachable methods get the full treatment.
        # the rest just get scanned for sink names, that's the
        # unreachable list and nobody needs dataflow for dead code.
        reachable = self._reachable()
        self._calls_by_caller = {}
        raw_hits = {}
        # worklist instead of "rerun every reachable method 12
        # times". a method's output only depends on its callees'
        # summaries and the field taint it reads, so after the
        # first full round only callers of a changed summary /
        # readers of a changed field can produce anything new.
        # everything is monotonic (masks only grow), and the
        # round cap still applies, so the state after each round
        # is the same as the dumb version -- just with most of
        # the 700k method runs skipped. hits changing alone
        # schedules nothing: hits are output, nothing reads them.
        callers = defaultdict(set)
        for caller in reachable:
            for tgt in self.edges.get(caller, ()):
                if tgt in reachable:
                    callers[tgt].add(caller)
        field_readers = None    # built after round 1 compiles all
        ordered = sorted(reachable)
        dirty = set(reachable)
        self._taint_calls = 0
        for _round in range(rounds):
            if not dirty:
                break
            # one pass in the same sorted order the dumb version
            # used, skipping clean methods. a summary/field
            # change dirties its callers/readers: ones later in
            # the order still run this round (and see the change,
            # like they would have), ones already passed wait
            # for the next round. that ordering detail matters
            # because the round cap can cut propagation off --
            # delaying everything a full round lost real sources
            # on the coindesk apk.
            next_dirty = set()
            changed_fields = set()
            for key in ordered:
                if key not in dirty:
                    continue
                dirty.discard(key)
                m = self.defined[key]
                returns, hits, callsites, fc = self._taint_method(
                    m, self._dex_of[key])
                self._taint_calls += 1
                self._calls_by_caller[key] = callsites
                merged = returns | self.summaries.get(key, 0)
                summary_changed = merged != self.summaries.get(key, 0)
                if summary_changed:
                    self.summaries[key] = merged
                old = raw_hits.setdefault(key, {})
                for ref, cat, sev, mask, pc in hits:
                    k = (ref.key(), pc)
                    if k in old:
                        if mask & ~old[k][3]:
                            old[k] = (ref, cat, sev,
                                      old[k][3] | mask, pc)
                    else:
                        old[k] = (ref, cat, sev, mask, pc)
                changed_fields |= fc
                if not summary_changed and not fc:
                    continue
                affected = set()
                if summary_changed:
                    affected |= callers.get(key, set())
                if field_readers is not None:
                    for fk in fc:
                        affected |= field_readers.get(fk, set())
                # else: round 1, not everything is compiled yet
                # so field_readers can't be built honestly.
                # everyone is dirty this round anyway; readers
                # of fields changed here get seeded below.
                for other in affected:
                    if other > key:
                        dirty.add(other)
                    else:
                        next_dirty.add(other)
            if field_readers is None:
                field_readers = defaultdict(set)
                for k2 in reachable:
                    prog = self._programs.get(k2)
                    if prog:
                        for fk in prog[1]:
                            field_readers[fk].add(k2)
                for fk in changed_fields:
                    next_dirty |= field_readers.get(fk, set())
            dirty = next_dirty
        self.hits = {}
        for key, by_pc in raw_hits.items():
            m = self.defined[key]
            merged = {}
            for ref, cat, sev, mask, pc in by_pc.values():
                k = ref.key()
                if k in merged:
                    o = merged[k]
                    merged[k] = (ref, cat, sev, o[3] | mask,
                                 min(o[4], pc))
                else:
                    merged[k] = (ref, cat, sev, mask, pc)
            self.hits[key] = [
                SinkHit(m.ref, ref, cat, sev,
                        frozenset(self._bit_labels[b]
                                  for b in self._bits(mask & ~0xFFFF)),
                        pc,
                        frozenset(("param", i) for i in range(16)
                                  if mask >> i & 1))
                for ref, cat, sev, mask, pc in merged.values()]
        self._scan_unreachable(reachable)
        self._resolve_hit_origins()

    @staticmethod
    def _bits(mask):
        while mask:
            low = mask & -mask
            yield low
            mask ^= low

    def _scan_unreachable(self, reachable):
        for key, m in self.defined.items():
            if key in reachable:
                continue
            dex = self._dex_of[key]
            found = {}
            for pc, _op, idx, _regs in self._invokes.get(key, ()): 
                if idx < len(dex.methods):
                    ref = dex.methods[idx]
                    sink = self.sink_of(ref)
                    if sink:
                        found[ref.key()] = SinkHit(
                            m.ref, ref, sink[0], sink[1])
            if found:
                self.hits[key] = list(found.values())

    def _resolve_hit_origins(self):
        """param origins are not taint by themselves. walk callers
        until a real source (or an entry argument) shows up.

        this is a fixpoint over (method, arg index) nodes, not a
        recursive walk. recursion re-walks shared callers for every
        hit and a real multi-dex apk just never finishes."""
        by_target = defaultdict(list)
        for caller, calls in self._calls_by_caller.items():
            for target, arg_masks in calls:
                by_target[target].append((caller, arg_masks))
        entry_keys = {m.ref.key() for m, _k in self.entries()}
        # only nodes some hit actually asks about, plus everything
        # reachable backwards from them through caller arg masks
        wanted = {(key, o[1]) for key, hits in self.hits.items()
                  for h in hits for o in h.param_origins}
        labels = {node: set() for node in wanted}
        deps = defaultdict(set)      # node -> nodes it reads
        rdeps = defaultdict(set)     # node -> nodes reading it
        queue = deque(wanted)
        seen = set(wanted)
        while queue:
            key, idx = queue.popleft()
            m = self.defined.get(key)
            if m is not None and key in entry_keys:
                types = ([] if m.is_static else [m.ref.owner]) + \
                    m.param_types()
                if idx < len(types) and types[idx] in (
                        "Landroid/content/Intent;",
                        "Landroid/os/Bundle;",
                        "Landroid/net/Uri;"):
                    labels[(key, idx)].add(
                        "entry argument "
                        + types[idx][1:-1].replace("/", "."))
            for caller, arg_masks in by_target.get(key, ()):
                if idx >= len(arg_masks):
                    continue
                mask = arg_masks[idx]
                for bit in self._bits(mask & ~0xFFFF):
                    labels[(key, idx)].add(self._bit_labels[bit])
                bits = mask & 0xFFFF
                i = 0
                while bits:
                    if bits & 1:
                        node = (caller, i)
                        deps[(key, idx)].add(node)
                        rdeps[node].add((key, idx))
                        if node not in seen:
                            seen.add(node)
                            labels[node] = set()
                            queue.append(node)
                    bits >>= 1
                    i += 1
        # propagate until stable; label sets only grow
        queue = deque(n for n in seen if labels[n])
        in_q = set(queue)
        while queue:
            node = queue.popleft()
            in_q.discard(node)
            for reader in rdeps.get(node, ()):
                before = len(labels[reader])
                labels[reader] |= labels[node]
                if len(labels[reader]) != before and reader not in in_q:
                    queue.append(reader)
                    in_q.add(reader)
        for key, hits in self.hits.items():
            resolved = []
            for h in hits:
                sources = set(h.origins)
                for origin in h.param_origins:
                    sources |= labels.get((key, origin[1]), set())
                resolved.append(SinkHit(
                    h.method, h.sink, h.category, h.severity,
                    frozenset(sources), h.pc, h.param_origins))
            self.hits[key] = resolved

    # -- entries & paths ----------------------------------------------------
    def entries(self):
        if self._entries_cache is not None:
            return self._entries_cache
        out = []
        for m in self.defined.values():
            if m.ref.name not in _LIFECYCLE:
                continue
            exported = m.ref.owner in self.exported
            owner = m.ref.owner
            component = self._component_cache.get(owner)
            if component is None:
                component = bool(self.ancestors(owner) &
                                 _COMPONENT_SET)
                self._component_cache[owner] = component
            if exported:
                out.append((m, "exported"))
            elif component:
                out.append((m, "lifecycle"))
        if not out:
            # no manifest, no components: roots nobody calls
            called = set()
            for targets in self.edges.values():
                called |= targets
            for key, m in self.defined.items():
                if key not in called and m.insns:
                    out.append((m, "root"))
        out.sort(key=lambda e: (e[1] != "exported", e[0].ref.pretty()))
        self._entries_cache = out
        return out

    def paths(self, max_depth=12):
        entries = self.entries()
        # BFS from all entries at once, remember who got us here.
        # exported entries seeded first so they win ties.
        parent = {}
        kind = {}
        queue = deque()
        for m, k in entries:
            if m.ref.key() not in parent:
                parent[m.ref.key()] = None
                kind[m.ref.key()] = (m, k)
                queue.append((m.ref.key(), 0))
        depth = {key: 0 for key in parent}
        while queue:
            key, d = queue.popleft()
            if d >= max_depth:
                continue
            for nxt in sorted(self.edges.get(key, ()),
                              key=lambda k: self.defined[k].ref.pretty()):
                if nxt not in parent:
                    parent[nxt] = key
                    depth[nxt] = d + 1
                    queue.append((nxt, d + 1))
        # full reachability for honest unreachable labelling
        full = self._reachable()
        paths, unreachable = [], []
        self.deep_hits = 0
        steps_of = {}
        for key, hits in self.hits.items():
            for hit in hits:
                if key in full and key not in parent:
                    self.deep_hits += 1
                if key in parent:
                    steps = steps_of.get(key)
                    if steps is None:
                        steps = []
                        cur = key
                        while cur is not None:
                            steps.append(self.defined[cur].ref)
                            cur = parent[cur]
                        steps.reverse()
                        steps_of[key] = steps
                    # steps[0] is an entry by construction and
                    # kind[] remembers which flavour it was
                    entry_k = kind.get(steps[0].key(),
                                       (None, "root"))[1]
                    paths.append(VulnPath(steps[0], entry_k,
                                          list(steps), hit))
                else:
                    unreachable.append(hit)
        paths.sort(key=lambda p: (
            not p.tainted,
            -SEVERITY_RANK[p.hit.severity],
            len(p.steps), p.hit.sink.pretty(),
            p.entry.pretty(), p.hit.method.pretty(), p.hit.pc))
        unreachable.sort(key=lambda h: -SEVERITY_RANK[h.severity])
        return entries, paths, unreachable


def load_target(path):
    """apk / dex / directory of dex -> (dexes, exported, warnings)"""
    p = Path(path)
    warnings = []
    dexes = []
    exported = []
    if p.is_dir():
        files = sorted(p.glob("classes*.dex"),
                       key=lambda f: (len(f.name), f.name)) \
            or sorted(p.glob("*.dex"))
        for f in files:
            try:
                if f.stat().st_size > 256 * 1024 * 1024:
                    warnings.append(f"{f.name}: too big, skipped")
                    continue
                dexes.extend(parse_dexes(f.read_bytes(), f.name))
            except (DexError, OSError) as e:
                warnings.append(f"{f.name}: {e}")
        return dexes, exported, warnings
    data = p.read_bytes()
    if data[:4] in (b"dex\n", b"cdex"):
        if len(data) > 256 * 1024 * 1024:
            raise DexError("dex too big")
        return parse_dexes(data, p.name), exported, warnings
    try:
        zf = zipfile.ZipFile(p)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, EOFError,
            RuntimeError, NotImplementedError, OSError):
        raise DexError("not an apk, dex, or directory of dex")
    with zf:
        names = zf.namelist()
        seen = set()
        dupes = sorted({n for n in names
                        if n in seen or seen.add(n)})
        for n in dupes:
            if n.endswith(".dex") or n == "AndroidManifest.xml":
                warnings.append(f"duplicate zip entry {n}, "
                                "only one copy read")
        # apk root, or aab base/dex/ + feature modules */dex/
        dex_names = sorted(
            {n for n in names
             if re.fullmatch(r"(?:[^/]+/dex/)?classes\d*\.dex", n)},
            key=lambda n: (0 if "/" not in n else 1, len(n), n))
        nested = [n for n in names if n.endswith(".dex")
                  and n not in dex_names]
        if nested:
            warnings.append(
                f"{len(nested)} dex not at apk root / aab dex dir "
                f"({nested[0]}...), not analyzed, "
                "packed/dynamic code hides there")
        if not dex_names:
            dex_names = sorted(set(nested))
        total = 0
        for n in dex_names:
            info = zf.getinfo(n)
            total += info.file_size
            if info.file_size > 256 * 1024 * 1024 or \
                    total > 1024 * 1024 * 1024:
                warnings.append(f"{n}: too big, skipped")
                continue
            try:
                dexes.extend(parse_dexes(zf.read(n), n))
            # zlib/lzma 不在 zipfile 的异常里, deflate 数据烂了
            # 以前直接 traceback 出去 (mutation fuzz 抓的)
            except (DexError, zipfile.BadZipFile, RuntimeError,
                    NotImplementedError, EOFError, zlib.error,
                    lzma.LZMAError) as e:
                warnings.append(f"{n}: {e}")
        if "AndroidManifest.xml" in names:
            try:
                if zf.getinfo("AndroidManifest.xml").file_size \
                        > 16 * 1024 * 1024:
                    warnings.append("manifest: too big, skipped")
                else:
                    exported = parse_manifest_exported(
                        zf.read("AndroidManifest.xml"))
            except Exception as e:  # manifest is a bonus, not fatal
                warnings.append(f"manifest: {e}")
    return dexes, exported, warnings


def analyze(path, max_depth=12) -> Report:
    dexes, exported, warnings = load_target(path)
    if not dexes:
        why = "; ".join(warnings)
        raise DexError("no readable dex in there"
                       + (f" ({why})" if why else ""))
    an = Analyzer(dexes, exported)
    an.run_taint()
    entries, paths, unreachable = an.paths(max_depth=max_depth)
    report = Report(target=str(path))
    report.dex_files = [d.name for d in dexes]
    report.warnings = warnings
    report.classes = len({m.ref.owner for m in an.defined.values()})
    report.methods = len(an.defined)
    report.entries = [m.ref for m, _k in entries]
    report.paths = paths
    report.unreachable_sinks = unreachable
    report.deep_hits = getattr(an, "deep_hits", 0)
    report.reflection_calls = an.reflection_calls
    report.capped_dispatch = an.capped_dispatch
    report.exported = sorted(
        c[1:-1].replace("/", ".") for c in exported)
    return report


# ---- binary manifest, just enough for exported components -----------------
def parse_manifest_exported(blob: bytes):
    """returns [class descriptors] of exported components"""
    if len(blob) < 8 or blob[:2] != b"\x03\x00":
        raise ValueError("not binary xml")
    strings = []
    exported = []
    package = ""
    stack = []   # (tag, class_name, exported_flag, has_intent_filter)
    off = 8
    while off + 8 <= len(blob):
        chunk_type, _header_size, chunk_size = struct.unpack_from(
            "<HHI", blob, off)
        if chunk_size < 8 or off + chunk_size > len(blob) + 8:
            break
        chunk = blob[off:off + chunk_size]
        if chunk_type == 0x0001:                    # string pool
            strings = _string_pool(chunk)
        elif chunk_type == 0x0102:                  # start element
            tag, attrs = _start_element(chunk, strings)
            if tag == "manifest":
                package = attrs.get("package", "")
                if not isinstance(package, str):
                    package = ""
            if tag in ("activity", "activity-alias", "service",
                       "receiver", "provider"):
                name = attrs.get("name", "")
                if tag == "activity-alias":
                    name = attrs.get("targetActivity", name)
                flag = attrs.get("exported")
                stack.append([tag, name, flag, False])
            elif tag == "intent-filter":
                stack.append([tag, "", None, False])
            else:
                stack.append([tag, "", None, False])
        elif chunk_type == 0x0103:                  # end element
            if stack:
                tag, name, flag, has_filter = stack.pop()
                if tag == "intent-filter" and stack:
                    stack[-1][3] = True
                if tag in ("activity", "activity-alias", "service",
                           "receiver", "provider") \
                        and isinstance(name, str) and name:
                    if isinstance(flag, str):
                        flag = flag.lower() == "true"
                    # providers don't default-export via filter
                    is_exported = flag is True or \
                        (flag is None and has_filter
                         and tag != "provider")
                    if is_exported:
                        full = name
                        if full.startswith("."):
                            full = package + full
                        elif "." not in full:
                            full = package + "." + full
                        exported.append(
                            "L" + full.replace(".", "/") + ";")
        off += chunk_size
    return exported


def _string_pool(chunk):
    if len(chunk) < 28:
        return []
    count, _styles, flags, strings_start, _styles_start = \
        struct.unpack_from("<IIIII", chunk, 8)
    utf8 = bool(flags & 0x100)
    out = []
    for i in range(min(count, 50_000)):
        if 28 + 4 * i + 4 > len(chunk):
            out.append("")
            continue
        (rel,) = struct.unpack_from("<I", chunk, 28 + 4 * i)
        pos = strings_start + rel
        if pos >= len(chunk):
            out.append("")
            continue
        if utf8:
            # u8 len (maybe 2 bytes), u8 byte len (maybe 2), bytes
            for _ in range(2):
                if pos < len(chunk) and chunk[pos] & 0x80:
                    pos += 2
                else:
                    pos += 1
            end = chunk.find(b"\x00", pos)
            out.append(chunk[pos:end].decode("utf-8", "replace")
                       if end != -1 else "")
        else:
            if pos + 2 > len(chunk):
                out.append("")
                continue
            (length,) = struct.unpack_from("<H", chunk, pos)
            pos += 2
            if length & 0x8000:
                if pos + 2 > len(chunk):
                    out.append("")
                    continue
                (lo,) = struct.unpack_from("<H", chunk, pos)
                length = ((length & 0x7FFF) << 16) | lo
                pos += 2
            out.append(chunk[pos:pos + 2 * length].decode(
                "utf-16-le", "replace"))
    return out


def _start_element(chunk, strings):
    # ResXMLTree_attrExt after the 16-byte node header
    if len(chunk) < 36:
        return "", {}
    _ns, name_idx = struct.unpack_from("<II", chunk, 16)
    attr_start, attr_size, attr_count = struct.unpack_from(
        "<HHH", chunk, 24)
    tag = strings[name_idx] if name_idx < len(strings) else ""
    attrs = {}
    base = 16 + attr_start
    for i in range(attr_count):
        pos = base + i * attr_size
        if pos + 20 > len(chunk):
            break
        _ans, aname_idx, raw_idx = struct.unpack_from("<III", chunk, pos)
        _vsize, _res0, vtype, vdata = struct.unpack_from(
            "<HBBI", chunk, pos + 12)
        aname = strings[aname_idx] if aname_idx < len(strings) else ""
        if raw_idx != NO_INDEX and raw_idx < len(strings):
            attrs[aname] = strings[raw_idx]
        elif vtype == 0x12:                         # boolean
            attrs[aname] = bool(vdata)
        elif vtype == 0x03 and vdata < len(strings):
            attrs[aname] = strings[vdata]
        else:
            attrs[aname] = vdata
    return tag, attrs
