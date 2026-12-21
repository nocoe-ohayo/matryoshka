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

import re
import struct
import zipfile
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path

from .dex import (INVOKE_OPS, INVOKE_STATIC, NO_INDEX, DexError, MethodRef,
                  decode, invoke_regs, parse_dex, parse_proto)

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
        self._decoded = {}
        self._dex_of = {}
        self._invokes = {}   # key -> [(pc, method_idx, regs)]
        for dex in dexes:
            for m in dex.defined:
                if self.defined.get(m.ref.key()) is m:
                    insns = list(decode(m.insns))
                    self._decoded[m.ref.key()] = insns
                    self._dex_of[m.ref.key()] = dex
                    self._invokes[m.ref.key()] = [
                        (i.pc, i.op, *invoke_regs(i)) for i in insns
                        if i.op in INVOKE_OPS]
        self._build_edges()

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
            if exact is not None and exact not in out:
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
        hit = _sink_of(ref)
        if hit:
            return hit
        for anc in self.ancestors(ref.owner):
            hit = _SINKS.get((anc, ref.name))
            if hit:
                return hit
        return None

    def is_source(self, ref):
        if _is_source(ref):
            return True
        return any(_is_source(MethodRef(anc, ref.name, ref.proto))
                   for anc in self.ancestors(ref.owner))

    def _build_edges(self):
        for key, dex in self._dex_of.items():
            for _pc, op, idx, _regs in self._invokes.get(key, ()): 
                if idx < len(dex.methods):
                    ref = dex.methods[idx]
                    if (ref.owner, ref.name) in _REFLECTION:
                        self.reflection_calls += 1
                    self.resolve(ref, op in _DISPATCH_OPS)
                    if ref.key() in self._capped_refs:
                        self.capped_dispatch += 1
                    for target in self.resolve(ref, op in _DISPATCH_OPS):
                        self.edges[key].add(target.ref.key())
            # invoke-custom (lambdas) hides its target in a
            # call-site, count it as a blind spot
            self.reflection_calls += sum(
                1 for i in self._decoded.get(key, ())
                if i.op in (0xFA, 0xFB))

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

    def _taint_method(self, m, dex):
        regs = {}
        for reg, idx, _t in self._param_regs(m):
            if idx < 16:
                regs[reg] = 1 << idx
        hits = []          # (sink_ref, category, severity, mask, pc)
        callsites = []
        field_changed = set()
        pending = 0
        returns = 0
        get = regs.get
        for insn in self._decoded.get(m.ref.key(), ()):
            op, a = insn.op, insn.a
            if op in (0x01, 0x04, 0x07):
                regs[a & 0xF] = get(a >> 4, 0)
            elif op in (0x02, 0x05, 0x08):
                regs[a] = get(insn.b, 0)
            elif op in (0x03, 0x06, 0x09):
                regs[insn.units[1]] = get(insn.units[2], 0)
            elif op in (0x0A, 0x0B, 0x0C):
                regs[a] = pending
            elif op == 0x0D:
                regs[a] = 0
            elif op in (0x0F, 0x10, 0x11):
                returns |= get(a, 0)
            elif op in (0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
                        0x19, 0x1A, 0x1B, 0x1C, 0x22):
                regs[a] = 0
            elif op in (0x1F,):
                pass    # check-cast keeps the same register
            elif op in (0x20, 0x21, 0x23):
                regs[a] = 0   # instance-of / array-length / new-array
            elif op in (0x24, 0x25):
                pending = 0   # filled-new-array, consts only-ish
            elif 0x44 <= op <= 0x4A:
                regs[a] = get(insn.b & 0xFF, 0)
            elif 0x4B <= op <= 0x51:
                arr = insn.b & 0xFF
                regs[arr] = get(arr, 0) | get(a, 0)
            elif 0x52 <= op <= 0x58:
                mask = get(a >> 4, 0)
                if insn.b < len(dex.fields):
                    mask |= self.field_taint.get(
                        dex.fields[insn.b].key(), 0)
                regs[a & 0xF] = mask
            elif 0x59 <= op <= 0x5F:
                if insn.b < len(dex.fields):
                    fk = dex.fields[insn.b].key()
                    new = self.field_taint.get(fk, 0) | (get(a & 0xF, 0) & ~0xFFFF)
                    if new != self.field_taint.get(fk, 0):
                        self.field_taint[fk] = new
                        field_changed.add(fk)
            elif 0x60 <= op <= 0x66:
                regs[a] = self.field_taint.get(
                    dex.fields[insn.b].key(), 0) \
                    if insn.b < len(dex.fields) else 0
            elif 0x67 <= op <= 0x6D:
                if insn.b < len(dex.fields):
                    fk = dex.fields[insn.b].key()
                    new = self.field_taint.get(fk, 0) | (get(a, 0) & ~0xFFFF)
                    if new != self.field_taint.get(fk, 0):
                        self.field_taint[fk] = new
                        field_changed.add(fk)
            elif 0x7B <= op <= 0x8F:
                regs[a & 0xF] = get(a >> 4, 0)
            elif 0x90 <= op <= 0xAF:
                regs[a] = get(insn.b & 0xFF, 0) | get(insn.b >> 8, 0)
            elif 0xB0 <= op <= 0xCF:
                dst = a & 0xF
                regs[dst] = get(dst, 0) | get(a >> 4, 0)
            elif 0xD0 <= op <= 0xE2:
                regs[a & 0xF] = get(a >> 4, 0)
            elif op in INVOKE_OPS:
                idx, arg_regs = invoke_regs(insn)
                if idx >= len(dex.methods):
                    pending = 0
                    continue
                ref = dex.methods[idx]
                phys = [get(r, 0) for r in arg_regs]
                # wide args eat two registers, summaries speak
                # logical arg index. collapse them.
                _pt, _rt = parse_proto(ref.proto)
                _types = ([] if op in (0x71, 0x77)
                          else [ref.owner]) + _pt
                arg_masks, _pi = [], 0
                for _t in _types:
                    _m = phys[_pi] if _pi < len(phys) else 0
                    if _t in ("J", "D"):
                        if _pi + 1 < len(phys):
                            _m |= phys[_pi + 1]
                        _pi += 2
                    else:
                        _pi += 1
                    arg_masks.append(_m)
                if not arg_masks:
                    arg_masks = phys
                flat = 0
                for mask in arg_masks:
                    flat |= mask
                sink = self.sink_of(ref)
                if sink:
                    hits.append((ref, sink[0], sink[1], flat, insn.pc))
                _params, ret = parse_proto(ref.proto)
                if ret == "V":
                    pending = 0
                    # mutating call: intent.setData(tainted),
                    # new ProcessBuilder(tainted), list.add(x).
                    # the object itself is tainted now, so a later
                    # startActivity(intent)/pb.start() sees it.
                    if op not in (0x71, 0x77) and arg_regs:
                        regs[arg_regs[0]] = \
                            get(arg_regs[0], 0) | flat
                    # still record callsite, sink-in-callee
                    # resolution needs it even for void helpers
                    for tgt in self.resolve(ref, op in _DISPATCH_OPS):
                        callsites.append((tgt.ref.key(),
                                          tuple(arg_masks)))
                elif self.is_source(ref):
                    pending = self._source_bit(ref.pretty())
                else:
                    targets = self.resolve(ref, op in _DISPATCH_OPS)
                    for tgt in targets:
                        callsites.append((tgt.ref.key(),
                                          tuple(arg_masks)))
                    if targets:
                        out = 0
                        for tgt in targets:
                            summary = self.summaries.get(
                                tgt.ref.key(), 0)
                            out |= summary & ~0xFFFF
                            bits = summary & 0xFFFF
                            i = 0
                            while bits:
                                if bits & 1 and i < len(arg_masks):
                                    out |= arg_masks[i]
                                bits >>= 1
                                i += 1
                        pending = out
                    else:
                        pending = flat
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
        for _ in range(rounds):
            changed = False
            for key in sorted(reachable):
                m = self.defined[key]
                returns, hits, callsites, fc = self._taint_method(
                    m, self._dex_of[key])
                if fc:
                    changed = True
                self._calls_by_caller[key] = callsites
                merged = returns | self.summaries.get(key, 0)
                if merged != self.summaries.get(key, 0):
                    self.summaries[key] = merged
                    changed = True
                old = raw_hits.setdefault(key, {})
                for ref, cat, sev, mask, pc in hits:
                    k = (ref.key(), pc)
                    if k in old:
                        if mask & ~old[k][3]:
                            old[k] = (ref, cat, sev,
                                      old[k][3] | mask, pc)
                            changed = True
                    else:
                        old[k] = (ref, cat, sev, mask, pc)
                        changed = True
            if not changed:
                break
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
            component = bool(self.ancestors(m.ref.owner) &
                             set(_COMPONENT_SUPERS))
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
        for key, hits in self.hits.items():
            for hit in hits:
                if key in full and key not in parent:
                    self.deep_hits += 1
                if key in parent:
                    steps = []
                    cur = key
                    while cur is not None:
                        steps.append(self.defined[cur].ref)
                        cur = parent[cur]
                    steps.reverse()
                    entry_m, entry_k = kind[steps[0].key()] \
                        if steps[0].key() in kind else (None, "root")
                    # entry is steps[0] by construction; find its kind
                    entry_k = next((k for m, k in entries
                                    if m.ref.key() == steps[0].key()),
                                   "root")
                    paths.append(VulnPath(steps[0], entry_k, steps, hit))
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
                dexes.append(parse_dex(f.read_bytes(), f.name))
            except (DexError, OSError) as e:
                warnings.append(f"{f.name}: {e}")
        return dexes, exported, warnings
    data = p.read_bytes()
    if data[:4] == b"dex\n":
        if len(data) > 256 * 1024 * 1024:
            raise DexError("dex too big")
        return [parse_dex(data, p.name)], exported, warnings
    try:
        zf = zipfile.ZipFile(p)
    except zipfile.BadZipFile:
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
        dex_names = sorted(
            {n for n in names
             if re.fullmatch(r"classes\d*\.dex", n)},
            key=lambda n: (len(n), n))
        nested = [n for n in names if n.endswith(".dex")
                  and n not in dex_names]
        if nested:
            warnings.append(
                f"{len(nested)} dex not at apk root "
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
                dexes.append(parse_dex(zf.read(n), n))
            except (DexError, zipfile.BadZipFile, RuntimeError,
                    NotImplementedError) as e:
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
