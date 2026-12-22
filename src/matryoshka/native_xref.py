"""native function discovery + xrefs, recursive descent.

disasm.py decodes a window you point at. this walks the whole
binary instead: seed with the entry point and every defined
function symbol, decode each function following its own branches,
and every direct call target that lands in executable memory
(and isn't a plt stub) becomes a new function to decode. tail
jumps out of a function and address-taken code (lea rdi, main
in _start, adrp+add of a callback) seed functions too, since
stripped binaries hide most of their code behind exactly those.

per function you get its direct calls (plt/import calls named),
who calls it, the strings it references, and a cfg from
build_cfg. x86 string refs come from rip-relative lea/mov and
mov-immediate; arm64 from adr and adrp+add / adrp+ldr pairs,
tracking which register holds which page. a load through a
computed address (mov rax, [rip+got], ldr x0, [x0, #off]) is
dereferenced once, that's how got slots point at strings.

honest limits, same spirit as build_cfg: indirect calls and
jump tables aren't resolved, so functions only reachable that
way (vtables, .init_array) are missed unless a symbol or an
address-taken reference names them. function size is the symbol
size when there is one, else the decoded span (gaps and jump
tables included) capped at the next function; out-of-line cold
blocks can sit past that size and still contribute
calls/strings/cfg. a call into the
middle of a known function is kept as its own overlapping
function, an address-taken label inside one is not.

everything is capped and defensive: max_insns bounds total
decoded instructions, bad files come back as an error dict.
"""

from __future__ import annotations

import bisect
import io
import re
import struct
import zipfile
from collections import deque
from pathlib import Path

from .disasm import (DisasmError, _conditional, _cstr, _sniff,
                     _zip_target, build_cfg, disassemble)

__all__ = ["analyze_native_xrefs"]

_MAX_FUNCTIONS = 20000
_MAX_FUNC_INSNS = 50000
_MAX_FUNC_BYTES = 1 << 20
_MAX_FILE = 512 << 20
_MAX_STRING = 512
_MIN_STRING = 3

_IMM_RE = re.compile(r"^(-?0x[0-9a-fA-F]+|-?\d+)$")
_ARM_ADD_RE = re.compile(
    r"^([xw]\d+), ([xw]\d+), #(-?0x[0-9a-fA-F]+|-?\d+)"
    r"(?:, lsl #(\d+))?$")
_ARM_MEM_RE = re.compile(
    r"\[([xw]\d+|sp)(?:, #(-?0x[0-9a-fA-F]+|-?\d+))?\]")
_REG_RE = re.compile(r"^[xw](\d+)$")


def _direct(insn):
    """direct call/branch target, or None for indirect. same
    trick as disasm._cfg_target: call [rip+...] carries the got
    slot in branch_target, the bracket vetoes it."""
    if insn["category"] not in ("call", "branch"):
        return None
    if "[" in insn["operands"]:
        return None
    return insn["branch_target"]


def _reg_num(token):
    m = _REG_RE.match(token.strip())
    if not m:
        return None
    n = int(m.group(1))
    return n if n < 31 else None  # x31 is sp/xzr, never a page reg


class _Analyzer:
    def __init__(self, target, max_insns):
        self.t = target
        self.blob = target.blob
        self.arch = target.arch
        self.max_insns = max_insns
        self.total_insns = 0
        self.truncated = False
        self.warnings = list(target.warnings)
        self.functions = {}       # addr -> record being built
        self.queue = deque()
        self.sym_map = target.symbol_map()
        self.plt_addrs = {a for a, n in self.sym_map.items()
                          if n.endswith("@plt")}
        # ranges overlap on purpose in _Target (sections plus the
        # pt_load covering them). membership is a union question,
        # mapping/end questions want the smallest containing range.
        self.exec_ranges = [r for r in target.ranges if r[3]]
        self.plt_ranges = [r for r in target.ranges
                           if r[4].startswith(".plt")
                           or r[4].endswith("__stubs")]
        self._hint_ranges = []    # sorted (start, end) symbol sizes
        self.imports = {}         # base name -> entry being built
        # elf metadata sections hold printable bytes that are not
        # program strings (.dynstr names, .interp, ...). a mov
        # edx, 0x1016 line-number immediate must not become a
        # string xref into the middle of __cxa_finalize.
        self.metadata_ranges = [
            r for r in target.ranges
            if r[4] in (".dynstr", ".strtab", ".shstrtab", ".dynsym",
                        ".symtab", ".gnu.hash", ".hash",
                        ".gnu.version", ".gnu.version_r",
                        ".rela.dyn", ".rela.plt", ".rel.dyn",
                        ".rel.plt", ".dynamic", ".interp")
            or r[4].startswith(".note")]
        self.got_map = self._parse_got()
        self._plt_names = {}
        self._seed_imports()

    # ------------------------------------------------------ mapping

    def _containing(self, addr, ranges=None):
        best = None
        for r in (self.t.ranges if ranges is None else ranges):
            if r[0] <= addr < r[0] + r[2]:
                if best is None or r[2] < best[2]:
                    best = r
        return best

    def v2o(self, addr):
        # strict: no identity fallback like _Target.v2o. a bogus
        # lea target that happens to be < len(blob) must not turn
        # into a "string" read out of the elf header.
        got = self._containing(addr)
        if got is None:
            return None
        return got[1] + (addr - got[0])

    def in_exec(self, addr):
        # smallest containing range decides: __cstring sits in
        # the exec __TEXT segment but is not code, and a section
        # inside an exec pt_load is more specific than the load
        got = self._containing(addr)
        return got is not None and got[3]

    def exec_end(self, addr):
        got = self._containing(addr, self.exec_ranges)
        return got[0] + got[2] if got else None

    def in_plt(self, addr):
        return addr in self.plt_addrs or \
            self._containing(addr, self.plt_ranges) is not None

    # ------------------------------------------------------ strings

    def read_string(self, addr, allow_exec=False):
        """c string at addr, or None. exact-address references
        only reach here, so the bar is: mapped, not code, nul
        terminated soon, printable. that kills got slots and
        struct fields that merely start with a letter."""
        if addr is None:
            return None
        if self.in_exec(addr) and not allow_exec:
            return None
        if self._containing(addr, self.metadata_ranges) is not None:
            return None
        got = self._containing(addr)
        if got is None:
            return None
        vaddr, off, size = got[0], got[1], got[2]
        start = off + (addr - vaddr)
        end = min(len(self.blob), off + size, start + _MAX_STRING)
        if start < 0 or start >= end:
            return None
        stop = self.blob.find(b"\0", start, end)
        if stop < 0 or stop - start < _MIN_STRING:
            return None
        raw = self.blob[start:stop]
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
        if len(text) < _MIN_STRING:
            return None
        for ch in text:
            if ch in "\t\n\r":
                continue
            if not ch.isprintable():
                return None
        return text

    def deref_string(self, addr):
        """string pointed at by the qword at addr (got slot)"""
        off = self.v2o(addr)
        if off is None or off + 8 > len(self.blob):
            return None
        ptr = struct.unpack_from("<Q", self.blob, off)[0]
        text = self.read_string(ptr, allow_exec=True)
        return (ptr, text) if text is not None else None

    def string_ref(self, addr, deref):
        """(string_addr, text) for a reference to addr"""
        # allow_exec: constants do live in .text sometimes, and
        # code bytes essentially never parse as a printable
        # nul-terminated string, so the text check is the filter
        text = self.read_string(addr, allow_exec=True)
        if text is not None:
            return addr, text
        if deref:
            return self.deref_string(addr)
        return None

    # ------------------------------------------------------ imports

    def _import_entry(self, name):
        ent = self.imports.get(name)
        if ent is None:
            ent = {"name": name, "addr": None, "addrs": [],
                   "calls": 0, "callers": set()}
            self.imports[name] = ent
        return ent

    def _parse_got(self):
        """got slot -> import name, from elf relocations. this is
        what names .plt.got stubs and call [rip+got] sites, which
        have no plt symbol of their own. mach-o/pe: no map, those
        stay stub_xxxx / indirect."""
        sections = getattr(self.t, "sections", None)
        if not sections or self.blob[:4] != b"\x7fELF":
            return {}
        pre = "<" if self.blob[5] == 1 else ">"
        dynsym = next((s for s in sections
                       if s.get("name") == ".dynsym"), None)
        if not dynsym or not (0 <= dynsym["link"] < len(sections)):
            return {}
        str_sh = sections[dynsym["link"]]
        s_off = str_sh["offset"]
        s_end = min(len(self.blob), s_off + str_sh["size"])
        names = {}
        entsize = max(dynsym["entsize"] or 24, 24)
        for i in range(min(dynsym["size"] // entsize, 200000)):
            pos = dynsym["offset"] + i * entsize
            if pos + 24 > len(self.blob):
                break
            name_off = struct.unpack_from(pre + "I", self.blob, pos)[0]
            names[i] = _cstr(self.blob, s_off + name_off, s_end)
        got = {}
        for sh in sections:
            if sh.get("name") not in (".rela.dyn", ".rela.plt",
                                      ".rel.dyn", ".rel.plt"):
                continue
            is_rela = sh["name"].startswith(".rela")
            rent = max(sh["entsize"] or (24 if is_rela else 16),
                       24 if is_rela else 16)
            for i in range(min(sh["size"] // rent, 200000)):
                pos = sh["offset"] + i * rent
                if pos + 16 > len(self.blob):
                    break
                off, info = struct.unpack_from(pre + "QQ",
                                               self.blob, pos)
                nm = names.get(info >> 32)
                if nm and off:
                    got.setdefault(off, nm)
        return got

    def _stub_got_slot(self, addr):
        """got slot a plt stub jumps through, if we can see it"""
        pc = addr
        regmap = {}
        for _ in range(4):
            insn = self._decode_one(pc, addr + 32)
            if insn is None:
                return None
            if "[" in insn["operands"] \
                    and insn["branch_target"] is not None:
                return insn["branch_target"]
            for ref, deref in self.insn_refs(insn, regmap):
                if deref:
                    return ref
            pc += insn["size"]
        return None

    def _seed_imports(self):
        for s in self.t.symbols:
            name = s.get("name") or ""
            if not name:
                continue
            if name.endswith("@plt") and s.get("value"):
                ent = self._import_entry(name[:-4])
                if s["value"] not in ent["addrs"]:
                    ent["addrs"].append(s["value"])
            elif not s.get("defined") and \
                    s.get("type") in ("func", "ifunc", "notype"):
                # imported data objects (stdout & co) aren't calls,
                # leaving them out keeps this a call statistic
                self._import_entry(name)
        for ent in self.imports.values():
            ent["addrs"].sort()
            ent["addr"] = ent["addrs"][0] if ent["addrs"] else None

    def _plt_import(self, addr):
        name = self.sym_map.get(addr)
        if name and name.endswith("@plt"):
            return self._import_entry(name[:-4])
        if addr not in self._plt_names:
            slot = self._stub_got_slot(addr)
            self._plt_names[addr] = self.got_map.get(slot)
        name = self._plt_names[addr]
        ent = self._import_entry(name or f"stub_{addr:x}")
        if addr not in ent["addrs"]:
            ent["addrs"].append(addr)
            ent["addrs"].sort()
            ent["addr"] = ent["addrs"][0]
        return ent

    # ------------------------------------------------------ seeding

    def add_function(self, addr, source, name=None, size_hint=0,
                     via="seed"):
        rec = self.functions.get(addr)
        if rec is not None:
            # entry point that is also a symbol, alias symbols:
            # keep the first source, fill in what it lacked
            if name and (rec["name"].startswith("sub_")
                         or rec["name"] == "entry"):
                rec["name"] = name
            if size_hint and not rec["size_hint"]:
                rec["size_hint"] = size_hint
                bisect.insort(self._hint_ranges,
                              (addr, addr + size_hint))
            return rec
        if len(self.functions) >= _MAX_FUNCTIONS:
            self.truncated = True
            return None
        rec = {"addr": addr, "source": source, "via": via,
               "name": name or f"sub_{addr:x}",
               "size_hint": size_hint or 0, "insns": {},
               "max_end": addr, "decoded": False}
        self.functions[addr] = rec
        if size_hint:
            bisect.insort(self._hint_ranges, (addr, addr + size_hint))
        self.queue.append(addr)
        return rec

    def _inside_hint(self, addr):
        i = bisect.bisect_right(self._hint_ranges, (addr, 1 << 62))
        if i == 0:
            return False
        start, end = self._hint_ranges[i - 1]
        return start < addr < end

    def seed(self):
        t = self.t
        if t.entry and self.in_exec(t.entry) \
                and not self.in_plt(t.entry):
            name = self.sym_map.get(t.entry)
            if name and name.endswith("@plt"):
                name = None
            self.add_function(t.entry, "entry", name or "entry")
        # defined func symbols, plt stubs excluded (they're the
        # imports list), aliases at one addr merged
        by_addr = {}
        for s in t.symbols:
            if not s.get("defined") or not s.get("value"):
                continue
            if s.get("type") not in ("func", "ifunc"):
                continue
            if (s.get("name") or "").endswith("@plt"):
                continue
            if not self.in_exec(s["value"]) or self.in_plt(s["value"]):
                continue
            old = by_addr.get(s["value"])
            if old is None or (s.get("size") or 0) > old[1]:
                by_addr[s["value"]] = (s["name"], s.get("size") or 0)
        for addr in sorted(by_addr):
            name, size = by_addr[addr]
            self.add_function(addr, "symbol", name, size)
        if not self.functions:
            if not self.exec_ranges:
                raise DisasmError("no executable ranges in file")
            starts = [r[0] for r in self.exec_ranges
                      if not self.in_plt(r[0])]
            if not starts:
                raise DisasmError("no executable ranges in file")
            start = min(starts)
            self.warnings.append(
                "no entry point or function symbols, starting at "
                f"first exec range 0x{start:x}")
            self.add_function(start, "discovered")

    def discover(self, addr, via, cur):
        """a reference to addr wants it to be a function"""
        if addr in self.functions or self.in_plt(addr) \
                or not self.in_exec(addr):
            return
        if via == "addr":
            # address-taken is weaker evidence than a call: a lea
            # to a label inside a known function, or into the body
            # we're already decoding, is not a new function
            if cur is not None and cur["addr"] <= addr < cur["max_end"]:
                return
            if self._inside_hint(addr):
                return
            if self.arch == "x86_64" and addr % 16:
                off = self.v2o(addr)
                head = self.blob[off:off + 4] if off is not None else b""
                if head != b"\xf3\x0f\x1e\xfa":  # endbr64
                    return
            if self.arch == "arm64" and addr % 4:
                return
        self.add_function(addr, "discovered",
                          self.sym_map.get(addr), via=via)

    # ------------------------------------------------------ refs

    def insn_refs(self, insn, regmap):
        """address references one insn makes: [(addr, deref)].
        deref means the insn loads through addr, so a string
        there is pointed at, not sitting there. regmap tracks
        arm64 adrp pages (reg number -> page addr) and is
        updated in place; x86 doesn't need it."""
        m = insn["mnemonic"].removeprefix("lock ")
        ops = insn["operands"]
        cat = insn["category"]
        target = insn["branch_target"]
        if self.arch == "x86_64":
            if target is not None and cat not in ("call", "branch",
                                                  "ret"):
                # rip-relative: lea takes the address, a load
                # takes what's pointed at, cmp/mov-store touch
                # the bytes themselves
                return [(target, cat == "load")]
            if m in ("mov", "push"):
                imm = ops.rsplit(", ", 1)[-1].strip()
                if _IMM_RE.match(imm):
                    return [(int(imm, 0), False)]
            return []
        # arm64
        refs = []
        first = ops.split(",")[0].strip() if ops else ""
        dest = _reg_num(first)
        if m == "adrp" and dest is not None and target is not None:
            regmap[dest] = target
            return refs
        if m == "adr" and dest is not None and target is not None:
            regmap[dest] = target
            return [(target, False)]
        if m == "add":
            got = _ARM_ADD_RE.match(ops)
            if got:
                d, src = _reg_num(got.group(1)), _reg_num(got.group(2))
                if src is not None and src in regmap:
                    imm = int(got.group(3), 0)
                    if got.group(4):
                        imm <<= int(got.group(4))
                    val = regmap[src] + imm
                    if d is not None:
                        regmap[d] = val
                    return [(val, False)]
            if dest is not None:
                regmap.pop(dest, None)
            return refs
        if m == "mov":
            parts = [p.strip() for p in ops.split(",")]
            if len(parts) == 2:
                src = _reg_num(parts[1])
                if dest is not None and src is not None \
                        and src in regmap:
                    regmap[dest] = regmap[src]
                    return refs
            if dest is not None:
                regmap.pop(dest, None)
            return refs
        if cat == "load" and target is not None and "[" not in ops:
            # ldr literal: pool holds a pointer (or the value)
            if dest is not None:
                regmap.pop(dest, None)
            return [(target, True)]
        if "[" in ops:
            got = _ARM_MEM_RE.search(ops)
            if got:
                base = _reg_num(got.group(1))
                if base is not None and base in regmap:
                    off = int(got.group(2), 0) if got.group(2) else 0
                    val = regmap[base] + off
                    if cat == "load":
                        refs.append((val, True))
                    # a store through a computed address is a data
                    # xref, not a string one, skip it
            if cat == "load" and dest is not None:
                regmap.pop(dest, None)
            return refs
        if cat in ("call", "branch", "ret"):
            regmap.clear()
        elif dest is not None and not m.startswith(
                ("str", "stp", "stur", "stx", "stl", "cmp", "cmn",
                 "tst", "ccmp", "cbz", "cbnz", "tbz", "tbnz")):
            regmap.pop(dest, None)
        return refs

    # ------------------------------------------------------ decode

    def _decode_one(self, addr, hard_end):
        off = self.v2o(addr)
        if off is None:
            return None
        avail = min(16, hard_end - addr, len(self.blob) - off)
        if avail <= 0:
            return None
        if self.arch == "arm64" and avail < 4:
            return None
        got = disassemble(self.blob[off:off + avail], self.arch,
                          base=addr, count=1)
        return got[0] if got else None

    def decode_function(self, rec):
        addr = rec["addr"]
        end = self.exec_end(addr)
        hard_end = addr + _MAX_FUNC_BYTES
        if end is not None:
            hard_end = min(hard_end, end)
        if rec["size_hint"]:
            hard_end = min(hard_end, addr + rec["size_hint"])
        rec["decoded"] = True
        work = [addr]
        while work:
            pc = work.pop()
            regmap = {}
            while True:
                if self.total_insns >= self.max_insns:
                    self.truncated = True
                    return
                if len(rec["insns"]) >= _MAX_FUNC_INSNS:
                    self.truncated = True
                    return
                if pc in rec["insns"] or pc < addr or pc >= hard_end:
                    break
                if pc != addr and pc in self.functions:
                    break  # fell/branched into another function
                insn = self._decode_one(pc, hard_end)
                if insn is None or insn["size"] <= 0:
                    break
                rec["insns"][pc] = insn
                rec["max_end"] = max(rec["max_end"], pc + insn["size"])
                self.total_insns += 1
                m = insn["mnemonic"].removeprefix("lock ")
                cat = insn["category"]
                target = _direct(insn)
                if cat == "call" and target is not None:
                    self.discover(target, "call", rec)
                elif cat == "branch" and target is not None:
                    if _conditional(insn):
                        if addr <= target < hard_end:
                            work.append(target)
                    elif target in self.functions \
                            or self.in_plt(target):
                        pass  # tail call, counted later
                    elif rec["size_hint"] and not (
                            addr <= target
                            < addr + rec["size_hint"]):
                        self.discover(target, "tail", rec)
                    elif target < addr:
                        self.discover(target, "tail", rec)
                    elif addr <= target < hard_end:
                        work.append(target)
                for ref, deref in self.insn_refs(insn, regmap):
                    if not deref and self.read_string(
                            ref, allow_exec=True) is None:
                        self.discover(ref, "addr", rec)
                if cat == "ret" or m in ("hlt", "int3", "ud2", "brk"):
                    break
                if cat == "branch" and not _conditional(insn):
                    break  # unconditional: path ends here
                pc += insn["size"]

    # ------------------------------------------------------ finish

    def _drop_labels(self):
        """address-taken discoveries that turned out to be labels
        inside a function somebody else decoded"""
        contained = {}
        for other in self.functions.values():
            for a in other["insns"]:
                if a not in contained or other["addr"] < contained[a]:
                    contained[a] = other["addr"]
        drop = []
        for addr, rec in self.functions.items():
            if rec["via"] != "addr":
                continue
            if self._inside_hint(addr) \
                    or contained.get(addr, addr) < addr:
                drop.append(addr)
        for addr in drop:
            del self.functions[addr]

    def _boundaries(self):
        starts = sorted(self.functions)
        for i, addr in enumerate(starts):
            rec = self.functions[addr]
            nxt = starts[i + 1] if i + 1 < len(starts) else None
            # contiguous body: walk decoded insns from the start
            # until the first gap (cold blocks live past gaps)
            body_end = addr
            for a in sorted(rec["insns"]):
                if a > body_end:
                    break
                body_end = max(body_end,
                               a + rec["insns"][a]["size"])
            extent_end = max(
                (a + ins["size"] for a, ins in rec["insns"].items()),
                default=addr)
            if rec["size_hint"]:
                rec["size"] = rec["size_hint"]
            elif nxt is not None and addr < nxt < extent_end:
                # size runs to the next function. insns past it
                # are cold blocks (kept), except the contiguous
                # stretch we fell through into before the next
                # function was known: that body isn't ours.
                rec["size"] = nxt - addr
                if body_end > nxt:
                    rec["insns"] = {
                        a: ins for a, ins in rec["insns"].items()
                        if not nxt <= a < body_end}
            else:
                # span, gaps and all: a jump table inside the
                # body is still inside the function
                rec["size"] = extent_end - addr

    def _call_name(self, target):
        name = self.sym_map.get(target)
        if name:
            return name
        rec = self.functions.get(target)
        if rec:
            return rec["name"]
        if self.in_plt(target):
            return f"stub_{target:x}"
        if self.in_exec(target):
            return f"sub_{target:x}"
        return None

    def _collect(self, rec):
        """calls/strings/imports for one function, from its final
        insn set in address order (adrp pairs are adjacent, a
        gap or a control transfer resets the page tracking)"""
        calls = {}
        strings = {}
        sites = []          # (string addr, text, site addr)
        indirect = 0
        regmap = {}
        prev_end = None
        for a in sorted(rec["insns"]):
            insn = rec["insns"][a]
            if prev_end is not None and a != prev_end:
                regmap.clear()
            prev_end = a + insn["size"]
            cat = insn["category"]
            target = _direct(insn)
            kind = None
            name = None
            imp = None
            if cat == "call":
                if target is not None:
                    kind = "call"
                else:
                    indirect += 1
                    # call [rip+got]: the slot names the import
                    slot = insn["branch_target"]
                    if slot is not None and "[" in insn["operands"] \
                            and slot in self.got_map:
                        kind, target = "indirect", slot
                        name = self.got_map[slot]
                        imp = self._import_entry(name)
            elif cat == "branch" and target is not None:
                # a jump to a plt stub / known function / outside
                # our own body is a tail call, the rest is a block
                if self.in_plt(target) \
                        or (target in self.functions
                            and target != rec["addr"]) \
                        or (rec["size_hint"] and not (
                            rec["addr"] <= target
                            < rec["addr"] + rec["size_hint"])) \
                        or target < rec["addr"]:
                    kind = "tail"
            elif cat == "branch":
                slot = insn["branch_target"]
                if slot is not None and "[" in insn["operands"] \
                        and slot in self.got_map:
                    kind, target = "tail", slot
                    name = self.got_map[slot]
                    imp = self._import_entry(name)
            if kind and target is not None:
                if imp is None and self.in_plt(target):
                    imp = self._plt_import(target)
                    if not imp["name"].startswith("stub_"):
                        name = imp["name"] + "@plt"
                if name is None:
                    name = self._call_name(target)
                key = (target, kind)
                ent = calls.get(key)
                if ent is None:
                    ent = {"addr": target, "name": name,
                           "count": 0, "kind": kind}
                    calls[key] = ent
                ent["count"] += 1
                if imp is not None:
                    imp["calls"] += 1
                    imp["callers"].add(rec["addr"])
            for ref, deref in self.insn_refs(insn, regmap):
                got = self.string_ref(ref, deref)
                if got:
                    saddr, text = got
                    strings.setdefault(saddr, text)
                    sites.append((saddr, text, a))
            if cat in ("call", "branch", "ret"):
                regmap.clear()
        rec["calls"] = sorted(calls.values(),
                              key=lambda c: (c["addr"], c["kind"]))
        rec["strings"] = [{"addr": a, "text": strings[a]}
                          for a in sorted(strings)]
        rec["indirect_calls"] = indirect
        rec["string_sites"] = sites

    def run(self):
        self.seed()
        while self.queue:
            if self.total_insns >= self.max_insns:
                self.truncated = True
                break
            rec = self.functions.get(self.queue.popleft())
            if rec is not None and not rec["decoded"]:
                self.decode_function(rec)
        self._drop_labels()
        self._boundaries()
        for rec in self.functions.values():
            self._collect(rec)
        # callers, now that every call list is final
        callers = {a: set() for a in self.functions}
        for rec in self.functions.values():
            for call in rec["calls"]:
                if call["addr"] in callers:
                    callers[call["addr"]].add(rec["addr"])
        functions = []
        string_xrefs = {}
        for addr in sorted(self.functions):
            rec = self.functions[addr]
            insns = [rec["insns"][a] for a in sorted(rec["insns"])]
            cfg = build_cfg(insns)
            blocks = [{k: b[k] for k in
                       ("id", "start", "end", "instructions")}
                      for b in cfg["blocks"]]
            functions.append({
                "addr": addr, "name": rec["name"],
                "size": rec["size"], "source": rec["source"],
                "calls": rec["calls"],
                "callers": sorted(callers[addr]),
                "strings": rec["strings"],
                "blocks": blocks, "edges": cfg["edges"],
                "instructions": len(insns),
                "indirect_calls": rec["indirect_calls"],
            })
            for saddr, text, site in rec["string_sites"]:
                ent = string_xrefs.setdefault(
                    saddr, {"addr": saddr, "text": text, "xrefs": []})
                ent["xrefs"].append({
                    "function": addr,
                    "function_name": rec["name"],
                    "site": site})
        imports = []
        for ent in self.imports.values():
            imports.append({
                "name": ent["name"], "addr": ent["addr"],
                "addrs": ent["addrs"], "calls": ent["calls"],
                "callers": sorted(ent["callers"])})
        imports.sort(key=lambda e: (-e["calls"], e["name"]))
        if self.truncated:
            self.warnings.append(
                f"stopped at max_insns={self.max_insns} or a "
                "function cap, results are partial")
        stats = {
            "functions": len(functions),
            "entry": sum(1 for f in functions
                         if f["source"] == "entry"),
            "symbol": sum(1 for f in functions
                          if f["source"] == "symbol"),
            "discovered": sum(1 for f in functions
                              if f["source"] == "discovered"),
            "instructions": self.total_insns,
            "calls": sum(c["count"] for f in functions
                         for c in f["calls"]),
            "plt_calls": sum(e["calls"] for e in imports),
            "indirect_calls": sum(f["indirect_calls"]
                                  for f in functions),
            "imports": len(imports),
            "strings": len(string_xrefs),
            "string_xrefs": sum(len(e["xrefs"])
                                for e in string_xrefs.values()),
            "truncated": self.truncated,
        }
        return functions, imports, \
            [string_xrefs[a] for a in sorted(string_xrefs)], stats


def analyze_native_xrefs(path, lib=None, max_insns=200000):
    """function discovery + call/string xrefs for a native binary.

    path is a file (elf/mach-o/pe, or an apk/aab/ipa zip where
    lib= picks the native library, arm64 preferred), or raw
    bytes of one. max_insns caps total decoded instructions
    across all functions.

    returns {arch, name, entry, functions, imports,
    string_xrefs, stats, warnings, error}. functions are sorted
    by addr: {addr, name, size, source (entry/symbol/
    discovered), calls [{addr, name, count, kind}], callers
    [addr], strings [{addr, text}], blocks, edges (build_cfg
    shape, block addrs stripped), instructions, indirect_calls}.
    imports is [{name, addr, addrs, calls, callers}] for plt
    stubs and undefined function symbols, most called first.
    string_xrefs is [{addr, text, xrefs [{function,
    function_name, site}]}]. on failure error is a string and
    the lists are empty, no exception.
    """
    result = {"arch": None, "name": str(path), "entry": None,
              "functions": [], "imports": [], "string_xrefs": [],
              "stats": {}, "warnings": [], "error": None}
    try:
        if lib is not None and not isinstance(lib, str):
            raise DisasmError("lib must be a string")
        if not isinstance(max_insns, int) \
                or isinstance(max_insns, bool):
            raise DisasmError("max_insns must be an integer")
        if max_insns <= 0:
            raise DisasmError("max_insns must be positive")
        if max_insns > 2_000_000:
            result["warnings"].append(
                "max_insns capped at 2000000")
            max_insns = 2_000_000
        if isinstance(path, (bytes, bytearray)):
            blob, name = bytes(path), "<bytes>"
            if len(blob) > _MAX_FILE:
                raise DisasmError("file too big to analyze")
        else:
            p = Path(path)
            if not p.is_file():
                raise DisasmError(f"no such file: {path}")
            if p.stat().st_size > _MAX_FILE:
                raise DisasmError("file too big to analyze")
            blob, name = p.read_bytes(), p.name
        result["name"] = name
        if zipfile.is_zipfile(io.BytesIO(blob)):
            t = _zip_target(blob, name, lib, None)
        else:
            if lib:
                result["warnings"].append(
                    "lib= given but file is not an archive, ignoring")
            t = _sniff(blob, name)
        if t is None:
            raise DisasmError(
                "unrecognized file format (want elf/mach-o/pe, "
                "or an archive with a native library)")
        result["arch"] = t.arch
        result["name"] = t.name
        result["entry"] = t.entry or None
        analyzer = _Analyzer(t, max_insns)
        functions, imports, string_xrefs, stats = analyzer.run()
        result["functions"] = functions
        result["imports"] = imports
        result["string_xrefs"] = string_xrefs
        result["stats"] = stats
        result["warnings"].extend(analyzer.warnings)
        return result
    except DisasmError as e:
        result["error"] = str(e)
        return result
    except Exception as e:  # defensive: bad files shouldn't traceback
        result["error"] = f"{type(e).__name__}: {e}"
        return result
