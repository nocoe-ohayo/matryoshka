"""structured pseudocode for one dex method.

browse._pseudocode is one statement per instruction with gotos.
this goes further: basic blocks, a cfg, then if/else, while,
loop+break/continue and switch where the shape is clear enough
to trust. murky flow falls back to goto+label, never guessing,
so no instruction quietly disappears.

still not jadx: no variable recovery beyond this/p0 names and
a few same-block temp inlines, registers reused as the bytecode
says, try-catch not restored (handler blocks show as labelled
code). decompile_method(browser, m, dex) borrows browser's
_decoded/_stmt/_expr; no browse import, so no cycle later.
"""

from __future__ import annotations

import re
import unicodedata
from collections import defaultdict

from .dex import invoke_regs, parse_proto

INVOKE_OPS = {0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76,
              0x77, 0x78, 0xFE, 0xFF}
_INVOKE_STATIC = {0x71, 0x77}
_COND_OPS, _GOTO_OPS = range(0x32, 0x3E), (0x28, 0x29, 0x2A)
_SWITCH_OPS, _RETURN_OPS = (0x2B, 0x2C), range(0x0E, 0x12)
_CONST_OPS, _MOVE_OPS = range(0x12, 0x1D), range(0x01, 0x0A)
_MOVE_RESULT_OPS = (0x0A, 0x0B, 0x0C)
# observable outside the block, or throws: a const/move only
# inlines when none of these sit between def and use
_BARRIER_OPS = (INVOKE_OPS | {0xFA, 0xFB, 0x1D, 0x1E, 0x1F, 0x22,
                              0x23, 0x24, 0x25, 0x26, 0x27}
                | set(range(0x4B, 0x52)) | set(range(0x59, 0x60))
                | set(range(0x67, 0x6E)))   # aput*/iput*/sput*
_MAX_LINES, _MAX_DEPTH, _MAX_BLOCKS = 4000, 60, 600
_PRIMITIVES = {"V": "void", "Z": "boolean", "B": "byte", "C": "char",
               "S": "short", "I": "int", "J": "long", "F": "float",
               "D": "double"}

def pretty_type(desc):
    """Ljava/lang/String; -> java.lang.String, [B -> byte[]"""
    if not desc:
        return "?"
    dims = len(desc) - len(desc.lstrip("["))
    desc = desc[dims:]
    base = desc[1:-1].replace("/", ".") \
        if desc.startswith("L") and desc.endswith(";") \
        and len(desc) > 2 else _PRIMITIVES.get(desc, desc)
    return base + "[]" * dims

def access_flags(access):
    """method access bits -> java-ish words, unknown bits as hex."""
    words = {0x1: "public", 0x2: "private", 0x4: "protected",
             0x8: "static", 0x10: "final", 0x20: "synchronized",
             0x40: "bridge", 0x80: "varargs", 0x100: "native",
             0x400: "abstract", 0x800: "strictfp", 0x1000: "synthetic"}
    known = 0x30000 | sum(words)    # constructor bits, not java
    out = [w for bit, w in words.items() if access & bit]
    if access & 0x20000 and "synchronized" not in out:
        out.append("synchronized")
    return out + ([f"0x{access & ~known:x}"] if access & ~known
                  else [])

def _esc(text, cap=200):
    """untrusted dex text, safe to print (same idea as browse)."""
    if len(text) > cap:
        text = text[:cap] + "…"
    simple = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}
    out = []
    for ch in text:
        bad = unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") \
            or ord(ch) == 0x7F
        esc = f"\\u{ord(ch):04x}" if ord(ch) <= 0xFFFF \
            else f"\\U{ord(ch):08x}"
        out.append(simple.get(ch, esc if bad else ch))
    return "".join(out)

def _s8(v):
    return v - 256 if v >= 128 else v
def _s16(v):
    return v - 65536 if v >= 32768 else v
def _s32(lo, hi):
    v = lo | hi << 16
    return v - (1 << 32) if v >= 1 << 31 else v
def _label(pc):
    return f"L_{pc:04x}" if pc is not None and pc >= 0 else f"L_{pc}"

def _branch_target(insn):
    if insn.op == 0x28:                    # goto, s8 in high byte
        return insn.pc + _s8(insn.a)
    if len(insn.units) < 2:
        return None
    if insn.op == 0x29 or insn.op in _COND_OPS:
        return insn.pc + _s16(insn.units[1])
    if insn.op == 0x2A and len(insn.units) >= 3:   # goto/32
        return insn.pc + _s32(insn.units[1], insn.units[2])
    return None

def _switch_cases(m, insn):
    """[(key, target_pc)] from the payload, or ([], why_not)."""
    insns = m.insns
    if len(insn.units) < 3:
        return [], "payload truncated"
    payload = insn.pc + _s32(insn.units[1], insn.units[2])
    if not 0 <= payload < len(insns) or payload + 1 >= len(insns):
        return [], "payload out of bounds"
    ident, size = insns[payload], insns[payload + 1]
    if size > 100_000:
        return [], f"payload claims {size} cases, not trusting it"

    def s32_at(pos):
        return _s32(insns[pos], insns[pos + 1])
    packed = insn.op == 0x2B
    need = payload + (4 + 2 * size if packed else 2 + 4 * size)
    if ident != (0x0100 if packed else 0x0200) or need > len(insns):
        return [], "payload unreadable"
    if packed:
        first = s32_at(payload + 2)
        return [(first + i, insn.pc + s32_at(payload + 4 + 2 * i))
                for i in range(size)], None
    return [(s32_at(payload + 2 + 2 * i),
             insn.pc + s32_at(payload + 2 + 2 * size + 2 * i))
            for i in range(size)], None

def _invoke_arg_regs(insn, dex):
    """(all regs, printed regs); wide args print low reg only."""
    if insn.op in (0x24, 0x25, 0xFA, 0xFB):
        regs = invoke_regs(insn)[1] if insn.op in (0x24, 0xFA) \
            else list(range(insn.units[2], insn.units[2] + insn.a))
        return regs, list(regs)
    idx, regs = invoke_regs(insn)
    if idx >= len(dex.methods):
        return regs, list(regs)
    ref, proto = dex.methods[idx], dex.methods[idx].proto
    if insn.op in (0xFE, 0xFF) and len(insn.units) > 3 \
            and insn.units[3] < len(dex.protos):
        proto = dex.protos[insn.units[3]]   # polymorphic sig
    params, _ret = parse_proto(proto)
    types = ([] if insn.op in _INVOKE_STATIC else [ref.owner]) + params
    shown, pos = [], 0
    for t in types:
        if pos < len(regs):
            shown.append(regs[pos])
        pos += 2 if t in ("J", "D") else 1
    return regs, shown or list(regs)

def _reads_writes(insn, dex):
    """(printed reads, all reads incl. wide high halves, writes).
    unknown ops claim everything, blocking inlining around them."""
    op, a, units = insn.op, insn.a, insn.units
    lo, hi = a & 0xF, a >> 4
    b = units[1] if len(units) > 1 else 0
    blo, bhi = b & 0xFF, b >> 8

    def pair(regs):
        return set(regs) | {r + 1 for r in regs}

    if op in _MOVE_OPS:
        src, dst = _move_src(insn), _def_reg(insn)
        if op in (0x04, 0x05, 0x06):       # move-wide*
            return {src}, pair({src}), pair({dst})
        return {src}, {src}, {dst}
    if op in (0x0A, 0x0C, 0x0D):
        return set(), set(), {a}
    if op in (0x0B, 0x16, 0x17, 0x18, 0x19):
        return set(), set(), pair({a})     # move-result/const-wide
    if op in (0x0E, 0x00) or op in _GOTO_OPS:
        return set(), set(), set()
    if op in (0x0F, 0x11):
        return {a}, {a}, set()
    if op == 0x10:
        return {a}, pair({a}), set()
    if op == 0x12:
        return set(), set(), {lo}
    if op in (0x13, 0x14, 0x15, 0x1A, 0x1B, 0x1C, 0x22, 0xFC, 0xFD):
        return set(), set(), {a}
    if op in (0x1D, 0x1E, 0x26, 0x27) or op in _SWITCH_OPS \
            or 0x38 <= op <= 0x3D or 0xD8 <= op <= 0xE2:
        dst = {a} if 0xD8 <= op <= 0xE2 else set()
        src = {blo} if 0xD8 <= op <= 0xE2 else {a}
        return src, src, dst
    if op == 0x1F:                         # check-cast
        return {a}, {a}, {a}
    if op in (0x20, 0x21, 0x23) or 0xD0 <= op <= 0xD7:
        return {hi}, {hi}, {lo}
    if op in (0x24, 0x25, 0xFA, 0xFB) or op in INVOKE_OPS:
        regs, shown = _invoke_arg_regs(insn, dex)
        return set(shown), set(regs), set()
    if 0x2D <= op <= 0x31:                 # cmp*
        reads = {blo, bhi}
        return reads, pair(reads) if op >= 0x2F else reads, {a}
    if 0x32 <= op <= 0x37:                 # if-test
        return {lo, hi}, {lo, hi}, set()
    if 0x44 <= op <= 0x51:                 # aget*/aput*
        reads = {blo, bhi} if op <= 0x4A else {a, blo, bhi}
        return reads, reads, {a} if op <= 0x4A else set()
    if 0x52 <= op <= 0x6D:                 # iget/iput/sget/sput
        wide = op in (0x53, 0x5A, 0x61, 0x68)
        if op <= 0x58:
            return {hi}, {hi}, pair({lo}) if wide else {lo}
        if op <= 0x5F:
            reads = {lo, hi}
            return reads, pair({lo}) | {hi} if wide else reads, set()
        if op <= 0x66:
            return set(), set(), pair({a}) if wide else {a}
        return {a}, pair({a}) if wide else {a}, set()
    if 0x7B <= op <= 0x8F:                 # unop, wide over-claimed
        return {hi}, pair({hi}), pair({lo})
    if 0x90 <= op <= 0xCF:                 # binop[/2addr]
        reads = {blo, bhi} if op <= 0xAF else {lo, hi}
        return reads, pair(reads), pair({a if op <= 0xAF else lo})
    everything = set(range(256))
    return set(), everything, everything

def _def_reg(insn):
    """register a const/move writes, or None."""
    if insn.op == 0x12 or insn.op in (0x01, 0x04, 0x07):
        return insn.a & 0xF
    if insn.op in _CONST_OPS or insn.op in (0x02, 0x05, 0x08):
        return insn.a
    return insn.units[1] if insn.op in (0x03, 0x06, 0x09) \
        and len(insn.units) > 1 else None

def _move_src(insn):
    if insn.op in (0x01, 0x04, 0x07):
        return insn.a >> 4
    if insn.op in (0x02, 0x05, 0x08) and len(insn.units) > 1:
        return insn.units[1]
    return insn.units[2] if insn.op in (0x03, 0x06, 0x09) \
        and len(insn.units) > 2 else None

class _Block:
    __slots__ = ("bid", "insns", "term", "succs", "fall", "target",
                 "cases", "lines", "term_subst", "preds")
    def __init__(self, bid, insns):
        self.bid, self.insns = bid, insns
        self.term = None      # cond/goto/switch/return/throw
        self.succs, self.cases, self.lines, self.preds = [], [], [], []
        self.fall = self.target = None
        self.term_subst = {}  # reg -> expr for the terminator

    pc = property(lambda self: self.insns[0].pc)
    last = property(lambda self: self.insns[-1])

def _build_blocks(m, decoded):
    """split at leaders, wire successors (invalid targets excluded)."""
    pcs = {insn.pc for insn in decoded}
    leaders = {decoded[0].pc}
    branchy = set(_COND_OPS) | set(_GOTO_OPS) | set(_SWITCH_OPS) \
        | set(_RETURN_OPS) | {0x27}
    for i, insn in enumerate(decoded):
        if insn.op not in branchy:
            continue
        if i + 1 < len(decoded):
            leaders.add(decoded[i + 1].pc)
        if _branch_target(insn) in pcs:
            leaders.add(_branch_target(insn))
        if insn.op in _SWITCH_OPS:
            leaders |= {t for _k, t in _switch_cases(m, insn)[0]
                        if t in pcs}
    starts = [i for i, insn in enumerate(decoded)
              if insn.pc in leaders]
    blocks, by_pc = [], {}
    for k, start in enumerate(starts):
        end = starts[k + 1] if k + 1 < len(starts) else len(decoded)
        by_pc[decoded[start].pc] = k
        blocks.append(_Block(k, decoded[start:end]))
    for i, block in enumerate(blocks):
        last = block.last
        block.fall = i + 1 if i + 1 < len(blocks) else None
        block.term = ("cond" if last.op in _COND_OPS else
                      "goto" if last.op in _GOTO_OPS else
                      "switch" if last.op in _SWITCH_OPS else
                      "return" if last.op in _RETURN_OPS else
                      "throw" if last.op == 0x27 else None)
        if block.term in ("cond", "goto"):
            block.target = by_pc.get(_branch_target(last))
        if block.term == "switch":
            block.cases = [(k, by_pc.get(t))
                           for k, t in _switch_cases(m, last)[0]]
        raw_succs = {"cond": (block.target, block.fall),
                     "goto": (block.target,),
                     "switch": tuple(t for _k, t in block.cases)
                     + (block.fall,),
                     "return": (), "throw": ()}.get(
                         block.term, (block.fall,))
        block.succs = list(dict.fromkeys(
            x for x in raw_succs if x is not None))
    for block in blocks:
        for succ in block.succs:
            blocks[succ].preds.append(block.bid)
    return blocks

def _flow_sets(order, neighbours, root, nodes):
    """dominator-style sets, iterated to a fixed point."""
    sets = {b: set(nodes) for b in nodes}
    sets[root] = {root}
    changed = True
    while changed:
        changed = False
        for bid in order:
            near = neighbours(bid)
            if bid == root or not near:
                continue
            new = set.intersection(*(sets[n] for n in near))
            new.add(bid)
            if new != sets[bid]:
                sets[bid], changed = new, True
    return sets

def _postdominators(blocks, reachable):
    """bid -> immediate postdominator or None (virtual exit -1)."""
    succs = {b: [s for s in blocks[b].succs if s in reachable]
             or [-1] for b in reachable}
    pdom = _flow_sets(sorted(reachable, reverse=True), lambda b: succs[b], -1,
                      set(reachable) | {-1})
    ipdom = {}
    for bid in reachable:
        strict = pdom[bid] - {bid}
        # closest strict postdominator has the biggest own set
        best = max(strict, key=lambda b: len(pdom[b])) if strict else -1
        ipdom[bid] = None if best == -1 else best
    return ipdom

def _natural_loops(blocks, reachable, dom):
    """head bid -> loop blocks; back edge needs dominance."""
    loops = defaultdict(set)
    for bid in reachable:
        for succ in blocks[bid].succs:
            if succ not in dom.get(bid, ()):
                continue
            body, stack = {succ}, [bid]
            while stack:
                node = stack.pop()
                if node not in body:
                    body.add(node)
                    stack.extend(p for p in blocks[node].preds
                                 if p in reachable)
            loops[succ] |= body
    return dict(loops)

def _live_out(blocks, dex):
    """bid -> registers read after the block before a rewrite."""
    use, defined = {}, {}
    for block in blocks:
        seen_use, seen_def = set(), set()
        for insn in block.insns:
            _shown, reads, writes = _reads_writes(insn, dex)
            seen_use |= reads - seen_def
            seen_def |= writes
        use[block.bid], defined[block.bid] = seen_use, seen_def
    live_in, live_out = ({b.bid: set() for b in blocks}
                         for _ in range(2))
    changed = True
    while changed:
        changed = False
        for block in reversed(blocks):
            out = set().union(*(live_in[s] for s in block.succs)) \
                if block.succs else set()
            inn = use[block.bid] | (out - defined[block.bid])
            if out != live_out[block.bid] or inn != live_in[block.bid]:
                live_out[block.bid], live_in[block.bid] = out, inn
                changed = True
    return live_out

class _Cleaner:
    """one block's statements with the safe cleanups: temp
    inlines, invoke+move-result and new+<init> merges."""
    def __init__(self, browser, m, dex, labels, blocks):
        self.browser, self.m, self.dex = browser, m, dex
        self.labels = labels
        self.live_out = _live_out(blocks, dex)
        # move-exception = try-catch, no handler edges here: a
        # temp might be read there, so inlining switches off
        self.no_inline = any(insn.op == 0x0D for block in blocks
                             for insn in block.insns)

    reg_name = lambda self, reg: self.labels.get(reg, f"v{reg}")
    _reg_fn = lambda self, subst: \
        lambda r: subst.get(r, self.reg_name(r))

    def _rhs(self, insn):
        stmt = self.browser._stmt(self.m, insn, self.dex, self.reg_name)[0]
        return stmt.split(" = ", 1)[1][:-1] \
            if " = " in stmt and stmt.endswith(";") else None

    def _new_init_pairs(self, insns):
        """{init index: new index} for new-instance + <init>
        with only pure const/move in between."""
        pairs = {}
        for i, insn in enumerate(insns):
            if insn.op != 0x22:            # new-instance
                continue
            dest = insn.a
            type_idx = insn.units[1] if len(insn.units) > 1 else -1
            type_desc = self.dex.types[type_idx] \
                if 0 <= type_idx < len(self.dex.types) else None
            for j in range(i + 1, min(len(insns), i + 9)):
                nxt = insns[j]
                if nxt.op in _CONST_OPS or nxt.op in _MOVE_OPS:
                    if _def_reg(nxt) == dest or _move_src(nxt) == dest:
                        break
                    continue
                if nxt.op not in (0x70, 0x76):   # invoke-direct
                    break
                idx, regs = invoke_regs(nxt)
                ref = self.dex.methods[idx] \
                    if idx < len(self.dex.methods) else None
                if not regs or regs[0] != dest or ref is None \
                        or ref.name != "<init>" \
                        or (type_desc is not None
                            and ref.owner != type_desc) \
                        or (j + 1 < len(insns) and insns[j + 1].op
                            in _MOVE_RESULT_OPS):
                    break          # not a clean <init>, keep raw
                pairs[j] = i
                break
        return pairs

    def _inline_plan(self, block, dropped):
        """{def index: use index}: one printed use in-block, no
        barrier before it, value not live after the block."""
        if self.no_inline:
            return {}
        insns, plan = block.insns, {}
        for i, insn in enumerate(insns):
            if i in dropped or (insn.op not in _CONST_OPS
                                and insn.op not in _MOVE_OPS):
                continue
            dest, src = _def_reg(insn), _move_src(insn)
            if dest is None or src == dest \
                    or dest in self.live_out[block.bid]:
                continue
            use = None
            for j in range(i + 1, len(insns)):
                shown, reads, writes = _reads_writes(insns[j], self.dex)
                if dest in reads:
                    # must print it, not eat it as a wide high
                    # half, nor write it; one use only
                    if use is not None or dest not in shown \
                            or dest in writes:
                        use = None
                        break
                    use = j
                    continue
                if dest in writes:
                    break          # redefined, later reads are new
                if use is None and (insns[j].op in _BARRIER_OPS
                                    or src in writes):
                    break
            if use is not None:
                plan[i] = use
        return plan

    def render_block(self, block):
        """fill block.lines / term_subst (terminator excluded)."""
        insns = block.insns
        term_at = len(insns) - 1 \
            if block.term in ("cond", "goto", "switch") else None
        pairs = self._new_init_pairs(insns)     # init idx -> new idx
        dropped = set(pairs.values())
        plan = self._inline_plan(block, dropped)
        dropped |= set(plan)
        # substitution at each use index, built in order so move
        # chains pick up the earlier temp's expression
        subst_at = defaultdict(dict)
        for i in sorted(plan):
            src = _move_src(insns[i])
            expr = subst_at.get(i, {}).get(src) if src is not None \
                else None
            expr = expr if expr is not None else self._rhs(insns[i])
            if expr is None:
                dropped.discard(i)
            else:
                subst_at[plan[i]][_def_reg(insns[i])] = expr
        lines, skip = [], False
        for i, insn in enumerate(insns):
            if i == term_at:
                block.term_subst = dict(subst_at.get(i, {}))
                break
            if skip or i in dropped:
                skip = False
                continue
            subst = subst_at.get(i, {})
            reg = self._reg_fn(subst)
            nxt = insns[i + 1] if i + 1 < len(insns) else None
            if i in pairs:
                lines.append(self._merged_new(insns[pairs[i]], insn,
                                              subst))
            elif (insn.op in INVOKE_OPS or insn.op in (0x24, 0x25)) \
                    and nxt is not None \
                    and nxt.op in _MOVE_RESULT_OPS:
                expr = self.browser._expr(insn, self.dex, reg)
                lines.append(f"{self.reg_name(nxt.a)} = {expr};")
                skip = True        # move-result, already folded in
            else:
                lines.extend(self.browser._stmt(self.m, insn,
                                                self.dex, reg))
        block.lines = lines

    def _merged_new(self, new_insn, init_insn, subst):
        type_idx = new_insn.units[1] if len(new_insn.units) > 1 else -1
        type_name = _esc(pretty_type(self.dex.types[type_idx])) \
            if 0 <= type_idx < len(self.dex.types) else f"type@{type_idx}"
        _all, shown = _invoke_arg_regs(init_insn, self.dex)
        reg = self._reg_fn(subst)
        args = [reg(r) for r in shown[1:]] if shown else []
        return (f"{self.reg_name(new_insn.a)} = "
                f"new {type_name}({', '.join(args)});")

    def condition(self, block, negated=False):
        insn, reg = block.last, self._reg_fn(block.term_subst)
        two = insn.op <= 0x37
        ops = ("==", "!=", "<", ">=", ">", "<=") if two else \
            ("== 0", "!= 0", "< 0", ">= 0", "> 0", "<= 0")
        idx = insn.op - (0x32 if two else 0x38)
        if negated:
            idx = (1, 0, 3, 2, 5, 4)[idx]
        if two:
            return f"{reg(insn.a & 0xF)} {ops[idx]} {reg(insn.a >> 4)}"
        return f"{reg(insn.a)} {ops[idx]}"


# node tree: ("line", text) ("label", bid) ("goto", bid)
# ("break",) ("continue",) ("if", cond, then, else_or_None)
# ("while", cond, body) ("loop", body) ("switch", ...)

class _Structurer:
    def __init__(self, browser, m, dex, cleaner, blocks):
        self.browser, self.m, self.dex = browser, m, dex
        self.cleaner, self.blocks = cleaner, blocks
        self.emitted, self.no_loop = set(), set()
        seen, stack = set(), [0]
        while stack:
            bid = stack.pop()
            if bid not in seen:
                seen.add(bid)
                stack.extend(blocks[bid].succs)
        self.reachable = seen
        self.structured = len(blocks) <= _MAX_BLOCKS
        if self.structured:
            dom = _flow_sets(
                sorted(self.reachable),
                lambda b: [p for p in blocks[b].preds
                           if p in self.reachable],
                0, self.reachable)
            self.ipdom = _postdominators(blocks, self.reachable)
            self.loops = _natural_loops(blocks, self.reachable, dom)
        else:
            self.ipdom, self.loops = {}, {}

    def _special(self, bid, ctx):
        """node for jumping to a loop head/exit, or None."""
        if not ctx or bid is None:
            return None
        head, exit_bid = ctx[-1]
        if bid == head:
            return ("continue",)
        if exit_bid is not None and bid == exit_bid:
            return ("break",)
        if any(bid in pair for pair in ctx[:-1]):
            return ("goto", bid)       # outer loop, no clean word
        return None

    def _end_node(self, end, join, ctx):
        if end is None or end == join:
            return []
        return [self._special(end, ctx) or ("goto", end)]

    def _raw_term(self, block):
        reg = self.cleaner._reg_fn(block.term_subst)
        return [("line", s) for s in
                self.browser._stmt(self.m, block.last, self.dex, reg)]

    def seq(self, start, stop, ctx, depth):
        """emit until stop/return/emitted jump -> (nodes, end)."""
        nodes, cur, first = [], start, True
        while cur is not None:
            if cur in stop:
                return nodes, cur
            special = self._special(cur, ctx) \
                if (not first or cur in self.emitted) else None
            if special is None and cur in self.emitted:
                special = ("goto", cur)
            if special is not None:
                return nodes + [special], None
            first = False
            if self.structured and cur in self.loops \
                    and cur not in self.no_loop and depth < _MAX_DEPTH \
                    and cur not in [h for h, _e in ctx]:
                got = self._try_loop(cur, stop, ctx, depth)
                if got is not None:
                    nodes.extend(got[0])
                    cur = got[1]
                    continue
                self.no_loop.add(cur)
            block = self.blocks[cur]
            self.emitted.add(cur)
            nodes += [("label", cur)] + \
                [("line", s) for s in block.lines]
            if block.term in ("return", "throw"):
                return nodes, None
            if block.term is None:
                cur = block.fall
                continue
            if block.term == "goto":
                if block.target is None:
                    return nodes + self._raw_term(block), None
                cur = block.target
                continue
            handler = self._cond if block.term == "cond" \
                else self._switch
            extra, cur, end, done = handler(block, stop, ctx, depth)
            nodes.extend(extra)
            if done:
                return nodes, end
        return nodes, None

    def _cond(self, block, stop, ctx, depth):
        """-> (nodes, next_bid, end_bid, done)"""
        target, fall = block.target, block.fall
        cond = self.cleaner.condition(block)
        neg = self.cleaner.condition(block, negated=True)
        if not self.structured or depth >= _MAX_DEPTH \
                or target is None or fall is None or target == fall:
            # fall None: false drops off the end, target prints
            # later under its label
            return self._raw_term(block), fall, None, fall is None
        # a side that is a loop head/exit or already printed
        # becomes continue/break/goto, no region to structure
        exit_t = self._special(target, ctx) or \
            (("goto", target) if target in self.emitted else None)
        exit_f = self._special(fall, ctx) or \
            (("goto", fall) if fall in self.emitted else None)
        if exit_t is not None and exit_f is not None:
            node = ("if", cond, [exit_t], [exit_f])
            return [node], None, None, True
        if exit_t is not None:
            return [("if", cond, [exit_t], None)], fall, None, False
        if exit_f is not None:
            return [("if", neg, [exit_f], None)], target, None, False
        join = self.ipdom.get(block.bid)
        if join == block.bid:
            return self._raw_term(block), fall, None, False
        branch_stop = set(stop) | ({join} if join is not None
                                   else set()) | \
            {b for pair in ctx for b in pair if b is not None}
        # one side is the join / leaves the region straight
        # away: single-branch if, no else needed
        for side, other, text in ((target, fall, cond),
                                  (fall, target, neg)):
            if (join is not None and other == join) or \
                    (other in stop and side not in stop):
                body, end = self.seq(side, branch_stop, ctx, depth + 1)
                body += self._end_node(end, other, ctx)
                return [("if", text, body, None)], other, None, False
        then, end_t = self.seq(target, branch_stop, ctx, depth + 1)
        other, end_f = self.seq(fall, branch_stop, ctx, depth + 1)
        if join is not None:
            then += self._end_node(end_t, join, ctx)
            other += self._end_node(end_f, join, ctx)
            return [("if", cond, then, other)], join, None, False
        # both sides exit, or one flows to a stop block
        ends = [e for e in (end_t, end_f) if e is not None]
        if not ends:
            return [("if", cond, then, other)], None, None, True
        if len(set(ends)) > 1:
            other += self._end_node(end_f, end_t, ctx)
        return [("if", cond, then, other)], ends[0], None, False

    def _case_body(self, target, stop, join, others, ctx, depth):
        if target == join:
            return [("break",)]
        special = self._special(target, ctx)
        if special is not None:
            return [special]
        if target in self.emitted or target in stop:
            return [("goto", target)]
        body, end = self.seq(target, stop, ctx, depth + 1)
        if end is None:
            return body
        if end == join:
            return body + [("break",)]
        if end in others:
            return body + [("line", "// fallthrough")]
        return body + self._end_node(end, join, ctx)

    def _switch(self, block, stop, ctx, depth):
        fall = block.fall
        if not self.structured or depth >= _MAX_DEPTH \
                or not block.cases or fall is None \
                or any(t is None for _k, t in block.cases):
            return self._raw_term(block), fall, None, fall is None
        join = self.ipdom.get(block.bid)
        if join == block.bid:
            return self._raw_term(block), fall, None, False
        groups = defaultdict(list)
        for key, target in block.cases:
            groups[target].append(key)
        order, targets = list(groups), set(groups)
        default = fall
        if fall in groups:
            groups[fall].append("default")
            default = None
        elif fall == join:
            default = None
        base_stop = set(stop) | ({join} if join is not None
                                 else set()) | \
            {b for pair in ctx for b in pair if b is not None}
        entries = [(groups[t], self._case_body(
            t, base_stop | (targets - {t}) | {fall}, join,
            targets | {fall}, ctx, depth)) for t in order]
        default_body = self._case_body(
            default, base_stop | targets, join,
            targets | {fall}, ctx, depth) \
            if default is not None else None
        node = ("switch", self.cleaner._reg_fn(block.term_subst)
                (block.last.a),
                entries, default_body)
        return [node], join, None, join is None

    def _try_loop(self, head, stop, ctx, depth):
        """-> (nodes, exit_bid) or None for goto fallback when
        break would not say where it lands (several exits)."""
        body_blocks = self.loops[head]
        exits = {succ for bid in body_blocks
                  for succ in self.blocks[bid].succs
                  if succ not in body_blocks}
        if len(exits) > 1:
            return None
        exit_bid = exits.pop() if exits else None
        block, inner = self.blocks[head], ctx + ((head, exit_bid),)

        def finish(body, end, join, ctx_):
            if end is not None and end == exit_bid:
                body.append(("break",))
            elif end is not None and end != join:
                body += self._end_node(end, join, ctx_)
            if body and body[-1] == ("continue",):
                body.pop()
            return body
        # while: header is just the condition, one side stays in
        if block.term == "cond" and not block.lines \
                and exit_bid is not None and block.target is not None \
                and block.fall is not None and block.target != block.fall \
                and {block.target, block.fall} - body_blocks == {exit_bid}:
            inside = block.target if block.target in body_blocks \
                else block.fall
            cond = self.cleaner.condition(
                block, negated=inside == block.fall)
            self.emitted.add(head)
            if inside == head:
                body = []
            else:
                body, end = self.seq(inside, set(stop) | {head,
                                     exit_bid}, inner, depth + 1)
                body = finish(body, end, head, inner)
            return [("label", head), ("while", cond, body)], exit_bid
        # generic loop: header statements run every round, the
        # exit test becomes if (...) break; inside
        stop_inner = set(stop) | ({exit_bid} if exit_bid is not None
                                  else set())
        body, end = self.seq(head, stop_inner, inner, depth + 1)
        return [("loop", finish(body, end, exit_bid, ctx))], exit_bid

def _render(nodes, blocks, indent=1):
    # labels print only for blocks some goto/raw line points at
    by_pc = {b.pc: b.bid for b in blocks}
    found = set()
    def walk(items):
        # generic over node shapes: child lists are node lists
        # (switch entries are (keys, body), body is the list)
        for node in items:
            if not isinstance(node, tuple) or not node:
                continue
            if node[0] == "goto":
                found.add(node[1])
            elif node[0] == "line":
                found.update(by_pc[int(x, 16)] for x in
                             re.findall(r"L_([0-9a-f]+)", node[1])
                             if int(x, 16) in by_pc)
            for part in node[1:]:
                if isinstance(part, list):
                    walk(part)

    walk(nodes)
    labels, lines = found, []
    def emit(items, level):
        pad = "    " * level
        for node in items:
            kind = node[0]
            if kind == "label":
                if node[1] in labels:
                    lines.append(f"{pad}{_label(blocks[node[1]].pc)}:")
            elif kind in ("line", "goto", "break", "continue"):
                text = node[1] if kind == "line" else \
                    f"goto {_label(blocks[node[1]].pc)};" \
                    if kind == "goto" else f"{kind};"
                lines.append(pad + text)
            elif kind in ("if", "while", "loop"):
                head = f"{kind} ({node[1]})" if kind != "loop" \
                    else "loop"
                lines.append(f"{pad}{head} {{")
                emit(node[1] if kind == "loop" else node[2],
                     level + 1)
                if kind == "if" and node[3] is not None:
                    lines.append(f"{pad}}} else {{")
                    emit(node[3], level + 1)
                lines.append(f"{pad}}}")
            elif kind == "switch":
                lines.append(f"{pad}switch ({node[1]}) {{")
                for keys, body in node[2]:
                    for key in keys:
                        lines.append(f"{pad}    "
                                     + ("default:" if key == "default"
                                        else f"case {key}:"))
                    emit(body, level + 2)
                if node[3] is not None:
                    lines.append(f"{pad}    default:")
                    emit(node[3], level + 2)
                lines.append(f"{pad}}}")

    emit(nodes, indent)
    return lines

def _header(m, params, ret):
    """(register -> this/p0..., java-style signature)"""
    labels = {}
    types = ([] if m.is_static else [m.ref.owner]) + list(params)
    names = ([] if m.is_static else ["this"]) + \
        [f"p{i}" for i in range(len(params))]
    reg = m.registers - m.ins if m.registers and m.ins else -1
    for name, desc in zip(names, types) if reg >= 0 else ():
        if 0 <= reg < m.registers:
            labels.setdefault(reg, name)
            if desc in ("J", "D") and reg + 1 < m.registers:
                labels.setdefault(reg + 1, name)
        reg += 2 if desc in ("J", "D") else 1
    flags = " ".join(access_flags(m.access))
    args = ", ".join(f"{_esc(pretty_type(t))} p{i}"
                     for i, t in enumerate(params))
    owner = _esc(pretty_type(m.ref.owner))
    if m.ref.name == "<init>":
        sig = f"{owner}.{owner.rsplit('.', 1)[-1]}({args})"
    elif m.ref.name == "<clinit>":
        sig = f"{owner}.<clinit>({args})"
    else:
        sig = f"{_esc(pretty_type(ret))} {owner}." \
            f"{_esc(m.ref.name)}({args})"
    return labels, f"{flags} {sig}" if flags else sig

def decompile_method(browser, m, dex):
    """one defined method -> structured pseudocode text.
    odd bytecode shapes degrade to goto+label lines."""
    params, ret = parse_proto(m.ref.proto)
    labels, sig = _header(m, params, ret)
    lines = ["// structured pseudocode: if/while/switch where clear,",
             "// goto+label fallback where not. not jadx output, "
             "try-catch is not restored,",
             "// registers are reused as the bytecode says."]
    if labels:
        lines.append("// " + ", ".join(
            f"v{r} = {labels[r]}" for r in sorted(labels)))
    decoded = browser._decoded(m)
    if not decoded:
        why = "abstract" if m.access & 0x400 else \
            "native" if m.access & 0x100 else "empty"
        return "\n".join(lines + [sig + ";", f"// no code ({why})"])
    lines.append(sig + " {")
    blocks = _build_blocks(m, decoded)
    cleaner = _Cleaner(browser, m, dex, labels, blocks)
    for block in blocks:
        cleaner.render_block(block)
    structurer = _Structurer(browser, m, dex, cleaner, blocks)
    nodes, _end = structurer.seq(0, set(), (), 0)
    # unreached blocks (dead code, handlers) still get printed
    for block in blocks:
        if block.bid in structurer.emitted:
            continue
        if block.bid not in structurer.reachable:
            nodes.append(("line", "// not reached from the entry block"))
        extra, _end = structurer.seq(block.bid, set(), (), 0)
        nodes.extend(extra)
        if block.bid not in structurer.emitted:
            # seq refused it somehow, print raw rather than lose it
            structurer.emitted.add(block.bid)
            nodes += [("label", block.bid)] + \
                [("line", s) for s in block.lines]
            if block.term in ("cond", "goto", "switch"):
                nodes.extend(structurer._raw_term(block))
    lines.extend(_render(nodes, blocks))
    if len(lines) > _MAX_LINES:
        lines = lines[:_MAX_LINES] + [f"    // ... truncated, "
                                      f"{len(lines) - _MAX_LINES} "
                                      "more lines"]
    lines.append("}")
    return "\n".join(lines)
