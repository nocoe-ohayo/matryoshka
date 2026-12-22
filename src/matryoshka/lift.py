"""native pseudo-c lifting, arm64 + x86-64, zero deps.

disasm.py decodes, build_cfg blocks it up, this turns the blocks
into c-shaped text: arithmetic becomes assignments, cmp+branch
becomes if/while where the cfg shape allows it, calls get the
argument registers that were just written, adrp+add and lea fold
into one address, a string address becomes the string.

it is not a decompiler. no types, no locals recovery, registers
stay registers, argument counts are guessed from which abi
registers were written right before the call, and anything the
lifter does not understand stays in the output as asm("...") so
nothing silently disappears. stats say how much lifted vs fell
back, coverage_pct is that ratio, no rounding up.

structuring is the simple kind: basic blocks, a post-dominator
merge point for if/else, back edges for while / do-while, and
goto + label for everything else (jump tables, indirect branches
stay asm). expression propagation is intra-block only and
conservative: a mov immediate / address computation is inlined
only when the register is read once before being rewritten, and
never across a call.

lift_target feeds itself strings now. it scans the string-ish
sections (.rodata, __cstring/__const, .rdata, utf16le too) at
their virtual addresses, so lea/adrp+add of a format string
comes out as the literal instead of a hex number nobody can
read. a second pass takes the hex constants still left in the
pseudocode and reads a c string at exactly that address, which
catches suffix references (into the middle of a longer string),
the empty string, and strings in sections the scan skipped.
that second pass is a guess with a shape check (mapped, not
metadata, printable, nul-terminated), a plain integer that
happens to point at string bytes would still turn into a
literal. caller-passed strings/symbols merge on top and win.
"""

from __future__ import annotations

import io
import re
import sys
import zipfile
from pathlib import Path

from .disasm import (DisasmError, _norm_arch, _sniff, _zip_target,
                     build_cfg, disassemble_target)

__all__ = ["lift_function", "lift_target"]

# caps so a huge window cannot blow up output or the structurer
_MAX_INSNS = 4000
_MAX_LINES = 2500

_ARM_ARG_REGS = [f"x{i}" for i in range(8)]
_X86_ARG_REGS = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
# caller-saved sets, for clearing what a call clobbers
_ARM_CALLER_SAVED = {f"x{i}" for i in range(19)} | {"x30"}
_X86_CALLER_SAVED = {"rax", "rcx", "rdx", "rsi", "rdi",
                     "r8", "r9", "r10", "r11"}

_IDENT_RE = re.compile(r"[^A-Za-z0-9_]")
_IMM_RE = re.compile(r"^#?(-?0x[0-9a-fA-F]+|-?\d+)$")
_ARM_REG_RE = re.compile(
    r"^(?:[xwqsdvbp]\d+(?:\.\w+)?(?:\[\d+\])?|sp|wsp|xzr|wzr|pc)$")
_X86_SUBREG = {}
for _names, _full in (
        (["al", "ax", "eax"], "rax"), (["cl", "cx", "ecx"], "rcx"),
        (["dl", "dx", "edx"], "rdx"), (["bl", "bx", "ebx"], "rbx"),
        (["spl", "sp", "esp"], "rsp"), (["bpl", "bp", "ebp"], "rbp"),
        (["sil", "si", "esi"], "rsi"), (["dil", "di", "edi"], "rdi")):
    for _n in _names:
        _X86_SUBREG[_n] = _full
for _i in range(8, 16):
    for _suf in ("b", "w", "d"):
        _X86_SUBREG[f"r{_i}{_suf}"] = f"r{_i}"
_X86_REGS = set(_X86_SUBREG) | {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "rip",
    "ah", "bh", "ch", "dh", "eip",
} | {f"r{i}" for i in range(8, 16)}
_X86_VEC_RE = re.compile(r"^(?:xmm|ymm|zmm|mm|st)\d*$")


def _ident(name, fallback="sub_0"):
    """make a symbol safe to print as a c identifier"""
    name = str(name).strip()
    if name.endswith("@plt"):
        name = name[:-4]
    name = _IDENT_RE.sub("_", name)
    if not name:
        return fallback
    if name[0].isdigit():
        name = "_" + name
    return name


def _quote(text):
    """c string literal, capped so one blob cannot flood output"""
    text = str(text)
    suffix = ""
    if len(text) > 80:
        text, suffix = text[:80], " /* ... */"
    out = []
    for ch in text:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\r":
            out.append("\\r")
        elif 32 <= ord(ch) < 127:
            out.append(ch)
        else:
            out.append(f"\\x{ord(ch) & 0xFF:02x}")
    return '"' + "".join(out) + '"' + suffix


def _fmt_imm(v):
    if -16 <= v <= 16:
        return str(v)
    if v < 0:
        return f"-0x{-v:x}"
    return f"0x{v:x}"


def _parse_imm(text):
    m = _IMM_RE.match(text.strip())
    if not m:
        return None
    try:
        return int(m.group(1), 0)
    except ValueError:
        return None


def _split_ops(operands):
    """split operands on top-level commas, drop the annotations
    disassemble_target / rip-relative decoding append"""
    ops = (operands or "").strip()
    ops = re.sub(r"\s+<[^>]*>$", "", ops)
    ops = re.sub(r"\s+#\s+0x[0-9a-fA-F]+$", "", ops)
    if not ops:
        return []
    out, depth, cur = [], 0, ""
    for ch in ops:
        if ch in "[{(":
            depth += 1
        elif ch in "]})":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def _is_reg(text, arch):
    text = text.strip()
    if arch == "arm64":
        m = re.match(r"^[xwqsdvbp](\d+)", text)
        if m and int(m.group(1)) > 31:
            return False
        return bool(_ARM_REG_RE.match(text))
    return text in _X86_REGS or bool(_X86_VEC_RE.match(text))


def _canon_reg(text, arch):
    """one name per register slot: w0/eax/al all become x0/rax.
    width is lost, that is the pseudo part, but it keeps call
    args and the return register recognisable."""
    text = text.strip()
    if arch == "arm64":
        if text in ("wzr", "xzr"):
            return "xzr"
        if text == "wsp":
            return "sp"
        m = re.match(r"^[xw](\d+)$", text)
        if m:
            return f"x{m.group(1)}"
        return text
    if text == "eip":
        return "rip"
    return _X86_SUBREG.get(text, text)


def _reg_width(text, arch):
    """operand width in bits, for constant folding wrap"""
    text = text.strip()
    if arch == "arm64":
        return 32 if text.startswith("w") and text != "wsp" else 64
    if text in ("al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil") \
            or re.match(r"^r\d+b$", text):
        return 8
    if text in ("ax", "cx", "dx", "bx", "sp", "bp", "si", "di") \
            or re.match(r"^r\d+w$", text):
        return 16
    if text in ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi",
                "edi") or re.match(r"^r\d+d$", text):
        return 32
    return 64


def _wrap(v, bits):
    v &= (1 << bits) - 1
    # keep small negatives readable, huge values stay hex
    if bits == 64 and v >= (1 << 63) and v >= (1 << 64) - 0x10000:
        return v - (1 << 64)
    return v


def _paren(expr):
    if " " in expr and not expr.startswith(('"', "(", "*")):
        return f"({expr})"
    return expr


def _norm_addr_map(mapping):
    out = {}
    if not mapping:
        return out
    for key, val in dict(mapping).items():
        try:
            addr = key if isinstance(key, int) else int(str(key), 0)
        except (TypeError, ValueError):
            continue
        out[addr] = str(val)
    return out


# condition codes. flags state is (lhs, rhs, mode): mode cmp is
# lhs compared against rhs, result is lhs is the computed value
# compared against zero, logic is result with overflow cleared
# (test/and/or/xor), which makes signed cc mean sign of result.
_ARM_CC_INV = {"eq": "ne", "ne": "eq", "cs": "cc", "cc": "cs",
               "hs": "lo", "lo": "hs", "mi": "pl", "pl": "mi",
               "vs": "vc", "vc": "vs", "hi": "ls", "ls": "hi",
               "ge": "lt", "lt": "ge", "gt": "le", "le": "gt",
               "al": "nv", "nv": "al"}
_X86_CC_INV = {"e": "ne", "ne": "e", "z": "nz", "nz": "z",
               "b": "ae", "ae": "b", "be": "a", "a": "be",
               "l": "ge", "ge": "l", "le": "g", "g": "le",
               "s": "ns", "ns": "s", "o": "no", "no": "o",
               "p": "np", "np": "p", "c": "nc", "nc": "c"}


def _cond_expr(cc, flags, arch):
    """c condition for cc given flags state, or None if the
    condition has no honest c spelling (overflow, parity)"""
    if cc in ("al",):
        return "1"
    if cc in ("nv",):
        return "0"
    if flags is None:
        return None
    lhs, rhs, mode = flags
    if mode in ("result", "logic"):
        rhs = "0"
    if cc in ("eq", "e", "z"):
        return f"{_paren(lhs)} == {_paren(rhs)}"
    if cc in ("ne", "nz"):
        return f"{_paren(lhs)} != {_paren(rhs)}"
    if cc in ("mi", "s"):
        # sign of lhs-rhs, or of the result itself
        if mode == "cmp":
            return f"{_paren(lhs)} < {_paren(rhs)}"
        return f"{_paren(lhs)} < 0"
    if cc in ("pl", "ns"):
        if mode == "cmp":
            return f"{_paren(lhs)} >= {_paren(rhs)}"
        return f"{_paren(lhs)} >= 0"
    if mode == "result":
        # adds/cmn/inc: overflow makes signed cc not just sign
        return None
    if mode == "logic":
        # overflow cleared: lt/le/gt/ge collapse to sign tests,
        # unsigned cc collapse to carry=0 facts
        return {"lt": f"{_paren(lhs)} < 0",
                "l": f"{_paren(lhs)} < 0",
                "le": f"{_paren(lhs)} <= 0",
                "gt": f"{_paren(lhs)} > 0",
                "g": f"{_paren(lhs)} > 0",
                "ge": f"{_paren(lhs)} >= 0"}.get(cc)
    op = {"lt": "<", "l": "<", "le": "<=", "gt": ">", "g": ">",
          "ge": ">="}.get(cc)
    if op:
        return f"{_paren(lhs)} {op} {_paren(rhs)}"
    op = {"cc": "<", "lo": "<", "b": "<", "c": "<",
          "cs": ">=", "hs": ">=", "ae": ">=", "nc": ">=",
          "hi": ">", "a": ">", "ls": "<=", "be": "<="}.get(cc)
    if op:
        return (f"(unsigned long){_paren(lhs)} {op} "
                f"(unsigned long){_paren(rhs)}")
    return None


def _cond_pair(cc, flags, arch):
    """(condition, negated condition) for a branch cc"""
    inv = (_ARM_CC_INV if arch == "arm64" else _X86_CC_INV).get(cc)
    cond = _cond_expr(cc, flags, arch)
    neg = _cond_expr(inv, flags, arch) if inv else None
    if cond is None:
        cond = f"cond_{cc}"
    if neg is None:
        neg = f"!cond_{cc}"
    return cond, neg, _cond_expr(cc, flags, arch) is not None


# ------------------------------------------------------------ one block

# arm mnemonics whose first operand is written (rest are read)
_ARM_DEST = {
    "mov", "movz", "movk", "movn", "adr", "adrp", "add", "adds",
    "sub", "subs", "and", "ands", "orr", "eor", "mul", "madd",
    "msub", "sdiv", "udiv", "lsl", "lsr", "asr", "neg", "mvn",
    "sxtb", "sxth", "sxtw", "uxtb", "uxth", "uxtw", "clz", "cls",
    "rev", "rev16", "rev32", "rbit", "csel", "csinc", "csinv",
    "csneg", "cset", "csetm", "cinc", "cinv", "cneg", "mrs",
    "fmov", "fadd", "fsub", "fmul", "fdiv", "fabs", "fneg",
    "fsqrt", "scvtf", "ucvtf", "fcvtzs", "fcvtzu", "fcvt",
    "smull", "umull", "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh",
    "ldrsw", "ldur", "ldurb", "ldurh", "ldursb", "ldursh",
    "ldursw", "ldtr", "ldtrb", "ldtrh", "ldarb", "ldarh", "ldar",
    "ldaxr", "ldxr", "ldapr", "ldaprb", "ldaprh",
}
_X86_WRITE_ONLY = {"mov", "lea", "movzx", "movsx", "movsxd", "pop",
                   "movaps", "movups", "movdqa", "movdqu", "movss",
                   "movsd", "movq", "movd"}
_X86_DEST_RW = {"add", "sub", "and", "or", "xor", "imul", "shl",
                "shr", "sar", "rol", "ror", "inc", "dec", "neg",
                "not", "xchg", "adc", "sbb", "addss", "addsd",
                "subss", "subsd", "mulss", "mulsd", "divss",
                "divsd", "xorps", "pxor", "andps", "orps"}


def _base_mnemonic(insn):
    m = insn.get("mnemonic", "")
    for prefix in ("lock ", "rep ", "repne ", "repe "):
        if m.startswith(prefix):
            return m[len(prefix):], prefix.strip()
    return m, None


def _regs_in(text, arch):
    out = set()
    for tok in re.findall(r"(?<![0-9A-Za-z_])[A-Za-z_]"
                          r"[A-Za-z0-9_.]*", text or ""):
        if _is_reg(tok, arch):
            out.add(_canon_reg(tok, arch))
    return out


class _Block:
    """lift one basic block: statements plus a terminator the
    structurer places. env holds simple definitions (immediate,
    address, copy, lea) that may still be inlined."""

    def __init__(self, insns, arch, symbols, strings, arg_regs,
                 return_reg, incoming_flags=None,
                 return_written_before=False):
        self.insns = insns
        self.arch = arch
        self.symbols = symbols
        self.strings = strings
        self.arg_regs = arg_regs
        self.return_reg = return_reg
        self.stmts = []
        self.lifted = 0
        self.fallback = 0
        self.env = {}          # reg -> {expr,value,addr,pending}
        self.written = set()   # regs written since block start/call
        self.flags = incoming_flags
        self.flag_insn = None  # pure cmp/test waiting to be used
        self.flag_used = True
        self.return_written_before = return_written_before
        self.terminator = {"kind": "fallthrough"}
        self.rw = [self._rw(i) for i in insns]

    # -- bookkeeping ------------------------------------------------

    def _mark(self, lifted=True):
        if lifted:
            self.lifted += 1
        else:
            self.fallback += 1

    def _rw(self, insn):
        """approx (reads, writes) canonical regs, for use counts"""
        m, _ = _base_mnemonic(insn)
        ops = _split_ops(insn.get("operands", ""))
        reads = _regs_in(insn.get("operands", ""), self.arch)
        writes = set()
        cat = insn.get("category")
        if cat == "call":
            reads |= set(self.arg_regs)
            writes = {self.return_reg}
            return reads, writes
        if cat == "ret":
            return {self.return_reg}, set()
        if self.arch == "arm64":
            if m in ("ldp", "ldpsw") and len(ops) >= 2:
                writes = {_canon_reg(o, self.arch) for o in ops[:2]
                          if _is_reg(o, self.arch)}
                reads -= writes
            elif m in _ARM_DEST and ops and _is_reg(ops[0], self.arch):
                writes = {_canon_reg(ops[0], self.arch)}
                # dest reg may also appear as a source later in ops
                if not any(_canon_reg(o, self.arch) in writes
                           for o in ops[1:] if _is_reg(o, self.arch)):
                    reads -= writes
            if m in ("stp", "stnp"):
                reads |= {_canon_reg(o, self.arch) for o in ops[:2]
                          if _is_reg(o, self.arch)}
        else:
            if m.startswith("set") and ops and _is_reg(ops[0], self.arch):
                writes = {_canon_reg(ops[0], self.arch)}
                reads -= writes
            elif m.startswith("cmov") and ops \
                    and _is_reg(ops[0], self.arch):
                writes = {_canon_reg(ops[0], self.arch)}
            elif m in _X86_WRITE_ONLY and ops \
                    and _is_reg(ops[0], self.arch):
                writes = {_canon_reg(ops[0], self.arch)}
                if not any(_canon_reg(o, self.arch) in writes
                           for o in ops[1:] if _is_reg(o, self.arch)):
                    reads -= writes
            elif m in _X86_DEST_RW and ops \
                    and _is_reg(ops[0], self.arch):
                writes = {_canon_reg(ops[0], self.arch)}
            if m in ("mul", "div", "idiv", "imul") and len(ops) == 1:
                reads |= {"rax", "rdx"}
                writes |= {"rax", "rdx"}
            if m in ("shl", "shr", "sar", "rol", "ror") \
                    and len(ops) > 1 and ops[1] == "cl":
                reads.add("rcx")
            if m == "loop":
                reads.add("rcx")
                writes.add("rcx")
        # writeback / push / pop touch the stack pointer
        if m in ("push", "pop", "leave") or \
                (insn.get("operands", "").rstrip().endswith("!")
                 or "], #" in insn.get("operands", "")):
            sp = "sp" if self.arch == "arm64" else "rsp"
            reads.add(sp)
            writes.add(sp)
        return reads, writes

    def _future_uses(self, idx, reg):
        """reads of reg later in this block, before a rewrite"""
        count = 0
        caller_saved = _ARM_CALLER_SAVED if self.arch == "arm64" \
            else _X86_CALLER_SAVED
        for j in range(idx + 1, len(self.insns)):
            reads, writes = self.rw[j]
            if reg in reads:
                count += 1
                if count > 1:
                    return count
            if reg in writes:
                break
            if self.insns[j].get("category") == "call" \
                    and reg in caller_saved:
                # arg regs are read by this call (counted above)
                # and clobbered by it, later reads are a new value
                break
            if self.insns[j].get("category") in ("branch", "ret"):
                break
        return count

    def _addr_expr(self, addr):
        if addr in self.strings:
            return _quote(self.strings[addr])
        if addr in self.symbols:
            return _ident(self.symbols[addr])
        return f"0x{addr & 0xFFFFFFFFFFFFFFFF:x}"

    def _flush_pending(self, keep=()):
        for reg in list(self.env):
            entry = self.env[reg]
            if entry["pending"] and reg not in keep:
                self.stmts.append(f"{reg} = {entry['expr']};")
                entry["pending"] = False

    def _flush_dependents(self, reg):
        # pending copies of reg must be written out before reg
        # changes, or inlining them later would read the new value
        for other, entry in list(self.env.items()):
            if other != reg and entry["pending"] and \
                    re.search(rf"\b{re.escape(reg)}\b", entry["expr"]):
                self.stmts.append(f"{other} = {entry['expr']};")
                entry["pending"] = False

    def _flush_regs(self, *regs):
        for reg in regs:
            entry = self.env.get(reg)
            if entry is not None and entry["pending"]:
                self.stmts.append(f"{reg} = {entry['expr']};")
                entry["pending"] = False
            self._flush_dependents(reg)

    def _def_reg(self, reg, expr, idx, simple=False, value=None,
                 addr=None, force_emit=False):
        if reg == "xzr":
            return
        self._flush_dependents(reg)
        if simple and not force_emit \
                and self._future_uses(idx, reg) <= 1:
            self.env[reg] = {"expr": expr, "value": value,
                             "addr": addr, "pending": True}
        else:
            self.stmts.append(f"{reg} = {expr};")
            if simple:
                self.env[reg] = {"expr": expr, "value": value,
                                 "addr": addr, "pending": False}
            else:
                self.env.pop(reg, None)
        self.written.add(reg)

    def _resolve_reg(self, reg):
        """(expr, value, addr) reading reg, inlining a pending
        single-use definition"""
        if reg == "xzr":
            return "0", 0, None
        entry = self.env.get(reg)
        if entry is None:
            return reg, None, None
        if entry["pending"]:
            del self.env[reg]
            return entry["expr"], entry["value"], entry["addr"]
        return reg, entry["value"], entry["addr"]

    def _set_flags(self, flags, insn=None, pure=False):
        self._comment_unused_flags()
        self.flags = flags
        self.flag_insn = insn if pure else None
        self.flag_used = not pure

    def _comment_unused_flags(self):
        # a cmp nobody branched on still happened, leave a trace
        if self.flag_insn is not None and not self.flag_used:
            self.stmts.append(f"/* {self.flag_insn['text']} */")
        self.flag_insn = None
        self.flag_used = True

    def _asm(self, insn):
        self._comment_unused_flags()
        self._flush_pending()
        text = insn["text"].replace("\\", "\\\\").replace('"', '\\"')
        self.stmts.append(f'asm("{text}");')
        self.env.clear()
        self.written.clear()
        self.flags = None
        self._mark(lifted=False)

    # -- operand expressions -----------------------------------------

    def _operand(self, op, insn=None):
        """(expr, value, addr) for a reg / immediate / mem operand"""
        op = op.strip()
        if _is_reg(op, self.arch):
            return self._resolve_reg(_canon_reg(op, self.arch))
        imm = _parse_imm(op)
        if imm is not None:
            return _fmt_imm(imm), imm, None
        if "[" in op:
            return self._mem_expr(op, insn), None, None
        return op, None, None

    def _mem_parts(self, op):
        """(cast, inner) for a memory operand"""
        cast = None
        m = re.match(r"^(byte|word|dword|qword|xmmword|ymmword) "
                     r"ptr (.+)$", op.strip())
        if m:
            cast = {"byte": "uint8_t", "word": "uint16_t",
                    "dword": "uint32_t", "qword": "uint64_t"}.get(
                        m.group(1))
            op = m.group(2)
        inner = op[op.index("[") + 1:op.rindex("]")]
        return cast, inner.strip()

    def _mem_addr(self, op, insn=None):
        """address expression inside a memory operand"""
        _, inner = self._mem_parts(op)
        if self.arch == "arm64":
            return self._arm_mem_addr(inner)
        return self._x86_mem_addr(inner, insn)

    def _mem_expr(self, op, insn=None, cast=None):
        own_cast, inner = self._mem_parts(op)
        cast = cast or own_cast
        if self.arch == "x86_64":
            seg = re.match(r"^(fs|gs):(-?0x[0-9a-fA-F]+|\d+)$",
                           inner)
            if seg:
                fn = "__readfsqword" if seg.group(1) == "fs" \
                    else "__readgsqword"
                return f"{fn}({seg.group(2)})"
        addr = self._mem_addr(op, insn)
        if cast:
            return f"*({cast} *)({addr})"
        return f"*({addr})"

    def _arm_mem_addr(self, inner):
        parts = _split_ops(inner)
        if not parts:
            return "0"
        base = parts[0]
        base_expr, base_val, base_addr = (self._resolve_reg(
            _canon_reg(base, self.arch)) if _is_reg(base, self.arch)
            else (base, None, None))
        if len(parts) == 1:
            return base_expr
        # offset: immediate, or register with shift/extend tail
        off = _parse_imm(parts[1])
        if off is not None:
            if base_addr is not None:
                return self._addr_expr(base_addr + off)
            if base_val is not None:
                return _fmt_imm(base_val + off)
            if off == 0:
                return base_expr
            sign = "+" if off > 0 else "-"
            return f"{_paren(base_expr)} {sign} {_fmt_imm(abs(off))}"
        if _is_reg(parts[1], self.arch):
            expr, _, _ = self._resolve_reg(
                _canon_reg(parts[1], self.arch))
            if len(parts) > 2:
                expr = self._shift_tail(expr, parts[1], parts[2])
            return f"{_paren(base_expr)} + {_paren(expr)}"
        return f"{_paren(base_expr)} + {parts[1]}"

    def _shift_tail(self, expr, reg_op, tail):
        """arm shifted/extended register tail: lsl #3, uxtw #2"""
        bits = tail.split()
        kind = bits[0]
        amount = _parse_imm(bits[1]) if len(bits) > 1 else 0
        if kind in ("lsl", "lsr", "asr"):
            op = {"lsl": "<<", "lsr": ">>", "asr": ">>"}[kind]
            return f"{_paren(expr)} {op} {amount or 0}"
        cast = {"uxtb": "uint8_t", "uxth": "uint16_t",
                "uxtw": "uint32_t", "sxtb": "int8_t",
                "sxth": "int16_t", "sxtw": "int32_t"}.get(kind)
        if cast:
            expr = f"({cast}){_paren(expr)}"
            if amount:
                expr = f"{expr} << {amount}"
            return expr
        return expr

    def _x86_mem_addr(self, inner, insn=None):
        # rip-relative: branch_target is the final address
        if re.search(r"\brip\b", inner) and insn is not None \
                and insn.get("branch_target") is not None:
            return self._addr_expr(insn["branch_target"])
        inner = re.sub(r"^(?:cs|ds|ss|es):", "", inner)
        terms = re.findall(r"[+-]?[^+-]+", inner)
        pieces = []  # (sign, expr)
        const = 0
        for term in terms:
            term = term.strip()
            sign = 1
            if term.startswith("+"):
                term = term[1:].strip()
            elif term.startswith("-"):
                sign, term = -1, term[1:].strip()
            if "*" in term:
                reg, _, scale = term.partition("*")
                reg = reg.strip()
                if _is_reg(reg, self.arch):
                    expr, val, _ = self._resolve_reg(
                        _canon_reg(reg, self.arch))
                    s = _parse_imm(scale.strip()) or 1
                    if val is not None:
                        const += sign * val * s
                    else:
                        pieces.append((sign, f"{_paren(expr)} * {s}"))
                    continue
            if _is_reg(term, self.arch):
                expr, val, addr = self._resolve_reg(
                    _canon_reg(term, self.arch))
                if addr is not None and sign > 0 and not pieces:
                    pieces.append((1, self._addr_expr(addr)))
                elif val is not None:
                    const += sign * val
                else:
                    pieces.append((sign, expr))
                continue
            imm = _parse_imm(term)
            if imm is not None:
                const += sign * imm
            else:
                pieces.append((sign, term))
        if const or not pieces:
            pieces.append((1 if const >= 0 else -1, _fmt_imm(abs(const))))
        out = ""
        for sign, expr in pieces:
            if not out:
                out = expr if sign > 0 else f"-{_paren(expr)}"
            else:
                out += f" {'+' if sign > 0 else '-'} {_paren(expr)}"
        return out

    # -- shared pieces ------------------------------------------------

    def _alu_expr(self, op, lhs, rhs):
        """(expr, value) for lhs op rhs, folding constants.
        lhs/rhs are (expr, value, addr) triples."""
        lexpr, lval, laddr = lhs
        rexpr, rval, _ = rhs
        if op in ("+", "-") and laddr is not None and rval is not None:
            addr = laddr + rval if op == "+" else laddr - rval
            return self._addr_expr(addr), None, addr
        if lval is not None and rval is not None:
            try:
                val = {"+": lval + rval, "-": lval - rval,
                       "*": lval * rval, "&": lval & rval,
                       "|": lval | rval, "^": lval ^ rval,
                       "<<": lval << rval if 0 <= rval < 64 else None,
                       ">>": lval >> rval if 0 <= rval < 64 else None,
                       "/": int(lval / rval) if rval else None,
                       }.get(op)
            except (OverflowError, ValueError):
                val = None
            if val is not None:
                return _fmt_imm(_wrap(val, 64)), _wrap(val, 64), None
        if op == "+" and rval == 0:
            return lexpr, lval, laddr
        if op == "-" and rval == 0:
            return lexpr, lval, laddr
        if op == "*" and rval == 1:
            return lexpr, lval, laddr
        if op == "*" and rval == 0:
            return "0", 0, None
        return f"{_paren(lexpr)} {op} {_paren(rexpr)}", None, None

    def _call(self, insn, idx, target_expr, target_reg=None):
        """emit a call, args from abi regs written in this block"""
        self._comment_unused_flags()
        written_args = [i for i, r in enumerate(self.arg_regs)
                        if r in self.written and r != target_reg]
        count = max(written_args) + 1 if written_args else 0
        args = []
        for reg in self.arg_regs[:count]:
            expr, _, _ = self._resolve_reg(reg)
            args.append(expr)
        caller_saved = _ARM_CALLER_SAVED if self.arch == "arm64" \
            else _X86_CALLER_SAVED
        keep = {reg for reg, entry in self.env.items()
                if entry["pending"] and reg not in caller_saved
                and not (_regs_in(entry["expr"], self.arch)
                         & caller_saved)}
        self._flush_pending(keep=keep)
        call = f"{target_expr}({', '.join(args)})"
        # result used later in the block (ret counts as a use)?
        next_insn = self.insns[idx + 1] if idx + 1 < len(self.insns) \
            else None
        for reg in list(self.env):
            if reg in caller_saved:
                del self.env[reg]
        self.written = {r for r in self.written
                        if r not in caller_saved}
        self.flags = None
        self.flag_insn = None
        self.flag_used = True
        if next_insn is not None \
                and next_insn.get("category") == "ret" \
                and not _split_ops(next_insn.get("operands", "")):
            # call right before ret: return its result directly,
            # the ret insn itself is marked by the terminator code
            self.stmts.append(f"return {call};")
            self.terminator = {"kind": "ret", "already": True,
                               "expr": call}
        elif self._future_uses(idx, self.return_reg) > 0:
            self.stmts.append(f"{self.return_reg} = {call};")
        else:
            self.stmts.append(f"{call};")
        self.written.add(self.return_reg)
        self._mark()

    def _call_target(self, insn):
        """(target expr, target reg or None)"""
        target = insn.get("branch_target")
        if target is not None and "[" not in insn.get("operands", ""):
            if target in self.symbols:
                return _ident(self.symbols[target]), None
            if insn.get("target_symbol"):
                return _ident(insn["target_symbol"]), None
            return f"sub_{target:x}", None
        ops = _split_ops(insn.get("operands", ""))
        if ops and _is_reg(ops[0], self.arch):
            reg = _canon_reg(ops[0], self.arch)
            expr, _, _ = self._resolve_reg(reg)
            return f"(*{_paren(expr)})", reg
        if ops and "[" in ops[0]:
            return f"(*{self._mem_addr(ops[0], insn)})", None
        return None, None

    # -- arm64 ---------------------------------------------------------

    def _arm_operand2(self, ops, start=2):
        """second alu operand: imm / reg / reg+shift-or-extend"""
        if start >= len(ops):
            return None
        op = ops[start]
        imm = _parse_imm(op)
        if imm is not None:
            if len(ops) > start + 1:  # add imm, lsl #12 form
                tail = ops[start + 1].split()
                if len(tail) == 2 and tail[0] == "lsl":
                    imm <<= _parse_imm(tail[1]) or 0
            return _fmt_imm(imm), imm, None
        if _is_reg(op, self.arch):
            expr, val, addr = self._resolve_reg(
                _canon_reg(op, self.arch))
            if len(ops) > start + 1:
                expr = self._shift_tail(expr, op, ops[start + 1])
                val = addr = None
            return expr, val, addr
        return None

    def _render_arm(self, insn, idx):
        m, _ = _base_mnemonic(insn)
        ops = _split_ops(insn.get("operands", ""))
        cat = insn.get("category")

        if m in ("nop", "yield", "wfe", "wfi", "sev", "sevl",
                 "hint", "bti", "csdb", "esb", "psb", "tsb"):
            self._mark()
            return
        if m in ("paciasp", "pacibsp", "autiasp", "autibsp",
                 "paciaz", "pacibz", "autiaz", "autibz", "xpaclri"):
            self.stmts.append(f"/* {m} */")
            self._mark()
            return
        if m == "brk":
            self._flush_pending()
            self.stmts.append("__builtin_trap();")
            self._mark()
            return
        if m == "prfm" or m == "prfum":
            self.stmts.append(f"/* prefetch {insn['operands']} */")
            self._mark()
            return

        if ops and (ops[0].startswith("v") or "." in ops[0]) \
                and m not in ("bti",):
            self._asm(insn)  # neon vector op
            return
        if m.startswith(("ldax", "stlx", "ldxr", "stxr", "ldxp",
                         "stxp", "cas", "ldadd", "stadd", "ldclr",
                         "stclr", "ldeor", "steor", "ldset",
                         "stset", "swp", "ldar", "stlr", "ldapr")):
            self._asm(insn)  # atomic / exclusive, no honest c here
            return
        if cat == "call":  # bl / blr
            target, target_reg = self._call_target(insn)
            if target is None:
                self._asm(insn)
            else:
                self._call(insn, idx, target, target_reg)
            return

        if m == "mov" and ops in (["x29", "sp"], ["sp", "x29"]):
            self._flush_dependents(_canon_reg(ops[0], self.arch))
            self.stmts.append("/* frame pointer */"
                              if ops[0] == "x29"
                              else "/* restore frame */")
            self.env.pop(_canon_reg(ops[0], self.arch), None)
            self.written.add(_canon_reg(ops[0], self.arch))
            self._mark()
            return
        if m in ("mov", "movz", "movn", "movk") and len(ops) >= 2 \
                and _is_reg(ops[0], self.arch):
            dest = _canon_reg(ops[0], self.arch)
            width = _reg_width(ops[0], self.arch)
            if _is_reg(ops[1], self.arch) and m == "mov":
                expr, val, addr = self._resolve_reg(
                    _canon_reg(ops[1], self.arch))
                self._def_reg(dest, expr, idx, simple=True,
                              value=val, addr=addr)
            else:
                imm = _parse_imm(ops[1])
                if imm is None:
                    self._asm(insn)
                    return
                shift = 0
                if len(ops) > 2:
                    tail = ops[2].split()
                    if len(tail) == 2 and tail[0] == "lsl":
                        shift = _parse_imm(tail[1]) or 0
                if m == "movk":
                    entry = self.env.get(dest)
                    if entry is not None and entry["value"] is not None:
                        val = entry["value"] & ~(0xFFFF << shift)
                        val |= (imm & 0xFFFF) << shift
                        val = _wrap(val, width)
                        if entry["pending"]:
                            del self.env[dest]
                        addr = val if val in self.strings \
                            or val in self.symbols else None
                        expr = self._addr_expr(val) if addr is not None \
                            else _fmt_imm(val)
                        self._def_reg(dest, expr, idx, simple=True,
                                      value=val, addr=addr)
                    else:
                        cur, _, _ = self._resolve_reg(dest)
                        mask = _fmt_imm(_wrap(~(0xFFFF << shift), 64))
                        expr = (f"({cur} & {mask}) | "
                                f"{_fmt_imm((imm & 0xFFFF) << shift)}")
                        self._def_reg(dest, expr, idx)
                else:
                    val = imm << shift
                    if m == "movn":
                        val = ~(imm << shift)
                    val = _wrap(val, width)
                    addr = val if val in self.strings \
                        or val in self.symbols else None
                    expr = self._addr_expr(val) if addr is not None \
                        else _fmt_imm(val)
                    self._def_reg(dest, expr, idx, simple=True,
                                  value=val, addr=addr)
            self._mark()
            return

        if m in ("adr", "adrp") and ops and _is_reg(ops[0], self.arch):
            dest = _canon_reg(ops[0], self.arch)
            target = insn.get("branch_target")
            if target is None:
                target = _parse_imm(ops[1]) if len(ops) > 1 else None
            if target is None:
                self._asm(insn)
                return
            self._def_reg(dest, self._addr_expr(target), idx,
                          simple=True, value=target, addr=target)
            self._mark()
            return

        alu = {"add": "+", "adds": "+", "sub": "-", "subs": "-",
               "and": "&", "ands": "&", "orr": "|", "eor": "^",
               "mul": "*", "sdiv": "/", "udiv": "/",
               "lsl": "<<", "lsr": ">>", "asr": ">>"}
        if m in alu and len(ops) >= 3 and _is_reg(ops[0], self.arch):
            dest = _canon_reg(ops[0], self.arch)
            # stack frame adjustment folds to a comment
            if dest == "sp" and ops[1] == "sp" \
                    and m in ("add", "sub"):
                imm = self._arm_operand2(ops)
                if imm is not None and imm[1] is not None:
                    sign = "-" if m == "sub" else "+"
                    self._flush_dependents("sp")
                    self.stmts.append(
                        f"/* stack frame {sign} "
                        f"{_fmt_imm(abs(imm[1]))} */")
                    self.env.pop("sp", None)
                    self.written.add("sp")
                    self._mark()
                    return
            if ops[1] == "sp" and dest == "x29" and m == "add":
                imm = self._arm_operand2(ops)
                if imm is not None and imm[1] == 0:
                    self._flush_dependents("x29")
                    self.env.pop("x29", None)
                    self.stmts.append("/* frame pointer */")
                    self.written.add(dest)
                    self._mark()
                    return
            if _parse_imm(ops[2]) is None \
                    and not _is_reg(ops[2], self.arch):
                self._asm(insn)
                return
            lhs = self._operand(ops[1], insn)
            rhs = self._arm_operand2(ops)
            expr, val, addr = self._alu_expr(alu[m], lhs, rhs)
            simple = val is not None or addr is not None
            if m == "udiv":
                expr = (f"(unsigned long){_paren(lhs[0])} / "
                        f"(unsigned long){_paren(rhs[0])}")
                simple = False
            if m == "asr":
                expr = f"(long){_paren(lhs[0])} >> {_paren(rhs[0])}"
                simple = val is not None
            self._def_reg(dest, expr, idx, simple=simple,
                          value=val, addr=addr)
            if m == "subs":
                self._set_flags((lhs[0], rhs[0], "cmp"))
            elif m == "adds":
                self._set_flags((expr, "0", "result"))
            elif m == "ands":
                self._set_flags((expr, "0", "logic"))
            self._mark()
            return

        if m in ("madd", "msub") and len(ops) == 4:
            dest = _canon_reg(ops[0], self.arch)
            a = self._operand(ops[1], insn)
            b = self._operand(ops[2], insn)
            c = self._operand(ops[3], insn)
            sign = "+" if m == "madd" else "-"
            expr = (f"{_paren(a[0])} * {_paren(b[0])} {sign} "
                    f"{_paren(c[0])}")
            self._def_reg(dest, expr, idx)
            self._mark()
            return

        if m in ("neg", "mvn", "clz", "cls", "rev", "rev16",
                 "rev32", "rbit", "sxtb", "sxth", "sxtw", "uxtb",
                 "uxth", "uxtw") and len(ops) == 2:
            dest = _canon_reg(ops[0], self.arch)
            src, val, _ = self._operand(ops[1], insn)
            cast = {"sxtb": "int8_t", "sxth": "int16_t",
                    "sxtw": "int32_t", "uxtb": "uint8_t",
                    "uxth": "uint16_t", "uxtw": "uint32_t"}.get(m)
            if m == "neg":
                expr = f"-{_paren(src)}"
            elif m == "mvn":
                expr = f"~{_paren(src)}"
            elif m == "clz":
                expr = f"__builtin_clzll({_paren(src)})"
            elif m in ("rev", "rev32"):
                fn = "__builtin_bswap64" if m == "rev" \
                    and ops[0].startswith("x") else "__builtin_bswap32"
                expr = f"{fn}({_paren(src)})"
            elif cast:
                expr = f"({cast}){_paren(src)}"
            else:
                self._asm(insn)
                return
            self._def_reg(dest, expr, idx)
            self._mark()
            return

        if m in ("cmp", "cmn", "tst") and len(ops) >= 2:
            if _parse_imm(ops[1]) is None \
                    and not _is_reg(ops[1], self.arch):
                self._asm(insn)
                return
            lhs = self._operand(ops[0], insn)
            rhs = self._arm_operand2(ops, start=1)
            if m == "cmp":
                self._set_flags((lhs[0], rhs[0], "cmp"),
                                insn=insn, pure=True)
            elif m == "cmn":
                expr, _, _ = self._alu_expr("+", lhs, rhs)
                self._set_flags((expr, "0", "result"),
                                insn=insn, pure=True)
            else:
                if lhs[0] == rhs[0]:
                    self._set_flags((lhs[0], "0", "logic"),
                                    insn=insn, pure=True)
                else:
                    expr, _, _ = self._alu_expr("&", lhs, rhs)
                    self._set_flags((expr, "0", "logic"),
                                    insn=insn, pure=True)
            self._mark()
            return

        if m in ("csel", "csinc", "csinv", "csneg") and len(ops) == 4:
            cond = _cond_expr(ops[3], self.flags, self.arch)
            if cond is None:
                self._asm(insn)
                return
            self.flag_used = True
            dest = _canon_reg(ops[0], self.arch)
            a, _, _ = self._operand(ops[1], insn)
            b, _, _ = self._operand(ops[2], insn)
            b = {"csel": b, "csinc": f"{_paren(b)} + 1",
                 "csinv": f"~{_paren(b)}",
                 "csneg": f"-{_paren(b)}"}[m]
            self._def_reg(dest, f"{cond} ? {a} : {b}", idx)
            self._mark()
            return

        if m in ("cset", "csetm", "cinc", "cinv", "cneg") \
                and len(ops) >= 2:
            cc = ops[-1]
            cond = _cond_expr(cc, self.flags, self.arch)
            if cond is None:
                self._asm(insn)
                return
            self.flag_used = True
            dest = _canon_reg(ops[0], self.arch)
            if m == "cset":
                expr = f"{cond} ? 1 : 0"
            elif m == "csetm":
                expr = f"{cond} ? -1 : 0"
            else:
                src, _, _ = self._operand(ops[1], insn)
                other = {"cinc": f"{_paren(src)} + 1",
                         "cinv": f"~{_paren(src)}",
                         "cneg": f"-{_paren(src)}"}[m]
                expr = f"{cond} ? {other} : {src}"
            self._def_reg(dest, expr, idx)
            self._mark()
            return

        if m in ("ldp", "ldpsw", "stp", "stnp", "ldnp") \
                and len(ops) >= 3:
            self._arm_pair(insn, idx, m, ops)
            return

        if cat in ("load", "store") and len(ops) >= 2:
            self._arm_load_store(insn, idx, m, ops)
            return

        if m == "mrs" and len(ops) == 2:
            dest = _canon_reg(ops[0], self.arch)
            self._def_reg(dest, _ident(ops[1]), idx)
            self._mark()
            return
        if m == "msr" and len(ops) == 2:
            src, _, _ = self._operand(ops[1], insn)
            self.stmts.append(f"{_ident(ops[0])} = {src};")
            self._mark()
            return

        if m in ("fadd", "fsub", "fmul", "fdiv") and len(ops) == 3 \
                and not ops[0].startswith("v"):
            dest = ops[0]
            a, _, _ = self._operand(ops[1], insn)
            b, _, _ = self._operand(ops[2], insn)
            op = {"fadd": "+", "fsub": "-", "fmul": "*",
                  "fdiv": "/"}[m]
            self._flush_dependents(dest)
            self.stmts.append(f"{dest} = {_paren(a)} {op} "
                              f"{_paren(b)};")
            self.written.add(dest)
            self._mark()
            return
        if m == "fmov" and len(ops) == 2 \
                and not ops[0].startswith("v"):
            dest = _canon_reg(ops[0], self.arch) \
                if _is_reg(ops[0], self.arch) else ops[0]
            if _is_reg(ops[1], self.arch):
                src, val, addr = self._resolve_reg(
                    _canon_reg(ops[1], self.arch))
            else:
                src = ops[1].lstrip("#")
                val = addr = None
            self._def_reg(dest, src, idx, simple=True,
                          value=val, addr=addr)
            self._mark()
            return
        if m in ("fcmp", "fcmpe") and len(ops) == 2:
            lhs = self._operand(ops[0], insn)
            rhs = self._operand(ops[1], insn) \
                if _is_reg(ops[1], self.arch) \
                else (ops[1].lstrip("#"), None, None)
            self._set_flags((lhs[0], rhs[0], "cmp"),
                            insn=insn, pure=True)
            self._mark()
            return
        if m in ("scvtf", "ucvtf", "fcvtzs", "fcvtzu", "fabs",
                 "fneg", "fsqrt") and len(ops) == 2 \
                and not ops[0].startswith("v"):
            dest = _canon_reg(ops[0], self.arch) \
                if _is_reg(ops[0], self.arch) else ops[0]
            src, _, _ = self._operand(ops[1], insn)
            expr = {"scvtf": f"(double){_paren(src)}",
                    "ucvtf": f"(double){_paren(src)}",
                    "fcvtzs": f"(long){_paren(src)}",
                    "fcvtzu": f"(unsigned long){_paren(src)}",
                    "fabs": f"fabs({_paren(src)})",
                    "fneg": f"-{_paren(src)}",
                    "fsqrt": f"sqrt({_paren(src)})"}[m]
            self._def_reg(dest, expr, idx)
            self._mark()
            return

        self._asm(insn)

    def _arm_pair(self, insn, idx, m, ops):
        regs = [_canon_reg(ops[0], self.arch),
                _canon_reg(ops[1], self.arch)]
        mem = ops[2]
        post = _parse_imm(ops[3]) if len(ops) > 3 else None
        base = None
        inner = mem[mem.index("[") + 1:mem.rindex("]")] \
            if "[" in mem else ""
        parts = _split_ops(inner)
        if parts and _is_reg(parts[0], self.arch):
            base = _canon_reg(parts[0], self.arch)
        width = 8 if ops[0].startswith(("x", "d", "q")) else 4
        if ops[0].startswith("q"):
            width = 16
        callee_saved = {f"x{i}" for i in range(19, 29)} | {"x29", "x30"}
        frame = base == "sp" and all(r in callee_saved for r in regs)
        if frame:
            verb = "save" if m.startswith("st") else "restore"
            if m.startswith("ld"):
                for r in regs:
                    self._flush_dependents(r)
                    self.env.pop(r, None)
                    self.written.add(r)
            self.stmts.append(f"/* {verb} {regs[0]}, {regs[1]} */")
            self._mark()
            return
        addr = self._mem_addr(mem, insn)
        if m.startswith("st"):
            vals = [self._resolve_reg(r)[0] for r in regs]
            self.stmts.append(f"*({addr}) = {vals[0]};")
            self.stmts.append(f"*({addr} + {width}) = {vals[1]};")
        else:
            if any(re.search(rf"\b{r}\b", addr) for r in regs):
                # a dest is also the base, pin the address first
                self.stmts.append(f"tmp = {addr};")
                addr = "tmp"
            for i, r in enumerate(regs):
                off = f" + {width}" if i else ""
                self._def_reg(r, f"*({addr}{off})", idx,
                              force_emit=True)
        self._arm_writeback(mem, post, idx)
        self._mark()

    def _arm_writeback(self, mem, post, idx):
        """pre/post index base update, [x1, #0x10]! / [x1], #0x10"""
        inner = mem[mem.index("[") + 1:mem.rindex("]")] \
            if "[" in mem else ""
        parts = _split_ops(inner)
        if not parts or not _is_reg(parts[0], self.arch):
            return
        base = _canon_reg(parts[0], self.arch)
        self._flush_regs(base)
        if mem.rstrip().endswith("!") and len(parts) > 1:
            off = _parse_imm(parts[1])
            if off:
                self.env.pop(base, None)
                self.stmts.append(
                    f"{base} = {base} {'+' if off > 0 else '-'} "
                    f"{_fmt_imm(abs(off))};")
                self.written.add(base)
        elif post:
            self.env.pop(base, None)
            self.stmts.append(
                f"{base} = {base} {'+' if post > 0 else '-'} "
                f"{_fmt_imm(abs(post))};")
            self.written.add(base)

    def _arm_load_store(self, insn, idx, m, ops):
        # literal load: ldr x0, 0x1234
        if "[" not in ops[1]:
            target = insn.get("branch_target")
            if target is None:
                target = _parse_imm(ops[1])
            if target is None or insn.get("category") != "load":
                self._asm(insn)
                return
            dest = _canon_reg(ops[0], self.arch)
            self._def_reg(dest, f"*({self._addr_expr(target)})",
                          idx, force_emit=True)
            self._mark()
            return
        cast = None
        for suffix, name in (("ldrsb", "int8_t"), ("ldrsh", "int16_t"),
                             ("ldrsw", "int32_t"), ("ldrb", "uint8_t"),
                             ("ldrh", "uint16_t"), ("strb", "uint8_t"),
                             ("strh", "uint16_t"), ("ldurb", "uint8_t"),
                             ("ldurh", "uint16_t"), ("sturb", "uint8_t"),
                             ("sturh", "uint16_t"), ("ldursb", "int8_t"),
                             ("ldursh", "int16_t"), ("ldursw", "int32_t")):
            if m == suffix:
                cast = name
        if cast is None and ops[0].startswith("w") \
                and m in ("ldr", "str", "ldur", "stur"):
            cast = "uint32_t"
        mem = ops[1]
        post = _parse_imm(ops[2]) if len(ops) > 2 else None
        if insn.get("category") == "store":
            val, _, _ = self._resolve_reg(
                _canon_reg(ops[0], self.arch)) \
                if _is_reg(ops[0], self.arch) else (ops[0], None, None)
            addr = self._mem_addr(mem, insn)
            lhs = f"*({cast} *)({addr})" if cast else f"*({addr})"
            self.stmts.append(f"{lhs} = {val};")
        else:
            dest = _canon_reg(ops[0], self.arch)
            expr = self._mem_expr(mem, insn, cast=cast)
            self._def_reg(dest, expr, idx, force_emit=True)
        self._arm_writeback(mem, post, idx)
        self._mark()

    # -- x86-64 ---------------------------------------------------------

    def _render_x86(self, insn, idx):
        m, prefix = _base_mnemonic(insn)
        ops = _split_ops(insn.get("operands", ""))
        cat = insn.get("category")
        # high-byte regs do not map onto the 64-bit name honestly
        if any(o in ("ah", "bh", "ch", "dh") for o in ops):
            self._asm(insn)
            return
        if m in ("nop", "endbr64", "endbr32", "pause", "fnop"):
            self._mark()
            return
        if m in ("int3", "ud2", "hlt"):
            self._flush_pending()
            self.stmts.append("__builtin_trap();")
            self._mark()
            return
        if cat == "call":
            target, target_reg = self._call_target(insn)
            if target is None:
                self._asm(insn)
            else:
                self._call(insn, idx, target, target_reg)
            return
        if m == "leave":
            self._flush_dependents("rbp")
            self._flush_dependents("rsp")
            self.stmts.append("/* restore frame */")
            self.env.pop("rbp", None)
            self.env.pop("rsp", None)
            self._mark()
            return
        if m in ("push", "pop") and ops:
            self._x86_push_pop(insn, idx, m, ops)
            return

        if m == "lea" and len(ops) == 2 and _is_reg(ops[0], self.arch):
            dest = _canon_reg(ops[0], self.arch)
            target = insn.get("branch_target")
            if target is not None and "rip" in ops[1]:
                self._def_reg(dest, self._addr_expr(target), idx,
                              simple=True, value=target, addr=target)
            else:
                addr = self._mem_addr(ops[1], insn)
                self._def_reg(dest, addr, idx, simple=True)
            self._mark()
            return

        if m in ("mov", "movzx", "movsx", "movsxd", "movaps",
                 "movups", "movdqa", "movdqu", "movss", "movsd",
                 "movq", "movd") and len(ops) == 2:
            self._x86_mov(insn, idx, m, ops)
            return

        alu = {"add": "+", "sub": "-", "and": "&", "or": "|",
               "xor": "^", "imul": "*", "shl": "<<", "sal": "<<",
               "shr": ">>", "sar": ">>"}
        if m in alu and len(ops) in (2, 3):
            self._x86_alu(insn, idx, m, alu[m], ops, prefix)
            return

        if m in ("cmp", "test", "comisd", "ucomiss", "comiss",
                 "ucomisd") and len(ops) == 2:
            lhs = self._operand(ops[0], insn)
            rhs = self._operand(ops[1], insn)
            if m in ("cmp", "comisd", "ucomiss", "comiss",
                     "ucomisd"):
                self._set_flags((lhs[0], rhs[0], "cmp"),
                                insn=insn, pure=True)
            elif lhs[0] == rhs[0]:
                self._set_flags((lhs[0], "0", "logic"),
                                insn=insn, pure=True)
            else:
                expr, _, _ = self._alu_expr("&", lhs, rhs)
                self._set_flags((expr, "0", "logic"),
                                insn=insn, pure=True)
            self._mark()
            return

        if m in ("inc", "dec", "neg", "not") and ops:
            self._x86_unary(insn, idx, m, ops, prefix)
            return

        if m in ("mul", "div", "idiv") and len(ops) == 1:
            src, _, _ = self._operand(ops[0], insn)
            self._flush_regs("rax", "rdx")
            if m == "mul":
                self.stmts.append(f"rax = rax * {_paren(src)};")
                self.stmts.append("rdx = 0; /* high half */")
            else:
                self.stmts.append(f"rdx = rax % {_paren(src)};")
                self.stmts.append(f"rax = rax / {_paren(src)};")
            self.env.pop("rax", None)
            self.env.pop("rdx", None)
            self.written |= {"rax", "rdx"}
            self._mark()
            return
        if m == "imul" and len(ops) == 1:
            src, _, _ = self._operand(ops[0], insn)
            self._flush_regs("rax")
            self.stmts.append(f"rax = rax * {_paren(src)};")
            self.env.pop("rax", None)
            self.written.add("rax")
            self._mark()
            return
        if m in ("cdqe", "cltq"):
            self._def_reg("rax", "(int32_t)rax", idx)
            self._mark()
            return
        if m in ("cqo", "cqto"):
            self._flush_regs("rax")
            self.stmts.append("rdx = (long)rax >> 63;")
            self.env.pop("rdx", None)
            self.written.add("rdx")
            self._mark()
            return
        if m in ("cdq", "cltd"):
            self._flush_regs("rax")
            self.stmts.append("rdx = (int32_t)rax >> 31;")
            self.env.pop("rdx", None)
            self.written.add("rdx")
            self._mark()
            return

        if m.startswith("set") and len(m) > 3 and ops:
            cc = m[3:]
            cond = _cond_expr(cc, self.flags, self.arch)
            if cond is None or not _is_reg(ops[0], self.arch):
                self._asm(insn)
                return
            self.flag_used = True
            dest = _canon_reg(ops[0], self.arch)
            self._def_reg(dest, f"{cond} ? 1 : 0", idx)
            self._mark()
            return
        if m.startswith("cmov") and len(ops) == 2:
            cc = m[4:]
            cond = _cond_expr(cc, self.flags, self.arch)
            if cond is None or not _is_reg(ops[0], self.arch):
                self._asm(insn)
                return
            self.flag_used = True
            dest = _canon_reg(ops[0], self.arch)
            src, _, _ = self._operand(ops[1], insn)
            self._def_reg(dest, f"{cond} ? {src} : {dest}", idx)
            self._mark()
            return

        if m in ("tzcnt", "lzcnt", "popcnt", "bsf", "bsr") \
                and len(ops) == 2 and _is_reg(ops[0], self.arch):
            dest = _canon_reg(ops[0], self.arch)
            src, _, _ = self._operand(ops[1], insn)
            fn = {"tzcnt": "__builtin_ctzll", "bsf": "__builtin_ctzll",
                  "lzcnt": "__builtin_clzll",
                  "bsr": "__builtin_clzll",
                  "popcnt": "__builtin_popcountll"}[m]
            self._def_reg(dest, f"{fn}({_paren(src)})", idx)
            self._mark()
            return

        if m == "xchg" and len(ops) == 2:
            if _is_reg(ops[0], self.arch) \
                    and _is_reg(ops[1], self.arch):
                da = _canon_reg(ops[0], self.arch)
                db = _canon_reg(ops[1], self.arch)
                self._flush_regs(da, db)
                self.stmts.append(f"tmp = {da}; {da} = {db}; "
                                  f"{db} = tmp;")
                self.env.pop(da, None)
                self.env.pop(db, None)
                self.written |= {da, db}
                self._mark()
            else:
                self._asm(insn)
            return

        if m in ("xorps", "pxor", "andps", "orps", "addss", "addsd",
                 "subss", "subsd", "mulss", "mulsd", "divss",
                 "divsd") and len(ops) == 2:
            dest = ops[0]
            if m in ("xorps", "pxor") and ops[0] == ops[1]:
                self._flush_dependents(dest)
                self.env.pop(dest, None)
                self.stmts.append(f"{dest} = 0;")
                self.written.add(dest)
                self._mark()
                return
            src, _, _ = self._operand(ops[1], insn)
            op = {"addss": "+", "addsd": "+", "subss": "-",
                  "subsd": "-", "mulss": "*", "mulsd": "*",
                  "divss": "/", "divsd": "/", "xorps": "^",
                  "pxor": "^", "andps": "&", "orps": "|"}[m]
            self._flush_regs(dest)
            self.stmts.append(f"{dest} = {_paren(dest)} {op} "
                              f"{_paren(src)};")
            self.written.add(dest)
            self._mark()
            return

        self._asm(insn)

    def _x86_push_pop(self, insn, idx, m, ops):
        frame_regs = {"rbp", "rbx", "r12", "r13", "r14", "r15"}
        op = ops[0]
        if _is_reg(op, self.arch):
            reg = _canon_reg(op, self.arch)
            if reg in frame_regs:
                verb = "save" if m == "push" else "restore"
                if m == "pop":
                    self._flush_dependents(reg)
                    self.env.pop(reg, None)
                    self.written.add(reg)
                self._flush_dependents("rsp")
                self.stmts.append(f"/* {verb} {reg} */")
                self._mark()
                return
            self._flush_dependents("rsp")
            if m == "push":
                val, _, _ = self._resolve_reg(reg)
                self.stmts.append(f"*(--rsp) = {val};")
            else:
                self._def_reg(reg, "*(rsp++)", idx, force_emit=True)
            self.env.pop("rsp", None)
            self._mark()
            return
        if m == "push":
            val, _, _ = self._operand(op, insn)
            self._flush_dependents("rsp")
            self.stmts.append(f"*(--rsp) = {val};")
            self.env.pop("rsp", None)
            self._mark()
            return
        self._asm(insn)

    def _x86_mov(self, insn, idx, m, ops):
        dest_op, src_op = ops
        # frame pointer setup folds away
        if m == "mov" and (dest_op, src_op) in (
                ("rbp", "rsp"), ("rsp", "rbp")):
            self._flush_dependents(_canon_reg(dest_op, self.arch))
            self.stmts.append("/* frame pointer */"
                              if dest_op == "rbp"
                              else "/* restore frame */")
            self.env.pop(_canon_reg(dest_op, self.arch), None)
            self.written.add(_canon_reg(dest_op, self.arch))
            self._mark()
            return
        if "[" in dest_op:
            val, _, _ = self._operand(src_op, insn)
            addr = self._mem_addr(dest_op, insn)
            cast, _ = self._mem_parts(dest_op)
            lhs = f"*({cast} *)({addr})" if cast else f"*({addr})"
            self.stmts.append(f"{lhs} = {val};")
            self._mark()
            return
        if not _is_reg(dest_op, self.arch):
            self._asm(insn)
            return
        dest = _canon_reg(dest_op, self.arch)
        if "[" in src_op:
            expr = self._mem_expr(src_op, insn)
            if m in ("movzx", "movsx"):
                # decoder drops the load width, keep it plain
                pass
            self._def_reg(dest, expr, idx, force_emit=True)
            self._mark()
            return
        src, val, addr = self._operand(src_op, insn)
        if m in ("movzx", "movsx", "movsxd") \
                and _is_reg(src_op, self.arch):
            width = _reg_width(src_op, self.arch)
            cast = {8: "uint8_t" if m == "movzx" else "int8_t",
                    16: "uint16_t" if m == "movzx" else "int16_t",
                    32: "uint32_t" if m == "movzx" else "int32_t",
                    }.get(width)
            if cast:
                src = f"({cast}){_paren(src)}"
                val = addr = None
            self._def_reg(dest, src, idx, simple=val is not None)
            self._mark()
            return
        if val is not None and (val in self.strings
                                or val in self.symbols):
            addr = val
            src = self._addr_expr(val)
        self._def_reg(dest, src, idx, simple=True, value=val,
                      addr=addr)
        self._mark()

    def _x86_alu(self, insn, idx, m, op, ops, prefix):
        # imul reg, src, imm
        if m == "imul" and len(ops) == 3:
            dest = _canon_reg(ops[0], self.arch)
            lhs = self._operand(ops[1], insn)
            rhs = self._operand(ops[2], insn)
            expr, val, addr = self._alu_expr("*", lhs, rhs)
            self._def_reg(dest, expr, idx,
                          simple=val is not None, value=val)
            self._mark()
            return
        dest_op, src_op = ops
        # stack frame adjustment / alignment
        if dest_op == "rsp" and m in ("sub", "add"):
            imm = _parse_imm(src_op)
            if imm is not None:
                sign = "-" if m == "sub" else "+"
                self._flush_dependents("rsp")
                self.stmts.append(f"/* stack frame {sign} "
                                  f"{_fmt_imm(abs(imm))} */")
                self.env.pop("rsp", None)
                self.written.add("rsp")
                self._mark()
                return
        if "[" in dest_op:
            val, _, _ = self._operand(src_op, insn)
            addr = self._mem_addr(dest_op, insn)
            cast, _ = self._mem_parts(dest_op)
            lhs = f"*({cast} *)({addr})" if cast else f"*({addr})"
            note = " /* lock */" if prefix == "lock" else ""
            self.stmts.append(f"{lhs} {op}= {val};{note}")
            self._set_flags((lhs, val, "cmp") if m == "sub"
                            else (f"{lhs} {op} {val}", "0",
                                  "logic" if m in ("and", "or", "xor")
                                  else "result"))
            self._mark()
            return
        if not _is_reg(dest_op, self.arch):
            self._asm(insn)
            return
        dest = _canon_reg(dest_op, self.arch)
        lhs = self._resolve_reg(dest)
        rhs = self._operand(src_op, insn)
        # xor/sub reg,reg is the zero idiom, and reg,reg a copy
        if lhs[0] == rhs[0] and _is_reg(src_op, self.arch) \
                and _canon_reg(src_op, self.arch) == dest:
            if m in ("xor", "sub"):
                self._def_reg(dest, "0", idx, simple=True, value=0)
                self._set_flags(("0", "0", "logic"))
                self._mark()
                return
            if m in ("and", "or"):
                self._mark()
                return
        expr, val, addr = self._alu_expr(op, lhs, rhs)
        if m == "sar":
            expr = f"(long){_paren(lhs[0])} >> {_paren(rhs[0])}"
            val = None
        simple = val is not None or addr is not None
        self._def_reg(dest, expr, idx, simple=simple, value=val,
                      addr=addr)
        if m == "sub":
            self._set_flags((lhs[0], rhs[0], "cmp"))
        elif m in ("and", "or", "xor"):
            self._set_flags((expr, "0", "logic"))
        elif m == "add":
            self._set_flags((expr, "0", "result"))
        else:
            self._set_flags((expr, "0", "result"))
        self._mark()

    def _x86_unary(self, insn, idx, m, ops, prefix):
        op = ops[0]
        if "[" in op:
            addr = self._mem_addr(op, insn)
            cast, _ = self._mem_parts(op)
            lhs = f"*({cast} *)({addr})" if cast else f"*({addr})"
            if m in ("inc", "dec"):
                self.stmts.append(f"{lhs} {'+' if m == 'inc' else '-'}"
                                  f"= 1;")
            elif m == "neg":
                self.stmts.append(f"{lhs} = -{lhs};")
            else:
                self.stmts.append(f"{lhs} = ~{lhs};")
            self._mark()
            return
        if not _is_reg(op, self.arch):
            self._asm(insn)
            return
        dest = _canon_reg(op, self.arch)
        cur, val, _ = self._resolve_reg(dest)
        if m in ("inc", "dec") and val is not None:
            new = _wrap(val + (1 if m == "inc" else -1), 64)
            self._def_reg(dest, _fmt_imm(new), idx, simple=True,
                          value=new)
            self._set_flags((_fmt_imm(new), "0", "result"))
            self._mark()
            return
        expr = {"inc": f"{_paren(cur)} + 1",
                "dec": f"{_paren(cur)} - 1",
                "neg": f"-{_paren(cur)}",
                "not": f"~{_paren(cur)}"}[m]
        self._def_reg(dest, expr, idx)
        if m != "not":
            self._set_flags((expr, "0", "result"))
        self._mark()

    # -- terminator ------------------------------------------------------

    def _terminator(self, insn, idx):
        m, _ = _base_mnemonic(insn)
        ops = _split_ops(insn.get("operands", ""))
        cat = insn.get("category")
        if self.terminator.get("already") and cat == "ret":
            self._mark()
            return
        if cat == "ret":
            self._comment_unused_flags()
            expr = None
            if self.return_reg in self.written \
                    or self.return_written_before:
                expr, _, _ = self._resolve_reg(self.return_reg)
            self._flush_pending()
            note = ""
            if ops:  # ret imm / ret reg
                imm = _parse_imm(ops[0])
                if imm is not None:
                    note = f" /* stack cleanup {_fmt_imm(imm)} */"
                elif self.arch == "arm64" and _is_reg(ops[0],
                                                      self.arch):
                    # ret through a register, not the usual x30
                    self.stmts.append(
                        f'asm("{insn["text"]}");')
                    self.terminator = {"kind": "ret", "already": True,
                                       "expr": None}
                    self._mark(lifted=False)
                    return
            self.terminator = {"kind": "ret", "expr": expr,
                               "note": note}
            self._mark()
            return
        if cat != "branch":
            self._comment_unused_flags()
            self._flush_pending()
            self.terminator = {"kind": "fallthrough"}
            return
        target = insn.get("branch_target")
        indirect = target is None or "[" in insn.get("operands", "")
        if self.arch == "arm64" and m in ("cbz", "cbnz") \
                and len(ops) >= 2:
            reg, _, _ = self._resolve_reg(
                _canon_reg(ops[0], self.arch))
            cond = f"{_paren(reg)} == 0" if m == "cbz" \
                else f"{_paren(reg)} != 0"
            neg = f"{_paren(reg)} != 0" if m == "cbz" \
                else f"{_paren(reg)} == 0"
            self._flush_pending()
            self.terminator = {"kind": "cond", "cond": cond,
                               "neg": neg, "target": target}
            self._mark()
            return
        if self.arch == "arm64" and m in ("tbz", "tbnz") \
                and len(ops) >= 3:
            reg, _, _ = self._resolve_reg(
                _canon_reg(ops[0], self.arch))
            bit = _parse_imm(ops[1]) or 0
            test = f"(({reg} >> {bit}) & 1)"
            cond = f"{test} == 0" if m == "tbz" else f"{test} != 0"
            neg = f"{test} != 0" if m == "tbz" else f"{test} == 0"
            self._flush_pending()
            self.terminator = {"kind": "cond", "cond": cond,
                               "neg": neg, "target": target}
            self._mark()
            return
        if m.startswith("b.") and self.arch == "arm64":
            cc = m[2:]
            if cc == "al":
                self._flush_pending()
                self.terminator = {"kind": "jump", "target": target}
                self._mark()
                return
            cond, neg, known = _cond_pair(cc, self.flags, self.arch)
            self.flag_used = True
            self._flush_pending()
            self.terminator = {"kind": "cond", "cond": cond,
                               "neg": neg, "target": target,
                               "known": known}
            self._mark(lifted=known)
            return
        if self.arch == "x86_64" and m.startswith("j") \
                and m not in ("jmp", "jmpf"):
            cc = m[1:]
            cond, neg, known = _cond_pair(cc, self.flags, self.arch)
            self.flag_used = True
            self._flush_pending()
            self.terminator = {"kind": "cond", "cond": cond,
                               "neg": neg, "target": target,
                               "known": known}
            self._mark(lifted=known)
            return
        if m in ("loop", "loope", "loopne", "jrcxz"):
            self._flush_pending()
            if m == "jrcxz":
                cond, neg = "rcx == 0", "rcx != 0"
            else:
                cond = "(rcx = rcx - 1) != 0"
                neg = "rcx == 0"
            self.terminator = {"kind": "cond", "cond": cond,
                               "neg": neg, "target": target}
            self._mark()
            return
        if not indirect and m in ("b", "jmp"):
            self._comment_unused_flags()
            self._flush_pending()
            self.terminator = {"kind": "jump", "target": target}
            self._mark()
            return
        # indirect branch: br x2, jmp rax, jmp [rip+...]
        self._comment_unused_flags()
        self._flush_pending()
        text = insn["text"].replace("\\", "\\\\").replace('"', '\\"')
        self.stmts.append(f'asm("{text}");')
        self.terminator = {"kind": "indirect"}
        self._mark(lifted=False)

    def run(self):
        for idx, insn in enumerate(self.insns):
            cat = insn.get("category")
            last = idx == len(self.insns) - 1
            if cat in ("branch", "ret") and last:
                self._terminator(insn, idx)
            elif cat in ("branch", "ret"):
                # should not happen inside a cfg block, keep it
                # visible rather than dropping it
                self._asm(insn)
            elif self.arch == "arm64":
                self._render_arm(insn, idx)
            else:
                self._render_x86(insn, idx)
        if self.terminator["kind"] == "fallthrough":
            self._comment_unused_flags()
            self._flush_pending()
        return self


# ------------------------------------------------------------ structurer

class _Structurer:
    """blocks -> nested if/while where the shape is clear,
    goto + label everywhere else. every block is emitted once."""

    def __init__(self, blocks, cfg, return_reg, returns_value):
        self.blocks = blocks            # list[_Block]
        self.cfg_blocks = cfg["blocks"]
        self.return_reg = return_reg
        self.returns_value = returns_value
        self.n = len(blocks)
        self.addr_of = [b["start"] for b in self.cfg_blocks]
        self.block_of_addr = {a: i for i, a in enumerate(self.addr_of)}
        self.succ = [self._successors(i) for i in range(self.n)]
        self.emitted = set()
        self.needed_labels = set()
        self.lines = []                 # (indent, text) / label marks
        self.loops = []                 # {head, exit, kind}
        self.ipdom = self._postdominators()

    def _target_block(self, addr):
        if addr is None:
            return None
        return self.block_of_addr.get(addr)

    def _successors(self, bid):
        """(taken, fall) block ids or None, from the terminator"""
        term = self.blocks[bid].terminator
        kind = term["kind"]
        nxt = bid + 1 if bid + 1 < self.n else None
        # fallthrough only counts if the next block really is the
        # next address, cfg blocks are in address order
        if nxt is not None:
            last = self.blocks[bid].insns[-1]
            if self.addr_of[nxt] != last["addr"] + last["size"]:
                nxt = None
        if kind == "cond":
            return self._target_block(term.get("target")), nxt
        if kind == "jump":
            return self._target_block(term.get("target")), None
        if kind == "fallthrough":
            return None, nxt
        return None, None

    def _postdominators(self):
        """immediate post-dominator per block, bitmask iteration.
        exit is node n. merge point for if/else comes from here."""
        n = self.n
        if n == 0 or n > 1500:
            return [None] * n
        succs = []
        for bid in range(n):
            taken, fall = self.succ[bid]
            outs = {x for x in (taken, fall) if x is not None}
            term = self.blocks[bid].terminator["kind"]
            if term in ("ret", "indirect"):
                outs = {n}
            elif term == "cond" and (taken is None or fall is None):
                outs.add(n)
            elif term == "jump" and taken is None:
                outs.add(n)
            elif term == "fallthrough" and fall is None:
                outs.add(n)
            if not outs:
                outs = {n}
            succs.append(outs)
        full = (1 << (n + 1)) - 1
        post = [full] * n + [1 << n]
        changed = True
        while changed:
            changed = False
            for bid in range(n - 1, -1, -1):
                mask = full
                for s in succs[bid]:
                    mask &= post[s]
                mask |= 1 << bid
                if mask != post[bid]:
                    post[bid] = mask
                    changed = True
        ipdom = []
        for bid in range(n):
            strict = post[bid] & ~(1 << bid)
            best, best_size = None, -1
            while strict:
                low = strict & -strict
                node = low.bit_length() - 1
                size = bin(post[node]).count("1")
                if size > best_size:
                    best, best_size = node, size
                strict ^= low
            ipdom.append(best)
        return ipdom

    # -- line helpers ---------------------------------------------------

    def _line(self, indent, text):
        self.lines.append((indent, text))

    def _label(self, bid):
        return f"loc_{self.addr_of[bid]:x}"

    def _jump_stmt(self, bid, addr=None):
        """goto / break / continue text for a jump to bid (or to
        an address outside the window when bid is None)"""
        if bid is None:
            return f"goto loc_{addr:x}; /* outside the window */" \
                if addr is not None else "goto loc_unknown;"
        if self.loops:
            loop = self.loops[-1]
            if bid == loop["exit"]:
                return "break;"
            if bid == loop["head"] and loop["kind"] in ("while",
                                                        "infinite"):
                return "continue;"
        self.needed_labels.add(bid)
        return f"goto {self._label(bid)};"

    def _emit_block_body(self, bid, indent):
        self.emitted.add(bid)
        self.lines.append(("label", bid, indent))
        for stmt in self.blocks[bid].stmts:
            self._line(indent, stmt)

    def _emit_return(self, bid, indent):
        term = self.blocks[bid].terminator
        if term.get("already"):
            return
        expr = term.get("expr")
        if expr is None and self.returns_value:
            expr = self.return_reg
        note = term.get("note", "")
        if expr is not None:
            self._line(indent, f"return {expr};{note}")
        else:
            self._line(indent, f"return;{note}")

    # -- loops ------------------------------------------------------------

    def _back_edge(self, bid):
        """largest block >= bid that branches back to bid, with
        the whole range still unemitted, or None"""
        best = None
        for src in range(bid, self.n):
            if src in self.emitted:
                continue
            taken, _ = self.succ[src]
            term = self.blocks[src].terminator
            if term["kind"] in ("cond", "jump") and taken == bid:
                best = src
        if best is None:
            return None
        if any(b in self.emitted for b in range(bid, best + 1)):
            return None
        # no jumps to before the loop head from inside the range
        for b in range(bid, best + 1):
            taken, fall = self.succ[b]
            for s in (taken, fall):
                if s is not None and s < bid:
                    return None
        return best

    def _try_loop(self, bid, indent, stops):
        """emit a while / do-while / while(1) at bid.
        returns the block to continue at, or False if no loop"""
        src = self._back_edge(bid)
        if src is None or src in stops:
            return False
        head = self.blocks[bid]
        tail = self.blocks[src]
        taken, fall = self.succ[bid]
        tail_taken, tail_fall = self.succ[src]

        # head-test while: cond branch at head, one side leaves,
        # other side is the body, unconditional jump back at tail
        if head.terminator["kind"] == "cond" and src > bid \
                and tail.terminator["kind"] == "jump" \
                and tail_taken == bid:
            body = fall if taken != bid + 1 else taken
            exit_bid = taken if body == fall else fall
            if body == bid + 1 and (exit_bid is None
                                    or exit_bid > src):
                cond = head.terminator["cond"] if taken == body \
                    else head.terminator["neg"]
                neg = head.terminator["neg"] if taken == body \
                    else head.terminator["cond"]
                self.emitted.add(bid)
                self.lines.append(("label", bid, indent))
                if head.stmts:
                    self._line(indent, "while (1) {")
                    for stmt in head.stmts:
                        self._line(indent + 1, stmt)
                    self._line(indent + 1, f"if ({neg}) break;")
                else:
                    self._line(indent, f"while ({cond}) {{")
                self.loops.append({"head": bid, "exit": exit_bid,
                                   "kind": "while"})
                self._emit_seq(body, indent + 1,
                               stops | {bid, exit_bid} - {None},
                               fallthrough_stop=bid)
                self.loops.pop()
                self._line(indent, "}")
                if exit_bid is None:
                    if taken is None:
                        exit_addr = head.terminator.get("target")
                    else:
                        last = head.insns[-1]
                        exit_addr = last["addr"] + last["size"]
                    self._line(indent,
                               self._jump_stmt(None, exit_addr))
                    return None
                return exit_bid

        # do-while: conditional branch at the tail back to head
        if tail.terminator["kind"] == "cond" and tail_taken == bid \
                and (tail_fall is None or tail_fall > src):
            exit_bid = tail_fall
            self._line(indent, "do {")
            self.loops.append({"head": bid, "exit": exit_bid,
                               "kind": "do"})
            if src > bid:
                self._emit_seq(bid, indent + 1,
                               stops | {src, exit_bid} - {None},
                               fallthrough_stop=src)
            self._emit_block_body(src, indent + 1)
            self.loops.pop()
            self._line(indent,
                       f"}} while ({tail.terminator['cond']});")
            if exit_bid is None:
                return None
            return exit_bid

        # anything else with a back edge: while(1), exits inside
        # become break where they jump to the one exit block
        exits = set()
        for b in range(bid, src + 1):
            for s in self.succ[b]:
                if s is not None and s > src:
                    exits.add(s)
        exit_bid = exits.pop() if len(exits) == 1 else None
        self._line(indent, "while (1) {")
        self.loops.append({"head": bid, "exit": exit_bid,
                           "kind": "infinite"})
        self._emit_seq(bid, indent + 1,
                       stops | {bid, exit_bid} - {None},
                       fallthrough_stop=bid, enter=True)
        self.loops.pop()
        self._line(indent, "}")
        return exit_bid

    # -- main sequence ----------------------------------------------------

    def _emit_seq(self, bid, indent, stops, fallthrough_stop=None,
                  enter=False):
        """emit from bid until a stop block / return / goto.
        returns the stop block reached, or None. enter=True lets
        the first block be a stop block too (while(1) head)."""
        while bid is not None and (enter or bid not in stops):
            if bid in self.emitted:
                self._line(indent, self._jump_stmt(bid))
                return None
            if enter:
                enter = False
                loop_next = False
            else:
                loop_next = self._try_loop(bid, indent, stops)
            if loop_next is not False:
                if loop_next is None:
                    return None
                bid = loop_next
                continue
            self._emit_block_body(bid, indent)
            term = self.blocks[bid].terminator
            kind = term["kind"]
            taken, fall = self.succ[bid]
            if kind == "ret":
                self._emit_return(bid, indent)
                return None
            if kind == "indirect":
                return None
            if kind == "fallthrough":
                if fall is None:
                    return None
                bid = fall
                continue
            if kind == "jump":
                if taken is None:
                    self._line(indent, self._jump_stmt(
                        None, term.get("target")))
                    return None
                if taken == fallthrough_stop:
                    return taken
                if taken in stops or taken in self.emitted:
                    self._line(indent, self._jump_stmt(taken))
                    return None
                bid = taken
                continue
            # conditional branch
            cond, neg = term["cond"], term["neg"]
            if taken is None:
                jump = self._jump_stmt(None, term.get("target"))
                self._line(indent, f"if ({cond}) {jump}")
                if fall is None:
                    return None
                bid = fall
                continue
            if fall is None:
                # fallthrough leaves the window
                last = self.blocks[bid].insns[-1]
                nxt_addr = last["addr"] + last["size"]
                self._line(indent, f"if ({neg}) "
                                   f"{self._jump_stmt(None, nxt_addr)}")
                bid = taken
                continue
            if taken == fall:
                bid = taken
                continue
            if (taken in stops and taken != fallthrough_stop) \
                    or taken in self.emitted:
                self._line(indent,
                           f"if ({cond}) {self._jump_stmt(taken)}")
                if fall in stops:
                    if fall == fallthrough_stop:
                        return fall
                    self._line(indent, self._jump_stmt(fall))
                    return None
                bid = fall
                continue
            if (fall in stops and fall != fallthrough_stop) \
                    or fall in self.emitted:
                self._line(indent,
                           f"if ({neg}) {self._jump_stmt(fall)}")
                bid = taken
                continue
            merge = self.ipdom[bid] if bid < len(self.ipdom) else None
            if merge is not None and merge >= self.n:
                merge = self.n  # exit sentinel, both arms leave
            usable = merge is not None and merge != bid and (
                merge == self.n or merge in stops
                or merge > bid)
            if not usable or taken < bid or fall < bid:
                self._line(indent,
                           f"if ({cond}) {self._jump_stmt(taken)}")
                bid = fall
                continue
            arm_stops = stops | ({merge} if merge < self.n else set())
            if taken == merge:
                self._line(indent, f"if ({neg}) {{")
                self._emit_seq(fall, indent + 1, arm_stops,
                               fallthrough_stop=merge
                               if merge < self.n else None)
                self._line(indent, "}")
            elif fall == merge:
                self._line(indent, f"if ({cond}) {{")
                self._emit_seq(taken, indent + 1, arm_stops,
                               fallthrough_stop=merge
                               if merge < self.n else None)
                self._line(indent, "}")
            else:
                self._line(indent, f"if ({cond}) {{")
                self._emit_seq(taken, indent + 1, arm_stops,
                               fallthrough_stop=merge
                               if merge < self.n else None)
                self._line(indent, "} else {")
                self._emit_seq(fall, indent + 1, arm_stops,
                               fallthrough_stop=merge
                               if merge < self.n else None)
                self._line(indent, "}")
            if merge >= self.n:
                return None
            bid = merge
        return bid

    def run(self):
        if self.n == 0:
            return []
        self._emit_seq(0, 1, set())
        # blocks no structured path reached: dead code, other
        # functions in the window, goto targets. emit in order.
        while len(self.emitted) < self.n:
            bid = min(b for b in range(self.n)
                      if b not in self.emitted)
            self.needed_labels.add(bid)
            before = len(self.emitted)
            self._emit_seq(bid, 1, set())
            if len(self.emitted) == before:
                # should not happen, force progress
                self._emit_block_body(bid, 1)
                term = self.blocks[bid].terminator
                if term["kind"] == "ret":
                    self._emit_return(bid, 1)
        out = []
        for item in self.lines:
            if item[0] == "label":
                _, bid, indent = item
                if bid in self.needed_labels:
                    out.append((max(1, indent - 1),
                                f"{self._label(bid)}:"))
            else:
                out.append(item)
        return out


# ------------------------------------------------------------ public api

def _guess_params(insns, arch, arg_regs):
    """arg regs read before written, up to the first call/ret.
    evidence for how many parameters to declare, nothing more."""
    seen = []
    written = set()
    for insn in insns:
        if insn.get("category") in ("call", "ret"):
            break
        ops = _split_ops(insn.get("operands", ""))
        m, _ = _base_mnemonic(insn)
        dest = None
        if ops and _is_reg(ops[0], arch):
            if arch == "arm64" and m in _ARM_DEST:
                dest = _canon_reg(ops[0], arch)
            if arch == "x86_64" and (m in _X86_WRITE_ONLY
                                     or m.startswith("set")):
                dest = _canon_reg(ops[0], arch)
        for reg in _regs_in(insn.get("operands", ""), arch):
            if reg in arg_regs and reg not in written \
                    and reg != dest and reg not in seen:
                seen.append(reg)
        if dest:
            written.add(dest)
        # two-operand alu writes its first operand too
        if arch == "x86_64" and m in _X86_DEST_RW and ops \
                and _is_reg(ops[0], arch):
            written.add(_canon_reg(ops[0], arch))
    if not seen:
        return []
    count = max(arg_regs.index(r) for r in seen) + 1
    return arg_regs[:count]


def lift_function(instructions, arch, name=None, symbols=None,
                  strings=None):
    """lift one function's instructions to pseudo-c.

    instructions is the dict list disassemble / disassemble_target
    produce. symbols is {addr: name}, strings is {addr: text},
    both optional; call targets and address computations use them
    when they hit. returns {name, arch, pseudocode, stats} where
    stats is {instructions, blocks, lifted, asm_fallback,
    coverage_pct, truncated}. lifted + asm_fallback always equals
    instructions, coverage_pct is lifted as a percentage.
    """
    arch = _norm_arch(arch)
    if arch is None:
        raise DisasmError("lift_function needs an arch")
    if not isinstance(instructions, (list, tuple)):
        raise DisasmError("lift_function needs a list of instructions")
    insns = []
    for i in instructions:
        if not isinstance(i, dict) or "addr" not in i \
                or "mnemonic" not in i:
            continue
        insn = {"size": 4 if arch == "arm64" else 1, "operands": "",
                "text": i["mnemonic"], "category": "other",
                "branch_target": None}
        insn.update(i)
        insns.append(insn)
    truncated = len(insns) > _MAX_INSNS
    if truncated:
        insns = insns[:_MAX_INSNS]
    symbols = _norm_addr_map(symbols)
    strings = _norm_addr_map(strings)
    # names the disassembler already attached, caller wins
    for insn in insns:
        if insn.get("symbol"):
            symbols.setdefault(insn["addr"], insn["symbol"])
        if insn.get("target_symbol") \
                and insn.get("branch_target") is not None:
            symbols.setdefault(insn["branch_target"],
                               insn["target_symbol"])
    if name is None:
        name = f"sub_{insns[0]['addr']:x}" if insns else "sub_0"
    name = _ident(name)
    arg_regs = _ARM_ARG_REGS if arch == "arm64" else _X86_ARG_REGS
    return_reg = "x0" if arch == "arm64" else "rax"

    cfg = build_cfg(insns)
    by_addr = {}
    for insn in insns:
        by_addr.setdefault(insn["addr"], insn)
    blocks = []
    prev = None  # (block, terminator, written) of previous block
    for cfg_block in cfg["blocks"]:
        chunk = [by_addr[a] for a in cfg_block["addrs"]]
        incoming_flags = None
        return_before = False
        if prev is not None:
            prev_block, prev_term, prev_written = prev
            reaches = prev_term["kind"] in ("fallthrough", "cond") \
                or prev_term.get("target") == cfg_block["start"]
            if reaches:
                incoming_flags = prev_block.flags
                return_before = return_reg in prev_written
        block = _Block(chunk, arch, symbols, strings, arg_regs,
                       return_reg, incoming_flags=incoming_flags,
                       return_written_before=return_before)
        block.run()
        blocks.append(block)
        prev = (block, block.terminator, set(block.written))

    lifted = sum(b.lifted for b in blocks)
    fallback = sum(b.fallback for b in blocks)
    total = len(insns)
    coverage = round(100.0 * lifted / total, 1) if total else 0.0
    returns_value = any(b.terminator.get("expr") is not None
                        for b in blocks)
    params = _guess_params(insns, arch, arg_regs)

    header = [
        "// pseudo-c lifting, not a real decompiler.",
        "// args, types and the return value are guesses,",
        "// registers stay registers, asm() is what did not lift.",
        f"// {lifted}/{total} instructions lifted, "
        f"{fallback} asm fallback ({coverage}%)",
    ]
    if truncated:
        header.append(f"// truncated at {_MAX_INSNS} instructions")
    ret_type = "long" if returns_value else "void"
    param_text = ", ".join(f"long {p}" for p in params) or "void"
    lines = header + [f"{ret_type} {name}({param_text}) {{"]
    if blocks:
        # structuring recursion depth follows nesting, give it room
        old_limit = sys.getrecursionlimit()
        needed = len(blocks) * 4 + 1000
        try:
            if needed > old_limit:
                sys.setrecursionlimit(needed)
            body = _Structurer(blocks, cfg, return_reg,
                               returns_value).run()
        finally:
            if sys.getrecursionlimit() != old_limit:
                sys.setrecursionlimit(old_limit)
        for indent, text in body:
            lines.append("    " * indent + text)
    else:
        lines.append("    /* no instructions */")
    if len(lines) > _MAX_LINES:
        lines = lines[:_MAX_LINES]
        lines.append("    /* output truncated */")
        depth = sum(line.count("{") - line.count("}")
                    for line in lines)
        lines.extend("}" * 1 for _ in range(max(0, depth - 1)))
    lines.append("}")
    return {
        "name": name,
        "arch": arch,
        "pseudocode": "\n".join(lines) + "\n",
        "stats": {
            "instructions": total,
            "blocks": len(blocks),
            "lifted": lifted,
            "asm_fallback": fallback,
            "coverage_pct": coverage,
            "truncated": truncated,
        },
    }


# ------------------------------------------------------ string table
# lift_target used to take strings from the caller or not at all,
# which meant the cli/mcp path printed hex addresses. the file
# knows its own strings, go read them at their virtual addresses.

_MAX_STRING_BYTES = 4096     # one string, longer gets skipped
_MAX_TABLE_STRINGS = 100_000
_MAX_SCAN_BYTES = 32 << 20   # per range, a lying section size cap
_UTF16LE_RE = re.compile(rb"(?<![\x20-\x7e])(?:[\x20-\x7e]\x00){3,}"
                         rb"\x00\x00")
# elf metadata: printable bytes that are not program strings.
# a constant landing in .dynstr is a symbol name, not a literal
# the code meant to print.
_METADATA_SECTIONS = {
    ".dynstr", ".strtab", ".shstrtab", ".dynsym", ".symtab",
    ".gnu.hash", ".hash", ".gnu.version", ".gnu.version_r",
    ".rela.dyn", ".rela.plt", ".rel.dyn", ".rel.plt", ".dynamic",
    ".interp", ".eh_frame", ".eh_frame_hdr", ".got", ".got.plt",
    ".init_array", ".fini_array", ".data.rel.ro",
}


def _is_string_section(name):
    # mach-o ranges are named "segment,section"
    sect = name.rsplit(",", 1)[-1]
    return sect in ("__cstring", "__const", ".rdata") or \
        sect == ".rodata" or sect.startswith(".rodata.")


def _decode_string(raw):
    """utf-8 text if raw is all printable, else None"""
    if not raw or len(raw) > _MAX_STRING_BYTES:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    for ch in text:
        if ch in "\t\n\r":
            continue
        if not ch.isprintable():
            return None
    return text


def _scan_range_strings(blob, vaddr, off, size, out):
    end = min(len(blob), off + size, off + _MAX_SCAN_BYTES)
    if off < 0 or off >= end:
        return
    data = blob[off:end]
    # nul-terminated chunks at their exact start address. a chunk
    # glued to binary table bytes fails the printable check and
    # gets skipped, the exact-address pass can still catch it.
    pos = 0
    while pos < len(data) and len(out) < _MAX_TABLE_STRINGS:
        stop = data.find(b"\x00", pos)
        if stop < 0:
            break
        if stop - pos >= 2:
            text = _decode_string(data[pos:stop])
            if text is not None:
                out.setdefault(vaddr + pos, text)
        pos = stop + 1
    # utf16le, pe .rdata mostly. needs the double nul so a lone
    # ascii string does not get read as wide by accident.
    for m in _UTF16LE_RE.finditer(data):
        if len(out) >= _MAX_TABLE_STRINGS:
            break
        text = m.group()[:-2].decode("utf-16-le", "replace")
        if len(text) >= 3:
            out.setdefault(vaddr + m.start(), text)


def _extract_strings(target):
    """{vaddr: text} from the target's own string sections.

    ranges overlap on purpose in disasm._Target (sections plus
    the pt_load covering them), so prefer the named string
    sections and only fall back to every non-exec range when a
    stripped binary has no section names left to go by.
    """
    out = {}
    ranges = [r for r in target.ranges if r[2] and not r[3]]
    picked = [r for r in ranges if _is_string_section(r[4])]
    if not picked:
        picked = [r for r in ranges
                  if r[4] not in _METADATA_SECTIONS
                  and not r[4].startswith(".note")]
        if _has_named_sections(target):
            # sections exist, the load/segment range covering
            # them would only add header bytes as "strings"
            picked = [r for r in picked if _is_named_section(r[4])]
    # smallest first, skip a range another one already covered
    picked.sort(key=lambda r: r[2])
    covered = []
    for vaddr, off, size, _exec, _name in picked:
        if any(vaddr >= lo and vaddr + size <= hi
               for lo, hi in covered):
            continue
        covered.append((vaddr, vaddr + size))
        _scan_range_strings(target.blob, vaddr, off, size, out)
        if len(out) >= _MAX_TABLE_STRINGS:
            break
    return out


def _is_named_section(name):
    # elf/pe sections (.rodata, UPX0), mach-o "segment,section".
    # pt_loads ("load") and mach-o segments (__TEXT) are the
    # unnamed covering ranges.
    if name in ("", "load"):
        return False
    return not (name.startswith("__") and "," not in name)


def _has_named_sections(target):
    return any(_is_named_section(r[4]) for r in target.ranges)


def _containing_range(target, addr):
    best = None
    for r in target.ranges:
        if r[0] <= addr < r[0] + r[2]:
            if best is None or r[2] < best[2]:
                best = r
    return best


def _read_string_at(target, addr):
    """c string at exactly addr, or None. the shape check is the
    same one native_xref uses: mapped, not metadata, printable,
    nul-terminated soon. empty string counts when the nul sits
    right before another string, that is how "" is laid out in
    .rodata (setlocale(6, "") points at the nul before "%lu")."""
    # small constants are char codes and sizes far more often
    # than string addresses (mov esi, 0x20 is a space, and the
    # elf header at 0x20 reads as "@"). the table scan has no
    # floor, it knows which section it is in.
    if addr < 0x1000:
        return None
    got = _containing_range(target, addr)
    if got is None:
        return None
    vaddr, off, size, exec_, name = got
    if name in _METADATA_SECTIONS or name.startswith(".note"):
        return None
    if _has_named_sections(target) and not _is_named_section(name):
        return None  # header / segment padding, not a section
    start = off + (addr - vaddr)
    end = min(len(target.blob), off + size,
              start + _MAX_STRING_BYTES)
    if start < 0 or start >= end:
        return None
    # utf16 first: ascii reading of "H\0i\0" would claim "H"
    m = _UTF16LE_RE.match(target.blob, start, end)
    if m:
        return m.group()[:-2].decode("utf-16-le", "replace")
    stop = target.blob.find(b"\x00", start, end)
    if stop < 0:
        return None
    if stop == start:
        if exec_:
            return None
        nxt = target.blob.find(b"\x00", start + 1, end)
        if nxt > start + 2 and \
                _decode_string(target.blob[start + 1:nxt]):
            return ""
        return None
    if exec_ and stop - start < 3:
        return None
    return _decode_string(target.blob[start:stop])


def _load_target(path, lib, arch):
    """the parsed binary behind path, same picking rules as
    disassemble_target (zip -> lib inside, fat -> slice), or
    None when it is raw code / unreadable. string extraction
    failing must never fail the lift itself."""
    try:
        if isinstance(path, (bytes, bytearray)):
            blob, name = bytes(path), "<bytes>"
        else:
            p = Path(path)
            if not p.is_file() or p.stat().st_size > (512 << 20):
                return None
            blob, name = p.read_bytes(), p.name
        if zipfile.is_zipfile(io.BytesIO(blob)):
            return _zip_target(blob, name, lib, _norm_arch(arch)
                               if arch else None)
        return _sniff(blob, name, _norm_arch(arch) if arch else None)
    except Exception:
        return None


def lift_target(path, symbol=None, addr=None, count=512, arch=None,
                lib=None, offset=None, symbols=None, strings=None,
                name=None):
    """lift a function straight from a binary file.

    thin wrapper over disassemble_target: same start-point rules
    (symbol, then addr, then offset, then entry), then
    lift_function over that window. strings and symbols are
    extracted from the file itself (elf/pe/mach-o, .so inside an
    apk/ipa too) so address computations come out as literals
    and call names; caller-passed symbols/strings merge on top
    and win on conflict. strings_extracted says how many the
    file gave up. on failure the result carries error and empty
    pseudocode, like disassemble_target, instead of raising.
    """
    if not isinstance(count, int) or isinstance(count, bool) \
            or count <= 0:
        return {"name": name or "sub_0", "arch": None,
                "pseudocode": "",
                "stats": {"instructions": 0, "blocks": 0,
                          "lifted": 0, "asm_fallback": 0,
                          "coverage_pct": 0.0, "truncated": False},
                "start_addr": None, "symbol": symbol,
                "strings_extracted": 0,
                "warnings": [], "error": "count must be a "
                "positive integer"}
    result = disassemble_target(path, symbol=symbol, addr=addr,
                                count=min(count, _MAX_INSNS),
                                arch=arch, offset=offset, lib=lib)
    base = {
        "name": name or result.get("symbol") or "sub_0",
        "arch": result.get("arch"),
        "pseudocode": "",
        "stats": {"instructions": 0, "blocks": 0, "lifted": 0,
                  "asm_fallback": 0, "coverage_pct": 0.0,
                  "truncated": count > _MAX_INSNS},
        "start_addr": result.get("start_addr"),
        "symbol": result.get("symbol"),
        "strings_extracted": 0,
        "warnings": result.get("warnings", []),
        "error": result.get("error"),
    }
    if result.get("error") or not result.get("instructions"):
        if not base["error"]:
            base["error"] = "no instructions decoded"
        return base
    # the file's own strings/symbols first, caller's on top
    target = _load_target(path, lib, arch)
    auto_strings = _extract_strings(target) if target else {}
    merged_strings = dict(auto_strings)
    merged_strings.update(_norm_addr_map(strings))
    merged_symbols = target.symbol_map() if target else {}
    merged_symbols.update(_norm_addr_map(symbols))
    func_name = name or result.get("symbol") \
        or f"sub_{result['start_addr']:x}"
    lifted = lift_function(
        result["instructions"], result["arch"], name=func_name,
        symbols=merged_symbols, strings=merged_strings)
    if target is not None:
        # second pass: hex constants still in the output that
        # point at a c string (suffix refs, "", skipped sections)
        extra = {}
        for m in re.finditer(r"0x[0-9a-fA-F]+",
                             lifted["pseudocode"]):
            cand = int(m.group(), 16)
            if cand in merged_strings or cand in merged_symbols \
                    or cand in extra:
                continue
            text = _read_string_at(target, cand)
            if text is not None:
                extra[cand] = text
        if extra:
            auto_strings.update(extra)
            merged_strings.update(extra)
            # caller strings still win over the guess
            merged_strings.update(_norm_addr_map(strings))
            lifted = lift_function(
                result["instructions"], result["arch"],
                name=func_name, symbols=merged_symbols,
                strings=merged_strings)
    base["strings_extracted"] = len(auto_strings)
    lifted["stats"]["truncated"] = lifted["stats"]["truncated"] \
        or count > _MAX_INSNS
    base.update(lifted)
    return base
