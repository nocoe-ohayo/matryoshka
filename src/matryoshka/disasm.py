"""native disassembly, arm64 + x86-64, zero deps.

formats.py can tell you what's in a .so, this is the part that reads
the actual code. hand-written decoders, no capstone. arm64 is the
easy one (fixed 4 byte insns), x86-64 is the usual variable length
mess with prefixes and modrm/sib.

everything is defensive like the rest of the package: unknown
encodings come back as .inst / db instead of blowing up, truncated
files turn into an error dict. the one thing that raises is handing
decode_* something that isn't even an instruction (empty bytes,
word out of range), that's a caller bug.

instruction dicts look like:
    {addr, size, bytes, mnemonic, operands, text,
     branch_target, category}
bytes is the raw encoding as a hex string, text is
"mnemonic operands" ready to print. branch_target is where a
branch/call goes, and also where adr/adrp/ldr-literal and x86
rip-relative operands point, since that's what you want for xrefs
anyway. category is one of call/branch/ret/load/store/alu/other.
disassemble_target adds symbol / target_symbol when it knows names.

build_cfg turns a linear instruction list into basic blocks.
that's a linear-scan cfg, not control-flow recovery: indirect
branches have no target, code outside the window is an edge to
nowhere, and bytes that are really data still decode as insns.
"""

from __future__ import annotations

import lzma
import os
import struct
import zipfile
import zlib
from pathlib import Path

__all__ = [
    "DisasmError",
    "build_cfg",
    "decode_arm64",
    "decode_x86_64",
    "disassemble",
    "disassemble_target",
]


class DisasmError(ValueError):
    pass


def _sx(v, bits):
    """sign extend v from bits wide"""
    if v >> (bits - 1):
        v -= 1 << bits
    return v


def _imm(v):
    return f"#0x{v:x}" if v >= 0 else f"#-0x{-v:x}"


def _insn(addr, raw, mnemonic, operands, category, target=None):
    text = mnemonic + (" " + operands if operands else "")
    return {
        "addr": addr,
        "size": len(raw),
        "bytes": raw.hex(),
        "mnemonic": mnemonic,
        "operands": operands,
        "text": text,
        "branch_target": target,
        "category": category,
    }


# ------------------------------------------------------------------ arm64

_COND = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
         "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"]
_SHIFT = ["lsl", "lsr", "asr", "ror"]
_EXT = ["uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"]


def _xr(n, sp=False):
    if n == 31:
        return "sp" if sp else "xzr"
    return f"x{n}"


def _wr(n, sp=False):
    if n == 31:
        return "wsp" if sp else "wzr"
    return f"w{n}"


def _gr(n, sf, sp=False):
    return _xr(n, sp) if sf else _wr(n, sp)


def _fpr(n, letter):
    return f"{letter}{n}"


def _bitmask(n_bit, imms, immr, datasize):
    """the DecodeBitMasks dance from the arm manual.

    logical immediates are a rotated run of ones, replicated.
    returns the value or None if the encoding is reserved.
    """
    x = (n_bit << 6) | (~imms & 0x3F)
    if not x:
        return None
    length = x.bit_length() - 1
    if length < 1:
        return None
    esize = 1 << length
    if esize > datasize:
        return None
    levels = esize - 1
    s, r = imms & levels, immr & levels
    if s == levels:
        return None  # all-ones element is reserved here
    elem = (1 << (s + 1)) - 1
    if r:
        elem = ((elem >> r) | (elem << (esize - r))) & \
            ((1 << esize) - 1)
    out, shift = 0, 0
    while shift < datasize:
        out |= elem << shift
        shift += esize
    return out & ((1 << datasize) - 1)


# system registers we actually see in android libs. key is
# (op0, op1, crn, crm, op2), anything else prints s3_x_cx_cx_x style.
_SYSREG = {
    (3, 0, 0, 0, 0): "midr_el1", (3, 0, 0, 0, 5): "mpidr_el1",
    (3, 0, 0, 0, 6): "revidr_el1",
    (3, 0, 0, 4, 0): "id_aa64pfr0_el1", (3, 0, 0, 4, 1): "id_aa64pfr1_el1",
    (3, 0, 0, 6, 0): "id_aa64isar0_el1", (3, 0, 0, 6, 1): "id_aa64isar1_el1",
    (3, 0, 0, 7, 0): "id_aa64mmfr0_el1", (3, 0, 0, 7, 1): "id_aa64mmfr1_el1",
    (3, 0, 1, 0, 0): "sctlr_el1", (3, 0, 2, 0, 0): "ttbr0_el1",
    (3, 0, 2, 0, 1): "ttbr1_el1", (3, 0, 2, 0, 2): "tcr_el1",
    (3, 0, 4, 0, 0): "spsr_el1", (3, 0, 4, 0, 1): "elr_el1",
    (3, 0, 4, 1, 0): "sp_el0", (3, 4, 4, 1, 0): "sp_el1",
    (3, 0, 4, 2, 0): "spsel", (3, 0, 4, 2, 2): "currentel",
    (3, 0, 5, 2, 0): "esr_el1", (3, 0, 6, 0, 0): "far_el1",
    (3, 0, 12, 0, 0): "vbar_el1", (3, 0, 13, 0, 4): "tpidr_el1",
    (3, 0, 14, 1, 0): "cntkctl_el1",
    (3, 3, 0, 0, 1): "ctr_el0", (3, 3, 0, 0, 7): "dczid_el0",
    (3, 3, 4, 2, 0): "nzcv", (3, 3, 4, 2, 1): "daif",
    (3, 3, 4, 4, 0): "fpcr", (3, 3, 4, 4, 1): "fpsr",
    (3, 3, 9, 12, 0): "pmcr_el0", (3, 3, 9, 13, 0): "pmccntr_el0",
    (3, 3, 13, 0, 2): "tpidr_el0", (3, 3, 13, 0, 3): "tpidrro_el0",
    (3, 3, 14, 0, 0): "cntfrq_el0", (3, 3, 14, 0, 1): "cntpct_el0",
    (3, 3, 14, 0, 2): "cntvct_el0", (3, 3, 14, 3, 1): "cntv_ctl_el0",
    (3, 3, 14, 3, 2): "cntv_cval_el0",
}

_HINTS = {
    0: "nop", 1: "yield", 2: "wfe", 3: "wfi", 4: "sev", 5: "sevl",
    6: "dgh", 7: "xpaclri", 8: "pacia1716", 10: "pacib1716",
    12: "autia1716", 14: "autib1716", 16: "esb", 17: "psb csync",
    18: "tsb csync", 20: "csdb", 24: "paciaz", 25: "paciasp",
    26: "pacibz", 27: "pacibsp", 28: "autiaz", 29: "autiasp",
    30: "autibz", 31: "autibsp", 32: "bti", 34: "bti c",
    36: "bti j", 38: "bti jc",
}

_BARRIER = {15: "sy", 14: "st", 13: "ld", 11: "ish", 10: "ishst",
            9: "ishld", 7: "nsh", 6: "nshst", 5: "nshld",
            3: "osh", 2: "oshst", 1: "oshld"}

# sys ops worth naming, (op1, crn, crm, op2) -> name. dc/ic/tlbi/at
# show up in jit and cache-flush code all the time.
_SYSOPS = {
    (3, 7, 4, 1): "dc zva", (3, 7, 6, 1): "dc ivac",
    (3, 7, 6, 2): "dc isw", (3, 7, 10, 1): "dc cvac",
    (3, 7, 10, 2): "dc csw", (3, 7, 11, 1): "dc cvau",
    (3, 7, 12, 1): "dc cvap", (3, 7, 13, 1): "dc cvadp",
    (3, 7, 14, 1): "dc civac", (3, 7, 14, 2): "dc cisw",
    (0, 7, 5, 0): "ic iallu", (0, 7, 5, 1): "ic ialluis",
    (3, 7, 5, 1): "ic ivau",
    (0, 8, 3, 0): "tlbi vmalle1is", (0, 8, 7, 0): "tlbi vmalle1",
    (0, 8, 3, 1): "tlbi vae1is", (0, 8, 7, 1): "tlbi vae1",
    (0, 8, 3, 3): "tlbi aside1is", (0, 8, 7, 3): "tlbi aside1",
    (0, 7, 8, 0): "at s1e1r", (0, 7, 8, 1): "at s1e1w",
    (0, 7, 8, 2): "at s1e0r", (0, 7, 8, 3): "at s1e0w",
}


def _arm64_system(w):
    """the 0xd5xxxxxx space: hints, barriers, msr/mrs, sys"""
    load = (w >> 21) & 1
    op0 = 2 + ((w >> 19) & 1)
    op1, crn, crm, op2 = (w >> 16) & 7, (w >> 12) & 15, \
        (w >> 8) & 15, (w >> 5) & 7
    rt = w & 31
    if not load and op1 == 3 and rt == 31:
        if crn == 2:  # hint, imm7 is crm:op2
            imm = (crm << 3) | op2
            name = _HINTS.get(imm)
            if name:
                if " " in name:
                    head, tail = name.split(" ", 1)
                    return head, tail, "other", None
                return name, "", "other", None
            return "hint", _imm(imm), "other", None
        if crn == 3:  # barriers + clrex
            if op2 == 2:
                ops = "" if crm == 15 else _imm(crm)
                return "clrex", ops, "other", None
            name = {4: "dsb", 5: "dmb", 6: "isb"}.get(op2)
            if name:
                if name == "isb" and crm == 15:
                    return "isb", "", "other", None
                opt = _BARRIER.get(crm, f"#{crm}")
                return name, opt, "other", None
            return None
        if crn == 4:  # msr with immediate, pstate fields (op1=3 set)
            name = {(3, 6): "daifset", (3, 7): "daifclr",
                    (3, 2): "dit", (3, 4): "ssbs",
                    (3, 5): "tco"}.get((op1, op2))
            if name:
                return "msr", f"{name}, {_imm(crm)}", "other", None
    if not load and crn == 4 and rt == 31 and op0 == 3:
        name = {(0, 5): "spsel", (0, 3): "uao", (0, 4): "pan"}.get(
            (op1, op2))
        if name:
            return "msr", f"{name}, {_imm(crm)}", "other", None
    if not load and crn in (7, 8, 9, 10, 11):
        name = _SYSOPS.get((op1, crn, crm, op2))
        if name:
            ops = name.split(" ", 1)[1]
            if rt != 31:
                ops += f", {_xr(rt)}"
            return name.split(" ")[0], ops, "other", None
        ops = f"#{op1}, c{crn}, c{crm}, #{op2}"
        if rt != 31:
            ops += f", {_xr(rt)}"
        return "sys", ops, "other", None
    # plain mrs/msr of a system register
    reg = _SYSREG.get((op0, op1, crn, crm, op2),
                      f"s{op0}_{op1}_c{crn}_c{crm}_{op2}")
    if load:
        return "mrs", f"{_xr(rt)}, {reg}", "other", None
    return "msr", f"{reg}, {_xr(rt)}", "other", None


def _arm64_dp_imm(w, addr):
    """add/sub/logical/move-wide/bitfield/extract/adr, bits 28-23 pick"""
    sf = w >> 31
    rd, rn = w & 31, (w >> 5) & 31
    group = w & 0x1F800000
    if w & 0x1F000000 == 0x10000000:  # adr / adrp
        imm = _sx((((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3), 21)
        if sf:
            target = (addr & ~0xFFF) + (imm << 12)
            return "adrp", f"{_xr(rd)}, 0x{target & 0xFFFFFFFFFFFFFFFF:x}", \
                "alu", target
        target = addr + imm
        return "adr", f"{_xr(rd)}, 0x{target & 0xFFFFFFFFFFFFFFFF:x}", \
            "alu", target
    if group == 0x11000000:  # add/sub immediate
        op, s_flag = (w >> 30) & 1, (w >> 29) & 1
        shift = (w >> 22) & 3
        if shift > 1:
            return None
        imm = (w >> 10) & 0xFFF
        name = ("sub" if op else "add") + ("s" if s_flag else "")
        imm_s = _imm(imm) + (", lsl #12" if shift else "")
        if s_flag and rd == 31:
            return ("cmp" if op else "cmn"), \
                f"{_gr(rn, sf, sp=True)}, {imm_s}", "alu", None
        if not op and not s_flag and imm == 0 and not shift \
                and (rn == 31 or rd == 31):
            # mov to/from sp is really add #0
            return "mov", f"{_gr(rd, sf, sp=True)}, {_gr(rn, sf, sp=True)}", \
                "alu", None
        return name, f"{_gr(rd, sf, sp=True)}, {_gr(rn, sf, sp=True)}, " \
            f"{imm_s}", "alu", None
    if group == 0x12000000:  # logical immediate, bitmask encoded
        opc = (w >> 29) & 3
        val = _bitmask((w >> 22) & 1, (w >> 10) & 63, (w >> 16) & 63,
                       64 if sf else 32)
        if val is None or (not sf and (w >> 22) & 1):
            return None
        name = ["and", "orr", "eor", "ands"][opc]
        if opc == 3 and rd == 31:
            return "tst", f"{_gr(rn, sf)}, {_imm(val)}", "alu", None
        if opc == 1 and rn == 31:
            return "mov", f"{_gr(rd, sf, sp=True)}, {_imm(val)}", \
                "alu", None
        # rd can be sp here, rn can't (31 is xzr)
        return name, f"{_gr(rd, sf, sp=(opc != 3))}, {_gr(rn, sf)}, " \
            f"{_imm(val)}", "alu", None
    if group == 0x12800000:  # movz/movk/movn
        opc, hw = (w >> 29) & 3, (w >> 21) & 3
        imm = (w >> 5) & 0xFFFF
        if opc == 1 or (not sf and hw > 1):
            return None
        shift = hw * 16
        if opc == 2:  # movz, plain mov when it fits in one go
            if not shift:
                return "mov", f"{_gr(rd, sf)}, {_imm(imm)}", "alu", None
            return "movz", f"{_gr(rd, sf)}, {_imm(imm)}, lsl #{shift}", \
                "alu", None
        if opc == 3:
            ops = f"{_gr(rd, sf)}, {_imm(imm)}"
            if shift:
                ops += f", lsl #{shift}"
            return "movk", ops, "alu", None
        # movn: mov of the complemented value reads better
        if not shift:
            val = ~imm & ((1 << (64 if sf else 32)) - 1)
            signed = _sx(val, 64 if sf else 32)
            return "mov", f"{_gr(rd, sf)}, {_imm(signed)}", "alu", None
        return "movn", f"{_gr(rd, sf)}, {_imm(imm)}, lsl #{shift}", \
            "alu", None
    if group == 0x13000000:  # bitfield: sbfm / bfm / ubfm + aliases
        opc = (w >> 29) & 3
        if opc == 3 or ((w >> 22) & 1) != sf:
            return None
        immr, imms = (w >> 16) & 63, (w >> 10) & 63
        size = 64 if sf else 32
        if immr >= size or imms >= size:
            return None
        rd_s, rn_s = _gr(rd, sf), _gr(rn, sf)
        if opc == 2:  # ubfm
            if immr == 0 and imms == 7:
                return "uxtb", f"{_wr(rd)}, {_wr(rn)}", "alu", None
            if immr == 0 and imms == 15:
                return "uxth", f"{_wr(rd)}, {_wr(rn)}", "alu", None
            if sf and immr == 0 and imms == 31:
                return "uxtw", f"{_xr(rd)}, {_wr(rn)}", "alu", None
            if imms == size - 1 and immr:
                return "lsr", f"{rd_s}, {rn_s}, #{immr}", "alu", None
            if imms < immr:
                if imms + 1 == immr:
                    return "lsl", f"{rd_s}, {rn_s}, #{size - immr}", \
                        "alu", None
                return "ubfiz", f"{rd_s}, {rn_s}, #{size - immr}, " \
                    f"#{imms + 1}", "alu", None
            return "ubfx", f"{rd_s}, {rn_s}, #{immr}, " \
                f"#{imms - immr + 1}", "alu", None
        if opc == 0:  # sbfm
            if immr == 0 and imms in (7, 15, 31) and (sf or imms < 31):
                name = {7: "sxtb", 15: "sxth", 31: "sxtw"}[imms]
                return name, f"{rd_s}, {_wr(rn)}", "alu", None
            if imms == size - 1 and immr:
                return "asr", f"{rd_s}, {rn_s}, #{immr}", "alu", None
            if imms < immr:
                return "sbfiz", f"{rd_s}, {rn_s}, #{size - immr}, " \
                    f"#{imms + 1}", "alu", None
            return "sbfx", f"{rd_s}, {rn_s}, #{immr}, " \
                f"#{imms - immr + 1}", "alu", None
        # bfm
        if imms < immr:
            return "bfi", f"{rd_s}, {rn_s}, #{size - immr}, " \
                f"#{imms + 1}", "alu", None
        return "bfxil", f"{rd_s}, {rn_s}, #{immr}, " \
            f"#{imms - immr + 1}", "alu", None
    if group == 0x13800000:  # extr, ror when rn == rm
        if ((w >> 29) & 3) or ((w >> 22) & 1) != sf or (w >> 21) & 1:
            return None
        rm, imms = (w >> 16) & 31, (w >> 10) & 63
        if imms >= (64 if sf else 32):
            return None
        if rn == rm:
            return "ror", f"{_gr(rd, sf)}, {_gr(rn, sf)}, #{imms}", \
                "alu", None
        return "extr", f"{_gr(rd, sf)}, {_gr(rn, sf)}, {_gr(rm, sf)}, " \
            f"#{imms}", "alu", None
    return None


def _arm64_dp_reg(w):
    """shifted/extended register alu + the 1/2/3-source families"""
    sf = w >> 31
    rd, rn, rm = w & 31, (w >> 5) & 31, (w >> 16) & 31
    top = w & 0x1F000000
    if top == 0x0A000000:  # logical, shifted register
        opc, shift, n_bit = (w >> 29) & 3, (w >> 22) & 3, (w >> 21) & 1
        amount = (w >> 10) & 63
        if not sf and amount >= 32:
            return None
        base = ["and", "orr", "eor", "ands"][opc]
        if n_bit:
            base = ["bic", "orn", "eon", "bics"][opc]
        tail = f", {_SHIFT[shift]} #{amount}" if amount else ""
        if opc == 1 and rn == 31 and not shift and not amount:
            if n_bit:
                return "mvn", f"{_gr(rd, sf)}, {_gr(rm, sf)}", "alu", None
            return "mov", f"{_gr(rd, sf)}, {_gr(rm, sf)}", "alu", None
        if opc == 3 and rd == 31 and not n_bit:
            return "tst", f"{_gr(rn, sf)}, {_gr(rm, sf)}{tail}", \
                "alu", None
        return base, f"{_gr(rd, sf)}, {_gr(rn, sf)}, {_gr(rm, sf)}{tail}", \
            "alu", None
    if top == 0x0B000000:  # add/sub, shifted or extended register
        op, s_flag = (w >> 30) & 1, (w >> 29) & 1
        name = ("sub" if op else "add") + ("s" if s_flag else "")
        if (w >> 21) & 1:  # extended register form
            if (w >> 22) & 3:
                return None
            option, amount = (w >> 13) & 7, (w >> 10) & 7
            if amount > 4:
                return None
            # byte/half/word extends read a w reg even in 64-bit ops
            rm_s = _xr(rm) if (sf and option in (3, 7)) else _wr(rm)
            if option == 3:
                tail = f", lsl #{amount}" if amount else ""
            else:
                tail = f", {_EXT[option]}"
                if amount:
                    tail += f" #{amount}"
            if s_flag and rd == 31:
                return ("cmp" if op else "cmn"), \
                    f"{_gr(rn, sf, sp=True)}, {rm_s}{tail}", "alu", None
            return name, f"{_gr(rd, sf, sp=True)}, " \
                f"{_gr(rn, sf, sp=True)}, {rm_s}{tail}", "alu", None
        shift, amount = (w >> 22) & 3, (w >> 10) & 63
        if shift == 3 or (not sf and amount >= 32):
            return None
        tail = f", {_SHIFT[shift]} #{amount}" if amount else ""
        if s_flag and rd == 31:
            return ("cmp" if op else "cmn"), \
                f"{_gr(rn, sf)}, {_gr(rm, sf)}{tail}", "alu", None
        if op and rn == 31 and not shift and not amount:
            return ("negs" if s_flag else "neg"), \
                f"{_gr(rd, sf)}, {_gr(rm, sf)}", "alu", None
        return name, f"{_gr(rd, sf)}, {_gr(rn, sf)}, {_gr(rm, sf)}{tail}", \
            "alu", None
    if top == 0x1B000000:  # madd/msub and the long multiplies
        op54, o0, ra = (w >> 21) & 7, (w >> 15) & 1, (w >> 10) & 31
        if op54 == 0:
            if ra == 31:
                return ("mneg" if o0 else "mul"), \
                    f"{_gr(rd, sf)}, {_gr(rn, sf)}, {_gr(rm, sf)}", \
                    "alu", None
            return ("msub" if o0 else "madd"), \
                f"{_gr(rd, sf)}, {_gr(rn, sf)}, {_gr(rm, sf)}, " \
                f"{_gr(ra, sf)}", "alu", None
        if not sf:
            return None
        if op54 in (1, 5):  # smaddl / umaddl (+ smsubl/umsubl, mull)
            stem = "s" if op54 == 1 else "u"
            if ra == 31 and not o0:
                return stem + "mull", f"{_xr(rd)}, {_wr(rn)}, {_wr(rm)}", \
                    "alu", None
            return stem + ("msubl" if o0 else "maddl"), \
                f"{_xr(rd)}, {_wr(rn)}, {_wr(rm)}, {_xr(ra)}", "alu", None
        if op54 in (2, 6) and ra == 31 and not o0:
            return ("smulh" if op54 == 2 else "umulh"), \
                f"{_xr(rd)}, {_xr(rn)}, {_xr(rm)}", "alu", None
        return None
    if top != 0x1A000000:
        return None
    kind = (w >> 21) & 0xFF
    if kind == 0xD4:  # conditional select
        if (w >> 29) & 1:
            return None
        op, op2, cond = (w >> 30) & 1, (w >> 10) & 3, (w >> 12) & 15
        name = {(0, 0): "csel", (0, 1): "csinc",
                (1, 0): "csinv", (1, 1): "csneg"}.get((op, op2))
        if not name:
            return None
        inv = _COND[cond ^ 1]
        if rn == 31 and rm == 31 and name in ("csinc", "csinv"):
            return ("cset" if name == "csinc" else "csetm"), \
                f"{_gr(rd, sf)}, {inv}", "alu", None
        if rn == rm and name != "csel":
            alias = {"csinc": "cinc", "csinv": "cinv",
                     "csneg": "cneg"}[name]
            return alias, f"{_gr(rd, sf)}, {_gr(rn, sf)}, {inv}", \
                "alu", None
        return name, f"{_gr(rd, sf)}, {_gr(rn, sf)}, {_gr(rm, sf)}, " \
            f"{_COND[cond]}", "alu", None
    if kind == 0xD2:  # conditional compare
        if not (w >> 29) & 1:
            return None
        op, op2 = (w >> 30) & 1, (w >> 10) & 3
        cond, nzcv = (w >> 12) & 15, w & 15
        if (w >> 4) & 1:
            return None
        name = "ccmp" if op else "ccmn"
        if op2 == 0:
            src = _gr(rm, sf)
        elif op2 == 2:
            src = _imm(rm)  # rm field is really a 5-bit immediate
        else:
            return None
        return name, f"{_gr(rn, sf)}, {src}, #{nzcv}, {_COND[cond]}", \
            "alu", None
    if kind != 0xD6:
        return None
    opcode = (w >> 10) & 63
    if (w >> 30) & 1:  # 1-source: rev/clz/cls/rbit family
        if rm or (w >> 29) & 1:
            return None
        name = {0: "rbit", 1: "rev16", 4: "clz", 5: "cls"}.get(opcode)
        if opcode == 2:
            name = "rev32" if sf else "rev"
        elif opcode == 3 and sf:
            name = "rev"
        if not name:
            return None
        return name, f"{_gr(rd, sf)}, {_gr(rn, sf)}", "alu", None
    if (w >> 29) & 1:
        return None
    # 2-source
    if 16 <= opcode <= 23:  # crc32*, rd/rn always w
        name = ["crc32b", "crc32h", "crc32w", "crc32x",
                "crc32cb", "crc32ch", "crc32cw", "crc32cx"][opcode - 16]
        if opcode in (19, 23) and not sf:
            return None
        rm_s = _xr(rm) if opcode in (19, 23) else _wr(rm)
        return name, f"{_wr(rd)}, {_wr(rn)}, {rm_s}", "alu", None
    name = {2: "udiv", 3: "sdiv", 8: "lsl", 9: "lsr",
            10: "asr", 11: "ror"}.get(opcode)
    if not name:
        return None
    return name, f"{_gr(rd, sf)}, {_gr(rn, sf)}, {_gr(rm, sf)}", \
        "alu", None


def _prfop(n):
    kind = ["pld", "pli", "pst", "pst"][n >> 4 & 3] if n < 32 else None
    if kind is None or (n >> 4) == 3:
        return f"#{n}"
    level = (n >> 1) & 3
    if level == 3:
        return f"#{n}"
    return f"{kind}l{level + 1}{'strm' if n & 1 else 'keep'}"


def _ls_name(size, opc, vec):
    """load/store single naming. returns (mnemonic, reg letter, scale)
    or None. opc: 0 store, 1 load, 2/3 sign-extending loads (int) or
    the 128-bit forms (vec)."""
    if vec:
        # size:opc<1> together give the access size for simd regs
        if opc in (0, 1):
            letter = "bhsd"[size]
            return ("str" if opc == 0 else "ldr"), letter, size
        if size == 0 and opc in (2, 3):
            return ("str" if opc == 2 else "ldr"), "q", 4
        return None
    if size == 3 and opc == 2:
        return "prfm", None, 3
    names = {
        0: ["strb", "ldrb", "ldrsb", "ldrsb"],
        1: ["strh", "ldrh", "ldrsh", "ldrsh"],
        2: ["str", "ldr", "ldrsw", None],
        3: ["str", "ldr", None, None],
    }[size][opc]
    if not names:
        return None
    # which register file width the rt field means
    if opc == 2:
        letter = "x"  # sign extend to 64
    elif opc == 3:
        letter = "w"  # sign extend to 32
    elif size == 3:
        letter = "x"
    else:
        letter = "w"
    return names, letter, size


def _arm64_loadstore(w, addr):
    size, vec, opc = w >> 30, (w >> 26) & 1, (w >> 22) & 3
    rn, rt = (w >> 5) & 31, w & 31
    if (w & 0x3B000000) == 0x18000000:  # ldr literal
        target = addr + _sx((w >> 5) & 0x7FFFF, 19) * 4
        if vec:
            letter = {0: "s", 1: "d", 2: "q"}.get(size)
            if not letter:
                return None
            return "ldr", f"{letter}{rt}, 0x{target:x}", "load", target
        name = {0: ("ldr", "w"), 1: ("ldr", "x"),
                2: ("ldrsw", "x")}.get(size)
        if size == 3:
            return "prfm", f"{_prfop(rt)}, 0x{target:x}", "load", target
        return name[0], f"{name[1]}{rt}, 0x{target:x}", "load", target
    if (w & 0x3A000000) == 0x28000000:  # load/store pair
        mode, load = (w >> 23) & 3, (w >> 22) & 1
        imm7, rt2 = _sx((w >> 15) & 127, 7), (w >> 10) & 31
        if vec:
            letter = {0: "s", 1: "d", 2: "q"}.get(size)
            if not letter:
                return None
            scale = size + 2
            regs = f"{letter}{rt}, {letter}{rt2}"
        elif size == 0:
            scale, regs = 2, f"{_wr(rt)}, {_wr(rt2)}"
        elif size == 2:
            scale, regs = 3, f"{_xr(rt)}, {_xr(rt2)}"
        elif size == 1 and load:
            scale, regs = 2, f"{_xr(rt)}, {_xr(rt2)}"
        else:
            return None
        stem = ("ldp" if load else "stp")
        if size == 1 and not vec:
            stem = "ldpsw"
        off = imm7 << scale
        base = _xr(rn, sp=True)
        if mode == 0:
            stem = "ldnp" if load else "stnp"
            mem = f"[{base}]" if not off else f"[{base}, {_imm(off)}]"
        elif mode == 1:
            mem = f"[{base}], {_imm(off)}"
        elif mode == 3:
            mem = f"[{base}, {_imm(off)}]!"
        else:
            mem = f"[{base}]" if not off else f"[{base}, {_imm(off)}]"
        return stem, f"{regs}, {mem}", "load" if load else "store", None
    if (w & 0x3A000000) != 0x38000000:
        return None
    # single register forms. bit24 = unsigned imm, bit21 = register
    # offset / atomics, otherwise imm9 with bits 11-10 picking flavor.
    if (w & 0x3FFFFC00) == 0x38BFC000:  # ldapr, hiding in this space
        suffix = "b" if size == 0 else "h" if size == 1 else ""
        reg = _xr(rt) if size == 3 else _wr(rt)
        return "ldapr" + suffix, f"{reg}, [{_xr(rn, sp=True)}]", \
            "load", None
    named = _ls_name(size, opc, vec)
    if (w >> 24) & 1:  # unsigned immediate, scaled
        if not named:
            return None
        name, letter, scale = named
        off = ((w >> 10) & 0xFFF) << scale
        mem = f"[{_xr(rn, sp=True)}]"
        if off:
            mem = f"[{_xr(rn, sp=True)}, {_imm(off)}]"
        reg = _prfop(rt) if name == "prfm" else f"{letter}{rt}"
        cat = "store" if opc == 0 or (vec and opc == 2) else "load"
        return name, f"{reg}, {mem}", cat, None
    if (w >> 21) & 1:
        if ((w >> 10) & 3) == 2:  # register offset
            if not named:
                return None
            name, letter, scale = named
            rm, option, s_bit = (w >> 16) & 31, (w >> 13) & 7, \
                (w >> 12) & 1
            if option in (0, 1, 4, 5):
                return None  # those extends don't exist here
            rm_s = _xr(rm) if option in (3, 7) else _wr(rm)
            if option == 3:
                tail = f", lsl #{scale}" if s_bit else ""
            else:
                tail = f", {_EXT[option]}"
                if s_bit:
                    tail += f" #{scale}"
            reg = _prfop(rt) if name == "prfm" else f"{letter}{rt}"
            cat = "store" if opc == 0 or (vec and opc == 2) else "load"
            return name, f"{reg}, [{_xr(rn, sp=True)}, {rm_s}{tail}]", \
                cat, None
        if ((w >> 10) & 3) == 0 and not vec:
            return _arm64_atomic(w)  # lse atomics live here
        return None
    # imm9 forms
    if not named:
        return None
    name, letter, scale = named
    imm9 = _sx((w >> 12) & 511, 9)
    flavor = (w >> 10) & 3
    base = _xr(rn, sp=True)
    reg = _prfop(rt) if name == "prfm" else f"{letter}{rt}"
    cat = "store" if opc == 0 or (vec and opc == 2) else "load"
    if flavor == 0:  # unscaled: ldur/stur and friends
        if name == "prfm":
            name = "prfum"
        elif name.startswith("ldr") or name.startswith("str"):
            name = name[:2] + "ur" + name[3:]
        mem = f"[{base}]" if not imm9 else f"[{base}, {_imm(imm9)}]"
        return name, f"{reg}, {mem}", cat, None
    if flavor == 2:  # unprivileged
        if name == "prfm":
            return None
        name = name[:2] + "tr" + name[3:]
        mem = f"[{base}]" if not imm9 else f"[{base}, {_imm(imm9)}]"
        return name, f"{reg}, {mem}", cat, None
    if flavor == 3:
        return name, f"{reg}, [{base}, {_imm(imm9)}]!", cat, None
    return name, f"{reg}, [{base}], {_imm(imm9)}", cat, None


def _arm64_atomic(w):
    """lse atomics: ldadd/swp/ldclr/... in the load/store space"""
    size = w >> 30
    a_bit, r_bit = (w >> 23) & 1, (w >> 22) & 1
    rs, o3, opc = (w >> 16) & 31, (w >> 15) & 1, (w >> 12) & 7
    rn, rt = (w >> 5) & 31, w & 31
    if o3:
        if opc:
            return None
        stem = "swp"
    else:
        stem = ["ldadd", "ldclr", "ldeor", "ldset",
                "ldsmax", "ldsmin", "ldumax", "ldumin"][opc]
    suffix = "b" if size == 0 else "h" if size == 1 else ""
    reg = _xr if size == 3 else _wr
    mem = f"[{_xr(rn, sp=True)}]"
    if rt == 31 and stem != "swp":
        # store-only spelling: stadd, stclr, ... release bit only
        name = "st" + stem[2:] + ("l" if r_bit else "") + suffix
        return name, f"{reg(rs)}, {mem}", "store", None
    name = stem + ("a" if a_bit else "") + ("l" if r_bit else "") + suffix
    return name, f"{reg(rs)}, {reg(rt)}, {mem}", "load", None


def _arm64_exclusive(w):
    """ldxr/stxr/ldar/stlr/cas and the pair versions"""
    size = w >> 30
    o2, load, o1 = (w >> 23) & 1, (w >> 22) & 1, (w >> 21) & 1
    rs, o0, rt2 = (w >> 16) & 31, (w >> 15) & 1, (w >> 10) & 31
    rn, rt = (w >> 5) & 31, w & 31
    suffix = "b" if size == 0 else "h" if size == 1 else ""
    reg = _xr if size == 3 else _wr
    mem = f"[{_xr(rn, sp=True)}]"
    if o2 and not o1:  # ldar/stlr
        if rs == 31:
            if rt2 != 31:
                return None
            name = ("ldar" if load else "stlr") + suffix
            return name, f"{reg(rt)}, {mem}", \
                "load" if load else "store", None
        return None
    if o2 and o1:  # cas, a = load bit, l = o0
        if rt2 != 31:
            return None
        name = "cas" + ("a" if load else "") + ("l" if o0 else "") + suffix
        return name, f"{reg(rs)}, {reg(rt)}, {mem}", "load", None
    if o2:
        return None
    if o1:  # pair forms, size is 2 (w pair) or 3 (x pair)
        if size < 2:
            return None
        pair = _xr if size == 3 else _wr
        if load:
            if rs != 31:
                return None
            name = "ldaxp" if o0 else "ldxp"
            return name, f"{pair(rt)}, {pair(rt2)}, {mem}", "load", None
        name = "stlxp" if o0 else "stxp"
        return name, f"{_wr(rs)}, {pair(rt)}, {pair(rt2)}, {mem}", \
            "store", None
    if rt2 != 31:
        return None
    if load:
        if rs != 31:
            return None
        name = ("ldaxr" if o0 else "ldxr") + suffix
        return name, f"{reg(rt)}, {mem}", "load", None
    name = ("stlxr" if o0 else "stxr") + suffix
    return name, f"{_wr(rs)}, {reg(rt)}, {mem}", "store", None


def _fp_imm8(imm8):
    """the little 8-bit float immediate fmov uses"""
    sign = -1.0 if imm8 >> 7 else 1.0
    exp = ((imm8 >> 4) & 7) ^ 4
    return sign * (1 + (imm8 & 15) / 16) * (2.0 ** (exp - 3))


def _arm64_fp(w):
    """scalar fp: data-processing, compares, conversions, fmadd"""
    rd, rn, rm = w & 31, (w >> 5) & 31, (w >> 16) & 31
    if (w & 0x1F000000) == 0x1F000000:  # fmadd family, 3-source
        letter = {0: "s", 1: "d", 3: "h"}.get((w >> 22) & 3)
        if not letter:
            return None
        ra = (w >> 10) & 31
        name = {(0, 0): "fmadd", (0, 1): "fmsub",
                (1, 0): "fnmadd", (1, 1): "fnmsub"}[
                    ((w >> 21) & 1, (w >> 15) & 1)]
        return name, f"{letter}{rd}, {letter}{rn}, {letter}{rm}, " \
            f"{letter}{ra}", "alu", None
    if (w & 0x7F000000) != 0x1E000000:
        return None
    sf, ftype = w >> 31, (w >> 22) & 3
    letter = {0: "s", 1: "d", 3: "h"}.get(ftype)
    rmode, opcode = (w >> 19) & 3, (w >> 15) & 15
    low = (w >> 10) & 31
    if (w & 0x7FFFFC00) == 0x1EAE0000:  # fmov x, v.d[1]
        return "fmov", f"{_xr(rd)}, v{rn}.d[1]", "alu", None
    if letter and (low == 0 or not (w >> 21) & 1):
        # int <-> fp conversions. bit21=0 is the fixed-point form,
        # bits 15-10 are then a scale (fbits = 64 - scale).
        scale = (w >> 10) & 63 if not (w >> 21) & 1 else 0
        op3 = opcode >> 1
        table = {
            (0, 2): "scvtf", (0, 3): "ucvtf",
            (0, 4): "fcvtas", (0, 5): "fcvtau",
            (1, 0): "fcvtps", (1, 1): "fcvtpu",
            (2, 0): "fcvtms", (2, 1): "fcvtmu",
            (3, 0): "fcvtzs", (3, 1): "fcvtzu",
        }
        name = table.get((rmode, op3))
        if name:
            fbits = 64 - scale if scale else 0
            if name in ("scvtf", "ucvtf"):
                ops = f"{letter}{rd}, {_gr(rn, sf)}"
            else:
                ops = f"{_gr(rd, sf)}, {letter}{rn}"
            if fbits:
                ops += f", #{fbits}"
            return name, ops, "alu", None
        if rmode == 0 and op3 in (6, 7):  # fmov between int and fp reg
            if op3 == 6:
                return "fmov", f"{_gr(rd, sf)}, {letter}{rn}", "alu", None
            return "fmov", f"{letter}{rd}, {_gr(rn, sf)}", "alu", None
        return None
    if sf or not letter:
        return None
    if low == 16:  # 1-source
        if rmode:
            return None
        names = {0: "fmov", 1: "fabs", 2: "fneg", 3: "fsqrt",
                  8: "frintn", 9: "frintp", 10: "frintm", 11: "frintz",
                  12: "frinta", 14: "frintx", 15: "frinti"}
        if opcode in (4, 5, 6, 7):  # fcvt to s/d/bf16/h
            dst = {4: "s", 5: "d", 6: "b", 7: "h"}[opcode]
            if dst == letter:
                return None
            return "fcvt", f"{dst}{rd}, {letter}{rn}", "alu", None
        name = names.get(opcode)
        if not name:
            return None
        return name, f"{letter}{rd}, {letter}{rn}", "alu", None
    if (w >> 10) & 7 == 4 and rn == 0:  # fmov imm, imm8 in bits 20-13
        val = _fp_imm8((w >> 13) & 255)
        return "fmov", f"{letter}{rd}, #{val:.8f}", "alu", None
    if low == 8:  # fcmp / fcmpe, rm=0 + rd bit3 means compare to 0.0
        if (w >> 12) & 15 != 2:
            return None
        name = "fcmpe" if rd & 16 else "fcmp"
        if rd & 8:
            if rm:
                return None
            return name, f"{letter}{rn}, #0.0", "alu", None
        if rd & 7:
            return None
        return name, f"{letter}{rn}, {letter}{rm}", "alu", None
    cond = (w >> 12) & 15
    if (w >> 10) & 3 == 3:  # fcsel
        return "fcsel", f"{letter}{rd}, {letter}{rn}, {letter}{rm}, " \
            f"{_COND[cond]}", "alu", None
    if (w >> 10) & 3 == 1:  # fccmp / fccmpe
        name = "fccmpe" if (w >> 4) & 1 else "fccmp"
        return name, f"{letter}{rn}, {letter}{rm}, #{rd & 15}, " \
            f"{_COND[cond]}", "alu", None
    if (w >> 10) & 3 == 2:  # 2-source arithmetic
        name = {0: "fmul", 1: "fdiv", 2: "fadd", 3: "fsub",
                4: "fmax", 5: "fmin", 6: "fmaxnm", 7: "fminnm",
                8: "fnmul"}.get((w >> 12) & 15)
        if not name:
            return None
        return name, f"{letter}{rd}, {letter}{rn}, {letter}{rm}", \
            "alu", None
    return None


def _arrangement(q, size):
    """neon arrangement suffix like .16b / .4s / .2d"""
    letter = "bhsd"[size]
    count = (16 if q else 8) >> size
    return f".{count}{letter}"


# neon 3-same integer ops, (u, opcode5) -> name. size picks the
# arrangement, except the logic ops where size picks the operation.
_NEON_3SAME = {
    (0, 0): "shadd", (1, 0): "uhadd", (0, 1): "sqadd", (1, 1): "uqadd",
    (0, 2): "srhadd", (1, 2): "urhadd", (0, 4): "shsub", (1, 4): "uhsub",
    (0, 5): "sqsub", (1, 5): "uqsub", (0, 6): "cmgt", (1, 6): "cmhi",
    (0, 7): "cmge", (1, 7): "cmhs", (0, 8): "sshl", (1, 8): "ushl",
    (0, 9): "sqshl", (1, 9): "uqshl", (0, 10): "srshl", (1, 10): "urshl",
    (0, 11): "sqrshl", (1, 11): "uqrshl", (0, 12): "smax", (1, 12): "umax",
    (0, 13): "smin", (1, 13): "umin", (0, 14): "sabd", (1, 14): "uabd",
    (0, 15): "saba", (1, 15): "uaba", (0, 16): "add", (1, 16): "sub",
    (0, 17): "cmtst", (1, 17): "cmeq", (0, 18): "mla", (1, 18): "mls",
    (0, 19): "mul", (1, 19): "pmul", (0, 20): "smaxp", (1, 20): "umaxp",
    (0, 21): "sminp", (1, 21): "uminp", (0, 22): "sqdmulh",
    (0, 23): "addp",
}
_NEON_LOGIC = {
    (0, 0): "and", (0, 1): "bic", (0, 2): "orr", (0, 3): "orn",
    (1, 0): "eor", (1, 1): "bsl", (1, 2): "bit", (1, 3): "bif",
}
# neon 2-reg misc, (u, size, a, opcode5) with size/a wildcarded as -1
# where they only pick arrangement. kept to stuff we've verified.
_NEON_2MISC = {
    (0, -1, 0, 1): "rev64", (1, -1, 0, 1): "rev32",
    (0, 0, 0, 0): "rev16",
    (0, 0, 0, 11): "cnt", (1, 0, 0, 11): "mvn",
    (0, -1, 0, 9): "cls", (1, -1, 0, 9): "clz",
    (0, -1, 0, 23): "abs", (1, -1, 0, 23): "neg",
}


def _neon_elem(imm5):
    """imm5 size/index encoding used by dup/umov/ins: lowest set bit
    is the element size, the rest is the index."""
    for bit, letter in enumerate("bhsd"):
        if imm5 & (1 << bit):
            return letter, imm5 >> (bit + 1), bit
    return None


def _arm64_neon(w):
    q, u = (w >> 30) & 1, (w >> 29) & 1
    rd, rn, rm = w & 31, (w >> 5) & 31, (w >> 16) & 31
    cls = (w >> 24) & 31
    if cls in (0x0C, 0x0D):  # load/store structure, ld1/st1 and friends
        return _neon_ldst(w)
    if cls == 0x0F:  # shift-by-immediate or modified immediate,
        # immh in bits 22-19 is zero only for the modified form
        if (w >> 19) & 15:
            return _neon_shift_imm(w)
        return _neon_mod_imm(w)
    if cls != 0x0E:
        return None
    if not (w >> 21) & 1:
        # copy / ext / tbl / zip family
        if not u and not (w >> 10) & 1 and \
                ((w >> 11) & 31) in (3, 5, 7, 11, 13, 15):
            size, opcode = (w >> 22) & 3, (w >> 11) & 31
            name = {3: "uzp1", 5: "trn1", 7: "zip1",
                    11: "uzp2", 13: "trn2", 15: "zip2"}[opcode]
            arr = _arrangement(q, size)
            return name, f"v{rd}{arr}, v{rn}{arr}, v{rm}{arr}", "alu", None
        if u and not (w >> 10) & 1:  # ext
            arr = ".16b" if q else ".8b"
            return "ext", f"v{rd}{arr}, v{rn}{arr}, v{rm}{arr}, " \
                f"#{((w >> 11) & 15)}", "alu", None
        if not u and not (w >> 10) & 1:  # tbl / tbx
            if (w >> 11) & 1:
                return None
            count = ((w >> 13) & 3) + 1
            arr = ".16b" if q else ".8b"
            regs = ", ".join(f"v{(rn + i) & 31}{arr}" for i in range(count))
            name = "tbx" if (w >> 12) & 1 else "tbl"
            return name, f"v{rd}{arr}, {{ {regs} }}, v{rm}{arr}", \
                "alu", None
        # copy: dup/umov/smov/ins. imm5 in bits 20-16.
        imm5, opcode = (w >> 16) & 31, (w >> 10) & 63
        elem = _neon_elem(imm5)
        if not elem:
            return None
        letter, index, esize = elem
        if u:  # ins element, source index packed in bits 15-11
            if not (w >> 10) & 1:
                return None
            src = ((((w >> 12) & 15) << 1) | ((w >> 11) & 1)) >> esize
            return "mov", f"v{rd}.{letter}[{index}], " \
                f"v{rn}.{letter}[{src}]", "alu", None
        if opcode == 0b000011:  # dup from general register
            arr = _arrangement(q, esize)
            src = _xr(rn) if esize == 3 else _wr(rn)
            return "dup", f"v{rd}{arr}, {src}", "alu", None
        if opcode == 0b000001:  # dup element
            arr = _arrangement(q, esize)
            return "dup", f"v{rd}{arr}, v{rn}.{letter}[{index}]", \
                "alu", None
        if opcode == 0b000111:  # ins from general register
            src = _xr(rn) if esize == 3 else _wr(rn)
            return "mov", f"v{rd}.{letter}[{index}], {src}", "alu", None
        if opcode in (0b001111, 0b001011):  # umov / smov
            if esize == 3 and index == 1 and opcode == 0b001111:
                return "mov", f"{_xr(rd)}, v{rn}.d[1]", "alu", None
            name = "umov" if opcode == 0b001111 else "smov"
            dst = _xr(rd) if esize == 3 else _wr(rd)
            return name, f"{dst}, v{rn}.{letter}[{index}]", "alu", None
        return None
    size, opcode = (w >> 22) & 3, (w >> 11) & 31
    if (w >> 10) & 1:  # 3-same
        if opcode == 3:  # logic ops, arrangement is just bytes
            name = _NEON_LOGIC[(u, size)]
            arr = ".16b" if q else ".8b"
            if name == "orr" and rn == rm:
                return "mov", f"v{rd}{arr}, v{rn}{arr}", "alu", None
            return name, f"v{rd}{arr}, v{rn}{arr}, v{rm}{arr}", "alu", None
        if opcode >= 24:  # floating point 3-same, bit23 is a sign-ish
            # bit, bit22 is sz (0 = single, 1 = double)
            a_bit, sz = (w >> 23) & 1, (w >> 22) & 1
            arr = ".2d" if sz else (".4s" if q else ".2s")
            table = {
                (26, 0, 0): "fadd", (26, 0, 1): "fsub",
                (26, 1, 0): "faddp", (27, 1, 0): "fmul",
                (27, 0, 0): "fmulx", (25, 0, 0): "fmla",
                (25, 0, 1): "fmls", (28, 0, 0): "fcmeq",
                (28, 1, 0): "fcmge", (28, 1, 1): "fcmgt",
                (28, 0, 1): "fabd", (24, 0, 0): "fmaxnm",
                (24, 0, 1): "fminnm", (30, 0, 0): "fmax",
                (30, 0, 1): "fmin", (31, 0, 0): "frecps",
                (31, 1, 0): "frsqrts",
            }
            name = table.get((opcode, u, a_bit))
            if not name:
                return None
            return name, f"v{rd}{arr}, v{rn}{arr}, v{rm}{arr}", "alu", None
        name = _NEON_3SAME.get((u, opcode))
        if not name:
            return None
        arr = _arrangement(q, size)
        return name, f"v{rd}{arr}, v{rn}{arr}, v{rm}{arr}", "alu", None
    if opcode in (2, 6, 8, 12) and size < 3:
        # widening (saddw) and narrowing (addhn) 3-same
        name = {(0, 2): "saddw", (1, 2): "uaddw",
                (0, 6): "ssubw", (1, 6): "usubw",
                (0, 8): "addhn", (1, 8): "raddhn",
                (0, 12): "subhn", (1, 12): "rsubhn"}[(u, opcode)]
        suffix = "2" if q else ""
        if opcode in (2, 6):
            dst = _arrangement(1, size + 1)
            src = _arrangement(q, size)
            return name + suffix, \
                f"v{rd}{dst}, v{rn}{dst}, v{rm}{src}", "alu", None
        dst = _arrangement(q, size)
        src = _arrangement(1, size + 1)
        return name + suffix, f"v{rd}{dst}, v{rn}{src}, v{rm}{src}", \
            "alu", None
    if opcode % 2 == 0 and opcode in (16, 18, 20, 22, 24, 28):
        pass  # long multiplies, handled below
    elif (w >> 16) & 31 in (16, 17) and (w >> 21) & 1:
        # across-lanes reductions: saddlv/uaddlv/addv/umaxv/fmaxv
        a_bit = (w >> 16) & 1
        name = {(0, 0, 7): "saddlv", (1, 0, 7): "uaddlv",
                (0, 1, 23): "addv", (1, 0, 21): "umaxv",
                (0, 0, 21): "smaxv", (1, 1, 21): "uminv",
                (0, 1, 21): "sminv"}.get((u, a_bit, opcode))
        if opcode == 31 and u and not a_bit:
            name = "fminv" if size & 2 else "fmaxv"
            return name, f"s{rd}, v{rn}.4s", "alu", None
        if not name:
            return None
        if name == "addv" and size == 2:
            return name, f"s{rd}, v{rn}.4s", "alu", None
        dst = "bhsd"[size] if name.endswith("v") and \
            name not in ("saddlv", "uaddlv") else \
            "bhsd"[min(size + 1, 3)]
        arr = _arrangement(q, size)
        return name, f"{dst}{rd}, v{rn}{arr}", "alu", None
    elif (w >> 17) & 15 == 0:
        # 2-reg misc. rm field is really opcode bits, a_bit is bit16.
        a_bit = (w >> 16) & 1
        a23, sz = (w >> 23) & 1, (w >> 22) & 1
        if a_bit and opcode in (13, 15) and size == 1:
            if opcode == 13:
                return "fcvtn", f"v{rd}.2s, v{rn}.2d", "alu", None
            src = ".4s" if q else ".2s"
            return "fcvtl" + ("2" if q else ""), \
                f"v{rd}.2d, v{rn}{src}", "alu", None
        if a_bit and opcode in (5, 9):
            # xtn family, dest half width of source
            name = {(0, 5): "xtn", (1, 5): "sqxtun",
                    (0, 9): "sqxtn", (1, 9): "uqxtn"}[(u, opcode)]
            dst = _arrangement(q, size)
            src = _arrangement(1, size + 1)
            return name + ("2" if q else ""), \
                f"v{rd}{dst}, v{rn}{src}", "alu", None
        if not a_bit and opcode in (17, 19, 21, 25, 27, 29) and a23:
            # compare against zero, int and fp flavors
            if opcode >= 25:
                name = {(25, 0): "fcmgt", (25, 1): "fcmge",
                        (27, 0): "fcmeq", (27, 1): "fcmle",
                        (29, 0): "fcmlt"}.get((opcode, u))
                if not name:
                    return None
                arr = ".2d" if sz else (".4s" if q else ".2s")
                return name, f"v{rd}{arr}, v{rn}{arr}, #0.0", "alu", None
            name = {(17, 0): "cmgt", (17, 1): "cmge",
                    (19, 0): "cmeq", (19, 1): "cmle",
                    (21, 0): "cmlt"}.get((opcode, u))
            if not name:
                return None
            arr = _arrangement(q, size)
            return name, f"v{rd}{arr}, v{rn}{arr}, #0", "alu", None
        if a_bit or opcode == 31:
            # fp 2-reg misc: frint/scvtf/fcvtzs/fabs/fneg/fsqrt...
            arr = ".2d" if sz else (".4s" if q else ".2s")
            table = {
                (17, 0, 0): "frintn", (17, 0, 1): "frintp",
                (17, 1, 0): "frinta", (19, 0, 0): "frintm",
                (19, 0, 1): "frintz", (19, 1, 0): "frintx",
                (19, 1, 1): "frinti", (27, 0, 0): "scvtf",
                (27, 1, 0): "ucvtf", (27, 0, 1): "frecpe",
                (27, 1, 1): "frsqrte", (23, 0, 1): "fcvtzs",
                (23, 1, 1): "fcvtzu",
            }
            name = table.get((opcode, u, a23)) if a_bit else None
            if opcode == 31 and a23:
                name = {(0, 0): "fabs", (1, 0): "fneg",
                        (1, 1): "fsqrt"}.get((u, a_bit))
            if not name:
                return None
            return name, f"v{rd}{arr}, v{rn}{arr}", "alu", None
        name = _NEON_2MISC.get((u, size, a_bit, opcode)) or \
            _NEON_2MISC.get((u, -1, a_bit, opcode))
        if not name:
            return None
        arr = ".16b" if q else ".8b"
        if name not in ("cnt", "mvn", "rev16"):
            arr = _arrangement(q, size)
        return name, f"v{rd}{arr}, v{rn}{arr}", "alu", None
    # long 3-same: smull/umull/smlal/... bit10 = 0, rm is a register
    name = {(0, 16): "smlal", (1, 16): "umlal", (0, 20): "smlsl",
            (1, 20): "umlsl", (0, 24): "smull", (1, 24): "umull",
            (1, 28): "pmull"}.get((u, opcode))
    if not name or size == 3:
        return None
    dst = _arrangement(1, size + 1)
    src = _arrangement(q, size)
    suffix = "2" if q else ""
    return name + suffix, f"v{rd}{dst}, v{rn}{src}, v{rm}{src}", \
        "alu", None


def _neon_shift_imm(w):
    """shl/sshll/srshr/... immh:immb encodes element size + shift"""
    q, u = (w >> 30) & 1, (w >> 29) & 1
    rd, rn = w & 31, (w >> 5) & 31
    immh, immb = (w >> 19) & 15, (w >> 16) & 7
    opcode = (w >> 11) & 31
    if not immh:
        return None
    esize = 8 << (immh.bit_length() - 1) if immh < 8 else 64
    # immh top bit patterns: 0001=8, 001x=16, 01xx=32, 1xxx=64
    if immh & 8:
        esize = 64
    elif immh & 4:
        esize = 32
    elif immh & 2:
        esize = 16
    else:
        esize = 8
    size = {8: 0, 16: 1, 32: 2, 64: 3}[esize]
    joined = (immh << 3) | immb
    left = joined - esize
    right = 2 * esize - joined
    # (u, opcode) -> (name, shift kind, widening?)
    table = {
        (0, 0): ("sshr", "r", 0), (1, 0): ("ushr", "r", 0),
        (0, 2): ("ssra", "r", 0), (1, 2): ("usra", "r", 0),
        (0, 4): ("srshr", "r", 0), (1, 4): ("urshr", "r", 0),
        (0, 6): ("srsra", "r", 0), (1, 6): ("ursra", "r", 0),
        (1, 8): ("sri", "r", 0),
        (0, 10): ("shl", "l", 0), (1, 10): ("sli", "l", 0),
        (1, 12): ("sqshlu", "l", 0),
        (0, 14): ("sqshl", "l", 0), (1, 14): ("uqshl", "l", 0),
        (0, 16): ("shrn", "r", -1), (0, 17): ("rshrn", "r", -1),
        (0, 18): ("sqshrn", "r", -1), (1, 18): ("uqshrn", "r", -1),
        (0, 19): ("sqrshrn", "r", -1), (1, 19): ("uqrshrn", "r", -1),
        (0, 20): ("sshll", "l", 1), (1, 20): ("ushll", "l", 1),
        (1, 22): ("sqshrun", "r", -1), (1, 23): ("sqrshrun", "r", -1),
        (0, 28): ("scvtf", "f", 0), (1, 28): ("ucvtf", "f", 0),
        (0, 31): ("fcvtzs", "f", 0), (1, 31): ("fcvtzu", "f", 0),
    }
    entry = table.get((u, opcode))
    if not entry:
        return None
    name, kind, widen = entry
    if kind == "f":
        # fixed point converts, arrangement by esize (32/64 only)
        if esize not in (32, 64):
            return None
        arr = ".2d" if esize == 64 else (".4s" if q else ".2s")
        fbits = 64 - joined if esize == 64 else 32 - (joined - 32)
        return name, f"v{rd}{arr}, v{rn}{arr}, #{fbits}", "alu", None
    shift = left if kind == "l" else right
    if shift < 0 or shift >= esize and kind == "l" and not widen:
        if not (widen and shift == esize):
            return None
    if widen == 1:
        # esize is the source element size here, dest is double
        if size == 3:
            return None
        dst = _arrangement(1, size + 1)
        src = _arrangement(q, size)
        return name + ("2" if q else ""), \
            f"v{rd}{dst}, v{rn}{src}, #{shift}", "alu", None
    if widen == -1:
        # esize is the dest element size, source is double
        if size == 3:
            return None
        dst = _arrangement(q, size)
        src = _arrangement(1, size + 1)
        return name + ("2" if q else ""), \
            f"v{rd}{dst}, v{rn}{src}, #{shift}", "alu", None
    arr = _arrangement(q, size)
    return name, f"v{rd}{arr}, v{rn}{arr}, #{shift}", "alu", None


def _neon_mod_imm(w):
    """movi/mvni/orr/bic with an 8-bit immediate smeared around"""
    q, op = (w >> 30) & 1, (w >> 29) & 1
    rd = w & 31
    imm8 = (((w >> 16) & 7) << 5) | ((w >> 5) & 31)
    cmode = (w >> 12) & 15
    if cmode == 0xE:
        if op:  # movi 2d/1d, imm8 bits expand to bytes of 0xff
            val = 0
            for i in range(8):
                if imm8 & (1 << i):
                    val |= 0xFF << (8 * i)
            arr = ".2d" if q else ".1d"
            return "movi", f"v{rd}{arr}, #0x{val:x}", "alu", None
        arr = ".16b" if q else ".8b"
        return "movi", f"v{rd}{arr}, #0x{imm8:x}", "alu", None
    if cmode == 0xF:
        if op:
            return None
        arr = ".4s" if q else ".2s"
        return "fmov", f"v{rd}{arr}, #{_fp_imm8(imm8):.8f}", "alu", None
    # cmode<3:1> picks element size/shift, cmode<0> picks orr/bic style
    kind = cmode >> 1
    if kind < 4:  # 32-bit elements, lsl 0/8/16/24
        arr = ".4s" if q else ".2s"
        shift = kind * 8
    elif kind < 6:  # 16-bit, lsl 0/8
        arr = ".8h" if q else ".4h"
        shift = (kind - 4) * 8
    elif kind == 6:  # 32-bit, msl 8/16
        arr = ".4s" if q else ".2s"
        msl = 8 if not cmode & 1 else 16
        name = "mvni" if op else "movi"
        return name, f"v{rd}{arr}, #0x{imm8:x}, msl #{msl}", "alu", None
    else:
        return None
    if cmode & 1:
        name = "bic" if op else "orr"
    else:
        name = "mvni" if op else "movi"
    ops = f"v{rd}{arr}, #0x{imm8:x}"
    if shift:
        ops += f", lsl #{shift}"
    return name, ops, "alu", None


def _neon_ldst(w):
    """ld1/st1 structure loads. multi-reg and replicate forms;
    single-lane forms are rare enough to leave as .inst for now."""
    q = (w >> 30) & 1
    load, post = (w >> 22) & 1, (w >> 23) & 1
    rm, rn, rt = (w >> 16) & 31, (w >> 5) & 31, w & 31
    size = (w >> 10) & 3
    arr = _arrangement(q, size)
    base = f"[{_xr(rn, sp=True)}]"
    if (w >> 24) & 31 == 0x0D:  # single structure
        r_bit = (w >> 21) & 1
        opcode3, s_bit = (w >> 13) & 7, (w >> 12) & 1
        if opcode3 >= 6:  # replicate: ld1r/ld2r/ld3r/ld4r
            if not load or s_bit:
                return None
            count = (opcode3 - 6) * 2 + r_bit + 1
            regs = ", ".join(f"v{(rt + i) & 31}{arr}"
                             for i in range(count))
            tail = ""
            if post:
                tail = f", #{(1 << size) * count}" if rm == 31 \
                    else f", {_xr(rm)}"
            return f"ld{count}r", f"{{ {regs} }}, {base}{tail}", \
                "load", None
        # one lane of 1-4 registers. opcode<0>/r pick the count,
        # the rest of opcode + s + size + q encode lane and width.
        count = (opcode3 & 1) * 2 + r_bit + 1
        kind = opcode3 & 6
        if kind == 0:
            letter, index, esize = "b", (q << 3) | (s_bit << 2) | size, 1
        elif kind == 2:
            letter = "h"
            index, esize = (q << 2) | (s_bit << 1) | (size >> 1), 2
        elif size == 1 and not s_bit:
            letter, index, esize = "d", q, 8
        elif size == 0:
            letter, index, esize = "s", (q << 1) | s_bit, 4
        else:
            return None
        regs = ", ".join(f"v{(rt + i) & 31}.{letter}"
                         for i in range(count))
        tail = ""
        if post:
            tail = f", #{esize * count}" if rm == 31 else f", {_xr(rm)}"
        name = ("ld" if load else "st") + str(count)
        return name, f"{{ {regs} }}[{index}], {base}{tail}", \
            "load" if load else "store", None
    opcode = (w >> 12) & 15
    table = {0b0111: (1, 1), 0b1010: (1, 2), 0b0110: (1, 3),
             0b0010: (1, 4), 0b1000: (2, 2), 0b0100: (3, 3),
             0b0000: (4, 4)}
    if opcode not in table:
        return None
    num, count = table[opcode]
    regs = ", ".join(f"v{(rt + i) & 31}{arr}" for i in range(count))
    tail = ""
    if post:
        tail = f", #{(16 if q else 8) * count}" if rm == 31 \
            else f", {_xr(rm)}"
    name = ("ld" if load else "st") + str(num)
    return name, f"{{ {regs} }}, {base}{tail}", \
        "load" if load else "store", None


def _arm64_decode(w, addr):
    """returns (mnemonic, operands, category, target) or None"""
    if w == 0xD69F03E0:
        return "eret", "", "ret", None
    if w == 0xD6BF03E0:
        return "drps", "", "ret", None
    if w in (0xD65F0BFF, 0xD65F0FFF):
        return ("retaa" if w == 0xD65F0BFF else "retab"), "", "ret", None
    top = w >> 24
    if top == 0xD4:  # svc/hvc/smc/brk/hlt/dcps
        opc, imm, ll = (w >> 21) & 7, (w >> 5) & 0xFFFF, w & 3
        if (w >> 2) & 7:
            return None
        if opc == 0 and ll:
            return ["", "svc", "hvc", "smc"][ll], _imm(imm), "other", None
        if opc == 1 and not ll:
            return "brk", _imm(imm), "other", None
        if opc == 2 and not ll:
            return "hlt", _imm(imm), "other", None
        if opc == 5 and ll:
            return f"dcps{ll}", _imm(imm), "other", None
        return None
    if (w & 0xFFC00000) == 0xD5000000:
        return _arm64_system(w)
    if (w & 0xFFFFFC1F) in (0xD61F0000, 0xD63F0000, 0xD65F0000):
        rn = (w >> 5) & 31
        name = {0xD61F0000: "br", 0xD63F0000: "blr",
                0xD65F0000: "ret"}[w & 0xFFFFFC1F]
        if name == "ret" and rn == 30:
            return "ret", "", "ret", None
        cat = "call" if name == "blr" else "ret" if name == "ret" \
            else "branch"
        return name, _xr(rn), cat, None
    if (w & 0x7C000000) == 0x14000000:  # b / bl
        target = addr + _sx(w & 0x3FFFFFF, 26) * 4
        if w >> 31:
            return "bl", f"0x{target:x}", "call", target
        return "b", f"0x{target:x}", "branch", target
    if (w & 0xFF000010) == 0x54000000:  # b.cond
        target = addr + _sx((w >> 5) & 0x7FFFF, 19) * 4
        return f"b.{_COND[w & 15]}", f"0x{target:x}", "branch", target
    if (w & 0x7E000000) == 0x34000000:  # cbz / cbnz
        target = addr + _sx((w >> 5) & 0x7FFFF, 19) * 4
        name = "cbnz" if (w >> 24) & 1 else "cbz"
        return name, f"{_gr(w & 31, w >> 31)}, 0x{target:x}", \
            "branch", target
    if (w & 0x7E000000) == 0x36000000:  # tbz / tbnz
        bit = ((w >> 31) << 5) | ((w >> 19) & 31)
        target = addr + _sx((w >> 5) & 0x3FFF, 14) * 4
        name = "tbnz" if (w >> 24) & 1 else "tbz"
        reg = _xr(w & 31) if bit >= 32 else _wr(w & 31)
        return name, f"{reg}, #{bit}, 0x{target:x}", "branch", target
    if (w & 0x1C000000) == 0x10000000:  # data-processing immediate
        return _arm64_dp_imm(w, addr)
    if (w & 0x1E000000) == 0x0A000000 or (w & 0x1F000000) in \
            (0x1A000000, 0x1B000000):
        return _arm64_dp_reg(w)
    if (w & 0x3F000000) == 0x08000000:
        return _arm64_exclusive(w)
    if (w & 0x3A000000) in (0x28000000, 0x38000000) or \
            (w & 0x3B000000) == 0x18000000:
        return _arm64_loadstore(w, addr)
    if (w & 0x7F000000) == 0x1E000000 or (w & 0x1F000000) == 0x1F000000:
        return _arm64_fp(w)
    if not w >> 31 and (w >> 24) & 31 in (0x0C, 0x0D, 0x0E, 0x0F):
        return _arm64_neon(w)
    return None


def decode_arm64(word, addr):
    """decode one aarch64 instruction word at addr"""
    if not isinstance(word, int) or not 0 <= word <= 0xFFFFFFFF:
        raise DisasmError(f"arm64 word out of range: {word!r}")
    raw = struct.pack("<I", word)
    got = _arm64_decode(word, addr)
    if got is None:
        return _insn(addr, raw, ".inst", f"0x{word:08x}", "other")
    mnemonic, operands, category, target = got
    return _insn(addr, raw, mnemonic, operands, category, target)


# ----------------------------------------------------------------- x86-64

_X86_CC = ["o", "no", "b", "ae", "e", "ne", "be", "a",
           "s", "ns", "p", "np", "l", "ge", "le", "g"]
_X86_REGS = {
    8: ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"],
    16: ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"],
    32: ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"],
    64: ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"],
}
# with a rex prefix the high-byte regs turn into spl/bpl/sil/dil
_X86_REGS8_REX = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"]
_X86_ALU = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"]
_X86_SHIFT = ["rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"]


def _x86_reg(n, size, rex):
    if n >= 8:
        return f"r{n}" + {8: "b", 16: "w", 32: "d", 64: ""}[size]
    if size == 8 and rex:
        return _X86_REGS8_REX[n]
    return _X86_REGS[size][n]


class _Truncated(Exception):
    pass


class _X86:
    """one instruction being decoded. pos walks the byte string,
    everything raises _Truncated if we run off the end so the
    caller can fall back to db."""

    def __init__(self, code, addr):
        self.code = code
        self.addr = addr
        self.pos = 0
        self.rex = 0
        self.op66 = self.addr67 = False
        self.rep = self.repne = self.lock = False
        self.seg = None
        self.rip_target = None
        self._rip_disp = None

    def byte(self):
        if self.pos >= len(self.code):
            raise _Truncated
        b = self.code[self.pos]
        self.pos += 1
        return b

    def peek(self):
        if self.pos >= len(self.code):
            raise _Truncated
        return self.code[self.pos]

    def take(self, n, signed=False):
        if self.pos + n > len(self.code):
            raise _Truncated
        v = int.from_bytes(self.code[self.pos:self.pos + n],
                           "little", signed=signed)
        self.pos += n
        return v

    @property
    def rex_w(self):
        return bool(self.rex & 8)

    def op_size(self, default=32):
        if self.rex_w:
            return 64
        if self.op66:
            return 16
        return default

    def reg(self, n, size):
        return _x86_reg(n, size, bool(self.rex))

    def modrm(self):
        """parse modrm (+sib/disp). returns (reg_field, rm) where rm
        is (is_mem, text). rip-relative fills self.rip_target, but
        the caller has to call finish_rip() once the full length is
        known, since the target is relative to the next insn."""
        m = self.byte()
        mod, reg, rm = m >> 6, (m >> 3) & 7, m & 7
        if self.rex & 4:
            reg += 8
        if mod == 3:
            return reg, (False, rm + (8 if self.rex & 1 else 0))
        addr_size = 32 if self.addr67 else 64
        base = index = None
        scale = 1
        disp = None
        if rm == 4:  # sib byte follows
            sib = self.byte()
            scale = 1 << (sib >> 6)
            index = (sib >> 3) & 7
            if self.rex & 2:
                index += 8
            if index == 4:
                index = None  # rsp can't be an index
            base = sib & 7
            if self.rex & 1:
                base += 8
            if mod == 0 and (sib & 7) == 5:
                base = None
                disp = self.take(4, signed=True)
        elif mod == 0 and rm == 5:
            # rip-relative, disp32. target patched in later.
            disp = self.take(4, signed=True)
            self._rip_disp = disp
            return reg, (True, "rip")
        else:
            base = rm + (8 if self.rex & 1 else 0)
        if mod == 1:
            disp = self.take(1, signed=True)
        elif mod == 2:
            disp = self.take(4, signed=True)
        parts = []
        if base is not None:
            parts.append(self.reg(base, addr_size))
        if index is not None:
            term = self.reg(index, addr_size)
            if scale > 1:
                term += f"*{scale}"
            parts.append(term)
        text = "+".join(parts)
        if disp:
            if text:
                text += f"+0x{disp:x}" if disp > 0 else f"-0x{-disp:x}"
            else:
                text = f"0x{disp & 0xFFFFFFFF:x}" if disp >= 0 \
                    else f"-0x{-disp:x}"
        elif not text:
            text = "0x0"
        if self.seg and self.seg not in ("ds", "ss"):
            text = f"{self.seg}:" + text
        return reg, (True, text)

    def rm_text(self, rm, size, ptr=False):
        is_mem, val = rm
        if not is_mem:
            return self.reg(val, size)
        label = {8: "byte ptr ", 16: "word ptr ", 32: "dword ptr ",
                 64: "qword ptr ", 128: "xmmword ptr "}.get(size, "")
        return (label if ptr else "") + f"[{val}]"


def _ximm(v):
    return f"0x{v:x}" if v >= 0 else f"-0x{-v:x}"


def _x86_prefixes(x):
    """eat legacy prefixes + rex. a rex that isn't last is ignored,
    same as hardware."""
    while True:
        b = x.peek()
        if b == 0xF0:
            x.lock = True
        elif b == 0xF2:
            x.repne = True
        elif b == 0xF3:
            x.rep = True
        elif b == 0x66:
            x.op66 = True
        elif b == 0x67:
            x.addr67 = True
        elif b in (0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65):
            x.seg = {0x2E: "cs", 0x36: "ss", 0x3E: "ds",
                     0x26: "es", 0x64: "fs", 0x65: "gs"}[b]
        elif 0x40 <= b <= 0x4F:
            x.rex = b & 15
            x.pos += 1
            continue
        else:
            return
        x.rex = 0  # legacy prefix after rex cancels it
        x.pos += 1


def _x86_decode(x):
    """returns (mnemonic, operands, category, target) or None for db"""
    _x86_prefixes(x)
    op = x.byte()
    size = x.op_size()
    if op == 0x0F:
        return _x86_0f(x)
    if op in (0xC4, 0xC5):
        return _x86_vex(x, op)
    # alu r/m, reg forms: 00-3d in groups of 8
    if op < 0x40 and op & 7 < 6 and op not in (0x06, 0x07, 0x0E, 0x16,
                                               0x17, 0x1E, 0x27, 0x2F,
                                               0x37, 0x3F):
        name = _X86_ALU[op >> 3]
        form = op & 7
        if form < 4:
            sz = 8 if not form & 1 else size
            reg, rm = x.modrm()
            if form & 2:
                ops = f"{x.reg(reg, sz)}, {x.rm_text(rm, sz)}"
            else:
                ops = f"{x.rm_text(rm, sz)}, {x.reg(reg, sz)}"
            return name, ops, "alu", None
        sz = 8 if form == 4 else size
        imm = x.take(1, signed=True) if form == 4 else \
            x.take(2 if size == 16 else 4, signed=True)
        return name, f"{x.reg(0, sz)}, {_ximm(imm)}", "alu", None
    if 0x50 <= op <= 0x57:
        return "push", x.reg(op - 0x50 + (8 if x.rex & 1 else 0), 64), \
            "store", None
    if 0x58 <= op <= 0x5F:
        return "pop", x.reg(op - 0x58 + (8 if x.rex & 1 else 0), 64), \
            "load", None
    if op == 0x63:  # movsxd
        reg, rm = x.modrm()
        src_size = 16 if x.op66 else 32
        return "movsxd", f"{x.reg(reg, size)}, " \
            f"{x.rm_text(rm, src_size)}", "load" if rm[0] else "alu", None
    if op == 0x68:
        return "push", _ximm(x.take(4, signed=True)), "store", None
    if op == 0x6A:
        return "push", _ximm(x.take(1, signed=True)), "store", None
    if op in (0x69, 0x6B):  # imul reg, r/m, imm
        reg, rm = x.modrm()
        imm = x.take(1, signed=True) if op == 0x6B else \
            x.take(2 if size == 16 else 4, signed=True)
        return "imul", f"{x.reg(reg, size)}, {x.rm_text(rm, size)}, " \
            f"{_ximm(imm)}", "alu", None
    if 0x70 <= op <= 0x7F:  # jcc rel8
        target = x.addr + x.pos + 1 + x.take(1, signed=True)
        return "j" + _X86_CC[op & 15], f"0x{target:x}", "branch", target
    if op in (0x80, 0x81, 0x83):  # group 1, alu r/m, imm
        sz = 8 if op == 0x80 else size
        reg, rm = x.modrm()
        name = _X86_ALU[reg & 7]
        if op == 0x81:
            imm = x.take(2 if size == 16 else 4, signed=True)
        else:
            imm = x.take(1, signed=True)
        return name, f"{x.rm_text(rm, sz, ptr=True)}, {_ximm(imm)}", \
            "alu", None
    if op in (0x84, 0x85):
        sz = 8 if op == 0x84 else size
        reg, rm = x.modrm()
        return "test", f"{x.rm_text(rm, sz)}, {x.reg(reg, sz)}", \
            "alu", None
    if op in (0x86, 0x87):
        sz = 8 if op == 0x86 else size
        reg, rm = x.modrm()
        return "xchg", f"{x.rm_text(rm, sz)}, {x.reg(reg, sz)}", \
            "alu", None
    if 0x88 <= op <= 0x8B:  # mov
        sz = 8 if not op & 1 else size
        reg, rm = x.modrm()
        if op & 2:
            cat = "load" if rm[0] else "alu"
            return "mov", f"{x.reg(reg, sz)}, {x.rm_text(rm, sz)}", \
                cat, None
        cat = "store" if rm[0] else "alu"
        return "mov", f"{x.rm_text(rm, sz)}, {x.reg(reg, sz)}", cat, None
    if op == 0x8D:
        reg, rm = x.modrm()
        if not rm[0]:
            return None
        return "lea", f"{x.reg(reg, size)}, {x.rm_text(rm, size)}", \
            "alu", None
    if op == 0x8F:  # pop r/m
        reg, rm = x.modrm()
        if reg & 7:
            return None
        return "pop", x.rm_text(rm, 64, ptr=True), "load", None
    if op == 0x90:
        if x.rep:
            return "pause", "", "other", None
        if x.rex & 1:
            return "xchg", "rax, r8", "alu", None
        return "nop", "", "other", None
    if 0x91 <= op <= 0x97:
        other = x.reg(op - 0x90 + (8 if x.rex & 1 else 0), size)
        return "xchg", f"{x.reg(0, size)}, {other}", "alu", None
    if op == 0x98:
        name = "cdqe" if x.rex_w else "cbw" if x.op66 else "cwde"
        return name, "", "alu", None
    if op == 0x99:
        name = "cqo" if x.rex_w else "cwd" if x.op66 else "cdq"
        return name, "", "alu", None
    if op == 0x9B:
        return "fwait", "", "other", None
    if op in (0x9C, 0x9D):
        return ("pushf" if op == 0x9C else "popf"), "", \
            "store" if op == 0x9C else "load", None
    if op in (0x9E, 0x9F):
        return ("sahf" if op == 0x9E else "lahf"), "", "alu", None
    if 0xA0 <= op <= 0xA3:  # mov moffs
        addr = x.take(4 if x.addr67 else 8)
        sz = 8 if not op & 1 else size
        mem = f"[{x.seg + ':' if x.seg else ''}0x{addr:x}]"
        if op & 2:
            return "mov", f"{mem}, {x.reg(0, sz)}", "store", None
        return "mov", f"{x.reg(0, sz)}, {mem}", "load", None
    if 0xA4 <= op <= 0xAF:  # string ops + test imm
        if op in (0xA8, 0xA9):
            sz = 8 if op == 0xA8 else size
            imm = x.take(1) if op == 0xA8 else \
                x.take(2 if size == 16 else 4)
            return "test", f"{x.reg(0, sz)}, {_ximm(imm)}", "alu", None
        names = {0xA4: "movsb", 0xA5: "movs", 0xA6: "cmpsb",
                 0xA7: "cmps", 0xAA: "stosb", 0xAB: "stos",
                 0xAC: "lodsb", 0xAD: "lods", 0xAE: "scasb",
                 0xAF: "scas"}
        name = names[op]
        if name in ("movs", "cmps", "stos", "lods", "scas"):
            name += {16: "w", 32: "d", 64: "q"}[size]
        prefix = "rep " if x.rep else "repne " if x.repne else ""
        return prefix + name, "", "other", None
    if 0xB0 <= op <= 0xB7:
        reg = op - 0xB0 + (8 if x.rex & 1 else 0)
        return "mov", f"{x.reg(reg, 8)}, {_ximm(x.take(1))}", "alu", None
    if 0xB8 <= op <= 0xBF:
        reg = op - 0xB8 + (8 if x.rex & 1 else 0)
        if x.rex_w:
            imm = x.take(8)
            return "mov", f"{x.reg(reg, 64)}, {_ximm(imm)}", "alu", None
        imm = x.take(2 if size == 16 else 4)
        return "mov", f"{x.reg(reg, size)}, {_ximm(imm)}", "alu", None
    if op in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3):  # shifts
        sz = 8 if not op & 1 else size
        reg, rm = x.modrm()
        name = _X86_SHIFT[reg & 7]
        if op in (0xC0, 0xC1):
            count = _ximm(x.take(1))
        elif op in (0xD0, 0xD1):
            count = "0x1"
        else:
            count = "cl"
        return name, f"{x.rm_text(rm, sz, ptr=True)}, {count}", \
            "alu", None
    if op == 0xC2:
        return "ret", _ximm(x.take(2)), "ret", None
    if op == 0xC3:
        return "ret", "", "ret", None
    if op in (0xC6, 0xC7):  # mov r/m, imm
        sz = 8 if op == 0xC6 else size
        reg, rm = x.modrm()
        if reg & 7:
            return None
        imm = x.take(1) if op == 0xC6 else \
            x.take(2 if size == 16 else 4, signed=True)
        cat = "store" if rm[0] else "alu"
        return "mov", f"{x.rm_text(rm, sz, ptr=True)}, {_ximm(imm)}", \
            cat, None
    if op == 0xC8:
        frame, level = x.take(2), x.take(1)
        return "enter", f"{_ximm(frame)}, {_ximm(level)}", "other", None
    if op == 0xC9:
        return "leave", "", "other", None
    if op in (0xCA, 0xCB):
        ops = _ximm(x.take(2)) if op == 0xCA else ""
        return "retf", ops, "ret", None
    if op == 0xCC:
        return "int3", "", "other", None
    if op == 0xCD:
        return "int", _ximm(x.take(1)), "other", None
    if op == 0xCF:
        return "iretq" if x.rex_w else "iret", "", "ret", None
    if op == 0xD7:
        return "xlat", "", "load", None
    if 0xD8 <= op <= 0xDF:
        return _x86_x87(x, op)
    if 0xE0 <= op <= 0xE3:
        target = x.addr + x.pos + 1 + x.take(1, signed=True)
        name = ["loopne", "loope", "loop", "jrcxz"][op - 0xE0]
        return name, f"0x{target:x}", "branch", target
    if op in (0xE4, 0xE5, 0xE6, 0xE7, 0xEC, 0xED, 0xEE, 0xEF):
        sz = 8 if not op & 1 else size
        port = _ximm(x.take(1)) if op < 0xE8 else "dx"
        if op in (0xE4, 0xE5, 0xEC, 0xED):
            return "in", f"{x.reg(0, sz)}, {port}", "other", None
        return "out", f"{port}, {x.reg(0, sz)}", "other", None
    if op == 0xE8:
        target = x.addr + x.pos + 4 + x.take(4, signed=True)
        return "call", f"0x{target:x}", "call", target
    if op == 0xE9:
        target = x.addr + x.pos + 4 + x.take(4, signed=True)
        return "jmp", f"0x{target:x}", "branch", target
    if op == 0xEB:
        target = x.addr + x.pos + 1 + x.take(1, signed=True)
        return "jmp", f"0x{target:x}", "branch", target
    if op == 0xF1:
        return "int1", "", "other", None
    if op == 0xF4:
        return "hlt", "", "other", None
    if op == 0xF5:
        return "cmc", "", "alu", None
    if op in (0xF6, 0xF7):  # group 3
        sz = 8 if op == 0xF6 else size
        reg, rm = x.modrm()
        sub = reg & 7
        if sub in (0, 1):  # test r/m, imm
            imm = x.take(1) if op == 0xF6 else \
                x.take(2 if size == 16 else 4, signed=True)
            return "test", f"{x.rm_text(rm, sz, ptr=True)}, " \
                f"{_ximm(imm)}", "alu", None
        name = [None, None, "not", "neg", "mul", "imul",
                "div", "idiv"][sub]
        return name, x.rm_text(rm, sz, ptr=True), "alu", None
    if op in (0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD):
        name = {0xF8: "clc", 0xF9: "stc", 0xFA: "cli",
                0xFB: "sti", 0xFC: "cld", 0xFD: "std"}[op]
        return name, "", "other", None
    if op == 0xFE:  # inc/dec byte
        reg, rm = x.modrm()
        if reg & 7 > 1:
            return None
        return ["inc", "dec"][reg & 7], x.rm_text(rm, 8, ptr=True), \
            "alu", None
    if op == 0xFF:  # group 5
        reg, rm = x.modrm()
        sub = reg & 7
        if sub in (0, 1):
            return ["inc", "dec"][sub], \
                x.rm_text(rm, size, ptr=True), "alu", None
        if sub == 2:
            return "call", x.rm_text(rm, 64), "call", None
        if sub == 4:
            return "jmp", x.rm_text(rm, 64), "branch", None
        if sub == 6:
            return "push", x.rm_text(rm, 64, ptr=True), "store", None
        if sub in (3, 5):
            name = "callf" if sub == 3 else "jmpf"
            return name, x.rm_text(rm, 64, ptr=True), \
                "call" if sub == 3 else "branch", None
        return None
    return None


# sse-ish 0f opcodes: (prefix, opcode) -> (name, operand kind)
# prefix is '', '66', 'f2', 'f3'. kinds: xx = xmm, xmm/m128;
# xr = xmm, r/m (size by rex); rx = r, xmm; xi = xmm, xmm/m128, imm8;
# xq = xmm, xmm/m64; qx = xmm/m64, xmm
_SSE = {}
for _op, _base in [(0x10, "movups"), (0x11, "movups"), (0x28, "movaps"),
                   (0x29, "movaps"), (0x2A, "cvtpi2ps"), (0x2C, "cvttps2pi"),
                   (0x2D, "cvtps2pi"), (0x2E, "ucomiss"), (0x2F, "comiss"),
                   (0x51, "sqrtps"), (0x52, "rsqrtps"), (0x53, "rcpps"),
                   (0x54, "andps"), (0x55, "andnps"), (0x56, "orps"),
                   (0x57, "xorps"), (0x58, "addps"), (0x59, "mulps"),
                   (0x5A, "cvtps2pd"), (0x5B, "cvtdq2ps"), (0x5C, "subps"),
                   (0x5D, "minps"), (0x5E, "divps"), (0x5F, "maxps")]:
    _SSE[("", _op)] = (_base, "xx")
for _op, _base in [(0x10, "movupd"), (0x11, "movupd"), (0x28, "movapd"),
                   (0x29, "movapd"), (0x2A, "cvtpi2pd"), (0x2C, "cvttpd2pi"),
                   (0x2D, "cvtpd2pi"), (0x2E, "ucomisd"), (0x2F, "comisd"),
                   (0x51, "sqrtpd"), (0x54, "andpd"), (0x55, "andnpd"),
                   (0x56, "orpd"), (0x57, "xorpd"), (0x58, "addpd"),
                   (0x59, "mulpd"), (0x5A, "cvtpd2ps"), (0x5B, "cvtps2dq"),
                   (0x5C, "subpd"), (0x5D, "minpd"), (0x5E, "divpd"),
                   (0x5F, "maxpd"), (0x6F, "movdqa"), (0x7F, "movdqa"),
                   (0xEF, "pxor"), (0xDB, "pand"), (0xDF, "pandn"),
                   (0xEB, "por"), (0xFC, "paddb"), (0xFD, "paddw"),
                   (0xFE, "paddd"), (0xD4, "paddq"), (0xF8, "psubb"),
                   (0xF9, "psubw"), (0xFA, "psubd"), (0xFB, "psubq"),
                   (0xE4, "pmulhuw"), (0xE5, "pmulhw"), (0xF5, "pmullw"),
                   (0xF4, "pmuludq"), (0x74, "pcmpeqb"), (0x75, "pcmpeqw"),
                   (0x76, "pcmpeqd"), (0x64, "pcmpgtb"), (0x65, "pcmpgtw"),
                   (0x66, "pcmpgtd"), (0x60, "punpcklbw"),
                   (0x61, "punpcklwd"), (0x62, "punpckldq"),
                   (0x68, "punpckhbw"), (0x69, "punpckhwd"),
                   (0x6A, "punpckhdq"), (0x6C, "punpckqdq"),
                   (0x6D, "punpckhqdq"), (0x63, "packsswb"),
                   (0x67, "packuswb"), (0x6B, "packssdw"),
                   (0xDC, "paddusb"), (0xDD, "paddusw"),
                   (0xEC, "paddsb"), (0xED, "paddsw"),
                   (0xD8, "psubusb"), (0xD9, "psubusw"),
                   (0xE8, "psubsb"), (0xE9, "psubsw"),
                   (0xDE, "pmaxub"), (0xEE, "pmaxsw"),
                   (0xDA, "pminub"), (0xEA, "pminsw"),
                   (0xE0, "pavgb"), (0xE3, "pavgw"), (0xF6, "psadbw"),
                   (0xD1, "psrlw"), (0xD2, "psrld"), (0xD3, "psrlq"),
                   (0xE1, "psraw"), (0xE2, "psrad"),
                   (0xF1, "psllw"), (0xF2, "pslld"), (0xF3, "psllq"),
                   (0x7C, "haddpd"), (0x7D, "hsubpd"),
                   (0xD6, "movq"), (0xE6, "cvttpd2dq")]:
    _SSE[("66", _op)] = (_base, "xx")
for _op, _base in [(0x10, "movss"), (0x11, "movss"), (0x2A, "cvtsi2ss"),
                   (0x2C, "cvttss2si"), (0x2D, "cvtss2si"),
                   (0x51, "sqrtss"), (0x52, "rsqrtss"), (0x53, "rcpss"),
                   (0x58, "addss"), (0x59, "mulss"), (0x5A, "cvtss2sd"),
                   (0x5B, "cvttps2dq"), (0x5C, "subss"), (0x5D, "minss"),
                   (0x5E, "divss"), (0x5F, "maxss"), (0x6F, "movdqu"),
                   (0x7F, "movdqu"), (0x7E, "movq"), (0xE6, "cvtdq2pd"),
                   (0x7C, "haddps"), (0x7D, "hsubps")]:
    _SSE[("f3", _op)] = (_base, "xx")
for _op, _base in [(0x10, "movsd"), (0x11, "movsd"), (0x2A, "cvtsi2sd"),
                   (0x2C, "cvttsd2si"), (0x2D, "cvtsd2si"),
                   (0x51, "sqrtsd"), (0x58, "addsd"), (0x59, "mulsd"),
                   (0x5A, "cvtsd2ss"), (0x5C, "subsd"), (0x5D, "minsd"),
                   (0x5E, "divsd"), (0x5F, "maxsd"), (0xE6, "cvtpd2dq"),
                   (0x2E, "ucomisd"), (0x2F, "comisd")]:
    _SSE[("f2", _op)] = (_base, "xx")
# stores go the other way, movd/movq mix xmm and gpr
for _pfx in ("", "66", "f2", "f3"):
    for _op in (0x11, 0x29, 0x7F):
        if (_pfx, _op) in _SSE:
            _SSE[(_pfx, _op)] = (_SSE[(_pfx, _op)][0], "sx")
_SSE[("66", 0x6E)] = ("movd", "xr")
_SSE[("66", 0x7E)] = ("movd", "rx")
_SSE[("", 0x6E)] = ("movd", "xr")
_SSE[("", 0x7E)] = ("movd", "rx")
_SSE[("66", 0xD6)] = ("movq", "sx")
_SSE[("f3", 0x7E)] = ("movq", "xx")
_SSE[("", 0x50)] = ("movmskps", "rx")
_SSE[("66", 0x50)] = ("movmskpd", "rx")
_SSE[("66", 0xD7)] = ("pmovmskb", "rx")
_SSE[("66", 0x70)] = ("pshufd", "xi")
_SSE[("f2", 0x70)] = ("pshuflw", "xi")
_SSE[("f3", 0x70)] = ("pshufhw", "xi")
_SSE[("", 0x70)] = ("pshufw", "xi")
_SSE[("", 0xC2)] = ("cmpps", "xi")
_SSE[("66", 0xC2)] = ("cmppd", "xi")
_SSE[("f2", 0xC2)] = ("cmpsd", "xi")
_SSE[("f3", 0xC2)] = ("cmpss", "xi")
_SSE[("", 0xC6)] = ("shufps", "xi")
_SSE[("66", 0xC6)] = ("shufpd", "xi")
_SSE[("66", 0xC4)] = ("pinsrw", "xi")
_SSE[("66", 0xC5)] = ("pextrw", "rxi")
_SSE[("", 0x12)] = ("movlps", "xx")
_SSE[("", 0x13)] = ("movlps", "sx")
_SSE[("", 0x16)] = ("movhps", "xx")
_SSE[("", 0x17)] = ("movhps", "sx")
_SSE[("66", 0x12)] = ("movlpd", "xx")
_SSE[("66", 0x13)] = ("movlpd", "sx")
_SSE[("66", 0x16)] = ("movhpd", "xx")
_SSE[("66", 0x17)] = ("movhpd", "sx")
_SSE[("f3", 0x12)] = ("movsldup", "xx")
_SSE[("f3", 0x16)] = ("movshdup", "xx")
_SSE[("f2", 0x12)] = ("movddup", "xx")


def _x86_sse_ops(x, kind, reg, rm, vec="xmm"):
    """format sse operands. reg is the modrm reg field (already
    rex-extended), rm is (is_mem, val)."""
    def xmm(n):
        return f"{vec}{n}"

    def mem_or_xmm(ptr_size=128):
        if rm[0]:
            return x.rm_text(rm, ptr_size, ptr=True)
        return xmm(rm[1])

    if kind == "xx":
        return f"{xmm(reg)}, {mem_or_xmm()}"
    if kind == "sx":
        return f"{mem_or_xmm()}, {xmm(reg)}"
    if kind == "xr":
        sz = 64 if x.rex_w else 32
        return f"{xmm(reg)}, {x.rm_text(rm, sz)}"
    if kind == "rx":
        sz = 64 if x.rex_w else 32
        src = x.rm_text(rm, 128, ptr=True) if rm[0] else xmm(rm[1])
        return f"{x.reg(reg, sz)}, {src}"
    if kind == "xi":
        imm = x.take(1)
        return f"{xmm(reg)}, {mem_or_xmm()}, {_ximm(imm)}"
    if kind == "rxi":
        imm = x.take(1)
        src = x.rm_text(rm, 128, ptr=True) if rm[0] else xmm(rm[1])
        return f"{x.reg(reg, 32)}, {src}, {_ximm(imm)}"
    return mem_or_xmm()


def _x86_0f(x):
    op = x.byte()
    size = x.op_size()
    prefix = "f3" if x.rep else "f2" if x.repne else \
        "66" if x.op66 else ""
    if op == 0x05:
        return "syscall", "", "other", None
    if op == 0x0B:
        return "ud2", "", "other", None
    if op == 0x1E:
        # endbr64/32, rdsspq, or a hint nop with modrm
        nxt = x.peek()
        if x.rep and nxt in (0xFA, 0xFB):
            x.pos += 1
            return ("endbr64" if nxt == 0xFA else "endbr32"), "", \
                "other", None
        reg, rm = x.modrm()
        if x.rep and (reg & 7) == 5 and not rm[0]:
            return "rdsspq", x.reg(rm[1], 64), "other", None
        return "nop", x.rm_text(rm, 32, ptr=True), "other", None
    if 0x18 <= op <= 0x1F:  # hint nops / prefetch
        reg, rm = x.modrm()
        if op == 0x18 and rm[0]:
            name = ["prefetchnta", "prefetcht0", "prefetcht1",
                    "prefetcht2"][reg & 3] if reg & 7 < 4 else "nop"
            return name, x.rm_text(rm, 8, ptr=True), "load", None
        return "nop", x.rm_text(rm, 32, ptr=True), "other", None
    if op in (0x20, 0x21, 0x22, 0x23):  # mov cr/dr
        reg, rm = x.modrm()
        if rm[0]:
            return None
        ctl = ("cr" if op in (0x20, 0x22) else "dr") + str(reg)
        if op in (0x20, 0x21):
            return "mov", f"{x.reg(rm[1], 64)}, {ctl}", "alu", None
        return "mov", f"{ctl}, {x.reg(rm[1], 64)}", "alu", None
    if op == 0x31:
        return "rdtsc", "", "other", None
    if op == 0xA2:
        return "cpuid", "", "other", None
    if op == 0xAA:
        return "rsm", "", "other", None
    if op in (0xA8, 0xA9):
        return ("push" if op == 0xA8 else "pop"), "gs", \
            "store" if op == 0xA8 else "load", None
    if 0x80 <= op <= 0x8F:
        target = x.addr + x.pos + 4 + x.take(4, signed=True)
        return "j" + _X86_CC[op & 15], f"0x{target:x}", "branch", target
    if 0x90 <= op <= 0x9F:
        reg, rm = x.modrm()
        if reg & 7:
            return None
        return "set" + _X86_CC[op & 15], x.rm_text(rm, 8, ptr=True), \
            "alu", None
    if 0x40 <= op <= 0x4F:
        reg, rm = x.modrm()
        return "cmov" + _X86_CC[op & 15], \
            f"{x.reg(reg, size)}, {x.rm_text(rm, size)}", "alu", None
    if op in (0xA3, 0xAB, 0xB3, 0xBB):
        reg, rm = x.modrm()
        name = {0xA3: "bt", 0xAB: "bts", 0xB3: "btr", 0xBB: "btc"}[op]
        return name, f"{x.rm_text(rm, size)}, {x.reg(reg, size)}", \
            "alu", None
    if op in (0xA4, 0xA5, 0xAC, 0xAD):
        reg, rm = x.modrm()
        name = "shld" if op in (0xA4, 0xA5) else "shrd"
        count = _ximm(x.take(1)) if not op & 1 else "cl"
        return name, f"{x.rm_text(rm, size)}, {x.reg(reg, size)}, " \
            f"{count}", "alu", None
    if op == 0xAF:
        reg, rm = x.modrm()
        return "imul", f"{x.reg(reg, size)}, {x.rm_text(rm, size)}", \
            "alu", None
    if op in (0xB0, 0xB1):
        sz = 8 if op == 0xB0 else size
        reg, rm = x.modrm()
        return "cmpxchg", f"{x.rm_text(rm, sz)}, {x.reg(reg, sz)}", \
            "alu", None
    if op in (0xB2, 0xB4, 0xB5):
        reg, rm = x.modrm()
        if not rm[0]:
            return None
        name = {0xB2: "lss", 0xB4: "lfs", 0xB5: "lgs"}[op]
        return name, f"{x.reg(reg, size)}, {x.rm_text(rm, size)}", \
            "load", None
    if op in (0xB6, 0xB7, 0xBE, 0xBF):
        src_size = 8 if op in (0xB6, 0xBE) else 16
        reg, rm = x.modrm()
        name = "movzx" if op in (0xB6, 0xB7) else "movsx"
        return name, f"{x.reg(reg, size)}, " \
            f"{x.rm_text(rm, src_size)}", "load" if rm[0] else "alu", None
    if op == 0xB8:
        if not x.rep:
            return None
        reg, rm = x.modrm()
        return "popcnt", f"{x.reg(reg, size)}, {x.rm_text(rm, size)}", \
            "alu", None
    if op == 0xBA:  # bt/bts/btr/btc with imm8
        reg, rm = x.modrm()
        sub = reg & 7
        if sub < 4:
            return None
        imm = x.take(1)
        name = ["bt", "bts", "btr", "btc"][sub - 4]
        return name, f"{x.rm_text(rm, size, ptr=True)}, {_ximm(imm)}", \
            "alu", None
    if op in (0xBC, 0xBD):
        reg, rm = x.modrm()
        if op == 0xBC:
            name = "tzcnt" if x.rep else "bsf"
        else:
            name = "lzcnt" if x.rep else "bsr"
        return name, f"{x.reg(reg, size)}, {x.rm_text(rm, size)}", \
            "alu", None
    if op in (0xC0, 0xC1):
        sz = 8 if op == 0xC0 else size
        reg, rm = x.modrm()
        return "xadd", f"{x.rm_text(rm, sz)}, {x.reg(reg, sz)}", \
            "alu", None
    if op == 0xC3:
        reg, rm = x.modrm()
        if not rm[0]:
            return None
        return "movnti", f"{x.rm_text(rm, size)}, {x.reg(reg, size)}", \
            "store", None
    if op == 0xC7:  # group 9
        reg, rm = x.modrm()
        sub = reg & 7
        if sub == 1 and rm[0]:
            name = "cmpxchg16b" if x.rex_w else "cmpxchg8b"
            return name, x.rm_text(rm, 128, ptr=True), "alu", None
        if sub == 6 and not rm[0]:
            return "rdrand", x.reg(rm[1], size), "alu", None
        if sub == 7 and not rm[0]:
            return "rdseed", x.reg(rm[1], size), "alu", None
        if sub in (3, 5, 7) and rm[0]:
            name = {3: "vmptrld", 5: "vmptrst", 7: "vmxon"}[sub]
            return name, x.rm_text(rm, 64, ptr=True), "other", None
        return None
    if 0xC8 <= op <= 0xCF:
        reg = op - 0xC8 + (8 if x.rex & 1 else 0)
        return "bswap", x.reg(reg, 64 if x.rex_w else 32), "alu", None
    if op == 0xAE:  # group 15: fxsave, fences, clflush...
        reg, rm = x.modrm()
        sub = reg & 7
        if not rm[0]:
            if sub == 5:
                return "lfence", "", "other", None
            if sub == 6:
                return "mfence", "", "other", None
            if sub == 7:
                return "sfence", "", "other", None
            return None
        name = {0: "fxsave", 1: "fxrstor", 2: "ldmxcsr", 3: "stmxcsr",
                4: "xsave", 5: "xrstor", 6: "xsaveopt",
                7: "clflush"}[sub]
        if prefix == "66" and sub == 7:
            name = "clflushopt"
        if prefix == "66" and sub == 6:
            name = "clwb"
        return name, x.rm_text(rm, 64, ptr=True), "other", None
    if op in (0x38, 0x3A):
        return _x86_0f38(x, op, prefix)
    if op == 0x77:
        return "emms", "", "other", None
    if op in (0x71, 0x72, 0x73):  # shift xmm by imm8
        reg, rm = x.modrm()
        sub = reg & 7
        imm = x.take(1)
        base = {0x71: "w", 0x72: "d", 0x73: "q"}[op]
        name = {2: "psrl", 4: "psra", 6: "psll"}.get(sub)
        if op == 0x73 and sub == 3:
            name, base = "psrldq", ""
        elif op == 0x73 and sub == 7:
            name, base = "pslldq", ""
        if not name or rm[0]:
            return None
        return name + base, f"xmm{rm[1]}, {_ximm(imm)}", "alu", None
    entry = _SSE.get((prefix, op))
    if entry:
        name, kind = entry
        if name == "movd" and x.rex_w:
            name = "movq"
        reg, rm = x.modrm()
        cat = "store" if kind == "sx" and rm[0] else \
            "load" if rm[0] and kind in ("xx", "xr") else "alu"
        return name, _x86_sse_ops(x, kind, reg, rm), cat, None
    return None


# 0f38 / 0f3a: mostly ssse3/sse4, name the common ones, still get
# the length right for the rest via a generic xmm form.
_0F38 = {
    ("66", 0x00): "pshufb", ("66", 0x01): "phaddw", ("66", 0x02): "phaddd",
    ("66", 0x04): "pmaddubsw", ("66", 0x08): "psignb",
    ("66", 0x09): "psignw", ("66", 0x0A): "psignd",
    ("66", 0x0B): "pmulhrsw", ("66", 0x13): "pmovsxbw",
    ("66", 0x17): "ptest", ("66", 0x1C): "pabsb", ("66", 0x1D): "pabsw",
    ("66", 0x1E): "pabsd", ("66", 0x20): "pmovsxbq",
    ("66", 0x21): "pmovsxbd", ("66", 0x23): "pmovsxwd",
    ("66", 0x28): "pmuldq", ("66", 0x29): "pcmpeqq",
    ("66", 0x2A): "movntdqa", ("66", 0x2B): "packusdw",
    ("66", 0x37): "pcmpgtq", ("66", 0x38): "pminsb",
    ("66", 0x39): "pminsd", ("66", 0x3A): "pminuw",
    ("66", 0x3B): "pminud", ("66", 0x3C): "pmaxsb",
    ("66", 0x3D): "pmaxsd", ("66", 0x3E): "pmaxuw",
    ("66", 0x3F): "pmaxud", ("66", 0x40): "pmulld",
    ("66", 0x41): "phminposuw", ("66", 0xDB): "aesimc",
    ("66", 0xDC): "aesenc", ("66", 0xDD): "aesenclast",
    ("66", 0xDE): "aesdec", ("66", 0xDF): "aesdeclast",
    ("", 0xF0): "movbe", ("", 0xF1): "movbe",
}
_0F3A = {
    ("66", 0x08): "roundps", ("66", 0x09): "roundpd",
    ("66", 0x0A): "roundss", ("66", 0x0B): "roundsd",
    ("66", 0x0C): "blendps", ("66", 0x0D): "blendpd",
    ("66", 0x0E): "pblendw", ("66", 0x14): "pextrb",
    ("66", 0x15): "pextrw", ("66", 0x16): "pextrd",
    ("66", 0x17): "extractps", ("66", 0x20): "pinsrb",
    ("66", 0x21): "insertps", ("66", 0x22): "pinsrd",
    ("66", 0x40): "dpps", ("66", 0x41): "dppd",
    ("66", 0x42): "mpsadbw", ("66", 0x44): "pclmulqdq",
    ("66", 0x60): "pcmpestrm", ("66", 0x61): "pcmpestri",
    ("66", 0x62): "pcmpistrm", ("66", 0x63): "pcmpistri",
    ("66", 0xDF): "aeskeygenassist",
}


def _x86_0f38(x, escape, prefix):
    op = x.byte()
    if escape == 0x38 and prefix == "f2" and op in (0xF0, 0xF1):
        reg, rm = x.modrm()
        sz = 8 if op == 0xF0 else x.op_size()
        return "crc32", f"{x.reg(reg, x.op_size())}, " \
            f"{x.rm_text(rm, sz)}", "alu", None
    if escape == 0x38 and prefix == "" and op in (0xF0, 0xF1):
        reg, rm = x.modrm()
        if not rm[0]:
            return None
        if op == 0xF0:
            return "movbe", f"{x.reg(reg, x.op_size())}, " \
                f"{x.rm_text(rm, x.op_size())}", "load", None
        return "movbe", f"{x.rm_text(rm, x.op_size())}, " \
            f"{x.reg(reg, x.op_size())}", "store", None
    table = _0F38 if escape == 0x38 else _0F3A
    name = table.get((prefix, op))
    reg, rm = x.modrm()
    if escape == 0x3A:
        imm = x.take(1)
        ops = _x86_sse_ops(x, "xx", reg, rm) + f", {_ximm(imm)}"
    else:
        ops = _x86_sse_ops(x, "xx", reg, rm)
    if not name:
        name = f"sse{escape:02x}_{op:02x}"
    return name, ops, "alu", None


def _x86_x87(x, op):
    """x87: length + a plausible name. nobody writes this by hand
    anymore but compilers still emit fld/fstp in old code paths."""
    reg, rm = x.modrm()
    sub = reg & 7
    if rm[0]:
        tables = {
            0xD8: ["fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr",
                   "fdiv", "fdivr"],
            0xD9: ["fld", None, "fst", "fstp", "fldenv", "fldcw",
                   "fstenv", "fstcw"],
            0xDA: ["fiadd", "fimul", "ficom", "ficomp", "fisub",
                   "fisubr", "fidiv", "fidivr"],
            0xDB: ["fild", "fisttp", "fist", "fistp", None, "fld",
                   None, "fstp"],
            0xDC: ["fadd", "fmul", "fcom", "fcomp", "fsubr", "fsub",
                   "fdivr", "fdiv"],
            0xDD: ["fld", "fisttp", "fst", "fstp", "fucom", "fucomp",
                   None, None],
            0xDE: ["fiadd", "fimul", "ficom", "ficomp", "fisubr",
                   "fisub", "fidivr", "fidiv"],
            0xDF: ["fild", "fisttp", "fist", "fistp", "fbld", "fild",
                   "fbstp", "fistp"],
        }
        name = tables[op][sub]
        if not name:
            return None
        ptr = 32 if op in (0xD8, 0xD9, 0xDA) else 64
        return name, x.rm_text(rm, ptr, ptr=True), "alu", None
    n = rm[1] & 7
    if op == 0xD9:
        names = {0xD0: "fnop", 0xE0: "fchs", 0xE1: "fabs",
                 0xE4: "ftst", 0xE5: "fxam", 0xE8: "fld1",
                 0xE9: "fldl2t", 0xEA: "fldl2e", 0xEB: "fldpi",
                 0xEC: "fldlg2", 0xED: "fldln2", 0xEE: "fldz",
                 0xF0: "f2xm1", 0xF1: "fyl2x", 0xF2: "fptan",
                 0xF3: "fpatan", 0xF4: "fxtract", 0xF5: "fprem1",
                 0xF6: "fdecstp", 0xF7: "fincstp", 0xF8: "fprem",
                 0xF9: "fyl2xp1", 0xFA: "fsqrt", 0xFB: "fsincos",
                 0xFC: "frndint", 0xFD: "fscale", 0xFE: "fsin",
                 0xFF: "fcos"}
        code = 0xC0 | (sub << 3) | n
        if sub == 0:
            return "fld", f"st({n})", "alu", None
        if sub == 1:
            return "fxch", f"st({n})", "alu", None
        name = names.get(code)
        return (name, "", "alu", None) if name else None
    tables = {
        0xD8: ["fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr",
               "fdiv", "fdivr"],
        0xDA: ["fcmovb", "fcmove", "fcmovbe", "fcmovu", None, None,
               None, None],
        0xDB: ["fcmovnb", "fcmovne", "fcmovnbe", "fcmovnu", None,
               "fucomi", "fcomi", None],
        0xDC: ["fadd", "fmul", None, None, "fsubr", "fsub",
               "fdivr", "fdiv"],
        0xDD: ["ffree", None, "fst", "fstp", "fucom", "fucomp",
               None, None],
        0xDE: ["faddp", "fmulp", None, "fcompp", "fsubrp", "fsubp",
               "fdivrp", "fdivp"],
        0xDF: ["ffreep", None, "fstp", "fstp", None, "fucomip",
               "fcomip", None],
    }
    name = tables[op][sub]
    if not name:
        return None
    if name in ("fcompp",):
        return name, "", "alu", None
    if op in (0xDC, 0xDE):
        return name, f"st({n}), st", "alu", None
    return name, f"st, st({n})", "alu", None


def _x86_vex(x, first):
    """vex 2/3-byte: avx forms of the sse table. length matters
    most, names come from the same table with a v stuck on."""
    if first == 0xC5:
        b = x.byte()
        rex_r = not b & 0x80
        vvvv = (~(b >> 3)) & 15
        vec_len, pp = (b >> 2) & 1, b & 3
        escape = 0x0F
        rex_w = False
        rex_x = rex_b = True  # inverted bits, 1 = no extension
    else:
        b1, b2 = x.byte(), x.byte()
        rex_r, rex_x, rex_b = not b1 & 0x80, not b1 & 0x40, not b1 & 0x20
        escape = {1: 0x0F, 2: 0x38, 3: 0x3A}.get(b1 & 31)
        if not escape:
            return None
        rex_w = bool(b2 & 0x80)
        vvvv = (~(b2 >> 3)) & 15
        vec_len, pp = (b2 >> 2) & 1, b2 & 3
    op = x.byte()
    if escape == 0x0F and op == 0x77 and vec_len == 0:
        # vzeroupper / vzeroall, no modrm
        return ("vzeroall" if first == 0xC4 else "vzeroupper"), "", \
            "other", None
    # fold vex rex bits into the normal rex field for modrm parsing
    x.rex = (8 if rex_w else 0) | (4 if rex_r else 0) | \
        (2 if not rex_x else 0) | (1 if not rex_b else 0)
    prefix = ["", "66", "f3", "f2"][pp]
    vec = "ymm" if vec_len else "xmm"
    if escape in (0x38, 0x3A):
        table = _0F38 if escape == 0x38 else _0F3A
        name = table.get((prefix, op), f"vop{escape:02x}_{op:02x}")
        reg, rm = x.modrm()
        ops = f"{vec}{reg}, {vec}{vvvv}, " + \
            (x.rm_text(rm, 256 if vec_len else 128, ptr=True)
             if rm[0] else f"{vec}{rm[1]}")
        if escape == 0x3A:
            ops += f", {_ximm(x.take(1))}"
        return "v" + name if not name.startswith("vop") else name, \
            ops, "alu", None
    entry = _SSE.get((prefix, op))
    reg, rm = x.modrm()
    if not entry:
        src = x.rm_text(rm, 128, ptr=True) if rm[0] else f"{vec}{rm[1]}"
        return f"vop0f_{op:02x}", f"{vec}{reg}, {src}", "alu", None
    name, kind = entry
    if kind in ("xx", "xi") and name not in (
            "movups", "movupd", "movaps", "movapd", "movdqa", "movdqu",
            "movss", "movsd", "sqrtps", "sqrtpd", "sqrtss", "sqrtsd",
            "cvtps2pd", "cvtpd2ps", "cvtdq2ps", "cvtps2dq",
            "cvttps2dq", "movmskps", "movmskpd"):
        # three-operand avx form: dest, src1, src2
        src2 = x.rm_text(rm, 256 if vec_len else 128, ptr=True) \
            if rm[0] else f"{vec}{rm[1]}"
        ops = f"{vec}{reg}, {vec}{vvvv}, {src2}"
        if kind == "xi":
            ops += f", {_ximm(x.take(1))}"
        return "v" + name, ops, "alu", None
    ops = _x86_sse_ops(x, kind, reg, rm, vec=vec)
    cat = "store" if kind == "sx" and rm[0] else \
        "load" if rm[0] else "alu"
    return "v" + name, ops, cat, None


def decode_x86_64(code, addr):
    """decode one x86-64 instruction from the front of code"""
    if not isinstance(code, (bytes, bytearray, memoryview)):
        raise DisasmError("decode_x86_64 needs bytes")
    if not code:
        raise DisasmError("decode_x86_64 needs at least one byte")
    code = bytes(code)
    x = _X86(code, addr)
    try:
        got = _x86_decode(x)
    except _Truncated:
        got = None
    if got is None or x.pos == 0 or x.pos > 15:
        # unknown or truncated: one db byte, keep moving
        return _insn(addr, code[:1], "db", f"0x{code[0]:02x}", "other")
    mnemonic, operands, category, target = got
    if x.lock:
        mnemonic = "lock " + mnemonic
    if x._rip_disp is not None:
        disp = x._rip_disp
        target = addr + x.pos + disp
        disp_s = f"+0x{disp:x}" if disp >= 0 else f"-0x{-disp:x}"
        operands = operands.replace("[rip]", f"[rip{disp_s}]", 1)
        operands += f" # 0x{target:x}"
    return _insn(addr, code[:x.pos], mnemonic, operands, category,
                 target)


# ------------------------------------------------------------- top level

_ARCHES = {
    "arm64": "arm64", "aarch64": "arm64",
    "x86_64": "x86_64", "x86-64": "x86_64", "amd64": "x86_64",
    "x64": "x86_64",
}


def _norm_arch(arch):
    if arch is None:
        return None
    got = _ARCHES.get(str(arch).lower())
    if not got:
        raise DisasmError(f"unsupported arch {arch!r} "
                          "(want arm64 or x86_64)")
    return got


def disassemble(code, arch, base=0, count=None):
    """decode a blob of machine code. count caps the number of
    instructions, default is all of it."""
    arch = _norm_arch(arch)
    if arch is None:
        raise DisasmError("disassemble needs an arch")
    if not isinstance(code, (bytes, bytearray, memoryview)):
        raise DisasmError("disassemble needs bytes")
    if count is not None:
        count = max(0, min(int(count), 1_000_000))
    code = bytes(code)
    out = []
    if arch == "arm64":
        pos = 0
        while pos + 4 <= len(code):
            if count is not None and len(out) >= count:
                return out
            word = struct.unpack_from("<I", code, pos)[0]
            out.append(decode_arm64(word, base + pos))
            pos += 4
        if pos < len(code) and (count is None or len(out) < count):
            tail = code[pos:]
            out.append(_insn(base + pos, tail, ".byte",
                             ", ".join(f"0x{b:02x}" for b in tail),
                             "other"))
        return out
    pos = 0
    while pos < len(code):
        if count is not None and len(out) >= count:
            break
        insn = decode_x86_64(code[pos:], base + pos)
        out.append(insn)
        pos += insn["size"]
    return out


def _conditional(insn):
    """is this branch one that can also fall through. mnemonic
    based, both arches: arm64 b.cond/cbz/tbz..., x86 jcc/loop.
    b.al is always taken so it counts as unconditional."""
    m = insn["mnemonic"].removeprefix("lock ")
    if m in ("cbz", "cbnz", "tbz", "tbnz",
             "loop", "loope", "loopne", "jrcxz"):
        return True
    if m.startswith("b."):
        return m != "b.al"
    return m.startswith("j") and m not in ("jmp", "jmpf")


def _cfg_target(insn):
    """where control actually goes, or None if indirect. x86
    call/jmp through memory (call [rip+...], the usual plt-ish
    indirect) carries the slot address in branch_target, which
    is a fine xref but not a control-flow target, so the "["
    in the operands vetoes it."""
    if "[" in insn["operands"]:
        return None
    return insn["branch_target"]


def build_cfg(instructions):
    """basic blocks over a linear instruction list (the dicts
    disassemble / disassemble_target produce).

    leaders: the first insn, every branch/call target that lands
    on an insn in the list, and the insn right after a branch or
    ret. a call does not end a block, it returns to the next insn,
    so the block just gets a call edge on top of whatever its
    last insn does. branch_target on adr/adrp/ldr-literal and
    rip-relative operands is not control flow, category decides,
    so those never make leaders or edges.

    edges: {from, to, kind, target, from_addr}. kind is
    fallthrough / branch / call. to is a block id, or None when
    the edge leaves the window (target still says where, for
    direct branches/calls) or the target is indirect (target
    None too, br x2 / jmp rax style). a conditional branch gets
    both a branch and a fallthrough edge, an unconditional one
    only the branch, ret gets nothing. a block that just runs
    off the end of the list gets a fallthrough edge to None.

    honest limits: this is linear scan. unreachable bytes after
    an unconditional branch still form a block, jump tables and
    indirect targets are not resolved, nothing outside the
    window is followed. good for "where are the loops / how
    branchy is this function", not a recovered cfg.
    """
    if not isinstance(instructions, (list, tuple)):
        raise DisasmError("build_cfg needs a list of instructions")
    insns = list(instructions)
    if not insns:
        return {"blocks": [], "edges": [],
                "stats": {"blocks": 0, "edges": 0, "instructions": 0,
                          "largest_block": None, "branches": 0,
                          "calls": 0, "rets": 0,
                          "edges_outside_window": 0,
                          "indirect_edges": 0}}
    index_of = {}
    for i, insn in enumerate(insns):
        index_of.setdefault(insn["addr"], i)
    leaders = {0}
    for i, insn in enumerate(insns):
        if insn["category"] in ("branch", "call"):
            tgt = _cfg_target(insn)
            if tgt is not None and tgt in index_of:
                leaders.add(index_of[tgt])
        if insn["category"] in ("branch", "ret") \
                and i + 1 < len(insns):
            leaders.add(i + 1)
    starts = sorted(leaders)
    blocks = []
    for bid, lo in enumerate(starts):
        hi = starts[bid + 1] if bid + 1 < len(starts) else len(insns)
        chunk = insns[lo:hi]
        block = {"id": bid, "start": chunk[0]["addr"],
                 "end": chunk[-1]["addr"] + chunk[-1]["size"],
                 "instructions": len(chunk),
                 "addrs": [c["addr"] for c in chunk]}
        if chunk[0].get("symbol"):
            block["symbol"] = chunk[0]["symbol"]
        blocks.append(block)
    # an edge only lands in a block if the target is that block's
    # first insn. a branch into the middle of an insn (or into
    # the middle of a block, which leaders should have prevented)
    # is outside as far as this is concerned.
    block_start = {b["start"]: b["id"] for b in blocks}

    def edge(bid, kind, target, from_addr):
        return {"from": bid, "to": block_start.get(target),
                "kind": kind, "target": target,
                "from_addr": from_addr}

    edges = []
    for bid, block in enumerate(blocks):
        lo = starts[bid]
        chunk = insns[lo:lo + block["instructions"]]
        for insn in chunk:
            if insn["category"] == "call":
                edges.append(edge(bid, "call", _cfg_target(insn),
                                  insn["addr"]))
        last = chunk[-1]
        nxt = last["addr"] + last["size"]
        if last["category"] == "branch":
            edges.append(edge(bid, "branch", _cfg_target(last),
                              last["addr"]))
            if _conditional(last):
                edges.append(edge(bid, "fallthrough", nxt,
                                  last["addr"]))
        elif last["category"] != "ret":
            # runs into the next block, or off the end of the
            # window. either way the fallthrough target is nxt,
            # to=None if no block starts there.
            edges.append(edge(bid, "fallthrough", nxt, last["addr"]))
    biggest = max(blocks, key=lambda b: b["instructions"])
    stats = {
        "blocks": len(blocks),
        "edges": len(edges),
        "instructions": len(insns),
        "largest_block": {"id": biggest["id"],
                          "start": biggest["start"],
                          "instructions": biggest["instructions"]},
        "branches": sum(1 for i in insns
                        if i["category"] == "branch"),
        "calls": sum(1 for i in insns if i["category"] == "call"),
        "rets": sum(1 for i in insns if i["category"] == "ret"),
        "edges_outside_window": sum(
            1 for e in edges
            if e["to"] is None and e["target"] is not None),
        "indirect_edges": sum(1 for e in edges
                              if e["target"] is None),
    }
    return {"blocks": blocks, "edges": edges, "stats": stats}


class _Target:
    """a parsed binary, reduced to what disassembly needs: arch,
    entry, symbols {addr: name}, symbol list, and addr<->offset
    mapping through segments/sections."""

    def __init__(self, blob, name):
        self.blob = blob
        self.name = name
        self.arch = None
        self.entry = 0
        self.symbols = []       # dicts like formats.parse_elf's
        self.ranges = []        # (vaddr, offset, size, exec, name)
        self.warnings = []

    def v2o(self, addr):
        for vaddr, off, size, _exec, _name in self.ranges:
            if vaddr <= addr < vaddr + size:
                return off + (addr - vaddr)
        if 0 <= addr < len(self.blob):
            return addr  # relocatable / identity mapped, take it
        return None

    def o2v(self, off):
        for vaddr, o, size, _exec, _name in self.ranges:
            if o <= off < o + size:
                return vaddr + (off - o)
        return off

    def range_end(self, addr):
        """end vaddr of the range containing addr, so we don't
        decode off the end of .text into whatever follows"""
        for vaddr, _off, size, _exec, _name in self.ranges:
            if vaddr <= addr < vaddr + size:
                return vaddr + size
        return None

    def symbol_map(self):
        out = {}
        for s in self.symbols:
            if s.get("defined") and s.get("value"):
                # prefer funcs, then the shorter name (aliases)
                old = out.get(s["value"])
                if old is None or (s.get("type") == "func"
                                   and len(s["name"]) < len(old)):
                    out[s["value"]] = s["name"]
        return out


def _cstr(blob, off, end=None):
    if off < 0 or off >= len(blob):
        return ""
    # 名字给上限: 畸形 strtab 没 NUL 时, 20 万个符号每个复制 1mb
    # 名字就是内存炸弹 (fuzz 思路抓的). 真 mangled 名也很少过 8k
    limit = min(end if end is not None else len(blob), off + 8192)
    stop = blob.find(b"\0", off, limit)
    if stop < 0:
        stop = limit
    return blob[off:stop].decode("utf-8", "replace")


def _parse_elf_target(blob, name):
    t = _Target(blob, name)
    if len(blob) < 64 or blob[:4] != b"\x7fELF":
        raise DisasmError("not an elf file")
    if blob[4] != 2:
        raise DisasmError("only 64-bit elf supported for disassembly")
    pre = "<" if blob[5] == 1 else ">"
    machine = struct.unpack_from(pre + "H", blob, 18)[0]
    t.arch = {183: "arm64", 62: "x86_64"}.get(machine)
    if not t.arch:
        raise DisasmError(f"elf machine {machine} not arm64/x86_64")
    (entry, phoff, shoff, _flags, _eh, phentsize, phnum,
     shentsize, shnum, shstrndx) = struct.unpack_from(
        pre + "QQQIHHHHHH", blob, 24)
    t.entry = entry
    sections = []
    if shoff and shentsize >= 64:
        first = None
        if shoff + 64 <= len(blob):
            first = struct.unpack_from(pre + "IIQQQQIIQQ", blob, shoff)
        if first:
            if shnum == 0:
                shnum = first[5]
            if shstrndx == 0xFFFF:
                shstrndx = first[6]
        for i in range(min(shnum, 10000)):
            off = shoff + i * shentsize
            if off + 64 > len(blob):
                t.warnings.append("section header table truncated")
                break
            v = struct.unpack_from(pre + "IIQQQQIIQQ", blob, off)
            sections.append(dict(zip(
                ("name_off", "type", "flags", "addr", "offset", "size",
                 "link", "info", "align", "entsize"), v)))
        if 0 <= shstrndx < len(sections):
            tab = sections[shstrndx]
            end = min(len(blob), tab["offset"] + tab["size"])
            for sh in sections:
                sh["name"] = _cstr(blob, tab["offset"] + sh["name_off"],
                                   end)
        for sh in sections:
            sh.setdefault("name", "")
            if sh["type"] != 8 and sh["addr"] and sh["size"]:  # not NOBITS
                t.ranges.append((sh["addr"], sh["offset"], sh["size"],
                                 bool(sh["flags"] & 4), sh["name"]))
    if phoff and phentsize >= 56:
        for i in range(min(phnum, 10000)):
            off = phoff + i * phentsize
            if off + 56 > len(blob):
                t.warnings.append("program header table truncated")
                break
            p_type, p_flags, p_off, p_va, _pa, p_filesz = \
                struct.unpack_from(pre + "IIQQQQ", blob, off)
            if p_type == 1 and p_filesz:  # PT_LOAD
                t.ranges.append((p_va, p_off, p_filesz,
                                 bool(p_flags & 1), "load"))
    # symbols from .dynsym/.symtab sections when we have them
    for want in (".dynsym", ".symtab"):
        for sh in sections:
            if sh.get("name") != want or not sh["size"]:
                continue
            entsize = max(sh["entsize"] or 24, 24)
            str_sh = sections[sh["link"]] \
                if 0 <= sh["link"] < len(sections) else None
            if str_sh is None:
                continue
            s_off = str_sh["offset"]
            s_end = min(len(blob), s_off + str_sh["size"])
            for i in range(min(sh["size"] // entsize, 200000)):
                pos = sh["offset"] + i * entsize
                if pos + 24 > len(blob):
                    break
                name_off, info, _other, shndx, value, ssize = \
                    struct.unpack_from(pre + "IBBHQQ", blob, pos)
                if not name_off:
                    continue
                nm = _cstr(blob, s_off + name_off, s_end)
                if not nm:
                    continue
                t.symbols.append({
                    "name": nm, "value": value, "size": ssize,
                    "defined": shndx != 0,
                    "type": {0: "notype", 1: "object", 2: "func",
                             10: "ifunc"}.get(info & 15, "other"),
                    "bind": {0: "local", 1: "global",
                             2: "weak"}.get(info >> 4, "other"),
                })
            if t.symbols:
                break
        if t.symbols:
            break
    if not t.symbols:
        # stripped section headers: formats knows how to walk the
        # dynamic table, borrow that instead of redoing it
        try:
            from .formats import parse_elf
            info = parse_elf(blob, name)
            t.symbols = info.get("symbols", [])
            t.warnings.extend(info.get("warnings", []))
        except Exception as e:
            t.warnings.append(f"no symbols ({e})")
    _elf_plt_symbols(t, sections, pre)
    t.sections = sections
    return t


def _elf_plt_symbols(t, sections, pre):
    """name the plt stubs: .rela.plt order + .dynsym gives
    foo@plt addresses, which is where most calls actually go"""
    plt = next((s for s in sections if s.get("name") == ".plt"), None)
    rela = next((s for s in sections
                 if s.get("name") in (".rela.plt", ".rel.plt")), None)
    dynsym = next((s for s in sections
                   if s.get("name") == ".dynsym"), None)
    if not plt or not rela or not dynsym or not plt["addr"]:
        return
    # symbol names by index, straight from .dynsym + its strtab
    if not (0 <= dynsym["link"] < len(sections)):
        return
    str_sh = sections[dynsym["link"]]
    s_off = str_sh["offset"]
    s_end = min(len(t.blob), s_off + str_sh["size"])
    names = {}
    entsize = max(dynsym["entsize"] or 24, 24)
    for i in range(min(dynsym["size"] // entsize, 200000)):
        pos = dynsym["offset"] + i * entsize
        if pos + 24 > len(t.blob):
            break
        name_off = struct.unpack_from(pre + "I", t.blob, pos)[0]
        names[i] = _cstr(t.blob, s_off + name_off, s_end)
    is_rela = rela["name"] == ".rela.plt"
    rent = max(rela["entsize"] or (24 if is_rela else 16),
               24 if is_rela else 16)
    # plt0 is one entry on x86-64, two on arm64 (32 bytes).
    # .plt.sec (ibt binaries) has no plt0 and is what calls hit.
    bases = [(plt["addr"], 32 if t.arch == "arm64" else 16)]
    plt_sec = next((s for s in sections
                    if s.get("name") == ".plt.sec"), None)
    if plt_sec and plt_sec["addr"]:
        bases.append((plt_sec["addr"], 0))
    for i in range(min(rela["size"] // rent, 100000)):
        pos = rela["offset"] + i * rent
        if pos + 16 > len(t.blob):
            break
        _off, info = struct.unpack_from(pre + "QQ", t.blob, pos)
        nm = names.get(info >> 32)
        if nm:
            for base_addr, stub0 in bases:
                t.symbols.append({
                    "name": nm + "@plt",
                    "value": base_addr + stub0 + 16 * i,
                    "size": 16, "defined": True, "type": "func",
                    "bind": "global",
                })


def _parse_macho_target(blob, name, want_arch=None):
    t = _Target(blob, name)
    if len(blob) < 4:
        raise DisasmError("mach-o too short")
    magic = blob[:4]
    base = 0
    if magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        # fat binary, pick the arm64 slice unless told otherwise
        fat64 = magic == b"\xca\xfe\xba\xbf"
        if len(blob) < 8:
            raise DisasmError("truncated fat mach-o")
        nfat = struct.unpack_from(">I", blob, 4)[0]
        slices = []
        pos = 8
        for _ in range(min(nfat, 32)):
            if fat64:
                if pos + 32 > len(blob):
                    break
                cpu, _sub, off, size = struct.unpack_from(
                    ">IIQQ", blob, pos)
                pos += 32
            else:
                if pos + 20 > len(blob):
                    break
                cpu, _sub, off, size = struct.unpack_from(
                    ">IIII", blob, pos)
                pos += 20
            arch = {0x0100000C: "arm64", 0x01000007: "x86_64"}.get(cpu)
            if arch:
                slices.append((arch, off, size))
        if not slices:
            raise DisasmError("fat mach-o with no arm64/x86_64 slice")
        pick = next((s for s in slices if s[0] == want_arch), None) \
            or next((s for s in slices if s[0] == "arm64"), slices[0])
        t.arch, base, size = pick
        blob = blob[base:base + size]
        t.blob = blob
        t.warnings.append(f"fat mach-o, using {t.arch} slice")
        magic = blob[:4]
    if magic not in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        raise DisasmError("not a mach-o file")
    if magic == b"\xce\xfa\xed\xfe":
        raise DisasmError("only 64-bit mach-o supported")
    if len(blob) < 32:
        raise DisasmError("truncated mach-o header")
    cpu, _sub, _type, ncmds, _sizeofcmds = struct.unpack_from(
        "<IIIII", blob, 4)
    t.arch = t.arch or {0x0100000C: "arm64",
                        0x01000007: "x86_64"}.get(cpu)
    if not t.arch:
        raise DisasmError(f"mach-o cpu {cpu:#x} not arm64/x86_64")
    pos = 32
    text_range = None
    for _ in range(min(ncmds, 4096)):
        if pos + 8 > len(blob):
            t.warnings.append("load commands truncated")
            break
        cmd, cmdsize = struct.unpack_from("<II", blob, pos)
        if cmdsize < 8 or pos + cmdsize > len(blob) + 8:
            t.warnings.append("bad load command size")
            break
        if cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
            segname = _cstr(blob[pos + 8:pos + 24], 0)
            vmaddr, vmsize, fileoff, filesize, _mp, _ip, nsects = \
                struct.unpack_from("<QQQQIII", blob, pos + 24)
            if filesize:
                t.ranges.append((vmaddr, fileoff, filesize,
                                 segname == "__TEXT", segname))
            sp = pos + 72
            # section 记录在 cmd 里面, nsects 超过 cmdsize 装得下
            # 的数量就是撒谎: 不限的话一个 200kb 畸形文件能刷出
            # 百万个 range (fuzz 抓的)
            max_sects = max(0, (cmdsize - 72) // 80)
            for _i in range(min(nsects, 1024, max_sects)):
                if sp + 80 > len(blob):
                    break
                sectname = _cstr(blob[sp:sp + 16], 0)
                s_seg = _cstr(blob[sp + 16:sp + 32], 0)
                s_addr, s_size, s_off = struct.unpack_from(
                    "<QQI", blob, sp + 32)
                s_flags = struct.unpack_from("<I", blob, sp + 64)[0]
                if s_size and s_addr:
                    exec_ = bool(s_flags & 0x80000000) or \
                        sectname == "__text"
                    t.ranges.append((s_addr, s_off, s_size, exec_,
                                     f"{s_seg},{sectname}"))
                    if sectname == "__text":
                        text_range = (s_addr, s_off, s_size)
                sp += 80
        elif cmd == 0x2 and cmdsize >= 24:  # LC_SYMTAB
            symoff, nsyms, stroff, strsize = struct.unpack_from(
                "<IIII", blob, pos + 8)
            for i in range(min(nsyms, 200000)):
                p = symoff + i * 16
                if p + 16 > len(blob):
                    break
                n_strx, n_type, _sect, _desc, n_value = \
                    struct.unpack_from("<IBBHQ", blob, p)
                if not n_value or n_type & 0xE0:
                    continue  # stab debug entries, skip
                nm = _cstr(blob, stroff + n_strx,
                           min(len(blob), stroff + strsize))
                if nm:
                    t.symbols.append({
                        "name": nm, "value": n_value, "size": 0,
                        "defined": bool(n_type & 0x0E),
                        "type": "func", "bind": "global",
                    })
        elif cmd == 0x80000028 and cmdsize >= 24:  # LC_MAIN
            entryoff = struct.unpack_from("<Q", blob, pos + 8)[0]
            # entryoff is a file offset, turn it into a vaddr later
            t._entryoff = entryoff
        pos += cmdsize
    if getattr(t, "_entryoff", None) is not None:
        t.entry = t.o2v(t._entryoff)
    t.text_range = text_range
    return t


def _parse_pe_target(blob, name):
    t = _Target(blob, name)
    if len(blob) < 0x40 or blob[:2] != b"MZ":
        raise DisasmError("not a pe file")
    pe_off = struct.unpack_from("<I", blob, 0x3C)[0]
    if pe_off + 24 > len(blob) or blob[pe_off:pe_off + 4] != b"PE\0\0":
        raise DisasmError("bad pe signature")
    machine, nsects, _ts, _symtab, _nsyms, opt_size = \
        struct.unpack_from("<HHIIIH", blob, pe_off + 4)
    t.arch = {0x8664: "x86_64", 0xAA64: "arm64"}.get(machine)
    if not t.arch:
        raise DisasmError(f"pe machine {machine:#x} not arm64/x86_64")
    opt = pe_off + 24
    if opt + opt_size > len(blob) or opt_size < 112:
        raise DisasmError("truncated pe optional header")
    if struct.unpack_from("<H", blob, opt)[0] != 0x20B:
        raise DisasmError("only pe32+ supported")
    entry_rva = struct.unpack_from("<I", blob, opt + 16)[0]
    image_base = struct.unpack_from("<Q", blob, opt + 24)[0]
    t.entry = image_base + entry_rva if entry_rva else 0
    t.image_base = image_base
    sect = opt + opt_size
    for i in range(min(nsects, 96)):
        p = sect + i * 40
        if p + 40 > len(blob):
            t.warnings.append("pe section table truncated")
            break
        sname = _cstr(blob[p:p + 8], 0)
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from(
            "<IIII", blob, p + 8)
        chars = struct.unpack_from("<I", blob, p + 36)[0]
        size = min(raw_size, vsize) if vsize else raw_size
        if size:
            t.ranges.append((image_base + vaddr, raw_ptr, size,
                             bool(chars & 0x20000000), sname))
    # exports, if the directory is there
    try:
        exp_rva, _exp_size = struct.unpack_from("<II", blob, opt + 112)
        if exp_rva:
            off = t.v2o(image_base + exp_rva)
            if off is not None and off + 40 <= len(blob):
                (_c, _ts, _maj, _min, _dll, _base, nfunc, nname,
                 addr_funcs, addr_names, addr_ord) = \
                    struct.unpack_from("<IIHHIIIIIII", blob, off)
                for i in range(min(nname, 100000)):
                    no = t.v2o(image_base + addr_names + 4 * i)
                    oo = t.v2o(image_base + addr_ord + 2 * i)
                    if no is None or oo is None:
                        break
                    name_rva = struct.unpack_from("<I", blob, no)[0]
                    ordinal = struct.unpack_from("<H", blob, oo)[0]
                    fo = t.v2o(image_base + addr_funcs + 4 * ordinal)
                    if fo is None:
                        continue
                    func_rva = struct.unpack_from("<I", blob, fo)[0]
                    nm_off = t.v2o(image_base + name_rva)
                    nm = _cstr(blob, nm_off) if nm_off is not None else ""
                    if nm and func_rva:
                        t.symbols.append({
                            "name": nm, "value": image_base + func_rva,
                            "size": 0, "defined": True, "type": "func",
                            "bind": "global",
                        })
    except (struct.error, IndexError):
        t.warnings.append("pe export table unreadable")
    return t


def _sniff(blob, name, want_arch=None):
    """figure out what kind of binary this is from magic bytes"""
    if blob[:4] == b"\x7fELF":
        return _parse_elf_target(blob, name)
    if blob[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
                    b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        return _parse_macho_target(blob, name, want_arch)
    if blob[:2] == b"MZ":
        return _parse_pe_target(blob, name)
    return None


_ZIP_ERRORS = (zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError,
               NotImplementedError, EOFError, ValueError, OSError,
               zlib.error, lzma.LZMAError)


def _zip_read(zf, info, cap=256 << 20):
    """read one entry, capped. zip 头里的 size 是会撒谎的"""
    try:
        with zf.open(info) as fh:
            data = fh.read(cap + 1)
    except _ZIP_ERRORS as e:
        raise DisasmError(f"bad zip entry {info.filename}: {e}")
    if len(data) > cap:
        raise DisasmError(f"{info.filename} too big to disassemble")
    return data


def _zip_target(blob, name, lib, want_arch):
    """apk/aab/ipa: find a native lib inside and parse that"""
    import io
    try:
        zf = zipfile.ZipFile(io.BytesIO(blob))
    except _ZIP_ERRORS as e:
        raise DisasmError(f"not a zip/apk: {e}")
    entries = [i for i in zf.infolist() if not i.is_dir()]
    sos = [i for i in entries if i.filename.lower().endswith(".so")]
    warnings = []
    if lib:
        picked = [i for i in sos if lib in i.filename]
        if not picked:
            picked = [i for i in entries if lib in i.filename]
        if not picked:
            raise DisasmError(f"no entry matching lib={lib!r} "
                              f"({len(sos)} .so files in archive)")
        info = picked[0]
        if len(picked) > 1:
            warnings.append(f"lib={lib!r} matched {len(picked)} "
                            f"entries, using {info.filename}")
    elif sos:
        # prefer arm64, that's what most android targets are
        arm = [i for i in sos if "arm64" in i.filename]
        info = (arm or sos)[0]
        warnings.append(f"no lib given, using {info.filename} "
                        f"({len(sos)} .so files in archive)")
    else:
        info = None
        for i in entries[:10000]:
            if i.file_size > (256 << 20) or not i.file_size:
                continue
            # 只读头 4 字节. 以前 zf.read() 整条解压再切片,
            # 一个塞满零的 apk 就能让它解压几个 gb (fuzz 抓的)
            try:
                with zf.open(i) as fh:
                    head = fh.read(4)
            except _ZIP_ERRORS:
                continue
            if head[:4] == b"\x7fELF" or head in (
                    b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
                info = i
                break
        if info is None:
            raise DisasmError("archive has no native library inside")
        warnings.append(f"no .so in archive, using {info.filename}")
    if info.file_size > (256 << 20):
        raise DisasmError(f"{info.filename} too big to disassemble")
    inner = _zip_read(zf, info)
    t = _sniff(inner, info.filename, want_arch)
    if t is None:
        raise DisasmError(f"{info.filename} isn't elf/mach-o/pe")
    t.warnings = warnings + t.warnings
    return t


def disassemble_target(path, symbol=None, addr=None, count=64,
                       arch=None, offset=None, lib=None, cfg=False):
    """disassemble a binary file: elf .so/executable, apk/aab (pick
    a .so with lib=), mach-o (fat picks arm64), pe, or raw machine
    code if arch= is given.

    start point, first match wins: symbol= name, addr= virtual
    address, offset= file offset, else entry point, else first
    defined function symbol, else .text/__text.

    returns {arch, name, start_addr, symbol, instructions,
    warnings, error}. on failure error is a string and instructions
    is empty, no exception. instructions get symbol/target_symbol
    fields when the address is a known symbol (plt stubs included).
    cfg=True adds a "cfg" key, build_cfg over the same window.
    """
    result = {"arch": None, "name": str(path), "start_addr": None,
              "symbol": symbol, "instructions": [], "warnings": [],
              "error": None}
    try:
        for _nm, _v in (("symbol", symbol), ("lib", lib),
                        ("arch", arch)):
            if _v is not None and not isinstance(_v, str):
                raise DisasmError(f"{_nm} must be a string")
        for _nm, _v in (("addr", addr), ("offset", offset)):
            if _v is not None and not isinstance(_v, int):
                raise DisasmError(f"{_nm} must be an integer")
        if not isinstance(count, int):
            raise DisasmError("count must be an integer")
        count = max(1, min(count, 100000))
        want_arch = _norm_arch(arch) if arch else None
        if isinstance(path, (bytes, bytearray)):
            blob, name = bytes(path), "<bytes>"
        else:
            p = Path(path)
            if not p.is_file():
                raise DisasmError(f"no such file: {path}")
            blob, name = p.read_bytes(), p.name
        result["name"] = name
        if zipfile.is_zipfile(__import__("io").BytesIO(blob)):
            t = _zip_target(blob, name, lib, want_arch)
        else:
            t = _sniff(blob, name, want_arch)
        if t is None:
            # raw machine code, arch is mandatory
            if not want_arch:
                raise DisasmError(
                    "unrecognized file format; pass arch= to treat "
                    "it as raw machine code")
            t = _Target(blob, name)
            t.arch = want_arch
            t.ranges = [(0, 0, len(blob), True, "raw")]
        if want_arch and t.arch != want_arch:
            t.warnings.append(f"arch={want_arch} but file is {t.arch}, "
                              "using the file's arch")
        result["arch"] = t.arch
        result["name"] = t.name
        result["warnings"] = list(t.warnings)
        sym_by_name = {}
        for s in t.symbols:
            if s.get("defined") and s.get("value"):
                sym_by_name.setdefault(s["name"], s)
                # mach-o symbols carry a leading underscore
                sym_by_name.setdefault(s["name"].lstrip("_"), s)
        # pick the start address
        start = None
        if symbol is not None:
            s = sym_by_name.get(symbol) or \
                sym_by_name.get(symbol.lstrip("_"))
            if s is None:
                raise DisasmError(f"symbol {symbol!r} not found "
                                  f"({len(sym_by_name)} defined symbols)")
            start = s["value"]
            result["symbol"] = s["name"]
        elif addr is not None:
            start = addr
            # pe callers often pass an rva instead of a va
            base = getattr(t, "image_base", 0)
            if base and start < base and t.v2o(base + start) is not None:
                start = base + start
        elif offset is not None:
            if not 0 <= offset < len(t.blob):
                raise DisasmError(f"offset {offset} outside file")
            start = t.o2v(offset)
        elif t.entry and t.v2o(t.entry) is not None:
            start = t.entry
        else:
            funcs = [s for s in t.symbols
                     if s.get("defined") and s.get("value")
                     and s.get("type") == "func"]
            if funcs:
                funcs.sort(key=lambda s: s["value"])
                start = funcs[0]["value"]
                result["symbol"] = funcs[0]["name"]
            else:
                text = getattr(t, "text_range", None)
                if text:
                    start = text[0]
                else:
                    exec_ranges = [r for r in t.ranges if r[3]]
                    if exec_ranges:
                        start = exec_ranges[0][0]
        if start is None:
            raise DisasmError("couldn't find anywhere to start "
                              "disassembling")
        # arm64 function symbols sometimes have the thumb bit set
        # in other formats; here just align down to 4
        if t.arch == "arm64":
            start &= ~3
        off = t.v2o(start)
        if off is None:
            raise DisasmError(f"address 0x{start:x} doesn't map "
                              "into the file")
        end = t.range_end(start)
        avail = len(t.blob) - off
        if end is not None:
            avail = min(avail, end - start)
        code = t.blob[off:off + max(avail, 0)]
        insns = disassemble(code, t.arch, base=start, count=count)
        sym_map = t.symbol_map()
        for insn in insns:
            nm = sym_map.get(insn["addr"])
            if nm:
                insn["symbol"] = nm
            tgt = insn["branch_target"]
            if tgt is not None and tgt in sym_map:
                insn["target_symbol"] = sym_map[tgt]
                insn["operands"] += f" <{sym_map[tgt]}>"
                insn["text"] += f" <{sym_map[tgt]}>"
        result["start_addr"] = start
        if result["symbol"] is None:
            result["symbol"] = sym_map.get(start)
        result["instructions"] = insns
        if cfg:
            result["cfg"] = build_cfg(insns)
        return result
    except DisasmError as e:
        result["error"] = str(e)
        return result
    except Exception as e:  # defensive: bad files shouldn't traceback
        result["error"] = f"{type(e).__name__}: {e}"
        return result
