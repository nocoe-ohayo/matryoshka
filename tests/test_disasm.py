import os
import random
import struct
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from matryoshka.disasm import (  # noqa: E402
    DisasmError, build_cfg, decode_arm64, decode_x86_64,
    disassemble, disassemble_target,
)

# encodings below were checked against clang/llvm-objdump (arm64)
# and gcc/objdump (x86-64), not typed from memory


def arm(word, addr=0x1000):
    return decode_arm64(word, addr)


def x86(hexbytes, addr=0x1000):
    return decode_x86_64(bytes.fromhex(hexbytes), addr)


class Arm64Test(unittest.TestCase):
    def text(self, word, addr=0x1000):
        return arm(word, addr)["text"]

    def test_basics(self):
        self.assertEqual(self.text(0xD65F03C0), "ret")
        self.assertEqual(self.text(0xD503201F), "nop")
        self.assertEqual(self.text(0xD503203F), "yield")
        self.assertEqual(self.text(0xD2800020), "mov x0, #0x1")
        self.assertEqual(self.text(0x52800020), "mov w0, #0x1")
        self.assertEqual(self.text(0x92800000), "mov x0, #-0x1")
        self.assertEqual(self.text(0xF2CACF00),
                         "movk x0, #0x5678, lsl #32")
        self.assertEqual(self.text(0x91000820), "add x0, x1, #0x2")
        self.assertEqual(self.text(0xD10083FF), "sub sp, sp, #0x20")
        self.assertEqual(self.text(0x91400420),
                         "add x0, x1, #0x1, lsl #12")
        self.assertEqual(self.text(0xA9BF7BFD),
                         "stp x29, x30, [sp, #-0x10]!")
        self.assertEqual(self.text(0xA8C17BFD),
                         "ldp x29, x30, [sp], #0x10")
        self.assertEqual(self.text(0xD4000001), "svc #0x0")
        self.assertEqual(self.text(0xD4202460), "brk #0x123")
        self.assertEqual(self.text(0xD5033BBF), "dmb ish")
        self.assertEqual(self.text(0xD50323BF), "autiasp")
        self.assertEqual(self.text(0xD503245F), "bti c")

    def test_branches(self):
        insn = arm(0x94000010)
        self.assertEqual(insn["text"], "bl 0x1040")
        self.assertEqual(insn["branch_target"], 0x1040)
        self.assertEqual(insn["category"], "call")
        self.assertEqual(self.text(0x14000010), "b 0x1040")
        self.assertEqual(self.text(0x54000081), "b.ne 0x1010")
        self.assertEqual(self.text(0xB4000040), "cbz x0, 0x1008")
        self.assertEqual(self.text(0x35000040), "cbnz w0, 0x1008")
        self.assertEqual(self.text(0x36280040), "tbz w0, #5, 0x1008")
        self.assertEqual(self.text(0xB7400040), "tbnz x0, #40, 0x1008")
        self.assertEqual(self.text(0xD61F0040), "br x2")
        self.assertEqual(self.text(0xD63F0060), "blr x3")
        self.assertEqual(arm(0xD65F03C0)["category"], "ret")

    def test_adrp_add_pair(self):
        # adrp x0, +1 page ; add x0, x0, #0x123  -> 0x2123 from 0x1000
        page = arm(0xB0000000, 0x1000)
        self.assertEqual(page["text"], "adrp x0, 0x2000")
        self.assertEqual(page["branch_target"], 0x2000)
        self.assertEqual(self.text(0x91048C00), "add x0, x0, #0x123")
        self.assertEqual(self.text(0x10000040), "adr x0, 0x1008")

    def test_load_store(self):
        self.assertEqual(self.text(0xF9400420), "ldr x0, [x1, #0x8]")
        self.assertEqual(self.text(0xF9000420), "str x0, [x1, #0x8]")
        self.assertEqual(self.text(0x39000020), "strb w0, [x1]")
        self.assertEqual(self.text(0x39400C20), "ldrb w0, [x1, #0x3]")
        self.assertEqual(self.text(0x79400420), "ldrh w0, [x1, #0x2]")
        self.assertEqual(self.text(0xB9800820), "ldrsw x0, [x1, #0x8]")
        self.assertEqual(self.text(0x39800020), "ldrsb x0, [x1]")
        self.assertEqual(self.text(0xF85F8020), "ldur x0, [x1, #-0x8]")
        self.assertEqual(self.text(0x38001020), "sturb w0, [x1, #0x1]")
        self.assertEqual(self.text(0xF8410C20), "ldr x0, [x1, #0x10]!")
        self.assertEqual(self.text(0xF8410420), "ldr x0, [x1], #0x10")
        self.assertEqual(self.text(0xF8627820),
                         "ldr x0, [x1, x2, lsl #3]")
        self.assertEqual(self.text(0x38624820),
                         "ldrb w0, [x1, w2, uxtw]")
        self.assertEqual(self.text(0x58000040), "ldr x0, 0x1008")
        self.assertEqual(self.text(0x3DC00420), "ldr q0, [x1, #0x10]")
        self.assertEqual(self.text(0xFD400420), "ldr d0, [x1, #0x8]")
        self.assertEqual(self.text(0x6DBF07E0),
                         "stp d0, d1, [sp, #-0x10]!")
        self.assertEqual(self.text(0xC85FFC20), "ldaxr x0, [x1]")
        self.assertEqual(self.text(0xC800FC41), "stlxr w0, x1, [x2]")
        self.assertEqual(self.text(0xC8DFFC20), "ldar x0, [x1]")
        self.assertEqual(arm(0xF9400420)["category"], "load")
        self.assertEqual(arm(0xF9000420)["category"], "store")

    def test_alu_aliases_and_bitmask(self):
        self.assertEqual(self.text(0xF100141F), "cmp x0, #0x5")
        self.assertEqual(self.text(0xB100141F), "cmn x0, #0x5")
        self.assertEqual(self.text(0xEB01001F), "cmp x0, x1")
        self.assertEqual(self.text(0xAA0103E0), "mov x0, x1")
        self.assertEqual(self.text(0xCB0103E0), "neg x0, x1")
        self.assertEqual(self.text(0xAA2103E0), "mvn x0, x1")
        self.assertEqual(self.text(0x92401C20), "and x0, x1, #0xff")
        self.assertEqual(self.text(0x92410020),
                         "and x0, x1, #0x8000000000000000")
        self.assertEqual(self.text(0xB204CC20),
                         "orr x0, x1, #0xf0f0f0f0f0f0f0f0")
        self.assertEqual(self.text(0x52181C20), "eor w0, w1, #0xff00")
        self.assertEqual(self.text(0xF2401C1F), "tst x0, #0xff")
        self.assertEqual(self.text(0x8B020C20),
                         "add x0, x1, x2, lsl #3")
        self.assertEqual(self.text(0xCB224820),
                         "sub x0, x1, w2, uxtw #2")
        self.assertEqual(self.text(0x9B027C20), "mul x0, x1, x2")
        self.assertEqual(self.text(0x9B020C20), "madd x0, x1, x2, x3")
        self.assertEqual(self.text(0x9AC20C20), "sdiv x0, x1, x2")
        self.assertEqual(self.text(0x9AC22020), "lsl x0, x1, x2")
        self.assertEqual(self.text(0xD37DF020), "lsl x0, x1, #3")
        self.assertEqual(self.text(0xD3485C20), "ubfx x0, x1, #8, #16")
        self.assertEqual(self.text(0x93442C20), "sbfx x0, x1, #4, #8")
        self.assertEqual(self.text(0xB3783C20), "bfi x0, x1, #8, #16")
        self.assertEqual(self.text(0x93C21420),
                         "extr x0, x1, x2, #5")
        self.assertEqual(self.text(0x1AC24020), "crc32b w0, w1, w2")
        self.assertEqual(self.text(0xDAC01020), "clz x0, x1")
        self.assertEqual(self.text(0xDAC00C20), "rev x0, x1")

    def test_cond_fp_system(self):
        self.assertEqual(self.text(0x9A820020), "csel x0, x1, x2, eq")
        self.assertEqual(self.text(0x9A821420), "csinc x0, x1, x2, ne")
        self.assertEqual(self.text(0x9A9F17E0), "cset x0, eq")
        self.assertEqual(self.text(0xFA410000), "ccmp x0, x1, #0, eq")
        self.assertEqual(self.text(0x1E622820), "fadd d0, d1, d2")
        self.assertEqual(self.text(0x1E223820), "fsub s0, s1, s2")
        self.assertEqual(self.text(0x1E604020), "fmov d0, d1")
        self.assertEqual(self.text(0x1E6E1000), "fmov d0, #1.00000000")
        self.assertEqual(self.text(0x9E620000), "scvtf d0, x0")
        self.assertEqual(self.text(0x9E780000), "fcvtzs x0, d0")
        self.assertEqual(self.text(0x1F420C20),
                         "fmadd d0, d1, d2, d3")
        self.assertEqual(self.text(0xD53B4200), "mrs x0, nzcv")
        self.assertEqual(self.text(0xD53BD040), "mrs x0, tpidr_el0")
        self.assertEqual(self.text(0xD5384240), "mrs x0, currentel")
        self.assertEqual(self.text(0xD51B4200), "msr nzcv, x0")
        self.assertEqual(self.text(0xD50342DF), "msr daifset, #0x2")
        # unknown system register falls back to the s3_x_cx_cx_x form
        self.assertTrue(self.text(0xD53B4020).startswith("mrs x0, s3_"))

    def test_neon_basics(self):
        self.assertEqual(self.text(0x4F00E400), "movi v0.16b, #0x0")
        self.assertEqual(self.text(0x4E040C00), "dup v0.4s, w0")
        self.assertEqual(self.text(0x4E221C20),
                         "and v0.16b, v1.16b, v2.16b")
        self.assertEqual(self.text(0x4EA28420),
                         "add v0.4s, v1.4s, v2.4s")
        self.assertEqual(self.text(0x4C407000), "ld1 { v0.16b }, [x0]")

    def test_unknown_and_bad(self):
        insn = arm(0x00000000)
        self.assertEqual(insn["mnemonic"], ".inst")
        self.assertEqual(insn["operands"], "0x00000000")
        self.assertEqual(insn["size"], 4)
        with self.assertRaises(DisasmError):
            decode_arm64(0x1_0000_0000, 0)
        with self.assertRaises(DisasmError):
            decode_arm64(-1, 0)

    def test_disassemble_blob(self):
        code = struct.pack("<III", 0xD2800020, 0x91000820, 0xD65F03C0)
        insns = disassemble(code, "aarch64", base=0x4000)
        self.assertEqual([i["mnemonic"] for i in insns],
                         ["mov", "add", "ret"])
        self.assertEqual(insns[1]["addr"], 0x4004)
        self.assertEqual(len(disassemble(code, "arm64", count=2)), 2)
        # trailing partial word doesn't crash
        insns = disassemble(code + b"\x01\x02", "arm64")
        self.assertEqual(insns[-1]["mnemonic"], ".byte")

    def test_perf(self):
        code = struct.pack("<I", 0xF9400420) * 100_000
        start = time.time()
        insns = disassemble(code, "arm64")
        self.assertEqual(len(insns), 100_000)
        self.assertLess(time.time() - start, 5.0)


class X86Test(unittest.TestCase):
    def text(self, hexbytes, addr=0x1000):
        return x86(hexbytes, addr)["text"]

    def test_basics(self):
        self.assertEqual(self.text("55"), "push rbp")
        self.assertEqual(self.text("4889e5"), "mov rbp, rsp")
        self.assertEqual(self.text("4883ec20"), "sub rsp, 0x20")
        self.assertEqual(self.text("b801000000"), "mov eax, 0x1")
        self.assertEqual(self.text("48c7c0ffffffff"), "mov rax, -0x1")
        self.assertEqual(self.text("48b88877665544332211"),
                         "mov rax, 0x1122334455667788")
        self.assertEqual(self.text("31c0"), "xor eax, eax")
        self.assertEqual(self.text("83f805"), "cmp eax, 0x5")
        self.assertEqual(self.text("85c0"), "test eax, eax")
        self.assertEqual(self.text("c3"), "ret")
        self.assertEqual(self.text("c9"), "leave")
        self.assertEqual(self.text("cc"), "int3")
        self.assertEqual(self.text("0f05"), "syscall")
        self.assertEqual(self.text("f30f1efa"), "endbr64")
        self.assertEqual(self.text("4898"), "cdqe")
        self.assertEqual(self.text("4899"), "cqo")
        self.assertEqual(self.text("6aff"), "push -0x1")
        self.assertEqual(self.text("88c4"), "mov ah, al")
        self.assertEqual(self.text("4d89c8"), "mov r8, r9")
        self.assertEqual(self.text("4891"), "xchg rax, rcx")
        self.assertEqual(self.text("f3a4"), "rep movsb")
        self.assertEqual(self.text("f0ff00"),
                         "lock inc dword ptr [rax]")

    def test_mem_and_rip(self):
        self.assertEqual(self.text("897dfc"), "mov [rbp-0x4], edi")
        self.assertEqual(self.text("8b7dfc"), "mov edi, [rbp-0x4]")
        self.assertEqual(self.text("488b4488f8"),
                         "mov rax, [rax+rcx*4-0x8]")
        self.assertEqual(self.text("48895488f8"),
                         "mov [rax+rcx*4-0x8], rdx")
        insn = x86("488b0520000000", 0x1000)
        self.assertEqual(insn["text"],
                         "mov rax, [rip+0x20] # 0x1027")
        self.assertEqual(insn["branch_target"], 0x1027)
        insn = x86("488d3d10000000", 0x1000)
        self.assertEqual(insn["text"], "lea rdi, [rip+0x10] # 0x1017")
        self.assertEqual(self.text("0fb600"), "movzx eax, [rax]")
        self.assertEqual(self.text("4863c1"), "movsxd rax, ecx")

    def test_branches(self):
        insn = x86("e800000000", 0x1000)
        self.assertEqual(insn["text"], "call 0x1005")
        self.assertEqual(insn["category"], "call")
        self.assertEqual(self.text("ebfe"), "jmp 0x1000")
        self.assertEqual(self.text("7405"), "je 0x1007")
        self.assertEqual(self.text("0f8505000000"), "jne 0x100b")
        self.assertEqual(self.text("ffd0"), "call rax")
        self.assertEqual(x86("c3")["category"], "ret")

    def test_groups(self):
        self.assertEqual(self.text("486bc103"), "imul rax, rcx, 0x3")
        self.assertEqual(self.text("480fafc1"), "imul rax, rcx")
        self.assertEqual(self.text("48c1e003"), "shl rax, 0x3")
        self.assertEqual(self.text("d3e8"), "shr eax, cl")
        self.assertEqual(self.text("48f7e1"), "mul rcx")
        self.assertEqual(self.text("48f7f9"), "idiv rcx")
        self.assertEqual(self.text("48f7d8"), "neg rax")
        self.assertEqual(self.text("0f94c0"), "sete al")
        self.assertEqual(self.text("480f44c1"), "cmove rax, rcx")
        self.assertEqual(self.text("480fa3c8"), "bt rax, rcx")
        self.assertEqual(self.text("480fbae803"), "bts rax, 0x3")
        self.assertEqual(self.text("f3480fb8c1"), "popcnt rax, rcx")
        self.assertEqual(self.text("f3480fbcc1"), "tzcnt rax, rcx")
        self.assertEqual(self.text("0f31"), "rdtsc")
        self.assertEqual(self.text("0fa2"), "cpuid")
        self.assertEqual(self.text("0f1f440000"),
                         "nop dword ptr [rax+rax]")
        self.assertEqual(x86("0f1f440000")["size"], 5)
        self.assertEqual(self.text("660f6f4910"),
                         "movdqa xmm1, xmmword ptr [rcx+0x10]")
        self.assertEqual(self.text("0f28c1"), "movaps xmm0, xmm1")
        self.assertEqual(self.text("f30f1000"),
                         "movss xmm0, xmmword ptr [rax]")
        self.assertEqual(self.text("660fefc0"), "pxor xmm0, xmm0")
        self.assertEqual(self.text("0f57c0"), "xorps xmm0, xmm0")

    def test_unknown_truncated(self):
        insn = x86("62")
        self.assertEqual(insn["mnemonic"], "db")
        self.assertEqual(insn["size"], 1)
        insn = x86("4889")  # modrm missing
        self.assertEqual(insn["mnemonic"], "db")
        self.assertEqual(insn["size"], 1)
        with self.assertRaises(DisasmError):
            decode_x86_64(b"", 0)

    def test_disassemble_blob(self):
        code = bytes.fromhex("554889e54883ec20b801000000c3")
        insns = disassemble(code, "amd64", base=0x400000)
        self.assertEqual([i["mnemonic"] for i in insns],
                         ["push", "mov", "sub", "mov", "ret"])
        self.assertEqual(insns[-1]["addr"], 0x400000 + len(code) - 1)


class FuzzTest(unittest.TestCase):
    def test_random_bytes_never_crash(self):
        rng = random.Random(1234)
        for arch in ("arm64", "x86_64"):
            blob = bytes(rng.randrange(256) for _ in range(8192))
            insns = disassemble(blob, arch, base=0x10000)
            self.assertTrue(insns)
            for insn in insns:
                self.assertGreater(insn["size"], 0)
                self.assertTrue(insn["text"])


# --------------------------------------------------------- file fixtures

def make_elf(code, arch="arm64"):
    """tiny elf64 with .text + .dynsym, vaddr == file offset"""
    machine = 183 if arch == "arm64" else 62
    dynstr = b"\0JNI_OnLoad\0helper\0"
    shstr = b"\0.text\0.dynsym\0.dynstr\0.shstrtab\0"
    text_off = 0x1000
    dynsym_off = text_off + len(code)
    # null sym, JNI_OnLoad (func, defined), helper (func, defined)
    syms = b""
    for name_off, value, size in ((0, 0, 0), (1, text_off, len(code)),
                                  (12, text_off + 8, 8)):
        info = (1 << 4) | 2 if name_off else 0
        syms += struct.pack("<IBBHQQ", name_off, info, 0,
                            1 if name_off else 0, value, size)
    dynstr_off = dynsym_off + len(syms)
    shstr_off = dynstr_off + len(dynstr)
    shoff = shstr_off + len(shstr)
    shoff = (shoff + 7) & ~7

    def sh(name_off, typ, flags, addr, off, size, link=0, info=0,
           entsize=0):
        return struct.pack("<IIQQQQIIQQ", name_off, typ, flags, addr,
                           off, size, link, info, 8, entsize)

    sections = b"".join([
        sh(0, 0, 0, 0, 0, 0),
        sh(1, 1, 0x6, text_off, text_off, len(code)),
        sh(7, 11, 0x2, dynsym_off, dynsym_off, len(syms),
           link=3, info=1, entsize=24),
        sh(15, 3, 0x2, dynstr_off, dynstr_off, len(dynstr)),
        sh(23, 3, 0, 0, shstr_off, len(shstr)),
    ])
    total = shoff + len(sections)
    ehdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    ehdr += struct.pack("<HHIQQQIHHHHHH", 3, machine, 1, text_off,
                        64, shoff, 0, 64, 56, 1, 64, 5, 4)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total, total, 0x1000)
    blob = ehdr + phdr
    blob = blob.ljust(text_off, b"\0") + code + syms + dynstr + shstr
    blob = blob.ljust(shoff, b"\0") + sections
    return blob


ARM_CODE = struct.pack(
    "<IIIIII", 0xA9BF7BFD, 0x94000001, 0x91000000, 0xD65F03C0,
    0xD503201F, 0xD65F03C0)  # stp; bl helper; nop-ish; ret; nop; ret


class TargetTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, name, blob):
        p = Path(self.tmp.name) / name
        p.write_bytes(blob)
        return str(p)

    def test_elf_symbol_and_plt_annotation(self):
        path = self.write("libfoo.so", make_elf(ARM_CODE))
        r = disassemble_target(path, symbol="JNI_OnLoad", count=6)
        self.assertIsNone(r["error"])
        self.assertEqual(r["arch"], "arm64")
        self.assertEqual(r["start_addr"], 0x1000)
        self.assertEqual(r["instructions"][0]["symbol"], "JNI_OnLoad")
        bl = r["instructions"][1]
        self.assertEqual(bl["mnemonic"], "bl")
        self.assertEqual(bl["target_symbol"], "helper")
        self.assertIn("<helper>", bl["text"])

    def test_elf_entry_and_addr_and_offset(self):
        path = self.write("libfoo.so", make_elf(ARM_CODE))
        r = disassemble_target(path, count=2)
        self.assertEqual(r["start_addr"], 0x1000)  # entry
        r = disassemble_target(path, addr=0x1008, count=1)
        self.assertEqual(r["instructions"][0]["text"], "add x0, x0, #0x0")
        r = disassemble_target(path, offset=0x100C, count=1)
        self.assertEqual(r["instructions"][0]["mnemonic"], "ret")

    def test_apk_lib_pick(self):
        apk = Path(self.tmp.name) / "app.apk"
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("lib/x86_64/libfoo.so",
                       make_elf(b"\x55\x48\x89\xe5\xc3", "x86_64"))
            z.writestr("lib/arm64-v8a/libfoo.so", make_elf(ARM_CODE))
            z.writestr("classes.dex", b"dex\n035\0")
        r = disassemble_target(str(apk), count=3)
        self.assertEqual(r["arch"], "arm64")  # arm64 preferred
        self.assertTrue(any("libfoo" in w for w in r["warnings"]))
        r = disassemble_target(str(apk), lib="x86_64", count=3)
        self.assertEqual(r["arch"], "x86_64")
        self.assertEqual(r["instructions"][0]["mnemonic"], "push")
        r = disassemble_target(str(apk), lib="nope")
        self.assertIsNotNone(r["error"])

    def test_raw_code(self):
        path = self.write("code.bin", ARM_CODE)
        r = disassemble_target(path, arch="arm64", count=2)
        self.assertIsNone(r["error"])
        self.assertEqual(r["instructions"][0]["mnemonic"], "stp")
        r = disassemble_target(path)
        self.assertIsNotNone(r["error"])  # no arch, no magic

    def test_bad_inputs(self):
        r = disassemble_target("/nonexistent/nope.so")
        self.assertIsNotNone(r["error"])
        self.assertEqual(r["instructions"], [])
        path = self.write("junk.so", b"\x7fELF" + b"\0" * 10)
        self.assertIsNotNone(disassemble_target(path)["error"])
        path = self.write("libfoo.so", make_elf(ARM_CODE))
        r = disassemble_target(path, symbol="missing_symbol")
        self.assertIsNotNone(r["error"])
        r = disassemble_target(path, addr=0xDEAD0000)
        self.assertIsNotNone(r["error"])

    def test_macho(self):
        code = ARM_CODE
        text_off = 0x400
        vmaddr = 0x100000000
        # header + LC_SEGMENT_64(72+80) + LC_SYMTAB(24) + LC_MAIN(24)
        ncmds, sizeofcmds = 3, 152 + 24 + 24
        hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2,
                          ncmds, sizeofcmds, 0, 0)
        seg = struct.pack("<II", 0x19, 152)
        seg += b"__TEXT\0\0\0\0\0\0\0\0\0\0"
        seg += struct.pack("<QQQQIIII", vmaddr, 0x1000, 0, 0x1000,
                           7, 5, 1, 0)
        sect = b"__text\0\0\0\0\0\0\0\0\0\0" + b"__TEXT\0\0\0\0\0\0\0\0\0\0"
        sect += struct.pack("<QQIIIIIIII", vmaddr + text_off,
                            len(code), text_off, 2, 0, 0, 0x80000400,
                            0, 0, 0)
        symtab_off = text_off + len(code)
        strtab = b"\0_main\0"
        strtab_off = symtab_off + 16
        symtab = struct.pack("<II", 0x2, 24) + struct.pack(
            "<IIII", symtab_off, 1, strtab_off, len(strtab))
        main_cmd = struct.pack("<IIQQ", 0x80000028, 24, text_off, 0)
        blob = hdr + seg + sect + symtab + main_cmd
        blob = blob.ljust(text_off, b"\0") + code
        blob += struct.pack("<IBBHQ", 1, 0x0F, 1, 0,
                            vmaddr + text_off)
        blob += strtab
        path = self.write("macho_bin", blob)
        r = disassemble_target(path, count=3)
        self.assertIsNone(r["error"], r)
        self.assertEqual(r["arch"], "arm64")
        self.assertEqual(r["instructions"][0]["mnemonic"], "stp")
        r = disassemble_target(path, symbol="main", count=1)
        self.assertIsNone(r["error"], r)
        self.assertEqual(r["start_addr"], vmaddr + text_off)

    def test_pe(self):
        code = bytes.fromhex("554889e54883ec20c3")
        blob = bytearray(0x400)
        blob[0:2] = b"MZ"
        struct.pack_into("<I", blob, 0x3C, 0x80)
        blob[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", blob, 0x84, 0x8664, 1, 0, 0, 0,
                         240, 0)
        opt = 0x98
        struct.pack_into("<H", blob, opt, 0x20B)
        struct.pack_into("<I", blob, opt + 16, 0x1000)       # entry rva
        struct.pack_into("<Q", blob, opt + 24, 0x140000000)  # image base
        sect = opt + 240
        blob[sect:sect + 5] = b".text"
        struct.pack_into("<IIII", blob, sect + 8, len(code), 0x1000,
                         0x200, 0x200)
        struct.pack_into("<I", blob, sect + 36, 0x60000020)
        blob[0x200:0x200 + len(code)] = code
        path = self.write("prog.exe", bytes(blob))
        r = disassemble_target(path, count=4)
        self.assertIsNone(r["error"], r)
        self.assertEqual(r["arch"], "x86_64")
        self.assertEqual(r["start_addr"], 0x140001000)
        self.assertEqual(r["instructions"][0]["text"], "push rbp")
        # rva also accepted
        r = disassemble_target(path, addr=0x1000, count=1)
        self.assertEqual(r["start_addr"], 0x140001000)


class RealSampleTest(unittest.TestCase):
    def test_system_x86_binary(self):
        path = "/bin/ls" if os.path.exists("/bin/ls") else \
            "/usr/bin/python3"
        if not os.path.exists(path):
            self.skipTest("no system binary")
        r = disassemble_target(path, count=64)
        self.assertIsNone(r["error"], r)
        self.assertEqual(r["arch"], "x86_64")
        self.assertGreater(len(r["instructions"]), 20)
        mnemonics = [i["mnemonic"] for i in r["instructions"]]
        self.assertTrue(any(m in ("call", "ret", "jmp")
                            for m in mnemonics))

    def test_coindesk_apk(self):
        path = (Path.home() / "workspace" / "bugcrowd-research" /
                "coindesk" /
                "com.coindesk.mobile-875-config.arm64_v8a.apk")
        if not path.exists():
            self.skipTest("coindesk apk not present")
        r = disassemble_target(str(path), count=2000)
        self.assertIsNone(r["error"], r)
        self.assertEqual(r["arch"], "arm64")
        self.assertTrue(r["instructions"])
        known = sum(1 for i in r["instructions"]
                    if i["mnemonic"] != ".inst")
        self.assertGreater(known / len(r["instructions"]), 0.8)


class FuzzRegressionTest(unittest.TestCase):
    """2026-12-22 fuzz 轮抓的: 畸形输入不能崩、不能拖死、错误要干净"""

    def test_mutated_containers_never_traceback(self):
        rng = random.Random(99)
        elf = make_elf(b"\xc0\x03\x5f\xd6" * 16, "arm64")
        import io
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("lib/arm64-v8a/libfoo.so", elf)
        seeds = [elf, buf.getvalue(),
                 struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 6,
                             3, 200, 0, 0) + bytes(400)]
        for seed in seeds:
            for _ in range(600):
                b = bytearray(seed)
                for _ in range(rng.randrange(1, 16)):
                    if not b:
                        break
                    i = rng.randrange(len(b))
                    b[i] = rng.randrange(256)
                if rng.random() < 0.3 and len(b) > 8:
                    b = b[:rng.randrange(1, len(b))]
                r = disassemble_target(bytes(b), count=64)
                self.assertIsInstance(r, dict)
                if r["error"]:
                    # 错误是人话, 不漏内部异常类名
                    self.assertNotRegex(
                        r["error"],
                        r"^(ValueError|BadZipFile|struct\.error|"
                        r"IndexError|KeyError|OverflowError):")

    def test_macho_lying_nsects_capped_by_cmdsize(self):
        seg = struct.pack("<II", 0x19, 72) + b"__TEXT" + bytes(10) \
            + struct.pack("<QQQQIII", 0x100000000, 0x10000, 0,
                          0x10000, 7, 5, 1024) + struct.pack("<I", 0)
        blob = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 6,
                           2000, 72 * 2000, 0, 0) + seg * 2000
        t0 = time.time()
        r = disassemble_target(blob)
        self.assertLess(time.time() - t0, 5)
        self.assertIsInstance(r, dict)

    def test_zip_head_scan_does_not_decompress_everything(self):
        import io
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for i in range(10):
                z.writestr(f"assets/f{i}.bin", b"\0" * (20 << 20))
        t0 = time.time()
        r = disassemble_target(buf.getvalue())
        self.assertLess(time.time() - t0, 5)
        self.assertIn("no native library", r["error"])

    def test_bad_arg_types_are_errors_not_crashes(self):
        elf = make_elf(b"\xc0\x03\x5f\xd6" * 4, "arm64")
        for kw in ({"symbol": 123}, {"addr": "0x1000"},
                   {"count": "many"}, {"lib": b"x"}):
            r = disassemble_target(elf, **kw)
            self.assertTrue(r["error"], kw)


def edge_tuples(cfg):
    return [(e["from"], e["to"], e["kind"], e["target"])
            for e in cfg["edges"]]


class CfgTest(unittest.TestCase):
    # same shape both arches: init, loop body with a conditional
    # branch back, then a call out of the window and a ret.
    # encodings checked with the decoder above, addresses 0x1000+

    def test_arm64_loop_and_call(self):
        words = [0xD2800000,   # mov x0, #0
                 0x91000400,   # add x0, x0, #1     <- loop head
                 0xF100141F,   # cmp x0, #5
                 0x54FFFFC1,   # b.ne 0x1004
                 0x9400003C,   # bl 0x1100
                 0xD65F03C0]   # ret
        cfg = build_cfg(disassemble(struct.pack("<6I", *words),
                                    "arm64", base=0x1000))
        self.assertEqual([b["addrs"] for b in cfg["blocks"]],
                         [[0x1000], [0x1004, 0x1008, 0x100C],
                          [0x1010, 0x1014]])
        self.assertEqual(edge_tuples(cfg), [
            (0, 1, "fallthrough", 0x1004),
            (1, 1, "branch", 0x1004),      # the loop, self edge
            (1, 2, "fallthrough", 0x1010),
            (2, None, "call", 0x1100),     # outside the window
        ])
        st = cfg["stats"]
        self.assertEqual((st["blocks"], st["edges"],
                          st["instructions"]), (3, 4, 6))
        self.assertEqual(st["largest_block"],
                         {"id": 1, "start": 0x1004, "instructions": 3})
        self.assertEqual((st["branches"], st["calls"], st["rets"],
                          st["edges_outside_window"],
                          st["indirect_edges"]), (1, 1, 1, 1, 0))
        self.assertEqual(cfg["blocks"][1]["end"], 0x1010)

    def test_x86_loop_and_call(self):
        code = bytes.fromhex(
            "31c0"          # xor eax, eax
            "83c001"        # add eax, 1          <- loop head
            "83f805"        # cmp eax, 5
            "75f8"          # jne 0x1002
            "e8f1000000"    # call 0x1100
            "c3")           # ret
        cfg = build_cfg(disassemble(code, "x86_64", base=0x1000))
        self.assertEqual([b["addrs"] for b in cfg["blocks"]],
                         [[0x1000], [0x1002, 0x1005, 0x1008],
                          [0x100A, 0x100F]])
        self.assertEqual(edge_tuples(cfg), [
            (0, 1, "fallthrough", 0x1002),
            (1, 1, "branch", 0x1002),
            (1, 2, "fallthrough", 0x100A),
            (2, None, "call", 0x1100),
        ])
        self.assertEqual(cfg["stats"]["largest_block"]["id"], 1)

    def test_unconditional_branch_leaves_dead_block(self):
        # linear scan: the skipped mov still forms a block, we
        # don't pretend to know it's unreachable
        words = [0x14000002,   # b 0x1008
                 0xD2800020,   # mov x0, #1 (skipped)
                 0xD65F03C0]   # ret
        cfg = build_cfg(disassemble(struct.pack("<3I", *words),
                                    "arm64", base=0x1000))
        self.assertEqual([b["start"] for b in cfg["blocks"]],
                         [0x1000, 0x1004, 0x1008])
        self.assertEqual(edge_tuples(cfg), [
            (0, 2, "branch", 0x1008),   # no fallthrough, b is b
            (1, 2, "fallthrough", 0x1008),
        ])                              # ret block: no edges

    def test_x86_indirect_call_and_jmp(self):
        code = bytes.fromhex(
            "eb02"      # jmp 0x1004
            "9090"      # nop, nop (skipped)
            "ffd0"      # call rax
            "ffe0"      # jmp rax
            "c3")       # ret
        cfg = build_cfg(disassemble(code, "x86_64", base=0x1000))
        self.assertEqual([b["addrs"] for b in cfg["blocks"]],
                         [[0x1000], [0x1002, 0x1003],
                          [0x1004, 0x1006], [0x1008]])
        self.assertEqual(edge_tuples(cfg), [
            (0, 2, "branch", 0x1004),
            (1, 2, "fallthrough", 0x1004),
            (2, None, "call", None),     # indirect, target unknown
            (2, None, "branch", None),
        ])
        self.assertEqual(cfg["stats"]["indirect_edges"], 2)

    def test_call_target_is_leader_but_call_does_not_split(self):
        words = [0x94000003,   # bl 0x100C
                 0xD65F03C0,   # ret (same block as the bl)
                 0xD2800020,   # mov x0, #1 (after ret, own block)
                 0x91000400,   # add x0, x0, #1  <- call target
                 0xD65F03C0]   # ret
        cfg = build_cfg(disassemble(struct.pack("<5I", *words),
                                    "arm64", base=0x1000))
        self.assertEqual([b["addrs"] for b in cfg["blocks"]],
                         [[0x1000, 0x1004], [0x1008],
                          [0x100C, 0x1010]])
        self.assertEqual(edge_tuples(cfg), [
            (0, 2, "call", 0x100C),
            (1, 2, "fallthrough", 0x100C),
        ])

    def test_data_targets_are_not_leaders(self):
        # adr / rip-relative lea carry a branch_target for xrefs,
        # but control doesn't go there, so no split, no edge
        words = [0x10000040,   # adr x0, 0x1008
                 0xD2800020,   # mov x0, #1
                 0xD2800040,   # mov x0, #2
                 0xD65F03C0]   # ret
        cfg = build_cfg(disassemble(struct.pack("<4I", *words),
                                    "arm64", base=0x1000))
        self.assertEqual(len(cfg["blocks"]), 1)
        self.assertEqual(cfg["edges"], [])
        code = bytes.fromhex("488d0500000000"  # lea rax, [rip+0]
                             "c3")             # ret
        cfg = build_cfg(disassemble(code, "x86_64", base=0x1000))
        self.assertEqual(len(cfg["blocks"]), 1)
        self.assertEqual(cfg["edges"], [])

    def test_x86_call_through_memory_is_indirect(self):
        # call [rip+0]: branch_target is the slot, not the callee
        code = bytes.fromhex("ff1500000000" "c3")
        cfg = build_cfg(disassemble(code, "x86_64", base=0x1000))
        self.assertEqual(len(cfg["blocks"]), 1)
        self.assertEqual(edge_tuples(cfg),
                         [(0, None, "call", None)])

    def test_empty_and_running_off_the_end(self):
        cfg = build_cfg([])
        self.assertEqual(cfg["blocks"], [])
        self.assertIsNone(cfg["stats"]["largest_block"])
        # no terminator: fallthrough out of the window
        words = [0xD2800020, 0xD2800040]
        cfg = build_cfg(disassemble(struct.pack("<2I", *words),
                                    "arm64", base=0x1000))
        self.assertEqual(edge_tuples(cfg),
                         [(0, None, "fallthrough", 0x1008)])
        # conditional branch as the last insn: both ways leave
        cfg = build_cfg(disassemble(bytes.fromhex("7510"),
                                    "x86_64", base=0x1000))
        self.assertEqual(edge_tuples(cfg), [
            (0, None, "branch", 0x1012),
            (0, None, "fallthrough", 0x1002),
        ])
        with self.assertRaises(DisasmError):
            build_cfg("not instructions")

    def test_disassemble_target_cfg_opt_in(self):
        words = [0xD2800000, 0x91000400, 0xF100141F,
                 0x54FFFFC1, 0x9400003C, 0xD65F03C0]
        code = struct.pack("<6I", *words)
        r = disassemble_target(code, arch="arm64", count=6)
        self.assertIsNone(r["error"])
        self.assertNotIn("cfg", r)
        r = disassemble_target(code, arch="arm64", count=6,
                               cfg=True)
        self.assertIsNone(r["error"])
        self.assertEqual(r["cfg"]["stats"]["blocks"], 3)
        self.assertEqual(r["cfg"]["blocks"][1]["start"], 4)


if __name__ == "__main__":
    unittest.main()
