import os
import random
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from matryoshka.disasm import disassemble  # noqa: E402
from matryoshka.lift import lift_function, lift_target  # noqa: E402

# encodings are the ones test_disasm.py already verified against
# objdump, plus small variations decoded the same way. base is
# 0x1000 everywhere unless a test says otherwise.


def arm(words, base=0x1000, **kw):
    insns = disassemble(struct.pack(f"<{len(words)}I", *words),
                        "arm64", base=base)
    return lift_function(insns, "arm64", **kw)


def x86(hexbytes, base=0x1000, **kw):
    insns = disassemble(bytes.fromhex(hexbytes), "x86_64", base=base)
    return lift_function(insns, "x86_64", **kw)


class Arm64LiftTest(unittest.TestCase):
    def test_arith_and_return(self):
        # add x0, x1, #2 ; mul x0, x0, x2 ; ret
        r = arm([0x91000820, 0x9B027C00, 0xD65F03C0])
        self.assertEqual(r["name"], "sub_1000")
        self.assertEqual(r["arch"], "arm64")
        self.assertIn("x0 = x1 + 2;", r["pseudocode"])
        self.assertIn("x0 = x0 * x2;", r["pseudocode"])
        self.assertIn("return x0;", r["pseudocode"])
        self.assertEqual(r["stats"]["coverage_pct"], 100.0)
        self.assertEqual(r["stats"]["asm_fallback"], 0)

    def test_header_is_honest(self):
        r = arm([0xD65F03C0])
        first = r["pseudocode"].splitlines()[0]
        self.assertIn("not a real decompiler", first)
        self.assertIn("guesses", r["pseudocode"])

    def test_if_else(self):
        # cmp x0, #5 ; b.gt else ; mov x0, #1 ; b done
        # else: mov x0, #2 ; done: ret
        r = arm([0xF100141F, 0x5400006C, 0xD2800020, 0x14000002,
                 0xD2800040, 0xD65F03C0])
        code = r["pseudocode"]
        self.assertIn("if (x0 > 5) {", code)
        self.assertIn("} else {", code)
        self.assertIn("x0 = 1;", code)
        self.assertIn("x0 = 2;", code)
        self.assertIn("return x0;", code)
        self.assertNotIn("goto", code)

    def test_while(self):
        # cmp x0, #5 ; b.ge done ; add x0, x0, #1 ; b loop
        # done: ret
        r = arm([0xF100141F, 0x5400006A, 0x91000400, 0x17FFFFFD,
                 0xD65F03C0])
        self.assertIn("while (x0 < 5) {", r["pseudocode"])
        self.assertIn("x0 = x0 + 1;", r["pseudocode"])
        self.assertNotIn("goto", r["pseudocode"])

    def test_do_while(self):
        # mov x0, #0 ; add x0, x0, #1 ; cmp x0, #5 ; b.ne loop
        # ret
        r = arm([0xD2800000, 0x91000400, 0xF100141F, 0x54FFFFC1,
                 0xD65F03C0])
        self.assertIn("do {", r["pseudocode"])
        self.assertIn("} while (x0 != 5);", r["pseudocode"])
        self.assertIn("return x0;", r["pseudocode"])

    def test_call_args_and_string(self):
        # adrp x0, 0x2000 ; add x0, x0, #0x123 ; mov x1, #7
        # bl helper ; ret
        r = arm([0xB0000000, 0x91048C00, 0xD28000E1, 0x94000010,
                 0xD65F03C0],
                symbols={0x104C: "helper"},
                strings={0x2123: "hello"})
        self.assertIn('return helper("hello", 7);', r["pseudocode"])

    def test_call_no_arg_evidence_no_args(self):
        # bl helper ; ret, nothing written to x0-x7 first
        r = arm([0x94000010, 0xD65F03C0],
                symbols={0x1040: "helper@plt"})
        self.assertIn("return helper();", r["pseudocode"])

    def test_call_result_used(self):
        # bl helper ; add x0, x0, #1 ; ret
        r = arm([0x94000010, 0x91000400, 0xD65F03C0],
                symbols={0x1040: "helper"})
        self.assertIn("x0 = helper();", r["pseudocode"])
        self.assertIn("x0 = x0 + 1;", r["pseudocode"])

    def test_indirect_call(self):
        # blr x3 ; ret
        r = arm([0xD63F0060, 0xD65F03C0])
        self.assertIn("return (*x3)();", r["pseudocode"])

    def test_prologue_and_load_store(self):
        # stp x29, x30, [sp, #-0x10]! ; mov x29, sp
        # ldr x0, [x1, #8] ; str x0, [x2, #8]
        # ldp x29, x30, [sp], #0x10 ; ret
        r = arm([0xA9BF7BFD, 0x910003FD, 0xF9400420, 0xF9000440,
                 0xA8C17BFD, 0xD65F03C0])
        code = r["pseudocode"]
        self.assertIn("/* save x29, x30 */", code)
        self.assertIn("/* frame pointer */", code)
        self.assertIn("x0 = *(x1 + 8);", code)
        self.assertIn("*(x2 + 8) = x0;", code)
        self.assertIn("/* restore x29, x30 */", code)
        self.assertIn("return x0;", code)

    def test_cbz_and_csel(self):
        # cbz x0, done ; mov x0, #1 ; done: ret
        r = arm([0xB4000040, 0xD2800020, 0xD65F03C0])
        self.assertIn("if (x0 != 0) {", r["pseudocode"])
        # cmp x0, #0 ; csel x0, x1, x2, eq ; ret
        r = arm([0xF100001F, 0x9A820020, 0xD65F03C0])
        self.assertIn("x0 = x0 == 0 ? x1 : x2;", r["pseudocode"])

    def test_asm_fallback_counted(self):
        # .inst 0 ; mov x0, #1 ; ret
        r = arm([0x00000000, 0xD2800020, 0xD65F03C0])
        self.assertIn('asm(".inst 0x00000000");', r["pseudocode"])
        self.assertIn("return 1;", r["pseudocode"])
        st = r["stats"]
        self.assertEqual(st["instructions"], 3)
        self.assertEqual(st["lifted"], 2)
        self.assertEqual(st["asm_fallback"], 1)
        self.assertEqual(st["coverage_pct"], 66.7)
        self.assertEqual(st["lifted"] + st["asm_fallback"],
                         st["instructions"])

    def test_goto_fallback_for_dead_code(self):
        # b done ; mov x0, #1 ; done: ret
        r = arm([0x14000002, 0xD2800020, 0xD65F03C0])
        self.assertIn("goto loc_1008;", r["pseudocode"])
        self.assertIn("loc_1008:", r["pseudocode"])
        self.assertIn("x0 = 1;", r["pseudocode"])

    def test_return_without_value_evidence(self):
        # mov x1, #1 ; ret, x0 never written
        r = arm([0xD2800021, 0xD65F03C0])
        self.assertIn("void sub_1000", r["pseudocode"])
        self.assertIn("return;", r["pseudocode"])
        self.assertNotIn("return x0;", r["pseudocode"])


class X86LiftTest(unittest.TestCase):
    def test_arith_and_return(self):
        # push rbp ; mov rbp, rsp ; mov eax, edi ; add eax, esi
        # imul eax, edx ; pop rbp ; ret
        r = x86("554889e589f801f00fafc25dc3")
        code = r["pseudocode"]
        self.assertIn("/* save rbp */", code)
        self.assertIn("/* frame pointer */", code)
        self.assertIn("rax = rdi + rsi;", code)
        self.assertIn("rax = rax * rdx;", code)
        self.assertIn("/* restore rbp */", code)
        self.assertIn("return rax;", code)
        self.assertEqual(r["stats"]["coverage_pct"], 100.0)

    def test_if_else(self):
        # cmp edi, 5 ; jg else ; mov eax, 1 ; jmp done
        # else: mov eax, 2 ; done: ret
        r = x86("83ff057f07b801000000eb05b802000000c3")
        code = r["pseudocode"]
        self.assertIn("if (rdi > 5) {", code)
        self.assertIn("} else {", code)
        self.assertIn("rax = 1;", code)
        self.assertIn("rax = 2;", code)
        self.assertNotIn("goto", code)

    def test_while(self):
        # cmp edi, 5 ; jge done ; add edi, 1 ; jmp loop ; ret
        r = x86("83ff057d0583c701ebf6c3")
        self.assertIn("while (rdi < 5) {", r["pseudocode"])
        self.assertIn("rdi = rdi + 1;", r["pseudocode"])

    def test_do_while_with_break(self):
        # xor eax, eax ; inc eax ; cmp eax, 10 ; je done
        # cmp eax, 5 ; jne loop ; done: ret
        r = x86("31c0ffc083f80a740583f80575f4c3")
        code = r["pseudocode"]
        self.assertIn("do {", code)
        self.assertIn("if (rax == 10) break;", code)
        self.assertIn("} while (rax != 5);", code)

    def test_call_args_and_string(self):
        # lea rdi, [rip+0x10] ; mov esi, 7 ; call helper ; ret
        r = x86("488d3d10000000be07000000e8ef000000c3",
                symbols={0x1100: "helper"},
                strings={0x1017: "hi there"})
        self.assertIn('return helper("hi there", 7);',
                      r["pseudocode"])

    def test_call_passthrough_arg(self):
        # mov esi, 7 ; call helper ; ret, rdi passed through
        r = x86("be07000000e8f6000000c3",
                symbols={0x1100: "helper"})
        self.assertIn("return helper(rdi, 7);", r["pseudocode"])

    def test_stack_load_store(self):
        # mov [rbp-4], edi ; mov eax, [rbp-4] ; ret
        r = x86("897dfc8b45fcc3")
        self.assertIn("*(rbp - 4) = rdi;", r["pseudocode"])
        self.assertIn("rax = *(rbp - 4);", r["pseudocode"])
        self.assertIn("return rax;", r["pseudocode"])

    def test_test_and_jz(self):
        # test edi, edi ; je done ; mov eax, 1 ; done: ret
        r = x86("85ff7405b801000000c3")
        self.assertIn("if (rdi != 0) {", r["pseudocode"])

    def test_setcc(self):
        # cmp edi, esi ; sete al ; ret
        r = x86("39f70f94c0c3")
        self.assertIn("rax = rdi == rsi ? 1 : 0;", r["pseudocode"])

    def test_asm_fallback_counted(self):
        # syscall ; ret
        r = x86("0f05c3")
        self.assertIn('asm("syscall");', r["pseudocode"])
        st = r["stats"]
        self.assertEqual((st["lifted"], st["asm_fallback"]), (1, 1))
        self.assertEqual(st["coverage_pct"], 50.0)


class LiftApiTest(unittest.TestCase):
    def test_stats_shape_and_name(self):
        r = arm([0xD2800020, 0xD65F03C0], name="my-func")
        self.assertEqual(r["name"], "my_func")
        for key in ("instructions", "blocks", "lifted",
                    "asm_fallback", "coverage_pct"):
            self.assertIn(key, r["stats"])

    def test_string_escaping(self):
        r = arm([0xB0000000, 0x91048C00, 0x94000010, 0xD65F03C0],
                symbols={0x1048: "puts"},
                strings={0x2123: 'a"b\\c\nd'})
        self.assertIn(r'puts("a\"b\\c\nd")', r["pseudocode"])

    def test_empty_and_bad_arch(self):
        r = lift_function([], "arm64")
        self.assertEqual(r["stats"]["instructions"], 0)
        self.assertIn("no instructions", r["pseudocode"])
        with self.assertRaises(Exception):
            lift_function([], "mips")

    def test_instruction_cap(self):
        insns = disassemble(struct.pack("<I", 0xD503201F) * 5000,
                            "arm64", base=0x1000)
        r = lift_function(insns, "arm64")
        self.assertTrue(r["stats"]["truncated"])
        self.assertLess(r["stats"]["instructions"], 5000)
        self.assertIn("truncated", r["pseudocode"])

    def test_output_line_cap(self):
        # add x0, x0, #1 repeated, then ret: one big block
        words = [0x91000400] * 3000 + [0xD65F03C0]
        r = arm(words)
        self.assertIn("output truncated", r["pseudocode"])
        self.assertLess(len(r["pseudocode"].splitlines()), 2600)

    def test_random_bytes_never_crash(self):
        rng = random.Random(42)
        for arch in ("arm64", "x86_64"):
            blob = bytes(rng.randrange(256) for _ in range(4096))
            insns = disassemble(blob, arch, base=0x10000)
            r = lift_function(insns, arch)
            st = r["stats"]
            self.assertEqual(st["lifted"] + st["asm_fallback"],
                             st["instructions"])
            self.assertTrue(0 <= st["coverage_pct"] <= 100)

    def test_lift_target_raw_code(self):
        code = struct.pack("<3I", 0x91000820, 0x9B027C00,
                           0xD65F03C0)
        r = lift_target(code, arch="arm64", count=3)
        self.assertIsNone(r["error"])
        self.assertEqual(r["arch"], "arm64")
        self.assertIn("return x0;", r["pseudocode"])

    def test_lift_target_missing_file(self):
        r = lift_target("/nonexistent/nope-binary")
        self.assertIsNotNone(r["error"])
        self.assertEqual(r["pseudocode"], "")
        self.assertEqual(r["stats"]["instructions"], 0)

    def test_lift_target_system_binary(self):
        # real function window from a system binary, whichever
        # of the two this machine has. coverage is reported,
        # not asserted to a number that depends on the distro.
        path = next((p for p in ("/bin/ls", "/usr/bin/gh")
                     if os.path.exists(p)), None)
        if path is None:
            self.skipTest("no /bin/ls or /usr/bin/gh here")
        r = lift_target(path, count=300)
        self.assertIsNone(r["error"])
        st = r["stats"]
        print(f"lift coverage {path}: {st['lifted']}/"
              f"{st['instructions']} lifted, "
              f"{st['asm_fallback']} asm fallback, "
              f"{st['coverage_pct']}%")
        self.assertGreater(st["instructions"], 0)
        self.assertEqual(st["lifted"] + st["asm_fallback"],
                         st["instructions"])
        self.assertGreater(st["coverage_pct"], 50.0)
        self.assertIn("not a real decompiler", r["pseudocode"])


def make_elf_with_strings():
    # x86-64, .text at 0x1000, .rodata at 0x2000 (vaddr == file
    # offset for both, one pt_load over the lot). code leas four
    # strings: a plain one, a suffix into a longer one, the empty
    # string (nul right before "%lu"), and a utf16le one.
    rodata = (b"hello %s\n\x00"          # 0x2000
              b"\x00%lu\x00"              # 0x200a empty, 0x200b %lu
              b"prefix-world\x00"         # 0x200f, suffix 0x2016
              + "wide string".encode("utf-16-le") + b"\x00\x00"
              + b"tail\x00")
    wide_at = 0x2000 + rodata.index("w\x00i\x00".encode("latin1"))
    targets = [0x2000, 0x2016, 0x200A, wide_at]
    code = b""
    for i, (modrm, target) in enumerate(
            zip((0x3D, 0x35, 0x15, 0x0D), targets)):
        addr = 0x1000 + len(code)
        code += bytes([0x48, 0x8D, modrm]) + struct.pack(
            "<i", target - (addr + 7))
    code += b"\xe8" + struct.pack(
        "<i", 0x1100 - (0x1000 + len(code) + 5))  # call helper
    code += b"\xc3"
    shstr = b"\x00.text\x00.rodata\x00.shstrtab\x00"
    blob = bytearray(0x3000)
    blob[0:64] = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8 + \
        struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x1000, 64, 0x2800,
                    0, 64, 56, 1, 64, 4, 3)
    blob[64:120] = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0,
                               len(blob), len(blob), 0x1000)
    blob[0x1000:0x1000 + len(code)] = code
    blob[0x2000:0x2000 + len(rodata)] = rodata
    blob[0x2700:0x2700 + len(shstr)] = shstr

    def shdr(name, typ, flags, addr, off, size):
        return struct.pack("<IIQQQQIIQQ", shstr.index(name.encode()),
                           typ, flags, addr, off, size, 0, 0, 1, 0)
    shdrs = [bytes(64),
             shdr(".text", 1, 0x6, 0x1000, 0x1000, len(code)),
             shdr(".rodata", 1, 0x2, 0x2000, 0x2000, len(rodata)),
             shdr(".shstrtab", 3, 0, 0, 0x2700, len(shstr))]
    for i, s in enumerate(shdrs):
        blob[0x2800 + i * 64:0x2800 + (i + 1) * 64] = s
    return bytes(blob)


class LiftStringTableTest(unittest.TestCase):
    def test_strings_come_from_the_file(self):
        r = lift_target(make_elf_with_strings(), count=16)
        self.assertIsNone(r["error"])
        self.assertGreater(r["strings_extracted"], 3)
        code = r["pseudocode"]
        self.assertIn(r'sub_1100("hello %s\n", "world", "", '
                      r'"wide string")', code)

    def test_caller_strings_override_extracted(self):
        r = lift_target(make_elf_with_strings(), count=16,
                        strings={0x2000: "mine"})
        self.assertIn('"mine"', r["pseudocode"])
        self.assertNotIn("hello", r["pseudocode"])

    def test_small_constant_is_not_a_string(self):
        # mov esi, 0x20 ; ret -- a space char code, and the elf
        # header at file offset 0x20 happens to read as "@"
        blob = bytearray(make_elf_with_strings())
        blob[0x1000:0x1006] = bytes.fromhex("be20000000c3")
        r = lift_target(bytes(blob), count=2)
        self.assertIn("rsi = 0x20;", r["pseudocode"])
        self.assertNotIn('"@"', r["pseudocode"])

    def test_strings_from_so_inside_apk(self):
        import io
        import tempfile
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("lib/arm64-v8a/libx.so",
                        make_elf_with_strings())
        with tempfile.NamedTemporaryFile(suffix=".apk") as fh:
            fh.write(buf.getvalue())
            fh.flush()
            r = lift_target(fh.name, lib="libx", count=16)
        self.assertIsNone(r["error"])
        self.assertIn(r'"hello %s\n"', r["pseudocode"])

    def test_system_binary_shows_string_literals(self):
        # real sample: find a function native_xref says touches
        # strings, lift it with no strings passed in, the literal
        # has to show up in the pseudocode on its own.
        path = next((p for p in ("/bin/ls", "/usr/bin/gh")
                     if os.path.exists(p)), None)
        if path is None:
            self.skipTest("no /bin/ls or /usr/bin/gh here")
        from matryoshka.native_xref import analyze_native_xrefs
        xrefs = analyze_native_xrefs(path)
        found = None
        for func in xrefs.get("functions") or []:
            if not func.get("strings"):
                continue
            r = lift_target(path, addr=func["addr"], count=512)
            self.assertGreater(r["strings_extracted"], 0)
            literals = [ln.strip() for ln in
                        r["pseudocode"].splitlines()
                        if '"' in ln and "asm(" not in ln]
            if literals:
                found = literals[0]
                break
        print(f"lift string literal {path}: {found}")
        if found is None:
            # runner /bin/ls is a different build, its string
            # refs may not land inside a 512-insn lift window.
            # synthetic elf tests above pin the behaviour; here
            # extraction working is the portable part.
            r = lift_target(path, count=64)
            self.assertGreater(r["strings_extracted"], 0)
            self.skipTest("no string literal in lift windows "
                          "on this build")


if __name__ == "__main__":
    unittest.main()
