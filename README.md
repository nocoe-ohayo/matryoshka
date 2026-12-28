# matryoshka

English | [简体中文](README.zh-CN.md)

like the doll. apk inside aab inside xapk, dex inside apk, .so inside that, strings inside everything. open one layer, there is another. so, matryoshka.

jadx is fine. but after decompile i still grep exec, then walk
backwards by hand who calls this, who calls that, can an exported
activity even reach it, does the intent extra actually end up in
there or is it a constant. that walking is the whole job. so i
made the walking the tool.

```
$ matryoshka app.apk
app.apk
1 dex, 3 classes, 3 methods, 1 entries

[critical] TAINTED command exec: java.lang.Runtime.exec
  entry (lifecycle): com.x.Main.onCreate
    -> com.x.Helper.run
  data from: android.content.Intent.getStringExtra

[high] reachable webview load: android.webkit.WebView.loadUrl
  entry (lifecycle): com.x.Main.onCreate

dangerous calls no entry reaches (1, probably library/dead):
  [critical] java.lang.Runtime.exec in com.x.Dead.never
```

TAINTED means data from a source (intent extra, bundle, uri,
prefs, edittext...) reaches the dangerous call, tracked through
registers, helper methods, return values and fields. reachable
means an entry can call it but the data looks constant/local.
both lists are "go read these methods in this order", not proof.

how it works, short version: parse the dex myself (id tables,
class_data, code_items, no jadx, no java, zero deps), build the
call graph with virtual dispatch to subclass overrides, entries
are lifecycle methods, exported components first if the manifest
says exported. then a taint pass with method summaries iterated
to fixpoint, so `helper(getStringExtra(...))` doesn't hide.

```
pip install matryoshka-re
matryoshka app.apk
matryoshka classes.dex --tainted-only
matryoshka app.apk --json
matryoshka app.apk --mermaid
matryoshka app.apk --fail-on high   # exit 2 if tainted, for ci
matryoshka app.apk --html report.html   # one file, filter in browser
```

## browsing, because paths make you want to look

```
matryoshka classes app.apk [pattern]    # classes, super, exported
matryoshka methods app.apk [pattern]
matryoshka strings app.apk https:// --xrefs   # who uses this string
matryoshka search app.apk webview       # classes+methods+strings
matryoshka class app.apk com.x.Main     # fields + methods
matryoshka show app.apk com.x.Helper.run
matryoshka decompile app.apk com.x.Helper.run
matryoshka decompile app.apk com.x.Helper   # whole class
matryoshka xrefs app.apk com.x.Helper.run
matryoshka xrefs app.apk string:cmd
```

show prints pseudocode. bytecode with nicer names, registers,
this/p0 labelled, switch cases resolved, invoke + move-result
merged into an assignment. it is not jadx output and it says so
on the first line. decompile goes one step further: basic
blocks, if/else and while and switch put back where the cfg
shape is clear, constants and single-use temps folded in,
new + <init> merged into new X(args). where the shape is not
clear it falls back to goto + label instead of guessing, and
try-catch is not restored. still registers, still not jadx.
enough to confirm the extra really flows into exec, then you
open exactly that method in jadx if you want readable java.
`--json` on all of these, `--limit`, `--regex`.

## agent bit: skill + mcp

there is a skill in `skills/matryoshka/SKILL.md`, so your agent
knows the loop (tainted paths first, show the holder, xrefs,
say the blind spots out loud) instead of dumping the whole apk
into context.

```
/plugin marketplace add nocoe-ohayo/matryoshka
```

or copy `skills/matryoshka/` into wherever your agent keeps
skills. claude code, codex, cursor, whatever reads SKILL.md.

mcp server too:

```
matryoshka mcp
claude mcp add matryoshka -- matryoshka mcp
```

```json
{ "mcpServers": { "matryoshka": { "command": "matryoshka", "args": ["mcp"] } } }
```

37 tools: analyze_apk, tainted_paths, list_classes,
list_methods, search_strings, search, class_info, show_method,
decompile_method, xrefs, target_info, manifest_info, resources, list_native_libs,
analyze_native, native_strings, endpoints, analyze_binary,
analyze_ipa, analyze_pcap, analyze_js, disassemble, lift_native,
analyze_pcap_deep, native_xrefs, unpack_tree, wasm_info,
analyze_asar, analyze_jar, analyze_dotnet, analyze_boot, analyze_sqlite, analyze_go, analyze_pyc, analyze_oci, analyze_signing, diff_targets.
parsed apk is cached
between calls, follow-ups are fast.

also takes a directory of dex. multi-dex apk fine, first dex
wins on duplicate classes like ART.

real numbers, my machine: a 55mb apk, 6 dex, 265k methods,
105 tainted paths, full run about 15s now (was 40s, profiled
and cut the hot loops; same 105 paths before/after). browsing
the same apk: search/strings/show all under half a second
after open. pure python, it is what it is.

blind spots, said out loud in the output: reflection and
invoke-custom call sites are counted, paths through them are
invisible. dispatch to more than 24 implementations (iterator
stuff) is treated as unknown instead of guessing. native code
obviously not analyzed. packed app will look clean and that
means nothing.

tests: `python3 -m unittest discover -s tests` — 320 tests,
fixtures are dex files built byte by byte in tests/dexbuild.py,
no mystery sample apk in the repo.

## not just apk anymore

same zero-dep parser idea, other formats i kept needing:

```
matryoshka info app.aab            # apk/aab/xapk/ipa/... what is this
matryoshka native app.apk          # .so list: arch, exports, jni
matryoshka native app.apk --pattern https://   # strings in the .so files
matryoshka resources app.apk       # resources.arsc packages/types/entries
matryoshka binary libfoo.so        # ELF. also Mach-O and PE by magic
matryoshka binary app.exe          # pe: resources, manifest, version info, certificate table
matryoshka ipa app.ipa             # bundle id, mach-o + code signature, frameworks, provisioning
matryoshka pcap capture.pcap       # deep: flows, tcp reassembly, tls, h2, dns tunnel scores
matryoshka pcap capture.pcap --shallow   # old counts-only summary
matryoshka disasm app.apk --lib libfoo --symbol JNI_OnLoad
matryoshka disasm libfoo.so --count 200        # arm64 + x86-64 decoder, mine
matryoshka disasm /bin/ls --addr 0x6d30
matryoshka disasm libfoo.so --symbol JNI_OnLoad --count 200 --cfg
matryoshka lift libfoo.so --symbol JNI_OnLoad   # pseudo-c, strings inlined, coverage counted
matryoshka js bundle.js            # urls, endpoints, secrets (redacted), frameworks
matryoshka funcs libfoo.so         # native functions: callers, callees, string xrefs
matryoshka unpack firmware.bin     # recursive unpack + embedded file carving
matryoshka wasm module.wasm        # imports/exports, names, producers, data urls
matryoshka asar app.asar           # electron: integrity, webpreferences, ipc
matryoshka diff old.apk new.apk    # what changed between versions
matryoshka jar app.jar             # jar/war/class: entries, endpoints, taint to exec/sql/deser
matryoshka dotnet app.exe          # .net: metadata, pinvoke, entry -> Process.Start/deser
matryoshka boot boot.img           # boot/vendor_boot/vbmeta: ramdisk, cmdline, avb footer
matryoshka sqlite app.db           # sqlite: schema, rows, wal overlay, sensitive cols
matryoshka go ./app                # go binary: pclntab funcs, buildinfo deps/settings
matryoshka pyc app.pyc             # python bytecode: code tree, names, consts (also .pyz)
matryoshka oci image.tar           # docker save / oci layout: config, layers, digests checked
matryoshka signing app.apk         # who signed it: v1/v2/v3, certs, fingerprints
```

pcap and js on a synthetic capture/bundle i built for this
readme, so you can see the shape before installing:

```
$ matryoshka pcap capture.pcap
capture.pcap: 3 packets, 292 bytes, 2 flows
protocols: ipv4=3, tcp=2, udp=1, dns=1
  udp 10.0.0.2:53000 <-> 8.8.8.8:53 dns  pkts=1 bytes=29
  tcp 10.0.0.2:51000 <-> 93.184.216.34:80 http midstream pkts=2 bytes=113
http GET example.com/index.html
http 200 OK
dns example.com queries=1 score=0
[low] plaintext-http: unencrypted HTTP on 10.0.0.2:51000 <-> 93.184.216.34:80/tcp

$ matryoshka js bundle.js
kind: js
urls: ['https://api.example.com/v1', 'https://cdn.example.com/track', 'wss://socket.example.com/live']
endpoints: ['${API}/users/${id}', 'https://cdn.example.com/track', '/v1', '/track', '/live']
secrets: []
frameworks: []
```

aab works as a target for the normal path analysis too
(base/dex + module dex), xapk/apks get opened up for info/native.
dex versions 035-041 and compact dex are recognised (cdex says
so instead of pretending). html report filters/sorts/groups,
copy-path button, dark/light, print css, still one file.

native disassembly is real now: arm64 and x86-64 decoders
written from scratch, plt/symbol names on call targets,
unknown encodings come out as .inst/db instead of crashing.
checked against llvm-objdump on a 973k-instruction .text:
0.021% unknown. lift goes one step past the decoder: pseudo-c
for one function, arithmetic as assignments, cmp+branch as
if/while where the cfg shape allows, calls with the argument
registers that were just written, adrp+add and lea folded.
not a real decompiler, no types, registers stay registers,
argument counts are guessed, and whatever does not lift stays
in the output as asm("...") with a coverage count on top.
on /bin/ls entry, 289/300 instructions lifted. lift reads the
file's own string table too (.rodata, __cstring, .rdata,
utf16le), so a lea of a format string comes out as the literal:
bindtextdomain("coreutils", "/usr/share/locale"), not two hex
numbers. suffix references into a longer string and the empty
string get caught by reading at the exact address left in the
output, which is a shape-checked guess, a plain integer that
points at string bytes would turn into a literal too.

mach-o code signatures get opened too, binary and ipa both:
the LC_CODE_SIGNATURE superblob, code directory (ident, team
id, hash type, page size, code/special slot counts, adhoc and
runtime flags), alternate code directories, entitlements
plist as actual key/values (get-task-allow and friends, der
entitlements recognised and labelled, not decoded),
requirements strings, and whether a cms signature blob is in
there. parsed only. hashes are not recomputed, the cms chain
is not checked, so present means present, not trusted.

pe gets the same treatment on its side: the .rsrc tree walked
(type/name/language/size per entry, named resources too), the
manifest pulled out with requestedExecutionLevel, uiAccess,
assembly identity and supportedOS, version info strings and
the fixed file/product versions, and the certificate table
(the directory value is a file offset, not an rva) with entry
types and whether an authenticode pkcs7 blob is in there.
reported, not verified, same as mach-o. icons and dialogs are
listed, not decoded.

and the apk itself finally gets asked who signed it. the
signing block sits between the zip entries and the central
directory, nothing points at it, you walk backwards from the
end record (zip64 too): v2/v3/v3.1 signers, digests and
signature algorithms, min/max sdk, stripping-protection and
proof-of-rotation attributes with the lineage certs, the
other blocks named instead of skipped (source stamp, play
frosting, dependency-info, walle channel with its json).
v1 is the old jar signing in META-INF: manifest and .SF
headers, the X-Android-APK-Signed claim, the pkcs7 blob
opened for its certificates. certs are x.509 der parsed by
hand, subject/issuer, serial, validity, sha1/sha256
fingerprints, key type and size and curve, one list deduped
across schemes so v1+v2+v3 with the same key reads as one
signer. findings for the stuff that changes the story:
unsigned, v1-only, android debug key, expired cert, sha1
cert hash, 1024-bit rsa, an .SF claiming v2 that is not in
the block, v1 and v2 disagreeing about who signed.
`info` carries the short version. parsed only, same as
mach-o and pe: digests are not recomputed, a readable cert
is the claimed signer, not a checked one. that check is
apksigner verify, this tells you what the claim is.

`--cfg` splits the window you asked for into basic blocks:
leaders are branch/call targets and whatever sits right after
a branch or ret, edges come out labelled fallthrough /
branch / call, with block/edge/largest-block counts on top.
a call doesn't end a block, it returns, so the block just gets
a call edge. that is a linear-scan cfg, not control-flow
recovery: indirect branches (br x2, jmp rax, call [rip+...])
have no target, code outside the window is an edge to
nowhere, dead bytes after an unconditional branch still form
a block, jump tables are not resolved. enough to see where
the loops are and how branchy a function is before opening
it somewhere heavier. mcp disassemble takes cfg=true too.

pcap went deep too: flows, tcp reassembly with retransmit/
gap accounting, tls handshakes (sni/alpn/ja3, cert cn/san/
expiry), http/1, http/2 frames with hpack decoding
(huffman included), dns answers and per-domain tunneling
scores, findings for cleartext creds / old tls / expired
certs / port scans. encrypted payloads stay encrypted,
obviously. js is still bundle triage not a deobfuscator.

funcs walks native code the same way: finds functions from
entry/symbols, follows direct calls, prints who calls who and
which strings each function touches. stripped /bin/ls: 96
functions, 996 call sites, 181 string xrefs, 0.24s. indirect
calls are counted, not guessed. unpack opens the doll all the
way: zip/tar/gzip/cpio/ar nested inside each other, plus
embedded signatures carved out, with hard size/depth limits so
a zip bomb stays a report instead of a disk full. wasm too:
what it imports from the host (env/wasi), what it exports,
whether names/producers shipped, urls in data segments.
counts from the file are bounded before anyone believes them,
a lying section size gets a partial parse plus the error.

asar too, electron apps: pickle header, file tree, package.json
main entry, and the integrity hashes actually checked, whole
file and per block, so a patched main.js shows up as a mismatch
instead of a shrug. then the js inside gets the electron
checklist: webPreferences literals (nodeIntegration on,
contextIsolation off, sandbox off, webSecurity off), ipc
channels both ways, contextBridge keys, shell.openExternal on a
variable, certificate-error handlers that always say yes,
remote module, csp and webview tags in the html, secrets
redacted. comments and strings are masked before scanning, so
a commented-out nodeIntegration doesn't count. values built
from variables come back as non-literal, check by hand. a
missing setting is not flagged, defaults flipped across
electron versions and the archive doesn't say which one runs it.

diff is for update day. two apks in, one report out: new
permissions, components that became exported, deep-link hosts,
debuggable/cleartext flags, classes/methods/fields added or
removed, strings with new urls/hosts/secret-shaped ones pulled
out front (redacted), zip entries by sha256, native libs with
export/import changes. methods get two hashes: exact bytecode,
and shape (opcode sequence + resolved string/method/field/type
refs, registers and literals ignored), so a recompile that only
shuffled registers reads as same-shape instead of 40k changed
methods. entry -> sink paths are compared too: new, gone, or
reachable-yesterday-tainted-today. removed+added methods with a
unique identical shape get listed as possible renames, possible
being the word. `--fail-on-new high` exits 2 when a new tainted
path shows up, for ci. obfuscated builds rename everything and
then added/removed is mostly noise, the similarity numbers at
the top say so instead of pretending. aab manifests are
protobuf, permissions there come from a string scan and are
labelled heuristic.

jar is apk's older cousin, so it gets the same treatment:
my own class-file parser (constant pool, annotations,
bytecode, bootstrap methods), nested jars opened (spring
boot BOOT-INF/lib, war WEB-INF/lib), manifest main/start
class, service providers, maven pom.properties dependency
inventory, duplicate classes that shadow each other,
module-info, servlet/spring/jax-rs endpoints from
annotations and web.xml. then the walk: entries (main,
servlets, web handlers, message listeners, service
constructors) to dangerous calls -- exec, deserialization,
script/expression eval, jndi, sql, dynamic class loading,
weak crypto when the algorithm is a constant -- with taint
tracked on the operand stack from http request / args / env
/ file / network through helpers, fields, string builders,
concat invokedynamic and lambda captures. new
ProcessBuilder(cmd).start() works, the varargs array and
the constructor-filled object both carry the taint.
may-analysis, not proof: reflection and non-lambda
invokedynamic are counted blind spots, array elements share
one taint union, virtual dispatch only follows overrides
inside the archive (cap 24), annotation routes are
name-matched so code-registered routes are invisible, and
jar signatures are reported, not verified. caps: 20k
classes / 128mb of class bytes, past that it says truncated
instead of pretending. on the jadx 1.5.1 fat jar (62k
classes, so capped) that is 27 entries, 122 reachable
dangerous calls, 3 tainted, about 40s. a normal app jar is
a second or two.

dotnet too, since people hand me .exe files
that turn out managed: pe cli header and ecma-335 metadata
parsed myself (all 45 tables, #strings/#us/#blob heaps, coded
indexes), assembly identity and refs, types/methods, pinvoke
imports, custom attributes (target framework, debuggable,
obfuscation, internals-visible-to), manifest resources, user
strings with urls out and secrets redacted. then the walk,
token-level il: call/callvirt/newobj/ldftn targets resolved,
entry point (or .cctor/Main, or the public api of a library)
to process.start, assembly.load, binaryformatter.deserialize,
sql, webclient download, powershell, dangerous pinvokes like
virtualalloc. reachable, not tainted -- no operand-stack model
here, unlike jar -- and reflection/calli sites are counted
blind spots. strong-name signed is reported, not verified.
a native pe with no cli header errors cleanly instead of
pretending. fixture is a managed pe built byte by byte in
tests/dotnetbuild.py.

firmware next, at least the android-shaped part of it:
boot.img header v0-v4 (init_boot is v4 with no kernel),
vendor_boot v3/v4 with the ramdisk table and bootconfig
trailer, vbmeta with its descriptors (property, hashtree,
hash, kernel cmdline, chain partition). sections get sniffed
for what they really are (arm64 Image, zImage, gzip/xz/lz4,
cpio, dtb), the ramdisk cpio opens when it is gzip/xz/bz2 or
plain -- entries, init and .rc files, ro.debuggable/ro.secure
out of prop.default -- and lz4 is said out loud as not decoded
instead of silently empty. cmdline and bootconfig flags that
change the security story come out as findings:
selinux=permissive, verifiedbootstate=orange, verity logging,
debuggable, avb verification-disabled flags, unsigned vbmeta,
missing avb footer. avb is reported, never verified, the
output says that too. fixtures built byte by byte in
tests/test_bootimg.py.

sqlite too, every app ships one and i don't want to open an
untrusted db with sqlite itself (triggers, views, its parser).
so the file format, mine: header, btree pages, records with
overflow reassembly, schema off page 1, columns out of the
create table, row counts by walking the table btrees,
page-type/freeblock/freelist accounting because deleted rows
leave exactly that behind. the -wal sibling gets overlaid
newest-frame-wins, otherwise a wal-mode db looks empty and the
newest data is the part you wanted. sampled cell text gives
url hosts, an email count and secret-shaped values redacted;
row contents are not dumped, triage not exfiltration. free
pages are counted, not carved, without-rowid rows are not
counted, sqlcipher looks like garbage and gets said so.
tests build real dbs with stdlib sqlite3, then read them back
with only my parser.

go too, because people keep handing me stripped go binaries
like that means something. strip takes the symtab, the
pclntab the runtime needs for tracebacks stays, and it has
every function name. so i parse it myself: go1.16+ pcHeader,
functab, funcnametab, the file table with the build
machine's source paths in it. buildinfo too, inline and
pointer forms: go version, module, every dependency with
its version, build settings (cgo, goos/goarch, vcs dirty,
ldflags). sections from elf/pe/mach-o when they exist, a
validated magic scan when they don't, pe hides the tables
in .text anyway. packages get counted, main.* listed,
os/exec and plugin linked gets a finding, module replace
directives and home-dir paths without -trimpath too.
checked on a real stripped gh binary: go1.27.1, 42804
functions, 1318 packages, 165 deps, main.main found.
linked is not called, sums are reported not verified,
garble names stay garbled, go1.2-1.15 pclntab is detected
and said out loud instead of half-parsed.

pyc too. someone hands you bytecode with no source, or a
zipapp, and marshal.loads on untrusted bytes builds real
code objects, one exec away from running the sample. so
the marshal format is parsed by hand into plain dicts:
header (magic to python version, timestamp vs hash based),
code object tree (qualname, file, line, args, flags,
bytecode size), referenced names with the dangerous ones
flagged, string consts with url hosts and secret-shaped
ones redacted, long bytes/base64 consts flagged as
embedded-blob shaped. zipapp opens too, every .pyc inside
parsed, .py counted. referenced name is a mention, not a
proven call. no bytecode disassembly, opcode numbers move
every release and a wrong table is worse than none.
3.8-3.10 and 3.11+ layouts, older magics get named and
refused instead of misread. tests compile real source with
the running python and check my tree against the real code
objects.

oci too, image tars instead of a registry login. docker
save format and oci layout both, tar all the way down:
config first (what user it runs as, env with secret-shaped
values redacted, entrypoint/cmd, ports, labels), build
history with curl-pipe-shell and chmod 777 flagged, then
every layer listed from memory, nothing extracted: setuid
binaries, /etc/shadow and private keys and .env files,
whiteouts where a later layer deletes a file that is
still sitting in the earlier layer tar, executables in
tmp dirs, device nodes. digests get checked for real, oci
blobs against their sha256 name and docker layers against
rootfs diff_ids, a mismatch is a finding. layer file
contents are not read, a clean listing is not a clean
image, and signatures are not checked.

## boundaries

boundaries, plainly: decompile/lift are structured
pseudocode, not jadx/ghidra output. no variable or type
recovery, try-catch is not restored, native argument counts
are guessed, and the cfg is over the window you asked for.
unknown encodings come out as .inst/db instead of a guess. pcap deep is
not wireshark: no decryption, tcp reassembly is best-effort on
what got captured, dns tunnel scores are heuristics, not proof.
taint paths over-approximate, docs/benchmark.md has the
precision/recall numbers. asar js scanning is masked regex, not
an ast, and an integrity match only proves header and bytes
agree with each other, not that either came from the vendor.
diff renames are unique-shape guesses and a new path in a diff
is the same reading-order claim as a path anywhere else. malformed files are supposed to become
warnings or a clean error, never a traceback or a hang: the
decoders and pcap parsers get fuzzed against mutated real
samples, and what that found lives in tests as regressions.

want to see it hit something: examples/vuln-demo builds a
deliberately vulnerable apk (exported activity -> intent
extra -> exec, deep link -> webview) and runs the tool on
it. docs/benchmark.md has the false-positive numbers on an
80-case labelled corpus, precision/recall and where it is
wrong, no cherry-picking. there is a github action too
(action.yml) if you want --fail-on high in ci.

