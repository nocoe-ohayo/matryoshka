# matryoshka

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
pip install git+https://github.com/nocoe-ohayo/matryoshka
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
matryoshka xrefs app.apk com.x.Helper.run
matryoshka xrefs app.apk string:cmd
```

show prints pseudocode. bytecode with nicer names, registers,
this/p0 labelled, switch cases resolved, invoke + move-result
merged into an assignment. it is not jadx output and it says so
on the first line. enough to confirm the extra really flows
into exec, then you open exactly that method in jadx if you
want readable java. `--json` on all of these, `--limit`,
`--regex`.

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

20 tools: analyze_apk, tainted_paths, list_classes,
list_methods, search_strings, search, class_info, show_method,
xrefs, target_info, manifest_info, resources, list_native_libs,
analyze_native, native_strings, endpoints, analyze_binary,
analyze_ipa, analyze_pcap, analyze_js. parsed apk is cached
between calls, follow-ups are fast.

## vs rea, honestly

rea is an orchestration layer over other people's engines:
ghidra/ida for native, jadx + jdk for apk, node to run it,
170+ tools across every format. if you reverse electron apps
and firmware, use rea, this does none of that.

for an apk though: rea hands your agent decompiled methods to
read and the agent walks backwards itself. matryoshka is one
python package, zero deps, and hands back the path already
walked, source to sink, plus the browsing (classes/strings/
xrefs/pseudocode) to check it, plus a skill that teaches the
loop. narrower. that part is still the point, it just isn't
only paths anymore.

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

tests: `python3 -m unittest discover -s tests` — 63 tests,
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
matryoshka binary app.exe
matryoshka ipa app.ipa             # bundle id, mach-o, frameworks, provisioning
matryoshka pcap capture.pcap       # dns, http hosts, tls sni, ip/port tops
matryoshka js bundle.js            # urls, endpoints, secrets (redacted), frameworks
```

aab works as a target for the normal path analysis too
(base/dex + module dex), xapk/apks get opened up for info/native.
dex versions 035-041 and compact dex are recognised (cdex says
so instead of pretending). html report filters/sorts/groups,
copy-path button, dark/light, print css, still one file.

honest scope: native is symbols/strings/imports, not a
disassembler. pcap is summary not wireshark. js is bundle
triage not a deobfuscator. the apk path-walking is still the
deep part, these are the "first five minutes on a new file"
part so i stop installing three tools for that.
