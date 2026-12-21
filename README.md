# sinkpath

jadx is fine. but after decompile i still grep exec, then walk
backwards by hand who calls this, who calls that, can an exported
activity even reach it, does the intent extra actually end up in
there or is it a constant. that walking is the whole job. so i
made the walking the tool.

```
$ sinkpath app.apk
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
pip install git+https://github.com/nocoe-ohayo/sinkpath
sinkpath app.apk
sinkpath classes.dex --tainted-only
sinkpath app.apk --json
sinkpath app.apk --mermaid
sinkpath app.apk --fail-on high   # exit 2 if tainted, for ci
sinkpath app.apk --html report.html   # one file, filter in browser
sinkpath mcp                      # mcp server for your agent
```

agent bit: `sinkpath mcp` is a stdio mcp server, tools are
analyze_apk and tainted_paths. point claude code / codex at it
and ask "which exported activity can reach exec with intent
data". no node, no jadx, no jdk. rea is great for native and
electron stuff, but for apk it wants jadx + jdk installed and
it hands your agent decompiled methods to read. this hands
back the path itself, source to sink, already walked. narrower
tool, that part is the point.

also takes a directory of dex. multi-dex apk fine, first dex
wins on duplicate classes like ART.

real numbers, my machine: a 53mb apk, 6 dex, 265k methods took
about 33s and found 119 tainted paths (that number went up
after i fixed the opcode length table, switch/filled-new-array
were desyncing decode, oops). pure python, it is what it is.

blind spots, said out loud in the output: reflection and
invoke-custom call sites are counted, paths through them are
invisible. dispatch to more than 24 implementations (iterator
stuff) is treated as unknown instead of guessing. native code
obviously not analyzed. packed app will look clean and that
means nothing.

tests: `python3 -m unittest discover -s tests` — 29 tests,
fixtures are dex files built byte by byte in tests/dexbuild.py,
no mystery sample apk in the repo.
