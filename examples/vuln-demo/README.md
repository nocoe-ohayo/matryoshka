# vuln-demo

a deliberately vulnerable apk, built by a script in this folder.
it is a teaching sample written for this repo, not a real app and
not captured from one. it also does not install: no signing, no
resources, the `.so` is a hand-built elf header with a single
`ret` in it. what is real is the structure the analyzer reads,
binary manifest, dex, native lib, so the paths it reports are
the paths that are actually in there.

```
python3 examples/vuln-demo/build_demo.py
```

run it from a repo checkout, the script borrows the dex and
binary-manifest builders from `tests/` so there is no mystery
binary blob to trust. it writes `vuln-demo.apk` next to itself,
prints the report, saves the same text to `expected-output.txt`,
and asserts the tainted paths below are really found. after
that, poke at the apk yourself:

```
matryoshka examples/vuln-demo/vuln-demo.apk
matryoshka show examples/vuln-demo/vuln-demo.apk com.example.vulndemo.Helper.run
matryoshka decompile examples/vuln-demo/vuln-demo.apk com.example.vulndemo.MainActivity
matryoshka lift /bin/ls --count 120
matryoshka strings examples/vuln-demo/vuln-demo.apk https:// --xrefs
matryoshka native examples/vuln-demo/vuln-demo.apk
```

## what is in it, and why each line matters

`MainActivity` is exported. it takes the `cmd` intent extra and
hands it to `Helper.run`, which passes it to `Runtime.exec`.
any other app on the phone can send that intent, so this is
command execution for whoever asks. matryoshka calls it
`[critical] TAINTED command exec` and shows the data came from
`getStringExtra`. the fix is boring on purpose: don't export
the activity (`android:exported="false"`), or if it has to be
exported, never let an extra become a command. an allowlist of
fixed actions, mapped to fixed commands in code, is the usual
shape.

`DeepLinkActivity` is exported with an https deep link. it
reads the `url` query parameter and loads it in a webview, no
host check. a link somebody sends you decides what the webview
shows, which is how you get phishing pages inside a trusted
app, and worse if a javascript bridge is attached. reported as
`[high] TAINTED webview load`, data from `getQueryParameter`.
fix: check scheme and host against your own domains before
`loadUrl`, or don't take the url from the link at all, take an
id and build the url yourself.

two contrast cases, because "exec exists" is not the finding:

`Maintenance.ping` also calls `Runtime.exec`, but with the
constant `"ping -c 1 127.0.0.1"`. it shows up as `reachable`,
not `TAINTED`. still worth a look, shelling out to ping is its
own smell, but nobody else controls the argument.

`LegacyDebug.wipe` execs `"rm -rf ..."` and nothing calls it.
it lands in the "no entry reaches" list at the bottom. dead
code today, one refactor away from not dead, which is why it
is listed instead of hidden.

`decompile` on `MainActivity` is the structured version of
the same story: getIntent, getStringExtra("cmd"), Helper.run,
in three lines, no goto. the whole class works too, pass the
class name instead of a method. `lift` does the native side
of the same trick on any elf/mach-o/pe you have lying around,
pseudo-c with the asm fallback counted on top.

`Sync.check` opens a hardcoded `https://api.example.invalid/`
endpoint on launch. that one is `reachable` network, and the
string itself is findable with the `strings` command above.
hardcoded endpoints are not automatically a bug, but you want
to know they exist before someone else tells you.

`lib/arm64-v8a/libdemo.so` exports
`Java_com_example_vulndemo_Native_exec` and imports `system`.
the java side, `Native.exec`, is declared and never called, so
there is no path to it. the point is just that `native` lists
the lib, its arch, and the jni export, so a real lib that does
the dangerous thing in native code at least shows up in
triage. what happens inside native code is a blind spot and
the report says so.

## expected output

`expected-output.txt` is the exact text the script printed
last time it ran, native lib lines included. if your run
differs, either the analyzer changed or the demo did, and the
asserts in the script should have something to say about it.
