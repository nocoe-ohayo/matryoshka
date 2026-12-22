# launch drafts

drafts only. nothing here has been posted anywhere.
pick one, edit it until it sounds like you, then post it yourself.

## short one

i kept decompiling apks just to grep exec and walk backwards
by hand. who calls this, can an exported activity reach it,
does the intent extra actually end up in there.

so i made the walking the tool. matryoshka: entry -> dangerous
api paths with the data followed, zero deps, pure python.
now it also decompiles the method you land on, structured
if/while/switch where clear, goto where not. native too,
pseudo-c with the asm fallback counted, not hidden.

https://github.com/nocoe-ohayo/matryoshka

## longer one, for a forum / hn

matryoshka is a reverse-engineering first pass that runs
anywhere python runs. no jadx, no jdk, no node.

the apk side traces entry points (exported/lifecycle) to
dangerous apis and follows the data, so TAINTED means the
intent extra really reaches exec, not just that exec exists
somewhere in the apk. then `decompile` shows the holder
method as structured pseudocode, if/while/switch restored
where the cfg shape is clear, goto+label where it is not.
it is not jadx and it says so in the output.

same parser idea for the other layers: native disasm +
pseudo-c lift (arm64/x86-64, coverage counted), pcap deep
dive, asar/electron, jar, dotnet, boot images, sqlite, go
binaries, pyc, oci images, version diff. mcp server too,
36 tools, so an agent can do the walking without dumping
the whole apk into context.

blind spots are printed, not hidden: reflection paths are
invisible, try-catch is not restored, native argument counts
are guessed. first pass, then you open the 3 methods that
matter in a real decompiler.

https://github.com/nocoe-ohayo/matryoshka
