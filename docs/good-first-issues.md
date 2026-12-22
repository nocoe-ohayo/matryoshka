# good first issues

four small, real gaps, opened as issues #1-#4 on github.
this file is the same text, kept for reference. each one is scoped to a
file or two plus a test. the test style everywhere is the
same: fixtures are built byte by byte in `tests/dexbuild.py`
(dex) or with struct helpers in `tests/test_formats.py`
(pcap), no sample binaries committed.

## 1. sink rule: System.loadLibrary / Runtime.loadLibrary

`System.load` and `Runtime.load` are dynamic-code sinks in
`src/matryoshka/analysis.py` (`_SINKS`), but the
`loadLibrary` pair is missing, so
`System.loadLibrary(intentExtra)` reports nothing while the
same value into `System.load` flags medium. grep confirms
neither name appears in `src/` or `tests/`.

where: `_SINKS` in `src/matryoshka/analysis.py`, test in
`tests/test_matryoshka.py` next to the other flow tests.

done when:

- `("Ljava/lang/System;", "loadLibrary")` and
  `("Ljava/lang/Runtime;", "loadLibrary")` are sinks,
  category `dynamic code`, severity `medium` (same as
  `load`, argue in the pr if you disagree)
- a test builds a dex where an intent extra reaches
  `loadLibrary` through a helper and asserts a tainted
  path, and a constant argument is reachable-not-tainted
- `python3 -m unittest discover -s tests` passes

bonus if you spot the same shape missing elsewhere
(`WebView.postUrl` is also absent) but keep the pr to one
rule family.

## 2. pcap: recognise dhcp

`_PcapStats._app_payload` in `src/matryoshka/formats.py`
recognises dns, http and tls, and guesses tls/http from
ports 443/80. everything else udp is just a port number in
the summary. dhcp (udp 67/68) is common in captures from a
phone joining a network and currently invisible.

where: `_app_payload` in `src/matryoshka/formats.py`, test
in `tests/test_formats.py` using the existing `_eth` /
`_ipv4` / `_udp` packet builders there.

done when:

- a udp packet on port 67 or 68 whose payload looks like
  bootp/dhcp (at least 240 bytes, magic cookie
  `0x63825363` at offset 236) counts as `dhcp` in
  `protocols`, instead of falling through unlabelled
- a packet on those ports without the cookie does not
  count, port alone is not proof
- a test adds a dhcp discover packet to a synthetic pcap
  and asserts `protocols["dhcp"] == 1`, plus the negative
  case above
- no new keys in the summary dict unless you also wire
  them through the cli rendering, counting is enough

## 3. pseudocode: name the invoke-custom call site

`matryoshka show` renders invoke-custom as
`invoke-custom callsite@3(...)` (`_stmt` in
`src/matryoshka/browse.py`). the dex call-site section
(`TYPE_CALL_SITE_ID_ITEM`, 0x0007) that would say which
bootstrap method and lambda target that is, is not parsed
at all in `src/matryoshka/dex.py`, so every lambda in a
method reads as the same opaque line. this is display
only, the taint pass counting invoke-custom as a blind
spot stays as it is.

where: call-site parsing in `src/matryoshka/dex.py`
(bounds-checked like everything else there, the input is
untrusted), rendering in `_stmt` in
`src/matryoshka/browse.py`.

done when:

- `show` on a method with invoke-custom prints the
  bootstrap method reference (owner and name) when the
  call-site section is present and parseable, and falls
  back to today's `callsite@N` text when it is not
- a truncated or lying call-site section does not crash
  `show`, same defensive style as the rest of the parser
- a test covers both. note `tests/dexbuild.py` cannot
  build call sites yet, extending it minimally or
  hand-assembling the section in the test are both fine,
  say which you picked in the pr

this one is a bit bigger than the others. still one
section parser and one render branch.

## 4. readme: show real pcap and js output

the readme lists `matryoshka pcap capture.pcap` and
`matryoshka js bundle.js` in the not-just-apk section but
never shows what comes out, unlike the apk path output at
the top which is shown in full. people deciding whether
the tool does what they need have to install it to find
out.

where: `README.md` only.

done when:

- the not-just-apk section shows a short real output block
  for pcap (dns/http/tls lines) and one for js
  (urls/endpoints), each under about 15 lines
- the output is from a synthetic capture/bundle you built
  for the purpose, not a real person's traffic, and the
  text says so in a word or two
- numbers in the block match what the current code
  actually prints for that input, paste, don't type from
  memory
- voice matches the rest of the readme, lowercase and
  plain, no marketing lines
