# benchmark: how often is TAINTED wrong

short answer on this corpus: precision 0.792,
recall 0.884, false positive rate 0.270.
the long answer is below, including why those numbers
should not be quoted without the caveats.

## method

`bench/false_positives.py` builds 80 tiny dex files
byte by byte (the same builder the tests use,
`tests/dexbuild.py`), wraps each in an apk with no manifest,
and runs `analyze()` with default settings. each case is one
entry method, usually an activity `onCreate`, plus the
helpers it needs, and exactly one sink of interest. the
prediction is "a TAINTED path exists". reachable-but-not-
tainted and unreachable sinks count as negative predictions,
because TAINTED is the claim being measured.

labels are security semantics, written before looking at
what the tool says. a sanitized command is benign, logging
a screen name is benign, taint that survives a collection
round trip is vulnerable. where the tool disagrees with the
label, that is a false positive or false negative below,
with the reason named.

## corpus

43 vulnerable, 37 benign. positives cover
intent extras, bundles, uri parameters, prefs, edittext,
clipboard, cursor, stream and environment sources, flowing
directly, through helpers, return values, fields, arrays,
string builders and subclass/interface dispatch, into exec,
webview, sql, file, sms, network, dynamic code,
deserialization, component launch, provider write, result
and log sinks. negatives cover constant arguments for the
same sinks, dead code, source data going to harmless apis,
register overwrites, guards that only gate a constant, and
the sanitized/validated shapes a real app would have.

## results

matryoshka 0.6.0, default `--max-depth`.

cases: 80 (43 vulnerable, 37 benign)

| TP | FP | FN | TN | precision | recall | false positive rate |
|---:|---:|---:|---:|---:|---:|---:|
| 38 | 10 | 5 | 27 | 0.792 | 0.884 | 0.270 |

by sink category (the category the case was built around, `none` means no sink should fire at all):

| category | cases | TP | FP | FN | TN | precision | recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| command exec | 34 | 16 | 4 | 5 | 9 | 0.800 | 0.762 |
| component launch | 4 | 2 | 1 | 0 | 1 | 0.667 | 1.000 |
| deserialization | 1 | 1 | 0 | 0 | 0 | 1.000 | 1.000 |
| dynamic code | 4 | 2 | 0 | 0 | 2 | 1.000 | 1.000 |
| file write | 4 | 2 | 0 | 0 | 2 | 1.000 | 1.000 |
| log leak | 3 | 1 | 2 | 0 | 0 | 0.333 | 1.000 |
| network | 4 | 2 | 0 | 0 | 2 | 1.000 | 1.000 |
| none | 4 | 0 | 0 | 0 | 4 | - | - |
| provider write | 1 | 1 | 0 | 0 | 0 | 1.000 | 1.000 |
| result leak | 1 | 1 | 0 | 0 | 0 | 1.000 | 1.000 |
| sms | 1 | 1 | 0 | 0 | 0 | 1.000 | 1.000 |
| sql | 4 | 2 | 0 | 0 | 2 | 1.000 | 1.000 |
| webview js | 2 | 1 | 0 | 0 | 1 | 1.000 | 1.000 |
| webview load | 13 | 6 | 3 | 0 | 4 | 0.667 | 1.000 |

## where it is wrong

false positives (10):
- extra screen name -> Log.d [log rule has no sensitivity model]: not every logged extra is a secret, the rule cannot tell
- extra as Log tag, constant message [argument position not distinguished]: taint in the tag position counts the same as the message
- extra -> replaceAll strip -> exec [sanitizer not modelled]: sanitized, but there is no sanitizer model
- uri param -> URLEncoder.encode -> loadUrl [sanitizer not modelled]: encoded into a fixed-host url
- extra -> htmlEncode -> loadData [sanitizer not modelled]: escaped before loading
- extra -> parseInt -> valueOf -> exec [sanitizer not modelled]: only digits survive that round trip
- extra -> allowlist clean() -> exec [branch-insensitive summary]: branch-insensitive: the return summary still has the param
- uri param host-checked -> loadUrl [branch-insensitive]: the check is a branch, taint does not do branches
- constant intent, extra as request code [argument position not distinguished]: taint in a harmless argument position
- extra to setText, constant exec beside it: taint in the method is not taint in the sink

false negatives (5):
- extra -> ArrayList add/get -> exec [collection round trip]: add() returns boolean, so the receiver never gets tainted
- extra -> stashIt(param) field -> exec [field written from a parameter]: only resolved source bits stick to fields, a parameter bit does not
- extra -> filled-new-array -> exec [filled-new-array]: filled-new-array result is treated as clean
- extra -> 14 helpers -> exec [depth cap]: past the default --max-depth 12
- extra -> 1 of 25 impls -> exec [dispatch cap]: dispatch to >24 implementations is treated as unknown

the patterns are not surprises, they are the design showing:
no sanitizer model, no branch sensitivity, argument position
inside a sink call is not distinguished, and a few
propagation shapes (collections, fields written from a
parameter, filled-new-array) lose the taint. the log sink
fires on any source data because it cannot know which
extras are secrets. treat a low-severity TAINTED log line
as "look", not "leak".

## blind spots, not scored

reflection, native code and invoke-custom are documented
blind spots, so these three are reported separately instead
of being folded into recall:

| case | tainted path? | sink flagged | note |
|---|---|---|---|
| extra -> reflection Method.invoke | yes | java.lang.reflect.Method.invoke | invoke itself is a sink and flags, the exec behind it is invisible |
| extra -> native method | no | - | whatever the .so does with it is not analyzed |
| extra -> invoke-custom (lambda) | no | - | call site target is counted as a blind spot, not followed |

## honest limits of this benchmark

this is a synthetic corpus, hand-built and hand-labelled by
the same person who wrote the source/sink rules, with cases
shaped around what the analyzer claims to do. it will
flatter the tool compared to real apks: no obfuscation, no
packing, no multi-dex libraries, no weird control flow, one
sink per case, and labels that are clean in a way real code
is not. it is not a real-app benchmark and the numbers are
not an accuracy claim about anybody's apk.

what it is good for: catching regressions when the taint
pass changes, and keeping the known false positive /
false negative shapes written down with names instead of
rediscovering them per report. if a case here starts
passing or failing differently, that is a behaviour change
worth explaining in the commit.

## rerun

```
python3 bench/false_positives.py            # tables + misses
python3 bench/false_positives.py --markdown > docs/benchmark.md
```

no network, no sample apks, runs in seconds. if the numbers
in this file and a fresh run disagree, the fresh run is
right and this file needs regenerating.

