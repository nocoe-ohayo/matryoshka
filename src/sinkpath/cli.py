"""sinkpath app.apk

prints entry -> sink paths. tainted ones first, those are the ones
where data from an intent/bundle/etc actually reaches the dangerous
call, at least as far as register tracking can tell.
"""

from __future__ import annotations

import argparse
import html as _html
import json
import re
import sys

from . import __version__
from .analysis import SEVERITY_RANK, analyze
from .dex import DexError


def _clean(text):
    # dex strings are attacker-controlled. no terminal escapes,
    # no forged log lines.
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", "?", str(text))


def _short(ref):
    return _clean(ref.pretty())


def render_text(report, show_unreachable=True):
    lines = []
    lines.append(_clean(report.target))
    lines.append(
        f"{len(report.dex_files)} dex, {report.classes} classes, "
        f"{report.methods} methods, {len(report.entries)} entries")
    if report.exported:
        lines.append("exported: " + ", ".join(_clean(e) for e in report.exported))
    for w in report.warnings:
        lines.append(f"warning: {_clean(w)}")
    lines.append("")
    if not report.paths:
        lines.append("no entry reaches a dangerous api. "
                     "either clean or packed/reflection-heavy.")
    for p in report.paths:
        mark = "TAINTED" if p.tainted else "reachable"
        lines.append(
            f"[{p.hit.severity}] {mark} {p.hit.category}: "
            f"{_clean(p.hit.sink.pretty())}")
        lines.append(f"  entry ({p.entry_kind}): {_short(p.entry)}")
        for step in p.steps[1:]:
            lines.append(f"    -> {_short(step)}")
        if p.tainted:
            srcs = sorted(_clean(o) for o in p.hit.origins
                          if not isinstance(o, tuple))
            params = sorted(o[1] for o in p.hit.origins
                            if isinstance(o, tuple))
            if srcs:
                lines.append("  data from: " + ", ".join(srcs))
            if params:
                lines.append(
                    "  data from: caller argument(s) "
                    + ", ".join(str(i) for i in params)
                    + " of the holder method")
        if len(report.unreachable_sinks) > 20:
            lines.append(
                f"  ... and {len(report.unreachable_sinks) - 20} more")
        lines.append("")
    if show_unreachable and report.unreachable_sinks:
        lines.append(
            f"dangerous calls no entry reaches "
            f"({len(report.unreachable_sinks)}, probably library/dead):")
        for h in report.unreachable_sinks[:20]:
            lines.append(
                f"  [{h.severity}] {_clean(h.sink.pretty())} "
                f"in {_clean(h.method.pretty())}")
        lines.append("")
    if getattr(report, "deep_hits", 0):
        lines.append(
            f"note: {report.deep_hits} dangerous calls are "
            "reachable but deeper than --max-depth")
    if getattr(report, "capped_dispatch", 0):
        lines.append(
            f"blind spot: {report.capped_dispatch} call sites dispatch "
            "to >24 implementations, treated as unknown")
    if report.reflection_calls:
        lines.append(
            f"blind spot: {report.reflection_calls} reflection/"
            "invoke-custom call sites, paths through those are invisible")
    return "\n".join(lines)


def render_mermaid(report):
    lines = ["graph LR"]
    seen = {}
    counter = [0]

    def node(label):
        if label not in seen:
            seen[label] = f"n{counter[0]}"
            counter[0] += 1
            safe = _clean(label).replace('"', "'") \
                .replace("[", "(").replace("]", ")") \
                .replace("<", "&lt;").replace(">", "&gt;") \
                .replace("`", "'")
            lines.append(f'  {seen[label]}["{safe}"]')
        return seen[label]

    for p in report.paths:
        prev = None
        for step in p.steps:
            cur = node(step.pretty())
            if prev:
                lines.append(f"  {prev} --> {cur}")
            prev = cur
        sink = node(p.hit.sink.pretty() +
                    (" (tainted)" if p.tainted else ""))
        lines.append(f"  {prev} ==> {sink}")
    return "\n".join(lines)


def render_html(report):
    e = lambda t: _html.escape(_clean(t), quote=True)
    sev_color = {"critical": "#c0392b", "high": "#e67e22",
                 "medium": "#b7950b", "low": "#7f8c8d",
                 "info": "#95a5a6"}
    cards = []
    for i, p in enumerate(report.paths):
        steps = " &rarr; ".join(e(s.pretty()) for s in p.steps)
        srcs = ", ".join(e(o) for o in sorted(p.hit.origins)) or "-"
        cards.append(
            f'<div class="card" data-sev="{p.hit.severity}" '
            f'data-tainted="{1 if p.tainted else 0}">'
            f'<b style="color:{sev_color.get(p.hit.severity, "#333")}">'
            f'[{e(p.hit.severity)}]</b> '
            f'{"TAINTED" if p.tainted else "reachable"} '
            f'{e(p.hit.category)}: <code>{e(p.hit.sink.pretty())}</code>'
            f'<div class="steps">{steps}</div>'
            f'<div class="src">data from: {srcs} '
            f'(pc {p.hit.pc})</div></div>')
    blind = []
    if report.reflection_calls:
        blind.append(f"{report.reflection_calls} reflection/"
                     "invoke-custom call sites, paths through "
                     "those are invisible")
    if report.capped_dispatch:
        blind.append(f"{report.capped_dispatch} call sites "
                     "dispatch to >24 implementations")
    if report.deep_hits:
        blind.append(f"{report.deep_hits} hits deeper than "
                     "--max-depth")
    warn = "".join(f"<li>{e(w)}</li>" for w in report.warnings)
    return f"""<!doctype html><html><head><meta charset="utf-8">
<title>sinkpath {e(report.target)}</title>
<style>body{{font-family:system-ui,sans-serif;margin:2em auto;
max-width:900px;padding:0 1em;background:#111;color:#eee}}
.card{{border:1px solid #333;border-radius:8px;padding:12px;
margin:10px 0;background:#1a1a1a}}.steps{{color:#9cf;
margin:6px 0;word-break:break-all}}.src{{color:#aaa}}
code{{color:#fc9}}input,select{{padding:6px;margin:4px}}</style>
</head><body><h1>sinkpath</h1>
<p>{e(report.target)}<br>{len(report.dex_files)} dex,
{report.classes} classes, {report.methods} methods,
{len(report.entries)} entries</p>
<p>exported: {e(", ".join(report.exported)) or "-"}</p>
<input id="q" placeholder="filter...">
<select id="sev"><option value="">all severity</option>
<option>critical</option><option>high</option>
<option>medium</option><option>low</option></select>
<label><input type="checkbox" id="t"> tainted only</label>
<div id="cards">{''.join(cards) or '<p>no entry reaches a dangerous api. either clean or packed.</p>'}</div>
<h2>blind spots</h2><ul>{''.join(f'<li>{e(b)}</li>' for b in blind) or '<li>none counted</li>'}</ul>
<h2>warnings</h2><ul>{warn or '<li>none</li>'}</ul>
<p>{len(report.unreachable_sinks)} dangerous calls no entry reaches</p>
<script>
const q=document.getElementById('q'),sev=document.getElementById('sev'),
t=document.getElementById('t');
function f(){{document.querySelectorAll('.card').forEach(c=>{{
c.style.display=(!q.value||c.textContent.toLowerCase()
.includes(q.value.toLowerCase()))&&(!sev.value||
c.dataset.sev===sev.value)&&(!t.checked||c.dataset.tainted==='1')
?'':'none'}})}}
[q,sev,t].forEach(x=>x.addEventListener('input',f));
</script></body></html>"""


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "mcp":
        from .mcp import serve
        return serve()
    ap = argparse.ArgumentParser(
        prog="sinkpath",
        description="apk entry -> dangerous api paths, with dataflow")
    ap.add_argument("target", help="apk, dex, or a directory of dex")
    fmt = ap.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true")
    fmt.add_argument("--mermaid", action="store_true")
    fmt.add_argument("--html", metavar="FILE",
                     help="write a single-file html report")
    ap.add_argument("--max-depth", type=int, default=12,
                    help="max call edges from entry (default 12)")
    ap.add_argument("--tainted-only", action="store_true")
    ap.add_argument("--no-unreachable", action="store_true")
    ap.add_argument("--fail-on", choices=list(SEVERITY_RANK),
                    help="exit 2 if a tainted path at/above this severity")
    ap.add_argument("--version", action="version",
                    version=f"sinkpath {__version__}")
    args = ap.parse_args(argv)
    if args.max_depth < 0:
        ap.error("--max-depth must be >= 0")
    try:
        report = analyze(args.target, max_depth=args.max_depth)
    except (DexError, OSError) as e:
        print(f"sinkpath: {e}", file=sys.stderr)
        return 1
    if args.tainted_only:
        report.paths = [p for p in report.paths if p.tainted]
        report.unreachable_sinks = []
    if args.no_unreachable:
        report.unreachable_sinks = []
    try:
        return _emit(args, report)
    except BrokenPipeError:
        return 0


def _emit(args, report):
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(render_html(report))
        print(f"wrote {args.html}")
    elif args.json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    elif args.mermaid:
        print(render_mermaid(report))
    else:
        print(render_text(report,
                          show_unreachable=not args.no_unreachable))
    if args.fail_on:
        floor = SEVERITY_RANK[args.fail_on]
        if any(p.tainted and SEVERITY_RANK[p.hit.severity] >= floor
               for p in report.paths):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
