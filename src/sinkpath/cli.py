"""sinkpath app.apk

prints entry -> sink paths. tainted ones first, those are the ones
where data from an intent/bundle/etc actually reaches the dangerous
call, at least as far as register tracking can tell.

there's also a plain dex browser hiding in here:
sinkpath classes|methods|strings|search|class|show|xrefs app.apk
and `sinkpath mcp` for agents. same parser underneath, still
zero deps, no jadx/jdk/node.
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


# --- dex browsing subcommands -------------------------------------
# everything below just formats what browse.Browser hands back.
# names/strings in an apk are attacker-controlled, so every line
# goes through _clean before it hits the terminal. --json skips
# the formatting and dumps the dicts as-is (json escapes the
# control chars itself).

_BROWSE_COMMANDS = ("classes", "methods", "strings", "search",
                    "class", "show", "xrefs")


def _clean_block(text):
    # pseudocode gets to keep its line breaks, nothing else does.
    # tabs become spaces first so indentation survives instead of
    # turning into a row of ???
    if isinstance(text, (list, tuple)):
        text = "\n".join(str(t) for t in text)
    return "\n".join(_clean(line.expandtabs(4))
                     for line in str(text).splitlines())


def _plural(n, one, many):
    return f"{n} {one if n == 1 else many}"


def _access(item):
    access = item.get("access") if isinstance(item, dict) else None
    if isinstance(access, (list, tuple, set)):
        access = " ".join(str(a) for a in access)
    return str(access) if access else ""


def _fmt_item(item):
    """one browse result as a single line. the shapes differ a bit
    between classes/methods/fields/strings/xrefs, so use the most
    specific name-ish field that's actually there."""
    if not isinstance(item, dict):
        return str(item)
    if item.get("signature"):
        base = str(item["signature"])
    elif item.get("method"):
        # string xref: {method, pc, value?}. the method is the
        # point; value would just repeat the string being listed
        base = str(item["method"])
        if item.get("pc") is not None:
            base += f"  (pc {item['pc']})"
        return base
    elif item.get("field"):
        base = str(item["field"])
        if item.get("type"):
            base += f": {item['type']}"
        if item.get("kind"):
            base += f"  ({item['kind']})"
        return base
    elif "value" in item:
        base = str(item["value"]) or "(empty string)"
        if item.get("count") not in (None, 1):
            base += f"  (x{item['count']})"
        return base
    elif item.get("class") and item.get("name"):
        base = f"{item['class']}.{item['name']}{item.get('proto') or ''}"
    elif item.get("name") and item.get("type"):
        base = f"{item['type']} {item['name']}"
    elif item.get("name"):
        base = f"{item['name']}{item.get('proto') or ''}"
    elif item.get("descriptor"):
        base = str(item["descriptor"])
    else:
        bits = []
        for k, v in item.items():
            if isinstance(v, (list, tuple)):
                if v:
                    bits.append(f"{k}=" + ", ".join(str(x) for x in v))
            elif v not in (None, "", False):
                bits.append(f"{k}={v}")
        base = ", ".join(bits) or "(empty)"
    access = _access(item)
    if access and access not in base:
        base = f"{access} {base}"
    if item.get("insns") is not None:
        base += f"  ({item['insns']} insns)"
    return base


def _class_line(c):
    if not isinstance(c, dict):
        return str(c)
    base = c.get("name") or c.get("descriptor") or _fmt_item(c)
    bits = []
    if c.get("method_count") is not None:
        bits.append(_plural(c["method_count"], "method", "methods"))
    if c.get("field_count") is not None:
        bits.append(_plural(c["field_count"], "field", "fields"))
    line = str(base)
    if bits:
        line += "  (" + ", ".join(bits) + ")"
    if c.get("exported"):
        line += "  [exported]"
    return line


def _extends_lines(info):
    lines = []
    sup = info.get("super")
    # everything extends Object, saying so every time is noise
    if sup and sup not in ("java.lang.Object", "Ljava/lang/Object;"):
        lines.append(f"  extends {sup}")
    ifaces = info.get("interfaces")
    if ifaces:
        if isinstance(ifaces, (list, tuple)):
            ifaces = ", ".join(str(i) for i in ifaces)
        lines.append(f"  implements {ifaces}")
    return lines


def _section(lines, title, items, fmt=_fmt_item):
    if isinstance(items, (str, dict)):
        items = [items]
    if not items:
        return False
    if lines and lines[-1] != "":
        lines.append("")
    lines.append(f"{title} ({len(items)}):")
    for it in items:
        lines.append(_clean(f"  {fmt(it)}"))
    return True


def _extras(info, skip):
    """scalar leftovers (dex, insns, kind, ...) as k: v lines, so
    fields browse.py grows later still show up somewhere."""
    lines = []
    for k, v in info.items():
        if k in skip or v in (None, "", [], {}, False):
            continue
        if v is True and (k == "truncated"
                          or k.endswith("_truncated")):
            what = k[:-len("_truncated")].replace("_", " ")
            lines.append(f"  ({what} truncated)" if what
                         else "  (list truncated)")
            continue
        if isinstance(v, (list, tuple)):
            if not all(isinstance(x, (str, int, float))
                       for x in v):
                continue      # list of dicts: _leftovers' job
            v = ", ".join(str(x) for x in v)
        elif isinstance(v, dict):
            continue
        lines.append(_clean(f"  {k.replace('_', ' ')}: {v}"))
    return lines


def _leftovers(lines, info, skip):
    """list-valued keys we didn't render explicitly, as sections."""
    shown = False
    for k, v in info.items():
        if k in skip or not isinstance(v, list) or not v:
            continue
        if all(isinstance(x, (str, int, float)) for x in v):
            continue          # already in _extras
        shown |= _section(lines, k.replace("_", " "), v)
    return shown


def _render_classes(rows, pattern):
    if not rows:
        if pattern:
            return _clean(f"no classes match {pattern}.")
        return "no classes found."
    lines = []
    for c in rows:
        lines.append(_clean(_class_line(c)))
        if isinstance(c, dict):
            lines += [_clean(t) for t in _extends_lines(c)]
    return "\n".join(lines)


def _render_methods(rows, pattern):
    if not rows:
        if pattern:
            return _clean(f"no methods match {pattern}.")
        return "no methods found."
    return "\n".join(_clean(_fmt_item(m)) for m in rows)


def _render_strings(rows, pattern):
    if not rows:
        if pattern:
            return _clean(f"no strings match {pattern}.")
        return "no strings found."
    lines = []
    for s in rows:
        lines.append(_clean(_fmt_item(s)))
        if isinstance(s, dict):
            xrefs = s.get("xrefs") or []
            for x in xrefs:
                lines.append(_clean(f"    <- {_fmt_item(x)}"))
            total = s.get("xref_count")
            if total is not None and total > len(xrefs):
                lines.append(f"    <- ... and {total - len(xrefs)} more")
    return "\n".join(lines)


def _render_search(data, query):
    sections = (("classes", _class_line), ("methods", _fmt_item),
                ("strings", _fmt_item))
    lines = []
    for name, fmt in sections:
        rows = (data.get(name) or []) if isinstance(data, dict) else []
        _section(lines, name, rows, fmt)
    if not lines:
        return _clean(f"no matches for {query}.")
    return "\n".join(lines)


def _render_class(info, query):
    if not isinstance(info, dict):
        return _clean(info)
    title = info.get("name") or info.get("descriptor") or query
    access = _access(info)
    if access and access not in str(title):
        title = f"{access} {title}"
    if info.get("exported"):
        title = f"{title}  [exported]"
    lines = [_clean(title)]
    lines += [_clean(t) for t in _extends_lines(info)]
    skip = {"name", "descriptor", "super", "super_descriptor",
            "interfaces", "exported", "access", "access_flags",
            "fields", "methods", "method_count", "field_count"}
    lines += _extras(info, skip)
    shown = _section(lines, "fields", info.get("fields"))
    shown |= _section(lines, "methods", info.get("methods"))
    shown |= _leftovers(lines, info, skip | {"fields", "methods"})
    if not shown:
        lines += ["", "(no fields or methods)"]
    return "\n".join(lines)


def _render_show(info, query):
    if not isinstance(info, dict):
        return _clean(info)
    title = info.get("signature") or query
    access = _access(info)
    if access and access not in str(title):
        title = f"{access} {title}"
    lines = [_clean(title)]
    # identity fields are already in the title; what's left worth
    # printing up top is dex/insns/registers and truncation notes
    skip = {"signature", "pseudocode", "access", "access_flags",
            "class", "class_descriptor", "name", "proto",
            "descriptor", "instructions", "callers", "callees",
            "callees_external", "strings_used", "fields_accessed"}
    lines += _extras(info, skip)
    lines.append("")
    code = info.get("pseudocode")
    lines.append(_clean_block(code) if code else "(no pseudocode)")
    _section(lines, "callers", info.get("callers"))
    _section(lines, "callees", info.get("callees"))
    _section(lines, "callees (external)",
             info.get("callees_external"))
    _section(lines, "strings used", info.get("strings_used"))
    _section(lines, "fields accessed", info.get("fields_accessed"))
    _leftovers(lines, info, skip)
    return "\n".join(lines)


def _render_xrefs(info, query):
    if not isinstance(info, dict):
        return _clean(info)
    title = (info.get("signature") or info.get("value")
             or info.get("string") or info.get("name")
             or info.get("query") or query)
    lines = [_clean(title)]
    # descriptor/class/proto/kind just restate the title
    skip = {"signature", "value", "string", "name", "query",
            "descriptor", "class", "proto", "kind",
            "callers", "callees", "callees_external", "xrefs"}
    if info.get("strings") == [title]:
        skip.add("strings")   # exact match: title already says it
    lines += _extras(info, skip)
    shown = _section(lines, "callers", info.get("callers"))
    shown |= _section(lines, "callees", info.get("callees"))
    shown |= _section(lines, "callees (external)",
                      info.get("callees_external"))
    shown |= _section(lines, "xrefs", info.get("xrefs"))
    shown |= _leftovers(lines, info, skip)
    if not shown:
        lines.append("")
        if str(query).startswith("string:"):
            lines.append("nothing references this string.")
        else:
            lines.append("no callers or callees found.")
    return "\n".join(lines)


def _render_browse(cmd, data, args):
    if cmd == "classes":
        return _render_classes(data, args.pattern)
    if cmd == "methods":
        return _render_methods(data, args.pattern)
    if cmd == "strings":
        return _render_strings(data, args.pattern)
    if cmd == "search":
        return _render_search(data, args.query)
    if cmd == "class":
        return _render_class(data, args.query)
    if cmd == "show":
        return _render_show(data, args.query)
    return _render_xrefs(data, args.query)


def _browse_main(cmd, argv):
    # browse is imported lazily down below: plain `sinkpath app.apk`
    # shouldn't pay for it, or break if it's missing for some reason
    if cmd in ("classes", "methods", "strings"):
        ap = argparse.ArgumentParser(
            prog=f"sinkpath {cmd}",
            description=f"list {cmd} in an apk/dex")
        ap.add_argument("target", help="apk, dex, or a directory of dex")
        ap.add_argument("pattern", nargs="?", default=None,
                        help="substring to match (omit for all)")
        ap.add_argument("--limit", type=int, default=100,
                        help="max results (default 100)")
        ap.add_argument("--regex", action="store_true",
                        help="treat pattern as a regex")
        if cmd == "strings":
            ap.add_argument("--xrefs", action="store_true",
                            help="also show where each string is used")
    elif cmd == "search":
        ap = argparse.ArgumentParser(
            prog="sinkpath search",
            description="search classes, methods and strings at once")
        ap.add_argument("target", help="apk, dex, or a directory of dex")
        ap.add_argument("query", help="text to look for")
        ap.add_argument("--limit", type=int, default=100,
                        help="max results per kind (default 100)")
    elif cmd == "class":
        ap = argparse.ArgumentParser(
            prog="sinkpath class",
            description="one class in detail: fields and methods")
        ap.add_argument("target", help="apk, dex, or a directory of dex")
        ap.add_argument("query", help="class name, e.g. com.x.Main")
    elif cmd == "show":
        ap = argparse.ArgumentParser(
            prog="sinkpath show",
            description="pseudocode for one method, plus its "
                        "callers/callees/strings/fields")
        ap.add_argument("target", help="apk, dex, or a directory of dex")
        ap.add_argument("query", help="method, e.g. com.x.Helper.run")
        ap.add_argument("--proto", metavar="PROTO", default=None,
                        help="disambiguate overloads, "
                             "e.g. '(Ljava/lang/String;)V'")
    else:   # xrefs
        ap = argparse.ArgumentParser(
            prog="sinkpath xrefs",
            description="who calls this method / who uses this string")
        ap.add_argument("target", help="apk, dex, or a directory of dex")
        ap.add_argument("query",
                        help="method, e.g. com.x.Helper.run, "
                             "or string:the text")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if getattr(args, "limit", 100) < 0:
        ap.error("--limit must be >= 0")
    try:
        from .browse import Browser
        browser = Browser(args.target)
        if cmd == "classes":
            data = browser.classes(pattern=args.pattern,
                                   limit=args.limit, regex=args.regex)
        elif cmd == "methods":
            data = browser.methods(pattern=args.pattern,
                                   limit=args.limit, regex=args.regex)
        elif cmd == "strings":
            data = browser.strings(pattern=args.pattern,
                                   limit=args.limit, regex=args.regex,
                                   with_xrefs=args.xrefs)
        elif cmd == "search":
            data = browser.search(args.query, limit=args.limit)
        elif cmd == "class":
            data = browser.class_info(args.query)
        elif cmd == "show":
            data = browser.show(args.query, proto=args.proto)
        else:
            data = browser.xrefs(args.query)
    except (DexError, OSError, re.error, ImportError) as e:
        # ambiguous/not-found comes back as DexError with the
        # candidates in the message; clean it, it may quote dex names
        print(f"sinkpath: {_clean(e)}", file=sys.stderr)
        return 1
    try:
        if args.json:
            print(json.dumps(data, indent=2, ensure_ascii=False))
        else:
            print(_render_browse(cmd, data, args))
    except BrokenPipeError:
        return 0
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "mcp":
        from .mcp import serve
        return serve()
    if argv and argv[0] in _BROWSE_COMMANDS:
        return _browse_main(argv[0], argv[1:])
    ap = argparse.ArgumentParser(
        prog="sinkpath",
        description="apk entry -> dangerous api paths, with dataflow",
        epilog="browse instead: sinkpath classes|methods|strings|"
               "search|class|show|xrefs app.apk [...]; "
               "sinkpath mcp runs the mcp server")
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
        print(f"sinkpath: {_clean(e)}", file=sys.stderr)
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
