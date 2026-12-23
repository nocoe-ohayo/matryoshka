"""matryoshka app.apk

prints entry -> sink paths. tainted ones first, those are the ones
where data from an intent/bundle/etc actually reaches the dangerous
call, at least as far as register tracking can tell.

there's also a plain dex browser hiding in here:
matryoshka classes|methods|strings|search|class|show|xrefs app.apk
and `matryoshka mcp` for agents. same parser underneath, still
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
    # single file, no external anything: inline css/js only.
    # everything from the dex goes through e() -- class names
    # and strings in an apk are attacker-controlled, a report
    # that xss-es the analyst would be a bit much.
    e = lambda t: _html.escape(_clean(t), quote=True)
    sev_rank = {"critical": 4, "high": 3, "medium": 2,
                "low": 1, "info": 0}
    paths = list(report.paths)
    tainted = sum(1 for p in paths if p.tainted)
    sev_counts = {}
    cat_counts = {}
    for p in paths:
        sev_counts[p.hit.severity] = \
            sev_counts.get(p.hit.severity, 0) + 1
        cat_counts[p.hit.category] = \
            cat_counts.get(p.hit.category, 0) + 1

    def origins_text(p):
        srcs = sorted(str(o) for o in p.hit.origins
                      if not isinstance(o, tuple))
        params = sorted(o[1] for o in p.hit.origins
                        if isinstance(o, tuple))
        bits = list(srcs)
        if params:
            bits.append("caller argument(s) "
                        + ", ".join(str(i) for i in params))
        return ", ".join(bits) or "-"

    # grouped by category, first-seen order (report.paths is
    # already tainted/severity sorted, so groups surface in a
    # sensible order). js can ungroup / re-sort in place.
    groups = {}
    for i, p in enumerate(paths):
        groups.setdefault(p.hit.category, []).append((i, p))
    group_html = []
    for cat, items in groups.items():
        cards = []
        for i, p in items:
            steps_html = "".join(
                f'<li>{e(step.pretty())}</li>' for step in p.steps)
            copy_text = " -> ".join(s.pretty() for s in p.steps) \
                + f" => {p.hit.sink.pretty()}" \
                + (" (TAINTED)" if p.tainted else "")
            cards.append(
                f'<details class="card" id="p{i}" '
                f'data-sev="{e(p.hit.severity)}" '
                f'data-rank="{sev_rank.get(p.hit.severity, 0)}" '
                f'data-steps="{len(p.steps)}" data-idx="{i}" '
                f'data-cat="{e(p.hit.category)}" '
                f'data-tainted="{1 if p.tainted else 0}">'
                f'<summary><span class="sev sev-{e(p.hit.severity)}">'
                f'[{e(p.hit.severity)}]</span> '
                f'{"<b>TAINTED</b>" if p.tainted else "reachable"} '
                f'{e(p.hit.category)}: '
                f'<code>{e(p.hit.sink.pretty())}</code> '
                f'<span class="meta">{len(p.steps)} steps, '
                f'entry {e(p.entry_kind)}</span> '
                f'<a class="permalink" href="#p{i}" '
                f'title="link to this path">#</a> '
                f'<button type="button" class="copy" '
                f'data-copy="{e(copy_text)}">copy path</button>'
                f'</summary>'
                f'<ol class="steps">{steps_html}</ol>'
                f'<div class="src">data from: '
                f'{e(origins_text(p))} (pc {p.hit.pc}, in '
                f'{e(p.hit.method.pretty())})</div></details>')
        group_html.append(
            f'<section class="group" data-cat="{e(cat)}">'
            f'<h2>{e(cat)} <span class="meta">'
            f'({len(items)})</span></h2>'
            + "".join(cards) + "</section>")
    if not paths:
        group_html = ["<p>no entry reaches a dangerous api. "
                      "either clean or packed.</p>"]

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
    sev_chips = "".join(
        f'<button type="button" class="chip sev-{e(sev)}" '
        f'data-sev-filter="{e(sev)}">{e(sev)} {n}</button>'
        for sev, n in sorted(
            sev_counts.items(),
            key=lambda kv: -sev_rank.get(kv[0], 0)))
    cat_options = "".join(
        f'<option value="{e(c)}">{e(c)} ({n})</option>'
        for c, n in cat_counts.items())
    unreachable = list(report.unreachable_sinks)
    unreach_html = "".join(
        f'<li><span class="sev sev-{e(h.severity)}">'
        f'[{e(h.severity)}]</span> <code>{e(h.sink.pretty())}'
        f'</code> in {e(h.method.pretty())}</li>'
        for h in unreachable[:50])
    if len(unreachable) > 50:
        unreach_html += (f"<li>... and {len(unreachable) - 50} "
                         "more</li>")
    return f"""<!doctype html>
<html lang="en" data-theme="dark"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>matryoshka {e(report.target)}</title>
<style>
:root{{--bg:#111;--fg:#eee;--card:#1a1a1a;--border:#333;
--muted:#aaa;--steps:#9cf;--code:#fc9;--hl:#3a3410}}
html[data-theme="light"]{{--bg:#fff;--fg:#111;--card:#f6f6f6;
--border:#ccc;--muted:#555;--steps:#1455a5;--code:#8a4b00;
--hl:#fff3b0}}
body{{font-family:system-ui,sans-serif;margin:2em auto;
max-width:900px;padding:0 1em;background:var(--bg);color:var(--fg)}}
.card{{border:1px solid var(--border);border-radius:8px;
padding:10px 12px;margin:10px 0;background:var(--card)}}
.card.hl{{outline:2px solid #d4a017;background:var(--hl)}}
summary{{cursor:pointer;word-break:break-word}}
.steps{{color:var(--steps);margin:6px 0;word-break:break-all}}
.src,.meta{{color:var(--muted)}} code{{color:var(--code);
word-break:break-all}}
input,select,button{{padding:6px;margin:4px;font:inherit}}
.chip{{border:1px solid var(--border);border-radius:999px;
background:var(--card);color:var(--fg);cursor:pointer}}
.sev-critical{{color:#e74c3c}}.sev-high{{color:#e67e22}}
.sev-medium{{color:#c9a227}}.sev-low{{color:#7f8c8d}}
.sev-info{{color:#95a5a6}}
.stats{{display:flex;flex-wrap:wrap;gap:6px;align-items:center}}
.permalink{{color:var(--muted);text-decoration:none}}
.controls{{position:sticky;top:0;background:var(--bg);
padding:6px 0;z-index:1}}
@media print{{
  :root{{--bg:#fff;--fg:#000;--card:#fff;--border:#999;
  --muted:#333;--steps:#000;--code:#000;--hl:#fff}}
  .controls,.copy,.permalink,#theme{{display:none!important}}
  body{{max-width:none;margin:0}}
  .card{{break-inside:avoid}}
  a{{color:#000;text-decoration:none}}
}}
</style></head><body>
<h1>matryoshka</h1>
<p>{e(report.target)}<br>{len(report.dex_files)} dex,
{report.classes} classes, {report.methods} methods,
{len(report.entries)} entries</p>
<p>exported: {e(", ".join(report.exported)) or "-"}</p>
<div class="stats">
<span class="chip"><b>{len(paths)}</b> paths</span>
<span class="chip"><b>{tainted}</b> tainted</span>
<span class="chip"><b>{len(paths) - tainted}</b> reachable</span>
<span class="chip"><b>{len(unreachable)}</b> unreachable sinks</span>
{sev_chips}
</div>
<div class="controls">
<input id="q" type="search" placeholder="filter...  ( / )"
 aria-label="filter paths">
<select id="sev" aria-label="severity">
<option value="">all severity</option><option>critical</option>
<option>high</option><option>medium</option><option>low</option>
<option>info</option></select>
<select id="cat" aria-label="category">
<option value="">all categories</option>{cat_options}</select>
<select id="sort" aria-label="sort">
<option value="default">sort: tainted/severity</option>
<option value="severity">sort: severity</option>
<option value="steps-asc">sort: fewest steps</option>
<option value="steps-desc">sort: most steps</option>
<option value="category">sort: category</option></select>
<label><input type="checkbox" id="t"> tainted only</label>
<label><input type="checkbox" id="group" checked> group by
category</label>
<button type="button" id="expand">expand all</button>
<button type="button" id="collapse">collapse all</button>
<button type="button" id="theme">light/dark</button>
<span id="shown" class="meta"></span>
</div>
<div id="cards">{''.join(group_html)}</div>
<h2>blind spots</h2>
<ul>{''.join(f'<li>{e(b)}</li>' for b in blind) or '<li>none counted</li>'}</ul>
<h2>warnings</h2><ul>{warn or '<li>none</li>'}</ul>
<details><summary>{len(unreachable)} dangerous calls no entry
reaches</summary><ul>{unreach_html or '<li>none</li>'}</ul></details>
<script>
const $=id=>document.getElementById(id);
const q=$('q'),sev=$('sev'),cat=$('cat'),t=$('t'),
groupBox=$('group'),sortBox=$('sort'),cards=$('cards');
const allCards=[...document.querySelectorAll('.card')];
function applyFilter(){{
  const needle=q.value.toLowerCase();let shown=0;
  allCards.forEach(c=>{{
    const ok=(!needle||c.textContent.toLowerCase().includes(needle))
      &&(!sev.value||c.dataset.sev===sev.value)
      &&(!cat.value||c.dataset.cat===cat.value)
      &&(!t.checked||c.dataset.tainted==='1');
    c.style.display=ok?'':'none';if(ok)shown++;
  }});
  document.querySelectorAll('.group').forEach(g=>{{
    g.style.display=[...g.querySelectorAll('.card')]
      .some(c=>c.style.display!=='none')?'':'none';
  }});
  $('shown').textContent=shown+' / '+allCards.length+' shown';
}}
function sorted(list){{
  const mode=sortBox.value;const by={{
    'default':(a,b)=>a.dataset.idx-b.dataset.idx,
    'severity':(a,b)=>(b.dataset.tainted-a.dataset.tainted)
      ||(b.dataset.rank-a.dataset.rank)
      ||(a.dataset.steps-b.dataset.steps),
    'steps-asc':(a,b)=>(a.dataset.steps-b.dataset.steps)
      ||(b.dataset.rank-a.dataset.rank),
    'steps-desc':(a,b)=>(b.dataset.steps-a.dataset.steps)
      ||(b.dataset.rank-a.dataset.rank),
    'category':(a,b)=>a.dataset.cat.localeCompare(b.dataset.cat)
      ||(b.dataset.rank-a.dataset.rank),
  }}[mode];
  return list.sort(by);
}}
function regroup(){{
  if(groupBox.checked){{
    const groups={{}};
    sorted([...allCards]).forEach(c=>{{
      let g=groups[c.dataset.cat];
      if(!g){{g=document.createElement('section');
        g.className='group';g.dataset.cat=c.dataset.cat;
        const h=document.createElement('h2');
        h.textContent=c.dataset.cat;g.appendChild(h);
        groups[c.dataset.cat]=g;cards.appendChild(g);}}
      g.appendChild(c);
    }});
    // counts in group headers, recomputed (server ones went
    // stale the moment cards moved around)
    Object.values(groups).forEach(g=>{{
      const n=g.querySelectorAll('.card').length;
      g.querySelector('h2').textContent=
        g.dataset.cat+' ('+n+')';
    }});
  }}else{{
    document.querySelectorAll('.group').forEach(g=>g.remove());
    sorted([...allCards]).forEach(c=>cards.appendChild(c));
  }}
  applyFilter();
}}
[q,sev,cat,t].forEach(x=>x.addEventListener('input',applyFilter));
[sortBox,groupBox].forEach(x=>x.addEventListener('change',regroup));
document.querySelectorAll('[data-sev-filter]').forEach(chip=>{{
  chip.addEventListener('click',()=>{{
    sev.value=sev.value===chip.dataset.sevFilter
      ?'':chip.dataset.sevFilter;applyFilter();
  }});
}});
$('expand').addEventListener('click',()=>
  allCards.forEach(c=>c.open=true));
$('collapse').addEventListener('click',()=>
  allCards.forEach(c=>c.open=false));
document.querySelectorAll('.copy').forEach(btn=>{{
  btn.addEventListener('click',ev=>{{
    ev.preventDefault();ev.stopPropagation();
    const text=btn.dataset.copy;
    const done=()=>{{btn.textContent='copied';
      setTimeout(()=>btn.textContent='copy path',1200);}};
    if(navigator.clipboard&&navigator.clipboard.writeText){{
      navigator.clipboard.writeText(text).then(done,()=>fallback());
    }}else fallback();
    function fallback(){{
      const ta=document.createElement('textarea');
      ta.value=text;document.body.appendChild(ta);
      ta.select();try{{document.execCommand('copy');done();}}
      catch(e){{btn.textContent='copy failed';}}
      ta.remove();
    }}
  }});
}});
function fromHash(){{
  const id=decodeURIComponent(location.hash.slice(1));
  if(!id)return;
  const el=document.getElementById(id);
  if(!el||!el.classList.contains('card'))return;
  // a filtered-out card can't be scrolled to, clear filters
  q.value='';sev.value='';cat.value='';t.checked=false;
  applyFilter();
  el.open=true;el.classList.add('hl');
  el.scrollIntoView({{block:'start'}});
}}
window.addEventListener('hashchange',fromHash);
document.addEventListener('keydown',ev=>{{
  const tag=(ev.target.tagName||'').toLowerCase();
  const typing=tag==='input'||tag==='select'||tag==='textarea';
  if(ev.key==='/'&&!typing){{ev.preventDefault();q.focus();q.select();}}
  else if(ev.key==='Escape'&&ev.target===q){{
    q.value='';applyFilter();q.blur();
  }}
}});
function setTheme(name){{
  document.documentElement.dataset.theme=name;
  try{{localStorage.setItem('matryoshka-theme',name);}}catch(e){{}}
}}
$('theme').addEventListener('click',()=>setTheme(
  document.documentElement.dataset.theme==='light'
    ?'dark':'light'));
try{{
  const saved=localStorage.getItem('matryoshka-theme');
  if(saved)setTheme(saved);
  else if(window.matchMedia
      &&matchMedia('(prefers-color-scheme: light)').matches)
    setTheme('light');
}}catch(e){{}}
let printState=null;
window.addEventListener('beforeprint',()=>{{
  printState=allCards.map(c=>c.open);
  allCards.forEach(c=>c.open=true);
}});
window.addEventListener('afterprint',()=>{{
  if(printState)allCards.forEach((c,i)=>c.open=printState[i]);
  printState=null;
}});
applyFilter();fromHash();
</script></body></html>"""


# --- dex browsing subcommands -------------------------------------
# everything below just formats what browse.Browser hands back.
# names/strings in an apk are attacker-controlled, so every line
# goes through _clean before it hits the terminal. --json skips
# the formatting and dumps the dicts as-is (json escapes the
# control chars itself).

_BROWSE_COMMANDS = ("classes", "methods", "strings", "search",
                    "class", "show", "decompile", "xrefs")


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


def _render_decompile(info, query):
    if not isinstance(info, dict):
        return _clean(info)
    title = info.get("signature") or info.get("class") or query
    access = _access(info)
    if access and access not in str(title):
        title = f"{access} {title}"
    lines = [_clean(title)]
    skip = {"signature", "decompiled", "methods", "class",
            "class_descriptor", "access", "access_flags",
            "class", "class_descriptor", "name", "proto",
            "descriptor", "instructions"}
    lines += _extras(info, skip)
    lines.append("")
    code = info.get("decompiled")
    lines.append(_clean_block(code) if code else "(no code)")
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
    if cmd == "decompile":
        return _render_decompile(data, args.query)
    return _render_xrefs(data, args.query)


def _browse_main(cmd, argv):
    # browse is imported lazily down below: plain `matryoshka app.apk`
    # shouldn't pay for it, or break if it's missing for some reason
    if cmd in ("classes", "methods", "strings"):
        ap = argparse.ArgumentParser(
            prog=f"matryoshka {cmd}",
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
            prog="matryoshka search",
            description="search classes, methods and strings at once")
        ap.add_argument("target", help="apk, dex, or a directory of dex")
        ap.add_argument("query", help="text to look for")
        ap.add_argument("--limit", type=int, default=100,
                        help="max results per kind (default 100)")
    elif cmd == "class":
        ap = argparse.ArgumentParser(
            prog="matryoshka class",
            description="one class in detail: fields and methods")
        ap.add_argument("target", help="apk, dex, or a directory of dex")
        ap.add_argument("query", help="class name, e.g. com.x.Main")
    elif cmd in ("show", "decompile"):
        ap = argparse.ArgumentParser(
            prog=f"matryoshka {cmd}",
            description="pseudocode for one method, plus its "
                        "callers/callees/strings/fields"
                        if cmd == "show" else
                        "structured pseudocode for one method: "
                        "if/while/switch restored where clear, "
                        "goto fallback where not")
        ap.add_argument("target", help="apk, dex, or a directory of dex")
        ap.add_argument("query", help="method, e.g. com.x.Helper.run")
        ap.add_argument("--proto", metavar="PROTO", default=None,
                        help="disambiguate overloads, "
                             "e.g. '(Ljava/lang/String;)V'")
    else:   # xrefs
        ap = argparse.ArgumentParser(
            prog="matryoshka xrefs",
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
        elif cmd == "decompile":
            data = browser.decompile(args.query, proto=args.proto)
        else:
            data = browser.xrefs(args.query)
    except (DexError, OSError, re.error, ImportError) as e:
        # ambiguous/not-found comes back as DexError with the
        # candidates in the message; clean it, it may quote dex names
        print(f"matryoshka: {_clean(e)}", file=sys.stderr)
        return 1
    try:
        if args.json:
            print(json.dumps(data, indent=2, ensure_ascii=False))
        else:
            print(_render_browse(cmd, data, args))
    except BrokenPipeError:
        return 0
    return 0


_FORMAT_COMMANDS = ("info", "native", "resources", "binary",
                    "ipa", "pcap", "js", "disasm", "funcs", "unpack", "wasm",
                    "asar", "jar", "dotnet", "boot", "sqlite", "go", "pyc",
                    "oci", "lift", "signing")


def _render_diff(data, limit=100):
    lines = [f"{_clean(data['old']['path'])} -> "
             f"{_clean(data['new']['path'])}"]
    man = data.get("manifest") or {}
    if man:
        pkg = man.get("package") or {}
        ver = man.get("version_name") or {}
        code = man.get("version_code") or {}
        lines.append(
            f"package {_clean(pkg.get('old'))} -> "
            f"{_clean(pkg.get('new'))}  version "
            f"{_clean(ver.get('old'))} ({_clean(code.get('old'))})"
            f" -> {_clean(ver.get('new'))} "
            f"({_clean(code.get('new'))})")
    s = data["summary"]
    lines.append(
        "  ".join(f"{k} {v['old']}->{v['new']}"
                  for k, v in s.items()
                  if k in ("classes", "methods", "strings",
                           "exported", "tainted_paths",
                           "native_libs")))
    sim = data["similarity"]
    lines.append(
        f"similarity: classes {sim['classes_jaccard']}, "
        f"methods {sim['methods_jaccard']}, strings "
        f"{sim['strings_jaccard']}, common methods unchanged "
        f"{sim['common_methods_unchanged_pct']}% "
        f"(same shape {sim['common_methods_same_shape_pct']}%)")
    for side in ("old", "new"):
        for w in data[side]["warnings"]:
            lines.append(f"warning ({side}): {_clean(w)}")
    if data["findings"]:
        lines.append("")
        lines.append("look here first:")
        for f in data["findings"][:limit]:
            lines.append(f"  [{_clean(f['severity'])}] "
                         f"{_clean(f['kind'])}: "
                         f"{_clean(f['detail'])}")
    else:
        lines.append("")
        lines.append("nothing loud: no new tainted paths, "
                     "permissions, exported components, hosts "
                     "or native libs")

    def section(title, rows, total, fmt):
        if not total:
            return
        lines.append("")
        lines.append(f"{title} ({total}):")
        for row in rows[:limit]:
            lines.append("  " + fmt(row))
        if total > min(limit, len(rows)):
            lines.append(f"  ... and {total - min(limit, len(rows))}"
                         " more, --json/--limit for all")

    if man:
        section("new permissions",
                man["permissions"]["added"],
                man["permissions"]["added_total"], _clean)
        section("removed permissions",
                man["permissions"]["removed"],
                man["permissions"]["removed_total"], _clean)
        comps = man.get("components")
        if comps:
            section(
                "new components", comps["added"],
                comps["added_total"],
                lambda c: f"{_clean(c['tag'])} {_clean(c['name'])}"
                          + (" [exported]" if c["exported"]
                             else ""))
            section(
                "changed components", comps["changed"],
                comps["changed_total"],
                lambda c: f"{_clean(c['tag'])} {_clean(c['name'])}"
                          f" {_clean(c['changed'])}")
        if man.get("application_changed"):
            lines.append("")
            lines.append("application flags changed: "
                         + _clean(man["application_changed"]))
    p = data["paths"]
    section("new paths", p["new"], p["new_total"],
            lambda r: f"[{r['severity']}] "
                      f"{'TAINTED' if r['tainted'] else 'reachable'}"
                      f" {r['category']}: {_clean(r['entry'])}"
                      f" -> {_clean(r['sink'])}")
    section("paths that became tainted", p["escalated"],
            p["escalated_total"],
            lambda r: f"[{r['severity']}] {_clean(r['entry'])}"
                      f" -> {_clean(r['sink'])}")
    section("removed paths", p["removed"], p["removed_total"],
            lambda r: f"[{r['severity']}] {_clean(r['entry'])}"
                      f" -> {_clean(r['sink'])}")
    m = data["methods"]
    lines.append("")
    lines.append(
        f"methods: +{m['added_total']} -{m['removed_total']}, "
        f"{m['common']} common, {m['unchanged']} unchanged, "
        f"{m['changed_total']} changed "
        f"({m['changed_same_shape']} same shape, operands/"
        f"registers only), {m['possible_renames_total']} "
        "possible renames")
    section("possible renames/moves", m["possible_renames"],
            m["possible_renames_total"],
            lambda r: f"{_clean(r['old'])} -> {_clean(r['new'])}")
    section("changed methods (real rewrites first)",
            sorted(m["changed"],
                   key=lambda r: (r["same_shape"], r["method"])),
            m["changed_total"],
            lambda r: f"{_clean(r['method'])}{_clean(r['proto'])}"
                      f" insns {r['insns_old']}->{r['insns_new']}"
                      + (" same-shape" if r["same_shape"] else ""))
    c = data["classes"]
    section("new classes", c["added"], c["added_total"], _clean)
    section("removed classes", c["removed"], c["removed_total"],
            _clean)
    st = data["strings"]
    inter = st["added_interesting"]
    section("new hosts", inter["hosts"], inter["hosts_total"],
            _clean)
    section("new urls", inter["urls"], inter["urls_total"],
            _clean)
    lines.append("")
    lines.append(f"strings: +{st['added_total']} "
                 f"-{st['removed_total']}, {st['common']} common")
    nat = data["native"]
    section("new native libs", nat["added"], nat["added_total"],
            _clean)
    section("changed native libs", nat["changed"],
            nat["changed_total"],
            lambda r: f"{_clean(r['path'])} "
                      f"{r['size_old']}->{r['size_new']}b "
                      f"exports +{len(r['exports_added'])}"
                      f"/-{len(r['exports_removed'])}")
    f = data["files"]
    if f["added_total"] or f["removed_total"] or f["changed_total"]:
        lines.append("")
        lines.append(f"files: +{f['added_total']} "
                     f"-{f['removed_total']}, "
                     f"{f['changed_total']} changed "
                     f"{_clean(f['changed_by_kind'])}, "
                     f"{f['unchanged']} unchanged")
    lines.append("")
    lines.append("changed = bytecode differs; same-shape means "
                 "only registers/literals moved. renames are "
                 "guesses. a new path is a reading order, "
                 "not proof.")
    return "\n".join(lines)


def _diff_main(argv):
    ap = argparse.ArgumentParser(
        prog="matryoshka diff",
        description="old vs new apk/dex: new permissions, "
                    "exported components, tainted paths, "
                    "hosts, native libs, changed methods")
    ap.add_argument("old", help="old apk/aab/dex/dir")
    ap.add_argument("new", help="new apk/aab/dex/dir")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--limit", type=int, default=100,
                    help="max rows per section (default 100)")
    ap.add_argument("--fail-on-new", choices=list(SEVERITY_RANK),
                    metavar="SEV",
                    help="exit 2 if a new/escalated tainted path "
                         "is at/above this severity, for ci")
    args = ap.parse_args(argv)
    if args.limit < 0:
        ap.error("--limit must be >= 0")
    try:
        from .diff import diff_targets
        data = diff_targets(args.old, args.new,
                            limit=args.limit or 100)
    except (DexError, OSError) as e:
        print(f"matryoshka: {_clean(e)}", file=sys.stderr)
        return 1
    try:
        if args.json:
            print(json.dumps(data, indent=2, ensure_ascii=False,
                             default=str))
        else:
            print(_render_diff(data, args.limit or 100))
    except BrokenPipeError:
        return 0
    if args.fail_on_new:
        floor = SEVERITY_RANK[args.fail_on_new]
        rows = data["paths"]["new"] + data["paths"]["escalated"]
        # totals can exceed the capped lists; findings carry
        # every new tainted path, check those instead
        loud = [f for f in data["findings"]
                if f["kind"] in ("new tainted path",
                                 "path became tainted")
                and SEVERITY_RANK.get(f["severity"], 0) >= floor]
        if loud or any(r["tainted"] and
                       SEVERITY_RANK.get(r["severity"], 0) >= floor
                       for r in rows):
            return 2
    return 0


def _render_disasm(data):
    lines = [f"{_clean(data.get('name'))}  {_clean(data.get('arch'))}"]
    if data.get("symbol"):
        lines[0] += f"  {_clean(data['symbol'])}"
    for w in data.get("warnings") or []:
        lines.append(f"warning: {_clean(w)}")
    cfg = data.get("cfg")
    if not cfg:
        for ins in data.get("instructions") or []:
            if ins.get("symbol"):
                lines.append(f"{_clean(ins['symbol'])}:")
            lines.append(f"  {ins['addr']:#x}:  {ins['bytes']:<24} "
                         f"{_clean(ins['text'])}")
        return "\n".join(lines)
    st = cfg.get("stats") or {}
    big = st.get("largest_block") or {}
    lines.append(
        f"cfg: {st.get('blocks')} blocks, {st.get('edges')} edges, "
        f"{st.get('instructions')} insns, largest block "
        f"{big.get('id')} ({big.get('instructions')} insns), "
        f"{st.get('branches')} branches, {st.get('calls')} calls, "
        f"{st.get('rets')} rets")
    by_addr = {i["addr"]: i for i in data.get("instructions") or []}
    out_edges = {}
    for e in cfg.get("edges") or []:
        out_edges.setdefault(e["from"], []).append(e)
    for block in cfg.get("blocks") or []:
        head = (f"block {block['id']}  {block['start']:#x}-"
                f"{block['end']:#x}  {block['instructions']} insns")
        if block.get("symbol"):
            head += f"  {_clean(block['symbol'])}"
        lines.append(head)
        for addr in block["addrs"]:
            ins = by_addr.get(addr)
            if ins:
                lines.append(f"  {ins['addr']:#x}:  "
                             f"{ins['bytes']:<24} "
                             f"{_clean(ins['text'])}")
        for e in out_edges.get(block["id"], []):
            if e["to"] is not None:
                where = f"block {e['to']}"
            elif e["target"] is not None:
                where = f"{e['target']:#x} (outside window)"
            else:
                where = "? (indirect)"
            lines.append(f"  -> {where}  [{e['kind']}]")
    lines.append("linear-scan cfg, not control-flow recovery: "
                 "indirect targets and code outside the window "
                 "are not followed")
    return "\n".join(lines)


def _render_pcap_deep(data, limit=100):
    lines = [f"{_clean(data.get('name'))}: {data.get('packets')} packets, "
             f"{data.get('bytes')} bytes, "
             f"{data.get('flows_total')} flows"]
    protos = data.get("protocols") or {}
    if protos:
        lines.append("protocols: " + ", ".join(
            f"{k}={v}" for k, v in list(protos.items())[:12]))
    for f in (data.get("flows") or [])[:20]:
        ep = f.get("endpoints") or {}
        pk = f.get("packets") or {}
        by = f.get("bytes") or {}
        lines.append(
            f"  {_clean(f.get('protocol'))} {_clean(ep.get('a'))} <-> "
            f"{_clean(ep.get('b'))} {_clean(f.get('app_protocol') or '')} "
            f"{_clean(f.get('state') or '')} "
            f"pkts={pk.get('a_to_b', 0) + pk.get('b_to_a', 0)} "
            f"bytes={by.get('a_to_b', 0) + by.get('b_to_a', 0)}")
    for t in (data.get("tls") or [])[:limit]:
        ch = t.get("client_hello") or {}
        if ch.get("sni"):
            lines.append(f"tls sni {_clean(ch['sni'])} "
                         f"alpn={_clean(ch.get('alpn'))}")
        for cert in t.get("certificates") or []:
            lines.append(f"  cert cn={_clean(cert.get('cn'))} "
                         f"san={_clean(cert.get('san'))} "
                         f"until={_clean(cert.get('not_after'))}")
    for h in (data.get("http") or [])[:limit]:
        if h.get("method"):
            lines.append(f"http {_clean(h['method'])} "
                         f"{_clean(h.get('host'))}{_clean(h.get('path'))}")
        elif h.get("status"):
            lines.append(f"http {h['status']} {_clean(h.get('reason'))}")
    for h in (data.get("http2") or [])[:limit]:
        for st in h.get("streams") or []:
            hdrs = st.get("pseudo_headers") or {}
            lines.append(f"h2 stream {st.get('id')} "
                         f"{_clean(hdrs.get(':method'))} "
                         f"{_clean(hdrs.get(':authority'))}"
                         f"{_clean(hdrs.get(':path'))} "
                         f"{_clean(hdrs.get(':status'))}")
    dns = data.get("dns") or {}
    for d in (dns.get("domains") or [])[:limit]:
        mark = " TUNNEL?" if (d.get("tunnel_score") or 0) >= 50 else ""
        lines.append(f"dns {_clean(d.get('domain'))} "
                     f"queries={d.get('queries')} "
                     f"score={d.get('tunnel_score')}{mark}")
    for f in data.get("findings") or []:
        lines.append(f"[{_clean(f.get('severity'))}] "
                     f"{_clean(f.get('kind'))}: {_clean(f.get('detail'))}")
    for w in data.get("warnings") or []:
        lines.append(f"warning: {_clean(w)}")
    return "\n".join(lines)


def _render_funcs(data, limit=100):
    st = data.get("stats") or {}
    lines = [f"{_clean(data.get('name'))}  {_clean(data.get('arch'))}  "
             f"{st.get('functions')} functions "
             f"({st.get('discovered')} discovered, "
             f"{st.get('symbol')} from symbols), "
             f"{st.get('calls')} call sites, "
             f"{st.get('imports')} imports, "
             f"{st.get('string_xrefs')} string xrefs"]
    for w in data.get("warnings") or []:
        lines.append(f"warning: {_clean(w)}")
    for f in (data.get("functions") or [])[:limit]:
        calls = ", ".join(_clean(c.get("name") or hex(c["addr"]))
                          for c in (f.get("calls") or [])[:6])
        lines.append(f"{f['addr']:#x}  {_clean(f.get('name'))}  "
                     f"size={f.get('size')} {f.get('source')} "
                     f"callers={len(f.get('callers') or [])} "
                     f"strings={len(f.get('strings') or [])}"
                     + (f"  -> {calls}" if calls else ""))
    imps = data.get("imports") or []
    if imps:
        lines.append("top imports: " + ", ".join(
            f"{_clean(i.get('name'))} x{i.get('calls')}"
            for i in imps[:15]))
    return "\n".join(lines)


def _render_unpack(node, limit=200):
    lines = []
    def walk(n, depth, prefix):
        if len(lines) >= limit:
            return
        mark = " [truncated]" if n.get("truncated") else ""
        lines.append(f"{prefix}{_clean(n.get('name'))}  "
                     f"{_clean(n.get('format'))} {n.get('size')}b "
                     f"entropy={n.get('entropy')}{mark}")
        for f in n.get("findings") or []:
            if isinstance(f, dict):
                # findings carry different keys per kind (name for
                # traversal, offset+format for carved, detail for
                # limits); show whatever is actually there
                detail = f.get("detail") or f.get("name") or ""
                if f.get("offset") is not None:
                    detail = (f"{_clean(f.get('format'))} "
                              f"@ {f['offset']:#x} {detail}").strip()
                lines.append(f"{prefix}  ! {_clean(f.get('kind'))}"
                             + (f": {_clean(detail)}" if detail
                                else ""))
        if n.get("error"):
            lines.append(f"{prefix}  error: {_clean(n['error'])}")
        for c in n.get("children") or []:
            walk(c, depth + 1, prefix + "  ")
    walk(node, 0, "")
    if len(lines) >= limit:
        lines.append("... --limit for more, --json for all")
    return "\n".join(lines)


def _render_wasm(data, limit=100):
    c = data.get("counts") or {}
    lines = [f"{_clean(data.get('name'))}  wasm v{data.get('version')} "
             f"{data.get('size')}b  {c.get('functions')} funcs, "
             f"{c.get('imports')} imports, {c.get('exports')} exports, "
             f"{'stripped' if data.get('stripped') else 'names shipped'}"]
    if data.get("module_name"):
        lines.append(f"module: {_clean(data['module_name'])}")
    for w in data.get("warnings") or []:
        lines.append(f"warning: {_clean(w)}")
    if data.get("error"):
        lines.append(f"error: {_clean(data['error'])} (partial parse)")
    for i in (data.get("imports") or [])[:limit]:
        lines.append(f"import {_clean(i['module'])}."
                     f"{_clean(i['name'])} ({i['kind']})")
    for e in (data.get("exports") or [])[:limit]:
        lines.append(f"export {_clean(e['name'])} "
                     f"({e['kind']} {e['index']})")
    for u in (data.get("urls") or [])[:limit]:
        lines.append(f"url {_clean(u)}")
    for f in data.get("findings") or []:
        lines.append(f"[{_clean(f.get('severity'))}] "
                     f"{_clean(f.get('kind'))}: {_clean(f.get('detail'))}")
    return "\n".join(lines)


def _render_asar(data, limit=100):
    c = data.get("counts") or {}
    pkg = data.get("package") or {}
    lines = [f"{_clean(data.get('name'))}  asar {data.get('size')}b  "
             f"{c.get('files')} files, {c.get('dirs')} dirs, "
             f"{c.get('unpacked')} unpacked, "
             f"{c.get('native_modules')} native"]
    if pkg:
        lines.append(
            f"package: {_clean(pkg.get('name'))} "
            f"{_clean(pkg.get('version'))}  main="
            f"{_clean(pkg.get('main'))}"
            + ("" if pkg.get("main_exists") else " (missing!)")
            + f"  deps={pkg.get('dependency_count')}")
    integ = data.get("integrity") or {}
    if integ:
        lines.append(
            f"integrity: {integ.get('ok')}/{integ.get('checked')} "
            f"sha256 ok, {integ.get('mismatch_total')} mismatch, "
            f"{integ.get('no_integrity')} without hashes")
    el = data.get("electron") or {}
    if el:
        lines.append(
            f"scanned {el.get('scanned_files')} js/html "
            f"({el.get('scanned_bytes')}b, "
            f"{el.get('skipped_files')} skipped), "
            f"{el.get('browser_windows')} BrowserWindow(s)")
        for wp in (el.get("web_preferences") or [])[:limit]:
            settings = ", ".join(
                f"{k}={_clean(v)}"
                for k, v in (wp.get("settings") or {}).items())
            lines.append(f"webPreferences {_clean(wp.get('file'))}"
                         f":{wp.get('line')}  {settings}")
        for verb, channels in (el.get("ipc") or {}).items():
            lines.append(f"ipc {_clean(verb)}: "
                         + ", ".join(_clean(ch)
                                     for ch in channels[:20]))
        for b in (el.get("context_bridge") or [])[:limit]:
            lines.append(f"contextBridge {_clean(b.get('key'))} "
                         f"({_clean(b.get('file'))}:{b.get('line')})")
    for w in data.get("warnings") or []:
        lines.append(f"warning: {_clean(w)}")
    for f in (data.get("findings") or [])[:limit]:
        where = ""
        if f.get("file"):
            where = f"  {_clean(f['file'])}"
            if f.get("line"):
                where += f":{f['line']}"
        lines.append(f"[{_clean(f.get('severity'))}] "
                     f"{_clean(f.get('kind'))}: "
                     f"{_clean(f.get('detail'))}{where}")
    lines.append("regex scan over masked js, not an ast: values "
                 "built from variables are reported, not resolved; "
                 "a missing setting is not flagged, defaults "
                 "changed across electron versions")
    return "\n".join(lines)


def _render_jar(data, limit=100):
    c = data.get("counts") or {}
    lines = [f"{_clean(data.get('name'))}  {_clean(data.get('kind'))} "
             f"{data.get('size')}b  {c.get('classes')} classes, "
             f"{c.get('methods')} methods, {c.get('entries')} "
             f"entries, {c.get('nested_archives')} nested jars"]
    if data.get("main_class") or data.get("start_class"):
        lines.append(
            f"main={_clean(data.get('main_class'))} "
            f"start={_clean(data.get('start_class'))} "
            f"signed={data.get('signed')}")
    if data.get("java_versions"):
        lines.append("java: " + ", ".join(
            f"{k} x{v}" for k, v in data["java_versions"].items()))
    for w in data.get("warnings") or []:
        lines.append(f"warning: {_clean(w)}")
    if data.get("error"):
        lines.append(f"error: {_clean(data['error'])}")
    for e in (data.get("entries") or [])[:limit]:
        lines.append(f"entry ({_clean(e['kind'])}): "
                     f"{_clean(e['method'])}")
    for e in (data.get("endpoints") or [])[:limit]:
        lines.append(f"endpoint {_clean(e['method'])} "
                     f"{_clean(e['path'])} -> "
                     f"{_clean(e['handler'])} "
                     f"({_clean(e['via'])})")
    for row in (data.get("paths") or [])[:limit]:
        mark = "TAINTED" if row["tainted"] else "reachable"
        where = f" line {row['line']}" if row.get("line") else ""
        lines.append("")
        lines.append(f"[{row['severity']}] {mark} "
                     f"{row['category']}: {_clean(row['sink'])}"
                     f"{where}")
        lines.append(f"  entry ({_clean(row['entry_kind'])}): "
                     + " -> ".join(_clean(x)
                                   for x in row["path"]))
        if row["sources"]:
            lines.append("  data from: "
                         + ", ".join(_clean(x)
                                     for x in row["sources"]))
        elif row["constant"]:
            lines.append("  argument looks constant")
        elif row["from_params"]:
            lines.append("  data from: caller argument(s) "
                         + ", ".join(str(i)
                                     for i in row["from_params"])
                         + " of the holder, upstream not tainted")
    if data.get("unreachable_total"):
        lines.append("")
        lines.append("dangerous calls no entry reaches "
                     f"({data['unreachable_total']}, probably "
                     "library/dead):")
        for row in (data.get("unreachable_sinks") or [])[:limit]:
            lines.append(f"  [{row['severity']}] "
                         f"{_clean(row['sink'])} in "
                         f"{_clean(row['holder'])}")
    for d in (data.get("dependencies") or [])[:limit]:
        lines.append(f"dep {_clean(d.get('group'))}:"
                     f"{_clean(d.get('artifact'))}:"
                     f"{_clean(d.get('version'))}")
    for n in (data.get("nested") or [])[:limit]:
        lines.append(f"nested {_clean(n['path'])} {n['size']}b")
    for u in (data.get("urls") or [])[:limit]:
        lines.append(f"url {_clean(u)}")
    for f in (data.get("findings") or [])[:limit]:
        lines.append(f"[{_clean(f.get('severity'))}] "
                     f"{_clean(f.get('kind'))}: "
                     f"{_clean(f.get('detail'))}")
    lines.append("may-analysis over the operand stack, not "
                 "proof: reflection/indirect calls are counted "
                 "in --json blind_spots, array elements share one "
                 "taint union, annotation routes are name-matched")
    return "\n".join(lines)


def _render_dotnet(data, limit=100):
    c = data.get("counts") or {}
    asm = data.get("assembly") or {}
    lines = [f"{_clean(data.get('name'))}  dotnet "
             f"{data.get('size')}b  {c.get('types')} types, "
             f"{c.get('methods')} methods, "
             f"{c.get('pinvokes')} pinvokes, "
             f"{c.get('user_strings')} user strings"]
    if asm:
        lines.append(f"assembly {_clean(asm.get('name'))} "
                     f"{_clean(asm.get('version'))}  "
                     f"runtime {_clean(data.get('runtime'))}  "
                     f"entry={_clean(data.get('entry_point'))}  "
                     f"signed={data.get('strong_name_signed')}")
    for w in data.get("warnings") or []:
        lines.append(f"warning: {_clean(w)}")
    for row in (data.get("paths") or [])[:limit]:
        lines.append("")
        lines.append(f"[{row['severity']}] reachable "
                     f"{row['category']}: {_clean(row['sink'])} "
                     f"(il+{row['il_offset']})")
        lines.append(f"  entry ({_clean(row['entry_kind'])}): "
                     + " -> ".join(_clean(x)
                                   for x in row["path"]))
        if row.get("strings"):
            lines.append("  strings in holder: "
                         + ", ".join(_clean(x)
                                     for x in row["strings"]))
    if data.get("unreachable_sinks"):
        lines.append("")
        lines.append("dangerous calls no entry reaches "
                     f"({len(data['unreachable_sinks'])}, "
                     "probably library/dead):")
        for row in data["unreachable_sinks"][:limit]:
            lines.append(f"  [{row['severity']}] "
                         f"{_clean(row['sink'])} in "
                         f"{_clean(row['holder'])}")
    for pv in (data.get("pinvokes") or [])[:limit]:
        lines.append(f"pinvoke {_clean(pv.get('dll'))}!"
                     f"{_clean(pv.get('import'))}")
    for ref in (data.get("assembly_refs") or [])[:limit]:
        lines.append(f"ref {_clean(ref.get('name'))} "
                     f"{_clean(ref.get('version'))}")
    for u in (data.get("urls") or [])[:limit]:
        lines.append(f"url {_clean(u)}")
    for f in (data.get("findings") or [])[:limit]:
        lines.append(f"[{_clean(f.get('severity'))}] "
                     f"{_clean(f.get('kind'))}: "
                     f"{_clean(f.get('detail'))}")
    lines.append("token-level il walk, not a decompiler and "
                 "not taint: reachable means an entry can call "
                 "it, reflection/dynamic/native are blind spots "
                 "in --json")
    return "\n".join(lines)


def _render_boot(data, limit=100):
    h = data.get("header") or {}
    lines = [f"{_clean(data.get('name'))}  {_clean(data.get('kind'))} "
             f"{data.get('size')}b  header v{h.get('header_version')}"]
    if h.get("board"):
        lines.append(f"board {_clean(h['board'])}")
    if h.get("os_version"):
        lines.append(f"os {_clean(h['os_version'].get('version'))} "
                     f"patch {_clean(h['os_version'].get('patch_level'))}")
    if data.get("cmdline"):
        lines.append(f"cmdline {_clean(data['cmdline'])[:300]}")
    for w in data.get("warnings") or []:
        lines.append(f"warning: {_clean(w)}")
    for sec in (data.get("sections") or [])[:limit]:
        lines.append(f"{_clean(sec['name'])} @{sec['offset']:#x} "
                     f"{sec['size']}b {_clean(sec['format'])}"
                     + (" TRUNCATED" if sec.get("truncated")
                        else ""))
        rd = sec.get("ramdisk") or {}
        if rd.get("entry_count"):
            lines.append(f"  ramdisk {rd['entry_count']} entries, "
                         f"{rd.get('rc_files')} .rc, init: "
                         + ", ".join(_clean(x) for x in
                                     rd.get("init_files") or []))
            for k, v in (rd.get("props") or {}).items():
                lines.append(f"  {_clean(k)}={_clean(v)}")
    for e in (data.get("ramdisk_table") or [])[:limit]:
        lines.append(f"ramdisk table {_clean(e['name'])} "
                     f"{_clean(e['type'])} {e['size']}b "
                     f"@{e['offset']:#x}")
    bc = (data.get("bootconfig") or {}).get("params") or {}
    for k, v in list(bc.items())[:limit]:
        lines.append(f"bootconfig {_clean(k)}={_clean(v)}")
    for d in (data.get("descriptors") or [])[:limit]:
        lines.append(f"descriptor {_clean(d.get('kind'))} "
                     f"{_clean(d.get('partition') or d.get('key') or '')} "
                     f"{_clean(d.get('cmdline') or d.get('value') or '')}")
    foot = data.get("avb_footer")
    if foot:
        lines.append(f"avb footer v{_clean(foot['version'])} "
                     f"vbmeta @{foot['vbmeta_offset']} "
                     f"{foot['vbmeta_size']}b (not verified)")
    for f in (data.get("findings") or [])[:limit]:
        lines.append(f"[{_clean(f.get('severity'))}] "
                     f"{_clean(f.get('kind'))}: "
                     f"{_clean(f.get('detail'))}")
    lines.append(_clean(data.get("note") or ""))
    return "\n".join(lines)


def _render_sqlite(data, limit=100):
    h = data.get("header") or {}
    c = data.get("counts") or {}
    lines = [f"{_clean(data.get('name'))}  sqlite {data.get('size')}b  "
             f"{c.get('tables')} tables, {c.get('rows_total')} rows, "
             f"{h.get('pages')} pages x {h.get('page_size')}b, "
             f"{_clean(h.get('encoding'))}"]
    if h.get("user_version") or h.get("application_id"):
        lines.append(f"user_version={h.get('user_version')} "
                     f"application_id={h.get('application_id')}")
    for w in data.get("warnings") or []:
        lines.append(f"warning: {_clean(w)}")
    for t in (data.get("tables") or [])[:limit]:
        sens = ("  sensitive: " + ", ".join(t["sensitive_columns"])
                if t.get("sensitive_columns") else "")
        lines.append(f"table {_clean(t['name'])} rows={t['rows']} "
                     f"cols={', '.join(_clean(x) for x in t['columns'])}"
                     f"{_clean(sens)}")
    if data.get("views"):
        lines.append("views: " + ", ".join(
            _clean(v) for v in data["views"][:limit]))
    if data.get("indexes"):
        lines.append("indexes: " + ", ".join(
            _clean(i["name"]) for i in data["indexes"][:limit]))
    st = data.get("sampled_text") or {}
    if st.get("hosts"):
        lines.append("hosts in sampled cells: " + ", ".join(
            f"{_clean(k)} x{v}" for k, v in
            list(st["hosts"].items())[:limit]))
    wal = data.get("wal")
    if wal:
        lines.append(f"wal {wal.get('size')}b {wal.get('frames')} "
                     f"frames {wal.get('commits')} commits "
                     "(overlaid, newest wins)")
    for f in (data.get("findings") or [])[:limit]:
        lines.append(f"[{_clean(f.get('severity'))}] "
                     f"{_clean(f.get('kind'))}: "
                     f"{_clean(f.get('detail'))}")
    lines.append(_clean(data.get("note") or ""))
    return "\n".join(lines)


def _render_go(data, limit=100):
    bi = data.get("buildinfo") or {}
    c = data.get("counts") or {}
    lines = [f"{_clean(data.get('name'))}  go "
             f"{_clean(bi.get('go_version') or '?')}  "
             f"{_clean(data.get('container'))} {data.get('size')}b  "
             f"{c.get('functions')} functions, "
             f"{c.get('packages')} packages, "
             f"{c.get('deps')} deps"]
    if bi.get("path"):
        lines.append(f"path {_clean(bi['path'])}")
    mod = bi.get("module") or {}
    if mod:
        lines.append(f"module {_clean(mod.get('path'))} "
                     f"{_clean(mod.get('version'))}")
    settings = bi.get("build_settings") or {}
    if settings:
        lines.append("build " + " ".join(
            f"{_clean(k)}={_clean(v)}"
            for k, v in list(settings.items())[:limit]))
    for w in data.get("warnings") or []:
        lines.append(f"warning: {_clean(w)}")
    for f in (data.get("main_functions") or [])[:limit]:
        lines.append(f"main {_clean(f['name'])} "
                     f"@{f['entry']:#x} {f.get('size')}b")
    for p in (data.get("top_packages") or [])[:limit]:
        lines.append(f"pkg {_clean(p['package'])} "
                     f"{p['functions']} funcs")
    for d in (bi.get("deps") or [])[:limit]:
        lines.append(f"dep {_clean(d['path'])} "
                     f"{_clean(d['version'])}"
                     + (f" => {_clean(d['replaced_by'])}"
                        if d.get("replaced_by") else ""))
    for f in (data.get("findings") or [])[:limit]:
        lines.append(f"[{_clean(f.get('severity'))}] "
                     f"{_clean(f.get('kind'))}: "
                     f"{_clean(f.get('detail'))}")
    lines.append(_clean(data.get("note") or ""))
    return "\n".join(lines)


def _render_pyc(data, limit=100):
    c = data.get("counts") or {}
    if data.get("kind") == "zipapp":
        lines = [f"{_clean(data.get('name'))}  zipapp "
                 f"{data.get('size')}b  {c.get('pyc')} pyc, "
                 f"{c.get('py')} py, "
                 f"{c.get('code_objects')} code objects, "
                 f"__main__ {'yes' if data.get('has_main') else 'no'}"]
        for m in (data.get("modules") or [])[:limit]:
            lines.append(f"module {_clean(m['path'])} "
                         f"py{_clean(m['python'])} "
                         f"{m['code_objects']} code objects")
    else:
        h = data.get("header") or {}
        lines = [f"{_clean(data.get('name'))}  pyc "
                 f"python {_clean(h.get('python'))} "
                 f"{data.get('size')}b  "
                 f"{c.get('code_objects')} code objects, "
                 f"{c.get('string_consts')} string consts"]
        lines.append("hash-based" if h.get("hash_based")
                     else f"source mtime {h.get('source_mtime')} "
                          f"size {h.get('source_size')}")
        for code in (data.get("code_objects") or [])[:limit]:
            lines.append(
                f"code {_clean(code['qualname'])} "
                f"{_clean(code['filename'])}:"
                f"{code['firstlineno']} "
                f"{code['bytecode_size']}b bytecode"
                + (f" [{', '.join(code['flags'])}]"
                   if code.get("flags") else ""))
        if data.get("hosts"):
            lines.append("hosts: " + ", ".join(
                f"{_clean(k)} x{v}" for k, v in
                list(data["hosts"].items())[:limit]))
    for w in data.get("warnings") or []:
        lines.append(f"warning: {_clean(w)}")
    for f in (data.get("findings") or [])[:limit]:
        lines.append(f"[{_clean(f.get('severity'))}] "
                     f"{_clean(f.get('kind'))}: "
                     f"{_clean(f.get('detail'))}")
    lines.append(_clean(data.get("note") or ""))
    return "\n".join(lines)


def _render_oci(data, limit=100):
    c = data.get("counts") or {}
    lines = [f"{_clean(data.get('name'))}  "
             f"{_clean(data.get('kind'))} {data.get('size')}b  "
             f"{c.get('images')} images, {c.get('layers')} layers"]
    for image in (data.get("images") or [])[:limit]:
        if image.get("repo_tags"):
            lines.append("tags " + ", ".join(
                _clean(t) for t in image["repo_tags"]))
        cfg = image.get("config") or {}
        if cfg:
            lines.append(
                f"{_clean(cfg.get('os'))}/"
                f"{_clean(cfg.get('architecture'))} "
                f"user={_clean(cfg.get('user'))} "
                f"entrypoint={_clean(cfg.get('entrypoint'))} "
                f"cmd={_clean(cfg.get('cmd'))}")
            if cfg.get("exposed_ports"):
                lines.append("ports " + ", ".join(
                    _clean(p) for p in cfg["exposed_ports"]))
            for env in (cfg.get("env") or [])[:limit]:
                lines.append(f"env {_clean(env)}")
        for layer in (image.get("layers") or [])[:limit]:
            lines.append(
                f"layer {_clean(layer['name'])} "
                f"{layer['entries']} entries, "
                f"{layer['files']} files, "
                f"{layer['total_file_bytes']}b"
                + (" diff_id ok" if layer.get("diff_id_match")
                   else ""))
            for key in ("setuid", "sensitive", "whiteouts",
                        "tmp_executables"):
                for item in (layer.get(key) or [])[:limit]:
                    path = item["path"] if isinstance(
                        item, dict) else item
                    lines.append(f"  {key} {_clean(path)}")
    for w in data.get("warnings") or []:
        lines.append(f"warning: {_clean(w)}")
    for f in (data.get("findings") or [])[:limit]:
        lines.append(f"[{_clean(f.get('severity'))}] "
                     f"{_clean(f.get('kind'))}: "
                     f"{_clean(f.get('detail'))}")
    lines.append(_clean(data.get("note") or ""))
    return "\n".join(lines)


def _render_signing(data, limit=100):
    schemes = ", ".join(data.get("schemes") or []) or "none"
    lines = [f"{_clean(data.get('name'))}  signing: {schemes}"]
    if data.get("error"):
        lines.append(f"error: {_clean(data['error'])}")
    block = data.get("signing_block") or {}
    if block.get("present"):
        pairs = ", ".join(
            f"{_clean(p['name'])} {p['size']}b"
            for p in (block.get("pairs") or [])[:limit])
        lines.append(f"signing block @{block.get('offset')} "
                     f"{block.get('size')}b: {pairs}")
    v1 = data.get("v1") or {}
    for sf in (v1.get("signature_files") or [])[:limit]:
        claimed = sf.get("x_android_apk_signed")
        lines.append(f"v1 {_clean(sf['name'])} {sf['size']}b"
                     + (f" X-Android-APK-Signed: "
                        f"{_clean(claimed)}" if claimed else ""))
    for signer in (data.get("signers") or [])[:limit]:
        bits = [signer["scheme"]]
        if signer.get("min_sdk") is not None:
            bits.append(f"sdk {signer['min_sdk']}-"
                        f"{signer['max_sdk']}")
        for d in signer.get("digests") or []:
            bits.append(f"digest {_clean(d['algorithm'])} "
                        f"{_clean(d['digest'][:16])}...")
        for s in signer.get("signatures") or []:
            bits.append(f"sig {_clean(s['algorithm'])} "
                        f"{s['size']}b")
        lines.append("signer " + ", ".join(bits))
    for cert in (data.get("certificates") or [])[:limit]:
        if cert.get("error"):
            lines.append(f"cert unparsed: "
                         f"{_clean(cert['error'])} "
                         f"sha256={_clean(cert.get('sha256'))}")
            continue
        key = cert.get("public_key") or {}
        key_bits = _clean(key.get("algorithm"))
        if key.get("rsa_bits"):
            key_bits += f" {key['rsa_bits']}"
        if key.get("curve"):
            key_bits += f" {_clean(key['curve'])}"
        lines.append(
            f"cert [{', '.join(cert.get('schemes') or [])}] "
            f"{_clean(cert.get('subject'))}")
        lines.append(
            f"  sha256 {_clean(cert.get('sha256'))}")
        lines.append(
            f"  sha1 {_clean(cert.get('sha1'))}  "
            f"serial {_clean(cert.get('serial'))}  {key_bits}  "
            f"{_clean(cert.get('not_before'))} .. "
            f"{_clean(cert.get('not_after'))}"
            + ("  DEBUG" if cert.get("debug") else "")
            + ("  EXPIRED" if cert.get("expired") else ""))
    idsig = data.get("v4_idsig") or {}
    if idsig.get("present"):
        lines.append(f"v4 idsig beside it: "
                     f"{_clean(idsig.get('name'))} "
                     f"{idsig.get('size')}b (not parsed)")
    for w in data.get("warnings") or []:
        lines.append(f"warning: {_clean(w)}")
    for f in (data.get("findings") or [])[:limit]:
        lines.append(f"[{_clean(f.get('severity'))}] "
                     f"{_clean(f.get('kind'))}: "
                     f"{_clean(f.get('detail'))}")
    lines.append(_clean(data.get("note") or ""))
    return "\n".join(lines)


def _render_lift(data):
    if not isinstance(data, dict):
        return _clean(data)
    lines = []
    st = data.get("stats") or {}
    if st:
        lines.append(
            f"{_clean(data.get('name'))}  {_clean(data.get('arch'))}  "
            f"{st.get('lifted')}/{st.get('instructions')} lifted, "
            f"{st.get('asm_fallback')} asm fallback "
            f"({st.get('coverage_pct')}%)"
            + (f", {data['strings_extracted']} strings extracted"
               if data.get("strings_extracted") else ""))
        lines.append("")
    code = data.get("pseudocode")
    lines.append(_clean_block(code) if code else "(no code)")
    return "\n".join(lines)


def _format_main(cmd, argv):
    ap = argparse.ArgumentParser(prog=f"matryoshka {cmd}")
    ap.add_argument("target")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--pattern", default=None,
                    help="native: only strings matching this")
    ap.add_argument("--limit", type=int, default=100)
    ap.add_argument("--symbol", default=None,
                    help="disasm/lift: symbol to start at, e.g. JNI_OnLoad")
    ap.add_argument("--addr", default=None,
                    help="disasm/lift: virtual address to start at (0x.. ok)")
    ap.add_argument("--offset", default=None,
                    help="disasm: file offset to start at (0x.. ok)")
    ap.add_argument("--count", type=int, default=None,
                    help="disasm/lift: instructions (default 64, "
                         "lift 512)")
    ap.add_argument("--arch", default=None,
                    help="disasm: arm64 or x86_64 (raw code needs it)")
    ap.add_argument("--lib", default=None,
                    help="disasm/lift/funcs: which .so in an apk, "
                         "substring")
    ap.add_argument("--cfg", action="store_true",
                    help="disasm: basic blocks + edges over the "
                         "window (linear scan, not full recovery)")
    ap.add_argument("--shallow", action="store_true",
                    help="pcap: old counts-only summary")
    args = ap.parse_args(argv)
    if args.count is not None and args.count < 0:
        ap.error("--count must be >= 0")
    try:
        from . import formats as F
        if cmd == "info":
            data = F.inspect_target(args.target)
        elif cmd == "native":
            data = F.list_native(args.target)
            if args.pattern:
                # strings across every .so, pattern-filtered
                import zipfile as _zf
                out = []
                try:
                    with _zf.ZipFile(args.target) as z:
                        for n in z.namelist():
                            if n.endswith(".so"):
                                out += [{"lib": n, "string": t}
                                        for t in F.elf_strings(
                                            z.read(n),
                                            pattern=args.pattern,
                                            limit=args.limit)]
                except Exception:
                    from pathlib import Path as _P
                    out = [{"lib": args.target, "string": t}
                           for t in F.elf_strings(
                               _P(args.target).read_bytes(),
                               pattern=args.pattern,
                               limit=args.limit)]
                data = out[:args.limit]
        elif cmd == "resources":
            data = F.read_resources(args.target)
            if isinstance(data, dict) and "entries" in data:
                data = dict(data, entries=data["entries"][:args.limit])
        elif cmd == "ipa":
            data = F.inspect_ipa(args.target)
        elif cmd == "pcap":
            if args.shallow:
                data = F.parse_pcap(args.target)
            else:
                from .pcapdeep import analyze_pcap_deep
                data = analyze_pcap_deep(args.target)
        elif cmd == "disasm":
            from .disasm import disassemble_target
            num = lambda v: int(v, 0) if v is not None else None
            data = disassemble_target(
                args.target, symbol=args.symbol, addr=num(args.addr),
                offset=num(args.offset), count=args.count or 64,
                arch=args.arch, lib=args.lib, cfg=args.cfg)
            if data.get("error"):
                print(f"matryoshka: {_clean(data['error'])}",
                      file=sys.stderr)
                return 1
        elif cmd == "lift":
            from .lift import lift_target
            num = lambda v: int(v, 0) if v is not None else None
            data = lift_target(
                args.target, symbol=args.symbol, addr=num(args.addr),
                count=args.count or 512, arch=args.arch,
                lib=args.lib)
            if data.get("error"):
                print(f"matryoshka: {_clean(data['error'])}",
                      file=sys.stderr)
                return 1
        elif cmd == "funcs":
            from .native_xref import analyze_native_xrefs
            data = analyze_native_xrefs(args.target, lib=args.lib)
            if data.get("error"):
                print(f"matryoshka: {_clean(data['error'])}",
                      file=sys.stderr)
                return 1
        elif cmd == "unpack":
            from .unpack import unpack_tree
            data = unpack_tree(args.target)
            if data.get("error") and not data.get("children"):
                print(f"matryoshka: {_clean(data['error'])}",
                      file=sys.stderr)
                return 1
        elif cmd == "wasm":
            from .wasm import analyze_wasm
            data = analyze_wasm(args.target)
            if data.get("error") and not data.get("sections"):
                print(f"matryoshka: {_clean(data['error'])}",
                      file=sys.stderr)
                return 1
        elif cmd == "asar":
            from .asar import analyze_asar
            data = analyze_asar(args.target)
            if data.get("error"):
                print(f"matryoshka: {_clean(data['error'])}",
                      file=sys.stderr)
                return 1
        elif cmd == "jar":
            from .jvm import analyze_jar
            data = analyze_jar(args.target, limit=args.limit)
            if data.get("error") and not data.get("counts", {}) \
                    .get("classes"):
                print(f"matryoshka: {_clean(data['error'])}",
                      file=sys.stderr)
                return 1
        elif cmd == "dotnet":
            from .dotnet import analyze_dotnet
            data = analyze_dotnet(args.target, limit=args.limit)
        elif cmd == "boot":
            from .bootimg import analyze_boot
            data = analyze_boot(args.target, limit=args.limit)
        elif cmd == "sqlite":
            from .sqlite import analyze_sqlite
            data = analyze_sqlite(args.target, limit=args.limit)
        elif cmd == "go":
            from .gobin import analyze_go
            data = analyze_go(args.target, limit=args.limit)
        elif cmd == "pyc":
            from .pyc import analyze_pyc
            data = analyze_pyc(args.target, limit=args.limit)
        elif cmd == "oci":
            from .oci import analyze_oci
            data = analyze_oci(args.target, limit=args.limit)
        elif cmd == "signing":
            from .apksig import analyze_signing
            data = analyze_signing(args.target, limit=args.limit)
            if data.get("error"):
                print(f"matryoshka: {_clean(data['error'])}",
                      file=sys.stderr)
                return 1
        elif cmd == "js":
            data = F.analyze_js(args.target)
        else:  # binary: elf / mach-o / pe by magic
            from pathlib import Path as _P
            blob = _P(args.target).read_bytes()
            if blob[:4] == b"\x7fELF":
                data = F.parse_elf(blob, _P(args.target).name)
            elif blob[:2] == b"MZ":
                data = F.parse_pe(blob, _P(args.target).name)
            else:
                data = F.parse_macho(blob, _P(args.target).name)
    except Exception as e:
        print(f"matryoshka: {_clean(e)}", file=sys.stderr)
        return 1
    try:
        if args.json:
            print(json.dumps(data, indent=2, ensure_ascii=False,
                             default=str))
        elif cmd == "disasm":
            print(_render_disasm(data))
        elif cmd == "lift":
            print(_render_lift(data))
        elif cmd == "funcs":
            print(_render_funcs(data, args.limit))
        elif cmd == "unpack":
            print(_render_unpack(data, args.limit))
        elif cmd == "wasm":
            print(_render_wasm(data, args.limit))
        elif cmd == "asar":
            print(_render_asar(data, args.limit))
        elif cmd == "jar":
            print(_render_jar(data, args.limit))
        elif cmd == "dotnet":
            print(_render_dotnet(data, args.limit))
        elif cmd == "boot":
            print(_render_boot(data, args.limit))
        elif cmd == "sqlite":
            print(_render_sqlite(data, args.limit))
        elif cmd == "go":
            print(_render_go(data, args.limit))
        elif cmd == "pyc":
            print(_render_pyc(data, args.limit))
        elif cmd == "oci":
            print(_render_oci(data, args.limit))
        elif cmd == "signing":
            print(_render_signing(data, args.limit))
        elif cmd == "pcap" and not args.shallow:
            print(_render_pcap_deep(data, args.limit))
        elif isinstance(data, list):
            for row in data[:args.limit]:
                if isinstance(row, dict) and "string" in row:
                    print(_clean(row["lib"]), _clean(row["string"]))
                elif isinstance(row, dict):
                    print(_clean(row.get("path") or row.get("name")),
                          _clean(row.get("arch") or row.get("error") or ""),
                          f"exports={len(row.get('exports') or [])}",
                          f"jni={len(row.get('jni') or [])}",
                          _clean(row.get("soname") or ""))
                else:
                    print(_clean(row))
        else:
            for k, v in data.items():
                if k in ("symbols", "entries", "strings", "plist"):
                    v = f"<{len(v)} items, --json for all>"
                print(f"{k}: {_clean(v)[:500]}")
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
    if argv and argv[0] == "diff":
        return _diff_main(argv[1:])
    if argv and argv[0] in _FORMAT_COMMANDS:
        return _format_main(argv[0], argv[1:])
    # bare non-android target: sniff extension, route to formats
    if argv and not argv[0].startswith("-"):
        low = argv[0].lower()
        for ext, cmd in ((".ipa", "ipa"), (".pcap", "pcap"),
                         (".pcapng", "pcap"), (".js", "js"),
                         (".mjs", "js"), (".so", "binary"),
                         (".dylib", "binary"), (".exe", "binary"),
                         (".dll", "binary"), (".arsc", "resources"),
                         (".wasm", "wasm"), (".asar", "asar"),
                         (".jar", "jar"), (".war", "jar"),
                         (".ear", "jar"), (".class", "jar"),
                         (".img", "boot"), (".db", "sqlite"),
                         (".sqlite", "sqlite"),
                         (".sqlite3", "sqlite"), (".pyc", "pyc"),
                         (".pyo", "pyc"), (".pyz", "pyc")):
            if low.endswith(ext):
                return _format_main(cmd, argv)
    ap = argparse.ArgumentParser(
        prog="matryoshka",
        description="apk entry -> dangerous api paths, with dataflow",
        epilog="browse instead: matryoshka classes|methods|strings|"
               "search|class|show|decompile|xrefs app.apk [...]; other "
               "formats: info|native|resources|binary|ipa|pcap|js|"
               "disasm|lift|funcs|unpack|wasm|asar|jar|dotnet|boot|sqlite|go|pyc|oci|signing "
               "target; "
               "matryoshka diff "
               "old.apk new.apk compares versions; matryoshka mcp runs "
               "the mcp server")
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
                    version=f"matryoshka {__version__}")
    args = ap.parse_args(argv)
    if args.max_depth < 0:
        ap.error("--max-depth must be >= 0")
    try:
        report = analyze(args.target, max_depth=args.max_depth)
    except (DexError, OSError) as e:
        print(f"matryoshka: {_clean(e)}", file=sys.stderr)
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
