"""sinkpath app.apk

prints entry -> sink paths. tainted ones first, those are the ones
where data from an intent/bundle/etc actually reaches the dangerous
call, at least as far as register tracking can tell.
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .analysis import SEVERITY_RANK, analyze
from .dex import DexError


def _short(ref):
    return ref.pretty()


def render_text(report, show_unreachable=True):
    lines = []
    lines.append(f"{report.target}")
    lines.append(
        f"{len(report.dex_files)} dex, {report.classes} classes, "
        f"{report.methods} methods, {len(report.entries)} entries")
    if report.exported:
        lines.append("exported: " + ", ".join(report.exported))
    for w in report.warnings:
        lines.append(f"warning: {w}")
    lines.append("")
    if not report.paths:
        lines.append("no entry reaches a dangerous api. "
                     "either clean or packed/reflection-heavy.")
    for p in report.paths:
        mark = "TAINTED" if p.tainted else "reachable"
        lines.append(
            f"[{p.hit.severity}] {mark} {p.hit.category}: "
            f"{p.hit.sink.pretty()}")
        lines.append(f"  entry ({p.entry_kind}): {_short(p.entry)}")
        for step in p.steps[1:]:
            lines.append(f"    -> {_short(step)}")
        if p.tainted:
            srcs = sorted(str(o) for o in p.hit.origins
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
        lines.append("")
    if show_unreachable and report.unreachable_sinks:
        lines.append(
            f"dangerous calls no entry reaches "
            f"({len(report.unreachable_sinks)}, probably library/dead):")
        for h in report.unreachable_sinks[:20]:
            lines.append(
                f"  [{h.severity}] {h.sink.pretty()} "
                f"in {h.method.pretty()}")
        lines.append("")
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
            safe = label.replace('"', "'")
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


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="sinkpath",
        description="apk entry -> dangerous api paths, with dataflow")
    ap.add_argument("target", help="apk, dex, or a directory of dex")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--mermaid", action="store_true")
    ap.add_argument("--max-depth", type=int, default=12)
    ap.add_argument("--tainted-only", action="store_true")
    ap.add_argument("--no-unreachable", action="store_true")
    ap.add_argument("--fail-on", choices=list(SEVERITY_RANK),
                    help="exit 2 if a tainted path at/above this severity")
    ap.add_argument("--version", action="version",
                    version=f"sinkpath {__version__}")
    args = ap.parse_args(argv)
    try:
        report = analyze(args.target, max_depth=args.max_depth)
    except (DexError, OSError) as e:
        print(f"sinkpath: {e}", file=sys.stderr)
        return 1
    if args.tainted_only:
        report.paths = [p for p in report.paths if p.tainted]
    if args.json:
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
