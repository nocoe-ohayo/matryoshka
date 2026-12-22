"""old apk vs new apk: what actually changed between versions.

the question i kept asking by hand: new version dropped, is it
just a version bump or did a new exported activity show up, a
permission get added, some host i never saw, a tainted path that
wasn't there before. running the normal analysis twice and
eyeballing both reports is exactly the walking this tool exists
to kill, so diff does the walking:

  manifest   package/version, permissions, components and which
             are exported, deep-link scheme/hosts, the
             application flags (debuggable, cleartext...)
  dex        classes/methods/fields added, removed, changed.
             a method counts as changed when its bytecode units
             differ; shape = opcode sequence + resolved refs
             (string/method/field/type), ignoring registers,
             literals and branch offsets, so "same shape, other
             operands" is reported separately from a real
             rewrite. that distinction is the whole point when
             a recompile shuffles registers everywhere.
  paths      entry -> sink paths that are new, gone, or got
             worse (reachable -> tainted). identity is
             entry + holder + sink, so a rerouted path is
             "rerouted", not new-plus-removed noise.
  strings    added/removed, with urls/hosts/permissions and
             secret-shaped ones (redacted) pulled out front.
  files      zip entries by sha256, native libs with their
             exports/imports/needed diffed too.

removed+added methods with byte-identical shape and a unique
match on both sides get listed as possible renames/moves.
possible, not proven: two tiny getters look alike.

honest edges: obfuscated builds rename everything, then this
is mostly added/removed and the similarity numbers say so.
aab manifests are protobuf, permissions there come from a
string scan and are labelled heuristic. resource ids in the
manifest (versionName=@string/...) stay numbers. nothing here
proves a new path is exploitable, same as the normal report.
"""

from __future__ import annotations

import hashlib
import os
import re
import struct
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

from .analysis import Analyzer, SEVERITY_RANK, _start_element, \
    _string_pool, load_target
from .dex import DexError, decode

# permissions worth a louder line when they appear in an update.
# not the full android dangerous list, the ones i'd actually
# stop and read the changelog for.
_LOUD_PERMISSIONS = {
    "android.permission.SEND_SMS", "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_CONTACTS",
    "android.permission.READ_CALL_LOG",
    "android.permission.CALL_PHONE",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.INSTALL_PACKAGES",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.GET_ACCOUNTS",
    "android.permission.BODY_SENSORS",
    "android.permission.READ_PHONE_STATE",
    "android.permission.PROCESS_OUTGOING_CALLS",
}

_SECRET_RES = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}"
        r"|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("stripe_key", re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("private_key", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("jwt", re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
        r"\.[A-Za-z0-9_-]{5,}\b")),
]
_URL_RE = re.compile(
    r"https?://(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9][A-Za-z0-9.-]*)"
    r"(?::\d{1,5})?(?:[/?#][^\s\"<>\)\]]*)?")
_URL_SECRET_Q = re.compile(
    r"(?i)([?&](?:api[_-]?key|key|token|secret|password|passwd|"
    r"auth|access_token)=)[^&#\s]+")
_URL_USERINFO = re.compile(r"(://[^:/@\s]+:)[^@\s]+@")
_PERM_RE = re.compile(r"^(?:android|com\.android)\.permission\.[A-Z_]+$"
                      r"|^[a-z][\w.]*\.permission\.[A-Z_]+$")

_MAX_STRINGS = 2_000_000      # per side, decoded string table cap
_MAX_HASH_BYTES = 512 * 1024 * 1024   # per zip entry
_MAX_TOTAL_HASH = 2 * 1024 * 1024 * 1024
_MAX_NATIVE_PARSE = 64 * 1024 * 1024
_MAX_ENTRIES = 100_000

# ops whose second unit is an index into a dex table. shape
# hashing resolves those to names, because indices shuffle
# between builds even when the code didn't move.
_TYPE_OPS = {0x1C, 0x1F, 0x20, 0x22, 0x23, 0x24, 0x25}
_FIELD_OPS = set(range(0x52, 0x6E))
_METHOD_OPS = {0x6E, 0x6F, 0x70, 0x71, 0x72,
               0x74, 0x75, 0x76, 0x77, 0x78, 0xFE, 0xFF}


def _pretty(desc):
    if desc and desc.startswith("L") and desc.endswith(";"):
        return desc[1:-1].replace("/", ".")
    return desc or ""


def _redact(value):
    if len(value) <= 8:
        return value[:2] + "…"
    return f"{value[:4]}…({len(value)} chars)"


def _safe_string(text):
    """added strings get printed; a secret-shaped one doesn't."""
    for _kind, rx in _SECRET_RES:
        m = rx.search(text)
        if m:
            return text[:m.start()] + _redact(m.group()) + \
                text[m.end():]
    text = _URL_USERINFO.sub(r"\1…@", text)
    return _URL_SECRET_Q.sub(r"\1[redacted]", text)


def _method_hashes(m, dex):
    exact = hashlib.sha256(
        struct.pack(f"<{len(m.insns)}H", *m.insns)
        if m.insns else b"").hexdigest()
    h = hashlib.sha256()
    for insn in decode(m.insns):
        token = None
        idx = insn.units[1] if len(insn.units) > 1 else None
        try:
            if insn.op == 0x1A and idx is not None:
                token = "str:" + dex.string_at(idx)
            elif insn.op == 0x1B and len(insn.units) > 2:
                token = "str:" + dex.string_at(
                    insn.units[1] | (insn.units[2] << 16))
            elif insn.op in _METHOD_OPS and idx is not None \
                    and idx < len(dex.methods):
                r = dex.methods[idx]
                token = f"call:{r.owner}->{r.name}{r.proto}"
            elif insn.op in _FIELD_OPS and idx is not None \
                    and idx < len(dex.fields):
                r = dex.fields[idx]
                token = f"field:{r.owner}->{r.name}:{r.type}"
            elif insn.op in _TYPE_OPS and idx is not None \
                    and idx < len(dex.types):
                token = "type:" + dex.types[idx]
            elif insn.op == 0xFD and idx is not None \
                    and idx < len(dex.protos):
                token = "proto:" + dex.protos[idx]
        except DexError:
            token = None        # lying index, shape just skips it
        h.update(bytes([insn.op]))
        if token is not None:
            h.update(token.encode("utf-8", "replace"))
        h.update(b"\x00")
    return exact, h.hexdigest()


# ---- manifest, more than just exported --------------------------

_COMPONENT_TAGS = ("activity", "activity-alias", "service",
                   "receiver", "provider")


def _full_name(package, name):
    if not isinstance(name, str) or not name:
        return ""
    if name.startswith("."):
        return package + name
    if "." not in name:
        return package + "." + name
    return name


def parse_manifest_detail(blob):
    """binary xml -> package/version/permissions/components/flags.

    returns None when it isn't binary xml (aab protobuf), the
    caller decides how honest to be about that.
    """
    if len(blob) < 8 or blob[:2] != b"\x03\x00":
        return None
    strings = []
    out = {"format": "axml", "package": "", "version_code": None,
           "version_name": None, "min_sdk": None, "target_sdk": None,
           "permissions": [], "declared_permissions": [],
           "components": [], "application": {}}
    # stack of [tag, attrs, component_dict_or_None, filter_dict]
    stack = []
    off = 8
    while off + 8 <= len(blob):
        chunk_type, _hs, chunk_size = struct.unpack_from(
            "<HHI", blob, off)
        if chunk_size < 8 or off + chunk_size > len(blob) + 8:
            break
        chunk = blob[off:off + chunk_size]
        if chunk_type == 0x0001:
            strings = _string_pool(chunk)
        elif chunk_type == 0x0102:
            tag, attrs = _start_element(chunk, strings)
            comp = None
            filt = None
            if tag == "manifest":
                pkg = attrs.get("package")
                out["package"] = pkg if isinstance(pkg, str) else ""
                out["version_code"] = attrs.get("versionCode")
                out["version_name"] = attrs.get("versionName")
            elif tag == "uses-sdk":
                out["min_sdk"] = attrs.get("minSdkVersion")
                out["target_sdk"] = attrs.get("targetSdkVersion")
            elif tag in ("uses-permission",
                         "uses-permission-sdk-23",
                         "uses-permission-sdk-m"):
                name = attrs.get("name")
                if isinstance(name, str) and name:
                    out["permissions"].append(name)
            elif tag == "permission":
                name = attrs.get("name")
                if isinstance(name, str) and name:
                    out["declared_permissions"].append({
                        "name": name,
                        "protection_level":
                            attrs.get("protectionLevel")})
            elif tag == "application":
                for key in ("name", "debuggable", "allowBackup",
                            "usesCleartextTraffic",
                            "networkSecurityConfig",
                            "requestLegacyExternalStorage"):
                    if key in attrs:
                        out["application"][key] = attrs[key]
            elif tag in _COMPONENT_TAGS:
                name = attrs.get("name", "")
                if tag == "activity-alias":
                    name = attrs.get("targetActivity", name)
                comp = {
                    "tag": tag,
                    "name": _full_name(out["package"], name),
                    "exported_attr": attrs.get("exported"),
                    "permission": attrs.get("permission"),
                    "authorities": attrs.get("authorities"),
                    "has_intent_filter": False,
                    "actions": [], "categories": [],
                    "data": [],
                }
                out["components"].append(comp)
            elif tag == "intent-filter":
                filt = True
                for _t, _a, parent, _f in reversed(stack):
                    if parent is not None:
                        parent["has_intent_filter"] = True
                        break
            elif tag in ("action", "category", "data"):
                for _t, _a, parent, _f in reversed(stack):
                    if parent is not None:
                        if tag == "data":
                            bits = {k: attrs[k] for k in
                                    ("scheme", "host", "port",
                                     "path", "pathPrefix",
                                     "mimeType")
                                    if k in attrs}
                            if bits:
                                parent["data"].append(bits)
                        else:
                            name = attrs.get("name")
                            if isinstance(name, str) and name:
                                parent[tag + "s" if tag == "action"
                                       else "categories"].append(name)
                        break
            stack.append([tag, attrs, comp, filt])
        elif chunk_type == 0x0103:
            if stack:
                stack.pop()
        off += chunk_size
    for comp in out["components"]:
        flag = comp.pop("exported_attr")
        if isinstance(flag, str):
            flag = flag.lower() == "true"
        comp["exported"] = flag is True or (
            flag is None and comp["has_intent_filter"]
            and comp["tag"] != "provider")
        comp["actions"] = sorted(set(comp["actions"]))
        comp["categories"] = sorted(set(comp["categories"]))
    out["permissions"] = sorted(set(out["permissions"]))
    return out


def _proto_permissions(blob):
    """aab manifest is protobuf. no schema, but permission names
    are length-prefixed ascii in there, a scan finds them.
    heuristic and labelled as such, could catch a string that
    is only mentioned, not requested."""
    text = blob.decode("latin-1", "replace")
    return sorted(set(re.findall(
        r"(?:android|com\.android)\.permission\.[A-Z_]{3,}", text)))


# ---- one side of the diff ----------------------------------------

def _zip_side(path):
    """entries {name: (size, sha256|None)}, manifest blob, native"""
    entries = {}
    manifest = None
    manifest_name = None
    native = {}
    warnings = []
    total_hashed = 0
    with zipfile.ZipFile(path) as zf:
        infos = zf.infolist()
        if len(infos) > _MAX_ENTRIES:
            warnings.append(
                f"{len(infos)} zip entries, only first "
                f"{_MAX_ENTRIES} diffed")
            infos = infos[:_MAX_ENTRIES]
        for info in infos:
            if info.is_dir():
                continue
            name = info.filename
            if name in entries:
                warnings.append(f"duplicate zip entry {name}, "
                                "first copy diffed")
                continue
            digest = None
            blob = None
            want_blob = name.endswith(".so") or \
                name.endswith("AndroidManifest.xml")
            if info.file_size <= _MAX_HASH_BYTES and \
                    total_hashed + info.file_size <= _MAX_TOTAL_HASH:
                try:
                    h = hashlib.sha256()
                    keep = bytearray() if want_blob and \
                        info.file_size <= _MAX_NATIVE_PARSE else None
                    with zf.open(info) as fh:
                        while True:
                            chunk = fh.read(1 << 20)
                            if not chunk:
                                break
                            h.update(chunk)
                            if keep is not None:
                                keep += chunk
                    digest = h.hexdigest()
                    total_hashed += info.file_size
                    blob = bytes(keep) if keep is not None else None
                except Exception as e:
                    warnings.append(f"{name}: {e}")
            else:
                warnings.append(f"{name}: too big to hash, "
                                "size compared only")
            entries[name] = (info.file_size, digest)
            if name == "AndroidManifest.xml" or (
                    manifest is None and
                    name.endswith("/manifest/AndroidManifest.xml")):
                manifest, manifest_name = blob, name
            if name.lower().endswith(".so"):
                native[name] = _native_info(name, info.file_size,
                                            digest, blob)
    return entries, manifest, manifest_name, native, warnings


def _native_info(name, size, digest, blob):
    info = {"path": name, "size": size, "sha256": digest,
            "arch": None, "exports": [], "imports": [],
            "needed": [], "error": None}
    if blob is None:
        info["error"] = "too big to parse, hash only"
        return info
    try:
        from .formats import parse_elf
        parsed = parse_elf(blob, Path(name).name)
        info["arch"] = parsed.get("arch")
        info["exports"] = sorted(parsed.get("exports") or [])
        info["imports"] = sorted(parsed.get("imports") or [])
        info["needed"] = sorted(parsed.get("needed") or [])
        info["soname"] = parsed.get("soname")
    except Exception as e:
        info["error"] = str(e)
    return info


def _dir_side(path):
    entries, native, manifest = {}, {}, None
    warnings = []
    root = Path(path)
    count = 0
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs
                   if not os.path.islink(os.path.join(dirpath, d))]
        for fn in sorted(files):
            full = Path(dirpath) / fn
            if full.is_symlink():
                continue
            rel = full.relative_to(root).as_posix()
            count += 1
            if count > _MAX_ENTRIES:
                warnings.append("too many files, listing capped")
                return entries, manifest, None, native, warnings
            try:
                size = full.stat().st_size
                digest, blob = None, None
                if size <= _MAX_HASH_BYTES:
                    data = full.read_bytes()
                    digest = hashlib.sha256(data).hexdigest()
                    if size <= _MAX_NATIVE_PARSE:
                        blob = data
                entries[rel] = (size, digest)
                if rel == "AndroidManifest.xml":
                    manifest = blob
                if rel.lower().endswith(".so"):
                    native[rel] = _native_info(rel, size, digest,
                                               blob)
            except OSError as e:
                warnings.append(f"{rel}: {e}")
    return entries, manifest, "AndroidManifest.xml" if manifest \
        else None, native, warnings


def _snapshot(path):
    p = Path(path)
    if not p.exists():
        raise DexError(f"no such file: {path}")
    dexes, exported, warnings = load_target(path)
    if not dexes:
        why = "; ".join(warnings)
        raise DexError(f"{path}: no readable dex in there"
                       + (f" ({why})" if why else ""))
    an = Analyzer(dexes, exported)
    an.run_taint()
    entries, paths, unreachable = an.paths()

    classes = {}
    for dex in dexes:
        for desc, access in dex.classes.items():
            classes.setdefault(desc, {
                "super": dex.supers.get(desc),
                "interfaces": sorted(dex.interfaces.get(desc, ())),
                "access": access})
    # classes only seen through their methods (no class_def
    # access read) still count, super from the analyzer
    for m in an.defined.values():
        classes.setdefault(m.ref.owner, {
            "super": an.supers.get(m.ref.owner),
            "interfaces": sorted(an.interfaces.get(m.ref.owner, ())),
            "access": None})

    methods = {}
    for key, m in an.defined.items():
        dex = an._dex_of.get(key)
        exact, shape = _method_hashes(m, dex) if dex else ("", "")
        methods[key] = {
            "name": m.ref.pretty(), "proto": m.ref.proto,
            "access": m.access, "insns": len(m.insns),
            "exact": exact, "shape": shape}
    fields = {}
    for dex in dexes:
        for f in dex.defined_fields:
            fields.setdefault(f.key(), f.access)

    strings = set()
    strings_truncated = False
    for dex in dexes:
        room = _MAX_STRINGS - len(strings)
        if room <= 0:
            strings_truncated = True
            break
        got = dex.all_strings(limit=room + 1)
        if len(got) > room:
            strings_truncated = True
            got = got[:room]
        strings.update(got)

    if p.is_dir():
        zip_entries, manifest_blob, manifest_name, native, zw = \
            _dir_side(path)
        kind = "dir"
    elif zipfile.is_zipfile(p):
        zip_entries, manifest_blob, manifest_name, native, zw = \
            _zip_side(path)
        kind = "zip"
    else:
        zip_entries, manifest_blob, manifest_name, native, zw = \
            {}, None, None, {}, []
        kind = "dex"
    warnings = list(warnings) + zw

    manifest = None
    if manifest_blob:
        manifest = parse_manifest_detail(manifest_blob)
        if manifest is None:
            # protobuf (aab) or plain xml: permissions by scan
            manifest = {"format": "protobuf-or-xml",
                        "package": "", "version_code": None,
                        "version_name": None, "min_sdk": None,
                        "target_sdk": None,
                        "permissions": _proto_permissions(
                            manifest_blob),
                        "permissions_heuristic": True,
                        "declared_permissions": [],
                        "components": None, "application": {}}
        manifest["path"] = manifest_name

    return {
        "path": str(path), "kind": kind,
        "dex_files": [d.name for d in dexes],
        "warnings": warnings,
        "classes": classes, "methods": methods, "fields": fields,
        "strings": strings, "strings_truncated": strings_truncated,
        "entries": [(m.ref.pretty(), k) for m, k in entries],
        "exported": sorted(_pretty(c) for c in exported),
        "paths": paths, "unreachable": unreachable,
        "reflection_calls": an.reflection_calls,
        "capped_dispatch": an.capped_dispatch,
        "manifest": manifest, "zip_entries": zip_entries,
        "native": native,
    }


# ---- comparing ----------------------------------------------------

def _capped(rows, limit):
    return rows[:limit]


def _set_diff(old, new, limit, key=lambda x: x):
    added = sorted(new - old, key=key)
    removed = sorted(old - new, key=key)
    return {"added": _capped(added, limit),
            "removed": _capped(removed, limit),
            "added_total": len(added),
            "removed_total": len(removed),
            "common": len(old & new)}


def _jaccard(old, new):
    union = old | new
    return round(len(old & new) / len(union), 4) if union else 1.0


def _path_key(p):
    return (p.entry.pretty(), p.hit.method.pretty(),
            p.hit.sink.pretty(), p.hit.category)


def _path_row(p):
    return {
        "entry": p.entry.pretty(), "entry_kind": p.entry_kind,
        "steps": [s.pretty() for s in p.steps],
        "holder": p.hit.method.pretty(),
        "sink": p.hit.sink.pretty(), "category": p.hit.category,
        "severity": p.hit.severity, "tainted": p.tainted,
        "sources": sorted(str(o) for o in p.hit.origins
                          if not isinstance(o, tuple)),
    }


def _best_paths(paths):
    """one row per identity, tainted beats reachable, shortest
    steps break ties. counts kept so nothing silently merges."""
    best, counts = {}, Counter()
    for p in paths:
        key = _path_key(p)
        counts[key] += 1
        cur = best.get(key)
        rank = (p.tainted, -len(p.steps))
        if cur is None or rank > (cur.tainted, -len(cur.steps)):
            best[key] = p
    return best, counts


def _interesting(strings, limit):
    urls, hosts, perms, secrets = set(), set(), set(), []
    for text in strings:
        if not text or len(text) < 4:
            continue
        head = text[:20000]
        for m in _URL_RE.finditer(head):
            url = m.group().rstrip(".,;:")
            url = _URL_USERINFO.sub(r"\1…@", url)
            url = _URL_SECRET_Q.sub(r"\1[redacted]", url)
            urls.add(url)
            host = re.match(r"https?://([^/:?#]+)", url)
            if host:
                hosts.add(host.group(1).lower())
        if _PERM_RE.match(text):
            perms.add(text)
        for kind, rx in _SECRET_RES:
            m = rx.search(head)
            if m:
                secrets.append({"type": kind,
                                "preview": _redact(m.group())})
                break
    secrets.sort(key=lambda r: (r["type"], r["preview"]))
    return {
        "urls": _capped(sorted(urls), limit),
        "urls_total": len(urls),
        "hosts": _capped(sorted(hosts), limit),
        "hosts_total": len(hosts),
        "permissions": _capped(sorted(perms), limit),
        "permissions_total": len(perms),
        "secrets": _capped(secrets, limit),
        "secrets_total": len(secrets),
    }


def _entry_kind(name):
    low = name.lower()
    if low.endswith(".dex"):
        return "dex"
    if low.endswith("androidmanifest.xml"):
        return "manifest"
    if low.endswith(".so"):
        return "native"
    if low.endswith(".arsc") or "/res/" in low or \
            low.startswith("res/"):
        return "resources"
    if "/assets/" in low or low.startswith("assets/"):
        return "assets"
    if low.startswith("meta-inf/"):
        return "signing"
    return "other"


def _manifest_diff(old, new, limit):
    if old is None and new is None:
        return None
    old = old or {}
    new = new or {}
    out = {
        "old_format": old.get("format"),
        "new_format": new.get("format"),
        "package": {"old": old.get("package") or None,
                    "new": new.get("package") or None},
        "version_code": {"old": old.get("version_code"),
                         "new": new.get("version_code")},
        "version_name": {"old": old.get("version_name"),
                         "new": new.get("version_name")},
        "min_sdk": {"old": old.get("min_sdk"),
                    "new": new.get("min_sdk")},
        "target_sdk": {"old": old.get("target_sdk"),
                       "new": new.get("target_sdk")},
        "permissions": _set_diff(set(old.get("permissions") or []),
                                 set(new.get("permissions") or []),
                                 limit),
        "permissions_heuristic": bool(
            old.get("permissions_heuristic")
            or new.get("permissions_heuristic")),
        "application_changed": {},
    }
    for key in sorted(set(old.get("application") or {})
                      | set(new.get("application") or {})):
        ov = (old.get("application") or {}).get(key)
        nv = (new.get("application") or {}).get(key)
        if ov != nv:
            out["application_changed"][key] = {"old": ov, "new": nv}
    oc, nc = old.get("components"), new.get("components")
    if oc is None or nc is None:
        out["components"] = None
        out["components_note"] = (
            "component list unknown on one side "
            "(protobuf manifest), exported diff still shown "
            "from the dex-side parse when available")
        return out
    old_by = {(c["tag"], c["name"]): c for c in oc}
    new_by = {(c["tag"], c["name"]): c for c in nc}
    added = [new_by[k] for k in sorted(new_by.keys() - old_by.keys())]
    removed = [old_by[k]
               for k in sorted(old_by.keys() - new_by.keys())]
    changed = []
    for key in sorted(old_by.keys() & new_by.keys()):
        o, n = old_by[key], new_by[key]
        delta = {}
        for field in ("exported", "permission", "authorities",
                      "actions", "categories"):
            if o.get(field) != n.get(field):
                delta[field] = {"old": o.get(field),
                                "new": n.get(field)}
        o_data = sorted(str(d) for d in o["data"])
        n_data = sorted(str(d) for d in n["data"])
        if o_data != n_data:
            delta["data"] = {"old": o["data"], "new": n["data"]}
        if delta:
            changed.append({"tag": key[0], "name": key[1],
                            "changed": delta})
    out["components"] = {
        "added": _capped(added, limit),
        "removed": _capped(removed, limit),
        "changed": _capped(changed, limit),
        "added_total": len(added), "removed_total": len(removed),
        "changed_total": len(changed),
        "common": len(old_by.keys() & new_by.keys()),
    }
    # deep links: scheme://host pairs across all components
    def links(comps):
        out_links = set()
        for c in comps:
            for d in c["data"]:
                if isinstance(d.get("scheme"), str) and d["scheme"]:
                    link = d["scheme"] + "://"
                    if d.get("host"):
                        link += str(d["host"])
                    out_links.add(link)
        return out_links
    out["deep_links"] = _set_diff(links(oc), links(nc), limit)
    return out


def diff_targets(old_path, new_path, limit=100):
    """compare two apk/aab/dex/dir targets. returns a plain dict."""
    limit = max(1, min(int(limit), 1000))
    old = _snapshot(old_path)
    new = _snapshot(new_path)

    def counts(snap):
        return {
            "dex_files": len(snap["dex_files"]),
            "classes": len(snap["classes"]),
            "methods": len(snap["methods"]),
            "fields": len(snap["fields"]),
            "strings": len(snap["strings"]),
            "entries": len(snap["entries"]),
            "exported": len(snap["exported"]),
            "paths": len(snap["paths"]),
            "tainted_paths": sum(1 for p in snap["paths"]
                                 if p.tainted),
            "unreachable_sinks": len(snap["unreachable"]),
            "reflection_calls": snap["reflection_calls"],
            "native_libs": len(snap["native"]),
            "zip_entries": len(snap["zip_entries"]),
        }

    oc, nc = counts(old), counts(new)
    summary = {k: {"old": oc[k], "new": nc[k],
                   "delta": nc[k] - oc[k]} for k in oc}

    # classes
    old_cls, new_cls = set(old["classes"]), set(new["classes"])
    class_changed = []
    for desc in sorted(old_cls & new_cls):
        o, n = old["classes"][desc], new["classes"][desc]
        delta = {}
        if o["super"] != n["super"]:
            delta["super"] = {"old": _pretty(o["super"]),
                              "new": _pretty(n["super"])}
        if o["interfaces"] != n["interfaces"]:
            delta["interfaces"] = {
                "old": [_pretty(i) for i in o["interfaces"]],
                "new": [_pretty(i) for i in n["interfaces"]]}
        if o["access"] != n["access"] and \
                None not in (o["access"], n["access"]):
            delta["access"] = {"old": o["access"],
                               "new": n["access"]}
        if delta:
            class_changed.append({"class": _pretty(desc),
                                  "changed": delta})
    classes = _set_diff({_pretty(c) for c in old_cls},
                        {_pretty(c) for c in new_cls}, limit)
    classes["changed"] = _capped(class_changed, limit)
    classes["changed_total"] = len(class_changed)

    # methods
    old_m, new_m = old["methods"], new["methods"]
    common_m = old_m.keys() & new_m.keys()
    changed, shape_only, unchanged = [], 0, 0
    for key in sorted(common_m):
        o, n = old_m[key], new_m[key]
        if o["exact"] == n["exact"] and o["access"] == n["access"]:
            unchanged += 1
            continue
        same_shape = o["shape"] == n["shape"]
        if same_shape:
            shape_only += 1
        changed.append({
            "method": n["name"], "proto": n["proto"],
            "same_shape": same_shape,
            "access_changed": o["access"] != n["access"],
            "insns_old": o["insns"], "insns_new": n["insns"],
        })
    removed_keys = old_m.keys() - new_m.keys()
    added_keys = new_m.keys() - old_m.keys()
    # possible renames/moves: unique shape on both sides,
    # enough instructions that it isn't just return-void
    def by_shape(keys, side):
        grouped = defaultdict(list)
        for k in keys:
            if side[k]["insns"] >= 3:
                grouped[side[k]["shape"]].append(k)
        return grouped
    old_shapes = by_shape(removed_keys, old_m)
    new_shapes = by_shape(added_keys, new_m)
    renames = []
    for shape in sorted(old_shapes.keys() & new_shapes.keys()):
        if len(old_shapes[shape]) == 1 and \
                len(new_shapes[shape]) == 1:
            ok = old_shapes[shape][0]
            nk = new_shapes[shape][0]
            renames.append({
                "old": old_m[ok]["name"],
                "old_proto": old_m[ok]["proto"],
                "new": new_m[nk]["name"],
                "new_proto": new_m[nk]["proto"],
                "insns": new_m[nk]["insns"],
            })
    renames.sort(key=lambda r: r["old"])
    methods = {
        "added": _capped(sorted(
            f"{new_m[k]['name']}{new_m[k]['proto']}"
            for k in added_keys), limit),
        "removed": _capped(sorted(
            f"{old_m[k]['name']}{old_m[k]['proto']}"
            for k in removed_keys), limit),
        "added_total": len(added_keys),
        "removed_total": len(removed_keys),
        "common": len(common_m),
        "unchanged": unchanged,
        "changed": _capped(changed, limit),
        "changed_total": len(changed),
        "changed_same_shape": shape_only,
        "possible_renames": _capped(renames, limit),
        "possible_renames_total": len(renames),
    }

    # fields: type change shows as add+remove, pull those out
    old_f, new_f = old["fields"], new["fields"]
    field_changed = []
    old_by_name = {(o, n): t for (o, n, t) in old_f}
    new_by_name = {(o, n): t for (o, n, t) in new_f}
    for key in sorted(old_by_name.keys() & new_by_name.keys()):
        if old_by_name[key] != new_by_name[key]:
            field_changed.append({
                "field": f"{_pretty(key[0])}.{key[1]}",
                "old_type": old_by_name[key],
                "new_type": new_by_name[key]})
    fields = _set_diff(
        {f"{_pretty(o)}.{n}:{t}" for (o, n, t) in old_f},
        {f"{_pretty(o)}.{n}:{t}" for (o, n, t) in new_f}, limit)
    fields["type_changed"] = _capped(field_changed, limit)
    fields["type_changed_total"] = len(field_changed)

    # strings
    added_strings = new["strings"] - old["strings"]
    removed_strings = old["strings"] - new["strings"]
    strings = {
        "added": _capped(sorted(_safe_string(s)
                                for s in added_strings), limit),
        "removed": _capped(sorted(_safe_string(s)
                                  for s in removed_strings), limit),
        "added_total": len(added_strings),
        "removed_total": len(removed_strings),
        "common": len(old["strings"] & new["strings"]),
        "truncated": old["strings_truncated"]
        or new["strings_truncated"],
        "added_interesting": _interesting(added_strings, limit),
        "removed_interesting": _interesting(removed_strings, limit),
    }

    # entries / exported
    entries = _set_diff({e for e, _k in old["entries"]},
                        {e for e, _k in new["entries"]}, limit)
    exported = _set_diff(set(old["exported"]), set(new["exported"]),
                         limit)

    # paths
    old_best, _oc = _best_paths(old["paths"])
    new_best, _nc = _best_paths(new["paths"])
    new_paths, gone_paths, escalated, deescalated = [], [], [], []
    rerouted = 0
    for key in sorted(new_best.keys() - old_best.keys()):
        new_paths.append(_path_row(new_best[key]))
    for key in sorted(old_best.keys() - new_best.keys()):
        gone_paths.append(_path_row(old_best[key]))
    for key in sorted(old_best.keys() & new_best.keys()):
        o, n = old_best[key], new_best[key]
        if not o.tainted and n.tainted:
            escalated.append(_path_row(n))
        elif o.tainted and not n.tainted:
            deescalated.append(_path_row(n))
        elif [s.pretty() for s in o.steps] != \
                [s.pretty() for s in n.steps]:
            rerouted += 1
    sev_key = lambda r: (-SEVERITY_RANK.get(r["severity"], 0),
                         not r["tainted"], r["sink"], r["entry"])
    for rows in (new_paths, gone_paths, escalated, deescalated):
        rows.sort(key=sev_key)
    paths = {
        "new": _capped(new_paths, limit),
        "new_total": len(new_paths),
        "removed": _capped(gone_paths, limit),
        "removed_total": len(gone_paths),
        "escalated": _capped(escalated, limit),
        "escalated_total": len(escalated),
        "deescalated": _capped(deescalated, limit),
        "deescalated_total": len(deescalated),
        "rerouted": rerouted,
        "common": len(old_best.keys() & new_best.keys()),
    }

    def sink_keys(snap):
        out = {}
        for h in snap["unreachable"]:
            key = (h.method.pretty(), h.sink.pretty(), h.category)
            cur = out.get(key)
            if cur is None or (h.tainted and not cur.tainted):
                out[key] = h
        return out
    old_sinks, new_sinks = sink_keys(old), sink_keys(new)

    def sink_row(h):
        return {"holder": h.method.pretty(),
                "sink": h.sink.pretty(), "category": h.category,
                "severity": h.severity, "tainted": h.tainted}
    new_unreach = sorted(
        (sink_row(new_sinks[k])
         for k in new_sinks.keys() - old_sinks.keys()),
        key=lambda r: (-SEVERITY_RANK.get(r["severity"], 0),
                       r["sink"]))
    gone_unreach = sorted(
        (sink_row(old_sinks[k])
         for k in old_sinks.keys() - new_sinks.keys()),
        key=lambda r: (-SEVERITY_RANK.get(r["severity"], 0),
                       r["sink"]))
    unreachable = {
        "new": _capped(new_unreach, limit),
        "new_total": len(new_unreach),
        "removed": _capped(gone_unreach, limit),
        "removed_total": len(gone_unreach),
        "common": len(old_sinks.keys() & new_sinks.keys()),
    }

    # zip entries / files
    old_e, new_e = old["zip_entries"], new["zip_entries"]
    changed_entries = []
    for name in sorted(old_e.keys() & new_e.keys()):
        o, n = old_e[name], new_e[name]
        if o != n:
            changed_entries.append({
                "name": name, "kind": _entry_kind(name),
                "size_old": o[0], "size_new": n[0],
                "hash_compared": bool(o[1] and n[1])})
    files = _set_diff(set(old_e), set(new_e), limit)
    files["changed"] = _capped(changed_entries, limit)
    files["changed_total"] = len(changed_entries)
    files["changed_by_kind"] = dict(sorted(Counter(
        c["kind"] for c in changed_entries).items()))
    files["unchanged"] = len(old_e.keys() & new_e.keys()) - \
        len(changed_entries)

    # native libs
    old_n, new_n = old["native"], new["native"]
    native_changed = []
    for name in sorted(old_n.keys() & new_n.keys()):
        o, n = old_n[name], new_n[name]
        if o["sha256"] == n["sha256"] and o["size"] == n["size"]:
            continue
        native_changed.append({
            "path": name, "size_old": o["size"],
            "size_new": n["size"],
            "arch_old": o["arch"], "arch_new": n["arch"],
            "exports_added": _capped(sorted(
                set(n["exports"]) - set(o["exports"])), limit),
            "exports_removed": _capped(sorted(
                set(o["exports"]) - set(n["exports"])), limit),
            "imports_added": _capped(sorted(
                set(n["imports"]) - set(o["imports"])), limit),
            "needed_added": sorted(
                set(n["needed"]) - set(o["needed"])),
            "needed_removed": sorted(
                set(o["needed"]) - set(n["needed"])),
            "error": n["error"] or o["error"],
        })
    native = {
        "added": _capped(sorted(new_n.keys() - old_n.keys()), limit),
        "removed": _capped(sorted(old_n.keys() - new_n.keys()),
                           limit),
        "added_total": len(new_n.keys() - old_n.keys()),
        "removed_total": len(old_n.keys() - new_n.keys()),
        "changed": _capped(native_changed, limit),
        "changed_total": len(native_changed),
        "common": len(old_n.keys() & new_n.keys()),
    }

    manifest = _manifest_diff(old["manifest"], new["manifest"],
                              limit)

    similarity = {
        "classes_jaccard": _jaccard(old_cls, new_cls),
        "methods_jaccard": _jaccard(set(old_m), set(new_m)),
        "strings_jaccard": _jaccard(old["strings"],
                                    new["strings"]),
        "common_methods_unchanged_pct": round(
            100.0 * unchanged / len(common_m), 1)
        if common_m else None,
        "common_methods_same_shape_pct": round(
            100.0 * (unchanged + shape_only) / len(common_m), 1)
        if common_m else None,
    }

    findings = _findings(manifest, exported, paths, strings,
                         native, old, new,
                         full_new=new_paths,
                         full_escalated=escalated)
    return {
        "old": {"path": old["path"], "kind": old["kind"],
                "dex_files": old["dex_files"],
                "warnings": old["warnings"]},
        "new": {"path": new["path"], "kind": new["kind"],
                "dex_files": new["dex_files"],
                "warnings": new["warnings"]},
        "summary": summary,
        "similarity": similarity,
        "findings": findings,
        "manifest": manifest,
        "exported": exported,
        "entries": entries,
        "classes": classes,
        "methods": methods,
        "fields": fields,
        "strings": strings,
        "paths": paths,
        "unreachable_sinks": unreachable,
        "files": files,
        "native": native,
        "notes": [
            "method changed = bytecode units differ; same_shape "
            "means opcode sequence + resolved refs match, only "
            "registers/literals/branch offsets moved",
            "possible renames are unique-shape matches, not proof",
            "a new tainted path is a reading order, not proof "
            "it is exploitable; reflection/native blind spots "
            "apply to both sides",
            "obfuscated builds rename everything: then added/"
            "removed is mostly noise and similarity says so",
        ],
    }


def _findings(manifest, exported, paths, strings, native,
              old, new, full_new=None, full_escalated=None):
    out = []

    def add(severity, kind, detail):
        out.append({"severity": severity, "kind": kind,
                    "detail": detail})

    for row in (full_new if full_new is not None
                else paths["new"]):
        if row["tainted"]:
            add(row["severity"], "new tainted path",
                f"{row['entry']} -> {row['sink']} "
                f"({row['category']})")
        elif SEVERITY_RANK.get(row["severity"], 0) >= 3:
            add("medium", "new reachable path",
                f"{row['entry']} -> {row['sink']} "
                f"({row['category']}, data looks constant)")
    for row in (full_escalated if full_escalated is not None
                else paths["escalated"]):
        add(row["severity"], "path became tainted",
            f"{row['entry']} -> {row['sink']} ({row['category']})")
    if manifest:
        pkg = manifest["package"]
        if pkg["old"] and pkg["new"] and pkg["old"] != pkg["new"]:
            add("high", "package changed",
                f"{pkg['old']} -> {pkg['new']}, different app?")
        for perm in manifest["permissions"]["added"]:
            add("high" if perm in _LOUD_PERMISSIONS else "low",
                "new permission", perm)
        comps = manifest.get("components")
        if comps:
            for comp in comps["added"]:
                if comp["exported"]:
                    add("high" if comp["tag"] == "provider"
                        else "medium",
                        "new exported component",
                        f"{comp['tag']} {comp['name']}")
            for comp in comps["changed"]:
                exp = comp["changed"].get("exported")
                if exp and exp["new"] and not exp["old"]:
                    add("high", "component became exported",
                        f"{comp['tag']} {comp['name']}")
        app = manifest.get("application_changed") or {}
        for key, label in (("debuggable", "debuggable"),
                           ("usesCleartextTraffic", "cleartext"),
                           ("allowBackup", "allowBackup")):
            if key in app and app[key]["new"] is True and \
                    app[key]["old"] is not True:
                add("high" if key == "debuggable" else "medium",
                    f"{label} turned on", f"application {key}=true")
    for name in exported["added"]:
        # manifest component findings already cover these when
        # the manifest parsed; this is the dex-side fallback
        if not manifest or not manifest.get("components"):
            add("medium", "new exported component", name)
    for secret in strings["added_interesting"]["secrets"]:
        add("high", "new secret-shaped string",
            f"{secret['type']} {secret['preview']}")
    for host in strings["added_interesting"]["hosts"]:
        add("info", "new host", host)
    for lib in native["added"]:
        add("medium", "new native lib", lib)
    if new["reflection_calls"] > old["reflection_calls"]:
        add("info", "more reflection",
            f"{old['reflection_calls']} -> "
            f"{new['reflection_calls']} reflection/invoke-custom "
            "call sites, paths through those are invisible")
    out.sort(key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0),
                            f["kind"], f["detail"]))
    return out
