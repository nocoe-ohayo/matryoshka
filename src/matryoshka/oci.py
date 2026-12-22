"""docker / oci image tars, first pass.

someone hands you an image tar instead of a registry login.
docker save format (manifest.json + config + layer tars) or
an oci layout (index.json + blobs/sha256/...), both are tar
all the way down and the interesting bits are the same:
what user it runs as, what env got baked in, what the
history says was run at build time, and what each layer
actually added -- setuid binaries, /etc/shadow, private
keys, whiteouts where a file was deleted in a later layer
(and is still sitting in the earlier one).

digests get checked for real: oci blobs against their
sha256 name, docker layers against rootfs diff_ids. a
mismatch is a finding, not a shrug. nothing is extracted
to disk, layers are listed from memory with caps, gzip
layers decompressed with a cap. layer contents are not
read beyond names/modes/sizes, this is triage: a clean
listing does not mean clean binaries inside.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import tarfile
from pathlib import Path

MAX_MEMBERS = 100000
MAX_LAYER_ENTRIES = 200000
MAX_LAYER_BYTES = 512 * 1024 * 1024
MAX_JSON = 16 * 1024 * 1024
MAX_TOTAL_LAYER_BYTES = 2 * 1024 * 1024 * 1024

_SECRET_ENV_RX = re.compile(
    r"(?i)(pass(word|wd)?|secret|token|api[_-]?key|"
    r"private[_-]?key|credential|auth)")
_SENSITIVE_PATH_RX = re.compile(
    r"(^|/)(etc/shadow|etc/gshadow|root/\.ssh/|"
    r"home/[^/]+/\.ssh/|\.env($|\.)|[^/]+\.(pem|key|p12|pfx)$|"
    r"id_(rsa|ed25519|ecdsa)($|\.))")
_CURL_PIPE_RX = re.compile(
    r"(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b")
_TMP_EXEC_RX = re.compile(r"^(tmp|var/tmp|dev/shm)/")


class OciError(Exception):
    pass


def _read_member(tf, member, cap, warnings):
    if member.size > cap:
        warnings.append(f"{member.name} is {member.size}b, "
                        f"over {cap}b cap, skipped")
        return None
    fh = tf.extractfile(member)
    if fh is None:
        return None
    data = fh.read(cap + 1)
    if len(data) > cap:
        warnings.append(f"{member.name} grew past cap "
                        "while reading, skipped")
        return None
    return data


def _members(path):
    """first pass: name -> TarInfo, bounded"""
    out = {}
    try:
        with tarfile.open(path, "r:*") as tf:
            for i, member in enumerate(tf):
                if i >= MAX_MEMBERS:
                    break
                out[member.name.lstrip("./")] = member
    except (tarfile.TarError, OSError, EOFError) as e:
        raise OciError(f"not a readable tar: {e}") from None
    if not out:
        raise OciError("tar is empty")
    return out


def _read_named(path, members, name, cap, warnings):
    member = members.get(name.lstrip("./"))
    if member is None:
        return None
    with tarfile.open(path, "r:*") as tf:
        # tarfile is sequential, walk to the member we want
        for current in tf:
            if current.name.lstrip("./") == name.lstrip("./"):
                return _read_member(tf, current, cap, warnings)
    return None


def _json_bytes(raw, what, warnings):
    if raw is None:
        return None
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        warnings.append(f"{what} is not valid json")
        return None


def _analyze_layer(raw, name, limit, warnings):
    """list one layer tar (maybe gzipped), never extract"""
    if raw[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
                raw = gz.read(MAX_LAYER_BYTES + 1)
        except (OSError, EOFError) as e:
            warnings.append(f"layer {name}: gzip failed: {e}")
            return None
        if len(raw) > MAX_LAYER_BYTES:
            warnings.append(f"layer {name}: decompressed over "
                            "cap, skipped")
            return None
    result = {
        "name": name, "tar_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "entries": 0, "files": 0, "dirs": 0, "symlinks": 0,
        "hardlinks": 0, "devices": 0, "total_file_bytes": 0,
        "setuid": [], "world_writable": [], "sensitive": [],
        "whiteouts": [], "opaque_dirs": [], "tmp_executables": [],
        "largest": [], "truncated": False,
    }
    largest = []
    try:
        tf = tarfile.open(fileobj=io.BytesIO(raw), mode="r:")
    except tarfile.TarError as e:
        warnings.append(f"layer {name}: not a tar: {e}")
        return result
    with tf:
        for i, member in enumerate(tf):
            if i >= MAX_LAYER_ENTRIES:
                result["truncated"] = True
                warnings.append(
                    f"layer {name}: entry count capped at "
                    f"{MAX_LAYER_ENTRIES}")
                break
            result["entries"] += 1
            entry = member.name.lstrip("./")
            base = entry.rsplit("/", 1)[-1]
            if base == ".wh..wh..opq":
                result["opaque_dirs"].append(
                    entry.rsplit("/", 1)[0] or "/")
                continue
            if base.startswith(".wh."):
                result["whiteouts"].append(
                    entry[:len(entry) - len(base)]
                    + base[4:])
                continue
            if member.isdir():
                result["dirs"] += 1
                continue
            if member.issym():
                result["symlinks"] += 1
                continue
            if member.islnk():
                result["hardlinks"] += 1
                continue
            if member.isdev():
                result["devices"] += 1
                continue
            if not member.isfile():
                continue
            result["files"] += 1
            result["total_file_bytes"] += member.size
            largest.append((member.size, entry))
            if member.mode & 0o6000:
                result["setuid"].append(
                    {"path": entry,
                     "mode": oct(member.mode & 0o7777)})
            if member.mode & 0o002:
                result["world_writable"].append(entry)
            if _SENSITIVE_PATH_RX.search(entry):
                result["sensitive"].append(entry)
            if _TMP_EXEC_RX.match(entry) and member.mode & 0o111:
                result["tmp_executables"].append(entry)
    largest.sort(reverse=True)
    result["largest"] = [{"path": p, "bytes": s}
                         for s, p in largest[:limit]]
    for key in ("setuid", "world_writable", "sensitive",
                "whiteouts", "opaque_dirs", "tmp_executables"):
        result[key] = result[key][:limit]
    return result


def _config_summary(config, findings, limit):
    if not isinstance(config, dict):
        return None
    inner = config.get("config") or {}
    env, secret_env = [], []
    for item in inner.get("Env") or []:
        key, _, value = str(item).partition("=")
        if _SECRET_ENV_RX.search(key) and value:
            secret_env.append(key)
            env.append(f"{key}={value[:4]}…({len(value)} chars)")
        else:
            env.append(str(item))
    user = inner.get("User") or ""
    if user in ("", "root", "0", "0:0", "root:root"):
        findings.append({
            "severity": "medium", "kind": "runs-as-root",
            "detail": f"config User is {user!r}, container "
                      "runs as root unless the runner "
                      "overrides it"})
    if secret_env:
        findings.append({
            "severity": "high", "kind": "secret-env",
            "detail": "secret-shaped env baked into config: "
                      + ", ".join(secret_env)
                      + " (values redacted, anyone with the "
                      "image has them)"})
    history = []
    for step in config.get("history") or []:
        created_by = str(step.get("created_by") or "")
        history.append({
            "created": step.get("created"),
            "created_by": created_by[:300],
            "empty_layer": bool(step.get("empty_layer")),
        })
        if _CURL_PIPE_RX.search(created_by):
            findings.append({
                "severity": "medium", "kind": "curl-pipe-shell",
                "detail": "build history pipes a download "
                          "into a shell: "
                          + created_by[:200]})
        if "chmod 777" in created_by or "chmod -R 777" \
                in created_by:
            findings.append({
                "severity": "low", "kind": "chmod-777",
                "detail": "build history chmods 777: "
                          + created_by[:200]})
    return {
        "architecture": config.get("architecture"),
        "os": config.get("os"),
        "created": config.get("created"),
        "author": config.get("author"),
        "docker_version": config.get("docker_version"),
        "user": user or None,
        "env": env[:limit],
        "entrypoint": inner.get("Entrypoint"),
        "cmd": inner.get("Cmd"),
        "working_dir": inner.get("WorkingDir"),
        "exposed_ports": sorted(
            (inner.get("ExposedPorts") or {}).keys()),
        "labels": dict(list((inner.get("Labels")
                             or {}).items())[:limit]),
        "volumes": sorted((inner.get("Volumes") or {}).keys()),
        "diff_ids": (config.get("rootfs") or {}).get(
            "diff_ids") or [],
        "history": history[:limit],
    }


def _layer_findings(layers, findings):
    for layer in layers:
        if layer is None:
            continue
        if layer["setuid"]:
            findings.append({
                "severity": "medium", "kind": "setuid-files",
                "detail": f"{layer['name']}: setuid/setgid "
                          + ", ".join(
                              s["path"]
                              for s in layer["setuid"][:5])})
        if layer["sensitive"]:
            findings.append({
                "severity": "high", "kind": "sensitive-files",
                "detail": f"{layer['name']}: "
                          + ", ".join(layer["sensitive"][:5])
                          + " (in the layer tar, deleting in "
                          "a later layer does not remove it)"})
        if layer["tmp_executables"]:
            findings.append({
                "severity": "medium", "kind": "tmp-executables",
                "detail": f"{layer['name']}: executables in "
                          "tmp dirs: " + ", ".join(
                              layer["tmp_executables"][:5])})
        if layer["devices"]:
            findings.append({
                "severity": "low", "kind": "device-files",
                "detail": f"{layer['name']}: "
                          f"{layer['devices']} device nodes "
                          "in the layer"})


def _docker(path, members, manifest, limit, warnings, findings):
    images = []
    total_bytes = [0]
    for entry in manifest[:16]:
        config_raw = _read_named(
            path, members, entry.get("Config") or "",
            MAX_JSON, warnings)
        config = _json_bytes(config_raw, "config", warnings)
        summary = _config_summary(config, findings, limit)
        layers = []
        for layer_name in entry.get("Layers") or []:
            if total_bytes[0] > MAX_TOTAL_LAYER_BYTES:
                warnings.append("total layer bytes over cap, "
                                "remaining layers skipped")
                break
            raw = _read_named(path, members, layer_name,
                              MAX_LAYER_BYTES, warnings)
            if raw is None:
                warnings.append(f"layer {layer_name} missing "
                                "or over cap")
                continue
            total_bytes[0] += len(raw)
            layers.append(_analyze_layer(
                raw, layer_name, limit, warnings))
        # diff_ids are sha256 of the uncompressed layer tars,
        # in order. check them, that is the whole point.
        diff_ids = (summary or {}).get("diff_ids") or []
        checked = [layer for layer in layers if layer]
        if diff_ids and len(diff_ids) == len(checked):
            for layer, diff_id in zip(checked, diff_ids):
                want = diff_id.removeprefix("sha256:")
                layer["diff_id_match"] = \
                    layer["sha256"] == want
                if not layer["diff_id_match"]:
                    findings.append({
                        "severity": "high",
                        "kind": "diff-id-mismatch",
                        "detail": f"{layer['name']} sha256 "
                                  "does not match its "
                                  "rootfs diff_id, layer was "
                                  "tampered with or rebuilt"})
        elif diff_ids:
            warnings.append(
                f"{len(diff_ids)} diff_ids but "
                f"{len(checked)} layers read, diff_id check "
                "skipped")
        _layer_findings(layers, findings)
        images.append({
            "repo_tags": entry.get("RepoTags"),
            "config": summary,
            "layers": layers,
        })
    return images


def _oci_blob(path, members, digest, cap, warnings, findings,
              what):
    algo, _, hexpart = (digest or "").partition(":")
    if algo != "sha256" or not re.fullmatch(r"[0-9a-f]{64}",
                                            hexpart or ""):
        warnings.append(f"{what}: unsupported digest "
                        f"{digest!r}")
        return None
    raw = _read_named(path, members,
                      f"blobs/sha256/{hexpart}", cap, warnings)
    if raw is None:
        warnings.append(f"{what}: blob {hexpart[:12]}… "
                        "missing or over cap")
        return None
    actual = hashlib.sha256(raw).hexdigest()
    if actual != hexpart:
        findings.append({
            "severity": "high", "kind": "digest-mismatch",
            "detail": f"{what} blob sha256 is {actual[:12]}… "
                      f"but it is filed under "
                      f"{hexpart[:12]}…, tampered or corrupt"})
    return raw


def _oci(path, members, index, limit, warnings, findings):
    images = []
    total_bytes = [0]
    manifests = index.get("manifests") or []
    queue = [(m, 0) for m in manifests[:16]]
    while queue and len(images) < 16:
        descriptor, depth = queue.pop(0)
        raw = _oci_blob(path, members,
                        descriptor.get("digest"), MAX_JSON,
                        warnings, findings, "manifest")
        manifest = _json_bytes(raw, "manifest", warnings)
        if not isinstance(manifest, dict):
            continue
        if manifest.get("manifests") and depth < 2:
            # manifest list / index inside the index
            queue.extend((m, depth + 1)
                         for m in manifest["manifests"][:16])
            continue
        config_desc = manifest.get("config") or {}
        config_raw = _oci_blob(
            path, members, config_desc.get("digest"), MAX_JSON,
            warnings, findings, "config")
        config = _json_bytes(config_raw, "config", warnings)
        summary = _config_summary(config, findings, limit)
        layers = []
        for layer_desc in manifest.get("layers") or []:
            if total_bytes[0] > MAX_TOTAL_LAYER_BYTES:
                warnings.append("total layer bytes over cap, "
                                "remaining layers skipped")
                break
            raw_layer = _oci_blob(
                path, members, layer_desc.get("digest"),
                MAX_LAYER_BYTES, warnings, findings, "layer")
            if raw_layer is None:
                continue
            total_bytes[0] += len(raw_layer)
            layer = _analyze_layer(
                raw_layer,
                (layer_desc.get("digest") or "")[:19] + "…",
                limit, warnings)
            if layer:
                layer["media_type"] = layer_desc.get("mediaType")
                layers.append(layer)
        _layer_findings(layers, findings)
        images.append({
            "platform": descriptor.get("platform"),
            "annotations": descriptor.get("annotations"),
            "config": summary,
            "layers": layers,
        })
    return images


def analyze_oci(path, limit=100):
    p = Path(path)
    members = _members(p)
    warnings, findings = [], []
    if "manifest.json" in members:
        raw = _read_named(p, members, "manifest.json",
                          MAX_JSON, warnings)
        manifest = _json_bytes(raw, "manifest.json", warnings)
        if not isinstance(manifest, list) or not manifest:
            raise OciError("manifest.json is not a non-empty "
                           "list, not a docker save tar")
        kind = "docker-save"
        images = _docker(p, members, manifest, limit,
                         warnings, findings)
    elif "index.json" in members:
        raw = _read_named(p, members, "index.json",
                          MAX_JSON, warnings)
        index = _json_bytes(raw, "index.json", warnings)
        if not isinstance(index, dict):
            raise OciError("index.json is not an object, "
                           "not an oci layout")
        kind = "oci-layout"
        images = _oci(p, members, index, limit,
                      warnings, findings)
    else:
        raise OciError("no manifest.json (docker save) and "
                       "no index.json (oci layout) in this "
                       "tar, not an image tar i recognise")
    layer_count = sum(len(i["layers"]) for i in images)
    return {
        "name": p.name, "kind": kind, "size": p.stat().st_size,
        "counts": {"images": len(images),
                   "layers": layer_count,
                   "tar_members": len(members)},
        "images": images,
        "findings": findings,
        "warnings": warnings,
        "error": None,
        "note": "layers listed from memory, nothing extracted "
                "to disk; file contents inside layers are not "
                "read, a clean listing is not a clean image; "
                "digests/diff_ids checked, signatures (cosign "
                "etc) are not",
    }
