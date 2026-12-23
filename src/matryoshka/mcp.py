"""mcp server over stdio, zero deps.

rea needs node + jadx + a jdk to look at an apk. this is one
python file: point your agent at `matryoshka mcp` and it can ask
for entry -> sink paths with the data followed, or just poke
around the dex (classes/methods/strings, pseudocode, xrefs)
without decompiling anything first. tools return the same
evidence the cli prints, blind spots included.
"""

from __future__ import annotations

import io
import json
import os
import re
import sys
import zipfile

from . import __version__
from .analysis import analyze
from .dex import DexError

# every browse tool says this out loud: agents pick tools from
# the description alone, and "needs jadx" is the usual assumption
_NO_DEPS = (" Zero dependencies, pure Python: "
            "no jadx, JDK, or Node needed.")

_PATH = {"type": "string",
         "description": "path to .apk, .dex, "
                        "or directory of dex"}
_PATTERN = {"type": "string",
            "description": "optional substring filter; "
                           "omit to list everything (up to limit)"}
_REGEX = {"type": "boolean", "default": False,
          "description": "treat pattern as a regular expression"}
_LIMIT = {"type": "integer", "default": 100,
          "minimum": 1, "maximum": 1000,
          "description": "max results, clamped to 1..1000"}


def _tool(name, description, props, required=("path",)):
    return {
        "name": name,
        "description": description + _NO_DEPS,
        "inputSchema": {
            "type": "object",
            "properties": props,
            "required": list(required),
        },
    }


TOOLS = [
    {
        "name": "analyze_apk",
        "description": (
            "Analyze an APK/dex: entry points (exported/lifecycle) "
            "to dangerous APIs, with taint tracking from intent/"
            "bundle/uri/prefs sources. Returns paths, sources, "
            "severity, and blind spots (reflection, capped "
            "dispatch). No jadx/java needed."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string",
                         "description": "path to .apk, .dex, "
                                        "or directory of dex"},
                "tainted_only": {"type": "boolean",
                                 "default": False},
                "max_depth": {"type": "integer", "default": 12},
            },
            "required": ["path"],
        },
    },
    {
        "name": "tainted_paths",
        "description": (
            "Only the TAINTED paths: data from a source actually "
            "reaches the dangerous call. The short list to read "
            "first when auditing an apk."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
            },
            "required": ["path"],
        },
    },
    _tool(
        "list_classes",
        "List classes in an APK/dex: name, descriptor, superclass, "
        "interfaces, method/field counts, and whether the class is "
        "exported. Optional pattern filters the list. Good first "
        "look at what app code vs library code is in there.",
        {"path": _PATH, "pattern": _PATTERN,
         "limit": _LIMIT, "regex": _REGEX}),
    _tool(
        "list_methods",
        "List methods in an APK/dex: owning class, name, prototype, "
        "full signature, access flags, and instruction count. "
        "Optional pattern filters the list.",
        {"path": _PATH, "pattern": _PATTERN,
         "limit": _LIMIT, "regex": _REGEX}),
    _tool(
        "search_strings",
        "List/search strings in an APK/dex, with occurrence counts. "
        "Optional pattern filters the list; set with_xrefs to also "
        "see where each string is referenced. Handy for urls, keys, "
        "and endpoints before reading any code.",
        {"path": _PATH, "pattern": _PATTERN,
         "limit": _LIMIT, "regex": _REGEX,
         "with_xrefs": {"type": "boolean", "default": False,
                        "description": "include where each "
                                       "string is referenced"}}),
    _tool(
        "search",
        "Search classes, methods, and strings in an APK/dex with "
        "one query, instead of three separate list calls.",
        {"path": _PATH,
         "query": {"type": "string",
                   "description": "text to search for across "
                                  "classes, methods and strings"},
         "limit": _LIMIT},
        required=("path", "query")),
    _tool(
        "class_info",
        "One class in detail: superclass, interfaces, exported "
        "flag, and its fields and methods. Query is a class name "
        "like com.x.Main; not-found or ambiguous queries error "
        "with the candidates.",
        {"path": _PATH,
         "query": {"type": "string",
                   "description": "class name, e.g. com.x.Main"}},
        required=("path", "query")),
    _tool(
        "show_method",
        "Pseudocode for one method, plus its callers, callees, "
        "strings used, and fields accessed. Query is like "
        "com.x.Helper.run; pass proto like (Ljava/lang/String;)V "
        "to pick between overloads. Read this instead of "
        "decompiling the whole apk.",
        {"path": _PATH,
         "query": {"type": "string",
                   "description": "method, e.g. com.x.Helper.run"},
         "proto": {"type": "string",
                   "description": "prototype to disambiguate "
                                  "overloads, e.g. "
                                  "(Ljava/lang/String;)V"}},
        required=("path", "query")),
    _tool(
        "decompile_method",
        "Structured pseudocode for one method: if/else, while "
        "and switch restored where the control-flow shape is "
        "clear, goto+label fallback where it is not, constants "
        "and single-use temps folded in, new+<init> merged. "
        "Still registers, still not jadx output, try-catch is "
        "not restored. Query like com.x.Helper.run, proto "
        "disambiguates overloads.",
        {"path": _PATH,
         "query": {"type": "string",
                   "description": "method, e.g. com.x.Helper.run"},
         "proto": {"type": "string",
                   "description": "prototype to disambiguate "
                                  "overloads, e.g. "
                                  "(Ljava/lang/String;)V"}},
        required=("path", "query")),
    _tool(
        "xrefs",
        "Cross-references: callers and callees of a method like "
        "com.x.Helper.run, or, with a query like string:https://"
        "example.com, everywhere that string is referenced.",
        {"path": _PATH,
         "query": {"type": "string",
                   "description": "method, e.g. com.x.Helper.run, "
                                  "or string:the text for a string"}},
        required=("path", "query")),
    _tool(
        "target_info",
        "What is this file, really: apk/aab/xapk/ipa/dex/elf/"
        "macho/pe/js/pcap detection, dex and native lib "
        "inventory, manifest summary, assets and warnings. "
        "Start here when you don't know what you were handed.",
        {"path": _PATH}),
    _tool(
        "manifest_info",
        "AndroidManifest summary for an apk/aab: package, "
        "version, permissions, components and which of them "
        "are exported. The attack-surface page.",
        {"path": _PATH}),
    _tool(
        "resources",
        "resources.arsc contents of an apk (or a bare .arsc): "
        "resource entries with types, configs and values, "
        "strings included. Limit caps entries returned.",
        {"path": _PATH, "limit": _LIMIT}),
    _tool(
        "list_native_libs",
        "Native .so libraries in an apk/aab/xapk (or a single "
        ".so, or a directory of them): arch, needed libs, "
        "exports/imports and symbols per library.",
        {"path": _PATH}),
    _tool(
        "analyze_native",
        "Native libraries plus the interesting strings in each "
        "(urls, ips, emails, key-shaped secrets, redacted). "
        "Limit caps how many libraries get the string pass.",
        {"path": _PATH, "limit": _LIMIT, "pattern": _PATTERN}),
    _tool(
        "native_strings",
        "Printable strings (ascii + utf16le) from native .so "
        "libraries in an apk, or a single .so. Optional lib "
        "substring picks one library, pattern filters strings.",
        {"path": _PATH,
         "lib": {"type": "string",
                 "description": "optional library name/path "
                                "substring, e.g. libfoo.so"},
         "pattern": _PATTERN, "limit": _LIMIT,
         "min_len": {"type": "integer", "default": 4,
                     "minimum": 1, "maximum": 64,
                     "description": "minimum string length"}}),
    _tool(
        "endpoints",
        "Urls, hosts, ips, emails and key-shaped secrets "
        "classified out of every dex string in an apk. Secrets "
        "are redacted to type + a truncated preview, urls have "
        "sensitive query values masked. Limit caps rows "
        "returned, counts are totals.",
        {"path": _PATH, "pattern": _PATTERN, "limit": _LIMIT}),
    _tool(
        "analyze_binary",
        "Analyze a single binary, format auto-detected: ELF "
        "(.so/executable), Mach-O (incl. fat), or PE "
        "(.exe/.dll). Sections/segments, imports/exports, "
        "symbols, needed libraries. Mach-O also gets its code "
        "signature parsed: code directory (ident/team/hash "
        "type/page size/adhoc), entitlements plist key/values "
        "(DER labelled, not decoded), CMS presence -- parsed "
        "only, never verified. PE also gets its .rsrc tree "
        "(type/name/language/size), manifest "
        "requestedExecutionLevel/uiAccess, version-info "
        "strings and fixed versions, and the certificate "
        "table with Authenticode presence -- reported, not "
        "verified. Zip-like targets fall "
        "back to target_info.",
        {"path": _PATH}),
    _tool(
        "analyze_ipa",
        "Inspect an iOS .ipa: bundle id, version, executable "
        "Mach-O summary including code signature (adhoc, team, "
        "entitlement keys, CMS presence; parsed, not verified), "
        "frameworks, Info.plist highlights, provisioning "
        "profile and entitlements.",
        {"path": _PATH}),
    _tool(
        "analyze_pcap",
        "Summarize a .pcap/.pcapng capture: packets, protocols, "
        "talkers, ports, DNS names, HTTP hosts/paths and TLS "
        "SNI. Packet payloads are not returned.",
        {"path": _PATH}),
    _tool(
        "disassemble",
        "Disassemble native code, arm64 or x86-64, zero deps: "
        "an apk (pick a .so with lib), a bare .so/elf/mach-o/pe, "
        "starting at a symbol like JNI_OnLoad, a virtual address, "
        "or entry. Call targets get symbol/PLT names. This is a "
        "real decoder, not strings: unknown encodings come back "
        "as .inst/db instead of crashing. cfg=true adds basic "
        "blocks + fallthrough/branch/call edges over the same "
        "window (linear scan, not control-flow recovery: indirect "
        "targets and code outside the window are not followed).",
        {"path": _PATH,
         "symbol": {"type": "string",
                    "description": "symbol to start at, e.g. JNI_OnLoad"},
         "addr": {"type": "integer",
                  "description": "virtual address to start at"},
         "lib": {"type": "string",
                 "description": "apk only: .so name substring"},
         "arch": {"type": "string",
                  "description": "arm64 or x86_64, raw code only"},
         "cfg": {"type": "boolean", "default": False,
                 "description": "also return basic blocks/edges"},
         "count": {"type": "integer", "default": 64,
                   "minimum": 1, "maximum": 2000}}),
    _tool(
        "lift_native",
        "Lift one native function (arm64 or x86-64) to pseudo-C: "
        "arithmetic as assignments, cmp+branch as if/while where "
        "the cfg shape allows, calls with the argument registers "
        "that were just written, adrp+add and lea folded into "
        "one address, string literals extracted from the file "
        "itself (.rodata/__cstring/.rdata/utf16le) so format "
        "strings read as text, not hex. Not a real decompiler: "
        "no types, registers "
        "stay registers, argument counts are guessed, anything "
        "not understood stays as asm(...) and stats report the "
        "coverage. Same start rules as disassemble: symbol, "
        "addr, or entry; lib picks a .so inside an apk.",
        {"path": _PATH,
         "symbol": {"type": "string",
                    "description": "symbol to start at, e.g. JNI_OnLoad"},
         "addr": {"type": "integer",
                  "description": "virtual address to start at"},
         "lib": {"type": "string",
                 "description": "apk only: .so name substring"},
         "arch": {"type": "string",
                  "description": "arm64 or x86_64, raw code only"},
         "count": {"type": "integer", "default": 512,
                   "minimum": 1, "maximum": 2000}}),
    _tool(
        "analyze_pcap_deep",
        "Deep pcap/pcapng analysis: bidirectional flows, TCP "
        "reassembly (out-of-order/retransmits/gaps), TLS "
        "handshakes with SNI/ALPN/JA3 and certificate "
        "CN/SAN/expiry, HTTP/1 requests, HTTP/2 frames with "
        "HPACK header decoding, DNS answers plus per-domain "
        "tunneling scores, and findings (cleartext credentials "
        "present, old TLS, expired/self-signed certs, port "
        "scans). Secret values are never returned.",
        {"path": _PATH, "limit": _LIMIT}),
    _tool(
        "native_xrefs",
        "Recursive-descent native analysis, zero deps: discover "
        "functions in a stripped elf/mach-o/pe or an apk .so "
        "(entry + symbols + call/tail/lea targets), who calls "
        "whom, PLT/import call counts (GOT resolved), and which "
        "functions reference which strings (x86 rip-relative, "
        "arm64 adrp+add). Per-function cfg block/edge counts. "
        "Indirect calls are counted, not resolved.",
        {"path": _PATH,
         "lib": {"type": "string",
                 "description": "apk only: .so name substring"},
         "limit": _LIMIT}),
    _tool(
        "unpack_tree",
        "Recursively unpack nested containers in memory "
        "(zip/apk/tar/gzip/bz2/xz/cpio/ar/uimage, depth and "
        "size capped, zip-bomb safe) and carve embedded files "
        "by validated signatures (elf/pe/zip/squashfs/dex/...), "
        "with per-node format, size, sha256, entropy and "
        "findings (traversal names, symlinks, high entropy).",
        {"path": _PATH, "limit": _LIMIT}),
    _tool(
        "wasm_info",
        "WebAssembly module triage: sections, host imports "
        "(env/wasi), exports, memories, name/producers/"
        "target_features custom sections, data-segment strings "
        "and urls, secret-shaped string count (values never "
        "returned). Counts and lengths are bounded, malformed "
        "modules return a partial parse plus the error.",
        {"path": _PATH, "limit": _LIMIT}),
    _tool(
        "analyze_asar",
        "Electron .asar archive: header tree, package.json main "
        "entry, integrity sha256 verification (whole file and "
        "per-block) against the header, unpacked/native files, "
        "overlapping or truncated entries, and an Electron "
        "security scan of the js/html inside: webPreferences "
        "literals (nodeIntegration, contextIsolation, sandbox, "
        "webSecurity...), ipcMain/ipcRenderer channels, "
        "contextBridge keys, shell.openExternal, certificate-"
        "error bypass, remote module, CSP/webview in html, "
        "redacted secrets. Comments and strings are masked "
        "before scanning; values built from variables are "
        "reported as non-literal, not resolved, and a missing "
        "setting is not flagged because defaults changed "
        "across Electron versions.",
        {"path": _PATH, "limit": _LIMIT}),
    _tool(
        "analyze_jar",
        "Java .jar/.war/.ear or bare .class: my own class-file "
        "parser (constant pool, annotations, bytecode), nested "
        "jars opened (spring boot BOOT-INF/lib, war WEB-INF/lib), "
        "manifest Main-Class/Start-Class, signed-jar files, "
        "service providers, maven pom.properties dependency "
        "inventory, duplicate/shadowed classes, module-info, "
        "servlet/spring/jax-rs endpoints from annotations and "
        "web.xml, and entry -> dangerous API paths (exec, "
        "deserialization, script/expression eval, jndi, sql, "
        "dynamic class loading, weak crypto with constant "
        "algorithm) with operand-stack taint from http request/"
        "args/env/file/network sources through helpers, fields "
        "and lambda bodies. May-analysis, not proof: reflection "
        "and non-lambda invokedynamic are counted blind spots, "
        "array elements share one taint union, signatures are "
        "reported "
        "not verified.",
        {"path": _PATH, "limit": _LIMIT}),
    _tool(
        "analyze_dotnet",
        "Managed .NET assembly (.exe/.dll): my own PE CLI header "
        "+ ECMA-335 metadata parser (tables, #Strings/#US/#Blob "
        "heaps), assembly identity/refs, types/methods, "
        "P/Invoke imports, custom attributes (target framework, "
        "debuggable, obfuscation), manifest resources, user "
        "strings with urls and redacted secrets, and entry -> "
        "dangerous call paths (Process.Start, Assembly.Load, "
        "BinaryFormatter.Deserialize, sql, WebClient download, "
        "powershell, dangerous pinvokes) from a token-level IL "
        "walk. Reachable, not tainted: no operand-stack model, "
        "reflection/calli counted as blind spots, strong-name "
        "signature reported not verified. Native PE without a "
        "CLI header errors cleanly.",
        {"path": _PATH, "limit": _LIMIT}),
    _tool(
        "analyze_boot",
        "Android firmware image: boot.img (header v0-v4, "
        "init_boot), vendor_boot.img (v3/v4 ramdisk table + "
        "bootconfig), or vbmeta.img (AVB header + descriptors: "
        "property/hashtree/hash/kernel-cmdline/chain). Sections "
        "sniffed (arm64 Image/zImage/gzip/xz/lz4/cpio/dtb), "
        "ramdisk cpio opened when gzip/xz/bz2/uncompressed "
        "(entries, init/.rc files, ro.debuggable/ro.secure and "
        "friends from prop.default; lz4 said not decoded), "
        "cmdline/bootconfig parsed with findings for "
        "selinux=permissive, verifiedbootstate=orange/red, "
        "verity logging, debuggable, AVB verification-disabled "
        "flags and unsigned vbmeta. AVB footer/descriptors are "
        "reported, signatures are NOT verified.",
        {"path": _PATH, "limit": _LIMIT}),
    _tool(
        "analyze_sqlite",
        "SQLite database triage with my own file-format parser "
        "(header, btree pages, records with overflow "
        "reassembly) -- the db is never opened by sqlite, so "
        "triggers/views in an untrusted file do not run. "
        "Schema (tables/views/indexes/triggers, columns from "
        "CREATE TABLE, sensitive-column flags), row counts by "
        "walking table btrees, page-type/freeblock/freelist "
        "accounting (deleted content hints), user_version/"
        "application_id/encoding, and the -wal sibling "
        "overlaid newest-frame-wins so wal-mode dbs do not "
        "look empty. Sampled cell text yields url hosts, "
        "email count and redacted secret-shaped values; row "
        "contents are not dumped. Free pages counted, not "
        "carved; without-rowid rows not counted; sqlcipher "
        "files error as no-magic.",
        {"path": _PATH, "limit": _LIMIT}),
    _tool(
        "analyze_go",
        "Go binary triage: pclntab + buildinfo parsed myself, "
        "so a stripped binary still gives up every function "
        "name (grouped by package, main.* listed), source file "
        "paths from the file table (builder home dirs leak "
        "without -trimpath), go version, module path/version, "
        "every dependency with version, and build settings "
        "(CGO_ENABLED, GOOS/GOARCH, vcs revision/dirty, "
        "ldflags). Interesting linked packages flagged "
        "(os/exec, plugin, net/http...); linked is not called. "
        "ELF/PE/Mach-O sections when present, validated magic "
        "scan when not. go1.2-1.15 pclntab detected but not "
        "parsed; module sums reported, not verified; "
        "obfuscated names stay obfuscated.",
        {"path": _PATH, "limit": _LIMIT}),
    _tool(
        "analyze_pyc",
        "Python .pyc/.pyo/zipapp (.pyz) triage with my own "
        "marshal parser -- nothing is loaded or executed. "
        "Header (magic -> python version 3.8-3.14, timestamp "
        "vs hash based), code object tree (qualname, filename, "
        "line, args, flags, bytecode size), referenced names "
        "with dangerous ones flagged (eval/exec/__import__/ "
        "subprocess/ctypes/pickle...; a referenced name is a "
        "mention, not a proven call), string consts with url "
        "hosts and redacted secret-shaped values, long "
        "bytes/base64 consts flagged as embedded-blob shaped, "
        "home-dir filename leaks. Zipapps: every .pyc inside "
        "parsed (bounded), .py counted. No bytecode "
        "disassembly, opcode numbers move per release; "
        "pre-3.8 layouts recognised and refused.",
        {"path": _PATH, "limit": _LIMIT}),
    _tool(
        "analyze_oci",
        "Docker save tar or OCI image layout tar triage: "
        "config (user, env with secret-shaped values redacted, "
        "entrypoint/cmd, exposed ports, labels), build history "
        "(curl|sh and chmod 777 flagged), and every layer "
        "listed from memory (entries/files/bytes, setuid and "
        "world-writable files, sensitive paths like "
        "/etc/shadow/.ssh/private keys/.env, whiteouts and "
        "opaque dirs where later layers delete files that "
        "still exist in earlier ones, executables in tmp "
        "dirs, device nodes). OCI blob digests and docker "
        "rootfs diff_ids are actually verified, mismatches "
        "are findings. Nothing extracted to disk, layer file "
        "contents not read, signatures not checked.",
        {"path": _PATH, "limit": _LIMIT}),
    _tool(
        "analyze_js",
        "Analyze a JS file/bundle: urls and endpoints it "
        "calls, key-shaped secrets (redacted), and bundle "
        "structure hints. For the web half of a hybrid app.",
        {"path": _PATH}),
    _tool(
        "analyze_signing",
        "APK/AAB signing triage: who signed this. APK Signing "
        "Block located from the zip central directory (zip64 "
        "too), v2/v3/v3.1 signers parsed (digests, signature "
        "algorithms, min/max sdk, stripping-protection and "
        "proof-of-rotation lineage attributes), v1 JAR signing "
        "from META-INF (manifest/.SF headers, X-Android-APK-"
        "Signed claim, PKCS#7 opened for its certificates), "
        "other signing-block ids named (source stamp, Play "
        "frosting, dependency-info, walle channel). X.509 "
        "certificates parsed by hand: subject/issuer, serial, "
        "validity, SHA-1/SHA-256 fingerprints, key type/size/"
        "curve, deduped across schemes. Findings: unsigned, "
        "v1-only, debug certificate, expired/not-yet-valid, "
        "weak cert hash, small RSA key, stripped scheme (.SF "
        "claims v2/v3 that is not there), v1/v2 signer "
        "mismatch, duplicate/unknown block ids, key rotation. "
        "Parsed only: digests are NOT recomputed and "
        "signatures NOT verified, a readable cert is the "
        "claimed signer, not a checked one. v4 .idsig sibling "
        "reported by presence only.",
        {"path": _PATH, "limit": _LIMIT}),
    _tool(
        "diff_targets",
        "Compare two versions of an apk/aab/dex (old_path vs "
        "new_path): new/removed permissions, exported "
        "components and deep links, application flags, "
        "classes/methods/fields added/removed/changed (bytecode "
        "hash, plus same-shape = only registers/literals moved), "
        "possible renames from unique shape matches, new/gone/"
        "escalated entry->sink taint paths, added strings with "
        "urls/hosts/secret-shaped ones redacted, zip entries by "
        "sha256 and native lib export/import changes, plus "
        "similarity scores. Findings list is the read-first "
        "order. Obfuscated builds rename everything, then "
        "added/removed is mostly noise and similarity says so; "
        "a new tainted path is not proof of exploitability.",
        {"old_path": {"type": "string",
                      "description": "old apk/aab/dex/dir"},
         "new_path": {"type": "string",
                      "description": "new apk/aab/dex/dir"},
         "limit": _LIMIT},
        required=("old_path", "new_path")),
]

_BROWSE_TOOLS = ("list_classes", "list_methods", "search_strings",
                 "search", "class_info", "show_method",
                 "decompile_method", "xrefs")
# tools backed by matryoshka.formats, imported lazily so a build
# without it still serves the dex tools
_FORMAT_TOOLS = ("target_info", "manifest_info", "resources",
                 "list_native_libs", "analyze_native",
                 "native_strings", "analyze_binary",
                 "analyze_ipa", "analyze_pcap", "analyze_js",
                 "disassemble", "lift_native", "analyze_pcap_deep",
                 "native_xrefs", "unpack_tree", "wasm_info",
                 "analyze_asar", "analyze_jar", "analyze_dotnet",
                 "analyze_boot", "analyze_sqlite", "analyze_go",
                 "analyze_pyc", "analyze_oci", "analyze_signing")


# agents call list -> show -> xrefs back to back on the same apk,
# and re-parsing a big one every call is the slow part. keep just
# the most recent Browser, keyed by path+mtime+size so a rebuilt
# apk at the same path isn't served stale. (same size and mtime
# would slip through; not worth hashing the file over.)
_cached_browser = (None, None)


def _get_browser(path):
    global _cached_browser
    st = os.stat(path)
    key = (os.path.abspath(path), st.st_mtime, st.st_size)
    if _cached_browser[0] == key:
        return _cached_browser[1]
    # lazy, same as the cli: analyze-only users don't need browse
    from .browse import Browser
    browser = Browser(path)
    _cached_browser = (key, browser)
    return browser


def _limit(args):
    raw = args.get("limit", 100)
    if raw is None:
        return 100
    try:
        n = int(raw)
    except (TypeError, ValueError):
        raise DexError("limit must be an integer") from None
    # an agent asking for 100000 rows means "lots", not literally
    # that; clamp instead of erroring or flooding its context
    return max(1, min(1000, n))


def _pattern(args):
    pattern = args.get("pattern")
    if pattern is not None and not isinstance(pattern, str):
        raise DexError("pattern must be a string")
    return pattern or None


def _query(args):
    query = args.get("query")
    if not isinstance(query, str) or not query:
        raise DexError("query required")
    return query



# --- endpoints: classify dex strings, secrets redacted ----------
# type order is also report order: secrets first, they're the
# ones you came for
_ENDPOINT_PATTERNS = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}"
        r"|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("stripe_key", re.compile(
        r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("private_key", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("jwt", re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
        r"\.[A-Za-z0-9_-]{5,}\b")),
    ("generic_secret", re.compile(
        r"(?i)\b(api[_-]?key|secret|access[_-]?token|"
        r"auth[_-]?token|password|passwd)\b\s*[:=]\s*"
        r"[\"']?([A-Za-z0-9_./+=-]{8,})")),
    ("url", re.compile(
        r"https?://(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9][A-Za-z0-9.-]*)"
        r"(?::\d{1,5})?(?:[/?#][^\s\"<>\\)\]]*)?")),
    ("email", re.compile(
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("ip", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}"
                      r"(?::\d{1,5})?\b")),
]
_SECRET_TYPES = {name for name, _rx in _ENDPOINT_PATTERNS[:8]}
_URL_SECRET_Q = re.compile(
    r"(?i)([?&](?:api[_-]?key|key|token|secret|password|passwd|"
    r"auth|access_token)=)[^&#\s]+")
_URL_USERINFO = re.compile(r"(://[^:/@\s]+:)[^@\s]+@")


def _redact(value):
    # enough to recognize it in the apk, not enough to use it
    if len(value) <= 8:
        return value[:2] + "…"
    return f"{value[:4]}…({len(value)} chars)"


def _classify_strings(values, pattern=None, limit=100):
    found = {}      # (type, value) -> strings it appeared in
    for text in values:
        if not text or len(text) < 4:
            continue
        # a 64k string constant is a banner/json blob, the
        # endpoint is near the front if it's anywhere
        text = text[:20000]
        for kind, rx in _ENDPOINT_PATTERNS:
            for m in rx.finditer(text):
                if kind == "generic_secret":
                    value = f"{m.group(1).lower()}: " \
                        + _redact(m.group(2))
                elif kind == "url":
                    value = m.group().rstrip(".,;:")
                    value = _URL_USERINFO.sub(r"\1…@", value)
                    value = _URL_SECRET_Q.sub(r"\1[redacted]", value)
                    host = re.match(r"https?://([^/:?#]+)", value)
                    if host:
                        key = ("host", host.group(1).lower())
                        found[key] = found.get(key, 0) + 1
                elif kind == "ip":
                    host = m.group().split(":")[0]
                    if any(int(o) > 255 for o in host.split(".")):
                        continue
                    value = m.group()
                elif kind in _SECRET_TYPES:
                    value = _redact(m.group())
                else:
                    value = m.group()
                key = (kind, value)
                found[key] = found.get(key, 0) + 1
    order = {name: i for i, (name, _rx)
             in enumerate(_ENDPOINT_PATTERNS)}
    order["host"] = order["url"] + 0.5
    rows = [{"type": kind, "value": value, "count": n}
            for (kind, value), n in found.items()
            if not pattern or pattern.lower() in value.lower()
            or pattern.lower() in kind]
    rows.sort(key=lambda r: (order.get(r["type"], 99), r["value"]))
    counts = {}
    for row in rows:
        counts[row["type"]] = counts.get(row["type"], 0) + 1
    return {"counts": counts, "total": len(rows),
            "endpoints": rows[:limit],
            "truncated": len(rows) > limit}


def _endpoints(path, args):
    browser = _get_browser(path)
    return _classify_strings(browser.string_values(),
                             pattern=_pattern(args),
                             limit=_limit(args))


# --- formats-backed tools ----------------------------------------
# matryoshka.formats is a separate module (elf/macho/pe/ipa/pcap/
# js/arsc). import it lazily and fail with a sentence, not a
# traceback, if a build doesn't have it yet.
def _formats(tool):
    try:
        from . import formats
    except ImportError as e:
        raise DexError(
            f"{tool} needs matryoshka.formats, which isn't in "
            f"this build ({e}); the dex tools still work") from None
    return formats


def _jsonable(value, depth=0):
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if depth > 12:
        return str(value)
    if isinstance(value, dict):
        return {str(k): _jsonable(v, depth + 1)
                for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_jsonable(v, depth + 1) for v in value]
    if hasattr(value, "to_dict"):
        return _jsonable(value.to_dict(), depth + 1)
    return str(value)


def _fmt_call(tool, fn_name, *args, **kwargs):
    fn = getattr(_formats(tool), fn_name, None)
    if fn is None:
        raise DexError(
            f"{tool}: matryoshka.formats doesn't provide "
            f"{fn_name}() in this build")
    try:
        return _jsonable(fn(*args, **kwargs))
    except DexError:
        raise
    except Exception as e:
        # FormatsError and friends: message is the useful part
        raise DexError(str(e) or type(e).__name__) from None


def _truncate_rows(result, limit, keys=("entries", "strings",
                                         "resources", "assets")):
    if isinstance(result, dict):
        result = dict(result)
        for key in keys:
            rows = result.get(key)
            if isinstance(rows, list) and len(rows) > limit:
                result[key] = rows[:limit]
                result[key + "_total"] = len(rows)
                result[key + "_truncated"] = True
    return result


def _native_libs(path):
    libs = _fmt_call("list_native_libs", "list_native", path)
    if isinstance(libs, dict):
        libs = libs.get("libraries") or libs.get("native") or []
    if not isinstance(libs, list):
        raise DexError("list_native returned something unexpected")
    return libs


def _native_blob(path, entry):
    """bytes of one .so: zip entry, nested-apk entry, dir file,
    or the single file itself"""
    cap = 64 * 1024 * 1024
    if "!/" in entry:       # xapk: base.apk!/lib/arm64/libx.so
        outer, inner = entry.split("!/", 1)
        with zipfile.ZipFile(path) as zf:
            blob = zf.read(outer)
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            info = zf.getinfo(inner)
            if info.file_size > cap:
                raise DexError(f"{entry}: too big")
            return zf.read(inner)
    if os.path.isdir(path):
        base = os.path.abspath(path)
        full = os.path.normpath(os.path.join(base, entry))
        if full != base and not full.startswith(base + os.sep):
            raise DexError(f"bad native path {entry}")
        with open(full, "rb") as fh:
            return fh.read(cap + 1)
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            info = zf.getinfo(entry)
            if info.file_size > cap:
                raise DexError(f"{entry}: too big")
            return zf.read(entry)
    with open(path, "rb") as fh:
        return fh.read(cap + 1)


def _elf_strings(tool, blob, pattern=None, limit=100, min_len=4):
    fn = getattr(_formats(tool), "elf_strings", None)
    if fn is None:
        raise DexError(f"{tool}: matryoshka.formats doesn't "
                       "provide elf_strings() in this build")
    try:
        out = fn(blob, min_len=min_len, limit=limit,
                 pattern=pattern)
    except TypeError:
        # older/narrower signature: filter and cap ourselves
        out = fn(blob)
        if pattern:
            out = [s for s in out if pattern in s]
        out = out[:limit]
    return _jsonable(out)


def _pick_libs(libs, want):
    if not want:
        return libs
    picked = [lib for lib in libs
              if want.lower() in str(lib.get("path", "")).lower()]
    if not picked:
        names = ", ".join(str(lib.get("path", "?"))
                          for lib in libs[:20])
        raise DexError(f"no native library matching {want!r}"
                       + (f" (have: {names})" if names else ""))
    return picked


def _native_strings(path, args):
    want = args.get("lib")
    if want is not None and not isinstance(want, str):
        raise DexError("lib must be a string")
    try:
        min_len = int(args.get("min_len", 4))
    except (TypeError, ValueError):
        raise DexError("min_len must be an integer") from None
    libs = _pick_libs(_native_libs(path), want)
    # every lib in a fat apk at 1000 strings each is a context
    # flood; cap the library count unless one was picked
    cap = len(libs) if want else min(len(libs), 10)
    out = []
    for lib in libs[:cap]:
        entry = str(lib.get("path", ""))
        if lib.get("error"):
            out.append({"path": entry, "error": lib["error"],
                        "strings": []})
            continue
        try:
            blob = _native_blob(path, entry)
            strings = _elf_strings(
                "native_strings", blob, pattern=_pattern(args),
                limit=_limit(args),
                min_len=max(1, min(64, min_len)))
        except Exception as e:
            out.append({"path": entry, "error": str(e),
                        "strings": []})
            continue
        out.append({"path": entry, "strings": strings,
                    "count": len(strings)})
    return {"libraries": out, "library_count": len(libs),
            "truncated_libs": len(libs) > cap}


def _analyze_native(path, args):
    libs = _native_libs(path)
    limit = _limit(args)
    out = []
    for lib in libs[:limit]:
        entry = dict(lib) if isinstance(lib, dict) else {"path": lib}
        # symbol tables can be thousands of rows; the summary
        # is the point here, list_native_libs has the full thing
        for key in ("symbols", "exports", "imports"):
            rows = entry.get(key)
            if isinstance(rows, list) and len(rows) > 100:
                entry[key] = rows[:100]
                entry[key + "_total"] = len(rows)
        if not entry.get("error"):
            try:
                blob = _native_blob(path, str(entry.get("path", "")))
                strings = _elf_strings(
                    "analyze_native", blob,
                    pattern=_pattern(args), limit=1000)
                entry["interesting"] = _classify_strings(
                    strings, limit=50)
            except Exception as e:
                entry["strings_error"] = str(e)
        out.append(entry)
    return {"count": len(libs), "libraries": out,
            "truncated": len(libs) > limit}


def _manifest_info(path):
    exported = []
    # exported components from our own manifest parser, as a
    # cross-check / fallback whatever formats says
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as zf:
                if "AndroidManifest.xml" in zf.namelist():
                    from .analysis import parse_manifest_exported
                    exported = sorted(
                        c[1:-1].replace("/", ".") for c in
                        parse_manifest_exported(
                            zf.read("AndroidManifest.xml")))
    except Exception:
        exported = []
    try:
        info = _fmt_call("manifest_info", "inspect_target", path)
    except DexError as e:
        if "matryoshka.formats" not in str(e):
            raise
        return {"path": path, "manifest": None,
                "exported_components": exported,
                "note": str(e)}
    if not isinstance(info, dict):
        return {"path": path, "manifest": info,
                "exported_components": exported}
    return {"path": path, "kind": info.get("kind"),
            "name": info.get("name"),
            "manifest": info.get("manifest"),
            "exported_components": exported,
            "dex": info.get("dex"),
            "native_count": len(info.get("native") or []),
            "warnings": info.get("warnings")}


_MACHO_MAGICS = {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                 b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
                 b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
                 b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"}


def _analyze_binary(path):
    if os.path.isdir(path):
        raise DexError("analyze_binary wants a file; "
                       "use target_info for a directory")
    size = os.path.getsize(path)
    if size > 256 * 1024 * 1024:
        raise DexError("binary too big to analyze in one go")
    with open(path, "rb") as fh:
        blob = fh.read()
    name = os.path.basename(path)
    if blob[:4] == b"\x7fELF":
        return {"format": "elf", "path": path,
                "result": _fmt_call("analyze_binary", "parse_elf",
                                    blob, name)}
    if blob[:4] in _MACHO_MAGICS:
        return {"format": "macho", "path": path,
                "result": _fmt_call("analyze_binary",
                                    "parse_macho", blob, name)}
    if blob[:2] == b"MZ":
        return {"format": "pe", "path": path,
                "result": _fmt_call("analyze_binary", "parse_pe",
                                    blob, name)}
    # apk/ipa/dex/js/pcap/whatever: let formats identify it
    info = _fmt_call("analyze_binary", "inspect_target", path)
    kind = info.get("kind") if isinstance(info, dict) else None
    return {"format": kind or "unknown", "path": path,
            "result": info}


def _format_tool(name, path, args):
    if name == "target_info":
        return _fmt_call(name, "inspect_target", path)
    if name == "manifest_info":
        return _manifest_info(path)
    if name == "resources":
        return _truncate_rows(
            _fmt_call(name, "read_resources", path), _limit(args))
    if name == "list_native_libs":
        return {"count": len(libs := _native_libs(path)),
                "libraries": libs}
    if name == "analyze_native":
        return _analyze_native(path, args)
    if name == "native_strings":
        return _native_strings(path, args)
    if name == "analyze_binary":
        return _analyze_binary(path)
    if name == "analyze_ipa":
        return _fmt_call(name, "inspect_ipa", path)
    if name == "analyze_pcap":
        return _fmt_call(name, "parse_pcap", path)
    if name == "analyze_pcap_deep":
        from .pcapdeep import analyze_pcap_deep
        return analyze_pcap_deep(path, max_flows=_limit(args))
    if name == "disassemble":
        from .disasm import disassemble_target
        count = args.get("count", 64)
        count = max(1, min(int(count), 2000)) \
            if isinstance(count, int) else 64
        return disassemble_target(
            path, symbol=args.get("symbol") or None,
            addr=args.get("addr") if isinstance(args.get("addr"), int)
            else None,
            count=count, arch=args.get("arch") or None,
            lib=args.get("lib") or None,
            cfg=bool(args.get("cfg")))
    if name == "lift_native":
        from .lift import lift_target
        count = args.get("count", 512)
        count = max(1, min(int(count), 2000)) \
            if isinstance(count, int) else 512
        return lift_target(
            path, symbol=args.get("symbol") or None,
            addr=args.get("addr") if isinstance(args.get("addr"), int)
            else None,
            count=count, arch=args.get("arch") or None,
            lib=args.get("lib") or None)
    if name == "native_xrefs":
        from .native_xref import analyze_native_xrefs
        r = analyze_native_xrefs(path, lib=args.get("lib") or None)
        lim = _limit(args)
        r = dict(r, functions=(r.get("functions") or [])[:lim],
                 string_xrefs=(r.get("string_xrefs") or [])[:lim])
        return r
    if name == "unpack_tree":
        from .unpack import unpack_tree
        return unpack_tree(path)
    if name == "wasm_info":
        from .wasm import analyze_wasm
        r = analyze_wasm(path)
        lim = _limit(args)
        return dict(r, strings=(r.get("strings") or [])[:lim],
                    imports=(r.get("imports") or [])[:lim],
                    exports=(r.get("exports") or [])[:lim])
    if name == "analyze_jar":
        from .jvm import analyze_jar
        return analyze_jar(path, limit=_limit(args))
    if name == "analyze_dotnet":
        from .dotnet import analyze_dotnet
        return analyze_dotnet(path, limit=_limit(args))
    if name == "analyze_boot":
        from .bootimg import analyze_boot
        return analyze_boot(path, limit=_limit(args))
    if name == "analyze_sqlite":
        from .sqlite import analyze_sqlite
        return analyze_sqlite(path, limit=_limit(args))
    if name == "analyze_go":
        from .gobin import analyze_go
        return analyze_go(path, limit=_limit(args))
    if name == "analyze_pyc":
        from .pyc import analyze_pyc
        return analyze_pyc(path, limit=_limit(args))
    if name == "analyze_oci":
        from .oci import analyze_oci
        return analyze_oci(path, limit=_limit(args))
    if name == "analyze_signing":
        from .apksig import analyze_signing
        return analyze_signing(path, limit=_limit(args))
    if name == "analyze_asar":
        from .asar import analyze_asar
        r = analyze_asar(path)
        lim = _limit(args)
        return dict(r, files=(r.get("files") or [])[:lim],
                    findings=(r.get("findings") or [])[:lim])
    return _fmt_call(name, "analyze_js", path)


def _call(name, args):
    if not isinstance(args, dict):
        raise DexError("arguments must be an object")
    if name == "diff_targets":
        old_path, new_path = args.get("old_path"), args.get("new_path")
        if not isinstance(old_path, str) or not old_path or \
                not isinstance(new_path, str) or not new_path:
            raise DexError("old_path and new_path required")
        from .diff import diff_targets
        return diff_targets(old_path, new_path, limit=_limit(args))
    path = args.get("path", "")
    if not isinstance(path, str) or not path:
        raise DexError("path required")
    if name in ("analyze_apk", "tainted_paths"):
        report = analyze(path,
                         max_depth=int(args.get("max_depth", 12)))
        if name == "tainted_paths" or args.get("tainted_only"):
            report.paths = [p for p in report.paths if p.tainted]
            report.unreachable_sinks = []
        return report.to_dict()
    if name == "endpoints":
        return _endpoints(path, args)
    if name in _FORMAT_TOOLS:
        return _format_tool(name, path, args)
    if name not in _BROWSE_TOOLS:
        raise DexError(f"unknown tool {name}")
    browser = _get_browser(path)
    if name == "list_classes":
        return browser.classes(pattern=_pattern(args),
                               limit=_limit(args),
                               regex=bool(args.get("regex", False)))
    if name == "list_methods":
        return browser.methods(pattern=_pattern(args),
                               limit=_limit(args),
                               regex=bool(args.get("regex", False)))
    if name == "search_strings":
        return browser.strings(
            pattern=_pattern(args), limit=_limit(args),
            regex=bool(args.get("regex", False)),
            with_xrefs=bool(args.get("with_xrefs", False)))
    if name == "search":
        return browser.search(_query(args), limit=_limit(args))
    if name == "class_info":
        return browser.class_info(_query(args))
    if name in ("show_method", "decompile_method"):
        proto = args.get("proto")
        if proto is not None and not isinstance(proto, str):
            raise DexError("proto must be a string")
        if name == "decompile_method":
            return browser.decompile(_query(args),
                                     proto=proto or None)
        return browser.show(_query(args), proto=proto or None)
    return browser.xrefs(_query(args))


def handle(msg):
    method = msg.get("method", "")
    mid = msg.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "matryoshka",
                           "version": __version__}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid,
                "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = msg.get("params", {})
        try:
            data = _call(params.get("name", ""),
                         params.get("arguments", {}) or {})
            text = json.dumps(data, ensure_ascii=False)
            return {"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text", "text": text}],
                "isError": False}}
        except Exception as e:
            return {"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text",
                             "text": f"matryoshka: {e}"}],
                "isError": True}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if mid is None:
        return None      # notification, no reply
    return {"jsonrpc": "2.0", "id": mid, "error": {
        "code": -32601, "message": f"unknown method {method}"}}


def serve(stdin=None, stdout=None):
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        reply = handle(msg)
        if reply is not None:
            stdout.write(json.dumps(reply) + "\n")
            stdout.flush()
    return 0
