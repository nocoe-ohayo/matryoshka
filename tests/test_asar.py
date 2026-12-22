import hashlib
import io
import json
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from matryoshka.asar import parse_asar  # noqa: E402
from matryoshka.cli import main  # noqa: E402

BLOCK = 4096


def _integrity(blob):
    return {
        "algorithm": "SHA256",
        "hash": hashlib.sha256(blob).hexdigest(),
        "blockSize": BLOCK,
        "blocks": [hashlib.sha256(blob[i:i + BLOCK]).hexdigest()
                   for i in range(0, len(blob), BLOCK)],
    }


def build_asar(spec, integrity=True):
    """spec: nested dict. leaf is bytes, or a dict with _data /
    _unpacked / _executable / _link / _offset / _size overrides.
    built the way @electron/asar writes it: size pickle, header
    pickle (json string), then file bytes back to back."""
    blobs = []
    offset = [0]

    def node(value):
        if isinstance(value, dict) and "_data" not in value \
                and "_link" not in value:
            return {"files": {k: node(v)
                              for k, v in value.items()}}
        if isinstance(value, (bytes, bytearray)):
            value = {"_data": bytes(value)}
        if "_link" in value:
            return {"link": value["_link"]}
        data = value.get("_data", b"")
        entry = {"size": value.get("_size", len(data))}
        if value.get("_unpacked"):
            entry["unpacked"] = True
        else:
            entry["offset"] = str(value.get("_offset",
                                            offset[0]))
            if "_offset" not in value:
                blobs.append(data)
                offset[0] += len(data)
        if value.get("_executable"):
            entry["executable"] = True
        if integrity and value.get("_integrity", True):
            entry["integrity"] = _integrity(data)
        return entry

    header = json.dumps({"files": {k: node(v)
                                   for k, v in spec.items()}},
                        separators=(",", ":")).encode()
    aligned = (len(header) + 3) & ~3
    header_pickle = struct.pack("<II", 4 + aligned, len(header)) \
        + header + b"\x00" * (aligned - len(header))
    size_pickle = struct.pack("<II", 4, len(header_pickle))
    return size_pickle + header_pickle + b"".join(blobs)


MAIN_INSECURE = b"""
const {app, BrowserWindow, ipcMain, shell} = require('electron');
function create() {
  const win = new BrowserWindow({
    webPreferences: {
      nodeIntegration: true,
      contextIsolation: false,
      sandbox: false,
      preload: __dirname + '/preload.js'
    }
  });
  win.loadURL('https://example.com/app');
  ipcMain.handle('open-file', async () => 1);
  shell.openExternal(userSuppliedUrl);
}
"""

MAIN_SECURE = b"""
const {BrowserWindow} = require('electron');
const win = new BrowserWindow({webPreferences: {
  nodeIntegration: false, contextIsolation: true,
  sandbox: true, preload: 'preload.js'}});
win.webContents.on('will-navigate', (e) => e.preventDefault());
win.webContents.setWindowOpenHandler(() => ({action: 'deny'}));
"""

PRELOAD = b"""
const {contextBridge, ipcRenderer} = require('electron');
contextBridge.exposeInMainWorld('api', {
  open: () => ipcRenderer.invoke('open-file')
});
"""


def app_spec(main=MAIN_INSECURE, html=None):
    if html is None:
        html = (b"<html><head></head><body>"
                b"<webview allowpopups></webview>"
                b"<script src='r.js'></script></body></html>")
    return {
        "package.json": json.dumps({
            "name": "demo-app", "version": "1.2.3",
            "main": "dist/main.js",
            "dependencies": {"left-pad": "^1.0.0"}}).encode(),
        "dist": {
            "main.js": main,
            "preload.js": PRELOAD,
            "index.html": html,
            "renderer.js": b"const cfg = {api_key: "
                           b"\"sk_live_1234567890abcdef\"};\n"
                           b"fetch('http://api.example.com/v1');",
        },
        "native": {"addon.node": {"_data": b"\x7fELF fake",
                                  "_unpacked": True}},
    }


def kinds(r, severity=None):
    return {f["kind"] for f in r["findings"]
            if severity is None or f["severity"] == severity}


class AsarTests(unittest.TestCase):
    def test_insecure_app(self):
        r = parse_asar(build_asar(app_spec()), "app.asar")
        self.assertNotIn("error", r)
        self.assertEqual(r["package"]["name"], "demo-app")
        self.assertTrue(r["package"]["main_exists"])
        self.assertEqual(r["counts"]["unpacked"], 1)
        self.assertEqual(r["counts"]["native_modules"], 1)
        # every packed file hashed ok, unpacked skipped
        self.assertEqual(r["integrity"]["ok"],
                         r["integrity"]["checked"])
        self.assertGreater(r["integrity"]["checked"], 3)
        self.assertEqual(r["integrity"]["mismatch_total"], 0)
        prefs = [f for f in r["findings"]
                 if f["kind"] == "insecure-pref"]
        details = " ".join(f["detail"] for f in prefs)
        self.assertIn("nodeIntegration: true", details)
        self.assertIn("contextIsolation: false", details)
        self.assertIn("sandbox: false", details)
        self.assertTrue(all(f["file"] == "dist/main.js"
                            for f in prefs))
        self.assertTrue(all(f["line"] > 1 for f in prefs))
        self.assertIn("open-file",
                      r["electron"]["ipc"]["ipcMain.handle"])
        self.assertIn("open-file",
                      r["electron"]["ipc"]["ipcRenderer.invoke"])
        self.assertEqual(
            r["electron"]["context_bridge"][0]["key"], "api")
        self.assertEqual(r["electron"]["browser_windows"], 1)
        self.assertIn("no-navigation-handler", kinds(r))
        self.assertIn("open-external", kinds(r, "medium"))
        self.assertIn("no-csp", kinds(r))
        self.assertIn("webview-allowpopups", kinds(r))
        self.assertIn("unpacked-files", kinds(r))
        self.assertIn("native-modules", kinds(r))
        self.assertIn("secrets-in-bundle", kinds(r))
        for s in r["secrets"]:
            self.assertNotIn("1234567890abcdef", s["preview"])
        self.assertIn("http://api.example.com/v1", r["urls"])
        wp = r["electron"]["web_preferences"][0]["settings"]
        self.assertIs(wp["nodeIntegration"], True)
        self.assertIn("preload.js", wp["preload"])

    def test_secure_app_is_quiet(self):
        html = (b"<html><head><meta http-equiv="
                b"\"Content-Security-Policy\" content="
                b"\"default-src 'self'\"></head>"
                b"<body><script src='r.js'></script></body>"
                b"</html>")
        spec = app_spec(MAIN_SECURE, html)
        spec["dist"]["renderer.js"] = b"console.log('hi');"
        r = parse_asar(build_asar(spec), "app.asar")
        self.assertNotIn("insecure-pref", kinds(r))
        self.assertNotIn("no-csp", kinds(r))
        self.assertNotIn("no-navigation-handler", kinds(r))
        bad = [f for f in r["findings"]
               if f["severity"] in ("critical", "high", "medium")]
        self.assertEqual(bad, [])

    def test_comments_and_strings_do_not_count(self):
        main = b"""
// webPreferences: {nodeIntegration: true}
const note = "contextIsolation: false, webSecurity: false";
const re = /["']+/g;
const win = new BrowserWindow({webPreferences: {
  nodeIntegration: false, contextIsolation: true}});
win.webContents.on('will-navigate', () => {});
"""
        r = parse_asar(build_asar(app_spec(main)), "app.asar")
        self.assertNotIn("insecure-pref", kinds(r))
        wp = r["electron"]["web_preferences"]
        self.assertEqual(len(wp), 1)
        self.assertIs(wp[0]["settings"]["nodeIntegration"], False)

    def test_non_literal_and_quoted_and_outside_block(self):
        main = (b"const isDev = true;\n"
                b"const prefs = {webSecurity: false};\n"
                b"new BrowserWindow({webPreferences: "
                b"{\"nodeIntegration\": true, "
                b"\"sandbox\": !isDev}});\n")
        r = parse_asar(build_asar(app_spec(main)), "app.asar")
        details = [f["detail"] for f in r["findings"]
                   if f["kind"] in ("insecure-pref",
                                    "pref-non-literal")]
        self.assertTrue(any("nodeIntegration: true" in d
                            for d in details), details)
        self.assertTrue(any("webSecurity: false" in d
                            and "outside" in d for d in details),
                        details)
        self.assertTrue(any("sandbox" in d for d in details),
                        details)

    def test_tampered_bytes_break_integrity(self):
        blob = bytearray(build_asar(app_spec()))
        blob[-5] ^= 0xFF        # inside renderer.js, packed last
        r = parse_asar(bytes(blob), "app.asar")
        self.assertIn("integrity-mismatch", kinds(r, "high"))
        self.assertEqual(r["integrity"]["mismatch_total"], 1)

    def test_no_integrity_is_said_out_loud(self):
        r = parse_asar(build_asar(app_spec(), integrity=False),
                       "app.asar")
        self.assertIn("no-integrity", kinds(r))
        self.assertEqual(r["integrity"]["checked"], 0)

    def test_traversal_symlink_and_overlap(self):
        spec = {
            "package.json": b'{"name":"x","main":"a.js"}',
            "a.js": b"console.log(1);",
            "b.js": {"_data": b"console.log(1);", "_offset": 0},
            "..": b"escape",
            "link-out": {"_link": "../../etc/passwd"},
        }
        # b.js points at package.json's bytes: overlap. a.js is
        # after package.json, so give b.js a.js's offset instead
        r = parse_asar(build_asar(spec), "app.asar")
        self.assertIn("path-traversal", kinds(r))
        self.assertIn("symlink-escape", kinds(r))
        self.assertIn("overlapping-entries", kinds(r))
        self.assertEqual(r["counts"]["symlinks"], 1)

    def test_truncated_entry_and_missing_main(self):
        spec = {
            "package.json": b'{"name":"x","main":"gone.js"}',
            "a.js": {"_data": b"short", "_size": 99999},
        }
        r = parse_asar(build_asar(spec), "app.asar")
        self.assertIn("truncated-entry", kinds(r, "high"))
        self.assertIn("missing-main", kinds(r))
        self.assertFalse(r["package"]["main_exists"])

    def test_cert_bypass_and_remote(self):
        main = b"""
const {app} = require('electron');
const remote = require('@electron/remote');
app.on('certificate-error', (e, wc, url, err, cert, cb) => {
  e.preventDefault(); callback(true);
});
"""
        # the handler names it cb; use the common callback shape
        main = main.replace(b"cb)", b"callback)")
        r = parse_asar(build_asar(app_spec(main)), "app.asar")
        self.assertIn("cert-validation-off", kinds(r, "high"))
        self.assertIn("remote-module", kinds(r, "medium"))

    def test_bad_headers(self):
        self.assertIn("error", parse_asar(b"tiny"))
        self.assertIn("error", parse_asar(b"\x00" * 64))
        blob = bytearray(build_asar(app_spec()))
        blob[4:8] = struct.pack("<I", 10 ** 9)   # header overruns
        self.assertIn("error", parse_asar(bytes(blob)))
        # header json that is not json
        bad = struct.pack("<II", 4, 12) + struct.pack("<II", 8, 4) \
            + b"nope" + b"data"
        self.assertIn("error", parse_asar(bad))

    def test_mutations_never_crash(self):
        import random
        rng = random.Random(7)
        base = build_asar(app_spec())
        for _ in range(300):
            blob = bytearray(base)
            for _ in range(rng.randrange(1, 20)):
                blob[rng.randrange(len(blob))] = \
                    rng.randrange(256)
            r = parse_asar(bytes(blob), "app.asar")
            self.assertIsInstance(r, dict)
            json.dumps(r)       # must stay json-able for mcp

    def test_cli_and_mcp(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "app.asar"
            p.write_bytes(build_asar(app_spec()))
            for argv in (["asar", str(p)], [str(p)],
                         ["asar", str(p), "--json"],
                         ["info", str(p)]):
                with redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(main(argv), 0, argv)
                self.assertTrue(out.getvalue().strip(), argv)
            with redirect_stdout(io.StringIO()) as out:
                main(["asar", str(p)])
            text = out.getvalue()
            self.assertIn("nodeIntegration: true", text)
            self.assertIn("demo-app", text)
            from matryoshka.mcp import handle
            reply = handle({"jsonrpc": "2.0", "id": 1,
                            "method": "tools/call",
                            "params": {"name": "analyze_asar",
                                       "arguments":
                                       {"path": str(p)}}})
            self.assertFalse(reply["result"]["isError"])
            data = json.loads(
                reply["result"]["content"][0]["text"])
            self.assertEqual(data["package"]["name"], "demo-app")


if __name__ == "__main__":
    unittest.main()
