import hashlib
import io
import json
import struct
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from matryoshka.apksig import (analyze_signing,
                               analyze_signing_bytes,
                               parse_certificate)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)

# ------------------------------------------------------ der builder

def _len(n):
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag, content):
    return bytes([tag]) + _len(len(content)) + content


def seq(*items):
    return tlv(0x30, b"".join(items))


def oid(text):
    parts = [int(p) for p in text.split(".")]
    out = bytes([parts[0] * 40 + parts[1]])
    for part in parts[2:]:
        chunks = [part & 0x7F]
        part >>= 7
        while part:
            chunks.append(0x80 | (part & 0x7F))
            part >>= 7
        out += bytes(reversed(chunks))
    return tlv(0x06, out)


def integer(n):
    raw = n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big")
    return tlv(0x02, raw)


def utf8(text):
    return tlv(0x0C, text.encode())


def utctime(text):
    return tlv(0x17, text.encode())


def bitstring(content):
    return tlv(0x03, b"\0" + content)


def name(cn, o=None):
    rdns = []
    if o:
        rdns.append(tlv(0x31, seq(oid("2.5.4.10"), utf8(o))))
    rdns.append(tlv(0x31, seq(oid("2.5.4.3"), utf8(cn))))
    return seq(*rdns)


def spki(key="rsa2048"):
    if key.startswith("rsa"):
        bits = int(key[3:])
        modulus = b"\xc0" + b"\x11" * (bits // 8 - 1)
        return seq(seq(oid("1.2.840.113549.1.1.1"), tlv(0x05, b"")),
                   bitstring(seq(tlv(0x02, b"\0" + modulus),
                                 integer(65537))))
    return seq(seq(oid("1.2.840.10045.2.1"),
                   oid("1.2.840.10045.3.1.7")),
               bitstring(b"\x04" + b"\x22" * 64))


def make_cert(cn="Release", o="Example", issuer=None,
              serial=0x1234, not_before="240101000000Z",
              not_after="340101000000Z",
              sig_oid="1.2.840.113549.1.1.11", key="rsa2048",
              san=None):
    subject = name(cn, o)
    issuer_name = issuer or subject
    alg = seq(oid(sig_oid), tlv(0x05, b""))
    parts = [tlv(0xA0, integer(2)), integer(serial), alg,
             issuer_name,
             seq(utctime(not_before), utctime(not_after)),
             subject, spki(key)]
    if san:
        gn = tlv(0x82, san.encode())
        ext = seq(oid("2.5.29.17"), tlv(0x04, seq(gn)))
        parts.append(tlv(0xA3, seq(ext)))
    return seq(seq(*parts), alg, bitstring(b"\x33" * 64))


# ------------------------------------------------------ apk builder

def lp(blob):
    return struct.pack("<I", len(blob)) + blob


def lp_seq(items):
    return lp(b"".join(lp(i) for i in items))


def signer_v2(cert, attrs=(), algo=0x0103, key="rsa2048"):
    signed = (lp_seq([struct.pack("<I", algo) + lp(b"\x11" * 32)])
              + lp_seq([cert])
              + lp_seq([struct.pack("<I", i) + v
                        for i, v in attrs])
              + lp(b""))  # trailing empty, like real apksig
    return (lp(signed)
            + lp_seq([struct.pack("<I", algo) + lp(b"\x22" * 128)])
            + lp(spki(key)))


def signer_v3(cert, min_sdk=24, max_sdk=0x7FFFFFFF, attrs=(),
              algo=0x0103, key="rsa2048"):
    signed = (lp_seq([struct.pack("<I", algo) + lp(b"\x11" * 32)])
              + lp_seq([cert])
              + struct.pack("<II", min_sdk, max_sdk)
              + lp_seq([struct.pack("<I", i) + v
                        for i, v in attrs]))
    return (lp(signed) + struct.pack("<II", min_sdk, max_sdk)
            + lp_seq([struct.pack("<I", algo) + lp(b"\x22" * 128)])
            + lp(spki(key)))


def signing_block(pairs):
    body = b""
    for pair_id, value in pairs:
        body += struct.pack("<QI", 4 + len(value), pair_id) + value
    size = len(body) + 24
    return (struct.pack("<Q", size) + body
            + struct.pack("<Q", size) + b"APK Sig Block 42")


def build_apk(path, entries=None, pairs=(), comment=b"",
              zip64=False):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name_, data in (entries or
                            {"classes.dex": b"dex\n035\0"}).items():
            zf.writestr(name_, data)
    blob = buf.getvalue()
    eocd = blob.rfind(b"PK\x05\x06")
    entries_n, cd_size, cd_off = struct.unpack_from(
        "<HII", blob, eocd + 10)[0], *struct.unpack_from(
        "<II", blob, eocd + 12)
    block = signing_block(pairs) if pairs else b""
    blob = blob[:cd_off] + block + blob[cd_off:]
    cd_off += len(block)
    eocd = blob.rfind(b"PK\x05\x06")
    if zip64:
        rec = (b"PK\x06\x06" + struct.pack(
            "<QHHIIQQQQ", 44, 45, 45, 0, 0, entries_n,
            entries_n, cd_size, cd_off))
        locator = (b"PK\x06\x07" + struct.pack(
            "<IQI", 0, eocd, 1))
        blob = blob[:eocd] + rec + locator + blob[eocd:]
        eocd += len(rec) + len(locator)
        blob = (blob[:eocd + 10] + struct.pack("<HII", 0xFFFF,
                0xFFFFFFFF, 0xFFFFFFFF) + blob[eocd + 20:])
    else:
        blob = (blob[:eocd + 16] + struct.pack("<I", cd_off)
                + blob[eocd + 20:])
    if comment:
        eocd = blob.rfind(b"PK\x05\x06")
        blob = (blob[:eocd + 20] + struct.pack("<H", len(comment))
                + comment)
    Path(path).write_bytes(blob)
    return blob


def pkcs7(certs):
    signed = seq(integer(1), tlv(0x31, b""),
                 seq(oid("1.2.840.113549.1.7.1")),
                 tlv(0xA0, b"".join(certs)), tlv(0x31, b""))
    return seq(oid("1.2.840.113549.1.7.2"), tlv(0xA0, signed))


def v1_entries(cert, claimed=None):
    sf = b"Signature-Version: 1.0\r\nCreated-By: test\r\n"
    if claimed:
        sf += f"X-Android-APK-Signed: {claimed}\r\n".encode()
    sf += b"\r\nName: classes.dex\r\nSHA-256-Digest: abc\r\n\r\n"
    return {
        "classes.dex": b"dex\n035\0",
        "META-INF/MANIFEST.MF":
            b"Manifest-Version: 1.0\r\n\r\n"
            b"Name: classes.dex\r\nSHA-256-Digest: abc\r\n\r\n",
        "META-INF/CERT.SF": sf,
        "META-INF/CERT.RSA": pkcs7([cert]),
    }


class SigningTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = str(Path(self.dir.name) / "app.apk")

    def tearDown(self):
        self.dir.cleanup()

    def kinds(self, report):
        return [f["kind"] for f in report["findings"]]

    def test_v2_signer_and_certificate(self):
        cert = make_cert(san="example.com")
        build_apk(self.path, pairs=[
            (0x7109871A, lp_seq([signer_v2(cert)]))])
        r = analyze_signing(self.path, now=NOW)
        self.assertEqual(r["schemes"], ["v2"])
        self.assertEqual(r["warnings"], [])
        signer = r["signers"][0]
        self.assertEqual(signer["digests"][0]["algorithm"],
                         "RSASSA-PKCS1-v1_5/SHA-256")
        self.assertEqual(signer["signatures"][0]["size"], 128)
        self.assertEqual(signer["public_key"]["rsa_bits"], 2048)
        got = r["certificates"][0]
        self.assertEqual(got["subject"],
                         "O=Example, CN=Release")
        self.assertEqual(got["sha256"],
                         hashlib.sha256(cert).hexdigest())
        self.assertEqual(got["serial"], "1234")
        self.assertEqual(got["not_before"], "2024-01-01T00:00:00Z")
        self.assertEqual(got["not_after"], "2034-01-01T00:00:00Z")
        self.assertFalse(got["expired"])
        self.assertTrue(got["self_signed"])
        self.assertEqual(got["san_dns"], ["example.com"])
        self.assertEqual(got["schemes"], ["v2"])
        self.assertIn("no-v1", self.kinds(r))

    def test_v3_sdk_range_and_rotation(self):
        old, new = make_cert(cn="Old"), make_cert(cn="New")
        def node(cert, flags):
            signed = lp(cert) + struct.pack("<I", 0x0103)
            return (lp(signed) + struct.pack("<II", 0x0103, flags)
                    + lp(b"\x44" * 128))
        rotation = lp(node(old, 3)) + lp(node(new, 0))
        build_apk(self.path, pairs=[
            (0xF05368C0, lp_seq([signer_v3(
                new, min_sdk=28, max_sdk=34,
                attrs=[(0x3BA06F8C, rotation),
                       (0x559F8B02, struct.pack("<I", 33))])])),
            (0x1B93AD61, lp_seq([signer_v3(new, min_sdk=33)])),
        ])
        r = analyze_signing(self.path, now=NOW)
        self.assertEqual(r["schemes"], ["v3", "v3.1"])
        v3 = r["signers"][0]
        self.assertEqual((v3["min_sdk"], v3["max_sdk"]), (28, 34))
        self.assertEqual(
            (v3["signed_min_sdk"], v3["signed_max_sdk"]), (28, 34))
        levels = v3["rotation"]["levels"]
        self.assertEqual(len(levels), 2)
        self.assertEqual(levels[0]["certificate"]["subject"],
                         "O=Example, CN=Old")
        self.assertTrue(levels[0]["trusts_next_for_signing"])
        self.assertIn("key-rotation", self.kinds(r))

    def test_v1_only_and_pkcs7_certificate(self):
        cert = make_cert()
        build_apk(self.path, entries=v1_entries(cert))
        r = analyze_signing(self.path, now=NOW)
        self.assertEqual(r["schemes"], ["v1"])
        self.assertIn("v1-only", self.kinds(r))
        self.assertEqual(r["certificates"][0]["schemes"], ["v1"])
        self.assertEqual(
            r["v1"]["manifest"]["entry_sections"], 1)
        self.assertEqual(
            r["v1"]["signature_files"][0]["main_attributes"]
            ["Created-By"], "test")

    def test_stripped_scheme_claim(self):
        build_apk(self.path,
                  entries=v1_entries(make_cert(), claimed="2, 3"))
        r = analyze_signing(self.path, now=NOW)
        stripped = [f for f in r["findings"]
                    if f["kind"] == "stripped-scheme"]
        self.assertEqual(len(stripped), 2)
        self.assertTrue(all(f["severity"] == "high"
                            for f in stripped))

    def test_unsigned(self):
        build_apk(self.path)
        r = analyze_signing(self.path, now=NOW)
        self.assertEqual(r["schemes"], [])
        self.assertIn("unsigned", self.kinds(r))
        self.assertFalse(r["signing_block"]["present"])

    def test_debug_expired_weak_small(self):
        cert = make_cert(cn="Android Debug", o="Android",
                         not_after="200101000000Z",
                         sig_oid="1.2.840.113549.1.1.5",
                         key="rsa1024")
        build_apk(self.path, pairs=[
            (0x7109871A, lp_seq([signer_v2(cert, key="rsa1024")]))])
        r = analyze_signing(self.path, now=NOW)
        for kind in ("debug-certificate", "certificate-expired",
                     "weak-certificate-hash", "small-rsa-key"):
            self.assertIn(kind, self.kinds(r))
        self.assertTrue(r["certificates"][0]["debug"])

    def test_v1_v2_signer_mismatch(self):
        build_apk(self.path,
                  entries=v1_entries(make_cert(cn="One")),
                  pairs=[(0x7109871A,
                          lp_seq([signer_v2(make_cert(cn="Two"))]))])
        r = analyze_signing(self.path, now=NOW)
        self.assertEqual(r["schemes"], ["v1", "v2"])
        self.assertIn("signer-mismatch", self.kinds(r))
        self.assertEqual(len(r["certificates"]), 2)

    def test_same_cert_deduped_across_schemes(self):
        cert = make_cert()
        build_apk(self.path, entries=v1_entries(cert, claimed="2"),
                  pairs=[(0x7109871A, lp_seq([signer_v2(
                      cert, attrs=[(0xBEEFF00D,
                                    struct.pack("<I", 2))])]))])
        r = analyze_signing(self.path, now=NOW)
        self.assertEqual(len(r["certificates"]), 1)
        self.assertEqual(r["certificates"][0]["schemes"],
                         ["v2", "v1"])
        self.assertNotIn("signer-mismatch", self.kinds(r))
        self.assertNotIn("stripped-scheme", self.kinds(r))

    def test_channel_unknown_and_duplicate_blocks(self):
        cert = make_cert()
        build_apk(self.path, pairs=[
            (0x7109871A, lp_seq([signer_v2(cert)])),
            (0x71777777, b'{"channel":"test-store"}'),
            (0x12345678, b"mystery"),
            (0x12345678, b"again"),
        ])
        r = analyze_signing(self.path, now=NOW)
        self.assertEqual(r["channel"]["value"],
                         '{"channel":"test-store"}')
        self.assertIn("channel-block", self.kinds(r))
        self.assertIn("unknown-signing-block", self.kinds(r))
        self.assertIn("duplicate-signing-block", self.kinds(r))
        names = [p["name"] for p in r["signing_block"]["pairs"]]
        self.assertIn("walle-channel", names)

    def test_ec_certificate(self):
        cert = make_cert(key="ec256",
                         sig_oid="1.2.840.10045.4.3.2")
        got = parse_certificate(cert, now=NOW)
        self.assertEqual(got["public_key"]["algorithm"], "EC")
        self.assertEqual(got["public_key"]["curve"], "P-256")
        self.assertEqual(got["signature_algorithm"],
                         "ECDSAwithSHA256")

    def test_zip_comment_and_zip64(self):
        cert = make_cert()
        for kwargs in ({"comment": b"hello comment"},
                       {"zip64": True}):
            build_apk(self.path, pairs=[
                (0x7109871A, lp_seq([signer_v2(cert)]))], **kwargs)
            r = analyze_signing(self.path, now=NOW)
            self.assertEqual(r["schemes"], ["v2"], kwargs)
            self.assertEqual(len(r["certificates"]), 1, kwargs)

    def test_malformed_block_and_garbage(self):
        blob = build_apk(self.path, pairs=[
            (0x7109871A, lp_seq([signer_v2(make_cert())]))])
        # lie in the footer size
        bad = bytearray(blob)
        magic = bad.rfind(b"APK Sig Block 42")
        struct.pack_into("<Q", bad, magic - 8, 10 ** 9)
        r = analyze_signing_bytes(bytes(bad), now=NOW)
        self.assertTrue(r["signing_block"]["malformed"])
        self.assertTrue(r["warnings"])
        # truncated signer inside an otherwise fine block
        build_apk(self.path, pairs=[(0x7109871A, b"\xff\xff\xff\x7f")])
        r = analyze_signing(self.path, now=NOW)
        self.assertTrue(any("v2 signer block" in w
                            for w in r["warnings"]))
        # not a zip at all, and a missing file: clean errors
        Path(self.path).write_bytes(b"not a zip, just vibes")
        self.assertIn("not a zip",
                      analyze_signing(self.path)["error"])
        self.assertIn("no such file",
                      analyze_signing(self.path + ".nope")["error"])

    def test_unparsable_certificate_keeps_fingerprint(self):
        build_apk(self.path, pairs=[
            (0x7109871A, lp_seq([signer_v2(b"\x30\x03\x02\x01\x05")]))])
        r = analyze_signing(self.path, now=NOW)
        cert = r["certificates"][0]
        self.assertIn("error", cert)
        self.assertEqual(len(cert["sha256"]), 64)

    def test_idsig_sibling(self):
        build_apk(self.path, pairs=[
            (0x7109871A, lp_seq([signer_v2(make_cert())]))])
        Path(self.path + ".idsig").write_bytes(b"\0" * 100)
        r = analyze_signing(self.path, now=NOW)
        self.assertTrue(r["v4_idsig"]["present"])
        self.assertIn("v4", r["schemes"])

    def test_info_cli_and_mcp(self):
        cert = make_cert()
        build_apk(self.path, entries=v1_entries(cert, claimed="2"),
                  pairs=[(0x7109871A, lp_seq([signer_v2(cert)]))])
        from matryoshka.formats import bundle_info
        info = bundle_info(self.path)
        self.assertEqual(info["kind"], "apk")
        self.assertEqual(info["signing"]["schemes"], ["v1", "v2"])
        self.assertEqual(
            info["signing"]["certificates"][0]["subject"],
            "O=Example, CN=Release")

        from matryoshka.cli import main
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["signing", self.path]), 0)
        text = out.getvalue()
        self.assertIn("signing: v1, v2", text)
        self.assertIn("CN=Release", text)
        self.assertIn("not verified", text)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(
                main(["signing", self.path, "--json"]), 0)
        self.assertEqual(json.loads(out.getvalue())["schemes"],
                         ["v1", "v2"])

        from matryoshka.mcp import TOOLS, _call
        self.assertEqual(len(TOOLS), 37)
        self.assertIn("analyze_signing",
                      [t["name"] for t in TOOLS])
        r = _call("analyze_signing", {"path": self.path})
        self.assertEqual(r["schemes"], ["v1", "v2"])


if __name__ == "__main__":
    unittest.main()
