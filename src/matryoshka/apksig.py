"""apk signing, first pass: who signed this thing.

mach-o got its code signature opened, pe got its certificate
table, but the apk itself -- the format this tool is named
after -- never got asked who signed it. so: the signing block
between the zip entries and the central directory (v2/v3/v3.1
signers, digests, certificates, proof-of-rotation lineage,
source stamp / frosting / channel blocks listed by id), the
old v1 jar signing in META-INF (manifest + .SF headers, the
pkcs7 blob opened for its certificates), and the x.509 certs
themselves parsed by hand, der and all. fingerprints,
subject/issuer, validity, key type and size, debug certs,
expired certs, v1-only apks, an .SF claiming v2 that is not
there (stripping), v1 and v2 disagreeing about the signer.

parsed only, same as everywhere else here. digests are not
recomputed and signatures are not verified, so a readable
certificate means the apk *claims* that signer. a tampered
apk keeps its certificate perfectly readable. apksigner
verify is the tool that checks the claim, this one tells you
what the claim is and whether it looks off.
"""

from __future__ import annotations

import hashlib
import re
import struct
import zipfile
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path

# caps. real signing blocks are kilobytes, a lying size field
# should not turn into a memory problem.
_MAX_BLOCK = 32 << 20
_MAX_SIGNERS = 16
_MAX_CERTS = 64
_MAX_META_INF = 8 << 20
_MAGIC = b"APK Sig Block 42"

_BLOCK_NAMES = {
    0x7109871A: "v2",
    0xF05368C0: "v3",
    0x1B93AD61: "v3.1",
    0x70E1C89F: "v3.2",
    0x42726577: "verity-padding",
    0x2B09189E: "source-stamp-v1",
    0x6DFF800D: "source-stamp-v2",
    0x2146444E: "google-play-frosting",
    0x504B4453: "dependency-info",
    0x71777777: "walle-channel",
    0x881155FF: "vasdolly-channel",
    0x7A786B21: "packer-ng-channel",
}

# signature algorithm ids, apksig numbering. the digest ones
# in signed-data use the same ids.
_SIG_ALGS = {
    0x0101: "RSASSA-PSS/SHA-256",
    0x0102: "RSASSA-PSS/SHA-512",
    0x0103: "RSASSA-PKCS1-v1_5/SHA-256",
    0x0104: "RSASSA-PKCS1-v1_5/SHA-512",
    0x0201: "ECDSA/SHA-256",
    0x0202: "ECDSA/SHA-512",
    0x0301: "DSA/SHA-256",
}

_ATTR_NAMES = {
    0xBEEFF00D: "stripping-protection",
    0x3BA06F8C: "proof-of-rotation",
    0x559F8B02: "rotation-min-sdk",
    0xC2A6B3BA: "rotation-on-dev-release",
    0xBF940529: "v3.2-min-sdk",
}


class SigningError(ValueError):
    pass


# ------------------------------------------------------------ der
# just enough x.509. a node is (cls, constructed, tag, start,
# content_start, end) into the original bytes, children are
# walked on demand so a weird extension can't sink the cert.

def _der_node(buf, pos, end):
    if pos >= end:
        raise SigningError("der: runs off the end")
    start = pos
    first = buf[pos]
    pos += 1
    cls, constructed, tag = first >> 6, bool(first & 0x20), first & 0x1F
    if tag == 0x1F:  # multi-byte tag number
        tag = 0
        for _ in range(5):
            if pos >= end:
                raise SigningError("der: truncated tag")
            b = buf[pos]
            pos += 1
            tag = (tag << 7) | (b & 0x7F)
            if not b & 0x80:
                break
        else:
            raise SigningError("der: tag number too long")
    if pos >= end:
        raise SigningError("der: missing length")
    lb = buf[pos]
    pos += 1
    if lb == 0x80:
        raise SigningError("der: indefinite length is not der")
    if lb & 0x80:
        n = lb & 0x7F
        if n == 0 or n > 4 or pos + n > end:
            raise SigningError("der: bad long length")
        length = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    else:
        length = lb
    if pos + length > end:
        raise SigningError("der: content runs past its parent")
    return (cls, constructed, tag, start, pos, pos + length)


def _der_children(buf, node, cap=256):
    _, _, _, _, pos, end = node
    out = []
    while pos < end:
        child = _der_node(buf, pos, end)
        # node start: recompute, _der_node only kept it roughly
        out.append(child)
        pos = child[5]
        if len(out) > cap:
            raise SigningError("der: too many children")
    if pos != end:
        raise SigningError("der: children do not fill the parent")
    return out


def _oid(buf, node):
    raw = buf[node[4]:node[5]]
    if not raw:
        raise SigningError("der: empty oid")
    parts = [raw[0] // 40, raw[0] % 40]
    if parts[0] > 2:
        parts = [2, raw[0] - 80]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


_OID_NAMES = {
    "2.5.4.3": "CN", "2.5.4.4": "surname", "2.5.4.5": "serialNumber",
    "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
    "2.5.4.9": "street", "2.5.4.10": "O", "2.5.4.11": "OU",
    "2.5.4.12": "title", "2.5.4.17": "postalCode",
    "2.5.4.41": "name", "2.5.4.42": "givenName",
    "1.2.840.113549.1.9.1": "emailAddress",
    "0.9.2342.19200300.100.1.25": "DC",
    "0.9.2342.19200300.100.1.1": "UID",
}

_ALG_OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.4": "MD5withRSA",
    "1.2.840.113549.1.1.5": "SHA1withRSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "SHA256withRSA",
    "1.2.840.113549.1.1.12": "SHA384withRSA",
    "1.2.840.113549.1.1.13": "SHA512withRSA",
    "1.2.840.113549.1.1.14": "SHA224withRSA",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10045.4.1": "ECDSAwithSHA1",
    "1.2.840.10045.4.3.1": "ECDSAwithSHA224",
    "1.2.840.10045.4.3.2": "ECDSAwithSHA256",
    "1.2.840.10045.4.3.3": "ECDSAwithSHA384",
    "1.2.840.10045.4.3.4": "ECDSAwithSHA512",
    "1.2.840.10040.4.1": "DSA",
    "1.2.840.10040.4.3": "DSAwithSHA1",
    "2.16.840.1.101.3.4.3.1": "DSAwithSHA224",
    "2.16.840.1.101.3.4.3.2": "DSAwithSHA256",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}

_CURVES = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
    "1.2.840.10045.3.1.1": "P-192",
    "1.3.132.0.33": "P-224",
}


def _der_string(buf, node):
    raw = buf[node[4]:node[5]]
    tag = node[2]
    if tag == 30:      # BMPString
        return raw.decode("utf-16-be", "replace")
    if tag == 28:      # UniversalString
        return raw.decode("utf-32-be", "replace")
    if tag == 20:      # TeletexString, close enough as latin-1
        return raw.decode("latin-1", "replace")
    return raw.decode("utf-8", "replace")


def _dn(buf, node):
    """RDNSequence -> (dict, "CN=x, O=y" string)."""
    fields, parts = {}, []
    for rdn in _der_children(buf, node):
        for atv in _der_children(buf, rdn):
            pair = _der_children(buf, atv)
            if len(pair) != 2:
                continue
            name = _OID_NAMES.get(_oid(buf, pair[0]),
                                  _oid(buf, pair[0]))
            value = _der_string(buf, pair[1])
            fields.setdefault(name, value)
            parts.append(f"{name}={value}")
    return fields, ", ".join(parts)


def _der_time(buf, node):
    text = buf[node[4]:node[5]].decode("ascii", "replace").strip()
    m = re.match(r"^(\d+)(\.\d+)?(Z|[+-]\d{4})?$", text)
    if not m:
        return None
    digits, tz = m.group(1), m.group(3) or "Z"
    try:
        if node[2] == 23:  # UTCTime, 2-digit year
            year = int(digits[:2])
            year += 2000 if year < 50 else 1900
            rest = digits[2:]
        else:              # GeneralizedTime
            year, rest = int(digits[:4]), digits[4:]
        # rest is MMDDHHMMSS, seconds/minutes sometimes absent
        rest = (rest + "000000")[:10]
        dt = datetime(year, int(rest[0:2]), int(rest[2:4]),
                      int(rest[4:6]), int(rest[6:8]),
                      int(rest[8:10]), tzinfo=timezone.utc)
    except (ValueError, IndexError):
        return None
    if tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        off = timedelta(hours=int(tz[1:3]), minutes=int(tz[3:5]))
        dt -= sign * off
    return dt


def _spki(buf, node):
    """SubjectPublicKeyInfo -> key summary."""
    out = {"algorithm": None, "algorithm_oid": None}
    try:
        kids = _der_children(buf, node)
        alg = _der_children(buf, kids[0])
        oid = _oid(buf, alg[0])
        out["algorithm_oid"] = oid
        out["algorithm"] = _ALG_OIDS.get(oid, oid)
        if oid == "1.2.840.10045.2.1" and len(alg) > 1 \
                and alg[1][2] == 6:
            curve = _oid(buf, alg[1])
            out["curve"] = _CURVES.get(curve, curve)
        bits = buf[kids[1][4]:kids[1][5]]
        if bits and bits[0] == 0:  # unused-bits byte
            key = bits[1:]
            if oid == "1.2.840.113549.1.1.1":
                seq = _der_node(key, 0, len(key))
                ints = _der_children(key, seq)
                modulus = key[ints[0][4]:ints[0][5]].lstrip(b"\0")
                if modulus:
                    out["rsa_bits"] = (len(modulus) - 1) * 8 + \
                        modulus[0].bit_length()
                if len(ints) > 1:
                    exp = key[ints[1][4]:ints[1][5]]
                    out["rsa_exponent"] = int.from_bytes(exp, "big") \
                        if len(exp) <= 8 else None
            elif oid == "1.2.840.10045.2.1":
                out["ec_point_bytes"] = len(key)
    except Exception:
        pass
    return out


def parse_certificate(der, now=None):
    """one x.509 cert, der bytes -> summary dict. raises
    SigningError on bytes that are not a certificate."""
    if not isinstance(der, (bytes, bytearray)) or not der:
        raise SigningError("empty certificate")
    der = bytes(der)
    now = now or datetime.now(timezone.utc)
    out = {
        "size": len(der),
        "sha256": hashlib.sha256(der).hexdigest(),
        "sha1": hashlib.sha1(der).hexdigest(),
        "subject": None, "subject_fields": {},
        "issuer": None, "issuer_fields": {},
        "serial": None, "version": None,
        "not_before": None, "not_after": None,
        "expired": None, "not_yet_valid": None,
        "signature_algorithm": None,
        "public_key": {},
        "self_signed": None,
        "debug": False,
    }
    top = _der_node(der, 0, len(der))
    if top[0] != 0 or top[2] != 16:
        raise SigningError("certificate is not a sequence")
    kids = _der_children(der, top)
    if len(kids) != 3:
        raise SigningError("certificate does not have 3 parts")
    tbs = _der_children(der, kids[0])
    pos = 0
    if tbs and tbs[0][0] == 2 and tbs[0][2] == 0:  # [0] version
        inner = _der_children(der, tbs[0])
        if inner:
            raw = der[inner[0][4]:inner[0][5]]
            out["version"] = int.from_bytes(raw, "big") + 1
        pos = 1
    # serial, signature, issuer, validity, subject, spki, ...
    if len(tbs) < pos + 6:
        raise SigningError("tbs certificate too short")
    serial = der[tbs[pos][4]:tbs[pos][5]].lstrip(b"\0") or b"\0"
    out["serial"] = serial.hex()
    sig_alg = _der_children(der, tbs[pos + 1])
    if sig_alg:
        oid = _oid(der, sig_alg[0])
        out["signature_algorithm"] = _ALG_OIDS.get(oid, oid)
        out["signature_algorithm_oid"] = oid
    out["issuer_fields"], out["issuer"] = _dn(der, tbs[pos + 2])
    validity = _der_children(der, tbs[pos + 3])
    if len(validity) == 2:
        nb, na = _der_time(der, validity[0]), \
            _der_time(der, validity[1])
        if nb:
            out["not_before"] = nb.strftime("%Y-%m-%dT%H:%M:%SZ")
            out["not_yet_valid"] = now < nb
        if na:
            out["not_after"] = na.strftime("%Y-%m-%dT%H:%M:%SZ")
            out["expired"] = now > na
    out["subject_fields"], out["subject"] = _dn(der, tbs[pos + 4])
    out["public_key"] = _spki(der, tbs[pos + 5])
    out["self_signed"] = bool(out["subject"]) and \
        out["subject"] == out["issuer"]
    subj = out["subject_fields"]
    out["debug"] = subj.get("CN") == "Android Debug" or \
        (subj.get("O") == "Android" and subj.get("CN") == "Android")
    # extensions, if the [3] is there: SAN dns names and
    # basicConstraints ca flag are the two worth surfacing
    for extra in tbs[pos + 6:]:
        if extra[0] != 2 or extra[2] != 3:
            continue
        try:
            seqs = _der_children(der, extra)
            for ext in _der_children(der, seqs[0]):
                parts = _der_children(der, ext)
                if len(parts) < 2:
                    continue
                oid = _oid(der, parts[0])
                value_node = parts[-1]
                value = der[value_node[4]:value_node[5]]
                if oid == "2.5.29.17":  # subjectAltName
                    names = []
                    san = _der_node(value, 0, len(value))
                    for gn in _der_children(value, san):
                        if gn[0] == 2 and gn[2] == 2:  # dNSName
                            names.append(value[gn[4]:gn[5]]
                                         .decode("utf-8", "replace"))
                    if names:
                        out["san_dns"] = names[:32]
                elif oid == "2.5.29.19":  # basicConstraints
                    bc = _der_node(value, 0, len(value))
                    kids_bc = _der_children(value, bc)
                    out["ca"] = bool(kids_bc) and \
                        kids_bc[0][2] == 1 and \
                        value[kids_bc[0][4]:kids_bc[0][5]] != b"\0"
        except Exception:
            out.setdefault("warnings", []).append(
                "extensions present but not fully parsed")
    return out


def _cert_or_error(der, now=None):
    try:
        return parse_certificate(der, now=now)
    except Exception as e:
        der = bytes(der or b"")
        return {"size": len(der),
                "sha256": hashlib.sha256(der).hexdigest(),
                "sha1": hashlib.sha1(der).hexdigest(),
                "error": str(e)}


def _pkcs7_certificates(blob, now=None):
    """certs out of a pkcs7 signedData blob (the .RSA file).
    returns (certs, error-or-None)."""
    try:
        top = _der_node(blob, 0, len(blob))
        kids = _der_children(blob, top)
        if len(kids) != 2 or _oid(blob, kids[0]) != \
                "1.2.840.113549.1.7.2":
            return [], "not a pkcs7 signedData blob"
        # [0] explicit wrapping the SignedData sequence
        signed = _der_children(blob, kids[1])
        if not signed:
            return [], "pkcs7 signedData is empty"
        parts = _der_children(blob, signed[0])
        certs = []
        for part in parts:
            if part[0] == 2 and part[2] == 0:  # [0] certificates
                # children start offsets matter for raw der;
                # walk manually instead of _der_children
                pos, end = part[4], part[5]
                while pos < end and len(certs) < _MAX_CERTS:
                    node = _der_node(blob, pos, end)
                    if node[0] == 0 and node[2] == 16:
                        certs.append(_cert_or_error(
                            blob[pos:node[5]], now=now))
                    pos = node[5]
        return certs, None
    except Exception as e:
        return [], f"pkcs7: {e}"


# ------------------------------------------------- signing block

class _Reader:
    def __init__(self, buf):
        self.buf, self.pos = buf, 0

    def take(self, n):
        if n < 0 or self.pos + n > len(self.buf):
            raise SigningError("length-prefixed field runs off "
                               "the end")
        out = self.buf[self.pos:self.pos + n]
        self.pos += n
        return out

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def blob(self):
        return self.take(self.u32())

    def seq(self):
        """length-prefixed sequence of length-prefixed items"""
        inner = _Reader(self.blob())
        items = []
        while inner.pos < len(inner.buf):
            items.append(inner.blob())
            if len(items) > 4096:
                raise SigningError("sequence too long")
        return items

    def done(self):
        return self.pos >= len(self.buf)


def _alg_name(algo_id):
    return _SIG_ALGS.get(algo_id, f"unknown-{algo_id:#x}")


def _parse_attributes(items, now=None):
    attrs, rotation = [], None
    for item in items:
        if len(item) < 4:
            attrs.append({"id": None, "size": len(item),
                          "error": "attribute too short"})
            continue
        attr_id, value = struct.unpack_from("<I", item)[0], item[4:]
        entry = {"id": f"{attr_id:#010x}",
                 "name": _ATTR_NAMES.get(attr_id,
                                         f"unknown-{attr_id:#x}"),
                 "size": len(value)}
        if attr_id in (0xBEEFF00D, 0x559F8B02, 0xBF940529) \
                and len(value) == 4:
            entry["value"] = struct.unpack("<I", value)[0]
        elif attr_id == 0x3BA06F8C:
            rotation = _parse_rotation(value, now=now)
            entry["levels"] = len(rotation.get("levels") or [])
        attrs.append(entry)
    return attrs, rotation


def _parse_rotation(value, now=None):
    """proof-of-rotation: sequence of nodes, oldest first.
    each: signed-data(cert, sig-alg), parent sig-alg, flags,
    signature. flags bit 0 = trusts the next key for signing,
    bit 1 = trusts it for shared-uid auth."""
    levels, warnings = [], []
    try:
        r = _Reader(value)
        while not r.done() and len(levels) < _MAX_CERTS:
            node = _Reader(r.blob())
            signed = _Reader(node.blob())
            cert = _cert_or_error(signed.blob(), now=now)
            level = {"certificate": cert,
                     "signature_algorithm":
                         _alg_name(signed.u32())}
            if not node.done():
                level["parent_signature_algorithm"] = \
                    _alg_name(node.u32())
            if not node.done():
                flags = node.u32()
                level["flags"] = flags
                level["trusts_next_for_signing"] = bool(flags & 1)
                level["trusts_next_for_shared_uid"] = bool(flags & 2)
            if not node.done():
                level["signature_size"] = len(node.blob())
            levels.append(level)
    except Exception as e:
        warnings.append(f"proof-of-rotation: {e}")
    return {"levels": levels, "warnings": warnings}


def _parse_signer(scheme, raw, now=None):
    r = _Reader(raw)
    signed = _Reader(r.blob())
    signer = {"scheme": scheme}
    if scheme in ("v3", "v3.1", "v3.2"):
        signer["min_sdk"] = r.u32()
        signer["max_sdk"] = r.u32()
    digests = []
    for item in signed.seq():
        d = _Reader(item)
        algo = d.u32()
        digest = d.blob()
        digests.append({"algorithm_id": f"{algo:#06x}",
                        "algorithm": _alg_name(algo),
                        "digest": digest.hex(),
                        "digest_size": len(digest)})
    signer["digests"] = digests
    certs = [_cert_or_error(c, now=now)
             for c in signed.seq()[:_MAX_CERTS]]
    signer["certificates"] = certs
    if scheme in ("v3", "v3.1", "v3.2"):
        signer["signed_min_sdk"] = signed.u32()
        signer["signed_max_sdk"] = signed.u32()
    attrs, rotation = _parse_attributes(signed.seq(), now=now)
    signer["attributes"] = attrs
    if not signed.done():
        # real v2 signed-data carries a trailing empty
        # length-prefixed element after the attributes.
        # whatever it grows into, count it, don't choke.
        trailing = []
        while not signed.done():
            trailing.append(len(signed.blob()))
        signer["signed_data_trailing"] = trailing
    if rotation is not None:
        signer["rotation"] = rotation
    signatures = []
    for item in r.seq():
        s = _Reader(item)
        algo = s.u32()
        sig = s.blob()
        signatures.append({"algorithm_id": f"{algo:#06x}",
                           "algorithm": _alg_name(algo),
                           "size": len(sig)})
    signer["signatures"] = signatures
    pubkey = r.blob()
    signer["public_key"] = {
        "size": len(pubkey),
        "sha256": hashlib.sha256(pubkey).hexdigest(),
    }
    try:
        node = _der_node(pubkey, 0, len(pubkey))
        signer["public_key"].update(_spki(pubkey, node))
    except Exception:
        signer["public_key"]["error"] = "not an spki blob"
    # the first certificate's key is supposed to be this key;
    # say whether the bytes at least look like the same kind
    return signer


def _find_eocd(fh, size):
    """(cd_offset, cd_size, entries, warnings) or raise."""
    tail_len = min(size, 22 + 65536)
    fh.seek(size - tail_len)
    tail = fh.read(tail_len)
    pos = len(tail)
    while True:
        pos = tail.rfind(b"PK\x05\x06", 0, pos)
        if pos < 0:
            raise SigningError("no zip end-of-central-directory; "
                               "not a zip/apk")
        if pos + 22 <= len(tail):
            comment = struct.unpack_from("<H", tail, pos + 20)[0]
            if pos + 22 + comment == len(tail):
                break
    (_, _, _, entries, cd_size, cd_offset, _) = \
        struct.unpack_from("<HHHHIIH", tail, pos + 4)
    warnings = []
    if cd_offset == 0xFFFFFFFF or cd_size == 0xFFFFFFFF \
            or entries == 0xFFFF:
        # zip64: locator sits right before the eocd
        loc = pos - 20
        if loc < 0 or tail[loc:loc + 4] != b"PK\x06\x07":
            raise SigningError("zip64 sizes but no zip64 locator")
        rec_off = struct.unpack_from("<Q", tail, loc + 8)[0]
        fh.seek(rec_off)
        rec = fh.read(56)
        if len(rec) < 56 or rec[:4] != b"PK\x06\x06":
            raise SigningError("zip64 record not where the "
                               "locator said")
        entries, cd_size, cd_offset = \
            struct.unpack_from("<QQQ", rec, 32)
        warnings.append("zip64 container")
    if cd_offset + cd_size > size:
        raise SigningError("central directory points outside "
                           "the file")
    return cd_offset, cd_size, entries, warnings


def _read_signing_block(fh, size, cd_offset):
    """(block-info, [(id, value-bytes)], warnings)"""
    info = {"present": False}
    if cd_offset < 24:
        return info, [], []
    fh.seek(cd_offset - 24)
    footer = fh.read(24)
    if len(footer) < 24 or footer[8:] != _MAGIC:
        return info, [], []
    block_size = struct.unpack_from("<Q", footer)[0]
    warnings = []
    total = block_size + 8
    if total < 32 or total > cd_offset:
        return {"present": True, "malformed": True}, [], [
            f"signing block size {block_size} does not fit "
            f"before the central directory"]
    if total > _MAX_BLOCK:
        return {"present": True, "malformed": True,
                "size": total}, [], [
            f"signing block is {total} bytes, over the "
            f"{_MAX_BLOCK} cap, not read"]
    start = cd_offset - total
    fh.seek(start)
    blob = fh.read(total)
    if len(blob) != total:
        return {"present": True, "malformed": True}, [], [
            "signing block truncated"]
    head_size = struct.unpack_from("<Q", blob)[0]
    if head_size != block_size:
        warnings.append(
            f"signing block head size {head_size} != footer "
            f"size {block_size}")
    pairs, listing = [], []
    pos, end = 8, total - 24
    while pos < end:
        if pos + 8 > end:
            warnings.append("signing block pair header truncated")
            break
        pair_len = struct.unpack_from("<Q", blob, pos)[0]
        if pair_len < 4 or pos + 8 + pair_len > end:
            warnings.append(
                f"signing block pair at {pos} claims "
                f"{pair_len} bytes and does not fit")
            break
        pair_id = struct.unpack_from("<I", blob, pos + 8)[0]
        value = blob[pos + 12:pos + 8 + pair_len]
        pairs.append((pair_id, value))
        listing.append({
            "id": f"{pair_id:#010x}",
            "name": _BLOCK_NAMES.get(pair_id,
                                     f"unknown-{pair_id:#x}"),
            "size": len(value)})
        pos += 8 + pair_len
    info = {"present": True, "offset": start, "size": total,
            "pairs": listing}
    return info, pairs, warnings


# ------------------------------------------------------------ v1

def _manifest_headers(blob):
    """main-section headers of a MANIFEST.MF / .SF, unfolded,
    plus how many per-entry sections follow."""
    text = blob.decode("utf-8", "replace")
    main, sections = {}, 0
    current = main
    last_key = None
    for line in text.replace("\r\n", "\n").split("\n"):
        if not line:
            if current is main and main:
                sections += 1
                current = {}
            last_key = None
            continue
        if line.startswith(" ") and last_key and current is main:
            main[last_key] += line[1:]
            continue
        if ":" in line:
            key, _, value = line.partition(":")
            last_key = key.strip()
            if current is main:
                main[last_key] = value.strip()
    return main, sections


def _v1_info(zf, now=None):
    names = zf.namelist()
    meta = [n for n in names
            if re.match(r"META-INF/[^/]+$", n, re.I)]
    by_upper = {n.upper(): n for n in meta}
    out = {"present": False, "files": sorted(meta),
           "manifest": None, "signature_files": [],
           "pkcs7": [], "certificates": []}
    warnings = []

    def read_capped(name):
        info = zf.getinfo(name)
        if info.file_size > _MAX_META_INF:
            warnings.append(f"{name} is {info.file_size} bytes, "
                            "not read")
            return None
        try:
            return zf.read(name)
        except Exception as e:
            warnings.append(f"{name}: {e}")
            return None

    if "META-INF/MANIFEST.MF" in by_upper:
        blob = read_capped(by_upper["META-INF/MANIFEST.MF"])
        if blob is not None:
            main, sections = _manifest_headers(blob)
            out["manifest"] = {"main_attributes": main,
                               "entry_sections": sections}
    for name in meta:
        upper = name.upper()
        if upper.endswith(".SF"):
            blob = read_capped(name)
            if blob is None:
                continue
            main, sections = _manifest_headers(blob)
            claimed = main.get("X-Android-APK-Signed") or \
                main.get("x-android-apk-signed")
            out["signature_files"].append({
                "name": name, "size": len(blob),
                "main_attributes": main,
                "entry_sections": sections,
                "x_android_apk_signed": claimed,
            })
        elif re.search(r"\.(RSA|DSA|EC)$", upper):
            blob = read_capped(name)
            if blob is None:
                continue
            certs, error = _pkcs7_certificates(blob, now=now)
            out["pkcs7"].append({"name": name, "size": len(blob),
                                 "certificates": certs,
                                 "error": error})
            out["certificates"].extend(certs)
    # v1 counts as present when there is an actual signature
    # file + pkcs7 pair, not just a manifest (every jar has one)
    out["present"] = bool(out["signature_files"] and out["pkcs7"])
    if out["signature_files"] and not out["pkcs7"]:
        warnings.append(".SF present but no .RSA/.DSA/.EC "
                        "signature block")
    if out["pkcs7"] and not out["signature_files"]:
        warnings.append("pkcs7 block present but no .SF file")
    return out, warnings


# ------------------------------------------------------------ main

def _finding(findings, severity, kind, detail):
    findings.append({"severity": severity, "kind": kind,
                     "detail": detail})


def analyze_signing(path, limit=100, now=None):
    """apk/aab/zip path -> signing report dict. never raises
    for a malformed target; error lands in the dict."""
    p = Path(path)
    if not p.exists():
        return {"name": p.name, "path": str(p), "error":
                f"no such file: {path}", "schemes": [],
                "signers": [], "certificates": [],
                "findings": [], "warnings": []}
    with open(p, "rb") as fh:
        size = p.stat().st_size
        report = _analyze(fh, size, p.name, now=now)
    report["path"] = str(p)
    idsig = Path(str(p) + ".idsig")
    report["v4_idsig"] = {
        "present": idsig.exists(),
        "name": idsig.name if idsig.exists() else None,
        "size": idsig.stat().st_size if idsig.exists() else None,
        "note": "v4 lives beside the apk, not in it; "
                "presence only, not parsed",
    }
    if report["v4_idsig"]["present"] and \
            "v4" not in report["schemes"]:
        report["schemes"].append("v4")
    return report


def analyze_signing_stream(fh, size, name="app.apk", now=None):
    """same, on an open file object (info already has one).
    the stream is seeked around in, not closed."""
    return _analyze(fh, size, name, now=now)


def analyze_signing_bytes(blob, name="app.apk", now=None):
    """same, for an apk already in memory (inside an xapk)."""
    fh = BytesIO(bytes(blob))
    report = _analyze(fh, len(blob), name, now=now)
    report["v4_idsig"] = {"present": False, "name": None,
                          "size": None,
                          "note": "no sibling file to check"}
    return report


def _analyze(fh, size, name, now=None):
    now = now or datetime.now(timezone.utc)
    report = {
        "name": name, "size": size, "kind": "apk-signing",
        "schemes": [], "signing_block": {"present": False},
        "v1": None, "signers": [], "certificates": [],
        "findings": [], "warnings": [], "error": None,
        "note": "parsed only: digests not recomputed, "
                "signatures not verified. a readable cert is "
                "the claimed signer, not a checked one",
    }
    try:
        cd_offset, cd_size, entries, warnings = \
            _find_eocd(fh, size)
    except Exception as e:
        report["error"] = str(e)
        return report
    report["zip"] = {"entries": entries,
                     "central_directory_offset": cd_offset,
                     "central_directory_size": cd_size}
    report["warnings"].extend(warnings)

    block, pairs, warnings = _read_signing_block(
        fh, size, cd_offset)
    report["signing_block"] = block
    report["warnings"].extend(warnings)

    seen_ids = {}
    for pair_id, value in pairs:
        seen_ids[pair_id] = seen_ids.get(pair_id, 0) + 1
        scheme = _BLOCK_NAMES.get(pair_id)
        if scheme in ("v2", "v3", "v3.1", "v3.2"):
            if scheme not in report["schemes"]:
                report["schemes"].append(scheme)
            try:
                # length-prefixed sequence of length-prefixed
                # signers -- the sequence wrapper is real, a
                # parser that skips it reads garbage lengths
                for raw in _Reader(value).seq()[:_MAX_SIGNERS]:
                    report["signers"].append(
                        _parse_signer(scheme, raw, now=now))
            except Exception as e:
                report["warnings"].append(
                    f"{scheme} signer block: {e}")
        elif scheme == "walle-channel":
            text = value[:512].decode("utf-8", "replace")
            report.setdefault("channel", {
                "source": "walle",
                "value": text if text.isprintable() else None,
                "size": len(value)})
    for pair_id, count in seen_ids.items():
        if count > 1:
            _finding(report["findings"], "medium",
                     "duplicate-signing-block",
                     f"block id {pair_id:#010x} appears "
                     f"{count} times; verifiers reject "
                     "duplicate ids")
    unknown = [p_ for p_ in (block.get("pairs") or [])
               if p_["name"].startswith("unknown-")]
    if unknown:
        _finding(report["findings"], "low",
                 "unknown-signing-block",
                 "unrecognised signing block ids: " +
                 ", ".join(p_["id"] for p_ in unknown) +
                 " (channel/packer metadata lives here)")

    # v1 out of the zip itself
    try:
        fh.seek(0)
        with zipfile.ZipFile(fh) as zf:
            v1, v1_warnings = _v1_info(zf, now=now)
            stamp = None
            for n in zf.namelist():
                if n == "stamp-cert-sha256":
                    raw = zf.read(n)[:64]
                    stamp = raw.hex() if len(raw) == 32 else \
                        raw.decode("utf-8", "replace").strip()
            if stamp:
                report["stamp_cert_sha256"] = stamp
        report["v1"] = v1
        report["warnings"].extend(v1_warnings)
        if v1["present"]:
            report["schemes"].insert(0, "v1")
    except Exception as e:
        report["warnings"].append(f"v1: {e}")
        report["v1"] = {"present": False, "files": [],
                        "certificates": []}

    # one certificate list across schemes, deduped by sha256
    by_fp = {}
    for signer in report["signers"]:
        for cert in signer.get("certificates") or []:
            entry = by_fp.setdefault(
                cert.get("sha256"), dict(cert, schemes=[]))
            if signer["scheme"] not in entry["schemes"]:
                entry["schemes"].append(signer["scheme"])
    for cert in (report["v1"] or {}).get("certificates") or []:
        entry = by_fp.setdefault(cert.get("sha256"),
                                 dict(cert, schemes=[]))
        if "v1" not in entry["schemes"]:
            entry["schemes"].append("v1")
    report["certificates"] = list(by_fp.values())

    _findings(report, name)
    order = {"v1": 0, "v2": 1, "v3": 2, "v3.1": 3,
             "v3.2": 4, "v4": 5}
    report["schemes"].sort(key=lambda s: order.get(s, 9))
    return report


def _findings(report, name):
    findings = report["findings"]
    schemes = set(report["schemes"])
    is_aab = name.lower().endswith(".aab")
    if not schemes:
        _finding(findings, "high", "unsigned",
                 "no v1 signature files and no signing block; "
                 "nothing claims a signer at all")
    elif schemes == {"v1"} and not is_aab:
        _finding(findings, "medium", "v1-only",
                 "jar signing only: entries are covered one "
                 "by one, the zip around them is not. no "
                 "whole-file scheme, so zip-level edits "
                 "(extra entries, comment) are outside what "
                 "v1 checks; android 7+ wants v2 or newer")
    if schemes - {"v1"} and "v1" not in schemes and not is_aab:
        _finding(findings, "info", "no-v1",
                 "v2+ only, no jar signing: pre-android-7 "
                 "devices cannot install this, which usually "
                 "means minSdk 24+ on purpose")

    # .SF claiming a scheme that is not in the block = the
    # stronger signature was stripped, or never added
    for sf in (report["v1"] or {}).get("signature_files") or []:
        claimed = sf.get("x_android_apk_signed")
        if not claimed:
            continue
        for token in re.split(r"[,\s]+", claimed.strip()):
            scheme = {"2": "v2", "3": "v3", "31": "v3.1",
                      "3.1": "v3.1"}.get(token)
            if scheme and scheme not in schemes:
                _finding(findings, "high", "stripped-scheme",
                         f"{sf['name']} says X-Android-APK-"
                         f"Signed: {claimed} but there is no "
                         f"{scheme} block; a verifier that "
                         "knows the scheme rejects this")

    # v1 and v2 should agree on the signer; v3 may differ on
    # purpose (rotation), so it is not part of this check
    def fps(scheme):
        return {c["sha256"] for c in report["certificates"]
                if scheme in c.get("schemes", [])}
    if fps("v1") and fps("v2") and not fps("v1") & fps("v2"):
        _finding(findings, "medium", "signer-mismatch",
                 "v1 and v2 certificates differ; one of them "
                 "was re-signed by somebody else")

    signers = report["signers"]
    per_scheme = {}
    for s in signers:
        per_scheme[s["scheme"]] = per_scheme.get(s["scheme"], 0) + 1
    multi = {k: v for k, v in per_scheme.items() if v > 1}
    if multi:
        # v2+v3 with the same key is one signer wearing two
        # schemes, not multiple signers
        _finding(findings, "info", "multiple-signers",
                 ", ".join(f"{v} signers in {k}"
                           for k, v in sorted(multi.items())))
    for signer in signers:
        rotation = signer.get("rotation") or {}
        levels = rotation.get("levels") or []
        if levels:
            _finding(findings, "info", "key-rotation",
                     f"{signer['scheme']} carries a proof of "
                     f"rotation with {len(levels)} level(s); "
                     "the signing key was rotated, old cert "
                     "first in the lineage")
        for attr in signer.get("attributes") or []:
            if attr["name"] == "stripping-protection" \
                    and attr.get("value"):
                want = {2: "v2", 3: "v3"}.get(attr["value"])
                if want and want not in schemes:
                    _finding(findings, "high",
                             "stripped-scheme",
                             f"{signer['scheme']} signer has "
                             f"stripping protection for "
                             f"{want}, but no {want} block "
                             "is present")

    for cert in report["certificates"]:
        who = cert.get("subject") or cert.get("sha256", "")[:16]
        if cert.get("debug"):
            _finding(findings, "high", "debug-certificate",
                     f"signed with the android debug key "
                     f"({who}); anybody has that private key, "
                     "this is a development build")
        if cert.get("expired"):
            _finding(findings, "medium", "certificate-expired",
                     f"{who} expired {cert.get('not_after')}; "
                     "android is lenient about this at "
                     "install time, stores and auditors "
                     "are not")
        if cert.get("not_yet_valid"):
            _finding(findings, "medium",
                     "certificate-not-yet-valid",
                     f"{who} is not valid before "
                     f"{cert.get('not_before')}")
        alg = cert.get("signature_algorithm") or ""
        if alg.startswith(("MD5", "SHA1")):
            _finding(findings, "medium", "weak-certificate-hash",
                     f"{who} certificate is signed with "
                     f"{alg}")
        key = cert.get("public_key") or {}
        if key.get("rsa_bits") and key["rsa_bits"] < 2048:
            _finding(findings, "medium", "small-rsa-key",
                     f"{who} rsa key is {key['rsa_bits']} "
                     "bits, under the 2048 floor")
    if report.get("channel"):
        _finding(findings, "info", "channel-block",
                 "walle channel block present"
                 + (f": {report['channel']['value'][:120]}"
                    if report["channel"].get("value") else ""))


def signing_summary(report):
    """compact version for `matryoshka info`: schemes, who,
    fingerprints, finding kinds. the full report is the
    `signing` command."""
    certs = []
    for cert in report.get("certificates") or []:
        certs.append({
            "subject": cert.get("subject"),
            "sha256": cert.get("sha256"),
            "schemes": cert.get("schemes"),
            "debug": cert.get("debug", False),
            "expired": cert.get("expired"),
        })
    return {
        "schemes": report.get("schemes") or [],
        "signing_block": bool(
            (report.get("signing_block") or {}).get("present")),
        "certificates": certs,
        "findings": [{"severity": f["severity"],
                      "kind": f["kind"]}
                     for f in report.get("findings") or []],
        "error": report.get("error"),
    }
