"""pcap 深挖: 流重组 + tls/http/http2/dns 协议解析 + 隧道评分.

formats.parse_pcap 是浅汇总 (数一数 dns 名 / sni), 这个是往下再挖
一层: 把 tcp 按 seq 拼回去, 然后在拼好的字节流上解协议. 明文能
看的都看, 加密的只报元数据, 凭据只报"存在"不回显原文.

还是零依赖, 防御式解析: 抓包文件什么妖魔鬼怪都有, 截断/乱序/
重传/长度撒谎都得变成 warning, 不能把进程带走.
"""

from __future__ import annotations

import bisect
import hashlib
import ipaddress
import math
import re
import struct
import zlib
from collections import Counter, defaultdict
from pathlib import Path

from .formats import _dns_name, _strip_link

__all__ = ["PcapDeepError", "analyze_pcap_deep"]


class PcapDeepError(ValueError):
    pass


_MAX_PACKETS = 200_000
_MAX_FILE_BYTES = 256 << 20
_MAX_FLOWS_INTERNAL = 20_000
_MAX_DNS_MSGS = 50_000
_PREVIEW_CHARS = 512

_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9),
}

# 敏感字段值一律打码, preview / path / body 都走这里
_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|pass|token|access[_-]?token|api[_-]?key|"
    r"secret|authorization|cookie|session|auth)"
    r"(\s*[:=]\s*|\s+)([^\s&;\"',]+)")
_BASIC_RE = re.compile(r"(?i)\b(basic|bearer)\s+[A-Za-z0-9+/=._\-]{4,}")


def _redact(text):
    if not text:
        return text
    text = _BASIC_RE.sub(r"\1 <redacted>", text)
    return _SECRET_RE.sub(r"\1\2<redacted>", text)


def _printable(raw, limit=_PREVIEW_CHARS):
    # 可打印化: 保留换行 tab, 其他不可见的变点
    out = []
    for b in raw[:limit]:
        if b in (9, 10, 13) or 32 <= b < 127:
            out.append(chr(b))
        else:
            out.append(".")
    return _redact("".join(out))


# ------------------------------------------------------------ 容器层
# formats 里那套是喂 stats 的, 这里要把包留下来做流聚合, 自己写一遍

def _read_source(source):
    if isinstance(source, (bytes, bytearray, memoryview)):
        return bytes(source), "capture.pcap"
    p = Path(source)
    if not p.exists():
        raise PcapDeepError(f"no such file: {source}")
    if p.stat().st_size > _MAX_FILE_BYTES:
        raise PcapDeepError("pcap bigger than cap, refusing")
    return p.read_bytes(), p.name


def _packets_classic(blob, warnings):
    pre, scale = _PCAP_MAGICS[blob[:4]]
    if len(blob) < 24:
        raise PcapDeepError("pcap header truncated")
    _maj, _min, _tz, _sig, _snap, linktype = struct.unpack_from(
        pre + "HHIIII", blob, 4)
    pkts, pos = [], 24
    while pos + 16 <= len(blob):
        if len(pkts) >= _MAX_PACKETS:
            warnings.append(f"packet cap {_MAX_PACKETS} hit")
            break
        ts_sec, ts_frac, incl, _orig = struct.unpack_from(
            pre + "IIII", blob, pos)
        pos += 16
        if incl > len(blob) - pos:
            warnings.append("last packet truncated")
            incl = len(blob) - pos
        pkts.append((ts_sec + ts_frac / scale, linktype,
                     blob[pos:pos + incl]))
        pos += incl
    return pkts, [linktype]


def _packets_pcapng(blob, warnings):
    pkts, pos, endian = [], 0, "<"
    interfaces = []          # (linktype, ts_scale) per interface id
    linktypes = []
    while pos + 12 <= len(blob):
        if len(pkts) >= _MAX_PACKETS:
            warnings.append(f"packet cap {_MAX_PACKETS} hit")
            break
        raw_type = blob[pos:pos + 4]
        if raw_type == b"\x0a\x0d\x0d\x0a":
            if pos + 16 > len(blob):
                break
            bom = blob[pos + 8:pos + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise PcapDeepError("pcapng byte order magic is wrong")
            interfaces = []
            block_type = 0x0A0D0D0A
        else:
            block_type, = struct.unpack_from(endian + "I", blob, pos)
        length, = struct.unpack_from(endian + "I", blob, pos + 4)
        if length < 12 or pos + length > len(blob):
            warnings.append("pcapng block truncated / bad length")
            break
        body = blob[pos + 8:pos + length - 4]
        if block_type == 0x00000001 and len(body) >= 8:      # IDB
            linktype, _res, _snap = struct.unpack_from(
                endian + "HHI", body, 0)
            scale = 1e6
            # options 里找 if_tsresol (9), 不然纳秒抓包时间全错位
            opt = 8
            while opt + 4 <= len(body):
                code, olen = struct.unpack_from(endian + "HH", body, opt)
                if code == 0:
                    break
                if code == 9 and olen >= 1 and opt + 4 < len(body):
                    v = body[opt + 4]
                    scale = (2 ** (v & 0x7F)) if v & 0x80 else \
                        (10 ** (v & 0x7F))
                opt += 4 + ((olen + 3) & ~3)
            interfaces.append((linktype, scale))
            if linktype not in linktypes:
                linktypes.append(linktype)
        elif block_type == 0x00000006 and len(body) >= 20:   # EPB
            if_id, ts_hi, ts_lo, cap_len, _pl = struct.unpack_from(
                endian + "IIIII", body, 0)
            linktype, scale = interfaces[if_id] \
                if if_id < len(interfaces) else (1, 1e6)
            ts = ((ts_hi << 32) | ts_lo) / scale
            pkts.append((ts, linktype, body[20:20 + cap_len]))
        elif block_type == 0x00000003 and len(body) >= 4:    # SPB
            pkt_len, = struct.unpack_from(endian + "I", body, 0)
            linktype = interfaces[0][0] if interfaces else 1
            pkts.append((None, linktype, body[4:4 + pkt_len]))
        elif block_type == 0x00000002 and len(body) >= 20:   # old PB
            if_id, _d, ts_hi, ts_lo, cap_len = struct.unpack_from(
                endian + "HHIII", body, 0)
            linktype, scale = interfaces[if_id] \
                if if_id < len(interfaces) else (1, 1e6)
            ts = ((ts_hi << 32) | ts_lo) / scale
            pkts.append((ts, linktype, body[20:20 + cap_len]))
        pos += length
    return pkts, linktypes


# ------------------------------------------------------------ 包解码

def _decode_ip(data, linktype):
    """-> dict or None. 只拆到 L4 头, payload 原样留着"""
    payload, ethertype = _strip_link(data, linktype)
    if payload is None:
        return None
    if ethertype == 0x0806:
        return {"proto": "arp"}
    ver = payload[0] >> 4 if payload else 0
    if ethertype == 0x0800 or (ethertype is None and ver == 4):
        if len(payload) < 20:
            return {"proto": "malformed"}
        ihl = (payload[0] & 0x0F) * 4
        if ihl < 20 or ihl > len(payload):
            return {"proto": "malformed"}
        total, = struct.unpack_from(">H", payload, 2)
        frag, = struct.unpack_from(">H", payload, 6)
        body = payload[ihl:total] if 0 < total <= len(payload) \
            else payload[ihl:]
        return {"proto_num": payload[9], "ip_version": 4,
                "src": str(ipaddress.IPv4Address(payload[12:16])),
                "dst": str(ipaddress.IPv4Address(payload[16:20])),
                "fragment": bool(frag & 0x3FFF), "body": body}
    if ethertype == 0x86DD or (ethertype is None and ver == 6):
        if len(payload) < 40:
            return {"proto": "malformed"}
        nxt, pos = payload[6], 40
        plen, = struct.unpack_from(">H", payload, 4)
        end = min(len(payload), 40 + plen) if plen else len(payload)
        frag = False
        while nxt in (0, 43, 60, 44) and pos + 2 <= end:
            if nxt == 44:
                frag = True
                nxt, hdr = payload[pos], 8
            else:
                nxt, hdr = payload[pos], (payload[pos + 1] + 1) * 8
            pos += hdr
        if pos > end:
            return {"proto": "malformed"}
        return {"proto_num": nxt, "ip_version": 6,
                "src": str(ipaddress.IPv6Address(payload[8:24])),
                "dst": str(ipaddress.IPv6Address(payload[24:40])),
                "fragment": frag, "body": payload[pos:end]}
    return {"proto": "other"}


_TCP_FLAG_NAMES = ((0x02, "syn"), (0x10, "ack"), (0x01, "fin"),
                   (0x04, "rst"), (0x08, "psh"), (0x20, "urg"))


class _Flow:
    __slots__ = ("fid", "proto", "a", "b", "first_ts", "last_ts",
                 "pkts", "nbytes", "flags", "segments", "udp_payloads",
                 "retrans", "out_of_order", "seen_intervals", "max_end",
                 "syn_seq", "app", "streams", "gaps", "truncated")

    def __init__(self, fid, proto, a, b, ts):
        self.fid, self.proto, self.a, self.b = fid, proto, a, b
        self.first_ts = self.last_ts = ts
        self.pkts = [0, 0]            # a->b, b->a
        self.nbytes = [0, 0]          # L4 payload bytes
        self.flags = [Counter(), Counter()]
        self.segments = [[], []]      # (arrival_idx, seq, flags, payload)
        self.udp_payloads = [[], []]  # (ts, payload)
        self.retrans = [0, 0]
        self.out_of_order = [0, 0]
        self.seen_intervals = [[], []]   # (start, end) rel seq, arrival序
        self.max_end = [None, None]
        self.syn_seq = [None, None]
        self.app = "unknown"
        self.streams = [b"", b""]
        self.gaps = [[], []]
        self.truncated = [False, False]

    def label(self):
        return (f"{self.a[0]}:{self.a[1]} <-> {self.b[0]}:{self.b[1]}"
                f"/{self.proto}")


def _rel_seq(seq, anchor):
    # seq 是 32 位回绕的, 换算成相对 anchor 的有符号偏移
    d = (seq - anchor) & 0xFFFFFFFF
    return d - (1 << 32) if d >= (1 << 31) else d


def _feed_tcp(flow, direction, ts, seg, idx, warnings):
    if len(seg) < 20:
        return
    seq, ack = struct.unpack_from(">II", seg, 4)
    offset = (seg[12] >> 4) * 4
    flags = seg[13]
    payload = seg[offset:] if 20 <= offset <= len(seg) else b""
    for bit, name in _TCP_FLAG_NAMES:
        if flags & bit:
            flow.flags[direction][name] += 1
    if flags & 0x02 and flow.syn_seq[direction] is None:
        flow.syn_seq[direction] = seq
    flow.segments[direction].append((idx, seq, flags, payload))
    # 重传/乱序: 跟已经见过的区间比, 到达顺序算, 不是 seq 顺序
    if payload:
        anchor = flow.syn_seq[direction]
        base = (anchor + 1) & 0xFFFFFFFF if anchor is not None else seq
        start = _rel_seq(seq, base)
        end = start + len(payload)
        # seen_intervals 是合并过的有序不交区间. 以前每包全表扫描+
        # 排序, 3 万个小分段的流能跑一分钟 (fuzz 抓的), 现在 bisect
        # 只看邻居, 顺序流永远只有 1 个区间.
        ivs = flow.seen_intervals[direction]
        i = bisect.bisect_right(ivs, (start, 1 << 62))
        overlap = (i > 0 and ivs[i - 1][1] > start) or \
            (i < len(ivs) and ivs[i][0] < end)
        # 连续已收到到哪了, 跳过它就是乱序, 回头填洞也是乱序
        contiguous = ivs[0][1] if ivs and ivs[0][0] <= 0 else 0
        if overlap:
            flow.retrans[direction] += 1
        elif start > contiguous or (
                flow.max_end[direction] is not None
                and end <= flow.max_end[direction]):
            flow.out_of_order[direction] += 1
        # 合并插入. 不交区间太多 (每包一个洞的畸形流) 就冻结跟踪,
        # 后面的重传计数是下限, 总比被拖死强
        if len(ivs) < 8192 or overlap:
            lo = i - 1 if i > 0 and ivs[i - 1][1] >= start else i
            hi = lo
            ns, ne = start, end
            while hi < len(ivs) and ivs[hi][0] <= ne:
                ns = min(ns, ivs[hi][0])
                ne = max(ne, ivs[hi][1])
                hi += 1
            ivs[lo:hi] = [(ns, ne)]
        flow.max_end[direction] = end if flow.max_end[direction] is None \
            else max(flow.max_end[direction], end)


def _reassemble(flow, max_stream_bytes):
    """每方向按 seq 拼. 先到为准 (重传的后到字节不覆盖), 缺口留洞"""
    for d in (0, 1):
        segs = [(i, s, p) for i, s, _f, p in flow.segments[d] if p]
        if not segs:
            continue
        if flow.syn_seq[d] is not None:
            base = (flow.syn_seq[d] + 1) & 0xFFFFFFFF
        else:
            # 没抓到握手 (midstream), 拿最小的 seq 当起点凑合
            anchor = segs[0][1]
            base = min((s for _i, s, _p in segs),
                       key=lambda s: _rel_seq(s, anchor))
        placed = []
        for idx, seq, payload in segs:
            off = _rel_seq(seq, base)
            if off < 0:   # SYN 带数据之类的怪东西, 裁掉负的部分
                payload, off = payload[-off:], 0
                if not payload:
                    continue
            placed.append((off, idx, payload))
        if not placed:
            continue
        span = max(off + len(p) for off, _i, p in placed)
        if span > max_stream_bytes:
            flow.truncated[d] = True
            span = max_stream_bytes
        buf = bytearray(span)
        filled = bytearray(span)
        for off, _idx, payload in sorted(placed, key=lambda t: t[1]):
            if off >= span:
                continue
            chunk = payload[:span - off]
            seg = filled[off:off + len(chunk)]
            if not any(seg):            # 没重叠, 整片贴 (C 速度)
                buf[off:off + len(chunk)] = chunk
                filled[off:off + len(chunk)] = b"\x01" * len(chunk)
            elif not all(seg):          # 部分重叠才逐字节, 先到为准
                for i, byte in enumerate(chunk):
                    if not filled[off + i]:
                        buf[off + i] = byte
                        filled[off + i] = 1
        # 缺口: filled 里连续的 0 段 (末尾没填的不算, span 本来就是到最后)
        gaps = [[m.start(), m.end() - m.start()]
                for m in re.finditer(rb"\x00+", bytes(filled))
                if m.end() < span]
        flow.streams[d] = bytes(buf)
        flow.gaps[d] = gaps[:100]


def _flow_state(flow):
    if flow.proto != "tcp":
        return "datagram"
    fa, fb = flow.flags
    if fa["rst"] or fb["rst"]:
        return "reset"
    if fa["fin"] and fb["fin"]:
        return "closed"
    if fa["fin"] or fb["fin"]:
        return "half-closed"
    syn_a, syn_b = fa["syn"] > 0, fb["syn"] > 0
    # b 回了 syn+ack 但 a 没再 ack/发数据 = 半开
    data = flow.nbytes[0] + flow.nbytes[1] > 0
    if syn_a and not syn_b and not data:
        return "syn-only"
    if syn_a and syn_b and not data and fa["ack"] <= 1:
        return "half-open"
    if syn_a or syn_b or data:
        return "established" if (syn_a or syn_b) else "midstream"
    return "unknown"


_WELL_KNOWN = {53: "dns", 80: "http", 443: "tls", 8080: "http",
               8443: "tls", 853: "dns-over-tls", 21: "ftp",
               23: "telnet", 25: "smtp", 110: "pop3", 143: "imap",
               22: "ssh", 993: "tls", 995: "tls", 465: "tls",
               587: "smtp", 8000: "http", 8888: "http", 3128: "http"}
_HTTP_START = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ",
               b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ")


def _guess_app(flow):
    ports = (flow.a[1], flow.b[1])
    sa, sb = flow.streams
    head = sa or sb
    if flow.proto == "udp":
        if 53 in ports or 5353 in ports:
            return "dns"
        for d in (0, 1):
            for _ts, p in flow.udp_payloads[d][:4]:
                if p and p[0] & 0x80 and len(p) > 6 and 443 in ports:
                    return "quic"
        if 443 in ports:
            return "quic?"
        return _WELL_KNOWN.get(ports[1]) or _WELL_KNOWN.get(ports[0]) \
            or "unknown"
    if head.startswith(b"PRI * HTTP/2.0") or \
            sb.startswith(b"PRI * HTTP/2.0"):
        return "http2"
    if sa.startswith(_HTTP_START) or sb.startswith(b"HTTP/"):
        return "http"
    for s in (sa, sb):
        if len(s) >= 5 and s[0] in (20, 21, 22, 23) and s[1] == 0x03 \
                and s[2] <= 0x04:
            return "tls"
    if 53 in ports:
        return "dns"
    for p in (ports[1], ports[0]):
        if p in _WELL_KNOWN:
            return _WELL_KNOWN[p]
    # 明文协议的招呼语
    if head[:4] in (b"220 ", b"220-", b"SSH-", b"+OK ", b"* OK"):
        return "ftp/smtp/pop3/imap/ssh?"
    return "unknown"


def _stream_preview(flow, d):
    raw = flow.streams[d]
    head = raw[:64]
    # hex 也能漏凭据, 头 64 字节里有敏感词就别给了
    hex_part = head.hex()
    if _SECRET_RE.search(head.decode("latin1")) or \
            _BASIC_RE.search(head.decode("latin1")):
        hex_part = "<redacted>"
    return {"length": len(raw), "text": _printable(raw),
            "hex": hex_part, "gaps": flow.gaps[d],
            "truncated": flow.truncated[d]}


# ------------------------------------------------------------ TLS
# 只解明文握手. 1.3 的 ServerHello 之后全是加密的, 那部分只数 bytes

_TLS_VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
                 0x0303: "TLS 1.2", 0x0304: "TLS 1.3", 0x0200: "SSL 2.0"}
_CIPHERS = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02F: "ECDHE-RSA-AES128-GCM-SHA256",
    0xC030: "ECDHE-RSA-AES256-GCM-SHA384",
    0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256",
    0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384",
    0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305",
    0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305",
    0xC013: "ECDHE-RSA-AES128-SHA", 0xC014: "ECDHE-RSA-AES256-SHA",
    0xC009: "ECDHE-ECDSA-AES128-SHA", 0xC00A: "ECDHE-ECDSA-AES256-SHA",
    0x009C: "AES128-GCM-SHA256", 0x009D: "AES256-GCM-SHA384",
    0x002F: "AES128-SHA", 0x0035: "AES256-SHA", 0x000A: "3DES-SHA",
    0x0005: "RC4-SHA", 0x0004: "RC4-MD5", 0x00FF: "EMPTY_RENEGOTIATION_SCSV",
}
_EXT_NAMES = {
    0: "server_name", 5: "status_request", 10: "supported_groups",
    11: "ec_point_formats", 13: "signature_algorithms", 16: "alpn",
    18: "sct", 21: "padding", 23: "extended_master_secret",
    27: "compress_certificate", 35: "session_ticket", 43: "supported_versions",
    45: "psk_key_exchange_modes", 51: "key_share", 65281: "renegotiation_info",
}
_GROUPS = {23: "secp256r1", 24: "secp384r1", 25: "secp521r1",
           29: "x25519", 30: "x448", 256: "ffdhe2048", 257: "ffdhe3072"}


def _is_grease(v):
    return (v >> 8) == (v & 0xFF) and (v & 0x0F) == 0x0A


def _u16s(raw):
    return [struct.unpack_from(">H", raw, i)[0]
            for i in range(0, len(raw) - 1, 2)]


def _parse_extensions(raw):
    """-> [(type, data)] 防御式, 坏了就停在那"""
    out, pos = [], 0
    while pos + 4 <= len(raw):
        etype, elen = struct.unpack_from(">HH", raw, pos)
        pos += 4
        if pos + elen > len(raw):
            break
        out.append((etype, raw[pos:pos + elen]))
        pos += elen
    return out


def _ext_alpn(data):
    names, pos = [], 2     # 跳过 list 总长
    while pos < len(data):
        ln = data[pos]
        pos += 1
        names.append(data[pos:pos + ln].decode("utf-8", "replace"))
        pos += ln
    return [n for n in names if n]


def _parse_client_hello(body):
    # body = handshake payload (不含 4 字节 handshake 头)
    if len(body) < 34:
        return None
    version, = struct.unpack_from(">H", body, 0)
    pos = 2 + 32
    if pos >= len(body):
        return None
    pos += 1 + body[pos]                       # session id
    if pos + 2 > len(body):
        return None
    cs_len, = struct.unpack_from(">H", body, pos)
    pos += 2
    ciphers = _u16s(body[pos:pos + cs_len])
    pos += cs_len
    if pos >= len(body):
        return None
    pos += 1 + body[pos]                       # compression
    exts = []
    if pos + 2 <= len(body):
        ext_len, = struct.unpack_from(">H", body, pos)
        exts = _parse_extensions(body[pos + 2:pos + 2 + ext_len])
    info = {"legacy_version": _TLS_VERSIONS.get(version, f"0x{version:04x}"),
            "sni": None, "alpn": [], "supported_versions": [],
            "cipher_suites": [_CIPHERS.get(c, f"0x{c:04x}")
                              for c in ciphers if not _is_grease(c)],
            "extensions": [], "supported_groups": [],
            "signature_algorithms": []}
    curves, point_fmts = [], []
    for etype, data in exts:
        if _is_grease(etype):
            continue
        info["extensions"].append(_EXT_NAMES.get(etype, etype))
        try:
            if etype == 0 and len(data) >= 5:
                nlen, = struct.unpack_from(">H", data, 3)
                info["sni"] = data[5:5 + nlen].decode("utf-8", "replace")
            elif etype == 16:
                info["alpn"] = _ext_alpn(data)
            elif etype == 43 and data:
                vs = _u16s(data[1:1 + data[0]])
                info["supported_versions"] = [
                    _TLS_VERSIONS.get(v, f"0x{v:04x}")
                    for v in vs if not _is_grease(v)]
            elif etype == 10 and len(data) >= 2:
                ln, = struct.unpack_from(">H", data, 0)
                curves = [c for c in _u16s(data[2:2 + ln])
                          if not _is_grease(c)]
                info["supported_groups"] = [
                    _GROUPS.get(c, c) for c in curves]
            elif etype == 11 and data:
                point_fmts = list(data[1:1 + data[0]])
            elif etype == 13 and len(data) >= 2:
                ln, = struct.unpack_from(">H", data, 0)
                info["signature_algorithms"] = [
                    f"0x{v:04x}" for v in _u16s(data[2:2 + ln])]
        except (struct.error, IndexError):
            continue
    # JA3 原始串: version,ciphers,extensions,curves,point_formats
    ja3 = ",".join([
        str(version),
        "-".join(str(c) for c in ciphers if not _is_grease(c)),
        "-".join(str(t) for t, _d in exts if not _is_grease(t)),
        "-".join(str(c) for c in curves),
        "-".join(str(p) for p in point_fmts)])
    info["ja3"] = ja3
    info["ja3_md5"] = hashlib.md5(ja3.encode()).hexdigest()
    return info


def _parse_server_hello(body):
    if len(body) < 38:
        return None
    version, = struct.unpack_from(">H", body, 0)
    pos = 2 + 32
    if pos >= len(body):
        return None
    pos += 1 + body[pos]
    if pos + 3 > len(body):
        return None
    cipher, = struct.unpack_from(">H", body, pos)
    pos += 3                                   # cipher + compression
    info = {"legacy_version": _TLS_VERSIONS.get(version, f"0x{version:04x}"),
            "chosen_version": _TLS_VERSIONS.get(version, f"0x{version:04x}"),
            "cipher": _CIPHERS.get(cipher, f"0x{cipher:04x}"),
            "alpn": None, "extensions": []}
    if pos + 2 <= len(body):
        ext_len, = struct.unpack_from(">H", body, pos)
        for etype, data in _parse_extensions(body[pos + 2:pos + 2 + ext_len]):
            if _is_grease(etype):
                continue
            info["extensions"].append(_EXT_NAMES.get(etype, etype))
            if etype == 43 and len(data) >= 2:
                v, = struct.unpack_from(">H", data, 0)
                info["chosen_version"] = _TLS_VERSIONS.get(v, f"0x{v:04x}")
            elif etype == 16:
                names = _ext_alpn(data)
                info["alpn"] = names[0] if names else None
    return info


# ---- X.509 最小 DER walker. 只挖 CN/SAN/有效期/serial, 其他不碰

def _der_read(buf, pos, end):
    """-> (tag, content_start, content_end, next_pos) 或 None"""
    if pos >= end:
        return None
    tag = buf[pos]
    pos += 1
    if tag & 0x1F == 0x1F:                     # 多字节 tag, 证书里罕见
        while pos < end and buf[pos] & 0x80:
            pos += 1
        pos += 1
    if pos >= end:
        return None
    ln = buf[pos]
    pos += 1
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or pos + n > end:
            return None
        ln = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    if pos + ln > end:
        return None
    return tag, pos, pos + ln, pos + ln


def _der_children(buf, start, end, cap=64):
    out, pos = [], start
    while pos < end and len(out) < cap:
        item = _der_read(buf, pos, end)
        if item is None:
            break
        out.append(item)
        pos = item[3]
    return out


def _oid_str(raw):
    if not raw:
        return ""
    parts = [raw[0] // 40, raw[0] % 40]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def _der_string(buf, tag, start, end):
    raw = buf[start:end]
    try:
        if tag == 0x1E:                        # BMPString
            return raw.decode("utf-16-be", "replace")
        return raw.decode("utf-8", "replace")
    except Exception:
        return raw.decode("latin1", "replace")


def _parse_name(buf, start, end):
    """Name ::= SEQUENCE OF SET OF SEQUENCE { oid, value }"""
    attrs = {}
    for _t, s, e, _n in _der_children(buf, start, end):
        for _t2, s2, e2, _n2 in _der_children(buf, s, e):
            kv = _der_children(buf, s2, e2)
            if len(kv) < 2:
                continue
            oid = _oid_str(buf[kv[0][1]:kv[0][2]])
            attrs.setdefault(oid, _der_string(buf, kv[1][0],
                                              kv[1][1], kv[1][2]))
    return attrs


def _parse_time(buf, tag, start, end):
    text = buf[start:end].decode("ascii", "replace").strip()
    # UTCTime YYMMDDHHMMSSZ / Generalized YYYYMMDDHHMMSSZ, 带时区偏移的少见
    m = re.match(r"^(\d{2}|\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})",
                 text)
    if not m:
        return text or None
    year = int(m.group(1))
    if len(m.group(1)) == 2:
        year += 2000 if year < 50 else 1900
    return (f"{year:04d}-{m.group(2)}-{m.group(3)}T"
            f"{m.group(4)}:{m.group(5)}:{m.group(6)}Z")


def _parse_certificate(der):
    """-> dict, 解析不动就 {'error': ...}, 不抛"""
    try:
        top = _der_read(der, 0, len(der))
        if top is None or top[0] != 0x30:
            return {"error": "not a DER sequence"}
        parts = _der_children(der, top[1], top[2])
        if len(parts) < 3 or parts[0][0] != 0x30:
            return {"error": "certificate structure unexpected"}
        tbs = _der_children(der, parts[0][1], parts[0][2])
        i = 0
        if tbs and tbs[0][0] == 0xA0:          # [0] version
            i = 1
        if len(tbs) < i + 6:
            return {"error": "tbsCertificate too short"}
        serial = der[tbs[i][1]:tbs[i][2]].hex().lstrip("0") or "0"
        issuer_raw = der[tbs[i + 2][1] - 0:tbs[i + 2][3]]
        issuer = _parse_name(der, tbs[i + 2][1], tbs[i + 2][2])
        validity = _der_children(der, tbs[i + 3][1], tbs[i + 3][2])
        subject_raw = der[tbs[i + 4][1]:tbs[i + 4][3]]
        subject = _parse_name(der, tbs[i + 4][1], tbs[i + 4][2])
        info = {
            "subject_cn": subject.get("2.5.4.3"),
            "issuer_cn": issuer.get("2.5.4.3"),
            "subject_org": subject.get("2.5.4.10"),
            "issuer_org": issuer.get("2.5.4.10"),
            "serial": serial,
            "not_before": _parse_time(der, *validity[0][:1],
                                      validity[0][1], validity[0][2])
            if validity else None,
            "not_after": _parse_time(der, validity[1][0], validity[1][1],
                                     validity[1][2])
            if len(validity) > 1 else None,
            "san_dns": [],
            "self_signed": issuer_raw == subject_raw,
        }
        # extensions 是 tbs 里最后一个 [3], 里面套 SEQUENCE
        for tag, s, e, _n in tbs[i + 6:]:
            if tag != 0xA3:
                continue
            inner = _der_children(der, s, e)
            if not inner:
                continue
            for _t, es, ee, _en in _der_children(der, inner[0][1],
                                                 inner[0][2]):
                ext = _der_children(der, es, ee)
                if len(ext) < 2:
                    continue
                oid = _oid_str(der[ext[0][1]:ext[0][2]])
                value = ext[-1]                # OCTET STRING, 可能隔着 bool
                if oid != "2.5.29.17" or value[0] != 0x04:
                    continue
                san_seq = _der_read(der, value[1], value[2])
                if san_seq is None:
                    continue
                for gtag, gs, ge, _gn in _der_children(
                        der, san_seq[1], san_seq[2]):
                    if gtag == 0x82:           # [2] dNSName IA5
                        info["san_dns"].append(
                            der[gs:ge].decode("ascii", "replace"))
        return info
    except Exception as exc:                   # DER 解析, 什么都可能炸
        return {"error": f"certificate parse failed: {exc}"}


def _certs_from_handshake(body, tls13):
    ders = []
    pos = 0
    if tls13:
        if not body:
            return ders
        pos = 1 + body[0]                      # request context
    if pos + 3 > len(body):
        return ders
    total = int.from_bytes(body[pos:pos + 3], "big")
    pos += 3
    end = min(len(body), pos + total)
    while pos + 3 <= end and len(ders) < 16:
        ln = int.from_bytes(body[pos:pos + 3], "big")
        pos += 3
        if pos + ln > end:
            break
        ders.append(body[pos:pos + ln])
        pos += ln
        if tls13:                              # 每张证后面跟 extensions
            if pos + 2 > end:
                break
            elen, = struct.unpack_from(">H", body, pos)
            pos += 2 + elen
    return ders


def _analyze_tls(flow, warnings):
    """双向 records -> 一个 tls 条目, 不是 tls 就 None"""
    entry = {"flow": flow.fid, "client": None, "server": None,
             "client_hello": None, "server_hello": None,
             "certificates": [], "alerts": 0, "change_cipher_spec": 0,
             "app_data_records": 0, "app_data_bytes": 0,
             "record_versions": [], "encrypted": False}
    saw_record = False
    for d in (0, 1):
        stream, pos = flow.streams[d], 0
        hs_buf = bytearray()                   # handshake 跨 record 拼
        encrypted = False
        while pos + 5 <= len(stream):
            rtype = stream[pos]
            rver, = struct.unpack_from(">H", stream, pos + 1)
            rlen, = struct.unpack_from(">H", stream, pos + 3)
            if rtype not in (20, 21, 22, 23) or rver >> 8 != 0x03 \
                    or rlen > 18432:
                break                          # 不是 record 了, 停
            body = stream[pos + 5:pos + 5 + rlen]
            if len(body) < rlen:
                warnings.append(f"flow {flow.fid}: tls record truncated")
            saw_record = True
            ver_name = _TLS_VERSIONS.get(rver, f"0x{rver:04x}")
            if ver_name not in entry["record_versions"]:
                entry["record_versions"].append(ver_name)
            pos += 5 + rlen
            if rtype == 21:
                entry["alerts"] += 1
                if len(body) >= 2 and \
                        len(entry.get("alert_details", ())) < 100:
                    entry.setdefault("alert_details", []).append(
                        {"level": body[0], "description": body[1]})
            elif rtype == 20:
                entry["change_cipher_spec"] += 1
                encrypted = True
            elif rtype == 23:
                entry["app_data_records"] += 1
                entry["app_data_bytes"] += len(body)
                encrypted = True
            elif rtype == 22 and not encrypted:
                hs_buf += body
                # handshake 消息可能一条 record 塞多条, 也可能切碎
                while len(hs_buf) >= 4:
                    htype = hs_buf[0]
                    hlen = int.from_bytes(hs_buf[1:4], "big")
                    if hlen > 1 << 20:
                        hs_buf.clear()
                        break
                    if len(hs_buf) < 4 + hlen:
                        break                  # 等下一条 record
                    msg = bytes(hs_buf[4:4 + hlen])
                    del hs_buf[:4 + hlen]
                    endpoint = flow.a if d == 0 else flow.b
                    if htype == 1:
                        entry["client"] = f"{endpoint[0]}:{endpoint[1]}"
                        entry["client_hello"] = _parse_client_hello(msg)
                    elif htype == 2:
                        entry["server"] = f"{endpoint[0]}:{endpoint[1]}"
                        entry["server_hello"] = _parse_server_hello(msg)
                    elif htype == 11:
                        sh = entry["server_hello"] or {}
                        tls13 = sh.get("chosen_version") == "TLS 1.3"
                        ders = _certs_from_handshake(msg, tls13)
                        if not ders and not tls13:
                            ders = _certs_from_handshake(msg, True)
                        for der in ders:
                            if len(entry["certificates"]) >= 64:
                                entry["certificates_truncated"] = True
                                break
                            cert = _parse_certificate(der)
                            if "error" in cert and len(warnings) < 200:
                                warnings.append(
                                    f"flow {flow.fid}: {cert['error']}")
                            entry["certificates"].append(cert)
                    # 其余 handshake (key exchange 等) 不展开
            else:
                # CCS 之后还来的 handshake record 是加密的
                entry["app_data_bytes"] += len(body)
                encrypted = True
        if encrypted:
            entry["encrypted"] = True
    if not saw_record:
        return None
    if entry["client"] is None:
        entry["client"] = f"{flow.a[0]}:{flow.a[1]}"
    if entry["server"] is None:
        other = flow.b if entry["client"].startswith(flow.a[0]) else flow.a
        entry["server"] = f"{other[0]}:{other[1]}"
    ch, sh = entry["client_hello"], entry["server_hello"]
    entry["sni"] = ch.get("sni") if ch else None
    entry["alpn"] = (sh or {}).get("alpn") or \
        ((ch or {}).get("alpn") or [None])[0]
    return entry


# ------------------------------------------------------------ HTTP/1.x

def _parse_headers(lines):
    headers, order = {}, []
    for line in lines:
        if b":" not in line:
            continue
        name, value = line.split(b":", 1)
        name = name.strip().decode("latin1").lower()
        value = value.strip().decode("latin1")
        if name and name not in headers:
            headers[name] = value
            order.append(name)
    return headers, order


def _header_summary(headers):
    # 只挑关心的, 敏感的只报存在/名字, 值不出去
    out = {}
    for key in ("host", "user-agent", "content-type", "content-length",
                "content-encoding", "transfer-encoding", "server",
                "location", "upgrade", "connection"):
        if key in headers:
            out[key] = _redact(headers[key][:512])
    if "authorization" in headers:
        scheme = headers["authorization"].split(" ", 1)[0]
        out["authorization"] = {"present": True,
                                "scheme": scheme if scheme.isalpha()
                                and len(scheme) < 20 else "unknown"}
    if "cookie" in headers:
        out["cookie_names"] = [c.split("=", 1)[0].strip()
                               for c in headers["cookie"].split(";")
                               if c.strip()][:32]
    if "set-cookie" in headers:
        out["set_cookie_names"] = [
            headers["set-cookie"].split("=", 1)[0].strip()]
    return out


def _read_chunked(stream, pos):
    body = bytearray()
    while pos < len(stream):
        nl = stream.find(b"\r\n", pos)
        if nl < 0:
            break
        try:
            size = int(stream[pos:nl].split(b";")[0].strip(), 16)
        except ValueError:
            break
        pos = nl + 2
        if size == 0:
            # trailer 到空行为止
            end = stream.find(b"\r\n\r\n", pos - 2)
            return bytes(body), (end + 4 if end >= 0 else len(stream))
        body += stream[pos:pos + size]
        pos += size + 2                        # chunk + CRLF
        if len(body) > 1 << 20:
            break
    return bytes(body), min(pos, len(stream))


def _body_preview(body, headers):
    if not body:
        return ""
    data = body
    enc = headers.get("content-encoding", "").lower()
    # preview 只要 200 字, 解压给上限: 1mb 的 gzip 能胀到 ~1gb,
    # 全量解压就是个现成的 zip bomb (fuzz 抓的)
    if "gzip" in enc or "deflate" in enc:
        wbits = 31 if "gzip" in enc else 15
        try:
            data = zlib.decompressobj(wbits).decompress(body, 65536)
        except zlib.error:
            if wbits == 31:
                return ""                      # 解不开就算了, 已标注
            try:
                data = zlib.decompressobj(-15).decompress(body, 65536)
            except zlib.error:
                return ""
    return _printable(data, 200)


def _analyze_http(flow):
    """两个方向都试: a 发请求 b 回响应是常态, 反过来也认"""
    out = []
    for d in (0, 1):
        stream, pos, count = flow.streams[d], 0, 0
        while pos < len(stream) and count < 20:
            head_end = stream.find(b"\r\n\r\n", pos)
            if head_end < 0 or head_end - pos > 65536:
                break
            lines = stream[pos:head_end].split(b"\r\n")
            first = lines[0].decode("latin1", "replace")
            headers, _order = _parse_headers(lines[1:])
            msg = {"flow": flow.fid, "direction": "a->b" if d == 0
                   else "b->a"}
            parts = first.split(" ")
            if lines[0].startswith(_HTTP_START) or \
                    (len(parts) >= 3 and parts[0].isupper()
                     and parts[-1].startswith("HTTP/")):
                msg.update(kind="request", method=parts[0],
                           path=_redact(parts[1][:2048])
                           if len(parts) > 1 else "",
                           version=parts[-1] if len(parts) > 2 else "")
            elif first.startswith("HTTP/"):
                msg.update(kind="response", version=parts[0],
                           status=int(parts[1]) if len(parts) > 1
                           and parts[1].isdigit() else None,
                           reason=" ".join(parts[2:])[:128])
            else:
                break                          # 不是 http, 别硬解
            body_pos = head_end + 4
            chunked = "chunked" in headers.get(
                "transfer-encoding", "").lower()
            if chunked:
                body, pos = _read_chunked(stream, body_pos)
            elif headers.get("content-length", "").isdigit():
                ln = min(int(headers["content-length"]), 1 << 20)
                body = stream[body_pos:body_pos + ln]
                pos = body_pos + ln
            elif msg["kind"] == "response" and \
                    msg.get("status") not in (204, 304):
                body, pos = stream[body_pos:], len(stream)
            else:
                body, pos = b"", body_pos
            msg["headers"] = _header_summary(headers)
            msg["host"] = headers.get("host")
            msg["chunked"] = chunked
            msg["body_length"] = len(body)
            msg["body_preview"] = _body_preview(body, headers)
            # 表单密码只记存在, body_preview 里已经打码了
            msg["password_field_present"] = bool(re.search(
                rb"(?i)(?:^|[&;\s\"'])(password|passwd|pwd)\s*=", body))
            msg["authorization_present"] = "authorization" in headers
            if "dns-query" in msg.get("path", ""):
                msg["doh"] = True
            out.append(msg)
            count += 1
            if pos <= body_pos and not body:
                pos = body_pos                 # 防死循环
    return out


# ------------------------------------------------------------ HTTP/2 + HPACK
# Huffman 码表是 RFC 7541 附录 B 的固定数据 (257 个符号), 压缩存:
# codes 是逗号分隔的 hex, lengths 是每符号码长 (base36 一位一个)

_HUFF_CODES = "1ff8,7fffd8,fffffe2,fffffe3,fffffe4,fffffe5,fffffe6,fffffe7,fffffe8,ffffea,3ffffffc,fffffe9,ffff" "fea,3ffffffd,fffffeb,fffffec,fffffed,fffffee,fffffef,ffffff0,ffffff1,ffffff2,3ffffffe,ffffff3,ff" "ffff4,ffffff5,ffffff6,ffffff7,ffffff8,ffffff9,ffffffa,ffffffb,14,3f8,3f9,ffa,1ff9,15,f8,7fa,3fa," "3fb,f9,7fb,fa,16,17,18,0,1,2,19,1a,1b,1c,1d,1e,1f,5c,fb,7ffc,20,ffb,3fc,1ffa,21,5d,5e,5f,60,61,6" "2,63,64,65,66,67,68,69,6a,6b,6c,6d,6e,6f,70,71,72,fc,73,fd,1ffb,7fff0,1ffc,3ffc,22,7ffd,3,23,4,2" "4,5,25,26,27,6,74,75,28,29,2a,7,2b,76,2c,8,9,2d,77,78,79,7a,7b,7ffe,7fc,3ffd,1ffd,ffffffc,fffe6," "3fffd2,fffe7,fffe8,3fffd3,3fffd4,3fffd5,7fffd9,3fffd6,7fffda,7fffdb,7fffdc,7fffdd,7fffde,ffffeb," "7fffdf,ffffec,ffffed,3fffd7,7fffe0,ffffee,7fffe1,7fffe2,7fffe3,7fffe4,1fffdc,3fffd8,7fffe5,3fffd" "9,7fffe6,7fffe7,ffffef,3fffda,1fffdd,fffe9,3fffdb,3fffdc,7fffe8,7fffe9,1fffde,7fffea,3fffdd,3fff" "de,fffff0,1fffdf,3fffdf,7fffeb,7fffec,1fffe0,1fffe1,3fffe0,1fffe2,7fffed,3fffe1,7fffee,7fffef,ff" "fea,3fffe2,3fffe3,3fffe4,7ffff0,3fffe5,3fffe6,7ffff1,3ffffe0,3ffffe1,fffeb,7fff1,3fffe7,7ffff2,3" "fffe8,1ffffec,3ffffe2,3ffffe3,3ffffe4,7ffffde,7ffffdf,3ffffe5,fffff1,1ffffed,7fff2,1fffe3,3ffffe" "6,7ffffe0,7ffffe1,3ffffe7,7ffffe2,fffff2,1fffe4,1fffe5,3ffffe8,3ffffe9,ffffffd,7ffffe3,7ffffe4,7" "ffffe5,fffec,fffff3,fffed,1fffe6,3fffe9,1fffe7,1fffe8,7ffff3,3fffea,3fffeb,1ffffee,1ffffef,fffff" "4,fffff5,3ffffea,7ffff4,3ffffeb,7ffffe6,3ffffec,3ffffed,7ffffe7,7ffffe8,7ffffe9,7ffffea,7ffffeb," "ffffffe,7ffffec,7ffffed,7ffffee,7ffffef,7fffff0,3ffffee,3fffffff"
_HUFF_LENS = "dnsssssssoussussssssssusssssssss6aacd68baa8b8666555666666678f6cad67777777777777777777777878djde6f56565666577666567655677777fbedskmkkmmmnmnnnnnonoomnonnnnlmnmnnomlkmmnnlnmmolmnnllmlnmnnkmmmnmmnqqkjmnmpqqqrrqopjlqrrqrollqqsrrrkoklmllnmmppooqnqrqqrrrrrsrrrrrqu"
_HPACK_STATIC = [(':authority', ''), (':method', 'GET'), (':method', 'POST'), (':path', '/'), (':path', '/index.html'), (':scheme', 'http'), (':scheme', 'https'), (':status', '200'), (':status', '204'), (':status', '206'), (':status', '304'), (':status', '400'), (':status', '404'), (':status', '500'), ('accept-charset', ''), ('accept-encoding', 'gzip, deflate'), ('accept-language', ''), ('accept-ranges', ''), ('accept', ''), ('access-control-allow-origin', ''), ('age', ''), ('allow', ''), ('authorization', ''), ('cache-control', ''), ('content-disposition', ''), ('content-encoding', ''), ('content-language', ''), ('content-length', ''), ('content-location', ''), ('content-range', ''), ('content-type', ''), ('cookie', ''), ('date', ''), ('etag', ''), ('expect', ''), ('expires', ''), ('from', ''), ('host', ''), ('if-match', ''), ('if-modified-since', ''), ('if-none-match', ''), ('if-range', ''), ('if-unmodified-since', ''), ('last-modified', ''), ('link', ''), ('location', ''), ('max-forwards', ''), ('proxy-authenticate', ''), ('proxy-authorization', ''), ('range', ''), ('referer', ''), ('refresh', ''), ('retry-after', ''), ('server', ''), ('set-cookie', ''), ('strict-transport-security', ''), ('transfer-encoding', ''), ('user-agent', ''), ('vary', ''), ('via', ''), ('www-authenticate', '')]


def _huffman_table():
    table = {}
    codes = _HUFF_CODES.split(",")
    for sym, (code_hex, len_ch) in enumerate(zip(codes, _HUFF_LENS)):
        table[(int(len_ch, 36), int(code_hex, 16))] = sym
    return table


_HUFF_DECODE = _huffman_table()


def _huffman_decode(raw):
    out, code, length = bytearray(), 0, 0
    for byte in raw:
        for shift in range(7, -1, -1):
            code = (code << 1) | ((byte >> shift) & 1)
            length += 1
            sym = _HUFF_DECODE.get((length, code))
            if sym is not None:
                if sym == 256:                 # EOS 不许出现在字符串里
                    raise PcapDeepError("hpack huffman EOS in string")
                out.append(sym)
                code, length = 0, 0
            elif length > 30:
                raise PcapDeepError("hpack huffman code too long")
    # 结尾 padding 必须是全 1 且不满一个字节
    if length >= 8 or (length and code != (1 << length) - 1):
        raise PcapDeepError("hpack huffman bad padding")
    return bytes(out)


class _Hpack:
    """一个方向一个解码器, dynamic table 跨 header block 保持"""

    def __init__(self):
        self.dynamic = []                      # 新的在前
        self.size = 0
        self.max_size = 4096

    def _entry(self, index):
        if index <= 0:
            raise PcapDeepError("hpack index 0")
        if index <= len(_HPACK_STATIC):
            return _HPACK_STATIC[index - 1]
        dyn = index - len(_HPACK_STATIC) - 1
        if dyn >= len(self.dynamic):
            raise PcapDeepError(f"hpack index {index} out of range")
        return self.dynamic[dyn]

    def _evict(self):
        while self.size > self.max_size and self.dynamic:
            name, value = self.dynamic.pop()
            self.size -= len(name) + len(value) + 32

    @staticmethod
    def _integer(raw, pos, prefix_bits):
        if pos >= len(raw):
            raise PcapDeepError("hpack integer truncated")
        mask = (1 << prefix_bits) - 1
        value = raw[pos] & mask
        pos += 1
        if value < mask:
            return value, pos
        shift = 0
        while True:
            if pos >= len(raw) or shift > 56:
                raise PcapDeepError("hpack integer overflow/truncated")
            byte = raw[pos]
            pos += 1
            value += (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                return value, pos

    @staticmethod
    def _string(raw, pos):
        if pos >= len(raw):
            raise PcapDeepError("hpack string truncated")
        huffman = bool(raw[pos] & 0x80)
        length, pos = _Hpack._integer(raw, pos, 7)
        if pos + length > len(raw):
            raise PcapDeepError("hpack string overruns block")
        data = raw[pos:pos + length]
        if huffman:
            data = _huffman_decode(data)
        return data.decode("utf-8", "replace"), pos + length

    def decode(self, block):
        headers, pos = [], 0
        while pos < len(block):
            byte = block[pos]
            if byte & 0x80:                    # indexed
                index, pos = self._integer(block, pos, 7)
                headers.append(self._entry(index))
            elif byte & 0xC0 == 0x40:          # literal, 进 dynamic
                index, pos = self._integer(block, pos, 6)
                name = self._entry(index)[0] if index else None
                if name is None:
                    name, pos = self._string(block, pos)
                value, pos = self._string(block, pos)
                headers.append((name, value))
                self.dynamic.insert(0, (name, value))
                self.size += len(name) + len(value) + 32
                self._evict()
            elif byte & 0xE0 == 0x20:          # dynamic table size 更新
                # 对端说多大就多大是协议, 但我们只是分析: 给个上限,
                # 不然畸形流能塞几十万条 dynamic entry 拖死 insert(0)
                self.max_size, pos = self._integer(block, pos, 5)
                self.max_size = min(self.max_size, 262144)
                self._evict()
            elif byte & 0xF0 in (0x00, 0x10):  # literal without/never
                index, pos = self._integer(block, pos, 4)
                name = self._entry(index)[0] if index else None
                if name is None:
                    name, pos = self._string(block, pos)
                value, pos = self._string(block, pos)
                headers.append((name, value))
            else:
                raise PcapDeepError(f"hpack bad byte 0x{byte:02x}")
            if len(headers) > 256:
                raise PcapDeepError("hpack too many headers")
        if sum(len(n) + len(v) for n, v in headers) > 262144:
            raise PcapDeepError("hpack header list too big")
        return headers


_H2_FRAME_TYPES = {0: "DATA", 1: "HEADERS", 2: "PRIORITY",
                   3: "RST_STREAM", 4: "SETTINGS", 5: "PUSH_PROMISE",
                   6: "PING", 7: "GOAWAY", 8: "WINDOW_UPDATE",
                   9: "CONTINUATION"}
_H2_SETTINGS = {1: "header_table_size", 2: "enable_push",
                3: "max_concurrent_streams", 4: "initial_window_size",
                5: "max_frame_size", 6: "max_header_list_size",
                8: "enable_connect_protocol", 9: "no_rfc7540_priorities"}


def _h2_header_block(payload, flags, frame_type):
    """剥掉 padding/priority, 剩下的是 header block fragment"""
    pos, pad = 0, 0
    if flags & 0x08:                           # PADDED
        if not payload:
            return b"", None
        pad = payload[0]
        pos = 1
    promised = None
    if frame_type == 5:                        # PUSH_PROMISE 带 promised id
        if len(payload) < pos + 4:
            return b"", None
        promised, = struct.unpack_from(">I", payload, pos)
        promised &= 0x7FFFFFFF
        pos += 4
    if frame_type == 1 and flags & 0x20:       # HEADERS PRIORITY
        pos += 5
    end = len(payload) - pad if pad <= len(payload) else len(payload)
    return payload[pos:max(pos, end)], promised


def _analyze_http2(flow, warnings):
    streams = {}
    entry = {"flow": flow.fid, "encrypted": False, "settings": {},
             "frame_counts": {}, "streams": [], "goaway": None,
             "client_preface": False}
    saw = False
    for d in (0, 1):
        stream, pos = flow.streams[d], 0
        side = "a" if d == 0 else "b"
        if stream.startswith(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"):
            entry["client_preface"] = True
            entry["client"] = side
            pos = 24
            saw = True
        decoder = _Hpack()
        pending = None                         # (stream_id, bytearray)
        frames = 0
        while pos + 9 <= len(stream) and frames < 100_000:
            length = int.from_bytes(stream[pos:pos + 3], "big")
            ftype, flags = stream[pos + 3], stream[pos + 4]
            sid, = struct.unpack_from(">I", stream, pos + 5)
            sid &= 0x7FFFFFFF
            if length > 1 << 24:
                break
            payload = stream[pos + 9:pos + 9 + length]
            if len(payload) < length:
                warnings.append(f"flow {flow.fid}: h2 frame truncated")
                break
            pos += 9 + length
            frames += 1
            name = _H2_FRAME_TYPES.get(ftype, f"type-{ftype}")
            entry["frame_counts"][name] = \
                entry["frame_counts"].get(name, 0) + 1
            saw = True
            if sid not in streams and len(streams) >= 1000:
                # 畸形流能刷几万个 stream id, 明细留前 1000 个,
                # frame_counts 照数
                entry["streams_truncated"] = True
                st = {"id": sid, "pseudo_headers": {}, "headers": {},
                      "data_bytes": {"a": 0, "b": 0}, "rst": None}
            else:
                st = streams.setdefault(sid, {
                    "id": sid, "pseudo_headers": {}, "headers": {},
                    "data_bytes": {"a": 0, "b": 0}, "rst": None})
            if ftype == 4:                     # SETTINGS
                if not flags & 0x01:
                    decoded = {}
                    for i in range(0, len(payload) - 5, 6):
                        key, val = struct.unpack_from(">HI", payload, i)
                        decoded[_H2_SETTINGS.get(key, key)] = val
                    entry["settings"][side] = decoded
            elif ftype == 0:                   # DATA
                pad = payload[0] if flags & 0x08 and payload else 0
                st["data_bytes"][side] += max(
                    0, len(payload) - pad - (1 if flags & 0x08 else 0))
            elif ftype in (1, 5):              # HEADERS / PUSH_PROMISE
                fragment, promised = _h2_header_block(
                    payload, flags, ftype)
                target = promised if promised is not None else sid
                if flags & 0x04:               # END_HEADERS
                    _h2_apply_headers(entry, streams, decoder, target,
                                      fragment, side, warnings, flow)
                else:
                    pending = (target, bytearray(fragment))
            elif ftype == 9 and pending is not None:   # CONTINUATION
                pending[1] += payload
                if flags & 0x04:
                    _h2_apply_headers(entry, streams, decoder,
                                      pending[0], bytes(pending[1]),
                                      side, warnings, flow)
                    pending = None
            elif ftype == 3 and len(payload) >= 4:
                st["rst"], = struct.unpack_from(">I", payload, 0)
            elif ftype == 7 and len(payload) >= 8:     # GOAWAY
                last, code = struct.unpack_from(">II", payload, 0)
                entry["goaway"] = {"last_stream_id": last & 0x7FFFFFFF,
                                   "error_code": code, "from": side}
            elif ftype == 8 and len(payload) >= 4:
                inc, = struct.unpack_from(">I", payload, 0)
                st.setdefault("window_update", 0)
                st["window_update"] += inc & 0x7FFFFFFF
            elif ftype == 6:
                entry.setdefault("pings", 0)
                entry["pings"] += 1
    if not saw:
        return None
    entry["streams"] = [streams[k] for k in sorted(streams) if k != 0]
    return entry


def _h2_apply_headers(entry, streams, decoder, sid, fragment, side,
                      warnings, flow):
    if sid not in streams and len(streams) >= 1000:
        entry["streams_truncated"] = True
        # 头还是要解, dynamic table 是跨 block 的状态, 跳过就全错位
        try:
            decoder.decode(fragment)
        except PcapDeepError:
            pass
        return
    st = streams.setdefault(sid, {"id": sid, "pseudo_headers": {},
                                  "headers": {},
                                  "data_bytes": {"a": 0, "b": 0},
                                  "rst": None})
    try:
        pairs = decoder.decode(fragment)
    except PcapDeepError as exc:
        if len(warnings) < 200:
            warnings.append(f"flow {flow.fid}: hpack decode: {exc}")
        st.setdefault("headers_error", str(exc))
        return
    for name, value in pairs:
        if name.startswith(":"):
            st["pseudo_headers"][name] = _redact(value[:2048])
        elif name in ("authorization", "cookie"):
            # h2 里也一样, 敏感头只报存在/名字
            if name == "authorization":
                st["headers"][name] = {"present": True, "scheme":
                                       value.split(" ", 1)[0][:20]}
            else:
                st["headers"]["cookie_names"] = [
                    c.split("=", 1)[0].strip()
                    for c in value.split(";") if c.strip()][:32]
        else:
            st["headers"][name] = _redact(value[:512])


# ------------------------------------------------------------ DNS + 隧道

_DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR",
              15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 41: "OPT",
              65: "HTTPS", 10: "NULL", 257: "CAA"}
_RCODE = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
          4: "NOTIMP", 5: "REFUSED"}
# 注册域近似: 默认最后两段, 这些后缀要取三段 (完整 PSL 太大了, 挑常见的)
_MULTI_SUFFIX = {"co.uk", "org.uk", "ac.uk", "com.au", "net.au",
                 "co.jp", "co.kr", "com.br", "com.cn", "com.tw",
                 "com.hk", "co.nz", "com.sg", "co.in", "com.mx",
                 "com.ar", "co.za", "com.tr", "com.pl"}


def _registered_domain(name):
    labels = [x for x in name.rstrip(".").lower().split(".") if x]
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in _MULTI_SUFFIX:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _parse_dns_rr(msg, pos):
    name, pos = _dns_name(msg, pos)
    if name is None or pos + 10 > len(msg):
        return None, pos
    rtype, _rclass, ttl, rdlen = struct.unpack_from(">HHIH", msg, pos)
    pos += 10
    rdata = msg[pos:pos + rdlen]
    rr = {"name": name, "type": _DNS_TYPES.get(rtype, rtype), "ttl": ttl}
    try:
        if rtype == 1 and len(rdata) == 4:
            rr["value"] = str(ipaddress.IPv4Address(rdata))
        elif rtype == 28 and len(rdata) == 16:
            rr["value"] = str(ipaddress.IPv6Address(rdata))
        elif rtype in (2, 5, 12):
            rr["value"], _ = _dns_name(msg, pos)
        elif rtype == 15 and len(rdata) >= 3:
            pref, = struct.unpack_from(">H", rdata, 0)
            target, _ = _dns_name(msg, pos + 2)
            rr["value"] = f"{pref} {target}"
        elif rtype == 16:
            texts, i = [], 0
            while i < len(rdata):
                ln = rdata[i]
                texts.append(rdata[i + 1:i + 1 + ln].decode(
                    "utf-8", "replace"))
                i += 1 + ln
            rr["value"] = "".join(texts)[:256]
            rr["txt_length"] = sum(len(t) for t in texts)
        elif rtype == 33 and len(rdata) >= 7:
            pri, weight, port = struct.unpack_from(">HHH", rdata, 0)
            target, _ = _dns_name(msg, pos + 6)
            rr["value"] = f"{pri} {weight} {port} {target}"
        else:
            rr["value"] = rdata[:64].hex()
            rr["rdata_length"] = rdlen
    except Exception:
        rr["value"] = rdata[:64].hex()
    return rr, pos + rdlen


def _parse_dns_msg(msg):
    if len(msg) < 12:
        return None
    txid, flags, qd, an, ns, ar = struct.unpack_from(">HHHHHH", msg, 0)
    if qd > 64 or an > 256 or ns > 256 or ar > 256:
        return None
    pos, questions = 12, []
    for _ in range(qd):
        name, pos = _dns_name(msg, pos)
        if name is None or pos + 4 > len(msg):
            return None
        qtype, _qc = struct.unpack_from(">HH", msg, pos)
        pos += 4
        questions.append({"name": name,
                          "type": _DNS_TYPES.get(qtype, qtype)})
    sections = {}
    for key, count in (("answers", an), ("authority", ns),
                       ("additional", ar)):
        rrs = []
        for _ in range(count):
            rr, pos = _parse_dns_rr(msg, pos)
            if rr is None:
                break
            rrs.append(rr)
        sections[key] = rrs
    return {"txid": txid, "is_response": bool(flags & 0x8000),
            "rcode": _RCODE.get(flags & 0x0F, flags & 0x0F),
            "questions": questions, **sections}


def _entropy(text):
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _tunnel_score(stats):
    """0-100. 思路: 单一特征都不算数 (CDN 域名也长), 叠起来才像隧道"""
    score, reasons = 0, []
    q = stats["queries"]
    if q < 5:
        return min(score, 10), reasons    # 查询太少, 不下判断
    uniq = stats["unique_subdomains"]
    if uniq >= 20:
        score += 25
        reasons.append(f"many unique subdomains ({uniq})")
    elif uniq >= 10:
        score += 15
        reasons.append(f"many unique subdomains ({uniq})")
    elif uniq >= 5:
        score += 8
        reasons.append(f"several unique subdomains ({uniq})")
    if uniq / q > 0.8 and q >= 10:
        score += 10
        reasons.append("almost every query is a new subdomain")
    avg_len = stats["avg_label_length"]
    if avg_len > 40:
        score += 25
        reasons.append(f"very long labels (avg {avg_len:.0f})")
    elif avg_len > 30:
        score += 18
        reasons.append(f"long labels (avg {avg_len:.0f})")
    elif avg_len > 20:
        score += 10
        reasons.append(f"longish labels (avg {avg_len:.0f})")
    elif avg_len > 12:
        score += 4
    if stats["max_label_length"] > 50:
        score += 10
        reasons.append(f"max label {stats['max_label_length']} chars")
    elif stats["max_label_length"] > 35:
        score += 5
    ent = stats["subdomain_entropy"]
    # 熵要配合长度看, 短标签熵高很正常
    if avg_len > 15 and ent > 4.2:
        score += 20
        reasons.append(f"high subdomain entropy ({ent:.2f})")
    elif avg_len > 15 and ent > 3.8:
        score += 12
        reasons.append(f"high subdomain entropy ({ent:.2f})")
    elif avg_len > 15 and ent > 3.4:
        score += 6
        reasons.append(f"elevated subdomain entropy ({ent:.2f})")
    txt_ratio = stats["txt_null_ratio"]
    if txt_ratio > 0.5:
        score += 20
        reasons.append(f"TXT/NULL heavy ({txt_ratio:.0%} of queries)")
    elif txt_ratio > 0.2:
        score += 10
        reasons.append(f"many TXT/NULL queries ({txt_ratio:.0%})")
    avg_resp = stats["response_bytes"] / max(1, stats["responses"])
    if stats["responses"] and avg_resp > 1000:
        score += 15
        reasons.append(f"large responses (avg {avg_resp:.0f} bytes)")
    elif stats["responses"] and avg_resp > 500:
        score += 8
        reasons.append(f"large responses (avg {avg_resp:.0f} bytes)")
    cv = stats.get("interval_cv")
    if cv is not None and cv < 0.2 and q >= 10:
        score += 5
        reasons.append("very regular query interval")
    return min(100, score), reasons


def _analyze_dns(flows, dns_events):
    """dns_events: [(ts, flow, direction, raw_msg)]"""
    queries, responses = [], []
    pending = {}                           # (txid, name, client) -> ts
    domains = {}
    for ts, flow, d, raw in dns_events[:_MAX_DNS_MSGS]:
        msg = _parse_dns_msg(raw)
        if msg is None or not msg["questions"]:
            continue
        q = msg["questions"][0]
        client = flow.a if d == 0 else flow.b
        server = flow.b if d == 0 else flow.a
        domain = _registered_domain(q["name"])
        slot = domains.setdefault(domain, {
            "domain": domain, "queries": 0, "responses": 0,
            "_subdomains": set(), "_label_lens": [], "_sub_text": [],
            "_sub_text_len": 0,
            "_types": Counter(), "response_bytes": 0, "_times": []})
        if not msg["is_response"]:
            queries.append({"ts": ts, "flow": flow.fid, "txid": msg["txid"],
                            "name": q["name"], "type": q["type"],
                            "client": f"{client[0]}:{client[1]}",
                            "server": f"{server[0]}:{server[1]}"})
            pending[(msg["txid"], q["name"].lower(), client)] = ts
            slot["queries"] += 1
            slot["_types"][str(q["type"])] += 1
            if ts is not None:
                slot["_times"].append(ts)
            sub = q["name"].lower()
            if domain and sub.endswith(domain):
                sub = sub[:-(len(domain) + 1)] if sub != domain else ""
            if sub:
                # 上限防畸形抓包把内存塞满; 超了计数是下限.
                # 熵只看前 100k 字符, 存再多也没用
                if len(slot["_subdomains"]) < 10000:
                    slot["_subdomains"].add(sub)
                labels = sub.split(".")
                slot["_label_lens"].append(max(len(x) for x in labels))
                if slot["_sub_text_len"] < 100000:
                    flat = sub.replace(".", "")
                    slot["_sub_text"].append(flat)
                    slot["_sub_text_len"] += len(flat)
        else:
            key = (msg["txid"], q["name"].lower(), server)
            sent = pending.pop(key, None)
            responses.append({
                "ts": ts, "flow": flow.fid, "txid": msg["txid"],
                "name": q["name"], "type": q["type"],
                "rcode": msg["rcode"], "answers": msg["answers"][:32],
                "latency_ms": round((ts - sent) * 1000, 3)
                if ts is not None and sent is not None else None})
            slot["responses"] += 1
            slot["response_bytes"] += len(raw)
    domain_list = []
    for slot in domains.values():
        lens = slot.pop("_label_lens")
        times = sorted(slot.pop("_times"))
        intervals = [b - a for a, b in zip(times, times[1:])]
        cv = None
        if len(intervals) >= 4:
            mean = sum(intervals) / len(intervals)
            if mean > 0:
                var = sum((x - mean) ** 2 for x in intervals) / len(intervals)
                cv = math.sqrt(var) / mean
        slot.pop("_sub_text_len")
        types = slot.pop("_types")
        q = slot["queries"]
        slot.update({
            "unique_subdomains": len(slot.pop("_subdomains")),
            "avg_label_length": round(sum(lens) / len(lens), 2)
            if lens else 0,
            "max_label_length": max(lens) if lens else 0,
            "subdomain_entropy": round(
                _entropy("".join(slot.pop("_sub_text"))[:100_000]), 3),
            "query_types": dict(types),
            "txt_null_ratio": round(
                (types.get("TXT", 0) + types.get("NULL", 0)) / q, 3)
            if q else 0,
            "interval_cv": round(cv, 3) if cv is not None else None,
        })
        slot["tunnel_score"], slot["tunnel_reasons"] = _tunnel_score(slot)
        domain_list.append(slot)
    domain_list.sort(key=lambda s: -s["tunnel_score"])
    return {"queries": queries[:1000], "responses": responses[:1000],
            "query_count": len(queries), "response_count": len(responses),
            "domains": domain_list[:200]}


# ------------------------------------------------------------ QUIC

def _analyze_quic(flows):
    out = []
    for flow in flows:
        if flow.proto != "udp" or 443 not in (flow.a[1], flow.b[1]):
            continue
        versions, long_pkts, short_pkts = set(), 0, 0
        dcid_len = scid_len = None
        for d in (0, 1):
            for _ts, p in flow.udp_payloads[d]:
                if not p:
                    continue
                if p[0] & 0x80 and len(p) >= 7:      # long header
                    long_pkts += 1
                    version = int.from_bytes(p[1:5], "big")
                    versions.add("version-negotiation" if version == 0
                                 else f"0x{version:08x}")
                    if dcid_len is None:
                        dcid_len = p[5]
                        at = 6 + dcid_len
                        scid_len = p[at] if at < len(p) else None
                elif p[0] & 0x40:
                    short_pkts += 1
        if long_pkts or short_pkts:
            out.append({"flow": flow.fid, "versions": sorted(versions),
                        "long_header_packets": long_pkts,
                        "short_header_packets": short_pkts,
                        "dcid_length": dcid_len, "scid_length": scid_len,
                        "encrypted": True,
                        "note": "QUIC Initial/handshake is encrypted, "
                                "metadata only"})
    return out


# ------------------------------------------------------------ findings

def _findings(flows, tls_list, http_list, dns, icmp_events,
              syn_only_by_src, first_ts):
    out = []

    def add(kind, severity, detail, flow=None):
        out.append({"kind": kind, "severity": severity,
                    "detail": detail, "flow": flow})

    flow_by_id = {f.fid: f for f in flows}
    for msg in http_list:
        if msg.get("authorization_present"):
            scheme = msg["headers"].get("authorization", {}).get(
                "scheme", "unknown")
            add("http-authorization",
                "high" if scheme.lower() == "basic" else "medium",
                f"cleartext HTTP {scheme} authorization header present "
                f"(value not shown), host={msg.get('host')}",
                msg["flow"])
        if msg.get("password_field_present"):
            add("http-password-field", "high",
                "cleartext HTTP body contains a password field "
                "(value not shown)", msg["flow"])
        if msg.get("doh"):
            add("dns-over-https", "info",
                "HTTP /dns-query path seen (DoH)", msg["flow"])
    http_flows = {m["flow"] for m in http_list}
    for fid in sorted(http_flows):
        add("plaintext-http", "low",
            f"unencrypted HTTP on {flow_by_id[fid].label()}", fid)

    for tls in tls_list:
        ch, sh = tls.get("client_hello"), tls.get("server_hello")
        offered = (ch or {}).get("supported_versions") or \
            ([ch["legacy_version"]] if ch else [])
        chosen = (sh or {}).get("chosen_version")
        if chosen in ("SSL 3.0", "TLS 1.0", "TLS 1.1") or \
                (offered and all(v in ("SSL 3.0", "TLS 1.0")
                                 for v in offered)):
            add("old-tls-version", "medium",
                f"old TLS version chosen={chosen} offered={offered} "
                f"sni={tls.get('sni')}", tls["flow"])
        for cert in tls.get("certificates", []):
            if "error" in cert:
                continue
            if cert.get("self_signed"):
                add("self-signed-cert", "medium",
                    f"self-signed certificate CN={cert.get('subject_cn')} "
                    f"SAN={cert.get('san_dns')}", tls["flow"])
            # 和抓包时间比过期, first_ts 是 epoch
            if first_ts and cert.get("not_after"):
                import datetime
                try:
                    expiry = datetime.datetime.strptime(
                        cert["not_after"], "%Y-%m-%dT%H:%M:%SZ").replace(
                        tzinfo=datetime.timezone.utc).timestamp()
                    start = datetime.datetime.strptime(
                        cert["not_before"], "%Y-%m-%dT%H:%M:%SZ").replace(
                        tzinfo=datetime.timezone.utc).timestamp() \
                        if cert.get("not_before") else None
                    if first_ts > expiry:
                        add("expired-cert", "high",
                            f"certificate expired {cert['not_after']} "
                            f"CN={cert.get('subject_cn')}", tls["flow"])
                    elif start and first_ts < start:
                        add("cert-not-yet-valid", "medium",
                            f"certificate not valid before "
                            f"{cert['not_before']} "
                            f"CN={cert.get('subject_cn')}", tls["flow"])
                except (ValueError, OverflowError):
                    pass

    for dom in dns["domains"]:
        if dom["tunnel_score"] >= 50:
            add("dns-tunnel-suspect", "high",
                f"{dom['domain']} tunnel score {dom['tunnel_score']}: "
                + "; ".join(dom["tunnel_reasons"]))
        elif dom["tunnel_score"] >= 35:
            add("dns-tunnel-suspect", "medium",
                f"{dom['domain']} tunnel score {dom['tunnel_score']}: "
                + "; ".join(dom["tunnel_reasons"]))

    for flow in flows:
        total = sum(flow.nbytes)
        if total > 5_000_000:
            add("large-flow", "info",
                f"{total} payload bytes on {flow.label()}", flow.fid)
        ports = (flow.a[1], flow.b[1])
        if 853 in ports and flow.proto == "tcp":
            add("dns-over-tls", "info",
                f"port 853 (DoT) on {flow.label()}", flow.fid)
        # 明文凭据命令: ftp/telnet/smtp/pop3/imap 只报存在
        if flow.proto == "tcp" and any(
                p in (21, 23, 25, 110, 143, 587) for p in ports):
            for d in (0, 1):
                text = flow.streams[d][:65536]
                if re.search(rb"(?im)^(USER|PASS|AUTH LOGIN)\b", text) \
                        or re.search(rb"(?im)^\xff[\xfb-\xfe]", text):
                    add("cleartext-credentials", "high",
                        f"cleartext login command seen on "
                        f"{flow.label()} (value not shown)", flow.fid)
                    break

    for src, ports in syn_only_by_src.items():
        if len(ports) >= 10:
            add("port-scan-suspect", "medium",
                f"{src} sent SYN to {len(ports)} distinct ports "
                f"with no established flow")
    big_icmp = [e for e in icmp_events if e[2] > 512]
    if big_icmp:
        add("icmp-large-payload", "medium",
            f"{len(big_icmp)} ICMP packets with payload >512 bytes "
            f"(max {max(e[2] for e in big_icmp)}), possible tunneling")
    return out


# ------------------------------------------------------------ 主入口

def analyze_pcap_deep(source, max_flows=200, max_stream_bytes=1 << 20):
    blob, name = _read_source(source)
    if len(blob) < 24:
        raise PcapDeepError("pcap too short")
    warnings = []
    if blob[:4] == b"\x0a\x0d\x0d\x0a":
        kind = "pcapng"
        packets, linktypes = _packets_pcapng(blob, warnings)
    elif blob[:4] in _PCAP_MAGICS:
        kind = "pcap"
        packets, linktypes = _packets_classic(blob, warnings)
    else:
        raise PcapDeepError("not a pcap/pcapng file (bad magic)")

    max_flows = max(1, int(max_flows))
    max_stream_bytes = max(1024, int(max_stream_bytes))
    protocols = Counter()
    flows, flow_index = [], {}
    dns_events, icmp_events = [], []
    syn_targets = defaultdict(set)     # src -> {(dst,port)} 发了 SYN 的
    established_srcs = defaultdict(set)
    total_bytes = 0
    timestamps = [ts for ts, _lt, _d in packets if ts is not None]
    first_ts = min(timestamps) if timestamps else None
    last_ts = max(timestamps) if timestamps else None

    for idx, (ts, linktype, data) in enumerate(packets):
        total_bytes += len(data)
        pkt = _decode_ip(data, linktype)
        if pkt is None:
            protocols["other"] += 1
            continue
        if "proto" in pkt:
            protocols[pkt["proto"]] += 1
            continue
        protocols[f"ipv{pkt['ip_version']}"] += 1
        if pkt["fragment"]:
            protocols["fragment"] += 1
            continue
        proto_num, body = pkt["proto_num"], pkt["body"]
        if proto_num in (1, 58):                       # icmp
            protocols["icmp"] += 1
            if len(body) >= 4:
                icmp_events.append((pkt["src"], pkt["dst"],
                                    len(body) - 8, body[0]))
            continue
        if proto_num not in (6, 17):
            protocols[f"ip-proto-{proto_num}"] += 1
            continue
        proto = "tcp" if proto_num == 6 else "udp"
        protocols[proto] += 1
        if len(body) < (20 if proto == "tcp" else 8):
            protocols["malformed"] += 1
            continue
        sport, dport = struct.unpack_from(">HH", body, 0)
        src_ep, dst_ep = (pkt["src"], sport), (pkt["dst"], dport)
        key = (proto, frozenset((src_ep, dst_ep))) \
            if src_ep != dst_ep else (proto, (src_ep,))
        flow = flow_index.get(key)
        if flow is None:
            if len(flows) >= _MAX_FLOWS_INTERNAL:
                protocols["flow-cap-dropped"] += 1
                continue
            flow = _Flow(len(flows), proto, src_ep, dst_ep, ts)
            flow_index[key] = flow
            flows.append(flow)
        direction = 0 if src_ep == flow.a else 1
        if ts is not None:
            if flow.first_ts is None or ts < flow.first_ts:
                flow.first_ts = ts
            if flow.last_ts is None or ts > flow.last_ts:
                flow.last_ts = ts
        flow.pkts[direction] += 1
        if proto == "tcp":
            offset = (body[12] >> 4) * 4
            payload = body[offset:] if 20 <= offset <= len(body) else b""
            flow.nbytes[direction] += len(payload)
            flags = body[13]
            if flags & 0x02 and not flags & 0x10:
                syn_targets[pkt["src"]].add((pkt["dst"], dport))
            if payload:
                established_srcs[pkt["src"]].add((pkt["dst"], dport))
                established_srcs[pkt["dst"]].add((pkt["src"], sport))
            _feed_tcp(flow, direction, ts, body, idx, warnings)
        else:
            payload = body[8:]
            flow.nbytes[direction] += len(payload)
            if len(flow.udp_payloads[direction]) < 10_000:
                flow.udp_payloads[direction].append((ts, payload))
            if 53 in (sport, dport) or 5353 in (sport, dport):
                dns_events.append((ts, flow, direction, payload))

    # 按流量挑要深挖的流, 其余只计数 (dns/扫描检测不受影响)
    ranked = sorted(flows, key=lambda f: -sum(f.nbytes))
    deep = ranked[:max_flows]
    deep_ids = {f.fid for f in deep}
    for flow in deep:
        if flow.proto == "tcp":
            _reassemble(flow, max_stream_bytes)
            # tcp dns: 2 字节长度前缀切消息
            if 53 in (flow.a[1], flow.b[1]):
                for d in (0, 1):
                    stream, pos = flow.streams[d], 0
                    while pos + 2 <= len(stream):
                        ln, = struct.unpack_from(">H", stream, pos)
                        if ln == 0 or pos + 2 + ln > len(stream):
                            break
                        dns_events.append((flow.first_ts, flow, d,
                                           stream[pos + 2:pos + 2 + ln]))
                        pos += 2 + ln
        flow.app = _guess_app(flow)

    tls_list, http_list, http2_list = [], [], []
    for flow in sorted(deep, key=lambda f: f.fid):
        if flow.proto != "tcp":
            continue
        tls = None
        if flow.app in ("tls", "dns-over-tls") or \
                any(s[:1] in (b"\x14", b"\x15", b"\x16", b"\x17")
                    and s[1:2] == b"\x03" for s in flow.streams if s):
            tls = _analyze_tls(flow, warnings)
        if tls:
            tls_list.append(tls)
            flow.app = "tls"
            alpn = tls.get("alpn") or ""
            if alpn == "h2":
                # 加密的 h2 看不到帧, 只标注别硬解
                http2_list.append({
                    "flow": flow.fid, "encrypted": True,
                    "note": "ALPN h2 over TLS, frames encrypted",
                    "streams": [], "settings": {}, "frame_counts": {}})
                continue
        if flow.app == "http2" or flow.streams[0].startswith(
                b"PRI * HTTP/2.0") or flow.streams[1].startswith(
                b"PRI * HTTP/2.0"):
            h2 = _analyze_http2(flow, warnings)
            if h2:
                http2_list.append(h2)
                flow.app = "http2"
                continue
        msgs = _analyze_http(flow)
        if msgs:
            http_list.extend(msgs)
            if flow.app == "unknown":
                flow.app = "http"

    dns = _analyze_dns(flows, dns_events)
    if dns["query_count"]:
        protocols["dns"] += dns["query_count"] + dns["response_count"]
    quic = _analyze_quic(deep)
    if quic:
        protocols["quic"] += len(quic)

    # 端口扫描: 发了 SYN 但从没建立/发过数据的目标端口
    syn_only = {}
    for src, targets in syn_targets.items():
        unanswered = {port for _dst, port in targets
                      if (_dst, port) not in established_srcs.get(src, ())}
        if unanswered:
            syn_only[src] = unanswered

    findings = _findings(deep, tls_list, http_list, dns, icmp_events,
                         syn_only, first_ts)

    flow_dicts = []
    for flow in sorted(deep, key=lambda f: f.fid):
        entry = {
            "id": flow.fid, "protocol": flow.proto,
            "endpoints": {"a": f"{flow.a[0]}:{flow.a[1]}",
                          "b": f"{flow.b[0]}:{flow.b[1]}"},
            "packets": {"a_to_b": flow.pkts[0], "b_to_a": flow.pkts[1]},
            "bytes": {"a_to_b": flow.nbytes[0], "b_to_a": flow.nbytes[1]},
            "first_ts": flow.first_ts, "last_ts": flow.last_ts,
            "duration": round(flow.last_ts - flow.first_ts, 6)
            if flow.first_ts is not None and flow.last_ts is not None
            else None,
            "app_protocol": flow.app,
        }
        if flow.proto == "tcp":
            entry.update({
                "tcp_flags": {"a_to_b": dict(flow.flags[0]),
                              "b_to_a": dict(flow.flags[1])},
                "state": _flow_state(flow),
                "retransmissions": {"a_to_b": flow.retrans[0],
                                    "b_to_a": flow.retrans[1]},
                "out_of_order": {"a_to_b": flow.out_of_order[0],
                                 "b_to_a": flow.out_of_order[1]},
                "stream_preview": {"a_to_b": _stream_preview(flow, 0),
                                   "b_to_a": _stream_preview(flow, 1)},
            })
        flow_dicts.append(entry)

    return {
        "kind": kind, "name": name,
        "packets": len(packets), "bytes": total_bytes,
        "first_ts": first_ts, "last_ts": last_ts,
        "duration": round(last_ts - first_ts, 6)
        if first_ts is not None and last_ts is not None else None,
        "linktypes": linktypes,
        "protocols": dict(protocols.most_common()),
        "flows": flow_dicts, "flows_total": len(flows),
        "flows_truncated": len(flows) > len(flow_dicts),
        "tls": tls_list, "http": http_list, "http2": http2_list,
        "quic": quic, "dns": dns, "findings": findings,
        "warnings": warnings[:100], "error": None,
    }
