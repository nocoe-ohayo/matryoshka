import base64
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from matryoshka.pcapdeep import PcapDeepError, analyze_pcap_deep  # noqa: E402

# ------------------------------------------------------------ 包构造
# checksum 填 0, 解析器不验; ip total length / tcp seq 必须对

BASE_TS = 1_700_000_000.0
CLIENT, SERVER = "10.0.0.2", "93.184.216.34"


def eth(payload, ethertype=0x0800):
    return b"\xaa" * 6 + b"\xbb" * 6 + struct.pack(">H", ethertype) + payload


def ipv4(src, dst, proto, body):
    def addr(ip):
        return bytes(int(x) for x in ip.split("."))
    head = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), 1, 0x4000,
                       64, proto, 0) + addr(src) + addr(dst)
    return eth(head + body)


def tcp_pkt(src, dst, sport, dport, seq, ack=0, flags=0x18, payload=b""):
    seg = struct.pack(">HHIIBBHHH", sport, dport, seq, ack,
                      5 << 4, flags, 65535, 0, 0) + payload
    return ipv4(src, dst, 6, seg)


def udp_pkt(src, dst, sport, dport, payload):
    seg = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    return ipv4(src, dst, 17, seg)


def pcap(packets, linktype=1):
    """packets: [(ts, frame)]"""
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for ts, frame in packets:
        sec = int(ts)
        out += struct.pack("<IIII", sec, int((ts - sec) * 1e6),
                           len(frame), len(frame)) + frame
    return out


def handshake(cport=51000, sport=80, cisn=1000, sisn=2000, ts=BASE_TS):
    return [
        (ts, tcp_pkt(CLIENT, SERVER, cport, sport, cisn, flags=0x02)),
        (ts + 0.01, tcp_pkt(SERVER, CLIENT, sport, cport, sisn,
                            ack=cisn + 1, flags=0x12)),
        (ts + 0.02, tcp_pkt(CLIENT, SERVER, cport, sport, cisn + 1,
                            ack=sisn + 1, flags=0x10)),
    ]


def dns_name_wire(name):
    out = b""
    for label in name.split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def dns_query(txid, name, qtype=1):
    return struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0) \
        + dns_name_wire(name) + struct.pack(">HH", qtype, 1)


def dns_response(txid, name, qtype=1, answers=()):
    """answers: [(type, rdata)] name 用压缩指针指回 question"""
    out = struct.pack(">HHHHHH", txid, 0x8180, 1, len(answers), 0, 0)
    out += dns_name_wire(name) + struct.pack(">HH", qtype, 1)
    for rtype, rdata in answers:
        out += b"\xc0\x0c" + struct.pack(">HHIH", rtype, 1, 300,
                                         len(rdata)) + rdata
    return out


# ------------------------------------------------------------ http 重组

class TestHttpReassembly(unittest.TestCase):
    def test_out_of_order_and_retrans(self):
        req = (b"GET /index.html?q=1 HTTP/1.1\r\nHost: example.com\r\n"
               b"User-Agent: test-agent\r\n\r\n")
        a, b, c = req[:15], req[15:40], req[40:]
        pkts = handshake()
        base = 1001
        # 乱序: 第二段先到, 然后第一段, 第一段重传, 最后第三段
        pkts += [
            (BASE_TS + 0.03, tcp_pkt(CLIENT, SERVER, 51000, 80,
                                     base + len(a), ack=2001, payload=b)),
            (BASE_TS + 0.04, tcp_pkt(CLIENT, SERVER, 51000, 80,
                                     base, ack=2001, payload=a)),
            (BASE_TS + 0.05, tcp_pkt(CLIENT, SERVER, 51000, 80,
                                     base, ack=2001, payload=a)),
            (BASE_TS + 0.06, tcp_pkt(CLIENT, SERVER, 51000, 80,
                                     base + len(a) + len(b), ack=2001,
                                     payload=c)),
        ]
        resp = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                b"Content-Length: 5\r\n\r\nhello")
        pkts.append((BASE_TS + 0.07, tcp_pkt(
            SERVER, CLIENT, 80, 51000, 2001, ack=base + len(req),
            payload=resp)))
        result = analyze_pcap_deep(pcap(pkts))
        json.dumps(result)                     # 必须能 JSON 化
        flow = result["flows"][0]
        self.assertEqual(flow["app_protocol"], "http")
        self.assertGreaterEqual(flow["retransmissions"]["a_to_b"], 1)
        self.assertGreaterEqual(flow["out_of_order"]["a_to_b"], 1)
        self.assertEqual(
            flow["stream_preview"]["a_to_b"]["gaps"], [])
        reqs = [m for m in result["http"] if m["kind"] == "request"]
        self.assertEqual(len(reqs), 1)
        self.assertEqual(reqs[0]["method"], "GET")
        self.assertEqual(reqs[0]["host"], "example.com")
        self.assertTrue(reqs[0]["path"].startswith("/index.html"))
        resps = [m for m in result["http"] if m["kind"] == "response"]
        self.assertEqual(resps[0]["status"], 200)
        self.assertEqual(resps[0]["body_length"], 5)

    def test_credentials_redacted_and_gzip(self):
        co = zlib.compressobj(wbits=31)  # gzip wrapper
        body = co.compress(b"hello gzip world") + co.flush()
        req = (b"POST /login HTTP/1.1\r\nHost: example.com\r\n"
               b"Authorization: Basic dXNlcjpoaWQkZW5zZWNyZXQ=\r\n"
               b"Cookie: session=supersecretvalue; theme=dark\r\n"
               b"Content-Length: 27\r\n\r\n"
               b"user=nocoe&password=hunter2xx")
        assert len(b"user=nocoe&password=hunter2xx") == 29
        req = req.replace(b"Content-Length: 27", b"Content-Length: 29")
        resp = (b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
                b"Content-Length: " + str(len(body)).encode()
                + b"\r\n\r\n" + body)
        pkts = handshake()
        pkts.append((BASE_TS + 0.03, tcp_pkt(
            CLIENT, SERVER, 51000, 80, 1001, ack=2001, payload=req)))
        pkts.append((BASE_TS + 0.04, tcp_pkt(
            SERVER, CLIENT, 80, 51000, 2001, ack=1001 + len(req),
            payload=resp)))
        result = analyze_pcap_deep(pcap(pkts))
        blob = json.dumps(result)
        self.assertNotIn("hunter2xx", blob)
        self.assertNotIn("supersecretvalue", blob)
        self.assertNotIn("dXNlcjpoaWQkZW5zZWNyZXQ", blob)
        req_msg = result["http"][0]
        self.assertTrue(req_msg["authorization_present"])
        self.assertTrue(req_msg["password_field_present"])
        self.assertEqual(req_msg["headers"]["cookie_names"],
                         ["session", "theme"])
        self.assertIn("hello gzip", result["http"][1]["body_preview"])
        kinds = {f["kind"] for f in result["findings"]}
        self.assertIn("http-authorization", kinds)
        self.assertIn("http-password-field", kinds)

    def test_chunked_and_pipelining(self):
        req = (b"GET /a HTTP/1.1\r\nHost: x.test\r\n\r\n"
               b"GET /b HTTP/1.1\r\nHost: x.test\r\n\r\n")
        resp = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
        pkts = handshake()
        pkts.append((BASE_TS + 0.03, tcp_pkt(
            CLIENT, SERVER, 51000, 80, 1001, ack=2001, payload=req)))
        pkts.append((BASE_TS + 0.04, tcp_pkt(
            SERVER, CLIENT, 80, 51000, 2001, ack=1001 + len(req),
            payload=resp)))
        result = analyze_pcap_deep(pcap(pkts))
        paths = [m["path"] for m in result["http"]
                 if m["kind"] == "request"]
        self.assertEqual(paths, ["/a", "/b"])
        resp_msg = [m for m in result["http"]
                    if m["kind"] == "response"][0]
        self.assertTrue(resp_msg["chunked"])
        self.assertEqual(resp_msg["body_length"], 11)


# ------------------------------------------------------------ tls

def _ext(etype, data):
    return struct.pack(">HH", etype, len(data)) + data


def client_hello(sni="example.com"):
    exts = b""
    name = sni.encode()
    exts += _ext(0, struct.pack(">H", len(name) + 3) + b"\x00"
                 + struct.pack(">H", len(name)) + name)
    alpn = b"\x02h2\x08http/1.1"
    exts += _ext(16, struct.pack(">H", len(alpn)) + alpn)
    exts += _ext(43, b"\x04\x03\x04\x03\x03")
    exts += _ext(10, struct.pack(">H", 4) + struct.pack(">HH", 29, 23))
    exts += _ext(11, b"\x01\x00")
    exts += _ext(0x0A0A, b"\x00")              # GREASE, 该被过滤
    ciphers = struct.pack(">HHH", 0x0A0A, 0x1301, 0xC02F)
    body = struct.pack(">H", 0x0303) + b"\x11" * 32 + b"\x00"
    body += struct.pack(">H", len(ciphers)) + ciphers
    body += b"\x01\x00"
    body += struct.pack(">H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def server_hello():
    alpn = b"\x08http/1.1"
    exts = _ext(16, struct.pack(">H", len(alpn)) + alpn)
    body = struct.pack(">H", 0x0303) + b"\x22" * 32 + b"\x00"
    body += struct.pack(">H", 0xC02F) + b"\x00"
    body += struct.pack(">H", len(exts)) + exts
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack(">H", len(hs)) + hs


def certificate_record(der):
    entry = len(der).to_bytes(3, "big") + der
    body = len(entry).to_bytes(3, "big") + entry
    hs = b"\x0b" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack(">H", len(hs)) + hs


class TestTls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.der = None
        try:
            with tempfile.TemporaryDirectory() as td:
                subprocess.run(
                    ["openssl", "req", "-x509", "-newkey", "rsa:2048",
                     "-keyout", f"{td}/k.pem", "-outform", "DER",
                     "-out", f"{td}/c.der", "-days", "3650", "-nodes",
                     "-subj", "/CN=example.com/O=Test Org",
                     "-addext",
                     "subjectAltName=DNS:example.com,DNS:www.example.com"],
                    check=True, capture_output=True, timeout=60)
                cls.der = Path(f"{td}/c.der").read_bytes()
        except Exception:
            cls.der = None

    def test_client_server_hello_and_cert(self):
        now = time.time()
        pkts = handshake(cport=52000, sport=443, ts=now)
        hello = client_hello()
        cut = len(hello) // 2                  # record 切两段发
        pkts.append((now + 0.03, tcp_pkt(
            CLIENT, SERVER, 52000, 443, 1001, ack=2001,
            payload=hello[:cut])))
        pkts.append((now + 0.04, tcp_pkt(
            CLIENT, SERVER, 52000, 443, 1001 + cut, ack=2001,
            payload=hello[cut:])))
        server_bytes = server_hello()
        if self.der:
            server_bytes += certificate_record(self.der)
        server_bytes += b"\x14\x03\x03\x00\x01\x01"          # CCS
        server_bytes += b"\x17\x03\x03\x00\x04\xde\xad\xbe\xef"
        pkts.append((now + 0.05, tcp_pkt(
            SERVER, CLIENT, 443, 52000, 2001,
            ack=1001 + len(hello), payload=server_bytes)))
        result = analyze_pcap_deep(pcap(pkts))
        json.dumps(result)
        self.assertEqual(len(result["tls"]), 1)
        tls = result["tls"][0]
        self.assertEqual(tls["sni"], "example.com")
        ch = tls["client_hello"]
        self.assertEqual(ch["alpn"], ["h2", "http/1.1"])
        self.assertEqual(ch["supported_versions"], ["TLS 1.3", "TLS 1.2"])
        self.assertIn("TLS_AES_128_GCM_SHA256", ch["cipher_suites"])
        # JA3: grease 过滤掉, extensions 顺序跟构造一致
        self.assertEqual(ch["ja3"],
                         "771,4865-49199,0-16-43-10-11,29-23,0")
        self.assertEqual(ch["ja3_md5"],
                         hashlib.md5(ch["ja3"].encode()).hexdigest())
        sh = tls["server_hello"]
        self.assertEqual(sh["chosen_version"], "TLS 1.2")
        self.assertEqual(sh["cipher"], "ECDHE-RSA-AES128-GCM-SHA256")
        self.assertEqual(sh["alpn"], "http/1.1")
        self.assertEqual(tls["change_cipher_spec"], 1)
        self.assertEqual(tls["app_data_bytes"], 4)
        if self.der:
            self.assertEqual(len(tls["certificates"]), 1)
            cert = tls["certificates"][0]
            self.assertEqual(cert["subject_cn"], "example.com")
            self.assertEqual(cert["issuer_cn"], "example.com")
            self.assertIn("www.example.com", cert["san_dns"])
            self.assertTrue(cert["self_signed"])
            self.assertLess(cert["not_before"], cert["not_after"])
            kinds = {f["kind"] for f in result["findings"]}
            self.assertIn("self-signed-cert", kinds)


# ------------------------------------------------------------ http2

def h2_frame(ftype, flags, sid, payload):
    return len(payload).to_bytes(3, "big") + bytes([ftype, flags]) \
        + struct.pack(">I", sid) + payload


class TestHttp2(unittest.TestCase):
    def test_preface_settings_hpack_huffman_and_dynamic(self):
        # RFC 7541 附录 C.4.1 的 Huffman 请求头块
        block1 = bytes.fromhex("828684418cf1e3c2e5f23a6ba0ab90f4ff")
        # 第二个请求用 dynamic table 里的 :authority (index 62)
        block2 = bytes.fromhex("828684be")
        client = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        client += h2_frame(4, 0, 0, struct.pack(">HI", 3, 100)
                           + struct.pack(">HI", 4, 65535))
        client += h2_frame(1, 0x05, 1, block1)   # END_STREAM|END_HEADERS
        client += h2_frame(1, 0x05, 3, block2)
        server = h2_frame(4, 0, 0, struct.pack(">HI", 3, 50))
        server += h2_frame(1, 0x04, 1, b"\x88")  # :status 200 indexed
        server += h2_frame(0, 0x01, 1, b"hello h2")
        pkts = handshake(cport=53000, sport=8080)
        pkts.append((BASE_TS + 0.03, tcp_pkt(
            CLIENT, SERVER, 53000, 8080, 1001, ack=2001, payload=client)))
        pkts.append((BASE_TS + 0.04, tcp_pkt(
            SERVER, CLIENT, 8080, 53000, 2001, ack=1001 + len(client),
            payload=server)))
        result = analyze_pcap_deep(pcap(pkts))
        self.assertEqual(result["flows"][0]["app_protocol"], "http2")
        self.assertEqual(len(result["http2"]), 1)
        h2 = result["http2"][0]
        self.assertTrue(h2["client_preface"])
        self.assertEqual(h2["settings"]["a"]["max_concurrent_streams"],
                         100)
        streams = {s["id"]: s for s in h2["streams"]}
        self.assertEqual(streams[1]["pseudo_headers"][":method"], "GET")
        self.assertEqual(streams[1]["pseudo_headers"][":path"], "/")
        self.assertEqual(streams[1]["pseudo_headers"][":authority"],
                         "www.example.com")
        self.assertEqual(streams[1]["pseudo_headers"][":status"], "200")
        self.assertEqual(streams[1]["data_bytes"]["b"], 8)
        self.assertEqual(streams[3]["pseudo_headers"][":authority"],
                         "www.example.com")


# ------------------------------------------------------------ dns

class TestDns(unittest.TestCase):
    def test_normal_and_tunnel(self):
        pkts = []
        ts = BASE_TS
        # 正常: 一次 A 查询
        pkts.append((ts, udp_pkt(CLIENT, "8.8.8.8", 40000, 53,
                                 dns_query(0x1234, "www.google.com"))))
        pkts.append((ts + 0.02, udp_pkt(
            "8.8.8.8", CLIENT, 53, 40000,
            dns_response(0x1234, "www.google.com",
                         answers=[(1, bytes([142, 250, 80, 4]))]))))
        # 隧道: 30 个长 base32 子域 TXT 查询 + 大响应
        for i in range(30):
            digest = hashlib.sha256(f"chunk-{i}".encode()).digest()
            label = base64.b32encode(digest).decode().lower()[:50]
            name = f"{label}.tunnel-test.com"
            q = dns_query(0x2000 + i, name, qtype=16)
            txt = b"".join(bytes([200]) + b"A" * 200 for _ in range(4))
            r = dns_response(0x2000 + i, name, qtype=16,
                             answers=[(16, txt)])
            pkts.append((ts + 1 + i * 0.5, udp_pkt(
                CLIENT, "8.8.4.4", 40001, 53, q)))
            pkts.append((ts + 1 + i * 0.5 + 0.03, udp_pkt(
                "8.8.4.4", CLIENT, 53, 40001, r)))
        result = analyze_pcap_deep(pcap(pkts))
        json.dumps(result)
        dns = result["dns"]
        self.assertEqual(dns["query_count"], 31)
        self.assertEqual(dns["response_count"], 31)
        google_resp = [r for r in dns["responses"]
                       if r["name"] == "www.google.com"][0]
        self.assertEqual(google_resp["answers"][0]["value"],
                         "142.250.80.4")
        self.assertIsNotNone(google_resp["latency_ms"])
        domains = {d["domain"]: d for d in dns["domains"]}
        self.assertLess(domains["google.com"]["tunnel_score"], 35)
        tunnel = domains["tunnel-test.com"]
        self.assertGreaterEqual(tunnel["tunnel_score"], 50)
        self.assertTrue(tunnel["tunnel_reasons"])
        self.assertEqual(tunnel["unique_subdomains"], 30)
        kinds = {f["kind"] for f in result["findings"]}
        self.assertIn("dns-tunnel-suspect", kinds)


# ------------------------------------------------------------ 容器/异常

class TestContainersAndBadInput(unittest.TestCase):
    def test_pcapng(self):
        frame = udp_pkt(CLIENT, "8.8.8.8", 40000, 53,
                        dns_query(7, "example.org"))
        def block(btype, body):
            total = 12 + ((len(body) + 3) & ~3)
            padded = body + b"\x00" * (total - 12 - len(body))
            return struct.pack("<II", btype, total) + padded \
                + struct.pack("<I", total)
        shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D,
                                            1, 0, -1))
        idb = block(0x00000001, struct.pack("<HHI", 1, 0, 65535))
        ts_us = int(BASE_TS * 1e6)
        epb = block(0x00000006, struct.pack(
            "<IIIII", 0, ts_us >> 32, ts_us & 0xFFFFFFFF,
            len(frame), len(frame)) + frame)
        result = analyze_pcap_deep(shb + idb + epb)
        self.assertEqual(result["kind"], "pcapng")
        self.assertEqual(result["packets"], 1)
        self.assertEqual(result["dns"]["query_count"], 1)

    def test_bad_and_truncated(self):
        with self.assertRaises(PcapDeepError):
            analyze_pcap_deep(b"not a pcap at all, nope nope")
        with self.assertRaises(PcapDeepError):
            analyze_pcap_deep(b"")
        # 合法头 + 截断的包: 不崩, 给 warning
        good = pcap([(BASE_TS, udp_pkt(CLIENT, "8.8.8.8", 1, 53,
                                       dns_query(1, "a.example")))])
        result = analyze_pcap_deep(good[:-10])
        self.assertEqual(result["packets"], 1)
        self.assertTrue(result["warnings"])
        # 截断的 tls record
        pkts = handshake(cport=54000, sport=443)
        pkts.append((BASE_TS + 0.03, tcp_pkt(
            CLIENT, SERVER, 54000, 443, 1001, ack=2001,
            payload=b"\x16\x03\x01\x02\x00\x01\x00")))
        result = analyze_pcap_deep(pcap(pkts))
        json.dumps(result)

    def test_quic_and_port_scan_and_ftp(self):
        pkts = []
        # QUIC long header: version 1, dcid 8, scid 0
        quic = b"\xc0" + struct.pack(">I", 1) + b"\x08" + b"\x01" * 8 \
            + b"\x00" + b"\x00" * 20
        pkts.append((BASE_TS, udp_pkt(CLIENT, SERVER, 50000, 443, quic)))
        # 端口扫描: 12 个 SYN 没下文
        for i in range(12):
            pkts.append((BASE_TS + i * 0.01, tcp_pkt(
                CLIENT, SERVER, 60000 + i, 1000 + i, 5000, flags=0x02)))
        # ftp 明文 PASS
        pkts += handshake(cport=55000, sport=21, ts=BASE_TS + 10)
        pkts.append((BASE_TS + 10.03, tcp_pkt(
            CLIENT, SERVER, 55000, 21, 1001, ack=2001,
            payload=b"USER nocoe\r\nPASS hunter2xx\r\n")))
        result = analyze_pcap_deep(pcap(pkts))
        self.assertEqual(len(result["quic"]), 1)
        self.assertEqual(result["quic"][0]["dcid_length"], 8)
        self.assertTrue(result["quic"][0]["encrypted"])
        kinds = {f["kind"] for f in result["findings"]}
        self.assertIn("port-scan-suspect", kinds)
        self.assertIn("cleartext-credentials", kinds)
        self.assertNotIn("hunter2xx", json.dumps(result))


class TestFuzzRegressions(unittest.TestCase):
    """2026-12-22 fuzz 轮: 畸形抓包不能崩、不能拖死、明细有上限"""

    def test_mutated_pcaps_never_crash(self):
        import random
        rng = random.Random(4242)
        pkts = handshake(cport=51000, sport=443)
        pkts.append((BASE_TS + 0.03, tcp_pkt(
            CLIENT, SERVER, 51000, 443, 1001, ack=2001,
            payload=client_hello())))
        pkts.append((BASE_TS + 0.04, tcp_pkt(
            SERVER, CLIENT, 443, 51000, 2001, ack=2000,
            payload=server_hello())))
        seed = pcap(pkts)
        for _ in range(800):
            b = bytearray(seed)
            for _ in range(rng.randrange(1, 20)):
                i = rng.randrange(len(b))
                b[i] = rng.randrange(256)
            if rng.random() < 0.3:
                b = b[:rng.randrange(24, len(b))]
            try:
                result = analyze_pcap_deep(bytes(b))
                json.dumps(result)
            except PcapDeepError:
                pass

    def test_many_small_tcp_segments_not_quadratic(self):
        pkts = handshake(cport=51001, sport=80)
        for i in range(20000):
            pkts.append((BASE_TS + i * 0.0001, tcp_pkt(
                CLIENT, SERVER, 51001, 80, 1001 + i, ack=2001,
                payload=b"x")))
        t0 = time.time()
        result = analyze_pcap_deep(pcap(pkts))
        # 修之前 O(n^2) 要几十秒; 给足余量只防回归到平方级
        self.assertLess(time.time() - t0, 20)
        self.assertEqual(result["flows"][0]["bytes"]["a_to_b"], 20000)

    def test_gzip_bomb_preview_capped(self):
        co = zlib.compressobj(9, wbits=31)
        body = co.compress(b"A" * (50 << 20)) + co.flush()
        resp = (b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
                b"Content-Length: " + str(len(body)).encode()
                + b"\r\n\r\n" + body)
        pkts = handshake(cport=51002, sport=80)
        pkts.append((BASE_TS + 0.03, tcp_pkt(
            CLIENT, SERVER, 51002, 80, 1001, ack=2001,
            payload=b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")))
        seq = 2001
        for i in range(0, len(resp), 1400):
            chunk = resp[i:i + 1400]
            pkts.append((BASE_TS + 0.04 + i * 1e-6, tcp_pkt(
                SERVER, CLIENT, 80, 51002, seq, ack=1030,
                payload=chunk)))
            seq += len(chunk)
        result = analyze_pcap_deep(pcap(pkts))
        previews = [m["body_preview"] for m in result["http"]]
        self.assertTrue(previews)
        self.assertLessEqual(max(len(x) for x in previews), 200)

    def test_tls_alert_details_capped(self):
        stream = b"\x15\x03\x03\x00\x02\x02\x28" * 5000
        pkts = handshake(cport=51003, sport=443)
        seq = 1001
        for i in range(0, len(stream), 1400):
            chunk = stream[i:i + 1400]
            pkts.append((BASE_TS + 0.03 + i * 1e-6, tcp_pkt(
                CLIENT, SERVER, 51003, 443, seq, ack=2001,
                payload=chunk)))
            seq += len(chunk)
        result = analyze_pcap_deep(pcap(pkts))
        self.assertEqual(result["tls"][0]["alerts"], 5000)
        self.assertLessEqual(
            len(result["tls"][0].get("alert_details", [])), 100)


if __name__ == "__main__":
    unittest.main()
