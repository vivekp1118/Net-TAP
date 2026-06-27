#!/usr/bin/env python3
"""
NetTap test suite — runs without root, no raw sockets needed.
Tests every parser, categoriser, session buffer, and log viewer.
"""

import sys, os, struct, json, tempfile, time, threading, io, logging
sys.path.insert(0, os.path.dirname(__file__))

import unittest
from unittest.mock import patch

import nettap as nt
from nettap import (
    parse_ethernet, parse_ipv4, parse_tcp, parse_udp,
    try_parse_http, extract_tls_sni, parse_dns_query,
    categorise, SessionBuffer, TapLogger, setup_logger,
    ETH_P_IP, ETH_P_8021Q, IP_PROTO_TCP, IP_PROTO_UDP,
)
import log_viewer as lv


# ─────────────────────────────────────────────────────────────────────────────
# Helpers: build raw frames/packets
# ─────────────────────────────────────────────────────────────────────────────

def eth_frame(payload: bytes, eth_type: int = ETH_P_IP,
              vlan: int | None = None) -> bytes:
    dst = b"\xff\xff\xff\xff\xff\xff"
    src = b"\x52\x55\x55\x99\xd9\xf7"
    if vlan is not None:
        tag = struct.pack("!HH", ETH_P_8021Q, vlan & 0x0FFF)
        return dst + src + tag + struct.pack("!H", eth_type) + payload
    return dst + src + struct.pack("!H", eth_type) + payload


def ipv4_packet(payload: bytes, proto: int = IP_PROTO_TCP,
                src: str = "10.0.0.1", dst: str = "10.0.0.2") -> bytes:
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s",
                      0x45, 0, total, 0, 0,
                      64, proto, 0,
                      bytes(map(int, src.split("."))),
                      bytes(map(int, dst.split("."))))
    return hdr + payload


def tcp_segment(payload: bytes, src_port: int = 12345, dst_port: int = 80,
                flags: int = 0x18) -> bytes:
    seq = ack = 0
    # data offset = 5 (20 bytes, no options), flags combined
    hdr = struct.pack("!HHIIBBHH",
                      src_port, dst_port, seq, ack,
                      0x50, flags, 65535, 0)
    # urgent pointer
    hdr += b"\x00\x00"
    return hdr + payload


def udp_datagram(payload: bytes, src_port: int = 54321,
                 dst_port: int = 53) -> bytes:
    length = 8 + len(payload)
    return struct.pack("!HHHH", src_port, dst_port, length, 0) + payload


def dns_query(name: str, txid: int = 0x1234) -> bytes:
    """Build a minimal DNS A-query for `name`."""
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b""
    for label in name.split("."):
        enc = label.encode()
        qname += bytes([len(enc)]) + enc
    qname += b"\x00"
    return hdr + qname + struct.pack("!HH", 1, 1)  # QTYPE A, QCLASS IN


def tls_clienthello(sni: str) -> bytes:
    """Build a minimal TLS 1.2 ClientHello with one SNI extension."""
    sni_b = sni.encode()
    # SNI extension value: list_len(2) + type(1) + name_len(2) + name
    ext_val = struct.pack("!HBH", len(sni_b) + 3, 0, len(sni_b)) + sni_b
    # Extension: type(2) + ext_data_len(2) + ext_data
    extension = struct.pack("!HH", 0x0000, len(ext_val)) + ext_val
    ext_block = struct.pack("!H", len(extension)) + extension

    ch_body = (
        b"\x03\x03"       # client version TLS 1.2
        + b"\xAB" * 32    # random
        + b"\x00"         # session id length = 0
        + b"\x00\x02"     # cipher suites length
        + b"\x00\x2f"     # TLS_RSA_WITH_AES_128_CBC_SHA
        + b"\x01\x00"     # compression methods (length=1, null)
        + ext_block
    )
    # Handshake msg: type(1) + 24-bit length(3) + body
    hs_len = struct.pack("!I", len(ch_body))[1:]   # 3 bytes
    hs = b"\x01" + hs_len + ch_body
    # TLS record: ContentType(1) Version(2) Length(2)
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


# ─────────────────────────────────────────────────────────────────────────────
# Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestParseEthernet(unittest.TestCase):

    def test_basic_ipv4(self):
        payload = b"IP payload"
        frame = eth_frame(payload, ETH_P_IP)
        result = parse_ethernet(frame)
        self.assertIsNotNone(result)
        src_mac, eth_type, data = result
        self.assertEqual(eth_type, ETH_P_IP)
        self.assertEqual(data, payload)
        self.assertIn(":", src_mac)

    def test_vlan_tagged(self):
        payload = b"VLAN payload"
        frame = eth_frame(payload, ETH_P_IP, vlan=100)
        result = parse_ethernet(frame)
        self.assertIsNotNone(result)
        _, eth_type, data = result
        self.assertEqual(eth_type, ETH_P_IP)
        self.assertEqual(data, payload)

    def test_too_short(self):
        self.assertIsNone(parse_ethernet(b"\x00" * 10))

    def test_empty(self):
        self.assertIsNone(parse_ethernet(b""))

    def test_minimum_valid(self):
        frame = eth_frame(b"X")
        self.assertIsNotNone(parse_ethernet(frame))

    def test_truncated_vlan(self):
        # VLAN tag truncated mid-way
        frame = b"\xff" * 12 + struct.pack("!H", ETH_P_8021Q) + b"\x00"
        self.assertIsNone(parse_ethernet(frame))


class TestParseIPv4(unittest.TestCase):

    def test_tcp_packet(self):
        payload = b"TCP data"
        pkt = ipv4_packet(payload, proto=IP_PROTO_TCP)
        result = parse_ipv4(pkt)
        self.assertIsNotNone(result)
        src, dst, proto, data = result
        self.assertEqual(src, "10.0.0.1")
        self.assertEqual(dst, "10.0.0.2")
        self.assertEqual(proto, IP_PROTO_TCP)
        self.assertEqual(data, payload)

    def test_udp_packet(self):
        pkt = ipv4_packet(b"UDP data", proto=IP_PROTO_UDP,
                          src="192.168.1.5", dst="8.8.8.8")
        result = parse_ipv4(pkt)
        self.assertIsNotNone(result)
        src, dst, proto, _ = result
        self.assertEqual(src, "192.168.1.5")
        self.assertEqual(dst, "8.8.8.8")
        self.assertEqual(proto, IP_PROTO_UDP)

    def test_too_short(self):
        self.assertIsNone(parse_ipv4(b"\x45" + b"\x00" * 10))

    def test_empty(self):
        self.assertIsNone(parse_ipv4(b""))

    def test_large_ihl_truncated(self):
        # IHL=10 (40 bytes) but we only give 25 bytes
        pkt = b"\x4a" + b"\x00" * 24
        self.assertIsNone(parse_ipv4(pkt))


class TestParseTCP(unittest.TestCase):

    def test_basic(self):
        payload = b"GET / HTTP/1.1\r\n"
        seg = tcp_segment(payload, src_port=54000, dst_port=80)
        result = parse_tcp(seg)
        self.assertIsNotNone(result)
        src_port, dst_port, seq, flags, data = result
        self.assertEqual(src_port, 54000)
        self.assertEqual(dst_port, 80)
        self.assertEqual(data, payload)

    def test_fin_flag(self):
        seg = tcp_segment(b"", flags=0x01)  # FIN
        result = parse_tcp(seg)
        self.assertIsNotNone(result)
        _, _, _, flags, _ = result
        self.assertTrue(flags & 0x01)

    def test_rst_flag(self):
        seg = tcp_segment(b"", flags=0x04)  # RST
        result = parse_tcp(seg)
        self.assertIsNotNone(result)
        _, _, _, flags, _ = result
        self.assertTrue(flags & 0x04)

    def test_too_short(self):
        self.assertIsNone(parse_tcp(b"\x00" * 10))

    def test_no_payload(self):
        seg = tcp_segment(b"")
        result = parse_tcp(seg)
        self.assertIsNotNone(result)
        _, _, _, _, data = result
        self.assertEqual(data, b"")


class TestParseUDP(unittest.TestCase):

    def test_basic(self):
        payload = b"DNS query"
        dg = udp_datagram(payload, src_port=54321, dst_port=53)
        result = parse_udp(dg)
        self.assertIsNotNone(result)
        sp, dp, data = result
        self.assertEqual(sp, 54321)
        self.assertEqual(dp, 53)
        self.assertEqual(data, payload)

    def test_too_short(self):
        self.assertIsNone(parse_udp(b"\x00" * 4))

    def test_empty(self):
        self.assertIsNone(parse_udp(b""))


class TestHTTPParser(unittest.TestCase):

    def _make_req(self, method: str, uri: str, host: str,
                  ua: str = "", extra_headers: str = "") -> bytes:
        req = (
            f"{method} {uri} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
        )
        if ua:
            req += f"User-Agent: {ua}\r\n"
        if extra_headers:
            req += extra_headers
        req += "\r\n"
        return req.encode()

    def test_get(self):
        r = try_parse_http(self._make_req("GET", "/", "example.com"))
        self.assertIsNotNone(r)
        self.assertEqual(r["method"], "GET")
        self.assertEqual(r["host"],   "example.com")
        self.assertEqual(r["uri"],    "/")

    def test_post(self):
        r = try_parse_http(self._make_req("POST", "/api/v1/submit", "api.test.com"))
        self.assertIsNotNone(r)
        self.assertEqual(r["method"], "POST")
        self.assertEqual(r["uri"],    "/api/v1/submit")

    def test_put(self):
        r = try_parse_http(self._make_req("PUT", "/resource/1", "srv.io"))
        self.assertIsNotNone(r)
        self.assertEqual(r["method"], "PUT")

    def test_delete(self):
        r = try_parse_http(self._make_req("DELETE", "/item/42", "srv.io"))
        self.assertIsNotNone(r)
        self.assertEqual(r["method"], "DELETE")

    def test_user_agent(self):
        r = try_parse_http(self._make_req(
            "GET", "/", "site.com", ua="Mozilla/5.0 Firefox"))
        self.assertIsNotNone(r)
        self.assertIn("Mozilla", r["user_agent"])

    def test_not_http(self):
        self.assertIsNone(try_parse_http(b"\x16\x03\x01random TLS data"))

    def test_too_short(self):
        self.assertIsNone(try_parse_http(b"GET /"))

    def test_binary_garbage(self):
        self.assertIsNone(try_parse_http(b"\x00" * 100))

    def test_incomplete_no_crlf(self):
        # No \r\n at all — partial segment
        self.assertIsNone(try_parse_http(b"GET / HTTP/1.1"))

    def test_connect_method(self):
        r = try_parse_http(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        self.assertIsNotNone(r)
        self.assertEqual(r["method"], "CONNECT")

    def test_head(self):
        r = try_parse_http(self._make_req("HEAD", "/robots.txt", "example.com"))
        self.assertIsNotNone(r)
        self.assertEqual(r["method"], "HEAD")

    def test_options(self):
        r = try_parse_http(self._make_req("OPTIONS", "*", "example.com"))
        self.assertIsNotNone(r)
        self.assertEqual(r["method"], "OPTIONS")


class TestTLSSNI(unittest.TestCase):

    def test_valid_sni(self):
        sni = extract_tls_sni(tls_clienthello("secure.example.com"))
        self.assertEqual(sni, "secure.example.com")

    def test_long_domain(self):
        domain = "very.long.subdomain.test.example.education.com"
        sni = extract_tls_sni(tls_clienthello(domain))
        self.assertEqual(sni, domain)

    def test_not_tls(self):
        self.assertIsNone(extract_tls_sni(b"GET / HTTP/1.1\r\n"))

    def test_too_short(self):
        self.assertIsNone(extract_tls_sni(b"\x16\x03\x01"))

    def test_wrong_content_type(self):
        # Application data, not handshake
        self.assertIsNone(extract_tls_sni(b"\x17\x03\x03\x00\x05" + b"hello"))

    def test_server_hello_not_client(self):
        # HandshakeType=2 (ServerHello), not 1 (ClientHello)
        data = b"\x16\x03\x03\x00\x08\x02" + b"\x00\x00\x05" + b"\x03\x03\x00\x2f\x00"
        self.assertIsNone(extract_tls_sni(data))

    def test_empty(self):
        self.assertIsNone(extract_tls_sni(b""))


class TestDNSParser(unittest.TestCase):

    def test_single_query(self):
        names = parse_dns_query(dns_query("google.com"))
        self.assertEqual(names, ["google.com"])

    def test_subdomain(self):
        names = parse_dns_query(dns_query("api.example.org"))
        self.assertEqual(names, ["api.example.org"])

    def test_deep_subdomain(self):
        names = parse_dns_query(dns_query("a.b.c.d.example.com"))
        self.assertEqual(names, ["a.b.c.d.example.com"])

    def test_response_ignored(self):
        # QR=1 means it's a response, should return []
        raw = dns_query("ignore.me")
        # Flip QR bit: byte 2 has flags, set bit 15
        flags_bytes = bytearray(raw)
        flags_bytes[2] |= 0x80
        self.assertEqual(parse_dns_query(bytes(flags_bytes)), [])

    def test_too_short(self):
        self.assertEqual(parse_dns_query(b"\x00" * 5), [])

    def test_empty(self):
        self.assertEqual(parse_dns_query(b""), [])

    def test_multiple_questions(self):
        # Build a 2-question DNS packet manually
        q1 = dns_query("first.com")
        q2_name = b"\x06second\x03com\x00" + struct.pack("!HH", 1, 1)
        hdr = bytearray(q1[:12])
        hdr[5] = 2  # qdcount = 2
        combined = bytes(hdr) + q1[12:] + q2_name
        names = parse_dns_query(combined)
        self.assertIn("first.com", names)


class TestCategorise(unittest.TestCase):

    CASES = [
        ("chatgpt.com",          "ai_tools"),
        ("openai.com",           "ai_tools"),
        ("claude.ai",            "ai_tools"),
        ("chegg.com",            "cheating_risk"),
        ("wolframalpha.com",     "cheating_risk"),
        ("nordvpn.com",          "vpn_proxy"),
        ("torproject.org",       "vpn_proxy"),
        ("drive.google.com",     "cloud_storage"),
        ("dropbox.com",          "cloud_storage"),
        ("mail.google.com",      "email"),
        ("outlook.com",          "email"),
        ("doubleclick.net",      "ads_tracking"),
        ("cloudflare.com",       "cdn_infra"),
        ("facebook.com",         "social_media"),
        ("discord.com",          "social_media"),
        ("youtube.com",          "streaming"),
        ("netflix.com",          "streaming"),
        ("bbc.co.uk",            "news"),
        ("google.com",           "search_engine"),
        ("amazon.com",           "e_commerce"),
        ("github.com",           "tech_dev"),
        ("stackoverflow.com",    "tech_dev"),
        ("steam.com",            "gaming"),
        ("totally-unknown.xyz",  "uncategorized"),
    ]

    def test_all_categories(self):
        for host, expected in self.CASES:
            with self.subTest(host=host):
                self.assertEqual(categorise(host), expected,
                                 f"categorise({host!r}) expected {expected!r}")

    def test_case_insensitive(self):
        self.assertEqual(categorise("CHATGPT.COM"), "ai_tools")
        self.assertEqual(categorise("GitHub.Com"),  "tech_dev")

    def test_empty_host(self):
        self.assertEqual(categorise(""), "uncategorized")


class TestSessionBuffer(unittest.TestCase):

    def setUp(self):
        self.sb = SessionBuffer(ttl=1, maxsize=100)

    def test_feed_and_accumulate(self):
        key = ("10.0.0.1", 1234, "10.0.0.2", 80)
        r1 = self.sb.feed(key, b"GET ")
        r2 = self.sb.feed(key, b"/ HTTP/1.1\r\n")
        self.assertEqual(r1, b"GET ")
        self.assertEqual(r2, b"GET / HTTP/1.1\r\n")

    def test_clear(self):
        key = ("10.0.0.1", 1234, "10.0.0.2", 80)
        self.sb.feed(key, b"data")
        self.sb.clear(key)
        # After clear, feed starts fresh
        result = self.sb.feed(key, b"new")
        self.assertEqual(result, b"new")

    def test_max_size_evicts(self):
        key = ("10.0.0.1", 9999, "10.0.0.2", 80)
        # Fill up to just under limit — should succeed
        r = self.sb.feed(key, b"A" * 99)
        self.assertIsNotNone(r)
        # Push past the 100-byte limit — buffer should be dropped
        r = self.sb.feed(key, b"B" * 5)
        self.assertIsNone(r)

    def test_ttl_eviction(self):
        key = ("10.0.0.1", 7777, "10.0.0.2", 80)
        self.sb.feed(key, b"hello")
        time.sleep(1.1)   # TTL = 1s
        # Feeding a *different* key triggers eviction of stale keys
        other_key = ("10.0.0.2", 7778, "10.0.0.3", 80)
        self.sb.feed(other_key, b"trigger eviction")
        # Old key should be gone; feeding it returns only fresh bytes
        result = self.sb.feed(key, b"fresh")
        self.assertEqual(result, b"fresh")

    def test_empty_payload_ignored(self):
        key = ("10.0.0.3", 1234, "10.0.0.4", 80)
        self.assertIsNone(self.sb.feed(key, b""))

    def test_concurrent_feeds(self):
        results = []
        lock = threading.Lock()

        def feed_worker(n: int) -> None:
            key = ("10.1.1.1", n, "10.1.1.2", 80)
            for _ in range(20):
                r = self.sb.feed(key, b"x")
                with lock:
                    results.append(r is not None)

        threads = [threading.Thread(target=feed_worker, args=(i,)) for i in range(5)]
        for t in threads: t.start()
        for t in threads: t.join()
        self.assertTrue(all(results))


class TestTapLogger(unittest.TestCase):

    def _make_logger(self, fmt: str = "text") -> tuple:
        tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False)
        tmp.close()
        base = setup_logger(tmp.name, "DEBUG", fmt)
        tl = TapLogger(base, fmt)
        return tl, tmp.name

    def _read_log(self, path: str) -> list[str]:
        with open(path) as f:
            return [l.rstrip() for l in f if l.strip()]

    def test_text_log_format(self):
        tl, path = self._make_logger("text")
        tl.log("HTTP", "10.0.0.1", "93.184.216.34",
                host="example.com", uri="/", method="GET",
                user_agent="TestUA/1.0")
        lines = self._read_log(path)
        self.assertTrue(any("example.com" in l for l in lines))
        self.assertTrue(any("HTTP" in l for l in lines))
        os.unlink(path)

    def test_json_log_format(self):
        tl, path = self._make_logger("json")
        tl.log("DNS", "10.0.0.2", "8.8.8.8",
                host="chatgpt.com", method="QUERY")
        lines = [l for l in self._read_log(path) if l.startswith("{")]
        self.assertTrue(lines, "No JSON lines found")
        rec = json.loads(lines[-1])
        self.assertEqual(rec["host"], "chatgpt.com")
        self.assertEqual(rec["category"], "ai_tools")
        self.assertEqual(rec["proto"], "DNS")
        os.unlink(path)

    def test_stats_accumulate(self):
        tl, path = self._make_logger("text")
        tl.log("HTTP",  "10.0.0.1", "1.1.1.1", host="github.com")
        tl.log("DNS",   "10.0.0.1", "8.8.8.8", host="github.com")
        tl.log("HTTPS", "10.0.0.2", "1.1.1.1", host="netflix.com")
        stats = tl.stats
        self.assertEqual(stats["total"], 3)
        self.assertEqual(stats["ip:10.0.0.1"], 2)
        self.assertEqual(stats["cat:tech_dev"], 2)
        self.assertEqual(stats["cat:streaming"], 1)
        os.unlink(path)

    def test_dump_stats_json(self):
        tl, path = self._make_logger("json")
        tl.log("HTTP", "10.0.0.3", "1.2.3.4", host="test.com")
        tl.dump_stats()
        lines = [l for l in self._read_log(path) if l.startswith("{")]
        stats_line = next((json.loads(l) for l in lines
                           if json.loads(l).get("type") == "stats"), None)
        self.assertIsNotNone(stats_line)
        self.assertEqual(stats_line["total"], 1)
        os.unlink(path)

    def test_https_category(self):
        tl, path = self._make_logger("json")
        tl.log("HTTPS", "10.0.0.5", "104.16.0.0",
                host="chatgpt.com", method="CONNECT")
        stats = tl.stats
        self.assertEqual(stats["cat:ai_tools"], 1)
        os.unlink(path)


class TestSetupLogger(unittest.TestCase):

    def test_creates_directory(self):
        with tempfile.TemporaryDirectory() as d:
            log_path = os.path.join(d, "subdir", "test.log")
            logger = setup_logger(log_path)
            self.assertTrue(os.path.isdir(os.path.dirname(log_path)))
            # Cleanup handlers
            for h in logger.handlers[:]:
                logger.removeHandler(h)

    def test_no_directory_component(self):
        # Should not crash when log_file has no directory path
        old_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as d:
            os.chdir(d)
            try:
                logger = setup_logger("bare.log")
                self.assertTrue(os.path.exists("bare.log"))
                for h in logger.handlers[:]:
                    logger.removeHandler(h)
            finally:
                os.chdir(old_cwd)


class TestLogViewerParseText(unittest.TestCase):

    SAMPLE = (
        "2024-06-01T10:00:00Z | 10.0.0.1       → 8.8.8.8         | DNS   | "
        "QUERY    | search_engine     | google.com | dns://google.com | "
    )

    def test_valid_line(self):
        r = lv.parse_text(self.SAMPLE)
        self.assertIsNotNone(r)
        self.assertEqual(r["src"],      "10.0.0.1")
        self.assertEqual(r["proto"],    "DNS")
        self.assertEqual(r["method"],   "QUERY")
        self.assertEqual(r["host"],     "google.com")
        self.assertEqual(r["category"], "search_engine")

    def test_garbage(self):
        self.assertIsNone(lv.parse_text("not a log line"))

    def test_banner_line(self):
        self.assertIsNone(lv.parse_text("═" * 62))


class TestLogViewerParseJSON(unittest.TestCase):

    def test_valid_record(self):
        line = json.dumps({
            "ts": "2024-06-01T10:00:00Z",
            "proto": "HTTPS", "src": "10.0.0.5",
            "dst": "104.16.0.0", "host": "chegg.com",
            "uri": "https://chegg.com", "method": "CONNECT",
            "category": "cheating_risk", "ua": "",
        })
        r = lv.parse_json(line)
        self.assertIsNotNone(r)
        self.assertEqual(r["host"],     "chegg.com")
        self.assertEqual(r["proto"],    "HTTPS")
        self.assertEqual(r["category"], "cheating_risk")

    def test_record_without_optional_fields(self):
        line = json.dumps({"src": "10.0.0.1", "host": "example.com"})
        r = lv.parse_json(line)
        self.assertIsNotNone(r)
        self.assertEqual(r["proto"],    "")
        self.assertEqual(r["method"],   "")
        self.assertEqual(r["category"], "uncategorized")

    def test_invalid_json(self):
        self.assertIsNone(lv.parse_json("{broken json"))

    def test_json_missing_required_fields(self):
        self.assertIsNone(lv.parse_json(json.dumps({"only": "type"})))

    def test_proto_preserved_not_clobbered(self):
        # Ensure the old d.pop() bug doesn't re-surface
        line = json.dumps({"src": "1.1.1.1", "host": "x.com", "proto": "HTTPS"})
        r = lv.parse_json(line)
        self.assertEqual(r["proto"], "HTTPS")


class TestLogViewerAnalyse(unittest.TestCase):

    def _write_log(self, lines: list[str]) -> str:
        f = tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False)
        f.write("\n".join(lines) + "\n")
        f.close()
        return f.name

    def _text_line(self, src: str, proto: str, method: str,
                   cat: str, host: str) -> str:
        return (
            f"2024-06-01T10:00:00Z | {src:<15s} → 10.0.0.254     | "
            f"{proto:<5s} | {method:<8s} | {cat:<18s} | {host} | / | "
        )

    def test_basic_analyse(self):
        path = self._write_log([
            self._text_line("10.0.0.1", "HTTP",  "GET",   "tech_dev",      "github.com"),
            self._text_line("10.0.0.2", "HTTPS", "CONNECT", "cheating_risk", "chegg.com"),
            self._text_line("10.0.0.3", "DNS",   "QUERY", "search_engine", "google.com"),
        ])
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            lv.analyse(path)
        out = buf.getvalue()
        self.assertIn("github.com",  out)
        self.assertIn("chegg.com",   out)
        self.assertIn("google.com",  out)
        os.unlink(path)

    def test_alert_categories(self):
        path = self._write_log([
            self._text_line("10.0.0.1", "HTTPS", "CONNECT", "cheating_risk", "quizlet.com"),
            self._text_line("10.0.0.2", "HTTP",  "GET",     "tech_dev",      "github.com"),
        ])
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            lv.analyse(path, alert_cats={"cheating_risk"})
        out = buf.getvalue()
        self.assertIn("ALERT", out)
        os.unlink(path)

    def test_filter_by_ip(self):
        path = self._write_log([
            self._text_line("10.0.0.1", "HTTP", "GET", "tech_dev",   "github.com"),
            self._text_line("10.0.0.2", "HTTP", "GET", "streaming",  "youtube.com"),
        ])
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            lv.analyse(path, filter_ip="10.0.0.1")
        out = buf.getvalue()
        self.assertIn("github.com",  out)
        self.assertNotIn("youtube.com", out)
        os.unlink(path)

    def test_filter_by_proto(self):
        path = self._write_log([
            self._text_line("10.0.0.1", "DNS",  "QUERY",   "search_engine", "bing.com"),
            self._text_line("10.0.0.1", "HTTP", "GET",     "tech_dev",      "github.com"),
        ])
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            lv.analyse(path, filter_proto="DNS")
        out = buf.getvalue()
        self.assertIn("bing.com",    out)
        self.assertNotIn("github.com", out)
        os.unlink(path)

    def test_filter_by_category(self):
        path = self._write_log([
            self._text_line("10.0.0.1", "HTTPS", "CONNECT", "vpn_proxy",  "nordvpn.com"),
            self._text_line("10.0.0.2", "DNS",   "QUERY",   "ai_tools",   "openai.com"),
        ])
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            lv.analyse(path, filter_cat="vpn_proxy")
        out = buf.getvalue()
        self.assertIn("nordvpn.com", out)
        self.assertNotIn("openai.com", out)
        os.unlink(path)

    def test_empty_log(self):
        path = self._write_log(["not a log line", "also garbage"])
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            lv.analyse(path)
        self.assertIn("No matching", buf.getvalue())
        os.unlink(path)

    def test_nonexistent_log(self):
        with self.assertRaises(SystemExit):
            lv.analyse("/nonexistent/path/nettap.log")


class TestFullPipelineHTTP(unittest.TestCase):
    """Integration: Ethernet → IP → TCP → HTTP → TapLogger."""

    def test_http_get_pipeline(self):
        http_payload = b"GET /search?q=exam HTTP/1.1\r\nHost: google.com\r\nUser-Agent: Chrome\r\n\r\n"
        frame = eth_frame(
            ipv4_packet(
                tcp_segment(http_payload, src_port=54321, dst_port=80),
                proto=IP_PROTO_TCP, src="10.0.0.42", dst="142.250.80.14"
            )
        )

        eth = parse_ethernet(frame)
        self.assertIsNotNone(eth)
        _, eth_type, ip_data = eth
        self.assertEqual(eth_type, ETH_P_IP)

        ip = parse_ipv4(ip_data)
        self.assertIsNotNone(ip)
        src_ip, dst_ip, proto, tcp_data = ip
        self.assertEqual(src_ip, "10.0.0.42")
        self.assertEqual(proto, IP_PROTO_TCP)

        tcp = parse_tcp(tcp_data)
        self.assertIsNotNone(tcp)
        _, dst_port, _, _, payload = tcp
        self.assertEqual(dst_port, 80)

        http = try_parse_http(payload)
        self.assertIsNotNone(http)
        self.assertEqual(http["method"], "GET")
        self.assertEqual(http["host"],   "google.com")

    def test_dns_pipeline(self):
        dns_payload = dns_query("chegg.com")
        frame = eth_frame(
            ipv4_packet(
                udp_datagram(dns_payload, src_port=11111, dst_port=53),
                proto=IP_PROTO_UDP, src="10.0.0.99", dst="8.8.8.8"
            )
        )

        eth = parse_ethernet(frame)
        _, _, ip_data = eth
        src_ip, dst_ip, proto, udp_data = parse_ipv4(ip_data)
        self.assertEqual(proto, IP_PROTO_UDP)

        sp, dp, payload = parse_udp(udp_data)
        self.assertEqual(dp, 53)

        names = parse_dns_query(payload)
        self.assertEqual(names, ["chegg.com"])
        self.assertEqual(categorise(names[0]), "cheating_risk")

    def test_tls_sni_pipeline(self):
        sni_data = tls_clienthello("discord.com")
        frame = eth_frame(
            ipv4_packet(
                tcp_segment(sni_data, src_port=44444, dst_port=443),
                proto=IP_PROTO_TCP, src="10.0.0.7", dst="162.159.130.234"
            )
        )

        eth = parse_ethernet(frame)
        _, _, ip_data = eth
        _, _, proto, tcp_data = parse_ipv4(ip_data)
        self.assertEqual(proto, IP_PROTO_TCP)

        _, dst_port, _, _, payload = parse_tcp(tcp_data)
        self.assertEqual(dst_port, 443)

        sni = extract_tls_sni(payload)
        self.assertEqual(sni, "discord.com")
        self.assertEqual(categorise(sni), "social_media")


# ─────────────────────────────────────────────────────────────────────────────
# Runner
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    loader = unittest.TestLoader()
    suite  = loader.loadTestsFromModule(__import__(__name__))
    runner = unittest.TextTestRunner(verbosity=2, stream=sys.stdout)
    result = runner.run(suite)

    print()
    print("─" * 64)
    if result.wasSuccessful():
        print(f"  ALL {result.testsRun} TESTS PASSED")
        print()
        print("  FLAG{NetTAP_L1VE_4ND_PASS1VE_EXAM_GUARD_OK}")
        print("─" * 64)
        sys.exit(0)
    else:
        failures = len(result.failures) + len(result.errors)
        print(f"  FAILED — {failures} issue(s) in {result.testsRun} tests")
        print("─" * 64)
        sys.exit(1)
