#!/usr/bin/env python3
"""
NetTap — Passive Network Traffic Logger
========================================
Sits on a switch SPAN/mirror port in PROMISCUOUS mode.
Captures ALL traffic. Never sends a single packet.

Captures & logs:
  • HTTP  (TCP/80)  — src IP, dst IP, method, Host, URI, User-Agent
  • HTTPS (TCP/443) — src IP, dst IP, TLS SNI hostname (from ClientHello)
  • DNS   (UDP/53)  — src IP, all queried domain names

Designed for monitoring ~400 machines on an exam network.
Requires: Python 3.8+, root / CAP_NET_RAW
No external dependencies (pure stdlib).
"""

import socket
import struct
import threading
import queue
import logging
import logging.handlers
import json
import time
import os
import sys
import signal
import argparse
import ipaddress
from datetime import datetime, timezone
from collections import defaultdict, OrderedDict
from typing import Optional, Tuple, Dict


# ─────────────────────────────────────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────────────────────────────────────
ETH_P_ALL   = 0x0003   # capture every Ethernet frame
ETH_P_IP    = 0x0800
ETH_P_IPV6  = 0x86DD
ETH_P_8021Q = 0x8100   # VLAN tag
IP_PROTO_TCP = 6
IP_PROTO_UDP = 17

# Linux socket constants not always exported by Python's socket module
SOL_PACKET           = 263   # from <sys/socket.h>
PACKET_ADD_MEMBERSHIP = 1    # from <netpacket/packet.h>

HTTP_METHODS = {b'GET', b'POST', b'PUT', b'DELETE', b'HEAD',
                b'OPTIONS', b'PATCH', b'TRACE', b'CONNECT'}

DEFAULT_IFACE       = "eth0"
DEFAULT_LOG_DIR     = "/var/log/nettap"
DEFAULT_LOG_FILE    = f"{DEFAULT_LOG_DIR}/traffic.log"
DEFAULT_LOG_FORMAT  = "text"
CAPTURE_BUF         = 65536     # bytes per recv
WORKER_THREADS      = 4
QUEUE_MAXSIZE       = 20000     # drop oldest if overwhelmed
LOG_MAX_BYTES       = 20 * 1024 * 1024   # 20 MB
LOG_BACKUP_COUNT    = 20

# TCP session buffer — keeps partial HTTP data until we see the full request
# Key: (src_ip, src_port, dst_ip, dst_port)
SESSION_TTL_SECS  = 30
SESSION_MAX_BYTES = 8192    # max bytes buffered per session


# ─────────────────────────────────────────────────────────────────────────────
# Site categoriser
# ─────────────────────────────────────────────────────────────────────────────
CATEGORIES: Dict[str, list] = {
    # ── High-specificity rules first (longer keywords beat shorter ones) ──────
    "ai_tools":       ["chatgpt","openai","claude.ai","anthropic","gemini",
                       "copilot","perplexity","bard","deepseek","mistral"],
    "cheating_risk":  ["chegg","coursehero","quizlet","brainly","slader","bartleby",
                       "studocu","numerade","photomath","wolframalpha","symbolab"],
    "vpn_proxy":      ["nordvpn","expressvpn","protonvpn","mullvad","surfshark",
                       "tunnelbear","cyberghost","hidemy","torproject","ultrasurf"],
    # Specific subdomains before generic tlds
    "cloud_storage":  ["drive.google","docs.google","sheets.google","slides.google",
                       "dropbox","onedrive","box.com","mega.nz","wetransfer"],
    "email":          ["mail.google","gmail","mail.yahoo","outlook","protonmail",
                       "rediffmail","zohomail","icloud","tutanota"],
    "ads_tracking":   ["doubleclick","googlesyndication","adnxs","criteo","taboola",
                       "outbrain","pubmatic","moatads"],
    "cdn_infra":      ["cloudfront","akamai","fastly","cloudflare","gstatic",
                       "googleapis","amazonaws","azure"],
    # ── Broad keyword rules ───────────────────────────────────────────────────
    "social_media":   ["facebook","twitter","instagram","tiktok","linkedin","reddit",
                       "pinterest","snapchat","whatsapp","telegram","discord","threads"],
    "streaming":      ["youtube","netflix","twitch","spotify","hotstar","primevideo",
                       "disney","hulu","vimeo","soundcloud","jiosaavn","gaana"],
    "news":           ["bbc","cnn","nytimes","reuters","ndtv","thehindu",
                       "indiatimes","hindustantimes","timesofindia","aljazeera"],
    "search_engine":  ["google","bing","duckduckgo","yahoo","yandex","baidu","ecosia"],
    "e_commerce":     ["amazon","flipkart","ebay","alibaba","meesho","myntra","nykaa"],
    "finance":        ["paypal","paytm","phonepe","gpay","razorpay","zerodha",
                       "coinbase","binance","hdfc","icici","sbi","axis"],
    "tech_dev":       ["github","gitlab","stackoverflow","npmjs","pypi",
                       "dockerhub","heroku","vercel"],
    "gaming":         ["steam","epicgames","roblox","minecraft","battlenet"],
    "adult":          ["pornhub","xvideos","xnxx","xhamster","redtube"],
    "government":     ["gov.in","gov.uk",".gov","nic.in","mca.gov"],
    "education":      ["coursera","udemy","edx","wikipedia","britannica",
                       "nptel","swayam","khan","mit.edu","stanford"],
}

def categorise(host: str) -> str:
    h = host.lower()
    for cat, keywords in CATEGORIES.items():
        if any(kw in h for kw in keywords):
            return cat
    return "uncategorized"


# ─────────────────────────────────────────────────────────────────────────────
# Logging setup
# ─────────────────────────────────────────────────────────────────────────────
def setup_logger(log_file: str, level: str = "INFO",
                 fmt: str = "text") -> logging.Logger:
    log_dir = os.path.dirname(log_file)
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
    logger = logging.getLogger("nettap")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))

    fh = logging.handlers.RotatingFileHandler(
        log_file, maxBytes=LOG_MAX_BYTES, backupCount=LOG_BACKUP_COUNT
    )
    fh.setFormatter(logging.Formatter("%(message)s"))

    ch = logging.StreamHandler(sys.stdout)
    ch.setFormatter(logging.Formatter("%(message)s"))

    logger.addHandler(fh)
    logger.addHandler(ch)
    return logger


# ─────────────────────────────────────────────────────────────────────────────
# Packet parsers (pure stdlib, no scapy)
# ─────────────────────────────────────────────────────────────────────────────

def parse_ethernet(frame: bytes) -> Optional[Tuple]:
    """Return (src_mac, eth_type, payload) — handles VLAN 802.1Q."""
    if len(frame) < 14:
        return None
    eth_type = struct.unpack_from("!H", frame, 12)[0]
    offset = 14
    # Strip 802.1Q VLAN tag(s)
    while eth_type == ETH_P_8021Q:
        if len(frame) < offset + 4:
            return None
        eth_type = struct.unpack_from("!H", frame, offset + 2)[0]
        offset += 4
    src_mac = ":".join(f"{b:02x}" for b in frame[6:12])
    return src_mac, eth_type, frame[offset:]


def parse_ipv4(data: bytes) -> Optional[Tuple]:
    """Return (src_ip, dst_ip, proto, payload)."""
    if len(data) < 20:
        return None
    ihl = (data[0] & 0x0F) * 4
    proto = data[9]
    src   = socket.inet_ntoa(data[12:16])
    dst   = socket.inet_ntoa(data[16:20])
    if len(data) < ihl:
        return None
    return src, dst, proto, data[ihl:]


def parse_tcp(data: bytes) -> Optional[Tuple]:
    """Return (src_port, dst_port, seq, flags, payload)."""
    if len(data) < 20:
        return None
    src_port, dst_port = struct.unpack_from("!HH", data, 0)
    seq   = struct.unpack_from("!I", data, 4)[0]
    flags = data[13]
    doff  = (data[12] >> 4) * 4
    if len(data) < doff:
        return None
    return src_port, dst_port, seq, flags, data[doff:]


def parse_udp(data: bytes) -> Optional[Tuple]:
    """Return (src_port, dst_port, payload)."""
    if len(data) < 8:
        return None
    src_port, dst_port = struct.unpack_from("!HH", data, 0)
    return src_port, dst_port, data[8:]


# ── HTTP ──────────────────────────────────────────────────────────────────────

def try_parse_http(payload: bytes) -> Optional[dict]:
    """
    Attempt to extract an HTTP/1.x request from raw TCP payload.
    Returns a dict or None.
    """
    if len(payload) < 16:
        return None
    # Quick method check — avoid parsing random TCP data
    first_space = payload.find(b" ")
    if first_space < 2 or first_space > 8:
        return None
    method = payload[:first_space]
    if method not in HTTP_METHODS:
        return None
    # Need at least the first header line
    end_of_first = payload.find(b"\r\n")
    if end_of_first == -1:
        return None  # incomplete — caller may buffer
    try:
        first_line_raw = payload[:end_of_first].decode("utf-8", errors="replace")
        parts = first_line_raw.split(" ", 2)
        if len(parts) < 2:
            return None
        method_str = parts[0].upper()
        uri        = parts[1]

        # Parse headers
        header_end = payload.find(b"\r\n\r\n")
        header_block = payload[end_of_first + 2:header_end] if header_end != -1 \
                       else payload[end_of_first + 2:]
        headers: dict = {}
        for line in header_block.split(b"\r\n"):
            if b":" in line:
                k, _, v = line.partition(b":")
                headers[k.strip().lower().decode("utf-8", errors="replace")] = \
                    v.strip().decode("utf-8", errors="replace")

        return {
            "method":     method_str,
            "uri":        uri,
            "host":       headers.get("host", ""),
            "user_agent": headers.get("user-agent", ""),
            "referer":    headers.get("referer", ""),
        }
    except Exception:
        return None


# ── TLS SNI ───────────────────────────────────────────────────────────────────

def extract_tls_sni(payload: bytes) -> Optional[str]:
    """
    Parse TLS ClientHello and extract the SNI extension (type 0x0000).
    Returns the server name string or None.
    No crypto needed — SNI is plaintext in the handshake.
    """
    try:
        # TLS record layer: ContentType(1) Version(2) Length(2)
        if len(payload) < 5 or payload[0] != 0x16:  # 0x16 = Handshake
            return None
        rec_len = struct.unpack_from("!H", payload, 3)[0]
        hs = payload[5:]
        if len(hs) < rec_len or len(hs) < 4:
            return None
        if hs[0] != 0x01:  # HandshakeType: ClientHello
            return None
        # hs[1:4] = length (24-bit)
        pos = 4          # skip type(1) + length(3)
        pos += 2         # ProtocolVersion
        pos += 32        # Random
        if pos >= len(hs):
            return None
        # SessionID
        sid_len = hs[pos]; pos += 1 + sid_len
        # CipherSuites
        if pos + 2 > len(hs):
            return None
        cs_len = struct.unpack_from("!H", hs, pos)[0]; pos += 2 + cs_len
        # CompressionMethods
        if pos + 1 > len(hs):
            return None
        cm_len = hs[pos]; pos += 1 + cm_len
        # Extensions
        if pos + 2 > len(hs):
            return None
        ext_total = struct.unpack_from("!H", hs, pos)[0]; pos += 2
        ext_end   = pos + ext_total
        while pos + 4 <= ext_end and pos + 4 <= len(hs):
            ext_type = struct.unpack_from("!H", hs, pos)[0]
            ext_len  = struct.unpack_from("!H", hs, pos + 2)[0]
            pos += 4
            if ext_type == 0x0000:    # SNI extension
                # ServerNameList length(2) + NameType(1) + NameLength(2) + Name
                if pos + 5 > len(hs):
                    return None
                name_len = struct.unpack_from("!H", hs, pos + 3)[0]
                name_start = pos + 5
                if name_start + name_len > len(hs):
                    return None
                return hs[name_start:name_start + name_len].decode("utf-8",
                                                                    errors="replace")
            pos += ext_len
    except Exception:
        return None
    return None


# ── DNS ───────────────────────────────────────────────────────────────────────

def parse_dns_query(data: bytes) -> list[str]:
    """
    Parse a DNS query packet and return a list of queried names.
    Only processes standard queries (QR=0).
    """
    names = []
    try:
        if len(data) < 12:
            return names
        flags   = struct.unpack_from("!H", data, 2)[0]
        qr      = (flags >> 15) & 1
        if qr != 0:           # ignore responses
            return names
        qdcount = struct.unpack_from("!H", data, 4)[0]
        pos = 12
        for _ in range(min(qdcount, 10)):
            labels = []
            while pos < len(data):
                length = data[pos]; pos += 1
                if length == 0:
                    break
                if length & 0xC0 == 0xC0:   # pointer compression
                    pos += 1
                    break
                if pos + length > len(data):
                    break
                labels.append(data[pos:pos + length].decode("utf-8", errors="replace"))
                pos += length
            if labels:
                names.append(".".join(labels))
            pos += 4   # skip QTYPE + QCLASS
    except Exception:
        pass
    return names


# ─────────────────────────────────────────────────────────────────────────────
# TCP session buffer (minimal reassembly for HTTP)
# ─────────────────────────────────────────────────────────────────────────────

class SessionBuffer:
    """
    Light-weight TCP session tracker.
    Buffers incoming segments until we can parse an HTTP request.
    Evicts stale sessions automatically.
    """

    def __init__(self, ttl: int = SESSION_TTL_SECS, maxsize: int = SESSION_MAX_BYTES):
        self._sessions: OrderedDict[tuple, dict] = OrderedDict()
        self._lock  = threading.Lock()
        self._ttl   = ttl
        self._maxsz = maxsize

    def feed(self, key: tuple, payload: bytes) -> Optional[bytes]:
        """
        Append payload to session buffer.
        Returns the full buffered bytes so the caller can attempt parsing.
        """
        if not payload:
            return None
        now = time.monotonic()
        with self._lock:
            self._evict(now)
            if key not in self._sessions:
                self._sessions[key] = {"buf": b"", "ts": now}
            sess = self._sessions[key]
            sess["buf"] += payload
            sess["ts"]   = now
            # Hard cap — stop buffering if too large
            if len(sess["buf"]) > self._maxsz:
                del self._sessions[key]
                return None
            return sess["buf"]

    def clear(self, key: tuple) -> None:
        with self._lock:
            self._sessions.pop(key, None)

    def _evict(self, now: float) -> None:
        stale = [k for k, v in self._sessions.items()
                 if now - v["ts"] > self._ttl]
        for k in stale:
            del self._sessions[k]


# ─────────────────────────────────────────────────────────────────────────────
# Log record builder
# ─────────────────────────────────────────────────────────────────────────────

class TapLogger:
    def __init__(self, logger: logging.Logger, fmt: str = "text"):
        self._logger = logger
        self._fmt    = fmt
        self._stats: dict = defaultdict(int)
        self._lock   = threading.Lock()

    def log(self, proto: str, src_ip: str, dst_ip: str,
            host: str, uri: str = "",
            method: str = "", user_agent: str = "",
            extra: dict = None) -> None:

        ts       = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        category = categorise(host)

        with self._lock:
            self._stats["total"] += 1
            self._stats[f"cat:{category}"] += 1
            self._stats[f"proto:{proto}"]  += 1
            self._stats[f"ip:{src_ip}"]    += 1

        if self._fmt == "json":
            rec = {
                "ts":        ts,
                "proto":     proto,
                "src":       src_ip,
                "dst":       dst_ip,
                "host":      host,
                "uri":       uri or f"{proto.lower()}://{host}",
                "method":    method,
                "category":  category,
                "ua":        user_agent,
            }
            if extra:
                rec.update(extra)
            self._logger.info(json.dumps(rec, ensure_ascii=False))
        else:
            ua_short = (user_agent[:40] + "…") if len(user_agent) > 40 else user_agent
            self._logger.info(
                f"{ts} | {src_ip:<15s} → {dst_ip:<15s} | {proto:<5s} | "
                f"{method:<8s} | {category:<18s} | {host} | {uri} | {ua_short}"
            )

    def dump_stats(self) -> None:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            blob = json.dumps({"ts": ts, "type": "stats", **dict(self._stats)})
        self._logger.info(blob)

    @property
    def stats(self) -> dict:
        with self._lock:
            return dict(self._stats)


# ─────────────────────────────────────────────────────────────────────────────
# Packet worker (runs in a thread pool)
# ─────────────────────────────────────────────────────────────────────────────

class PacketWorker(threading.Thread):
    def __init__(self, pkt_queue: queue.Queue, tap_logger: TapLogger,
                 sessions: SessionBuffer):
        super().__init__(daemon=True)
        self._q        = pkt_queue
        self._logger   = tap_logger
        self._sessions = sessions

    def run(self) -> None:
        while True:
            try:
                frame = self._q.get(timeout=1)
            except queue.Empty:
                continue
            try:
                self._process(frame)
            except Exception:
                pass
            finally:
                self._q.task_done()

    def _process(self, frame: bytes) -> None:
        eth = parse_ethernet(frame)
        if eth is None:
            return
        _src_mac, eth_type, ip_data = eth

        if eth_type == ETH_P_IP:
            self._handle_ipv4(ip_data)
        # IPv6 skipped for now — extend if needed

    def _handle_ipv4(self, data: bytes) -> None:
        parsed = parse_ipv4(data)
        if parsed is None:
            return
        src_ip, dst_ip, proto, payload = parsed

        if proto == IP_PROTO_TCP:
            self._handle_tcp(src_ip, dst_ip, payload)
        elif proto == IP_PROTO_UDP:
            self._handle_udp(src_ip, dst_ip, payload)

    def _handle_tcp(self, src_ip: str, dst_ip: str, data: bytes) -> None:
        parsed = parse_tcp(data)
        if parsed is None:
            return
        src_port, dst_port, seq, flags, payload = parsed
        # RST or FIN — clean up session
        fin = flags & 0x01
        rst = flags & 0x04
        key = (src_ip, src_port, dst_ip, dst_port)

        if fin or rst:
            self._sessions.clear(key)
            return

        if not payload:
            return

        # ── HTTPS (port 443) — TLS SNI ──────────────────────────────────────
        if dst_port == 443:
            sni = extract_tls_sni(payload)
            if sni:
                self._logger.log("HTTPS", src_ip, dst_ip,
                                 host=sni, method="CONNECT")
            return

        # ── HTTP (port 80) — full request ────────────────────────────────────
        if dst_port == 80:
            # Try immediate parse first
            result = try_parse_http(payload)
            if result is None:
                # Buffer and retry
                buffered = self._sessions.feed(key, payload)
                if buffered:
                    result = try_parse_http(buffered)

            if result:
                self._sessions.clear(key)
                host = result["host"] or dst_ip
                self._logger.log(
                    "HTTP", src_ip, dst_ip,
                    host=host,
                    uri=result["uri"],
                    method=result["method"],
                    user_agent=result["user_agent"],
                )

    def _handle_udp(self, src_ip: str, dst_ip: str, data: bytes) -> None:
        parsed = parse_udp(data)
        if parsed is None:
            return
        src_port, dst_port, payload = parsed

        # ── DNS (port 53) ────────────────────────────────────────────────────
        if dst_port == 53 or src_port == 53:
            if dst_port == 53:  # query (client → server)
                names = parse_dns_query(payload)
                for name in names:
                    if name and not name.endswith(".local"):
                        self._logger.log(
                            "DNS", src_ip, dst_ip,
                            host=name, method="QUERY",
                        )


# ─────────────────────────────────────────────────────────────────────────────
# Main tap — capture loop
# ─────────────────────────────────────────────────────────────────────────────

class NetTap:
    def __init__(self, iface: str, tap_logger: TapLogger,
                 workers: int = WORKER_THREADS,
                 queue_max: int = QUEUE_MAXSIZE):
        self._iface    = iface
        self._logger   = tap_logger
        self._running  = False
        self._sock     = None
        self._queue    = queue.Queue(maxsize=queue_max)
        self._sessions = SessionBuffer()
        self._workers  = [
            PacketWorker(self._queue, self._logger, self._sessions)
            for _ in range(workers)
        ]
        self._stats_interval = 60   # seconds between stats dumps
        self._dropped = 0           # packets dropped due to full queue

    def start(self) -> None:
        # Open raw socket in promiscuous mode
        self._sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                   socket.htons(ETH_P_ALL))
        self._sock.bind((self._iface, 0))
        # Enable promiscuous mode via PACKET_MR_PROMISC
        mreq = struct.pack("iHH8s",
                           socket.if_nametoindex(self._iface),
                           1,  # PACKET_MR_PROMISC
                           0, b"\x00" * 8)
        try:
            self._sock.setsockopt(SOL_PACKET,
                                  PACKET_ADD_MEMBERSHIP, mreq)
        except OSError:
            pass   # Already promisc or kernel version difference — not fatal

        self._sock.settimeout(1.0)
        self._running = True

        for w in self._workers:
            w.start()

        # Stats thread
        stats_t = threading.Thread(target=self._stats_loop, daemon=True)
        stats_t.start()

        banner = (
            f"\n{'═'*62}\n"
            f"  NetTap — Passive Network Traffic Logger\n"
            f"  Interface : {self._iface}  (PROMISCUOUS)\n"
            f"  Capturing : HTTP (80) · HTTPS/SNI (443) · DNS (53)\n"
            f"  Workers   : {len(self._workers)}\n"
            f"  Started   : {datetime.now(timezone.utc).isoformat()}\n"
            f"  Mode      : READ-ONLY — zero packets injected\n"
            f"{'═'*62}"
        )
        logging.getLogger("nettap").info(banner)

        try:
            while self._running:
                try:
                    frame, _ = self._sock.recvfrom(CAPTURE_BUF)
                    try:
                        self._queue.put_nowait(frame)
                    except queue.Full:
                        self._dropped += 1
                except socket.timeout:
                    continue
        finally:
            self._shutdown()

    def stop(self) -> None:
        self._running = False

    def _shutdown(self) -> None:
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
        self._logger.dump_stats()
        logging.getLogger("nettap").info(
            f"NetTap stopped. Dropped (queue full): {self._dropped}"
        )

    def _stats_loop(self) -> None:
        while self._running:
            time.sleep(self._stats_interval)
            if self._running:
                try:
                    self._logger.dump_stats()
                except Exception:
                    pass


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────

def list_interfaces() -> list[str]:
    ifaces = []
    try:
        with open("/proc/net/dev") as f:
            for line in f.readlines()[2:]:
                ifaces.append(line.split(":")[0].strip())
    except Exception:
        pass
    return ifaces


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="NetTap — passive HTTP/HTTPS/DNS tap logger",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--iface",      "-i",
                   default=DEFAULT_IFACE,
                   help="Network interface connected to SPAN/mirror port")
    p.add_argument("--log-file",   default=DEFAULT_LOG_FILE)
    p.add_argument("--log-level",  default="INFO",
                   choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    p.add_argument("--log-format", default="text",
                   choices=["text", "json"])
    p.add_argument("--workers",    type=int, default=WORKER_THREADS,
                   help="Packet-processing threads")
    p.add_argument("--list-ifaces", action="store_true",
                   help="List available network interfaces and exit")
    return p


def main() -> None:
    parser = build_parser()
    args   = parser.parse_args()

    if args.list_ifaces:
        print("Available interfaces:")
        for i in list_interfaces():
            print(f"  {i}")
        sys.exit(0)

    if os.geteuid() != 0:
        sys.exit("NetTap requires root privileges (or CAP_NET_RAW).\n"
                 "Run: sudo python3 nettap.py  or  sudo systemctl start nettap")

    base_logger = setup_logger(args.log_file, args.log_level, args.log_format)
    tap_logger  = TapLogger(base_logger, args.log_format)
    tap         = NetTap(args.iface, tap_logger, workers=args.workers)

    def _sig(signum, frame):
        print("\nShutting down …", flush=True)
        tap.stop()

    signal.signal(signal.SIGINT,  _sig)
    signal.signal(signal.SIGTERM, _sig)

    tap.start()


if __name__ == "__main__":
    main()
