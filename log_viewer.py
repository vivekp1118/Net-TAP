#!/usr/bin/env python3
"""
NetTap — Log Viewer & Analyser
Usage:
  python3 log_viewer.py                                 # default log path
  python3 log_viewer.py /var/log/nettap/traffic.log
  python3 log_viewer.py --top 20
  python3 log_viewer.py --ip 10.0.0.42                 # single student
  python3 log_viewer.py --since 2024-06-01T09:00
  python3 log_viewer.py --proto DNS                     # DNS only
  python3 log_viewer.py --cat cheating_risk             # flag category
  python3 log_viewer.py --json                          # JSON log format
  python3 log_viewer.py --alert cheating_risk,vpn_proxy # highlight alerts
"""

import sys
import re
import json
import argparse
from pathlib import Path
from collections import defaultdict


DEFAULT_LOG = "/var/log/nettap/traffic.log"

# ── Colours ───────────────────────────────────────────────────────────────────
RESET  = "\033[0m";  BOLD   = "\033[1m"
CYAN   = "\033[96m"; YELLOW = "\033[93m"
GREEN  = "\033[92m"; RED    = "\033[91m"
ORANGE = "\033[33m"; GREY   = "\033[90m"

# ── Text log regex ────────────────────────────────────────────────────────────
TEXT_RE = re.compile(
    r"(?P<ts>\S+T\S+Z)\s+\|\s+"
    r"(?P<src>[\d.]+)\s*→\s*(?P<dst>[\d.]+)\s+\|\s+"
    r"(?P<proto>\S+)\s+\|\s+"
    r"(?P<method>\S+)\s+\|\s+"
    r"(?P<category>[^|]+?)\s+\|\s+"
    r"(?P<host>\S+)\s+\|\s+"
    r"(?P<uri>\S*)"
)


def parse_text(line: str) -> dict | None:
    m = TEXT_RE.match(line.strip())
    if not m:
        return None
    d = m.groupdict()
    d["category"] = d["category"].strip()
    return d


def parse_json(line: str) -> dict | None:
    try:
        d = json.loads(line)
        if "src" in d and "host" in d:
            d.setdefault("proto",    d.pop("proto", ""))
            d.setdefault("method",   "")
            d.setdefault("category", "uncategorized")
            d.setdefault("uri",      "")
            return d
    except Exception:
        pass
    return None


# ── Rendering helpers ─────────────────────────────────────────────────────────

def bar(n: int, mx: int, w: int = 32) -> str:
    filled = int(w * n / mx) if mx else 0
    return f"{CYAN}{'█' * filled}{GREY}{'░' * (w - filled)}{RESET}"


def table(title: str, headers: list[str], widths: list[int],
          rows: list[tuple], alert_cols: set[int] = None) -> None:
    sep = "─" * (sum(widths) + len(widths) * 3 + 1)
    print(f"\n{BOLD}{CYAN}{title}{RESET}")
    print(sep)
    fmt = " │ ".join(f"{{:<{w}}}" for w in widths)
    print(f"  {BOLD}" + fmt.format(*headers) + RESET)
    print(sep)
    for row in rows:
        cells = [str(v)[:w] for v, w in zip(row, widths)]
        colour = RED if (alert_cols and any(
            row[i] in alert_cols for i in range(len(row)) if isinstance(row[i], str)
        )) else ""
        print(f"  {colour}" + fmt.format(*cells) + RESET)
    print(sep)


# ── Main ──────────────────────────────────────────────────────────────────────

def analyse(log_path: str, top: int = 15, since: str | None = None,
            filter_ip: str | None = None, filter_proto: str | None = None,
            filter_cat: str | None = None, use_json: bool = False,
            alert_cats: set[str] = None) -> None:

    path = Path(log_path)
    if not path.exists():
        print(f"{RED}Log file not found: {log_path}{RESET}", file=sys.stderr)
        sys.exit(1)

    parse = parse_json if use_json else parse_text

    # Counters
    by_ip      = defaultdict(int)
    by_host    = defaultdict(int)
    by_cat     = defaultdict(int)
    by_proto   = defaultdict(int)
    by_method  = defaultdict(int)
    # Per-IP category breakdown
    ip_cats: dict[str, defaultdict] = defaultdict(lambda: defaultdict(int))
    # Alert events
    alerts: list[tuple] = []
    total = 0
    first_ts = last_ts = None

    with path.open("r", errors="replace") as fh:
        for line in fh:
            r = parse(line)
            if r is None:
                continue

            ts   = r.get("ts", "")
            src  = r.get("src", "")
            cat  = r.get("category", "uncategorized").strip()
            proto  = r.get("proto", "").upper()
            method = r.get("method", "").upper()
            host   = r.get("host", "")
            uri    = r.get("uri", "")

            # Filters
            if since  and not ts.startswith(since):      continue
            if filter_ip    and src != filter_ip:         continue
            if filter_proto and proto != filter_proto.upper(): continue
            if filter_cat   and cat != filter_cat:        continue

            total += 1
            if first_ts is None: first_ts = ts
            last_ts = ts

            by_ip[src]       += 1
            by_host[host]    += 1
            by_cat[cat]      += 1
            by_proto[proto]  += 1
            by_method[method]+= 1
            ip_cats[src][cat]+= 1

            if alert_cats and cat in alert_cats:
                alerts.append((ts, src, proto, method, cat, host, uri[:60]))

    if total == 0:
        print(f"{YELLOW}No matching log entries found.{RESET}")
        return

    max_cat = max(by_cat.values(), default=1)

    # ── Header ────────────────────────────────────────────────────────────────
    print(f"\n{BOLD}{'═'*64}{RESET}")
    print(f"{BOLD}  NetTap — Traffic Analysis Report{RESET}")
    print(f"{'═'*64}")
    print(f"  Log       : {log_path}")
    print(f"  Total     : {BOLD}{total:,}{RESET} events")
    print(f"  Unique IPs: {len(by_ip)}  |  Unique hosts: {len(by_host)}")
    print(f"  Period    : {first_ts}  →  {last_ts}")
    proto_str  = "  ".join(f"{k}:{BOLD}{v:,}{RESET}" for k,v in sorted(by_proto.items()))
    method_str = "  ".join(f"{k}:{BOLD}{v:,}{RESET}" for k,v in sorted(by_method.items()))
    print(f"  Protocols : {proto_str}")
    print(f"  Methods   : {method_str}")
    print(f"{'═'*64}")

    # ── Category breakdown ────────────────────────────────────────────────────
    print(f"\n{BOLD}{CYAN}Traffic by Category{RESET}")
    print("─" * 66)
    for cat, cnt in sorted(by_cat.items(), key=lambda x: -x[1]):
        pct   = 100 * cnt / total
        flag  = f" {RED}◄ ALERT{RESET}" if alert_cats and cat in alert_cats else ""
        b     = bar(cnt, max_cat, 28)
        label = f"{BOLD}{RED}{cat}{RESET}" if (alert_cats and cat in alert_cats) else cat
        print(f"  {label:<22s} {b} {cnt:>6,}  ({pct:4.1f}%){flag}")

    # ── Top IPs ───────────────────────────────────────────────────────────────
    top_ips = sorted(by_ip.items(), key=lambda x: -x[1])[:top]
    table(
        f"Top {top} Active IPs",
        ["IP Address", "Requests", "Top Category"],
        [18, 10, 22],
        [(ip, f"{cnt:,}",
          max(ip_cats[ip], key=ip_cats[ip].get, default="-"))
         for ip, cnt in top_ips],
        alert_cols=alert_cats,
    )

    # ── Top Hosts ─────────────────────────────────────────────────────────────
    top_hosts = sorted(by_host.items(), key=lambda x: -x[1])[:top]
    table(
        f"Top {top} Requested Hosts",
        ["Host", "Hits"],
        [52, 10],
        [(h, f"{c:,}") for h, c in top_hosts],
    )

    # ── Alerts ────────────────────────────────────────────────────────────────
    if alerts:
        recent = alerts[-min(30, len(alerts)):]
        print(f"\n{BOLD}{RED}⚠  Alert Events ({len(alerts)} total — last {len(recent)} shown){RESET}")
        print("─" * 100)
        hdr_fmt = f"  {{:<22}} {{:<16}} {{:<6}} {{:<8}} {{:<18}} {{:<30}}"
        print(BOLD + hdr_fmt.format("Timestamp", "Src IP",
                                    "Proto", "Method", "Category", "Host") + RESET)
        print("─" * 100)
        for ts, src, proto, method, cat, host, uri in recent:
            print(RED + hdr_fmt.format(ts, src, proto, method, cat, host) + RESET)
        print("─" * 100)
        # Per-IP alert summary
        ip_alert_counts: dict[str, int] = defaultdict(int)
        for _, src, _, _, cat, _, _ in alerts:
            ip_alert_counts[src] += 1
        print(f"\n{BOLD}Alert hits per IP:{RESET}")
        for ip, cnt in sorted(ip_alert_counts.items(), key=lambda x: -x[1])[:20]:
            top_cat = max(ip_cats[ip], key=ip_cats[ip].get, default="-")
            print(f"  {RED}{ip:<18}{RESET}  {cnt:>5} alerts   top-cat: {top_cat}")

    print()


# ── CLI ───────────────────────────────────────────────────────────────────────

def main() -> None:
    p = argparse.ArgumentParser(description="NetTap log analyser")
    p.add_argument("log_file",   nargs="?", default=DEFAULT_LOG)
    p.add_argument("--top",      type=int, default=15)
    p.add_argument("--since",    default=None,
                   help="ISO date/time prefix filter, e.g. '2024-06-01T09'")
    p.add_argument("--ip",       default=None, help="Filter by source IP")
    p.add_argument("--proto",    default=None, help="Filter by protocol (HTTP/HTTPS/DNS)")
    p.add_argument("--cat",      default=None, help="Filter by site category")
    p.add_argument("--json",     action="store_true", help="Parse JSON-format log")
    p.add_argument("--alert",    default=None,
                   help="Comma-separated alert categories, e.g. cheating_risk,vpn_proxy")
    args = p.parse_args()

    alert_cats = set(args.alert.split(",")) if args.alert else None
    analyse(
        args.log_file, top=args.top, since=args.since,
        filter_ip=args.ip, filter_proto=args.proto,
        filter_cat=args.cat, use_json=args.json,
        alert_cats=alert_cats,
    )


if __name__ == "__main__":
    main()
