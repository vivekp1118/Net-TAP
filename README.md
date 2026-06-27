# NetTap — Passive Network Traffic Logger

A **zero-footprint** packet tap that sits on a switch SPAN/mirror port,
captures all traffic, and logs which machine visited which site.

**Does NOT:**
- Send any packets
- Require client configuration
- Act as a proxy or gateway
- Affect network performance

**Does:**
- Read every Ethernet frame on the SPAN port
- Extract HTTP requests, HTTPS hostnames (via TLS SNI), and DNS queries
- Log them to a rotating file with site categories
- Flag suspicious traffic (VPNs, cheating sites, AI tools, etc.)

---

## Network topology

```
┌─────────────────────────────────────────────────────────┐
│                   EXAM HALL (~400 PCs)                  │
│   PC1   PC2   PC3  ...  PC400                           │
│    │     │     │           │                            │
│    └─────┴──┬──┴───────────┘                           │
│             │  ALL traffic                              │
│          ┌──▼──────────┐                               │
│          │   SWITCH    │  ← SPAN/mirror port enabled   │
│          └──────┬───┬──┘                               │
│                 │   └──────────────────────────┐        │
│              (normal                     (mirror│        │
│               uplink)                    port) │        │
│                 │                              │        │
│                 ▼                              ▼        │
│           Internet / LAN              ┌────────────┐   │
│                                       │  NetTap PC │   │
│                                       │  (this SW) │   │
│                                       │ reads only │   │
│                                       └────────────┘   │
└─────────────────────────────────────────────────────────┘
```

The NetTap machine has **two NICs**:
- `eth0` — management / SSH access (optional, can be wireless)
- `eth1` — connected to SPAN port (this is `NETTAP_IFACE`)

---

## SPAN / mirror port setup

### Cisco IOS
```
conf t
monitor session 1 source vlan 10           ! or: interface GigabitEthernet 0/1 - 0/24
monitor session 1 destination interface GigabitEthernet 0/0/1
end
```

### Cisco Catalyst (Web GUI)
`Admin → Diagnostics → Port Mirror` — set source = all exam ports, destination = tap port.

### HP / Aruba ProCurve
```
mirror 1 port 24              ! port 24 = tap NIC
vlan 10 mirror 1
```

### TP-Link / Unmanaged switch
Use a **network TAP** device (e.g. Dualcomm, Netoptics) between the uplink and the
switch instead of a SPAN port — plug the monitor port into the NetTap NIC.

### Ubiquiti UniFi
`Devices → Switch → Ports → Edit → Mirror` — pick source ports → destination = tap port.

---

## Installation

```bash
# On the NetTap machine (root required)
git clone / copy files to /tmp/nettap/
cd /tmp/nettap
sudo bash install.sh
```

The installer will:
1. Copy files to `/opt/nettap/`
2. Ask which interface is the SPAN port
3. Create `/var/log/nettap/traffic.log`
4. Configure logrotate (daily, 60 days)
5. Install and start the systemd service

---

## Configuration

Edit `/etc/nettap/nettap.env`, then `sudo systemctl restart nettap`.

```bash
NETTAP_IFACE=eth1            # NIC on SPAN port
NETTAP_LOG_FILE=/var/log/nettap/traffic.log
NETTAP_LOG_LEVEL=INFO
NETTAP_LOG_FORMAT=text       # or: json
NETTAP_WORKERS=4
```

---

## Log formats

### Text (default) — pipe-delimited

```
2024-06-15T10:05:01Z | 10.0.1.42  → 8.8.8.8        | DNS   | QUERY    | search_engine     | google.com        | dns://google.com
2024-06-15T10:05:02Z | 10.0.1.42  → 142.250.80.36   | HTTPS | CONNECT  | search_engine     | www.google.com    | https://www.google.com
2024-06-15T10:05:10Z | 10.0.1.55  → 104.18.25.80    | HTTP  | GET      | cheating_risk     | www.chegg.com     | /homework-help/questions-and-answers/
2024-06-15T10:05:15Z | 10.0.1.77  → 104.22.33.150   | HTTPS | CONNECT  | vpn_proxy         | nordvpn.com       | https://nordvpn.com
2024-06-15T10:05:20Z | 10.0.1.33  → 104.18.7.12     | HTTPS | CONNECT  | ai_tools          | chat.openai.com   | https://chat.openai.com
```

Fields: `timestamp | src_ip → dst_ip | proto | method | category | host | uri`

### JSON (one object per line)

```json
{"ts":"2024-06-15T10:05:01Z","proto":"DNS","src":"10.0.1.42","dst":"8.8.8.8","host":"google.com","uri":"dns://google.com","method":"QUERY","category":"search_engine","ua":""}
```

---

## What gets captured

| Protocol | Port | What we log |
|---|---|---|
| **HTTP** | TCP/80 | Full method, Host header, URI path, User-Agent |
| **HTTPS** | TCP/443 | TLS SNI hostname (from unencrypted ClientHello) |
| **DNS** | UDP/53 | Every domain name queried (catches *all* lookups) |

> **HTTPS payload** stays encrypted — only the server hostname is visible (SNI).
> DNS is the most comprehensive source: every site visited triggers a DNS lookup first.

---

## Site categories (exam-relevant)

| Category | What it flags |
|---|---|
| `cheating_risk` | Chegg, CourseHero, Quizlet, Brainly, WolframAlpha, Photomath |
| `ai_tools` | ChatGPT, Claude, Gemini, Copilot, Perplexity |
| `vpn_proxy` | NordVPN, ExpressVPN, Tor, ProtonVPN, Ultrasurf |
| `social_media` | Facebook, Twitter/X, Instagram, Discord, WhatsApp |
| `streaming` | YouTube, Netflix, Spotify |
| `cloud_storage` | Google Drive, Dropbox, OneDrive, WeTransfer |
| `email` | Gmail, Outlook, Yahoo Mail |
| `search_engine` | Google, Bing, DuckDuckGo |
| `gaming` | Steam, Epic Games, Roblox |

---

## Log viewer

```bash
# Summary of all traffic
python3 /opt/nettap/log_viewer.py

# Exam integrity report — alert on risky categories
python3 /opt/nettap/log_viewer.py \
    --alert cheating_risk,ai_tools,vpn_proxy

# Drill into a single student IP
python3 /opt/nettap/log_viewer.py --ip 10.0.1.55

# DNS traffic only
python3 /opt/nettap/log_viewer.py --proto DNS

# Show only cheating-risk hits
python3 /opt/nettap/log_viewer.py --cat cheating_risk

# Filter by time window (exam was 09:00–12:00)
python3 /opt/nettap/log_viewer.py --since 2024-06-15T09 --top 20
```

---

## Service management

```bash
sudo systemctl status  nettap
sudo systemctl restart nettap   # after config change
sudo journalctl -u nettap -f    # live service logs
sudo tail -f /var/log/nettap/traffic.log
```

---

## File structure

```
/opt/nettap/
├── nettap.py         ← tap engine (raw socket, pure Python 3, no deps)
├── log_viewer.py     ← analyser
└── README.md

/etc/nettap/
└── nettap.env        ← config (edit this)

/var/log/nettap/
└── traffic.log       ← rotating log (20 MB × 20 files = 400 MB max)

/etc/systemd/system/
└── nettap.service

/etc/logrotate.d/
└── nettap
```

---

## Performance notes for 400 clients

- Raw AF_PACKET socket on Linux handles >100k pps easily on any modern NIC.
- Default 4 worker threads is fine for exam browsing traffic (~2–5 Mbps aggregate).
- Queue size 20,000 packets prevents RAM spikes; drops are counted and logged.
- Each log line is ~150 bytes; 400 students × 1 req/sec × 3 hrs ≈ 6.5 MB log.
