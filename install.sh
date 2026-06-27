#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# NetTap Installer — run as root:  sudo bash install.sh
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'
info() { echo -e "${CYAN}[INFO]${RESET}  $*"; }
ok()   { echo -e "${GREEN}[OK]${RESET}    $*"; }
warn() { echo -e "${YELLOW}[WARN]${RESET}  $*"; }
die()  { echo -e "${RED}[ERR]${RESET}   $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Run as root: sudo bash install.sh"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="/opt/nettap"
CONFIG_DIR="/etc/nettap"
LOG_DIR="/var/log/nettap"

echo -e "${BOLD}╔════════════════════════════════════════╗${RESET}"
echo -e "${BOLD}║        NetTap Passive Tap Installer    ║${RESET}"
echo -e "${BOLD}╚════════════════════════════════════════╝${RESET}"
echo

# 1. Python check
info "Checking Python 3 …"
python3 --version &>/dev/null || { apt-get update -qq && apt-get install -y -qq python3; }
ok "$(python3 --version)"

# 2. Install files
info "Installing files to $INSTALL_DIR …"
mkdir -p "$INSTALL_DIR"
cp "$SCRIPT_DIR/nettap.py"      "$INSTALL_DIR/"
cp "$SCRIPT_DIR/log_viewer.py"  "$INSTALL_DIR/"
cp "$SCRIPT_DIR/README.md"      "$INSTALL_DIR/" 2>/dev/null || true
chmod 750 "$INSTALL_DIR/nettap.py" "$INSTALL_DIR/log_viewer.py"
ok "Files installed."

# 3. Config
info "Setting up config at $CONFIG_DIR …"
mkdir -p "$CONFIG_DIR"
if [[ -f "$CONFIG_DIR/nettap.env" ]]; then
    warn "Existing config found — backing up to nettap.env.bak"
    cp "$CONFIG_DIR/nettap.env" "$CONFIG_DIR/nettap.env.bak"
fi
cp "$SCRIPT_DIR/nettap.env" "$CONFIG_DIR/nettap.env"
chmod 640 "$CONFIG_DIR/nettap.env"
ok "Config installed at $CONFIG_DIR/nettap.env"

# 4. Log directory
info "Creating log directory $LOG_DIR …"
mkdir -p "$LOG_DIR"
chmod 750 "$LOG_DIR"
ok "Log directory ready."

# 5. Logrotate
info "Configuring logrotate …"
cat > /etc/logrotate.d/nettap <<'LOGROTATE'
/var/log/nettap/traffic.log {
    daily
    rotate 60
    compress
    delaycompress
    missingok
    notifempty
    create 640 root root
    postrotate
        systemctl kill -s HUP nettap.service 2>/dev/null || true
    endscript
}
LOGROTATE
ok "Logrotate: daily, 60-day retention."

# 6. Detect SPAN interface
IFACE=""
echo
echo "Available network interfaces:"
ip -o link show | awk -F': ' '{print "  " $2}'
echo
read -rp "Enter the interface connected to the SPAN/mirror port [eth0]: " IFACE
IFACE="${IFACE:-eth0}"
# Validate
if ! ip link show "$IFACE" &>/dev/null; then
    warn "Interface '$IFACE' not found — you can edit $CONFIG_DIR/nettap.env later."
else
    ok "Using interface: $IFACE"
    sed -i "s/^NETTAP_IFACE=.*/NETTAP_IFACE=$IFACE/" "$CONFIG_DIR/nettap.env"
fi

# 7. Systemd
info "Installing systemd service …"
cp "$SCRIPT_DIR/nettap.service" /etc/systemd/system/nettap.service
systemctl daemon-reload
systemctl enable nettap.service
ok "Service enabled."

# 8. Start
info "Starting NetTap …"
systemctl restart nettap.service
sleep 2
if systemctl is-active --quiet nettap.service; then
    ok "Service is RUNNING."
else
    warn "Service not active — check: journalctl -u nettap -n 50"
fi

echo
echo -e "${BOLD}Installation complete!${RESET}"
echo
echo "  Log file : ${CYAN}$LOG_DIR/traffic.log${RESET}"
echo "  Config   : ${CYAN}$CONFIG_DIR/nettap.env${RESET}"
echo "  Interface: ${CYAN}$IFACE${RESET} (promiscuous, read-only)"
echo
echo "Useful commands:"
echo "  sudo systemctl status nettap"
echo "  sudo tail -f $LOG_DIR/traffic.log"
echo "  sudo python3 $INSTALL_DIR/log_viewer.py"
echo "  sudo journalctl -u nettap -f"
echo
