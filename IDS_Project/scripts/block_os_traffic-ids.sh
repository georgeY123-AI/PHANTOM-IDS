#!/bin/bash
# =============================================================================
# block_os_traffic-ids.sh — IDS Machine (Kali, 192.168.10.50)  [FIXED v2]
# =============================================================================
# FIX: Removed blanket "OUTPUT -o eth1 -j DROP" — it was blocking ping and
#      interfering with bridge forwarding. Now only specific noise protocols
#      are blocked. FORWARD chain is explicitly set to ACCEPT.
# =============================================================================

set -e
echo "[🔒] IDS machine — applying OS traffic filter (fixed)..."

# ── 1. Stop noisy services ───────────────────────────────────────
echo "[*] Disabling noisy background services..."
systemctl disable --now avahi-daemon                2>/dev/null || true
systemctl disable --now systemd-resolved            2>/dev/null || true
systemctl disable --now systemd-networkd-wait-online.service 2>/dev/null || true
systemctl disable --now apt-daily.timer             2>/dev/null || true
systemctl disable --now apt-daily-upgrade.timer     2>/dev/null || true

# ── 2. DNS ────────────────────────────────────────────────────────
echo "[*] Setting DNS..."
chattr -i /etc/resolv.conf 2>/dev/null || true
echo "nameserver 8.8.8.8" > /etc/resolv.conf

# ── 3. Flush all existing rules cleanly ──────────────────────────
echo "[*] Flushing iptables rules..."
iptables  -F OUTPUT
iptables  -F INPUT
iptables  -F FORWARD
ip6tables -F OUTPUT
ip6tables -F INPUT

# ── 4. Set permissive defaults ────────────────────────────────────
iptables -P OUTPUT  ACCEPT
iptables -P INPUT   ACCEPT
iptables -P FORWARD ACCEPT   # Bridge MUST forward freely between eth0/eth1

# ── 5. Block specific OS noise protocols only ─────────────────────
echo "[*] Blocking OS noise protocols..."
iptables -A OUTPUT -p udp --dport 5353 -j DROP   # mDNS
iptables -A OUTPUT -p udp --dport 5355 -j DROP   # LLMNR
iptables -A OUTPUT -p udp --dport 137  -j DROP   # NetBIOS name
iptables -A OUTPUT -p udp --dport 138  -j DROP   # NetBIOS datagram
iptables -A OUTPUT -p udp --dport 67   -j DROP   # DHCP server
iptables -A OUTPUT -p udp --dport 68   -j DROP   # DHCP client

# ── 6. IPv6 — block all ───────────────────────────────────────────
echo "[*] Blocking IPv6..."
ip6tables -P OUTPUT  DROP
ip6tables -P INPUT   DROP
ip6tables -P FORWARD DROP
ip6tables -A OUTPUT -o lo -j ACCEPT

# ── 7. Disable IPv6 kernel-wide ───────────────────────────────────
echo "[*] Disabling IPv6 system-wide..."
cat > /etc/sysctl.d/99-disable-ipv6.conf << 'EOF'
net.ipv6.conf.all.disable_ipv6     = 1
net.ipv6.conf.default.disable_ipv6 = 1
net.ipv6.conf.lo.disable_ipv6      = 1
EOF
sysctl --system -q

# ── 8. Verify bridge and connectivity ─────────────────────────────
echo "[*] Checking bridge status..."
if ip link show br0 2>/dev/null | grep -q "UP"; then
    echo "[✓] br0 bridge is UP"
else
    echo "[!] WARNING: br0 not found — run setup_bridge.py first"
fi

echo ""
echo "[✅] IDS traffic filter applied."
echo "     eth0 (internet)  : OPEN"
echo "     eth1 (LAN)       : OPEN for bridge forwarding"
echo "     br0  (bridge)    : FORWARD ACCEPT"
echo "     OS noise         : BLOCKED (mDNS, NetBIOS, DHCP)"
echo "     IPv6             : DISABLED"
echo ""
echo "ping -c 3 8.8.8.8 #internet works"
echo "brctl show #should show br0 with eth1"
echo "ip addr show eth0    # should have 172.16.x.x"

