"""
setup_bridge.py — IDS Bridge Setup (Final)
===========================================
Configures a transparent Layer-2 bridge on the Kali IDS machine.

WHAT THIS DOES:
    1. Creates br0 with eth1 only (eth0 is never touched)
    2. Sets eth1 and br0 to promiscuous mode
    3. Persists the bridge config to /etc/network/interfaces
       so it survives reboot automatically

TOPOLOGY:
    Attacker (192.168.10.10) ── VMnet2 ── Victim (192.168.10.20)
                                   |
                              IDS eth1 (promiscuous, no IP)
                              IDS eth0 (NAT internet, untouched)

RUN ONCE:
    sudo python3 setup_bridge.py

    After this, reboot and the bridge comes up automatically.
    You will never need to run this script again unless you
    reinstall the OS or reset network config.

AFTER RUNNING:
    sudo bash /home/kali/IDS_Project/scripts/block_os_traffic-ids.sh
    ping -c 3 8.8.8.8           (internet check)
    (from attacker) ping -c 3 192.168.10.20  (LAN check)
"""

import os
import time
import subprocess

def run(cmd):
    print(f"  ➤ {cmd}")
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if result.stdout.strip():
        print(f"    {result.stdout.strip()}")
    if result.returncode != 0 and result.stderr.strip():
        print(f"    [!] {result.stderr.strip()}")
    return result.returncode

def check(cmd):
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return result.returncode == 0, result.stdout.strip()

# ─────────────────────────────────────────────────────────────────
# PERSIST BRIDGE TO /etc/network/interfaces
# ─────────────────────────────────────────────────────────────────
INTERFACES_CONTENT = """\
source /etc/network/interfaces.d/*

# Loopback
auto lo
iface lo inet loopback

# Internet (NAT) — gets IP from VMware DHCP
auto eth0
iface eth0 inet dhcp

# LAN capture interface — no IP, promiscuous mode
auto eth1
iface eth1 inet manual
    up ip link set eth1 promisc on

# Transparent bridge — eth1 only, no IP on bridge
auto br0
iface br0 inet manual
    bridge_ports eth1
    bridge_stp off
    bridge_fd 0
    up ip link set br0 promisc on
"""

def write_interfaces():
    path = "/etc/network/interfaces"
    print(f"[*] Writing {path}...")

    # Backup existing
    backup = path + ".bak"
    ok, _ = check(f"test -f {path}")
    if ok:
        subprocess.run(f"cp {path} {backup}", shell=True)
        print(f"    Backup saved → {backup}")

    with open(path, "w") as f:
        f.write(INTERFACES_CONTENT)
    print(f"    ✅ {path} written")

# ─────────────────────────────────────────────────────────────────
# BRIDGE SETUP (for current session)
# ─────────────────────────────────────────────────────────────────
def setup_bridge():
    print()
    print("=" * 55)
    print("  IDS Bridge Setup (Final)")
    print("  br0 ← eth1 only | eth0 untouched")
    print("  Kali IDS — 192.168.10.50")
    print("=" * 55)
    print()

    # ── 1. Stop interfering services ─────────────────────────────
    print("[1] Stopping network managers...")
    run("systemctl stop NetworkManager   2>/dev/null")
    run("systemctl disable NetworkManager 2>/dev/null")
    run("systemctl stop systemd-networkd  2>/dev/null")
    run("systemctl disable systemd-networkd 2>/dev/null")
    print()

    # ── 2. Install bridge-utils if missing ───────────────────────
    print("[2] Checking bridge-utils...")
    ok, _ = check("which brctl")
    if not ok:
        print("    brctl not found — installing bridge-utils...")
        run("apt-get install -y bridge-utils")
    else:
        print("    ✅ brctl found")
    print()

    # ── 3. Tear down any existing bridge ─────────────────────────
    print("[3] Removing old bridge (if any)...")
    ok, _ = check("ip link show br0 2>/dev/null")
    if ok:
        run("ip link set br0 down")
        run("brctl delif br0 eth1 2>/dev/null")
        run("brctl delif br0 eth0 2>/dev/null")   # safety remove
        time.sleep(1)
        run("brctl delbr br0")
        print("    Old br0 removed")
    else:
        print("    (no existing br0 found)")
    print()

    # ── 4. Prepare eth1 ──────────────────────────────────────────
    print("[4] Preparing eth1...")
    run("ip link set eth1 down")
    run("ip addr flush dev eth1")
    run("ip link set eth1 up")
    run("ip link set eth1 promisc on")
    time.sleep(1)
    print()

    # ── 5. Create bridge ─────────────────────────────────────────
    print("[5] Creating br0 with eth1...")
    run("brctl addbr br0")
    run("brctl addif br0 eth1")
    run("brctl stp br0 off")
    run("brctl setfd br0 0")          # zero forward delay
    run("ip link set br0 up")
    run("ip link set br0 promisc on")
    time.sleep(1)
    print()

    # ── 6. IP forwarding ─────────────────────────────────────────
    print("[6] Enabling IP forwarding...")
    run("sysctl -w net.ipv4.ip_forward=1 -q")
    run("sysctl -w net.bridge.bridge-nf-call-iptables=0 -q 2>/dev/null || true")
    print()

    # ── 7. Persist to /etc/network/interfaces ────────────────────
    print("[7] Persisting bridge config to /etc/network/interfaces...")
    write_interfaces()
    print()

    # ── 8. Verify eth0 internet untouched ────────────────────────
    print("[8] Verifying eth0 internet...")
    _, eth0_addr = check("ip addr show eth0 | grep 'inet '")
    if eth0_addr:
        print(f"    ✅ eth0 IP: {eth0_addr.strip()}")
    else:
        print("    [!] eth0 has no IP yet — run: sudo dhcpcd eth0")
    print()

    # ── 9. Show final state ───────────────────────────────────────
    print("[9] Final state:")
    print()
    run("brctl show")
    print()
    run("ip link show br0")
    print()

    # ── 10. Summary ───────────────────────────────────────────────
    _, br_status  = check("ip link show br0 2>/dev/null")
    _, eth1_in_br = check("brctl show br0 2>/dev/null | grep eth1")
    _, eth0_in_br = check("brctl show br0 2>/dev/null | grep eth0")
    br_up = "UP" in br_status

    print("=" * 55)
    print(f"  {'✅' if br_up        else '❌'} br0 {'UP' if br_up else 'NOT UP'}")
    print(f"  {'✅' if eth1_in_br   else '❌'} eth1 {'in' if eth1_in_br else 'NOT in'} bridge")
    print(f"  {'✅' if not eth0_in_br else '❌'} eth0 {'OUT of' if not eth0_in_br else 'INCORRECTLY IN'} bridge")
    print()
    print("  Bridge config saved — will survive reboot.")
    print()
    print("  Next steps:")
    print("  1. sudo bash /home/kali/IDS_Project/scripts/block_os_traffic-ids.sh")
    print("  2. ping -c 3 8.8.8.8                     ← internet")
    print("  3. (from attacker) ping -c 3 192.168.10.20  ← LAN test")
    print("  4. sudo python3 /home/kali/IDS_Project/core/dd3.py -i eth1 --mode live")
    print("=" * 55)
    print()

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("[!] Run with sudo: sudo python3 setup_bridge.py")
        exit(1)
    setup_bridge()


