"""
frag_analyzer.py — Phase 7: IP Fragmentation Analysis
=======================================================
IDS/IPS Project · /home/kali/IDS_Project/detection/frag_analyzer.py

PURPOSE:
    Detect IP fragmentation attacks:
      1. FRAG_TINY:      Non-last fragment too small to carry a TCP header
                          (classic tiny-fragment evasion)
      2. FRAG_OVERLAP:   Overlapping fragment offsets (Teardrop attack,
                          evasion via different OS reassembly policies)
      3. FRAG_EXCESSIVE: Too many fragments for one ip_id in time window
                          (fragmentation bomb)
      4. FRAG_FLOOD:     Registry at capacity — memory exhaustion attempt
                          (attacker flooding unique ip_ids)
      5. FRAG_TIMEOUT:   Incomplete reassembly expired — attacker sent
                          first fragment but never completed (fills victim
                          reassembly buffer)
      6. FRAG_RATE:      Per-source fragment rate exceeds threshold
                          (one source generating abnormal fragment volume)

DEPENDS ON:
    detection/sliding_window.py  (Phase 6 — SlidingWindow for per-source rate)

INTEGRATION POINT:
    Called from dd3.py capture_packets() handler on every IP packet
    BEFORE flow extraction. Fragment analysis runs on the raw packet;
    clean packets continue to flow sharding.

    packet → frag_analyzer.analyze_packet(pkt) → alert?
           → flow key extraction + sharding (continues regardless)

CONFIG (from config/ids_config.yaml, section: frag_analyzer):
    max_fragments_per_id:  100    # fragments per ip_id before FRAG_EXCESSIVE
    overlap_detection:     true   # Teardrop / overlapping fragment detection
    fragment_timeout:      60     # seconds before incomplete reassembly alert
    excessive_window:      30     # time window for FRAG_EXCESSIVE counting
    max_registry_entries:  10000  # registry cap (prevents memory exhaustion)
    interface:             eth1   # capture interface (for MTU auto-detection)
    src_rate_threshold:    50     # fragments/window from one source → alert
    src_rate_window:       60     # seconds — per-source rate window
    cooldown_sec:          10     # seconds between repeated alerts per key
    cleanup_interval:      50     # run registry cleanup every N packets

    # min_fragment_size: auto-derived from MTU if not set
    # Uncomment to override: min_fragment_size: 75

ALERT STRUCTURE (consistent with syn_detector.py / ack_detector.py):
    {
        'type':       'FRAG',
        'subtype':    'FRAG_TINY' | 'FRAG_OVERLAP' | 'FRAG_EXCESSIVE' |
                      'FRAG_FLOOD' | 'FRAG_TIMEOUT' | 'FRAG_RATE',
        'src_ip':     str,
        'dst_ip':     str,
        'ip_id':      int,
        'value':      float,         # the measured metric
        'threshold':  float,         # the threshold exceeded
        'severity':   'CRITICAL' | 'HIGH' | 'MEDIUM',
        'timestamp':  float,
        'details':    str,           # human-readable description
        'mf_flag':    bool,          # More Fragments flag
        'frag_offset': int,          # fragment offset
        'frag_size':  int,           # payload size of this fragment
    }
"""

import os
import sys
import time
import fcntl
import struct
import socket
import logging
import threading
import yaml
from collections import defaultdict

from scapy.layers.inet import IP

from detection.sliding_window import SlidingWindow

logger = logging.getLogger('ids.frag_analyzer')


# ══════════════════════════════════════════════════════════════════════
# 1. CONFIGURATION
# ══════════════════════════════════════════════════════════════════════

DEFAULT_FRAG_CONFIG = {
    'max_fragments_per_id': 100,
    'overlap_detection':    True,
    'fragment_timeout':     60,
    'excessive_window':     30,
    'max_registry_entries': 10000,
    'interface':            'eth1',
    'src_rate_threshold':   50,
    'src_rate_window':      60,
    'cooldown_sec':         10,
    'cleanup_interval':     50,
    # min_fragment_size: auto-derived from MTU if not explicitly set
}


def load_frag_config(config_path: str) -> dict:
    """
    Load frag_analyzer section from the unified ids_config.yaml.
    Falls back to DEFAULT_FRAG_CONFIG for any missing key.
    """
    cfg = dict(DEFAULT_FRAG_CONFIG)

    if not os.path.exists(config_path):
        logger.warning(f'[FRAG] Config not found: {config_path} — using defaults')
        return cfg

    try:
        with open(config_path, 'r') as f:
            data = yaml.safe_load(f) or {}

        # Support both flat config (standalone) and nested (unified)
        frag_section = data.get('frag_analyzer', data)
        cfg.update({k: v for k, v in frag_section.items() if k in DEFAULT_FRAG_CONFIG})
        logger.info(f'[FRAG] Config loaded from {config_path}')
    except Exception as e:
        logger.error(f'[FRAG] Error loading config: {e} — using defaults')

    return cfg


def _user_set_min_frag_size(config_path: str) -> bool:
    """Check if the user explicitly set min_fragment_size in config."""
    if not os.path.exists(config_path):
        return False
    try:
        with open(config_path, 'r') as f:
            data = yaml.safe_load(f) or {}
        section = data.get('frag_analyzer', data)
        return 'min_fragment_size' in section
    except Exception:
        return False


# ══════════════════════════════════════════════════════════════════════
# 2. MTU DETECTION (Linux)
# ══════════════════════════════════════════════════════════════════════

SIOCGIFMTU = 0x8921  # Linux ioctl code for MTU query


def get_interface_mtu(iface: str) -> int:
    """
    Query the kernel for the MTU of a network interface via ioctl.
    Returns the MTU integer (e.g. 1500 for standard Ethernet).
    Falls back to 1500 if the query fails.

    Why this matters:
      min_fragment_size is derived from MTU.
      Standard Ethernet MTU = 1500 → max payload per fragment = 1480.
      A non-last fragment carrying < MTU//20 bytes of payload
      cannot hold a meaningful TCP header and is always suspicious.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        ifreq = struct.pack('16sH', iface.encode()[:15], 0) + b'\x00' * 14
        result = fcntl.ioctl(sock.fileno(), SIOCGIFMTU, ifreq)
        mtu = struct.unpack('16sH', result[:18])[1]
        sock.close()
        logger.info(f'[FRAG] Interface {iface}: MTU = {mtu} bytes')
        return mtu
    except Exception as e:
        logger.warning(f'[FRAG] Cannot query MTU for {iface}: {e} — default 1500')
        return 1500


def mtu_to_min_frag_size(mtu: int) -> int:
    """
    Derive minimum suspicious fragment payload size from MTU.

    Examples:
      MTU 1500  → max(64, 75)  = 75 bytes
      MTU 9000  → max(64, 450) = 450 bytes  (jumbo frames)
      MTU 576   → max(64, 28)  = 64 bytes   (minimum path MTU)
    """
    derived = mtu // 20
    threshold = max(64, derived)
    logger.info(f'[FRAG] Derived min_fragment_size = {threshold}B '
                f'(MTU {mtu} // 20 = {derived}, floor 64)')
    return threshold


# ══════════════════════════════════════════════════════════════════════
# 3. FRAGMENT ANALYZER CLASS
# ══════════════════════════════════════════════════════════════════════

class FragmentAnalyzer:
    """
    IP fragmentation attack detector.

    Packet flow:
        Every IP packet → analyze_packet(pkt)
        Non-fragments return None immediately.
        Fragments are checked against 6 detection methods.
        Returns an alert dict or None.
    """

    def __init__(self, config_path: str = None):
        """
        Args:
            config_path: Path to ids_config.yaml (unified) or
                         standalone frag config. If None, uses
                         /home/kali/IDS_Project/config/ids_config.yaml
        """
        if config_path is None:
            config_path = '/home/kali/IDS_Project/config/ids_config.yaml'

        self.cfg = load_frag_config(config_path)

        # ── MTU-aware minimum fragment size ───────────────────────
        if _user_set_min_frag_size(config_path):
            self.min_fragment_size = self.cfg.get('min_fragment_size', 64)
            logger.info(f'[FRAG] min_fragment_size = {self.min_fragment_size}B '
                        f'(from config)')
        else:
            mtu = get_interface_mtu(self.cfg['interface'])
            self.min_fragment_size = mtu_to_min_frag_size(mtu)

        # ── Thresholds ────────────────────────────────────────────
        self.max_fragments_per_id = self.cfg['max_fragments_per_id']
        self.overlap_detection    = self.cfg['overlap_detection']
        self.fragment_timeout     = self.cfg['fragment_timeout']
        self.excessive_window     = self.cfg['excessive_window']
        self.max_registry_entries = self.cfg['max_registry_entries']
        self.src_rate_threshold   = self.cfg['src_rate_threshold']
        self.cooldown_sec         = self.cfg['cooldown_sec']
        self.cleanup_interval     = self.cfg['cleanup_interval']

        # ── Fragment Registry ─────────────────────────────────────
        # Key:   (src_ip, dst_ip, ip_id)
        # Value: {'ranges': [(start,end),...], 'count': int,
        #         'first_seen': float, 'last_seen': float,
        #         'completed': bool}
        self._registry = {}
        self._lock     = threading.Lock()

        # ── Per-source fragment rate (Phase 6 integration) ────────
        self._src_rate = SlidingWindow(self.cfg['src_rate_window'])

        # ── Per-ip_id fragment counter (O(1) FRAG_EXCESSIVE) ─────
        # Replaces the old O(n) registry scan
        self._id_counts = defaultdict(int)  # ip_id → count in window

        # ── Alert Cooldown ────────────────────────────────────────
        self._last_alert   = {}  # (subtype, key) → timestamp
        self._cooldown_lock = threading.Lock()

        # ── Counters ──────────────────────────────────────────────
        self._total_fragments = 0
        self._alert_count     = 0
        self._packets_since_cleanup = 0

        logger.info(
            f'[FRAG] Analyzer ready | min_frag={self.min_fragment_size}B | '
            f'max_per_id={self.max_fragments_per_id} | '
            f'timeout={self.fragment_timeout}s | '
            f'registry_cap={self.max_registry_entries} | '
            f'src_rate={self.src_rate_threshold}/window'
        )

    # ══════════════════════════════════════════════════════════════
    # MAIN ENTRY POINT
    # ══════════════════════════════════════════════════════════════

    def analyze_packet(self, pkt) -> dict | None:
        """
        Analyze an IP packet for fragmentation attacks.

        Args:
            pkt: Scapy packet object.

        Returns:
            Alert dict if attack detected, None if clean.
        """
        if IP not in pkt:
            return None

        ip          = pkt[IP]
        mf          = bool(ip.flags.MF)
        frag_offset = ip.frag
        ip_id       = ip.id
        src         = ip.src
        dst         = ip.dst
        now         = time.time()

        # Gate: not a fragment at all (MF=0 and offset=0 = complete packet)
        if not mf and frag_offset == 0:
            return None

        # It's a fragment — process under lock
        with self._lock:
            self._total_fragments += 1
            self._packets_since_cleanup += 1

            # ── Periodic cleanup (every N packets, not every packet) ──
            if self._packets_since_cleanup >= self.cleanup_interval:
                self._cleanup_timeouts(now)
                self._packets_since_cleanup = 0

            payload_size = ip.len - (ip.ihl * 4)
            key = (src, dst, ip_id)

            # ── Check 0: FRAG_FLOOD (memory exhaustion guard) ─────
            # If registry is at capacity and this is a NEW key,
            # the attacker is flooding unique ip_ids to exhaust RAM.
            if key not in self._registry and len(self._registry) >= self.max_registry_entries:
                return self._make_alert(
                    subtype='FRAG_FLOOD',
                    src=src, dst=dst, ip_id=ip_id,
                    frag_offset=frag_offset, mf=mf,
                    frag_size=payload_size,
                    value=len(self._registry),
                    threshold=self.max_registry_entries,
                    severity='CRITICAL',
                    timestamp=now,
                    details=(f'Fragment registry full ({self.max_registry_entries} entries). '
                             f'New ip_id={ip_id} from {src} rejected — '
                             f'possible memory exhaustion attack')
                )

            # ── Get or create registry entry ──────────────────────
            if key not in self._registry:
                self._registry[key] = {
                    'ranges':    [],
                    'count':     0,
                    'first_seen': now,
                    'last_seen':  now,
                    'completed': False,
                }
            entry = self._registry[key]
            entry['last_seen'] = now

            # ── Check 1: FRAG_TINY ───────────────────────────────
            # Non-last fragment with payload too small for a TCP header.
            # Last fragments (MF=0) can legitimately be small.
            if mf and payload_size < self.min_fragment_size:
                return self._make_alert(
                    subtype='FRAG_TINY',
                    src=src, dst=dst, ip_id=ip_id,
                    frag_offset=frag_offset, mf=mf,
                    frag_size=payload_size,
                    value=payload_size,
                    threshold=self.min_fragment_size,
                    severity='HIGH',
                    timestamp=now,
                    details=(f'Tiny fragment from {src}: {payload_size}B payload '
                             f'(min={self.min_fragment_size}B). '
                             f'ip_id={ip_id} offset={frag_offset}. '
                             f'Cannot carry TCP header — evasion attempt')
                )

            # ── Check 2: FRAG_OVERLAP (Teardrop) ─────────────────
            # Overlapping offsets crash older kernels and can evade
            # signature matching (different OSes reassemble differently).
            if self.overlap_detection:
                start = frag_offset * 8
                end   = start + payload_size
                for (prev_start, prev_end) in entry['ranges']:
                    if start < prev_end and end > prev_start:
                        overlap_bytes = min(end, prev_end) - max(start, prev_start)
                        return self._make_alert(
                            subtype='FRAG_OVERLAP',
                            src=src, dst=dst, ip_id=ip_id,
                            frag_offset=frag_offset, mf=mf,
                            frag_size=payload_size,
                            value=overlap_bytes,
                            threshold=0,
                            severity='HIGH',
                            timestamp=now,
                            details=(f'Overlapping fragment from {src}: '
                                     f'offset={frag_offset} size={payload_size}B '
                                     f'overlaps {overlap_bytes}B with existing range '
                                     f'[{prev_start}:{prev_end}]. '
                                     f'ip_id={ip_id} — Teardrop/evasion attack')
                        )

            # ── Check 3: FRAG_EXCESSIVE ──────────────────────────
            # Too many fragments for this ip_id.
            # Uses O(1) per-entry counter instead of O(n) registry scan.
            entry['count'] += 1
            if entry['count'] > self.max_fragments_per_id:
                return self._make_alert(
                    subtype='FRAG_EXCESSIVE',
                    src=src, dst=dst, ip_id=ip_id,
                    frag_offset=frag_offset, mf=mf,
                    frag_size=payload_size,
                    value=entry['count'],
                    threshold=self.max_fragments_per_id,
                    severity='MEDIUM',
                    timestamp=now,
                    details=(f'Excessive fragments from {src}: '
                             f'{entry["count"]} fragments for ip_id={ip_id} '
                             f'(max={self.max_fragments_per_id}). '
                             f'Possible fragmentation bomb')
                )

            # ── Check 4: FRAG_RATE (per-source) ──────────────────
            # Uses Phase 6 SlidingWindow for efficient per-source tracking.
            src_count = self._src_rate.add(src, now)
            if src_count >= self.src_rate_threshold:
                alert = self._make_alert(
                    subtype='FRAG_RATE',
                    src=src, dst=dst, ip_id=ip_id,
                    frag_offset=frag_offset, mf=mf,
                    frag_size=payload_size,
                    value=src_count,
                    threshold=self.src_rate_threshold,
                    severity='HIGH',
                    timestamp=now,
                    details=(f'High fragment rate from {src}: '
                             f'{src_count} fragments in '
                             f'{self.cfg["src_rate_window"]}s window '
                             f'(threshold: {self.src_rate_threshold})')
                )
                if alert:
                    return alert

            # ── Update registry (clean fragment) ──────────────────
            start = frag_offset * 8
            end   = start + payload_size
            entry['ranges'].append((start, end))
            if not mf:
                entry['completed'] = True

            return None  # clean

    # ══════════════════════════════════════════════════════════════
    # PUBLIC API
    # ══════════════════════════════════════════════════════════════

    def get_stats(self) -> dict:
        """Return diagnostic stats for monitoring/dashboard."""
        with self._lock:
            return {
                'total_fragments':  self._total_fragments,
                'alerts':           self._alert_count,
                'active_ip_ids':    len(self._registry),
                'registry_cap':     self.max_registry_entries,
                'registry_usage_%': round(
                    len(self._registry) / self.max_registry_entries * 100, 1
                ) if self.max_registry_entries > 0 else 0,
                'src_rate_window':  self._src_rate.get_stats(),
            }

    def top_frag_sources(self, n: int = 10) -> list:
        """Return top N source IPs by fragment count (for dashboard)."""
        return self._src_rate.top_keys(n)

    def reset(self):
        """Reset all state."""
        with self._lock:
            self._registry.clear()
            self._id_counts.clear()
            self._total_fragments = 0
            self._alert_count = 0
            self._packets_since_cleanup = 0
        self._src_rate.reset()
        with self._cooldown_lock:
            self._last_alert.clear()

    # ══════════════════════════════════════════════════════════════
    # INTERNAL HELPERS
    # ══════════════════════════════════════════════════════════════

    def _make_alert(self, subtype: str, src: str, dst: str, ip_id: int,
                    frag_offset: int, mf: bool, frag_size: int,
                    value: float, threshold: float, severity: str,
                    timestamp: float, details: str) -> dict | None:
        """
        Create an alert dict if not in cooldown.
        Returns None if the same alert was raised recently.
        """
        # Cooldown check — prevent log flooding
        cooldown_key = (subtype, src)
        with self._cooldown_lock:
            last = self._last_alert.get(cooldown_key, 0.0)
            if timestamp - last < self.cooldown_sec:
                return None
            self._last_alert[cooldown_key] = timestamp

        self._alert_count += 1

        logger.warning(f'[FRAG][{subtype}] {details}')

        return {
            'type':        'FRAG',
            'subtype':     subtype,
            'src_ip':      src,
            'dst_ip':      dst,
            'ip_id':       ip_id,
            'frag_offset': frag_offset,
            'frag_size':   frag_size,
            'mf_flag':     mf,
            'value':       value,
            'threshold':   threshold,
            'severity':    severity,
            'timestamp':   timestamp,
            'details':     details,
        }

    def _cleanup_timeouts(self, now: float):
        """
        Remove stale entries from the registry.
        Called every `cleanup_interval` packets (not every packet).

        Incomplete reassemblies that have timed out generate a
        FRAG_TIMEOUT alert before deletion.
        """
        cutoff  = now - self.fragment_timeout
        to_drop = []
        timeout_alerts = []

        for key, entry in self._registry.items():
            if entry['first_seen'] < cutoff:
                if not entry['completed'] and entry['count'] > 0:
                    # Incomplete reassembly — suspicious
                    timeout_alerts.append({
                        'src': key[0],
                        'dst': key[1],
                        'ip_id': key[2],
                        'count': entry['count'],
                    })
                to_drop.append(key)

        for key in to_drop:
            del self._registry[key]

        # Log timeout alerts (outside the main analysis path to avoid
        # blocking the packet processing loop)
        for ta in timeout_alerts:
            logger.warning(
                f'[FRAG][FRAG_TIMEOUT] Incomplete reassembly expired: '
                f'src={ta["src"]} dst={ta["dst"]} '
                f'ip_id={ta["ip_id"]} fragments={ta["count"]} '
                f'(timeout={self.fragment_timeout}s)'
            )


# ══════════════════════════════════════════════════════════════════════
# 4. STANDALONE DEPLOYMENT (optional — for testing without dd3.py)
# ══════════════════════════════════════════════════════════════════════

def run_standalone(config_path: str = None):
    """
    Standalone entry point for testing the fragment analyzer
    without the full IDS pipeline.

    Usage:
        sudo python3 -m detection.frag_analyzer [config_path]

    Two modes controlled by config:
      mode.current_mode: ids  → alert only (scapy sniff)
      mode.current_mode: ips  → alert + drop (NFQUEUE)
                                requires: sudo iptables -I FORWARD -j NFQUEUE --queue-num 1
    """
    if config_path is None:
        config_path = '/home/kali/IDS_Project/config/ids_config.yaml'

    # Set up basic logging for standalone mode
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s',
        handlers=[logging.StreamHandler()]
    )

    fa = FragmentAnalyzer(config_path)

    # Read mode from unified config
    use_ips = False
    nfqueue_num = 1
    interface = fa.cfg.get('interface', 'eth1')
    try:
        with open(config_path, 'r') as f:
            data = yaml.safe_load(f) or {}
        use_ips = data.get('mode', {}).get('current_mode', 'ids') == 'ips'
        nfqueue_num = data.get('frag_analyzer', {}).get('nfqueue_num', 1)
        interface = data.get('frag_analyzer', {}).get('interface',
                   data.get('network', {}).get('capture_interface', 'eth1'))
    except Exception:
        pass

    def handle_alert(alert):
        sev_color = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡'}
        icon = sev_color.get(alert['severity'], '⚪')
        print(f"{icon} [{alert['subtype']:20s}] "
              f"{alert['src_ip']:>15s} → {alert['dst_ip']:<15s} | "
              f"ip_id={alert['ip_id']:<6} size={alert['frag_size']:<5} | "
              f"severity={alert['severity']}")

    # ── IDS mode: passive sniffing ────────────────────────────────
    if not use_ips:
        from scapy.all import sniff

        def packet_handler(pkt):
            alert = fa.analyze_packet(pkt)
            if alert:
                handle_alert(alert)

        print(f'[FRAG] Standalone IDS mode — sniffing on {interface}')
        print(f'[FRAG] Press Ctrl+C to stop')
        sniff(iface=interface, filter='ip', prn=packet_handler, store=False)

    # ── IPS mode: NFQUEUE (inspect + ACCEPT/DROP) ─────────────────
    else:
        try:
            import netfilterqueue
        except ImportError:
            sys.exit('[FRAG] pip install netfilterqueue --break-system-packages')

        def nfq_callback(pkt):
            from scapy.layers.inet import IP as ScapyIP
            scapy_pkt = ScapyIP(pkt.get_payload())
            alert = fa.analyze_packet(scapy_pkt)
            if alert:
                handle_alert(alert)
                pkt.drop()
            else:
                pkt.accept()

        q = netfilterqueue.NetfilterQueue()
        q.bind(nfqueue_num, nfq_callback)
        print(f'[FRAG] Standalone IPS mode — NFQUEUE {nfqueue_num}')
        print(f'[FRAG] Press Ctrl+C to stop')
        try:
            q.run()
        except KeyboardInterrupt:
            print('\n[FRAG] Stopped.')
        finally:
            q.unbind()


# ══════════════════════════════════════════════════════════════════════
# ENTRY POINT
# ══════════════════════════════════════════════════════════════════════

if __name__ == '__main__':
    cfg = sys.argv[1] if len(sys.argv) > 1 else None
    run_standalone(cfg)
