"""
ack_detector.py — Phase 5: ACK Attack Detection
==================================================
IDS/IPS Project · /home/kali/IDS_Project/detection/ack_detector.py

PURPOSE:
    Detect ACK-based attacks using three complementary methods:
      1. ACK Flood:        Massive ACK stream from one source
                           (server wastes CPU generating RSTs)
      2. Stealth ACK Scan: ACK packets to multiple ports to map
                           firewall rules (open port → no reply,
                           filtered port → ICMP or RST)
      3. Flag Anomaly:     Invalid TCP flag combinations that indicate
                           evasion or OS fingerprinting
                           (SYN+FIN, SYN+RST, all-flags, null-flags)

DEPENDS ON:
    detection/sliding_window.py  (Phase 6 — SlidingWindow)

INTEGRATION POINT:
    Called from dd3.py capture_packets() handler on every TCP packet.
    Alert dicts are forwarded to:
      - prevention/ips_blocker.py  (auto-block in IPS mode)
      - logging_module/forensic_logger.py  (Phase 2 — your implementation)
      - dashboard/app.py  (real-time display)

CONFIG (from config/ids_config.yaml, section: ack_detector):
    window_sec:           5       # sliding window size (seconds)
    ack_rate_threshold:   500     # ACKs/window from one src before alert
    scan_port_threshold:  15      # unique ports ACK'd by one src before alert
    scan_window_sec:      10      # window for ACK scan port counting
    flag_anomaly_enabled: true    # enable/disable flag anomaly scoring
    cooldown_sec:         10      # seconds between repeated alerts for same key

TCP FLAG REFERENCE:
    FIN = 0x01    SYN = 0x02    RST = 0x04    PSH = 0x08
    ACK = 0x10    URG = 0x20    ECE = 0x40    CWR = 0x80

ALERT STRUCTURE:
    {
        'type':       'ACK_ATTACK',
        'subtype':    'ACK_FLOOD' | 'ACK_SCAN' | 'FLAG_ANOMALY',
        'src_ip':     str,
        'dst_ip':     str | None,
        'dst_port':   int | None,
        'value':      float,
        'threshold':  float,
        'severity':   'CRITICAL' | 'HIGH' | 'MEDIUM',
        'timestamp':  float,
        'details':    str,
        'flags':      str,          # human-readable flag string (e.g., 'SYN+FIN')
    }
"""

import time
import logging
from collections import defaultdict
from threading import Lock

from detection.sliding_window import SlidingWindow

logger = logging.getLogger('ids.ack_detector')


# ══════════════════════════════════════════════════════════════════════
# TCP FLAG CONSTANTS AND HELPERS
# ══════════════════════════════════════════════════════════════════════

# Bitmask values
FIN = 0x01
SYN = 0x02
RST = 0x04
PSH = 0x08
ACK = 0x10
URG = 0x20
ECE = 0x40
CWR = 0x80

# Human-readable flag names
FLAG_NAMES = {
    FIN: 'FIN', SYN: 'SYN', RST: 'RST', PSH: 'PSH',
    ACK: 'ACK', URG: 'URG', ECE: 'ECE', CWR: 'CWR',
}

# ── Suspicious flag combinations ─────────────────────────────────
# Each entry: (bitmask_must_be_set, severity, description)
# These are ordered by severity (checked in order, first match wins)
SUSPICIOUS_FLAG_COMBOS = [
    # NULL scan — no flags at all (used for OS fingerprinting)
    (0x00,       'HIGH',     'NULL_SCAN',      'TCP NULL scan (no flags set)'),

    # XMAS scan — FIN+PSH+URG (classic nmap XMAS scan)
    (FIN|PSH|URG, 'HIGH',    'XMAS_SCAN',      'TCP XMAS scan (FIN+PSH+URG)'),

    # SYN+FIN — impossible in legitimate traffic, used for evasion
    (SYN|FIN,     'CRITICAL', 'SYN_FIN',        'Invalid SYN+FIN combination (evasion)'),

    # SYN+RST — impossible, indicates crafted packet
    (SYN|RST,     'CRITICAL', 'SYN_RST',        'Invalid SYN+RST combination (crafted)'),

    # FIN+RST — contradictory flags
    (FIN|RST,     'HIGH',     'FIN_RST',        'Invalid FIN+RST combination'),

    # All flags set — definitely crafted
    (FIN|SYN|RST|PSH|ACK|URG, 'CRITICAL', 'ALL_FLAGS', 'All TCP flags set (crafted)'),

    # URG without data — suspicious probing
    (URG|ACK,     'MEDIUM',   'URG_PROBE',      'URG flag without payload (probe)'),
]


def flags_to_str(tcp_flags: int) -> str:
    """Convert TCP flags bitmask to human-readable string."""
    parts = []
    for bit, name in FLAG_NAMES.items():
        if tcp_flags & bit:
            parts.append(name)
    return '+'.join(parts) if parts else 'NONE'


# ══════════════════════════════════════════════════════════════════════
# DEFAULT CONFIGURATION
# ══════════════════════════════════════════════════════════════════════

DEFAULT_ACK_CONFIG = {
    'window_sec':           5,
    'ack_rate_threshold':   500,
    'scan_port_threshold':  15,
    'scan_window_sec':      10,
    'flag_anomaly_enabled': True,
    'cooldown_sec':         10,
}


# ══════════════════════════════════════════════════════════════════════
# ACK ATTACK DETECTOR
# ══════════════════════════════════════════════════════════════════════

class AckAttackDetector:
    """
    Multi-method ACK attack detection engine.

    Packet flow:
        Every TCP packet → process_packet()
        Returns list of alert dicts (may be empty).
    """

    def __init__(self, config: dict = None):
        cfg = dict(DEFAULT_ACK_CONFIG)
        if config:
            cfg.update(config)

        self.window_sec           = cfg['window_sec']
        self.ack_rate_threshold   = cfg['ack_rate_threshold']
        self.scan_port_threshold  = cfg['scan_port_threshold']
        self.scan_window_sec      = cfg['scan_window_sec']
        self.flag_anomaly_enabled = cfg['flag_anomaly_enabled']
        self.cooldown_sec         = cfg['cooldown_sec']

        # ── ACK Flood Detection ───────────────────────────────────
        # Count ACK packets per source IP in sliding window
        self._ack_rate = SlidingWindow(self.window_sec)

        # ── ACK Scan Detection ────────────────────────────────────
        # Track unique destination ports per source IP
        # Key: src_ip → {dst_port: last_seen_timestamp}
        self._scan_tracker = defaultdict(dict)
        self._scan_lock    = Lock()

        # ── Flag Anomaly Counters ─────────────────────────────────
        self._flag_anomaly_count = 0

        # ── Alert Cooldown ────────────────────────────────────────
        self._last_alert   = {}
        self._cooldown_lock = Lock()

        # ── Counters ──────────────────────────────────────────────
        self._total_acks    = 0
        self._total_alerts  = 0

        logger.info(
            f'[ACK] Detector initialized | window={self.window_sec}s | '
            f'ack_threshold={self.ack_rate_threshold} | '
            f'scan_ports={self.scan_port_threshold} | '
            f'flag_anomaly={"ON" if self.flag_anomaly_enabled else "OFF"}'
        )

    # ══════════════════════════════════════════════════════════════
    # MAIN ENTRY POINT
    # ══════════════════════════════════════════════════════════════

    def process_packet(self, src_ip: str, dst_ip: str, dst_port: int,
                       tcp_flags: int, payload_len: int = 0,
                       timestamp: float = None) -> list:
        """
        Process a TCP packet and return any triggered alerts.

        Args:
            src_ip:      Source IP address.
            dst_ip:      Destination IP address.
            dst_port:    Destination port number.
            tcp_flags:   TCP flags as integer bitmask.
            payload_len: TCP payload size in bytes (for URG check).
            timestamp:   Packet timestamp (float). Defaults to time.time().

        Returns:
            list: Alert dicts (empty list if no alerts).
        """
        if timestamp is None:
            timestamp = time.time()

        alerts = []

        is_ack_only = (tcp_flags & ACK) and not (tcp_flags & SYN) and not (tcp_flags & RST)

        # ── Check 1: Flag Anomaly (runs on ALL TCP packets) ───────
        if self.flag_anomaly_enabled:
            flag_alert = self._check_flag_anomaly(
                src_ip, dst_ip, dst_port, tcp_flags, payload_len, timestamp
            )
            if flag_alert:
                alerts.append(flag_alert)

        # ── Only pure ACK packets trigger flood/scan checks ───────
        if not (tcp_flags & ACK):
            return alerts

        # Count all ACKs (including ACK+PSH, ACK+FIN, etc.)
        self._total_acks += 1

        # ── Check 2: ACK Flood ────────────────────────────────────
        ack_count = self._ack_rate.add(src_ip, timestamp)
        if ack_count >= self.ack_rate_threshold:
            alert = self._make_alert(
                subtype='ACK_FLOOD',
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                value=ack_count,
                threshold=self.ack_rate_threshold,
                severity='CRITICAL',
                timestamp=timestamp,
                flags=flags_to_str(tcp_flags),
                details=(f'ACK flood from {src_ip}: {ack_count} ACKs '
                         f'in {self.window_sec}s window '
                         f'(threshold: {self.ack_rate_threshold})')
            )
            if alert:
                alerts.append(alert)

        # ── Check 3: ACK Scan (pure ACK to many ports) ───────────
        if is_ack_only:
            scan_alert = self._check_ack_scan(
                src_ip, dst_ip, dst_port, tcp_flags, timestamp
            )
            if scan_alert:
                alerts.append(scan_alert)

        return alerts

    # ══════════════════════════════════════════════════════════════
    # DETECTION METHODS
    # ══════════════════════════════════════════════════════════════

    def _check_ack_scan(self, src_ip: str, dst_ip: str, dst_port: int,
                        tcp_flags: int, timestamp: float) -> dict | None:
        """
        Detect ACK scan: one source sending ACK to many different ports.
        Attackers use this to map firewall rules:
          - Open port → RST (unfiltered)
          - Filtered port → no reply or ICMP unreachable
        """
        with self._scan_lock:
            ports = self._scan_tracker[src_ip]

            # Prune ports outside the scan window
            cutoff = timestamp - self.scan_window_sec
            expired = [p for p, ts in ports.items() if ts < cutoff]
            for p in expired:
                del ports[p]

            # Record this port
            ports[dst_port] = timestamp

            unique_ports = len(ports)

        if unique_ports >= self.scan_port_threshold:
            return self._make_alert(
                subtype='ACK_SCAN',
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                value=unique_ports,
                threshold=self.scan_port_threshold,
                severity='HIGH',
                timestamp=timestamp,
                flags=flags_to_str(tcp_flags),
                details=(f'ACK scan from {src_ip}: {unique_ports} unique ports '
                         f'in {self.scan_window_sec}s '
                         f'(threshold: {self.scan_port_threshold})')
            )
        return None

    def _check_flag_anomaly(self, src_ip: str, dst_ip: str, dst_port: int,
                            tcp_flags: int, payload_len: int,
                            timestamp: float) -> dict | None:
        """
        Detect suspicious TCP flag combinations.
        Checks against SUSPICIOUS_FLAG_COMBOS table.
        """
        for combo_flags, severity, subname, description in SUSPICIOUS_FLAG_COMBOS:
            if combo_flags == 0x00:
                # NULL scan: special case — flags must be exactly zero
                if tcp_flags == 0x00:
                    self._flag_anomaly_count += 1
                    return self._make_alert(
                        subtype='FLAG_ANOMALY',
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        value=tcp_flags,
                        threshold=0,
                        severity=severity,
                        timestamp=timestamp,
                        flags='NONE',
                        details=f'{description} | {src_ip} → {dst_ip}:{dst_port}'
                    )
            elif subname == 'URG_PROBE':
                # URG probe: URG+ACK set but zero payload
                if (tcp_flags & combo_flags) == combo_flags and payload_len == 0:
                    self._flag_anomaly_count += 1
                    return self._make_alert(
                        subtype='FLAG_ANOMALY',
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        value=tcp_flags,
                        threshold=0,
                        severity=severity,
                        timestamp=timestamp,
                        flags=flags_to_str(tcp_flags),
                        details=f'{description} | {src_ip} → {dst_ip}:{dst_port}'
                    )
            elif subname == 'ALL_FLAGS':
                # All flags: every listed flag must be set
                if (tcp_flags & combo_flags) == combo_flags:
                    self._flag_anomaly_count += 1
                    return self._make_alert(
                        subtype='FLAG_ANOMALY',
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        value=tcp_flags,
                        threshold=0,
                        severity=severity,
                        timestamp=timestamp,
                        flags=flags_to_str(tcp_flags),
                        details=f'{description} | {src_ip} → {dst_ip}:{dst_port}'
                    )
            else:
                # Standard combo check: both flags must be set
                if (tcp_flags & combo_flags) == combo_flags:
                    self._flag_anomaly_count += 1
                    return self._make_alert(
                        subtype='FLAG_ANOMALY',
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        value=tcp_flags,
                        threshold=0,
                        severity=severity,
                        timestamp=timestamp,
                        flags=flags_to_str(tcp_flags),
                        details=f'{description} | {src_ip} → {dst_ip}:{dst_port}'
                    )

        return None

    # ══════════════════════════════════════════════════════════════
    # PUBLIC API
    # ══════════════════════════════════════════════════════════════

    def get_stats(self) -> dict:
        """Return diagnostic stats for monitoring/dashboard."""
        return {
            'total_acks':          self._total_acks,
            'total_alerts':        self._total_alerts,
            'flag_anomaly_count':  self._flag_anomaly_count,
            'ack_rate_window':     self._ack_rate.get_stats(),
        }

    def top_ack_sources(self, n: int = 10) -> list:
        """Return top N source IPs by ACK count (for dashboard)."""
        return self._ack_rate.top_keys(n)

    def reset(self):
        """Reset all state."""
        self._ack_rate.reset()
        with self._scan_lock:
            self._scan_tracker.clear()
        with self._cooldown_lock:
            self._last_alert.clear()
        self._total_acks = 0
        self._total_alerts = 0
        self._flag_anomaly_count = 0

    # ══════════════════════════════════════════════════════════════
    # INTERNAL HELPERS
    # ══════════════════════════════════════════════════════════════

    def _make_alert(self, subtype: str, src_ip: str, dst_ip: str,
                    dst_port: int, value: float, threshold: float,
                    severity: str, timestamp: float,
                    flags: str, details: str) -> dict | None:
        """Create an alert dict if not in cooldown."""
        cooldown_key = (subtype, src_ip)

        with self._cooldown_lock:
            last = self._last_alert.get(cooldown_key, 0.0)
            if timestamp - last < self.cooldown_sec:
                return None
            self._last_alert[cooldown_key] = timestamp

        self._total_alerts += 1
        logger.warning(f'[ACK_ATTACK][{subtype}] {details}')

        return {
            'type':      'ACK_ATTACK',
            'subtype':   subtype,
            'src_ip':    src_ip,
            'dst_ip':    dst_ip,
            'dst_port':  dst_port,
            'value':     value,
            'threshold': threshold,
            'severity':  severity,
            'timestamp': timestamp,
            'flags':     flags,
            'details':   details,
        }
