"""
syn_detector.py — Phase 4: SYN Flood Detection
=================================================
IDS/IPS Project · /home/kali/IDS_Project/detection/syn_detector.py

PURPOSE:
    Detect SYN flood attacks using three complementary methods:
      1. Source-rate:   SYN/s from a single src_ip exceeds threshold
      2. Port-rate:     SYN/s to a single dst_port exceeds threshold
                        (catches distributed floods from many sources)
      3. Half-open:     SYN-to-completion ratio per src_ip is abnormal
                        (many SYNs sent, few ACK/RST responses seen)

DEPENDS ON:
    detection/sliding_window.py  (Phase 6 — SlidingWindow, AdaptiveSlidingWindow)

INTEGRATION POINT:
    Called from dd3.py capture_packets() handler on every TCP packet.
    Alert dicts are forwarded to:
      - prevention/ips_blocker.py  (auto-block in IPS mode)
      - logging_module/forensic_logger.py  (Phase 2 — your implementation)
      - dashboard/app.py  (real-time display)

CONFIG (from config/ids_config.yaml, section: syn_detector):
    window_sec:          5       # sliding window size (seconds)
    src_rate_threshold:  100     # SYNs/window from one src before alert
    port_rate_threshold: 200     # SYNs/window to one port before alert
    half_open_ratio:     10.0    # SYN/completion ratio before alert
    half_open_min_syns:  20      # minimum SYNs before ratio check applies
    baseline_period:     300     # seconds of history for adaptive z-score
    alert_sigma:         3.0     # z-score threshold for adaptive alerts
    cooldown_sec:        10      # seconds between repeated alerts for same key

ALERT STRUCTURE:
    {
        'type':       'SYN_FLOOD',
        'subtype':    'SRC_RATE' | 'PORT_RATE' | 'HALF_OPEN' | 'ADAPTIVE',
        'src_ip':     str,
        'dst_port':   int | None,
        'value':      float,       # the measured metric (rate or ratio)
        'threshold':  float,       # the threshold that was exceeded
        'severity':   'CRITICAL' | 'HIGH' | 'MEDIUM',
        'timestamp':  float,
        'details':    str,         # human-readable description
    }
"""

import time
import logging
from collections import defaultdict
from threading import Lock

from detection.sliding_window import SlidingWindow, AdaptiveSlidingWindow

logger = logging.getLogger('ids.syn_detector')


# ══════════════════════════════════════════════════════════════════════
# DEFAULT CONFIGURATION
# ══════════════════════════════════════════════════════════════════════

DEFAULT_SYN_CONFIG = {
    'window_sec':          5,
    'src_rate_threshold':  100,
    'port_rate_threshold': 200,
    'half_open_ratio':     10.0,
    'half_open_min_syns':  20,
    'baseline_period':     300,
    'alert_sigma':         3.0,
    'cooldown_sec':        10,
}


# ══════════════════════════════════════════════════════════════════════
# SYN FLOOD DETECTOR
# ══════════════════════════════════════════════════════════════════════

class SynFloodDetector:
    """
    Multi-method SYN flood detection engine.

    Packet flow:
        TCP packet with SYN flag → process_packet()
        TCP packet with ACK/RST  → process_packet() (updates half-open tracker)

    Each process_packet() call returns a list of alert dicts (may be empty).
    """

    def __init__(self, config: dict = None):
        cfg = dict(DEFAULT_SYN_CONFIG)
        if config:
            cfg.update(config)

        self.window_sec          = cfg['window_sec']
        self.src_rate_threshold  = cfg['src_rate_threshold']
        self.port_rate_threshold = cfg['port_rate_threshold']
        self.half_open_ratio     = cfg['half_open_ratio']
        self.half_open_min_syns  = cfg['half_open_min_syns']
        self.cooldown_sec        = cfg['cooldown_sec']

        # ── Sliding Windows ───────────────────────────────────────
        # Source-rate: SYN count per source IP
        self._src_syns = SlidingWindow(self.window_sec)

        # Port-rate: SYN count per destination port
        self._port_syns = SlidingWindow(self.window_sec)

        # Adaptive: z-score anomaly on global SYN rate
        self._adaptive = AdaptiveSlidingWindow(
            window_sec=self.window_sec,
            baseline_period=cfg['baseline_period'],
            alert_sigma=cfg['alert_sigma']
        )

        # ── Half-Open Connection Tracker ──────────────────────────
        # Per source IP: {'syn': count, 'ack': count, 'rst': count}
        # Reset periodically to prevent unbounded growth
        self._half_open = defaultdict(lambda: {'syn': 0, 'ack': 0, 'rst': 0})
        self._half_open_lock = Lock()
        self._half_open_last_reset = time.time()
        self._half_open_reset_interval = cfg['baseline_period']

        # ── Alert Cooldown ────────────────────────────────────────
        # Prevents flooding the log with repeated alerts for same source
        self._last_alert = {}  # (type, key) → timestamp
        self._cooldown_lock = Lock()

        # ── Counters ──────────────────────────────────────────────
        self._total_syns  = 0
        self._total_alerts = 0

        logger.info(
            f'[SYN] Detector initialized | window={self.window_sec}s | '
            f'src_threshold={self.src_rate_threshold} | '
            f'port_threshold={self.port_rate_threshold} | '
            f'half_open_ratio={self.half_open_ratio}'
        )

    # ══════════════════════════════════════════════════════════════
    # MAIN ENTRY POINT
    # ══════════════════════════════════════════════════════════════

    def process_packet(self, src_ip: str, dst_ip: str, dst_port: int,
                       tcp_flags: int, timestamp: float = None) -> list:
        """
        Process a TCP packet and return any triggered alerts.

        Args:
            src_ip:    Source IP address.
            dst_ip:    Destination IP address.
            dst_port:  Destination port number.
            tcp_flags: TCP flags as integer bitmask.
                       SYN=0x02, ACK=0x10, RST=0x04, FIN=0x01
            timestamp: Packet timestamp (float). Defaults to time.time().

        Returns:
            list: Alert dicts (empty list if no alerts).
        """
        if timestamp is None:
            timestamp = time.time()

        alerts = []
        is_syn = bool(tcp_flags & 0x02) and not bool(tcp_flags & 0x10)  # SYN without ACK
        is_ack = bool(tcp_flags & 0x10)
        is_rst = bool(tcp_flags & 0x04)

        # ── Update half-open tracker for ALL TCP packets ──────────
        with self._half_open_lock:
            # Periodic reset to prevent unbounded growth
            if timestamp - self._half_open_last_reset > self._half_open_reset_interval:
                self._half_open.clear()
                self._half_open_last_reset = timestamp

            if is_syn:
                self._half_open[src_ip]['syn'] += 1
            if is_ack:
                # ACK from dst means handshake completing (response to our SYN)
                self._half_open[dst_ip]['ack'] += 1
            if is_rst:
                self._half_open[dst_ip]['rst'] += 1

        # ── Only SYN packets trigger rate checks ──────────────────
        if not is_syn:
            return alerts

        self._total_syns += 1

        # ── Check 1: Source-rate ──────────────────────────────────
        src_count = self._src_syns.add(src_ip, timestamp)
        if src_count >= self.src_rate_threshold:
            alert = self._make_alert(
                subtype='SRC_RATE',
                src_ip=src_ip,
                dst_port=dst_port,
                value=src_count,
                threshold=self.src_rate_threshold,
                severity='CRITICAL',
                timestamp=timestamp,
                details=(f'SYN flood from {src_ip}: {src_count} SYNs '
                         f'in {self.window_sec}s window '
                         f'(threshold: {self.src_rate_threshold})')
            )
            if alert:
                alerts.append(alert)

        # ── Check 2: Port-rate (distributed flood) ────────────────
        port_key = str(dst_port)
        port_count = self._port_syns.add(port_key, timestamp)
        if port_count >= self.port_rate_threshold:
            alert = self._make_alert(
                subtype='PORT_RATE',
                src_ip=src_ip,
                dst_port=dst_port,
                value=port_count,
                threshold=self.port_rate_threshold,
                severity='CRITICAL',
                timestamp=timestamp,
                details=(f'Distributed SYN flood to port {dst_port}: '
                         f'{port_count} SYNs in {self.window_sec}s '
                         f'(threshold: {self.port_rate_threshold})')
            )
            if alert:
                alerts.append(alert)

        # ── Check 3: Half-open ratio ──────────────────────────────
        with self._half_open_lock:
            ho = self._half_open[src_ip]
            completions = ho['ack'] + ho['rst']
            if ho['syn'] >= self.half_open_min_syns:
                if completions == 0:
                    ratio = float(ho['syn'])  # all SYNs, zero completions
                else:
                    ratio = ho['syn'] / completions

                if ratio >= self.half_open_ratio:
                    alert = self._make_alert(
                        subtype='HALF_OPEN',
                        src_ip=src_ip,
                        dst_port=dst_port,
                        value=ratio,
                        threshold=self.half_open_ratio,
                        severity='HIGH',
                        timestamp=timestamp,
                        details=(f'Half-open flood from {src_ip}: '
                                 f'SYN/completion ratio={ratio:.1f} '
                                 f'(SYNs={ho["syn"]}, completions={completions})')
                    )
                    if alert:
                        alerts.append(alert)

        # ── Check 4: Adaptive z-score (global SYN rate) ───────────
        self._adaptive.add('global_syn', timestamp)
        anomaly = self._adaptive.check_anomaly('global_syn', timestamp)
        if anomaly['alert']:
            alert = self._make_alert(
                subtype='ADAPTIVE',
                src_ip=src_ip,
                dst_port=dst_port,
                value=anomaly['z_score'],
                threshold=anomaly['baseline_mean'],
                severity='HIGH',
                timestamp=timestamp,
                details=(f'Adaptive SYN anomaly: z={anomaly["z_score"]:.1f} '
                         f'(rate={anomaly["current_rate"]}/s, '
                         f'baseline={anomaly["baseline_mean"]}±'
                         f'{anomaly["baseline_std"]})')
            )
            if alert:
                alerts.append(alert)

        return alerts

    # ══════════════════════════════════════════════════════════════
    # PUBLIC API
    # ══════════════════════════════════════════════════════════════

    def get_stats(self) -> dict:
        """Return diagnostic stats for monitoring/dashboard."""
        return {
            'total_syns':       self._total_syns,
            'total_alerts':     self._total_alerts,
            'src_window':       self._src_syns.get_stats(),
            'port_window':      self._port_syns.get_stats(),
            'adaptive_window':  self._adaptive.get_stats(),
        }

    def top_syn_sources(self, n: int = 10) -> list:
        """Return top N source IPs by SYN count (for dashboard)."""
        return self._src_syns.top_keys(n)

    def top_syn_ports(self, n: int = 10) -> list:
        """Return top N destination ports by SYN count (for dashboard)."""
        return self._port_syns.top_keys(n)

    def get_half_open_stats(self, src_ip: str) -> dict:
        """Return half-open connection stats for a specific source IP."""
        with self._half_open_lock:
            ho = self._half_open.get(src_ip, {'syn': 0, 'ack': 0, 'rst': 0})
            return dict(ho)

    def reset(self):
        """Reset all state."""
        self._src_syns.reset()
        self._port_syns.reset()
        self._adaptive.reset()
        with self._half_open_lock:
            self._half_open.clear()
        with self._cooldown_lock:
            self._last_alert.clear()
        self._total_syns = 0
        self._total_alerts = 0

    # ══════════════════════════════════════════════════════════════
    # INTERNAL HELPERS
    # ══════════════════════════════════════════════════════════════

    def _make_alert(self, subtype: str, src_ip: str, dst_port: int,
                    value: float, threshold: float, severity: str,
                    timestamp: float, details: str) -> dict | None:
        """
        Create an alert dict if not in cooldown.
        Returns None if the same alert was raised recently.
        """
        cooldown_key = (subtype, src_ip if subtype != 'PORT_RATE' else str(dst_port))

        with self._cooldown_lock:
            last = self._last_alert.get(cooldown_key, 0.0)
            if timestamp - last < self.cooldown_sec:
                return None  # still in cooldown
            self._last_alert[cooldown_key] = timestamp

        self._total_alerts += 1
        logger.warning(f'[SYN_FLOOD][{subtype}] {details}')

        return {
            'type':      'SYN_FLOOD',
            'subtype':   subtype,
            'src_ip':    src_ip,
            'dst_port':  dst_port,
            'value':     round(value, 2),
            'threshold': round(threshold, 2),
            'severity':  severity,
            'timestamp': timestamp,
            'details':   details,
        }
