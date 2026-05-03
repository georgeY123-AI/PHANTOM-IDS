"""
dd3.py — PHANTOM IDS Orchestrator v3 (60-feature redesigned pipeline)
=======================================================================
Real-time flow extraction + detection layer for the IDS inference pipeline.
Mirrors dd1_fixed.py v3 feature extraction exactly.

NEW IN v3:
    - 60 redesigned features (12 new behavioral + 6 new ARP-specific)
    - 3 new DoS detectors:
        1. Entropy-based DoS detection (Shannon entropy drop = flood)
        2. Packet burst detector (consecutive high-rate windows)
        3. SYN imbalance detector (Cisco IDS style — SYN>>FIN ratio)
    - Detection alerts ONLY fire for DoS-related events
    - Protocol-aware detection (ignores normal TCP handshake patterns)
    - Whitelist-aware (known IPs don't trigger detection alerts)

PIPELINE:
    dd3.py  →  output/*.csv  →  realtime_predictor.py  →  app.py  →  browser

USAGE:
    sudo python3 dd3.py -i eth1 --mode live
"""

import argparse
import time
import os
import math
import hashlib
import requests
from collections import defaultdict, deque, Counter
from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, Ether, Raw
import pandas as pd
from multiprocessing import Process, Queue, Event
import logging
import signal
import yaml

# ── Logging Setup ────────────────────────────────────────────────
timestamp = time.strftime("%Y%m%d_%H%M%S")
LOG_DIR    = "/home/kali/IDS_Project/logs"
OUTPUT_DIR = "/home/kali/IDS_Project/output"
CONFIG_PATH = "/home/kali/IDS_Project/config/ids_config.yaml"
os.makedirs(LOG_DIR,    exist_ok=True)
os.makedirs(OUTPUT_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(f'{LOG_DIR}/flow_extractor_{timestamp}.log'),
        logging.StreamHandler()
    ]
)

# ── Configuration ────────────────────────────────────────────────
CAPTURE_INTERVAL = 8
FLOW_TIMEOUT     = 8
CONN_WINDOW      = 30
ARP_WINDOW       = 10
NUM_PROCESSES    = 4
QUEUE_SIZE       = 200000
DASHBOARD_URL    = "http://127.0.0.1:5000"

# ── Global State ─────────────────────────────────────────────────
stop_event    = Event()
worker_queues = [Queue(maxsize=QUEUE_SIZE) for _ in range(NUM_PROCESSES)]

# ── Load whitelist ───────────────────────────────────────────────
WHITELIST = set()
try:
    wl_path = "/home/kali/IDS_Project/db/whitelist.txt"
    if os.path.exists(wl_path):
        with open(wl_path) as f:
            for line in f:
                ip = line.strip()
                if ip and not ip.startswith('#'):
                    WHITELIST.add(ip)
        logging.info(f"[*] Whitelist loaded: {WHITELIST}")
except Exception:
    pass

# ── The 14 features that get log1p ───────────────────────────────
LOG1P_FEATURES = [
    'flow_duration', 'IAT', 'fwd_packetss', 'bwd_packetss',
    'fin_flag_number', 'rst_flag_number', 'psh_flag_number',
    'bwd_packet_length_mean', 'bwd_packet_length_max', 'min_packet_length',
    'total_length_of_bwd_packets', 'bwd_header_length',
    'init_win_bytes_forward', 'init_win_bytes_backward',
]

# ── Final 50 ML feature columns (must match dd1_fixed.py v3) ────
FINAL_FEATURES = [
    "Header_Length", "Protocol_Type", "Time_To_Live", "Rate",
    "fin_flag_number", "syn_flag_number", "rst_flag_number", "psh_flag_number",
    "ack_flag_number",
    "Tot_sum",
    "IAT", "Number",
    "destination_port", "connection_attempts",
    "fwd_packet_length_max", "fwd_packet_length_mean",
    "bwd_packet_length_max", "bwd_packet_length_mean",
    "min_packet_length", "max_packet_length",
    "fwd_header_length", "bwd_header_length",
    "init_win_bytes_forward", "init_win_bytes_backward",
    "flow_duration",
    "total_length_of_fwd_packets", "total_length_of_bwd_packets",
    "fwd_packetss", "bwd_packetss",
    "average_packet_size",
    "dst_port_entropy", "unique_dst_ports",
    "syn_ack_ratio", "handshake_complete_ratio",
    "rst_rate", "small_pkt_ratio",
    "payload_size_entropy", "pkt_burst_count",
    "flow_idle_ratio", "retransmission_rate",
    "avg_ttl_deviation", "flag_diversity",
    "arp_gratuitous_count", "arp_duplicate_ip_count",
    "arp_reply_no_request", "arp_mac_ip_changes",
    "arp_request_storm", "arp_flux_score",
    "epsilon_1_arp_reply_ratio", "epsilon_2_sender_ip_density",
]

META_COLS = ['flow_id', 'attack_type', 'start_time', 'end_time', 'src_ip', 'dst_ip']


# ═════════════════════════════════════════════════════════════════
# HELPER: Shannon Entropy
# ═════════════════════════════════════════════════════════════════
def shannon_entropy(values):
    if not values:
        return 0.0
    counts = Counter(values)
    total = len(values)
    entropy = 0.0
    for count in counts.values():
        if count > 0:
            p = count / total
            entropy -= p * math.log2(p)
    return round(entropy, 4)


# ═════════════════════════════════════════════════════════════════
# SHARDING
# ═════════════════════════════════════════════════════════════════
def get_worker_id(flow_key):
    key_str  = str(flow_key).encode()
    hash_val = int(hashlib.md5(key_str).hexdigest(), 16)
    return hash_val % NUM_PROCESSES


def generate_flow_id(key, start_time):
    return hashlib.sha1(f"{key}-{start_time}".encode()).hexdigest()


# ═════════════════════════════════════════════════════════════════
# FLOW CLASS — identical to dd1_fixed.py v3
# ═════════════════════════════════════════════════════════════════
class Flow:
    def __init__(self, key, label, protocol):
        self.key        = key
        self.label      = label
        self.protocol   = protocol
        self.start_time = None
        self.end_time   = None
        self.last_seen  = None
        self.closed     = False

        self.fwd_lens,    self.bwd_lens    = [], []
        self.fwd_headers, self.bwd_headers = [], []
        self.fwd_flags = defaultdict(int)
        self.bwd_flags = defaultdict(int)

        self.total_fwd,       self.total_bwd       = 0, 0
        self.total_fwd_bytes, self.total_bwd_bytes = 0, 0
        self.min_pkt_len,     self.max_pkt_len     = float('inf'), 0
        self.init_win_bytes_fwd, self.init_win_bytes_bwd = 0, 0
        self.fwd_syn_set,  self.bwd_syn_set  = False, False
        self.conn_attempts    = 0
        self.flow_id          = None

        self.pkt_times = []
        self.all_pkt_sizes     = []
        self.tcp_flag_combos   = set()
        self.ttl_values        = []
        self.syn_count         = 0
        self.ack_count         = 0
        self.rst_count         = 0
        self.handshake_syn     = 0
        self.handshake_synack  = 0
        self.seq_numbers       = []
        self.dst_ports_seen    = []

    def update(self, pkt, direction):
        try:
            now        = pkt.time
            length     = len(pkt)
            header_len = pkt[IP].ihl * 4 if IP in pkt else 0

            if self.start_time is None:
                self.start_time = now
                self.flow_id    = generate_flow_id(self.key, self.start_time)

            self.end_time  = now
            self.last_seen = now
            self.pkt_times.append(float(now))
            self.all_pkt_sizes.append(length)

            self.min_pkt_len = min(self.min_pkt_len, length)
            self.max_pkt_len = max(self.max_pkt_len, length)

            if direction == 'fwd':
                self.total_fwd       += 1
                self.total_fwd_bytes += length
                self.fwd_lens.append(length)
                self.fwd_headers.append(header_len)
                if TCP in pkt and pkt[TCP].flags & 0x02 and not self.fwd_syn_set:
                    self.init_win_bytes_fwd = pkt[TCP].window
                    self.fwd_syn_set = True
            else:
                self.total_bwd       += 1
                self.total_bwd_bytes += length
                self.bwd_lens.append(length)
                self.bwd_headers.append(header_len)
                if TCP in pkt and pkt[TCP].flags & 0x02 and not self.bwd_syn_set:
                    self.init_win_bytes_bwd = pkt[TCP].window
                    self.bwd_syn_set = True

            if TCP in pkt:
                flags = int(pkt[TCP].flags)
                self.tcp_flag_combos.add(flags)
                for bit, name in zip(
                    [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80],
                    ['F',  'S',  'R',  'P',  'A',  'U',  'E',  'C']
                ):
                    if flags & bit:
                        (self.fwd_flags if direction == 'fwd' else self.bwd_flags)[name] += 1
                if flags & 0x02:
                    self.syn_count += 1
                    if not (flags & 0x10):
                        self.handshake_syn += 1
                    else:
                        self.handshake_synack += 1
                if flags & 0x10:
                    self.ack_count += 1
                if flags & 0x04:
                    self.rst_count += 1
                if hasattr(pkt[TCP], 'seq'):
                    self.seq_numbers.append(pkt[TCP].seq)
                if hasattr(pkt[TCP], 'dport'):
                    self.dst_ports_seen.append(pkt[TCP].dport)
                if flags & 0x01 or flags & 0x04:
                    self.closed = True
            elif UDP in pkt:
                if hasattr(pkt[UDP], 'dport'):
                    self.dst_ports_seen.append(pkt[UDP].dport)
            elif ICMP in pkt:
                self.closed = True
        except Exception as e:
            logging.error(f"Flow update error: {e}")

    def update_ttl(self, ttl):
        self.ttl_values.append(ttl)

    def _compute_iat_stats(self):
        if len(self.pkt_times) < 2:
            return 0.0
        iats = [self.pkt_times[i] - self.pkt_times[i-1] for i in range(1, len(self.pkt_times))]
        return round(sum(iats) / len(iats), 6) if iats else 0.0

    def _compute_behavioral_features(self):
        total_pkts = self.total_fwd + self.total_bwd
        duration_sec = (float(self.end_time) - float(self.start_time)) \
                       if self.start_time and self.end_time else 0.0

        dst_port_entropy = shannon_entropy(self.dst_ports_seen)
        unique_dst_ports = len(set(self.dst_ports_seen))
        syn_ack_ratio = round(self.syn_count / (self.ack_count + 1), 4)
        handshake_complete_ratio = round(self.handshake_synack / (self.handshake_syn + 1), 4)
        rst_rate = round(self.rst_count / duration_sec, 4) if duration_sec > 0 else 0.0
        small_count = sum(1 for s in self.all_pkt_sizes if s < 100)
        small_pkt_ratio = round(small_count / total_pkts, 4) if total_pkts > 0 else 0.0
        payload_size_entropy = shannon_entropy(self.all_pkt_sizes)

        pkt_burst_count = 0
        if len(self.pkt_times) > 10:
            i = 0
            while i < len(self.pkt_times):
                j = i
                while j < len(self.pkt_times) and self.pkt_times[j] - self.pkt_times[i] <= 0.1:
                    j += 1
                if j - i > 10:
                    pkt_burst_count += 1
                    i = j
                else:
                    i += 1

        idle_time = 0.0
        if len(self.pkt_times) >= 2:
            for i in range(1, len(self.pkt_times)):
                gap = self.pkt_times[i] - self.pkt_times[i-1]
                if gap > 1.0:
                    idle_time += gap
        flow_idle_ratio = round(idle_time / duration_sec, 4) if duration_sec > 0 else 0.0

        retransmission_rate = 0.0
        if len(self.seq_numbers) > 1:
            seq_counter = Counter(self.seq_numbers)
            duplicates = sum(c - 1 for c in seq_counter.values() if c > 1)
            retransmission_rate = round(duplicates / len(self.seq_numbers), 4)

        avg_ttl_deviation = 0.0
        if len(self.ttl_values) >= 2:
            mean_ttl = sum(self.ttl_values) / len(self.ttl_values)
            variance = sum((t - mean_ttl) ** 2 for t in self.ttl_values) / len(self.ttl_values)
            avg_ttl_deviation = round(math.sqrt(variance), 4)

        flag_diversity = len(self.tcp_flag_combos)

        return {
            'dst_port_entropy': dst_port_entropy, 'unique_dst_ports': unique_dst_ports,
            'syn_ack_ratio': syn_ack_ratio, 'handshake_complete_ratio': handshake_complete_ratio,
            'rst_rate': rst_rate, 'small_pkt_ratio': small_pkt_ratio,
            'payload_size_entropy': payload_size_entropy, 'pkt_burst_count': pkt_burst_count,
            'flow_idle_ratio': flow_idle_ratio, 'retransmission_rate': retransmission_rate,
            'avg_ttl_deviation': avg_ttl_deviation, 'flag_diversity': flag_diversity,
        }

    def to_dict(self, arp_tracker=None):
        duration = round((self.end_time - self.start_time) * 1e6, 2) \
                   if self.start_time and self.end_time else 0
        total_pkts  = self.total_fwd + self.total_bwd
        total_bytes = self.total_fwd_bytes + self.total_bwd_bytes
        mean_fn = lambda lst: round(sum(lst) / len(lst), 4) if lst else 0
        iat = self._compute_iat_stats()
        behavioral = self._compute_behavioral_features()

        eps1, eps2 = 0.0, 0.0
        arp_features = {k: 0 for k in ['arp_gratuitous_count', 'arp_duplicate_ip_count',
                        'arp_reply_no_request', 'arp_mac_ip_changes',
                        'arp_request_storm', 'arp_flux_score']}
        arp_features['arp_flux_score'] = 0.0
        if arp_tracker:
            eps1, eps2 = arp_tracker.get_epsilon_for_flow(self)
            arp_features = arp_tracker.get_arp_features_for_flow(self)

        dport = self.key[1][1]

        d = {
            'flow_id': self.flow_id, 'attack_type': self.label,
            'start_time': self.start_time, 'end_time': self.end_time,
            'src_ip': self.key[0][0], 'dst_ip': self.key[1][0],
            'Header_Length': sum(self.fwd_headers) + sum(self.bwd_headers),
            'Protocol_Type': {'TCP': 6, 'UDP': 17, 'ICMP': 1}.get(self.protocol, 0),
            'Time_To_Live': self.ttl_values[0] if self.ttl_values else 0,
            'Rate': round(total_pkts / (duration / 1e6), 4) if duration else 0,
            'fin_flag_number': self.fwd_flags['F'] + self.bwd_flags['F'],
            'syn_flag_number': self.fwd_flags['S'] + self.bwd_flags['S'],
            'rst_flag_number': self.fwd_flags['R'] + self.bwd_flags['R'],
            'psh_flag_number': self.fwd_flags['P'] + self.bwd_flags['P'],
            'ack_flag_number': self.fwd_flags['A'] + self.bwd_flags['A'],
            'Tot_sum': total_bytes, 'IAT': iat, 'Number': total_pkts,
            'destination_port': dport, 'connection_attempts': self.conn_attempts,
            'fwd_packet_length_max': max(self.fwd_lens) if self.fwd_lens else 0,
            'fwd_packet_length_mean': mean_fn(self.fwd_lens),
            'bwd_packet_length_max': max(self.bwd_lens) if self.bwd_lens else 0,
            'bwd_packet_length_mean': mean_fn(self.bwd_lens),
            'min_packet_length': self.min_pkt_len if self.min_pkt_len != float('inf') else 0,
            'max_packet_length': self.max_pkt_len,
            'fwd_header_length': sum(self.fwd_headers),
            'bwd_header_length': sum(self.bwd_headers),
            'init_win_bytes_forward': self.init_win_bytes_fwd,
            'init_win_bytes_backward': self.init_win_bytes_bwd,
            'flow_duration': duration,
            'total_length_of_fwd_packets': self.total_fwd_bytes,
            'total_length_of_bwd_packets': self.total_bwd_bytes,
            'fwd_packetss': round(self.total_fwd / (duration / 1e6), 4) if duration else 0,
            'bwd_packetss': round(self.total_bwd / (duration / 1e6), 4) if duration else 0,
            'average_packet_size': round(total_bytes / total_pkts, 2) if total_pkts else 0,
            **behavioral, **arp_features,
            'epsilon_1_arp_reply_ratio': eps1, 'epsilon_2_sender_ip_density': eps2,
        }
        return d


# ═════════════════════════════════════════════════════════════════
# ARP TRACKER (identical to dd1_fixed.py v3)
# ═════════════════════════════════════════════════════════════════
class ARPTracker:
    def __init__(self, window=ARP_WINDOW):
        self.window = window
        self.mac_events = defaultdict(deque)
        self.mac_ip_bindings = defaultdict(set)
        self.ip_mac_bindings = defaultdict(set)
        self.pending_requests = defaultdict(deque)
        self.arp_pkt_count = 0

    def record(self, pkt):
        if ARP not in pkt:
            return
        try:
            src_mac   = pkt[ARP].hwsrc
            opcode    = pkt[ARP].op
            sender_ip = pkt[ARP].psrc
            target_ip = pkt[ARP].pdst
            ts        = float(pkt.time)
            self.mac_events[src_mac].append((ts, opcode, sender_ip, src_mac, target_ip))
            self.arp_pkt_count += 1
            self.mac_ip_bindings[src_mac].add(sender_ip)
            self.ip_mac_bindings[sender_ip].add(src_mac)
            if opcode == 1:
                self.pending_requests[target_ip].append((ts, src_mac))
            cutoff = ts - self.window
            for tip in list(self.pending_requests.keys()):
                dq = self.pending_requests[tip]
                while dq and dq[0][0] < cutoff:
                    dq.popleft()
                if not dq:
                    del self.pending_requests[tip]
        except Exception:
            pass

    def get_epsilon_for_flow(self, flow):
        if not flow.start_time or not self.mac_events:
            return 0.0, 0.0
        flow_start = float(flow.start_time)
        flow_end   = float(flow.end_time) if flow.end_time else flow_start + self.window
        total_requests, total_replies = 0, 0
        unique_ips, total_arp = set(), 0
        for mac, events in self.mac_events.items():
            for ts, opcode, sender_ip, _, _ in events:
                if flow_start - self.window <= ts <= flow_end + self.window:
                    total_arp += 1
                    if opcode == 1: total_requests += 1
                    elif opcode == 2: total_replies += 1
                    unique_ips.add(sender_ip)
        eps1 = round(total_replies / (total_requests + 1), 4)
        eps2 = round(len(unique_ips) / total_arp, 4) if total_arp > 0 else 0.0
        return eps1, eps2

    def get_arp_features_for_flow(self, flow):
        if not flow.start_time or not self.mac_events:
            return {k: 0 for k in ['arp_gratuitous_count', 'arp_duplicate_ip_count',
                    'arp_reply_no_request', 'arp_mac_ip_changes',
                    'arp_request_storm']} | {'arp_flux_score': 0.0}
        flow_start = float(flow.start_time)
        flow_end = float(flow.end_time) if flow.end_time else flow_start + self.window
        gratuitous_count, reply_no_request = 0, 0
        request_counts = defaultdict(int)
        window_mac_ip, window_ip_mac = defaultdict(set), defaultdict(set)
        for mac, events in self.mac_events.items():
            for ts, opcode, sender_ip, src_mac, target_ip in events:
                if flow_start - self.window <= ts <= flow_end + self.window:
                    window_mac_ip[src_mac].add(sender_ip)
                    window_ip_mac[sender_ip].add(src_mac)
                    if opcode == 1:
                        request_counts[src_mac] += 1
                        if sender_ip == target_ip: gratuitous_count += 1
                    elif opcode == 2:
                        pending = self.pending_requests.get(sender_ip, deque())
                        if not any(abs(ts - rt) < self.window for rt, _ in pending):
                            reply_no_request += 1
        dup_ips = sum(1 for ip, macs in window_ip_mac.items() if len(macs) > 1)
        mac_changes = sum(len(ips) - 1 for m, ips in window_mac_ip.items() if len(ips) > 1)
        storm = max(request_counts.values()) if request_counts else 0
        flux = round(gratuitous_count * 3.0 + dup_ips * 5.0 + reply_no_request * 2.0 +
                     mac_changes * 4.0 + (storm / 10.0 if storm > 5 else 0), 4)
        return {'arp_gratuitous_count': gratuitous_count, 'arp_duplicate_ip_count': dup_ips,
                'arp_reply_no_request': reply_no_request, 'arp_mac_ip_changes': mac_changes,
                'arp_request_storm': storm, 'arp_flux_score': flux}

    def cleanup(self, current_time):
        cutoff = current_time - (self.window * 2)
        for mac in list(self.mac_events.keys()):
            dq = self.mac_events[mac]
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            if not dq:
                del self.mac_events[mac]


# ═════════════════════════════════════════════════════════════════
# 3 NEW DoS DETECTORS (DoS-only — no false positives on normal)
# ═════════════════════════════════════════════════════════════════

class DoSDetectionEngine:
    """
    Unified DoS detection engine with 3 methods:
      1. ENTROPY_DROP:    Shannon entropy of dst_port distribution drops
                          (flood = one port dominates → entropy → 0)
      2. BURST_FLOOD:     Consecutive high-rate time windows detected
                          (sustained packet burst > threshold)
      3. SYN_IMBALANCE:   SYN >> FIN+RST ratio per source (Cisco IDS style)
                          (attacker sends SYNs, never completes)

    ONLY fires for DoS-related patterns. Ignores whitelisted IPs.
    Protocol-aware: normal TCP handshakes don't trigger.
    """

    def __init__(self, config=None, whitelist=None):
        cfg = {
            'entropy_window_sec':       5,
            'entropy_threshold':        0.5,    # below this = flood (low diversity)
            'entropy_min_packets':      50,     # need enough packets to compute
            'burst_window_sec':         1,
            'burst_rate_threshold':     500,    # packets/sec sustained
            'burst_consecutive_windows': 3,     # must sustain for N windows
            'syn_imbalance_window_sec': 10,
            'syn_imbalance_ratio':      20.0,   # SYN / (FIN+RST+1) threshold
            'syn_imbalance_min_syns':   50,     # minimum SYNs before check
            'cooldown_sec':             15,
            'warmup_sec':               60,     # ignore first 60s (learning)
        }
        if config:
            cfg.update(config)

        self.cfg = cfg
        self.whitelist = whitelist or set()
        self.start_time = time.time()

        # Entropy tracking: per-window dst_port list
        self._entropy_ports = deque()  # (timestamp, dst_port)
        self._entropy_last_alert = 0

        # Burst tracking: per-source packet timestamps
        self._burst_windows = defaultdict(deque)  # src_ip → deque of (ts,)
        self._burst_consecutive = defaultdict(int)  # src_ip → consecutive high windows
        self._burst_last_check = defaultdict(float)
        self._burst_last_alert = {}

        # SYN imbalance: per-source SYN/FIN/RST counts in window
        self._syn_events = defaultdict(deque)  # src_ip → deque of (ts, flag_type)
        self._syn_last_alert = {}

    def process_packet(self, src_ip, dst_ip, dst_port, tcp_flags, timestamp=None):
        """Process a packet and return list of DoS detection alerts."""
        if timestamp is None:
            timestamp = time.time()

        # Skip during warmup period
        if timestamp - self.start_time < self.cfg['warmup_sec']:
            return []

        # Skip whitelisted IPs
        if src_ip in self.whitelist:
            return []

        alerts = []

        # ── Detector 1: Entropy Drop ─────────────────────────
        self._entropy_ports.append((timestamp, dst_port))
        cutoff = timestamp - self.cfg['entropy_window_sec']
        while self._entropy_ports and self._entropy_ports[0][0] < cutoff:
            self._entropy_ports.popleft()

        if len(self._entropy_ports) >= self.cfg['entropy_min_packets']:
            ports = [p for _, p in self._entropy_ports]
            entropy = shannon_entropy(ports)
            if entropy < self.cfg['entropy_threshold']:
                if timestamp - self._entropy_last_alert > self.cfg['cooldown_sec']:
                    self._entropy_last_alert = timestamp
                    dominant_port = Counter(ports).most_common(1)[0]
                    alerts.append({
                        'type': 'DOS_DETECT', 'subtype': 'ENTROPY_DROP',
                        'src_ip': src_ip, 'dst_port': dominant_port[0],
                        'value': round(entropy, 3),
                        'threshold': self.cfg['entropy_threshold'],
                        'severity': 'CRITICAL',
                        'timestamp': timestamp,
                        'details': (f'DoS entropy drop: H={entropy:.3f} '
                                    f'({len(self._entropy_ports)} pkts, '
                                    f'dominant port {dominant_port[0]} '
                                    f'({dominant_port[1]} hits))'),
                    })

        # ── Detector 2: Burst Flood ──────────────────────────
        self._burst_windows[src_ip].append(timestamp)
        burst_cutoff = timestamp - self.cfg['burst_window_sec']
        dq = self._burst_windows[src_ip]
        while dq and dq[0] < burst_cutoff:
            dq.popleft()

        current_rate = len(dq) / self.cfg['burst_window_sec']
        last_check = self._burst_last_check.get(src_ip, 0)

        if timestamp - last_check >= self.cfg['burst_window_sec']:
            self._burst_last_check[src_ip] = timestamp
            if current_rate >= self.cfg['burst_rate_threshold']:
                self._burst_consecutive[src_ip] += 1
            else:
                self._burst_consecutive[src_ip] = 0

            if self._burst_consecutive[src_ip] >= self.cfg['burst_consecutive_windows']:
                last_burst_alert = self._burst_last_alert.get(src_ip, 0)
                if timestamp - last_burst_alert > self.cfg['cooldown_sec']:
                    self._burst_last_alert[src_ip] = timestamp
                    alerts.append({
                        'type': 'DOS_DETECT', 'subtype': 'BURST_FLOOD',
                        'src_ip': src_ip, 'dst_port': dst_port,
                        'value': round(current_rate, 1),
                        'threshold': self.cfg['burst_rate_threshold'],
                        'severity': 'CRITICAL',
                        'timestamp': timestamp,
                        'details': (f'Sustained burst from {src_ip}: '
                                    f'{current_rate:.0f} pkt/s for '
                                    f'{self._burst_consecutive[src_ip]} consecutive windows'),
                    })

        # ── Detector 3: SYN Imbalance (Cisco style) ──────────
        if tcp_flags is not None:
            is_syn = bool(tcp_flags & 0x02) and not bool(tcp_flags & 0x10)
            is_fin = bool(tcp_flags & 0x01)
            is_rst = bool(tcp_flags & 0x04)

            if is_syn:
                self._syn_events[src_ip].append((timestamp, 'SYN'))
            elif is_fin:
                self._syn_events[src_ip].append((timestamp, 'FIN'))
            elif is_rst:
                self._syn_events[src_ip].append((timestamp, 'RST'))

            syn_cutoff = timestamp - self.cfg['syn_imbalance_window_sec']
            dq = self._syn_events[src_ip]
            while dq and dq[0][0] < syn_cutoff:
                dq.popleft()

            syns = sum(1 for _, t in dq if t == 'SYN')
            fins = sum(1 for _, t in dq if t == 'FIN')
            rsts = sum(1 for _, t in dq if t == 'RST')

            if syns >= self.cfg['syn_imbalance_min_syns']:
                ratio = syns / (fins + rsts + 1)
                if ratio >= self.cfg['syn_imbalance_ratio']:
                    last_syn_alert = self._syn_last_alert.get(src_ip, 0)
                    if timestamp - last_syn_alert > self.cfg['cooldown_sec']:
                        self._syn_last_alert[src_ip] = timestamp
                        alerts.append({
                            'type': 'DOS_DETECT', 'subtype': 'SYN_IMBALANCE',
                            'src_ip': src_ip, 'dst_port': dst_port,
                            'value': round(ratio, 1),
                            'threshold': self.cfg['syn_imbalance_ratio'],
                            'severity': 'CRITICAL',
                            'timestamp': timestamp,
                            'details': (f'SYN imbalance from {src_ip}: '
                                        f'SYN={syns} FIN={fins} RST={rsts} '
                                        f'ratio={ratio:.1f} in '
                                        f'{self.cfg["syn_imbalance_window_sec"]}s'),
                        })

        return alerts


# ═════════════════════════════════════════════════════════════════
# DOS DETECTION — Global instance (shared in capture process)
# ═════════════════════════════════════════════════════════════════
dos_detector = DoSDetectionEngine(whitelist=WHITELIST)


def send_detection_alert(alert):
    """Send detection alert to dashboard (DoS only)."""
    try:
        ts = time.strftime("%m/%d/%Y %I:%M:%S %p")
        requests.post(f"{DASHBOARD_URL}/detection_alert", json={
            'alert_type': alert['type'],
            'subtype':    alert['subtype'],
            'src_ip':     alert.get('src_ip', '?'),
            'dst_ip':     alert.get('dst_ip', '?'),
            'dst_port':   alert.get('dst_port'),
            'severity':   alert['severity'],
            'details':    alert['details'],
            'timestamp':  ts,
        }, timeout=2)
    except Exception:
        pass


# ═════════════════════════════════════════════════════════════════
# FLOW TRACKER (adds ARP synthesis like dd1_fixed.py)
# ═════════════════════════════════════════════════════════════════
class FlowTracker:
    def __init__(self, mode, worker_id=0):
        self.flows = {}
        self.completed_flows = []
        self.conn_frequency = defaultdict(deque)
        self.label = ""
        self.arp_tracker = ARPTracker()
        self.worker_id = worker_id

    def process(self, pkt):
        if ARP in pkt:
            self.arp_tracker.record(pkt)
            return
        if IP not in pkt:
            return
        ttl = pkt[IP].ttl
        proto = pkt[IP].proto
        if proto == 6 and TCP in pkt:
            protocol = 'TCP'; sport, dport = pkt[TCP].sport, pkt[TCP].dport
        elif proto == 17 and UDP in pkt:
            protocol = 'UDP'; sport, dport = pkt[UDP].sport, pkt[UDP].dport
        elif proto == 1 and ICMP in pkt:
            protocol = 'ICMP'; sport, dport = 0, 0
        else:
            return

        src, dst = pkt[IP].src, pkt[IP].dst
        key_base = sorted([(src, sport), (dst, dport)])
        key = tuple(key_base) + (protocol,)
        direction = 'fwd' if (src, sport) < (dst, dport) else 'bwd'

        flow = self.flows.get(key)
        if not flow:
            if protocol == 'TCP':
                flags = int(pkt[TCP].flags) if TCP in pkt else 0
                has_syn = bool(flags & 0x02)
                # Stealth scan detection: allow flow creation for packets
                # with unusual flag combinations even without SYN:
                #   - FIN only (FIN scan)
                #   - FIN+PSH+URG (Xmas scan)
                #   - No flags at all (NULL scan)
                #   - ACK only (ACK scan)
                #   - RST only (RST probe)
                # Normal mid-connection packets (ACK+PSH, ACK+FIN, etc.)
                # are handled by requiring the packet to NOT look like
                # a typical data-transfer packet (data packets have PSH+ACK).
                is_stealth = (
                    flags == 0                          # NULL scan
                    or flags == 0x01                     # FIN only
                    or flags == 0x29                     # FIN+PSH+URG (Xmas)
                    or flags == 0x10                     # ACK only
                    or flags == 0x04                     # RST only
                    or (flags == 0x21)                   # FIN+URG
                )
                if not has_syn and not is_stealth:
                    return
            flow = Flow(key, self.label, protocol)
            self.flows[key] = flow

        flow.update_ttl(ttl)
        now = pkt.time
        if TCP in pkt and pkt[TCP].flags & 0x02:
            freq_key = (src, dst, dport)
            dq = self.conn_frequency[freq_key]
            dq.append(now)
            while dq and now - dq[0] > CONN_WINDOW:
                dq.popleft()
            flow.conn_attempts = len(dq)

        flow.update(pkt, direction)
        if flow.closed:
            self.completed_flows.append(flow)
            del self.flows[key]

    def flush(self, force=False):
        now = time.time()
        rows, expired = [], []
        self.arp_tracker.cleanup(now)
        flushed_flow_ranges = []

        for key, flow in self.flows.items():
            if force or (flow.last_seen and now - flow.last_seen > FLOW_TIMEOUT):
                expired.append(key)
                if (flow.total_fwd + flow.total_bwd) >= 1:
                    rows.append(flow.to_dict(arp_tracker=self.arp_tracker))
                    if flow.start_time and flow.end_time:
                        flushed_flow_ranges.append((float(flow.start_time), float(flow.end_time)))
        for key in expired:
            del self.flows[key]

        for flow in self.completed_flows:
            if (flow.total_fwd + flow.total_bwd) >= 1:
                rows.append(flow.to_dict(arp_tracker=self.arp_tracker))
                if flow.start_time and flow.end_time:
                    flushed_flow_ranges.append((float(flow.start_time), float(flow.end_time)))
        self.completed_flows.clear()

        if self.worker_id == 0:
            arp_rows = self._synthesize_arp_flows(now, flushed_flow_ranges)
            rows.extend(arp_rows)

        return rows

    def _synthesize_arp_flows(self, now, flushed_flow_ranges):
        """
        Synthesize ARP-only flow rows for ML classification.

        v4 FIX: Removed the `has_ip` overlap check that suppressed ARP
        flow synthesis when IP flows existed in the same time window.

        WHY: ARP spoofing tools (arpspoof, ettercap, bettercap) generate
        BOTH ARP packets AND IP traffic simultaneously — the attacker
        poisons ARP caches and then relays the victim's traffic (MITM).
        The old check saw "IP flows exist alongside these ARP events"
        and concluded "this MAC has IP activity, skip ARP synthesis."
        This meant real ARP attacks were NEVER synthesized.

        NEW APPROACH: Always synthesize ARP flows when there's enough
        ARP activity. Use a flux score threshold to distinguish:
          - Normal ARP (kernel gratuitous on connect, who-has): flux < 5
          - Attack ARP (poisoning, flooding, race): flux >= 5
        Normal ARP flows are still synthesized but the pre-filter in
        realtime_predictor.py catches them (Pattern 5: low flux → benign).
        Attack ARP flows pass through to the ML model for classification.
        """
        arp_rows = []
        cutoff = now - self.arp_tracker.window * 2
        for mac, events in list(self.arp_tracker.mac_events.items()):
            recent = [(ts, op, ip, sm, tip) for ts, op, ip, sm, tip in events if ts > cutoff]
            if not recent or len(recent) < 2:
                continue

            timestamps = [ts for ts, _, _, _, _ in recent]
            start_t, end_t = timestamps[0], timestamps[-1]
            duration = round((end_t - start_t) * 1e6, 2)
            pkt_count = len(recent)
            iats = [timestamps[i] - timestamps[i-1] for i in range(1, len(timestamps))]
            mean_iat = round(sum(iats) / len(iats), 6) if iats else 0.0

            req_cnt = sum(1 for _, op, _, _, _ in recent if op == 1)
            rep_cnt = sum(1 for _, op, _, _, _ in recent if op == 2)
            u_ips = set(ip for _, _, ip, _, _ in recent)
            eps1 = round(rep_cnt / (req_cnt + 1), 4)
            eps2 = round(len(u_ips) / pkt_count, 4) if pkt_count else 0.0

            grat = sum(1 for _, op, ip, _, tip in recent if op == 1 and ip == tip)
            ip2mac = defaultdict(set)
            mac2ip = defaultdict(set)
            for _, _, ip, sm, _ in recent:
                ip2mac[ip].add(sm); mac2ip[sm].add(ip)
            dup_ips = sum(1 for ip, ms in ip2mac.items() if len(ms) > 1)
            mac_ch = sum(len(ips) - 1 for m, ips in mac2ip.items() if len(ips) > 1)
            unsol = 0
            for _, op, sip, _, _ in recent:
                if op == 2:
                    pend = self.arp_tracker.pending_requests.get(sip, deque())
                    if not any(abs(start_t - rt) < self.arp_tracker.window for rt, _ in pend):
                        unsol += 1
            flux = round(grat*3 + dup_ips*5 + unsol*2 + mac_ch*4 + (req_cnt/10 if req_cnt > 5 else 0), 4)

            # Extract src_ip (most common sender) and dst_ip (most common target)
            sender_ips = [ip for _, _, ip, _, _ in recent]
            target_ips = [tip for _, _, _, _, tip in recent if tip and tip != 'ff:ff:ff:ff:ff:ff' and tip != '0.0.0.0']
            arp_src_ip = Counter(sender_ips).most_common(1)[0][0] if sender_ips else "?"
            arp_dst_ip = Counter(target_ips).most_common(1)[0][0] if target_ips else "?"

            arp_pkt_size = 42
            d = {
                'flow_id': hashlib.sha1(f"ARP-{mac}-{start_t}".encode()).hexdigest(),
                'attack_type': '', 'start_time': start_t, 'end_time': end_t,
                'src_ip': arp_src_ip, 'dst_ip': arp_dst_ip,
                'Header_Length': 0, 'Protocol_Type': 0, 'Time_To_Live': 0,
                'Rate': round(pkt_count / (duration / 1e6), 4) if duration else 0,
                'fin_flag_number': 0, 'syn_flag_number': 0, 'rst_flag_number': 0,
                'psh_flag_number': 0, 'ack_flag_number': 0,
                'Tot_sum': pkt_count * arp_pkt_size, 'IAT': mean_iat, 'Number': pkt_count,
                'destination_port': 0, 'connection_attempts': 0,
                'fwd_packet_length_max': arp_pkt_size, 'fwd_packet_length_mean': arp_pkt_size,
                'bwd_packet_length_max': 0, 'bwd_packet_length_mean': 0,
                'min_packet_length': arp_pkt_size, 'max_packet_length': arp_pkt_size,
                'fwd_header_length': 0, 'bwd_header_length': 0,
                'init_win_bytes_forward': 0, 'init_win_bytes_backward': 0,
                'flow_duration': duration,
                'total_length_of_fwd_packets': pkt_count * arp_pkt_size,
                'total_length_of_bwd_packets': 0,
                'fwd_packetss': round(pkt_count / (duration / 1e6), 4) if duration else 0,
                'bwd_packetss': 0, 'average_packet_size': arp_pkt_size,
                'dst_port_entropy': 0, 'unique_dst_ports': 0, 'syn_ack_ratio': 0,
                'handshake_complete_ratio': 0, 'rst_rate': 0, 'small_pkt_ratio': 1.0,
                'payload_size_entropy': 0, 'pkt_burst_count': 0,
                'flow_idle_ratio': 0, 'retransmission_rate': 0,
                'avg_ttl_deviation': 0, 'flag_diversity': 0,
                'arp_gratuitous_count': grat, 'arp_duplicate_ip_count': dup_ips,
                'arp_reply_no_request': unsol, 'arp_mac_ip_changes': mac_ch,
                'arp_request_storm': req_cnt, 'arp_flux_score': flux,
                'epsilon_1_arp_reply_ratio': eps1, 'epsilon_2_sender_ip_density': eps2,
            }
            arp_rows.append(d)
            while events and events[0][0] <= end_t:
                events.popleft()
        return arp_rows


# ═════════════════════════════════════════════════════════════════
# LOG1P TRANSFORM
# ═════════════════════════════════════════════════════════════════
def apply_log1p(df):
    for col in LOG1P_FEATURES:
        if col in df.columns:
            df[col] = df[col].apply(lambda x: math.log1p(abs(x)) if x >= 0 else 0)
    return df


# ═════════════════════════════════════════════════════════════════
# WORKER PROCESS
# ═════════════════════════════════════════════════════════════════
def flow_processor(worker_id, queue, stop_event, mode, interval):
    tracker = FlowTracker(mode, worker_id=worker_id)
    last_flush = time.time()
    total_rows = 0
    logging.info(f"[Worker {worker_id}] Started — PID {os.getpid()} — mode: LIVE")

    while not stop_event.is_set():
        try:
            pkt = queue.get(timeout=1)
            tracker.process(pkt)
        except:
            pass
        if time.time() - last_flush >= interval:
            rows = tracker.flush(force=True)
            if rows:
                df = pd.DataFrame(rows)
                df = apply_log1p(df)
                out_cols = META_COLS + FINAL_FEATURES
                for col in out_cols:
                    if col not in df.columns:
                        df[col] = 0
                df = df[out_cols]
                ts = time.strftime("%Y%m%d_%H%M%S")
                filename = f"{OUTPUT_DIR}/flows_{ts}_w{worker_id}_{os.getpid()}.csv"
                df.to_csv(filename, index=False)
                total_rows += len(df)
                logging.info(f"[Worker {worker_id}] Saved {len(df)} flows (total: {total_rows})")
            last_flush = time.time()

    rows = tracker.flush(force=True)
    if rows:
        df = pd.DataFrame(rows)
        df = apply_log1p(df)
        out_cols = META_COLS + FINAL_FEATURES
        for col in out_cols:
            if col not in df.columns:
                df[col] = 0
        df = df[out_cols]
        ts = time.strftime("%Y%m%d_%H%M%S")
        filename = f"{OUTPUT_DIR}/flows_{ts}_w{worker_id}_{os.getpid()}_final.csv"
        df.to_csv(filename, index=False)


# ═════════════════════════════════════════════════════════════════
# PACKET CAPTURE + DoS DETECTION
# ═════════════════════════════════════════════════════════════════
def capture_packets(interface, stop_event, queues):
    def handler(pkt):
        try:
            if ARP in pkt:
                for q in queues:
                    try:
                        q.put(pkt, block=False)
                    except:
                        pass
                return

            if IP not in pkt:
                return

            src   = pkt[IP].src
            dst   = pkt[IP].dst
            proto = pkt[IP].proto
            tcp_flags = None

            if proto == 6 and TCP in pkt:
                sport, dport = pkt[TCP].sport, pkt[TCP].dport
                prot_str = 'TCP'
                tcp_flags = int(pkt[TCP].flags)
            elif proto == 17 and UDP in pkt:
                sport, dport = pkt[UDP].sport, pkt[UDP].dport
                prot_str = 'UDP'
            elif proto == 1 and ICMP in pkt:
                sport, dport = 0, 0
                prot_str = 'ICMP'
            else:
                return

            # ── DoS Detection (runs on capture thread) ────────
            dos_alerts = dos_detector.process_packet(
                src_ip=src, dst_ip=dst,
                dst_port=dport if proto != 1 else 0,
                tcp_flags=tcp_flags,
            )
            for alert in dos_alerts:
                send_detection_alert(alert)

            # ── Flow sharding ─────────────────────────────────
            key_base  = sorted([(src, sport), (dst, dport)])
            flow_key  = tuple(key_base) + (prot_str,)
            worker_id = get_worker_id(flow_key)
            queues[worker_id].put(pkt, block=False)

        except:
            pass

    logging.info(f"[Capture] Sniffing on {interface} — ALL protocols + DoS detection")
    sniff(iface=interface, prn=handler, store=False,
          stop_filter=lambda _: stop_event.is_set())


# ═════════════════════════════════════════════════════════════════
# GRACEFUL SHUTDOWN
# ═════════════════════════════════════════════════════════════════
def signal_handler(sig, frame):
    logging.info("[*] Shutdown signal received — stopping all workers...")
    stop_event.set()

    # Send CLEAR to dashboard so it returns to MONITORING state
    try:
        requests.post(f"{DASHBOARD_URL}/clear", timeout=2)
        logging.info("[*] Sent CLEAR to dashboard")
    except Exception:
        pass

    time.sleep(3)
    logging.info("[*] IDS stopped cleanly.")
    exit(0)


# ═════════════════════════════════════════════════════════════════
# MAIN
# ═════════════════════════════════════════════════════════════════
def main():
    parser = argparse.ArgumentParser(description="dd3.py — PHANTOM IDS Orchestrator v3")
    parser.add_argument("-i", "--interface", required=True)
    parser.add_argument("--mode", choices=["live"], default="live")
    args = parser.parse_args()

    logging.info(f"[*] PHANTOM IDS v3 — 60-feature pipeline + DoS detection")
    logging.info(f"[*] Interface : {args.interface}")
    logging.info(f"[*] Workers   : {NUM_PROCESSES}")
    logging.info(f"[*] Detectors : ENTROPY_DROP, BURST_FLOOD, SYN_IMBALANCE")
    logging.info(f"[*] Whitelist : {WHITELIST}")
    logging.info(f"[*] Features  : {len(FINAL_FEATURES)} ML columns")

    signal.signal(signal.SIGINT,  signal_handler)
    signal.signal(signal.SIGTSTP, signal_handler)

    workers = []
    for i in range(NUM_PROCESSES):
        p = Process(target=flow_processor,
                    args=(i, worker_queues[i], stop_event, args.mode, CAPTURE_INTERVAL))
        p.daemon = True
        p.start()
        workers.append(p)
        logging.info(f"[*] Worker {i} started — PID {p.pid}")

    capture_packets(args.interface, stop_event, worker_queues)
    for p in workers:
        p.join(timeout=10)
    logging.info("[*] All workers finished.")


if __name__ == "__main__":
    main()


