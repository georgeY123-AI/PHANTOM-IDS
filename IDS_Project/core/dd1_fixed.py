"""
dd1_fixed.py — Dataset Capture Script v3 (PHANTOM Redesign)
=============================================================
PURPOSE:
    Dataset creation — captures labeled flows for training the ML model.
    Outputs exactly 60 features per row (redesigned feature set).
    Supports 5 capture modes: dos, brute, recon, normal, arp

WHAT CHANGED FROM v2 (60-feature redesign):
    ══════════════════════════════════════════════════════════════
    REMOVED (18 features):
      - IGMP, LLC          → always zero, dead weight
      - IPv                → always 1 for IP traffic, just a proxy for ARP synthetic
      - DHCP, Telnet, SMTP, IRC  → near-zero in lab, noise
      - AVG                → duplicate of average_packet_size
      - Min                → duplicate of min_packet_length
      - Max                → duplicate of max_packet_length
      - Std                → duplicate of packet_length_std (recomputed properly)
      - Variance           → derivable from std
      - flow_bytess        → highly correlated with Rate (total_bytes/duration)
      - bwd_psh_flags      → near-zero, weak signal
      - act_data_pkt_fwd   → weak discriminator
      - fwd_packet_length_min → highly correlated with min_packet_length
      - bwd_packet_length_min → highly correlated with min_packet_length

    ADDED (18 features — strong discriminators):
      - dst_port_entropy       → Shannon entropy of dst ports per source (RECON vs BRUTE)
      - unique_dst_ports       → count of unique dst ports in flow window (RECON high, BRUTE low)
      - syn_ack_ratio          → SYN/ACK ratio (DOS high SYN no ACK, NORMAL ~1:1)
      - handshake_complete_ratio → completed 3-way / total SYN (BRUTE completes, RECON doesn't)
      - rst_rate               → RST packets per second (BRUTE/RECON high, NORMAL low)
      - small_pkt_ratio        → % packets < 100 bytes (RECON/DOS high, NORMAL lower)
      - payload_size_entropy   → Shannon entropy of packet sizes (NORMAL high diversity)
      - pkt_burst_count        → number of bursts (>10 pkts in 0.1s) in flow
      - flow_idle_ratio        → idle_time / total_duration (BRUTE has gaps between attempts)
      - retransmission_rate    → duplicate SEQ numbers / total (DOS causes retransmissions)
      - avg_ttl_deviation      → std of TTL values (spoofed DOS has varied TTL)
      - flag_diversity         → count of unique TCP flag combinations seen
      - arp_gratuitous_count   → gratuitous ARP packets (ARP_SPOOF key indicator)
      - arp_duplicate_ip_count → IPs claimed by multiple MACs (ARP_SPOOF key indicator)
      - arp_reply_no_request   → replies with no matching request (ARP_SPOOF key indicator)
      - arp_mac_ip_changes     → MAC-IP binding changes in window (ARP_SPOOF key indicator)
      - arp_request_storm      → excessive ARP requests from one source
      - arp_flux_score         → composite ARP anomaly score (weighted combination)

    KEPT (42 features):
      Header_Length, Protocol_Type, Time_To_Live, Rate,
      fin_flag_number, syn_flag_number, rst_flag_number, psh_flag_number,
      ack_flag_number, ece_flag_number, cwr_flag_number,
      HTTP, HTTPS, DNS, SSH,
      TCP, UDP, ARP, ICMP,
      Tot_sum, IAT, Number,
      destination_port, connection_attempts,
      fwd_packet_length_max, fwd_packet_length_mean,
      bwd_packet_length_max, bwd_packet_length_mean,
      min_packet_length, max_packet_length,
      fwd_header_length, bwd_header_length,
      init_win_bytes_forward, init_win_bytes_backward,
      flow_duration,
      total_length_of_fwd_packets, total_length_of_bwd_packets,
      fwd_packetss, bwd_packetss,
      average_packet_size, packet_length_mean,
      epsilon_1_arp_reply_ratio, epsilon_2_sender_ip_density

    LOG1P FEATURES (updated list — 20 features):
      flow_duration, IAT, fwd_packetss, bwd_packetss,
      fin_flag_number, rst_flag_number, psh_flag_number,
      ece_flag_number, cwr_flag_number,
      bwd_packet_length_mean, bwd_packet_length_max, min_packet_length,
      total_length_of_bwd_packets, bwd_header_length,
      init_win_bytes_forward, init_win_bytes_backward,
      ARP, ICMP, TCP, UDP
    ══════════════════════════════════════════════════════════════

USAGE:
    sudo python3 dd1_fixed.py -i eth1 --mode dos
    sudo python3 dd1_fixed.py -i eth1 --mode brute
    sudo python3 dd1_fixed.py -i eth1 --mode recon
    sudo python3 dd1_fixed.py -i eth1 --mode normal
    sudo python3 dd1_fixed.py -i eth1 --mode arp

OUTPUT:
    /home/kali/IDS_Project/output/flows_<mode>_<timestamp>_w<id>_<pid>.csv
    Each row has: 4 metadata cols + 50 ML feature cols
"""

import argparse
import time
import os
import math
import hashlib
from collections import defaultdict, deque, Counter
from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, Ether, Raw
import pandas as pd
from multiprocessing import Process, Queue, Event
import logging
import signal

# ── Logging Setup ────────────────────────────────────────────────
timestamp  = time.strftime("%Y%m%d_%H%M%S")
LOG_DIR    = "/home/kali/IDS_Project/logs"
OUTPUT_DIR = "/home/kali/IDS_Project/output"
os.makedirs(LOG_DIR,    exist_ok=True)
os.makedirs(OUTPUT_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(f'{LOG_DIR}/dataset_capture_{timestamp}.log'),
        logging.StreamHandler()
    ]
)

# ── Configuration ────────────────────────────────────────────────
CAPTURE_INTERVAL = 20       # Seconds between CSV flushes
FLOW_TIMEOUT     = 8        # Seconds of inactivity before flow expires
CONN_WINDOW      = 30       # Window for connection attempt counting
ARP_WINDOW       = 10       # Sliding window for epsilon computation (seconds)
NUM_PROCESSES    = 4        # Number of worker processes
QUEUE_SIZE       = 200000   # Max packets per worker queue

# ── Global State ─────────────────────────────────────────────────
stop_event    = Event()
worker_queues = [Queue(maxsize=QUEUE_SIZE) for _ in range(NUM_PROCESSES)]

# ── The 14 features that get log1p (final — zero dead features) ──────
LOG1P_FEATURES = [
    'flow_duration', 'IAT', 'fwd_packetss', 'bwd_packetss',
    'fin_flag_number', 'rst_flag_number', 'psh_flag_number',
    'bwd_packet_length_mean', 'bwd_packet_length_max', 'min_packet_length',
    'total_length_of_bwd_packets', 'bwd_header_length',
    'init_win_bytes_forward', 'init_win_bytes_backward',
]

# ── Final 50 ML feature columns (in order) ──────────────────────
FINAL_FEATURES = [
    # ── Core packet stats (10) ───────────────────────────────
    "Header_Length", "Protocol_Type", "Time_To_Live", "Rate",
    "fin_flag_number", "syn_flag_number", "rst_flag_number", "psh_flag_number",
    "ack_flag_number",
    "Tot_sum",

    # ── Timing & volume (2) ──────────────────────────────────
    "IAT", "Number",

    # ── Flow direction stats (18) ────────────────────────────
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

    # ── Behavioral discriminators (12) ───────────────────────
    "dst_port_entropy",
    "unique_dst_ports",
    "syn_ack_ratio",
    "handshake_complete_ratio",
    "rst_rate",
    "small_pkt_ratio",
    "payload_size_entropy",
    "pkt_burst_count",
    "flow_idle_ratio",
    "retransmission_rate",
    "avg_ttl_deviation",
    "flag_diversity",

    # ── ARP-specific (6) ─────────────────────────────────────
    "arp_gratuitous_count",
    "arp_duplicate_ip_count",
    "arp_reply_no_request",
    "arp_mac_ip_changes",
    "arp_request_storm",
    "arp_flux_score",

    # ── Epsilon (2) ──────────────────────────────────────────
    "epsilon_1_arp_reply_ratio",
    "epsilon_2_sender_ip_density",
]

assert len(FINAL_FEATURES) == 50, f"Feature count mismatch: {len(FINAL_FEATURES)}"

# Metadata columns (not ML features — for analysis only)
META_COLS = ['flow_id', 'attack_type', 'start_time', 'end_time']


# ═════════════════════════════════════════════════════════════════
# SHARDING FUNCTION
# ═════════════════════════════════════════════════════════════════
def get_worker_id(flow_key):
    key_str  = str(flow_key).encode()
    hash_val = int(hashlib.md5(key_str).hexdigest(), 16)
    return hash_val % NUM_PROCESSES


# ═════════════════════════════════════════════════════════════════
# FLOW ID GENERATOR
# ═════════════════════════════════════════════════════════════════
def generate_flow_id(key, start_time):
    return hashlib.sha1(f"{key}-{start_time}".encode()).hexdigest()


# ═════════════════════════════════════════════════════════════════
# HELPER: Shannon Entropy
# ═════════════════════════════════════════════════════════════════
def shannon_entropy(values):
    """Compute Shannon entropy of a list of values."""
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
# FLOW CLASS — 60-feature output (v3 redesigned)
# ═════════════════════════════════════════════════════════════════
class Flow:
    def __init__(self, key, label, protocol):
        self.key        = key
        self.label      = label
        self.protocol   = protocol   # 'TCP', 'UDP', 'ICMP'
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

        # IAT tracking
        self.pkt_times = []

        # ── NEW: Behavioral tracking ────────────────────────
        self.all_pkt_sizes     = []       # every packet size for entropy
        self.tcp_flag_combos   = set()    # unique flag combinations seen
        self.ttl_values        = []       # for avg_ttl_deviation
        self.syn_count         = 0        # raw SYN count (for syn_ack_ratio)
        self.ack_count         = 0        # raw ACK count
        self.rst_count         = 0        # raw RST count
        self.handshake_syn     = 0        # SYN packets initiated
        self.handshake_synack  = 0        # SYN+ACK responses seen
        self.seq_numbers       = []       # for retransmission detection
        self.dst_ports_seen    = []       # destination ports (for entropy & unique count)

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

                # Track SYN/ACK/RST for behavioral features
                if flags & 0x02:  # SYN
                    self.syn_count += 1
                    if not (flags & 0x10):  # pure SYN (not SYN+ACK)
                        self.handshake_syn += 1
                    else:  # SYN+ACK
                        self.handshake_synack += 1
                if flags & 0x10:  # ACK
                    self.ack_count += 1
                if flags & 0x04:  # RST
                    self.rst_count += 1

                # Track SEQ numbers for retransmission detection
                if hasattr(pkt[TCP], 'seq'):
                    self.seq_numbers.append(pkt[TCP].seq)

                # Track destination ports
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
        """Store TTL values for deviation computation."""
        self.ttl_values.append(ttl)

    def _compute_iat_stats(self):
        """Compute mean IAT from packet timestamps."""
        if len(self.pkt_times) < 2:
            return 0.0
        iats = []
        for i in range(1, len(self.pkt_times)):
            iats.append(self.pkt_times[i] - self.pkt_times[i - 1])
        if not iats:
            return 0.0
        return round(sum(iats) / len(iats), 6)

    def _compute_behavioral_features(self):
        """Compute the 12 new behavioral discriminator features."""
        total_pkts = self.total_fwd + self.total_bwd
        duration_sec = (float(self.end_time) - float(self.start_time)) \
                       if self.start_time and self.end_time else 0.0

        # 1. dst_port_entropy — Shannon entropy of destination ports
        dst_port_entropy = shannon_entropy(self.dst_ports_seen)

        # 2. unique_dst_ports — count of unique destination ports
        unique_dst_ports = len(set(self.dst_ports_seen))

        # 3. syn_ack_ratio — SYN / (ACK + 1)
        syn_ack_ratio = round(self.syn_count / (self.ack_count + 1), 4)

        # 4. handshake_complete_ratio — SYN+ACK / (SYN + 1)
        handshake_complete_ratio = round(
            self.handshake_synack / (self.handshake_syn + 1), 4)

        # 5. rst_rate — RST packets per second
        rst_rate = round(self.rst_count / duration_sec, 4) if duration_sec > 0 else 0.0

        # 6. small_pkt_ratio — fraction of packets < 100 bytes
        small_count = sum(1 for s in self.all_pkt_sizes if s < 100)
        small_pkt_ratio = round(small_count / total_pkts, 4) if total_pkts > 0 else 0.0

        # 7. payload_size_entropy — Shannon entropy of packet sizes
        payload_size_entropy = shannon_entropy(self.all_pkt_sizes)

        # 8. pkt_burst_count — number of bursts (>10 pkts in 0.1s window)
        pkt_burst_count = 0
        if len(self.pkt_times) > 10:
            burst_window = 0.1  # 100ms
            i = 0
            while i < len(self.pkt_times):
                j = i
                while j < len(self.pkt_times) and \
                      self.pkt_times[j] - self.pkt_times[i] <= burst_window:
                    j += 1
                if j - i > 10:
                    pkt_burst_count += 1
                    i = j  # skip past this burst
                else:
                    i += 1

        # 9. flow_idle_ratio — fraction of flow duration that is idle
        #    (gaps > 1 second between consecutive packets)
        idle_time = 0.0
        if len(self.pkt_times) >= 2:
            for i in range(1, len(self.pkt_times)):
                gap = self.pkt_times[i] - self.pkt_times[i-1]
                if gap > 1.0:
                    idle_time += gap
        flow_idle_ratio = round(idle_time / duration_sec, 4) if duration_sec > 0 else 0.0

        # 10. retransmission_rate — duplicate SEQ numbers / total
        retransmission_rate = 0.0
        if len(self.seq_numbers) > 1:
            seq_counter = Counter(self.seq_numbers)
            duplicates = sum(c - 1 for c in seq_counter.values() if c > 1)
            retransmission_rate = round(duplicates / len(self.seq_numbers), 4)

        # 11. avg_ttl_deviation — std deviation of TTL values
        avg_ttl_deviation = 0.0
        if len(self.ttl_values) >= 2:
            mean_ttl = sum(self.ttl_values) / len(self.ttl_values)
            variance = sum((t - mean_ttl) ** 2 for t in self.ttl_values) / len(self.ttl_values)
            avg_ttl_deviation = round(math.sqrt(variance), 4)

        # 12. flag_diversity — count of unique TCP flag combinations
        flag_diversity = len(self.tcp_flag_combos)

        return {
            'dst_port_entropy':          dst_port_entropy,
            'unique_dst_ports':          unique_dst_ports,
            'syn_ack_ratio':             syn_ack_ratio,
            'handshake_complete_ratio':  handshake_complete_ratio,
            'rst_rate':                  rst_rate,
            'small_pkt_ratio':           small_pkt_ratio,
            'payload_size_entropy':      payload_size_entropy,
            'pkt_burst_count':           pkt_burst_count,
            'flow_idle_ratio':           flow_idle_ratio,
            'retransmission_rate':       retransmission_rate,
            'avg_ttl_deviation':         avg_ttl_deviation,
            'flag_diversity':            flag_diversity,
        }

    def to_dict(self, arp_tracker=None):
        """
        Full 50-feature output + 4 metadata columns.
        arp_tracker: reference to ARPTracker for epsilon & ARP features.
        """
        duration    = round((self.end_time - self.start_time) * 1e6, 2) \
                      if self.start_time and self.end_time else 0
        total_pkts  = self.total_fwd + self.total_bwd
        total_bytes = self.total_fwd_bytes + self.total_bwd_bytes
        mean_fn     = lambda lst: round(sum(lst) / len(lst), 4) if lst else 0

        iat = self._compute_iat_stats()
        behavioral = self._compute_behavioral_features()

        # ARP features (epsilon + 6 new ARP-specific)
        eps1, eps2 = 0.0, 0.0
        arp_features = {
            'arp_gratuitous_count':   0,
            'arp_duplicate_ip_count': 0,
            'arp_reply_no_request':   0,
            'arp_mac_ip_changes':     0,
            'arp_request_storm':      0,
            'arp_flux_score':         0.0,
        }
        if arp_tracker:
            eps1, eps2 = arp_tracker.get_epsilon_for_flow(self)
            arp_features = arp_tracker.get_arp_features_for_flow(self)

        dport = self.key[1][1]

        d = {
            # ── Metadata ────────────────────────────────────────
            'flow_id':         self.flow_id,
            'attack_type':     self.label,
            'start_time':      self.start_time,
            'end_time':        self.end_time,

            # ── Core packet stats (10) ──────────────────────────
            'Header_Length':    sum(self.fwd_headers) + sum(self.bwd_headers),
            'Protocol_Type':   {'TCP': 6, 'UDP': 17, 'ICMP': 1}.get(self.protocol, 0),
            'Time_To_Live':    self.ttl_values[0] if self.ttl_values else 0,
            'Rate':            round(total_pkts / (duration / 1e6), 4) if duration else 0,

            'fin_flag_number': self.fwd_flags['F'] + self.bwd_flags['F'],
            'syn_flag_number': self.fwd_flags['S'] + self.bwd_flags['S'],
            'rst_flag_number': self.fwd_flags['R'] + self.bwd_flags['R'],
            'psh_flag_number': self.fwd_flags['P'] + self.bwd_flags['P'],
            'ack_flag_number': self.fwd_flags['A'] + self.bwd_flags['A'],

            'Tot_sum':         total_bytes,

            # ── Timing & volume (2) ─────────────────────────────
            'IAT':             iat,
            'Number':          total_pkts,

            # ── Flow direction stats (18) ────────────────────────
            'destination_port':            dport,
            'connection_attempts':         self.conn_attempts,
            'fwd_packet_length_max':       max(self.fwd_lens) if self.fwd_lens else 0,
            'fwd_packet_length_mean':      mean_fn(self.fwd_lens),
            'bwd_packet_length_max':       max(self.bwd_lens) if self.bwd_lens else 0,
            'bwd_packet_length_mean':      mean_fn(self.bwd_lens),
            'min_packet_length':           self.min_pkt_len if self.min_pkt_len != float('inf') else 0,
            'max_packet_length':           self.max_pkt_len,
            'fwd_header_length':           sum(self.fwd_headers),
            'bwd_header_length':           sum(self.bwd_headers),
            'init_win_bytes_forward':      self.init_win_bytes_fwd,
            'init_win_bytes_backward':     self.init_win_bytes_bwd,
            'flow_duration':               duration,
            'total_length_of_fwd_packets': self.total_fwd_bytes,
            'total_length_of_bwd_packets': self.total_bwd_bytes,
            'fwd_packetss':   round(self.total_fwd / (duration / 1e6), 4) if duration else 0,
            'bwd_packetss':   round(self.total_bwd / (duration / 1e6), 4) if duration else 0,
            'average_packet_size':         round(total_bytes / total_pkts, 2) if total_pkts else 0,

            # ── Behavioral discriminators (12) ──────────────────
            **behavioral,

            # ── ARP-specific (6) ────────────────────────────────
            **arp_features,

            # ── Epsilon (2) ─────────────────────────────────────
            'epsilon_1_arp_reply_ratio':   eps1,
            'epsilon_2_sender_ip_density': eps2,
        }

        return d


# ═════════════════════════════════════════════════════════════════
# ARP TRACKER — Computes ε₁, ε₂, and 6 new ARP features
# ═════════════════════════════════════════════════════════════════
class ARPTracker:
    """
    Tracks ARP request/reply activity per source MAC in a sliding window.
    Provides epsilon features AND 6 new ARP-specific behavioral features.
    """
    def __init__(self, window=ARP_WINDOW):
        self.window = window
        # Per source MAC: deque of (timestamp, opcode, sender_ip, sender_mac, target_ip)
        self.mac_events = defaultdict(deque)
        # Global: track all MAC→IP bindings seen
        self.mac_ip_bindings = defaultdict(set)  # MAC → set of IPs claimed
        self.ip_mac_bindings = defaultdict(set)  # IP → set of MACs claiming it
        # Track requests for matching with replies
        self.pending_requests = defaultdict(deque)  # target_ip → deque of (ts, src_mac)
        self.arp_pkt_count = 0

    def record(self, pkt):
        """Record an ARP packet with full metadata."""
        if ARP not in pkt:
            return
        try:
            src_mac   = pkt[ARP].hwsrc
            opcode    = pkt[ARP].op       # 1=request, 2=reply
            sender_ip = pkt[ARP].psrc
            target_ip = pkt[ARP].pdst
            ts        = float(pkt.time)

            self.mac_events[src_mac].append((ts, opcode, sender_ip, src_mac, target_ip))
            self.arp_pkt_count += 1

            # Track MAC↔IP bindings
            self.mac_ip_bindings[src_mac].add(sender_ip)
            self.ip_mac_bindings[sender_ip].add(src_mac)

            # Track request/reply matching
            if opcode == 1:  # request
                self.pending_requests[target_ip].append((ts, src_mac))
            # Cleanup old requests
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
        """
        Compute ε₁ and ε₂ using the ARP events within the flow's time window.
        """
        if not flow.start_time or not self.mac_events:
            return 0.0, 0.0

        flow_start = float(flow.start_time)
        flow_end   = float(flow.end_time) if flow.end_time else flow_start + self.window

        total_requests = 0
        total_replies  = 0
        unique_ips     = set()
        total_arp      = 0

        for mac, events in self.mac_events.items():
            for ts, opcode, sender_ip, _, _ in events:
                if flow_start - self.window <= ts <= flow_end + self.window:
                    total_arp += 1
                    if opcode == 1:
                        total_requests += 1
                    elif opcode == 2:
                        total_replies += 1
                    unique_ips.add(sender_ip)

        eps1 = round(total_replies / (total_requests + 1), 4)
        eps2 = round(len(unique_ips) / total_arp, 4) if total_arp > 0 else 0.0

        return eps1, eps2

    def get_arp_features_for_flow(self, flow):
        """
        Compute 6 new ARP-specific features for a flow's time window.
        These are the KEY features for ARP spoofing detection.
        """
        if not flow.start_time or not self.mac_events:
            return {
                'arp_gratuitous_count':   0,
                'arp_duplicate_ip_count': 0,
                'arp_reply_no_request':   0,
                'arp_mac_ip_changes':     0,
                'arp_request_storm':      0,
                'arp_flux_score':         0.0,
            }

        flow_start = float(flow.start_time)
        flow_end   = float(flow.end_time) if flow.end_time else flow_start + self.window

        gratuitous_count  = 0
        reply_no_request  = 0
        request_counts    = defaultdict(int)  # per source MAC
        window_mac_ip     = defaultdict(set)  # MAC → IPs in this window
        window_ip_mac     = defaultdict(set)  # IP → MACs in this window

        for mac, events in self.mac_events.items():
            for ts, opcode, sender_ip, src_mac, target_ip in events:
                if flow_start - self.window <= ts <= flow_end + self.window:
                    window_mac_ip[src_mac].add(sender_ip)
                    window_ip_mac[sender_ip].add(src_mac)

                    if opcode == 1:  # request
                        request_counts[src_mac] += 1
                        # Gratuitous: request where sender_ip == target_ip
                        if sender_ip == target_ip:
                            gratuitous_count += 1

                    elif opcode == 2:  # reply
                        # Reply with no matching request
                        pending = self.pending_requests.get(sender_ip, deque())
                        has_request = False
                        for req_ts, req_mac in pending:
                            if abs(ts - req_ts) < self.window:
                                has_request = True
                                break
                        if not has_request:
                            reply_no_request += 1

        # arp_duplicate_ip_count: IPs claimed by >1 MAC
        duplicate_ip_count = sum(1 for ip, macs in window_ip_mac.items()
                                 if len(macs) > 1)

        # arp_mac_ip_changes: MACs that claim >1 IP
        mac_ip_changes = sum(len(ips) - 1 for mac, ips in window_mac_ip.items()
                            if len(ips) > 1)

        # arp_request_storm: max requests from any single source
        request_storm = max(request_counts.values()) if request_counts else 0

        # arp_flux_score: weighted composite anomaly
        #   High score = likely ARP spoofing
        flux_score = round(
            gratuitous_count * 3.0 +
            duplicate_ip_count * 5.0 +
            reply_no_request * 2.0 +
            mac_ip_changes * 4.0 +
            (request_storm / 10.0 if request_storm > 5 else 0),
            4
        )

        return {
            'arp_gratuitous_count':   gratuitous_count,
            'arp_duplicate_ip_count': duplicate_ip_count,
            'arp_reply_no_request':   reply_no_request,
            'arp_mac_ip_changes':     mac_ip_changes,
            'arp_request_storm':      request_storm,
            'arp_flux_score':         flux_score,
        }

    def cleanup(self, current_time):
        """Remove events older than 2x window."""
        cutoff = current_time - (self.window * 2)
        for mac in list(self.mac_events.keys()):
            dq = self.mac_events[mac]
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            if not dq:
                del self.mac_events[mac]


# ═════════════════════════════════════════════════════════════════
# FLOW TRACKER
# ═════════════════════════════════════════════════════════════════
class FlowTracker:
    def __init__(self, mode, worker_id=0):
        self.flows           = {}
        self.completed_flows = []
        self.conn_frequency  = defaultdict(deque)
        self.label           = "" if mode.lower() == "live" else mode.upper()
        self.arp_tracker     = ARPTracker()
        self.worker_id       = worker_id

    def process(self, pkt):
        # ── Handle ARP packets (Layer 2, no IP) ─────────────
        if ARP in pkt:
            self.arp_tracker.record(pkt)
            return

        if IP not in pkt:
            return

        ttl = pkt[IP].ttl

        proto = pkt[IP].proto
        if proto == 6 and TCP in pkt:
            protocol     = 'TCP'
            sport, dport = pkt[TCP].sport, pkt[TCP].dport
        elif proto == 17 and UDP in pkt:
            protocol     = 'UDP'
            sport, dport = pkt[UDP].sport, pkt[UDP].dport
        elif proto == 1 and ICMP in pkt:
            protocol     = 'ICMP'
            sport, dport = 0, 0
        else:
            return

        src, dst  = pkt[IP].src, pkt[IP].dst
        key_base  = sorted([(src, sport), (dst, dport)])
        key       = tuple(key_base) + (protocol,)
        direction = 'fwd' if (src, sport) < (dst, dport) else 'bwd'

        flow = self.flows.get(key)
        if not flow:
            if protocol == 'TCP':
                if not (TCP in pkt and pkt[TCP].flags & 0x02):
                    return
            flow            = Flow(key, self.label, protocol)
            self.flows[key] = flow

        flow.update_ttl(ttl)

        now = pkt.time
        if TCP in pkt and pkt[TCP].flags & 0x02:
            freq_key = (src, dst, dport)
            dq       = self.conn_frequency[freq_key]
            dq.append(now)
            while dq and now - dq[0] > CONN_WINDOW:
                dq.popleft()
            flow.conn_attempts = len(dq)

        flow.update(pkt, direction)
        if flow.closed:
            self.completed_flows.append(flow)
            del self.flows[key]

    def flush(self, force=False):
        now     = time.time()
        rows    = []
        expired = []

        self.arp_tracker.cleanup(now)

        flushed_flow_ranges = []

        for key, flow in self.flows.items():
            if force or (flow.last_seen and now - flow.last_seen > FLOW_TIMEOUT):
                expired.append(key)
                if (flow.total_fwd + flow.total_bwd) >= 1:
                    rows.append(flow.to_dict(arp_tracker=self.arp_tracker))
                    if flow.start_time and flow.end_time:
                        flushed_flow_ranges.append(
                            (float(flow.start_time), float(flow.end_time)))

        for key in expired:
            del self.flows[key]

        for flow in self.completed_flows:
            if (flow.total_fwd + flow.total_bwd) >= 1:
                rows.append(flow.to_dict(arp_tracker=self.arp_tracker))
                if flow.start_time and flow.end_time:
                    flushed_flow_ranges.append(
                        (float(flow.start_time), float(flow.end_time)))
        self.completed_flows.clear()

        # ── Synthesize ARP-only flows (worker 0 only) ────────────
        if self.worker_id == 0:
            arp_rows = self._synthesize_arp_flows(now, flushed_flow_ranges)
            rows.extend(arp_rows)

        return rows

    def _synthesize_arp_flows(self, now, flushed_flow_ranges):
        """
        Create synthetic flow rows from ARP-only activity.
        Now includes the 6 new ARP-specific features.
        """
        arp_rows = []
        cutoff = now - self.arp_tracker.window * 2

        for mac, events in list(self.arp_tracker.mac_events.items()):
            recent = [(ts, op, ip, sm, tip) for ts, op, ip, sm, tip in events if ts > cutoff]
            if not recent:
                continue

            pkt_count = len(recent)
            if pkt_count < 2:
                continue

            mac_start = recent[0][0]
            mac_end   = recent[-1][0]
            has_ip_flow = False

            for key, flow in self.flows.items():
                if flow.start_time and flow.end_time:
                    fs = float(flow.start_time)
                    fe = float(flow.end_time)
                    if fs <= mac_end and fe >= mac_start:
                        has_ip_flow = True
                        break

            if not has_ip_flow:
                for fs, fe in flushed_flow_ranges:
                    if fs <= mac_end and fe >= mac_start:
                        has_ip_flow = True
                        break

            if has_ip_flow:
                continue

            # ── Build synthetic ARP flow row ──────────────────────
            timestamps = [ts for ts, _, _, _, _ in recent]
            start_t    = timestamps[0]
            end_t      = timestamps[-1]
            duration   = round((end_t - start_t) * 1e6, 2)

            iats = [timestamps[i] - timestamps[i-1] for i in range(1, len(timestamps))]
            mean_iat = round(sum(iats) / len(iats), 6) if iats else 0.0

            # Compute epsilon for this MAC's window
            request_count = sum(1 for _, op, _, _, _ in recent if op == 1)
            reply_count   = sum(1 for _, op, _, _, _ in recent if op == 2)
            unique_ips    = set(ip for _, _, ip, _, _ in recent)

            eps1 = round(reply_count / (request_count + 1), 4)
            eps2 = round(len(unique_ips) / pkt_count, 4) if pkt_count > 0 else 0.0

            # Compute ARP-specific features for this synthetic flow
            gratuitous = sum(1 for _, op, ip, _, tip in recent if op == 1 and ip == tip)

            # Check for unsolicited replies
            unsolicited_replies = 0
            for _, op, sender_ip, _, _ in recent:
                if op == 2:
                    pending = self.arp_tracker.pending_requests.get(sender_ip, deque())
                    if not any(abs(start_t - rt) < self.arp_tracker.window for rt, _ in pending):
                        unsolicited_replies += 1

            # Duplicate IPs (in this window)
            ip_to_macs = defaultdict(set)
            for _, _, ip, sm, _ in recent:
                ip_to_macs[ip].add(sm)
            dup_ips = sum(1 for ip, macs in ip_to_macs.items() if len(macs) > 1)

            # MAC-IP changes
            mac_to_ips = defaultdict(set)
            for _, _, ip, sm, _ in recent:
                mac_to_ips[sm].add(ip)
            mac_changes = sum(len(ips) - 1 for m, ips in mac_to_ips.items() if len(ips) > 1)

            flux_score = round(
                gratuitous * 3.0 + dup_ips * 5.0 +
                unsolicited_replies * 2.0 + mac_changes * 4.0 +
                (request_count / 10.0 if request_count > 5 else 0), 4
            )

            arp_pkt_size = 42  # typical ARP packet size

            d = {
                'flow_id':     hashlib.sha1(f"ARP-{mac}-{start_t}".encode()).hexdigest(),
                'attack_type': self.label,
                'start_time':  start_t,
                'end_time':    end_t,

                # Core stats — zeros for non-IP
                'Header_Length': 0, 'Protocol_Type': 0,
                'Time_To_Live': 0, 'Rate': round(pkt_count / (duration / 1e6), 4) if duration else 0,
                'fin_flag_number': 0, 'syn_flag_number': 0, 'rst_flag_number': 0,
                'psh_flag_number': 0, 'ack_flag_number': 0,
                'Tot_sum': pkt_count * arp_pkt_size,
                'IAT': mean_iat, 'Number': pkt_count,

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
                'bwd_packetss': 0,
                'average_packet_size': arp_pkt_size,

                # Behavioral — zeroed for ARP-only flows
                'dst_port_entropy': 0, 'unique_dst_ports': 0,
                'syn_ack_ratio': 0, 'handshake_complete_ratio': 0,
                'rst_rate': 0, 'small_pkt_ratio': 1.0,
                'payload_size_entropy': 0, 'pkt_burst_count': 0,
                'flow_idle_ratio': 0, 'retransmission_rate': 0,
                'avg_ttl_deviation': 0, 'flag_diversity': 0,

                # ARP-specific — the real signal
                'arp_gratuitous_count':   gratuitous,
                'arp_duplicate_ip_count': dup_ips,
                'arp_reply_no_request':   unsolicited_replies,
                'arp_mac_ip_changes':     mac_changes,
                'arp_request_storm':      request_count,
                'arp_flux_score':         flux_score,

                'epsilon_1_arp_reply_ratio':   eps1,
                'epsilon_2_sender_ip_density': eps2,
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
    tracker    = FlowTracker(mode, worker_id=worker_id)
    last_flush = time.time()
    total_rows = 0

    logging.info(f"[Worker {worker_id}] Started — PID {os.getpid()} — mode: {mode.upper()}")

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
                ts       = time.strftime("%Y%m%d_%H%M%S")
                filename = f"{OUTPUT_DIR}/flows_{mode}_{ts}_w{worker_id}_{os.getpid()}.csv"
                df.to_csv(filename, index=False)
                total_rows += len(df)
                logging.info(f"[Worker {worker_id}] Saved {len(df)} flows (total: {total_rows}) → {filename}")
            last_flush = time.time()

    # Final flush
    rows = tracker.flush(force=True)
    if rows:
        df = pd.DataFrame(rows)
        df = apply_log1p(df)
        out_cols = META_COLS + FINAL_FEATURES
        for col in out_cols:
            if col not in df.columns:
                df[col] = 0
        df = df[out_cols]
        ts       = time.strftime("%Y%m%d_%H%M%S")
        filename = f"{OUTPUT_DIR}/flows_{mode}_{ts}_w{worker_id}_{os.getpid()}_final.csv"
        df.to_csv(filename, index=False)
        total_rows += len(df)
        logging.info(f"[Worker {worker_id}] Final flush: {len(df)} flows (grand total: {total_rows}) → {filename}")


# ═════════════════════════════════════════════════════════════════
# PACKET CAPTURE (TCP + UDP + ICMP + ARP)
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

            if proto == 6 and TCP in pkt:
                sport, dport = pkt[TCP].sport, pkt[TCP].dport
                prot_str = 'TCP'
            elif proto == 17 and UDP in pkt:
                sport, dport = pkt[UDP].sport, pkt[UDP].dport
                prot_str = 'UDP'
            elif proto == 1 and ICMP in pkt:
                sport, dport = 0, 0
                prot_str = 'ICMP'
            else:
                return

            key_base  = sorted([(src, sport), (dst, dport)])
            flow_key  = tuple(key_base) + (prot_str,)
            worker_id = get_worker_id(flow_key)

            queues[worker_id].put(pkt, block=False)
        except:
            pass

    logging.info(f"[Capture] Sniffing on {interface} — ALL protocols — sharding across {len(queues)} workers")
    sniff(
        iface=interface,
        prn=handler,
        store=False,
        stop_filter=lambda _: stop_event.is_set()
    )


# ═════════════════════════════════════════════════════════════════
# GRACEFUL SHUTDOWN
# ═════════════════════════════════════════════════════════════════
def signal_handler(sig, frame):
    logging.info("[*] Shutdown signal received — stopping all workers...")
    stop_event.set()
    time.sleep(3)
    logging.info("[*] Dataset capture stopped cleanly.")
    exit(0)


# ═════════════════════════════════════════════════════════════════
# MAIN
# ═════════════════════════════════════════════════════════════════
def main():
    global FLOW_TIMEOUT, CAPTURE_INTERVAL

    parser = argparse.ArgumentParser(description="dd1_fixed.py — Dataset Capture (60-feature v3)")
    parser.add_argument("-i", "--interface", required=True, help="Network interface (e.g. eth1)")
    parser.add_argument("--mode", choices=["dos", "brute", "recon", "normal", "arp"],
                        required=True, help="Capture mode (attack type or normal)")
    args = parser.parse_args()

    FLOW_TIMEOUT     = 8
    CAPTURE_INTERVAL = 20

    label_map = {
        'dos':    'DOS',
        'brute':  'BRUTE',
        'recon':  'RECON',
        'normal': 'NORMAL',
        'arp':    'ARP_SPOOF',
    }
    mode_label = label_map[args.mode]

    logging.info(f"[*] DATASET mode: {mode_label}")
    logging.info(f"[*] Interface : {args.interface}")
    logging.info(f"[*] Workers   : {NUM_PROCESSES}")
    logging.info(f"[*] Output    : {OUTPUT_DIR}")
    logging.info(f"[*] Features  : {len(FINAL_FEATURES)} ML + {len(META_COLS)} metadata = {len(FINAL_FEATURES) + len(META_COLS)} columns")

    signal.signal(signal.SIGINT,  signal_handler)
    signal.signal(signal.SIGTSTP, signal_handler)

    os.makedirs(OUTPUT_DIR, exist_ok=True)

    workers = []
    for i in range(NUM_PROCESSES):
        p = Process(
            target=flow_processor,
            args=(i, worker_queues[i], stop_event, args.mode, CAPTURE_INTERVAL)
        )
        p.daemon = True
        p.start()
        workers.append(p)
        logging.info(f"[*] Worker {i} started — PID {p.pid}")

    capture_packets(args.interface, stop_event, worker_queues)

    for p in workers:
        p.join(timeout=10)

    logging.info("[*] All workers finished. Exiting.")


if __name__ == "__main__":
    main()
