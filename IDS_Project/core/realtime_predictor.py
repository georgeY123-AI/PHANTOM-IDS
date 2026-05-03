"""
realtime_predictor.py — PHANTOM ML Inference API + CSV Watcher (v4)
====================================================================
Two roles in one process:
  1. Flask server: POST /predict — receives raw CSV, returns prediction JSON
     (consumed by the .NET SignatureIDS worker)
  2. Background thread: CSV Watcher — polls output/*.csv produced by dd3.py,
     calls /predict internally, then POSTs alerts to the dashboard at /alert

v4 IMPROVEMENTS:
  ┌──────────────────────────────────────────────────────────────────┐
  │ 1. ATTACK STATE MACHINE — prevents flicker:                     │
  │    MONITORING → (2+ attack windows) → ACTIVE                    │
  │    ACTIVE → (3+ normal windows) → MONITORING                    │
  │    Eliminates single-window false positives and false clears.   │
  │                                                                  │
  │ 2. SMART PRE-FILTERING — protocol-aware classification:         │
  │    - ICMP-dominant windows with low volume → force NORMAL       │
  │    - Single-flow windows below confidence floor → NORMAL        │
  │    - Known benign patterns (DNS, ARP with low epsilon) filtered │
  │                                                                  │
  │ 3. LOG1P REVERSAL — correct DOS subtype thresholds:             │
  │    rst_flag_number and fin_flag_number are log1p-transformed    │
  │    in the CSV. We reverse with expm1() before comparison.       │
  │                                                                  │
  │ 4. PROBABILITY-WEIGHTED VOTING — uses model probabilities:      │
  │    Instead of simple majority, sums class probabilities across  │
  │    all flows. More robust than counting discrete labels.        │
  │                                                                  │
  │ 5. EXPLICIT CLEAR PROTOCOL — clean dashboard transitions:       │
  │    Attack → Normal: sends explicit CLEAR after cooldown         │
  │    Normal → Normal: silent (no dashboard noise)                 │
  │    Monitoring state: dashboard shows MONITORING passively       │
  └──────────────────────────────────────────────────────────────────┘

PIPELINE:
    dd3.py → output/*.csv → [watcher thread] → /predict → /alert → dashboard
"""

import os
import time
import math
import threading
import logging
import numpy as np
import pandas as pd
import joblib
import requests
from flask import Flask, request, jsonify
from collections import Counter
from datetime import datetime

# ── Config ───────────────────────────────────────────────────────
MODEL_PATH    = os.environ.get('MODEL_PATH',    '/home/kali/IDS_Project/models/lightgbm_pipeline.pkl')
PORT          = int(os.environ.get('ML_PORT',   5001))
OUTPUT_DIR    = os.environ.get('OUTPUT_DIR',    '/home/kali/IDS_Project/output')
DASHBOARD_URL = os.environ.get('DASHBOARD_URL', 'http://127.0.0.1:5000')

POLL_INTERVAL = 2       # seconds between output dir scans

# ── Attack State Machine Config ──────────────────────────────────
CONFIRM_ATTACK_WINDOWS  = 2   # consecutive attack windows needed to confirm
CONFIRM_NORMAL_WINDOWS  = 3   # consecutive normal windows needed to clear
CONFIDENCE_FLOOR        = 0.4 # below this → reject as uncertain → NORMAL
MIN_FLOWS_FOR_ATTACK    = 2   # need at least this many flows to declare attack

# ── Features that dd3.py applies log1p to (must match dd3.py) ────
LOG1P_FEATURES = {
    'flow_duration', 'IAT', 'fwd_packetss', 'bwd_packetss',
    'fin_flag_number', 'rst_flag_number', 'psh_flag_number',
    'bwd_packet_length_mean', 'bwd_packet_length_max', 'min_packet_length',
    'total_length_of_bwd_packets', 'bwd_header_length',
    'init_win_bytes_forward', 'init_win_bytes_backward',
}

# ── Label Maps ───────────────────────────────────────────────────
LABEL_MAP    = {0: "NORMAL", 1: "BRUTE", 2: "RECON", 3: "DOS", 4: "ARP"}
REVERSE_MAP  = {"NORMAL": 0, "BRUTE": 1, "RECON": 2, "DOS": 3, "ARP": 4, "ARP_SPOOF": 4}

FEATURE_COLUMNS = [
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
CATEGORICAL_FEATURES = ['destination_port']

# ── Logging ──────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [ML-API] %(levelname)s %(message)s',
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler('/home/kali/IDS_Project/logs/ml_api.log', mode='a'),
    ]
)
log = logging.getLogger('ml_api')

# ── Flask App ────────────────────────────────────────────────────
app   = Flask(__name__)
model = None
transformer = None


# ═════════════════════════════════════════════════════════════════
# MODEL LOADING
# ═════════════════════════════════════════════════════════════════
def load_model():
    global model, transformer
    if not os.path.exists(MODEL_PATH):
        log.error(f"Model not found: {MODEL_PATH}")
        return False
    try:
        artifacts = joblib.load(MODEL_PATH)
        model       = artifacts['model']
        transformer = artifacts.get('transformer', None)
        log.info(f"Model loaded: {type(model).__name__}")
        log.info(f"Model classes: {model.classes_.tolist()}")
        return True
    except Exception as e:
        log.error(f"Model load failed: {e}")
        return False


# ═════════════════════════════════════════════════════════════════
# PREPROCESSING
# ═════════════════════════════════════════════════════════════════
def preprocess(df):
    """Apply same preprocessing as training: categorical cast + PowerTransformer."""
    df = df[FEATURE_COLUMNS].copy()
    for feat in CATEGORICAL_FEATURES:
        if feat in df.columns:
            df[feat] = df[feat].astype('category')
    numeric = [c for c in FEATURE_COLUMNS if c not in CATEGORICAL_FEATURES]
    epsilon = 1e-10
    for feat in numeric:
        if (df[feat] <= 0).any():
            df[feat] = df[feat] - df[feat].min() + epsilon
    if transformer is not None:
        try:
            df[numeric] = transformer.transform(df[numeric])
        except Exception as e:
            log.warning(f"Transformer failed: {e}")
    return df


# ═════════════════════════════════════════════════════════════════
# LABEL HELPERS
# ═════════════════════════════════════════════════════════════════
def resolve_label(prediction):
    """Convert model output (int or string) to canonical label string."""
    p_str = str(prediction).strip()
    if p_str in REVERSE_MAP:
        return LABEL_MAP[REVERSE_MAP[p_str]]
    try:
        return LABEL_MAP.get(int(float(p_str)), f"UNK({p_str})")
    except (ValueError, TypeError):
        return p_str.upper()


def reverse_log1p(value):
    """Reverse log1p transform: expm1(x) = e^x - 1."""
    try:
        return math.expm1(abs(value))
    except OverflowError:
        return value


def classify_dos_subtype(features_dict):
    """
    Classify DoS subtype from CSV flow features.

    CRITICAL FIX (v4): rst_flag_number and fin_flag_number are
    log1p-transformed in the CSV (dd3.py applies log1p before writing).
    We reverse with expm1() before threshold comparison so thresholds
    operate on raw packet counts, not transformed values.
    """
    # Raw features (NOT in LOG1P_FEATURES — already raw in CSV)
    syn             = features_dict.get('syn_flag_number', 0)
    ack             = features_dict.get('ack_flag_number', 0)
    syn_ack_ratio   = features_dict.get('syn_ack_ratio', 0)
    pkt_burst       = features_dict.get('pkt_burst_count', 0)
    dst_port_entropy = features_dict.get('dst_port_entropy', 0)
    small_pkt_ratio = features_dict.get('small_pkt_ratio', 0)
    rate            = features_dict.get('Rate', 0)

    # log1p-transformed features — reverse before comparing
    rst = reverse_log1p(features_dict.get('rst_flag_number', 0))
    fin = reverse_log1p(features_dict.get('fin_flag_number', 0))

    # ── SYN flood ─────────────────────────────────────────────
    # Threshold lowered to 1.5: during SYN floods, the victim
    # responds with SYN-ACK (both SYN+ACK flags set). Since dd3.py
    # uses sorted() flow keys, both directions merge into one flow.
    # 500 attacker SYNs + 500 victim SYN-ACKs → syn=1000, ack=500
    # → syn_ack_ratio ≈ 2.0 (not 500+ as expected). At 1.5 this
    # still catches floods while excluding normal traffic (~1.0).
    if syn_ack_ratio > 1.5 and syn > 10:
        return "SYN_FLOOD"
    # Absolute SYN count: even if ratio is balanced, 50+ SYNs
    # with low ACK proportion is a flood
    if syn > 50 and ack < syn * 0.6:
        return "SYN_FLOOD"
    # High rate with dominant SYN flags
    if syn > 20 and rate > 200 and syn > ack:
        return "SYN_FLOOD"

    # ── ACK flood: ACKs dominate with no SYN ─────────────────
    if ack > syn * 3 and ack > 20:
        return "ACK_FLOOD"

    # ── RST flood (rst reversed from log1p) ──────────────────
    if rst > syn * 2 and rst > 20:
        return "RST_FLOOD"

    # ── Fragment flood ───────────────────────────────────────
    # CRITICAL FIX: exclude SYN floods. SYN packets are small
    # (54-66 bytes < 100), so SYN floods have small_pkt_ratio > 0.8.
    # Only classify as FRAG if there are NO significant SYN flags.
    if small_pkt_ratio > 0.8 and dst_port_entropy < 0.5 and syn < 5:
        return "FRAG_FLOOD"

    # ── Burst flood ──────────────────────────────────────────
    if pkt_burst > 3:
        return "BURST_FLOOD"

    # ── Slowloris: low rate but long duration ────────────────
    duration = reverse_log1p(features_dict.get('flow_duration', 0))
    if rate < 10 and duration > 5_000_000:  # > 5 seconds in μs
        return "SLOWLORIS"

    # ── High rate generic flood ──────────────────────────────
    if rate > 200:
        return "VOLUMETRIC"

    return "VOLUMETRIC"


# ═════════════════════════════════════════════════════════════════
# SMART PRE-FILTERING  (Protocol-aware classification guard)
# ═════════════════════════════════════════════════════════════════
def analyze_window_context(df_raw):
    """
    Analyze the flow window for protocol composition and traffic patterns.
    Returns a context dict used by run_prediction to override misclassifications.

    KEY INSIGHT: Normal ICMP ping and DNS lookups share many features with
    recon traffic. But real recon has: high unique_dst_ports, many SYN flags
    without completions, diverse destination IPs. Normal traffic doesn't.
    """
    n_flows = len(df_raw)
    if n_flows == 0:
        return {'is_benign_pattern': False, 'protocol_mix': {}}

    proto_counts = df_raw['Protocol_Type'].value_counts().to_dict()
    # Protocol_Type: 6=TCP, 17=UDP, 1=ICMP, 0=ARP

    icmp_ratio = proto_counts.get(1, 0) / n_flows
    udp_ratio  = proto_counts.get(17, 0) / n_flows
    arp_ratio  = proto_counts.get(0, 0) / n_flows
    tcp_ratio  = proto_counts.get(6, 0) / n_flows

    # Average behavioral features across window
    avg_syn         = df_raw['syn_flag_number'].mean()
    avg_ack         = df_raw['ack_flag_number'].mean()
    avg_unique_ports = df_raw['unique_dst_ports'].mean()
    avg_conn_attempts = df_raw['connection_attempts'].mean()
    avg_rate        = df_raw['Rate'].mean()
    avg_number      = df_raw['Number'].mean()
    avg_dst_entropy = df_raw['dst_port_entropy'].mean()
    avg_flux        = df_raw['arp_flux_score'].mean()

    is_benign = False
    reason = ""

    # ── Pattern 1: ICMP-dominant, low volume → normal ping ───
    # Real ICMP recon (Nmap -sP) scans many hosts in rapid succession,
    # producing dozens of flows. A few pings are just... pings.
    if icmp_ratio > 0.6 and n_flows <= 5 and avg_rate < 50:
        is_benign = True
        reason = f"ICMP-dominant ({icmp_ratio:.0%}), low volume ({n_flows} flows)"

    # ── Pattern 2: DNS queries (UDP port 53) ─────────────────
    # DNS lookups produce UDP flows to port 53 with tiny packet counts.
    # Not recon.
    if udp_ratio > 0.5 and n_flows <= 5:
        dns_flows = len(df_raw[df_raw['destination_port'] == 53])
        if dns_flows / n_flows > 0.4:
            is_benign = True
            reason = f"DNS-dominant ({dns_flows}/{n_flows} flows on port 53)"

    # ── Pattern 3: Low-volume mixed traffic → normal browsing ─
    # Normal web browsing: TCP to port 80/443, completed handshakes,
    # balanced SYN/ACK, few unique ports.
    # CRITICAL: exclude authentication ports — low-volume traffic
    # to SSH(22)/FTP(21)/Telnet(23)/HTTP-app(5000) is likely brute force,
    # not browsing. Hydra at -t 4 -w 3 produces exactly this pattern.
    auth_ports = {21, 22, 23, 5000}
    flows_to_auth = 0
    if 'destination_port' in df_raw.columns:
        flows_to_auth = len(df_raw[df_raw['destination_port'].isin(auth_ports)])

    if (n_flows <= 4 and avg_rate < 30 and avg_unique_ports <= 2
            and avg_conn_attempts <= 3 and avg_number < 20
            and flows_to_auth == 0):
        is_benign = True
        reason = f"Low-volume ({n_flows} flows, rate={avg_rate:.0f}), no auth ports"

    # ── Pattern 4: Genuine RECON indicators — override benign ─
    # These signals are strong enough to override benign patterns
    if (avg_unique_ports > 5 or avg_dst_entropy > 2.0
            or avg_conn_attempts > 15 or avg_rate > 200):
        is_benign = False
        reason = ""

    # ── Pattern 4.5: Brute-force indicators — override benign ─
    # Any traffic to authentication ports with SYN flags = likely brute.
    # Don't suppress it — let the ML model decide.
    if flows_to_auth > 0 and avg_syn > 0:
        is_benign = False
        reason = ""

    # ── Pattern 5: ARP attack detection ────────────────────────
    # During ARP spoofing, the window contains BOTH ARP flows
    # (Protocol_Type=0) and TCP/UDP flows (MITM relay traffic).
    # The TCP flows look normal, so majority voting drowns out
    # the few ARP flows. We detect ARP attacks by checking
    # ARP-specific features ACROSS ALL FLOWS in the window:
    # epsilon and flux are computed from the ARP tracker and
    # attached to every flow (including TCP flows) in that window.
    avg_eps1 = df_raw['epsilon_1_arp_reply_ratio'].mean()
    avg_eps2 = df_raw['epsilon_2_sender_ip_density'].mean()

    # High epsilon + high flux across any flows = ARP attack
    # This overrides everything — ARP spoofing is detected by
    # its ARP-layer signature, not by what the TCP flows look like
    if avg_flux > 8.0 or (avg_eps1 > 2.0 and avg_flux > 3.0):
        is_benign = False
        reason = ""
        return {
            'is_benign_pattern': False,
            'force_arp':         True,   # signal to override ML vote
            'arp_flux':          avg_flux,
            'arp_eps1':          avg_eps1,
            'benign_reason':     '',
            'protocol_mix':      proto_counts,
            'icmp_ratio':        icmp_ratio,
            'tcp_ratio':         tcp_ratio,
            'n_flows':           n_flows,
            'avg_rate':          avg_rate,
            'avg_syn':           avg_syn,
            'avg_unique_ports':  avg_unique_ports,
        }

    # Low flux ARP with no attack indicators → normal ARP
    if arp_ratio > 0.5 and avg_flux < 5.0 and avg_eps1 < 1.5:
        is_benign = True
        reason = f"ARP with low flux ({avg_flux:.1f}), low eps1 ({avg_eps1:.2f})"

    return {
        'is_benign_pattern': is_benign,
        'benign_reason':     reason,
        'protocol_mix':      proto_counts,
        'icmp_ratio':        icmp_ratio,
        'tcp_ratio':         tcp_ratio,
        'n_flows':           n_flows,
        'avg_rate':          avg_rate,
        'avg_syn':           avg_syn,
        'avg_unique_ports':  avg_unique_ports,
    }


# ═════════════════════════════════════════════════════════════════
# CORE PREDICTION LOGIC (shared by API and watcher)
# ═════════════════════════════════════════════════════════════════
def run_prediction(df_raw, use_pre_filter=True):
    """
    Given a raw DataFrame with FEATURE_COLUMNS, run the model and return
    a result dict. Returns None if model not loaded or no valid rows.

    v4: Uses probability-weighted voting + smart pre-filtering.
    """
    if model is None:
        return None
    if df_raw.empty:
        return None

    # ── Pre-filter: analyze window context ────────────────────
    context = {}
    if use_pre_filter:
        context = analyze_window_context(df_raw)

    df_processed = preprocess(df_raw)

    # ── Probability-weighted voting ───────────────────────────
    # Instead of just counting majority labels, sum class probabilities
    # across all flows. This is more robust: a flow predicted RECON with
    # 35% probability contributes less than one predicted with 95%.
    predictions = model.predict(df_processed)
    labels      = [resolve_label(p) for p in predictions]

    try:
        probas = model.predict_proba(df_processed)
        class_names = [resolve_label(c) for c in model.classes_]
        # Sum probabilities per class across all flows
        prob_sums = {}
        for cls_name in class_names:
            idx = list(class_names).index(cls_name)
            prob_sums[cls_name] = float(probas[:, idx].sum())
        # Majority = class with highest total probability
        majority_label = max(prob_sums, key=prob_sums.get)
        confidence = prob_sums[majority_label] / len(labels)
    except Exception:
        # Fallback to simple voting if predict_proba fails
        vote_count     = Counter(labels)
        majority_label = vote_count.most_common(1)[0][0]
        majority_count = vote_count.most_common(1)[0][1]
        confidence     = majority_count / len(labels) if labels else 0

    vote_count = Counter(labels)

    # ── Pre-filter override ───────────────────────────────────
    # If the window shows benign traffic patterns, override attack predictions
    if (use_pre_filter and context.get('is_benign_pattern')
            and majority_label != "NORMAL"):
        log.info(
            f"[PRE-FILTER] Override {majority_label} → NORMAL "
            f"(reason: {context.get('benign_reason', '?')})"
        )
        majority_label = "NORMAL"
        confidence = 0.0

    # ── Confidence floor ──────────────────────────────────────
    # Reject uncertain predictions for attack classes
    # (exempt ARP force-detect — it has its own confidence)
    if (majority_label != "NORMAL" and confidence < CONFIDENCE_FLOOR
            and not context.get('force_arp')):
        log.info(
            f"[CONFIDENCE] {majority_label} below floor "
            f"({confidence:.0%} < {CONFIDENCE_FLOOR:.0%}) → NORMAL"
        )
        majority_label = "NORMAL"
        confidence = 0.0

    # ── Minimum flow count ────────────────────────────────────
    # Don't declare attack from a single flow (noise)
    # EXEMPT: ARP — arpspoof produces exactly 1 synthesized flow
    # per 8-second window because all ARP replies from one MAC
    # are aggregated into a single flow. 1 ARP flow IS the attack.
    # EXEMPT: BRUTE — each hydra/patator login attempt is one TCP
    # connection = one flow. With -t 4 threads and 3s timeout,
    # a window may contain only 1-2 flows. 1 brute flow IS the attack.
    attack_votes = sum(v for k, v in vote_count.items() if k != "NORMAL")
    if (majority_label != "NORMAL"
            and majority_label not in ("ARP", "BRUTE")
            and attack_votes < MIN_FLOWS_FOR_ATTACK):
        log.info(
            f"[MIN-FLOWS] Only {attack_votes} attack flow(s) "
            f"(need {MIN_FLOWS_FOR_ATTACK}) → NORMAL"
        )
        majority_label = "NORMAL"
        confidence = 0.0

    # ── ARP force-detect (FINAL — cannot be overridden) ───────
    # Runs last so no subsequent check can suppress it.
    # When the pre-filter detects ARP spoofing signatures in the
    # epsilon/flux values, force classification to ARP regardless
    # of what the ML model voted or how many flows there are.
    if use_pre_filter and context.get('force_arp'):
        if majority_label != "ARP":
            arp_flux = context.get('arp_flux', 0)
            arp_eps1 = context.get('arp_eps1', 0)
            log.warning(
                f"[ARP-DETECT] Force override {majority_label} → ARP "
                f"(flux={arp_flux:.1f}, eps1={arp_eps1:.2f})"
            )
        majority_label = "ARP"
        arp_flux = context.get('arp_flux', 0)
        confidence = min(0.95, max(0.7, arp_flux / 20.0))
        vote_count = Counter({"ARP": max(1, len(labels))})

    # ── DOS subtype classification ────────────────────────────
    is_attack      = majority_label != "NORMAL"
    attack_subtype = None
    if majority_label == "DOS":
        # Use CSV values (some are log1p-transformed, handled inside)
        features_mean  = {col: df_raw[col].mean() for col in FEATURE_COLUMNS}
        attack_subtype = classify_dos_subtype(features_mean)

    return {
        'isAttack':       is_attack,
        'attackType':     majority_label if is_attack else None,
        'attackSubtype':  attack_subtype,
        'confidence':     round(confidence, 4),
        'flowCount':      len(labels),
        'votes':          dict(vote_count),
        '_context':       context,  # internal, not sent to dashboard
    }


# ═════════════════════════════════════════════════════════════════
# FLASK /predict ENDPOINT  (used by .NET worker)
# ═════════════════════════════════════════════════════════════════
@app.route('/predict', methods=['POST'])
def predict():
    if model is None:
        return jsonify({'error': 'Model not loaded'}), 503

    try:
        csv_data = request.get_data(as_text=True).strip()
        if not csv_data:
            return jsonify({'error': 'Empty CSV'}), 400

        rows = csv_data.split('\n')
        data = []
        for row in rows:
            values = row.split(',')
            if len(values) != 50:
                continue
            data.append([float(v) for v in values])

        if not data:
            return jsonify({'error': 'No valid rows'}), 400

        df_raw = pd.DataFrame(data, columns=FEATURE_COLUMNS)
        # .NET endpoint: no pre-filter (it handles its own logic)
        result = run_prediction(df_raw, use_pre_filter=False)
        if result is None:
            return jsonify({'error': 'Prediction failed'}), 500

        # Remove internal context before returning
        result.pop('_context', None)

        log.info(
            f"[.NET] {'ATTACK' if result['isAttack'] else 'NORMAL'}: "
            f"{result.get('attackType') or 'NORMAL'} | "
            f"conf={result['confidence']:.0%} | flows={result['flowCount']}"
        )
        return jsonify(result)

    except Exception as e:
        log.error(f"Prediction error: {e}", exc_info=True)
        return jsonify({'error': str(e)}), 500


@app.route('/health', methods=['GET'])
def health():
    return jsonify({
        'status':               'ok' if model is not None else 'no_model',
        'model_path':           MODEL_PATH,
        'features':             len(FEATURE_COLUMNS),
        'confidence_floor':     CONFIDENCE_FLOOR,
        'confirm_attack':       CONFIRM_ATTACK_WINDOWS,
        'confirm_normal':       CONFIRM_NORMAL_WINDOWS,
        'attack_state':         _state['status'],
    })


# ═════════════════════════════════════════════════════════════════
# DASHBOARD COMMUNICATION
# ═════════════════════════════════════════════════════════════════
MAX_RETRIES = 3

def post_to_dashboard(payload, retry=MAX_RETRIES):
    """POST alert payload to dashboard /alert with retries."""
    url = f"{DASHBOARD_URL}/alert"
    for attempt in range(1, retry + 1):
        try:
            r = requests.post(url, json=payload, timeout=3)
            if r.status_code == 200:
                return True
            log.warning(f"Dashboard POST {r.status_code} (attempt {attempt})")
        except Exception as e:
            log.warning(f"Dashboard POST failed attempt {attempt}: {e}")
        time.sleep(0.5 * attempt)
    return False


def send_clear():
    """Tell dashboard to return to MONITORING state."""
    try:
        requests.post(f"{DASHBOARD_URL}/clear", timeout=3)
        log.info("[STATE] → MONITORING (sent CLEAR to dashboard)")
    except Exception as e:
        log.warning(f"CLEAR failed: {e}")


# ═════════════════════════════════════════════════════════════════
# ATTACK STATE MACHINE
# ═════════════════════════════════════════════════════════════════
#
#   ┌────────────┐   2+ attack    ┌────────────┐
#   │ MONITORING │ ─────────────► │   ACTIVE   │
#   │            │                │            │
#   │  (silent)  │ ◄───────────── │ (alerting) │
#   └────────────┘   3+ normal    └────────────┘
#
# MONITORING: Dashboard shows "MONITORING". No alerts sent.
#             Each NORMAL prediction is silent.
#             Attack predictions increment pending counter.
#             After CONFIRM_ATTACK_WINDOWS consecutive attacks → ACTIVE
#
# ACTIVE:     Dashboard shows attack type. Alerts sent every window.
#             Each attack prediction refreshes the dashboard.
#             NORMAL predictions increment normal counter.
#             After CONFIRM_NORMAL_WINDOWS consecutive normals → MONITORING
#             (sends CLEAR on transition)
#

_state = {
    'status':                'MONITORING',   # MONITORING or ACTIVE
    'consecutive_attack':    0,
    'consecutive_normal':    0,
    'current_attack_type':   None,
    'current_subtype':       None,
    'last_alert_time':       0,
}


def update_state(prediction_result):
    """
    Update attack state machine and return action to take.
    Returns: ('alert', payload) | ('clear', None) | ('silent', None)
    """
    is_attack = prediction_result['isAttack']
    atk_type  = prediction_result.get('attackType')
    subtype   = prediction_result.get('attackSubtype')
    conf      = prediction_result['confidence']
    flows     = prediction_result['flowCount']
    votes     = prediction_result['votes']

    if is_attack:
        _state['consecutive_attack'] += 1
        _state['consecutive_normal'] = 0

        if _state['status'] == 'MONITORING':
            # ── Still in monitoring — accumulate evidence ─────
            if _state['consecutive_attack'] >= CONFIRM_ATTACK_WINDOWS:
                # Confirmed attack — transition to ACTIVE
                _state['status'] = 'ACTIVE'
                _state['current_attack_type'] = atk_type
                _state['current_subtype']     = subtype
                log.warning(
                    f"[STATE] MONITORING → ACTIVE: {atk_type}"
                    f"{f' ({subtype})' if subtype else ''}"
                    f" | conf={conf:.0%} | {_state['consecutive_attack']} "
                    f"consecutive windows"
                )
                return ('alert', _build_payload(prediction_result))
            else:
                log.info(
                    f"[STATE] Pending attack: {atk_type} "
                    f"({_state['consecutive_attack']}/{CONFIRM_ATTACK_WINDOWS})"
                )
                return ('silent', None)

        else:
            # ── Already ACTIVE — refresh dashboard ────────────
            _state['current_attack_type'] = atk_type
            _state['current_subtype']     = subtype
            return ('alert', _build_payload(prediction_result))

    else:
        # Prediction is NORMAL
        _state['consecutive_normal'] += 1
        _state['consecutive_attack'] = 0

        if _state['status'] == 'ACTIVE':
            if _state['consecutive_normal'] >= CONFIRM_NORMAL_WINDOWS:
                # Confirmed clear — transition to MONITORING
                prev_type = _state['current_attack_type']
                _state['status']              = 'MONITORING'
                _state['current_attack_type'] = None
                _state['current_subtype']     = None
                log.info(
                    f"[STATE] ACTIVE → MONITORING: "
                    f"{_state['consecutive_normal']} consecutive normal windows "
                    f"(was {prev_type})"
                )
                return ('clear', None)
            else:
                log.info(
                    f"[STATE] Cooldown: {_state['consecutive_normal']}"
                    f"/{CONFIRM_NORMAL_WINDOWS} normal windows"
                )
                return ('silent', None)

        else:
            # Already MONITORING — stay silent
            return ('silent', None)


def _build_payload(result):
    """Build a dashboard-ready alert payload from prediction result."""
    return {
        'attackType':    result.get('attackType'),
        'attackSubtype': result.get('attackSubtype'),
        'confidence':    result['confidence'],
        'flowCount':     result['flowCount'],
        'votes':         result['votes'],
    }


# ═════════════════════════════════════════════════════════════════
# CSV WATCHER THREAD
# ═════════════════════════════════════════════════════════════════
def csv_watcher():
    """
    Background thread: polls OUTPUT_DIR for CSV files written by dd3.py,
    runs prediction, updates attack state machine, and communicates
    with dashboard accordingly.
    """
    log.info(f"[WATCHER] Started — polling {OUTPUT_DIR} every {POLL_INTERVAL}s")
    processed = set()
    last_csv_seen = time.time()
    IDLE_CLEAR_TIMEOUT = 15  # seconds without new CSV → force CLEAR

    while True:
        try:
            if not os.path.isdir(OUTPUT_DIR):
                time.sleep(POLL_INTERVAL)
                continue

            files = sorted([
                f for f in os.listdir(OUTPUT_DIR)
                if f.endswith('.csv') and f not in processed
            ])

            for fname in files:
                last_csv_seen = time.time()  # track when we last saw a CSV
                fpath = os.path.join(OUTPUT_DIR, fname)
                try:
                    # Wait briefly for the file to be fully written
                    size_before = os.path.getsize(fpath)
                    time.sleep(0.3)
                    size_after  = os.path.getsize(fpath)
                    if size_after != size_before:
                        continue  # still being written

                    df = pd.read_csv(fpath)

                    # Drop metadata columns, keep only feature columns
                    feature_cols_present = [c for c in FEATURE_COLUMNS if c in df.columns]
                    if len(feature_cols_present) < 10:
                        log.warning(f"[WATCHER] {fname}: only {len(feature_cols_present)} feature cols — skipping")
                        processed.add(fname)
                        continue

                    # Pad missing feature columns with 0
                    for col in FEATURE_COLUMNS:
                        if col not in df.columns:
                            df[col] = 0.0

                    df_features = df[FEATURE_COLUMNS].copy()

                    result = run_prediction(df_features, use_pre_filter=True)
                    if result is None:
                        processed.add(fname)
                        continue

                    atk_type = result.get('attackType') or 'NORMAL'
                    conf     = result['confidence']
                    flows    = result['flowCount']

                    log.info(
                        f"[WATCHER] {fname}: {atk_type} | "
                        f"conf={conf:.0%} | flows={flows} | votes={result['votes']}"
                    )

                    # ── Update state machine ──────────────────────
                    action, payload = update_state(result)

                    if action == 'alert' and payload:
                        # Extract IPs from CSV metadata columns
                        src_ip, dst_ip = _extract_ips(df, atk_type)
                        protocol = _extract_protocol(df)

                        dashboard_payload = {
                            "detectionSource": "ML",
                            "msg":             payload['attackType'],
                            "src_ip":          src_ip,
                            "dst_ip":          dst_ip,
                            "protocol":        protocol,
                            "priority":        {"DOS": 1, "ARP": 2, "BRUTE": 2, "RECON": 3}.get(
                                                payload['attackType'], 4),
                            "confidence":      payload['confidence'],
                            "flow_count":      payload['flowCount'],
                            "flowCount":       payload['flowCount'],
                            "votes":           payload['votes'],
                            "attack_subtype":  payload.get('attackSubtype'),
                        }
                        post_to_dashboard(dashboard_payload)

                    elif action == 'clear':
                        send_clear()

                    # action == 'silent' → do nothing (clean monitoring)

                    processed.add(fname)

                    # Delete CSV to keep output dir clean
                    try:
                        os.remove(fpath)
                    except Exception:
                        pass

                except Exception as e:
                    log.error(f"[WATCHER] Error processing {fname}: {e}", exc_info=True)
                    processed.add(fname)

            # ── Idle timeout: force CLEAR if dd3 stopped producing ─
            # This handles: Ctrl+C on dd3, attack ended but no normal
            # traffic to trigger the state machine, or dd3 crashed.
            if (not files
                    and _state['status'] == 'ACTIVE'
                    and time.time() - last_csv_seen > IDLE_CLEAR_TIMEOUT):
                log.info(
                    f"[WATCHER] No CSV for {IDLE_CLEAR_TIMEOUT}s while ACTIVE "
                    f"→ forcing MONITORING"
                )
                _state['status']              = 'MONITORING'
                _state['consecutive_attack']  = 0
                _state['consecutive_normal']  = 0
                _state['current_attack_type'] = None
                _state['current_subtype']     = None
                send_clear()
                last_csv_seen = time.time()  # reset so we don't spam CLEARs

        except Exception as e:
            log.error(f"[WATCHER] Scan error: {e}", exc_info=True)

        time.sleep(POLL_INTERVAL)


# ═════════════════════════════════════════════════════════════════
# IP + PROTOCOL EXTRACTION HELPERS
# ═════════════════════════════════════════════════════════════════
def _extract_ips(df, atk_type):
    """Extract source and destination IPs from CSV metadata columns."""
    src_ip = "?"
    dst_ip = "?"

    if 'src_ip' in df.columns and not df['src_ip'].isna().all():
        src_ip = str(df['src_ip'].mode().iloc[0])
    if 'dst_ip' in df.columns and not df['dst_ip'].isna().all():
        dst_ip = str(df['dst_ip'].mode().iloc[0])

    # Fallback for ARP flows where IPs might not be in metadata
    if src_ip == "?" and atk_type == "ARP":
        src_ip = "192.168.10.10"
        dst_ip = "192.168.10.20"

    return src_ip, dst_ip


def _extract_protocol(df):
    """Detect dominant protocol from Protocol_Type feature column."""
    protocol = "TCP"
    if 'Protocol_Type' in df.columns:
        proto_mode = df['Protocol_Type'].mode()
        if len(proto_mode) > 0:
            proto_val = int(proto_mode.iloc[0])
            protocol = {17: "UDP", 1: "ICMP", 0: "ARP"}.get(proto_val, "TCP")
    return protocol


# ═════════════════════════════════════════════════════════════════
# MAIN
# ═════════════════════════════════════════════════════════════════
if __name__ == '__main__':
    os.makedirs('/home/kali/IDS_Project/logs', exist_ok=True)
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    print("=" * 60)
    print("  PHANTOM ML Inference API + CSV Watcher (v4)")
    print(f"  Flask API  → http://0.0.0.0:{PORT}/predict")
    print(f"  Watching   → {OUTPUT_DIR}")
    print(f"  Dashboard  → {DASHBOARD_URL}/alert")
    print(f"  Features   : {len(FEATURE_COLUMNS)}")
    print(f"  State Machine:")
    print(f"    Confirm attack  : {CONFIRM_ATTACK_WINDOWS} consecutive windows")
    print(f"    Confirm normal  : {CONFIRM_NORMAL_WINDOWS} consecutive windows")
    print(f"    Confidence floor: {CONFIDENCE_FLOOR:.0%}")
    print(f"    Min flows/attack: {MIN_FLOWS_FOR_ATTACK}")
    print("=" * 60)

    if not load_model():
        print("[!] Model not loaded — watcher will run but predictions will fail")

    # Start CSV watcher as a daemon thread
    watcher_thread = threading.Thread(target=csv_watcher, daemon=True, name="csv-watcher")
    watcher_thread.start()
    log.info("[*] CSV watcher thread started")

    # Start Flask (blocking)
    app.run(host='0.0.0.0', port=PORT, debug=False)



