"""
app.py — PHANTOM IDS Unified Dashboard (Flask-SocketIO)
=========================================================
Reads ALL config from .env (same variables as the .NET Worker):
  MONGODB_CONNECTION_STRING  — Atlas or local MongoDB URI
  MONGODB_DATABASE_NAME      — database name (e.g. IDSN)

IPS Fix: All iptables commands use 'sudo' so the dashboard
can run as a normal user and still manage firewall rules.
Requires: echo 'kali ALL=(ALL) NOPASSWD: /usr/sbin/iptables' | sudo tee /etc/sudoers.d/iptables
"""

from flask import Flask, request, jsonify, render_template
from flask_socketio import SocketIO
import time
import os
import sys
import json
import yaml
import logging
import subprocess
import re
from collections import deque
from datetime import datetime, timezone
from threading import Lock, Thread
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), '.env'))

PROJECT_ROOT = "/home/kali/IDS_Project"
sys.path.insert(0, PROJECT_ROOT)

app = Flask(__name__, template_folder="templates", static_folder="static")
socketio = SocketIO(app, async_mode='threading', cors_allowed_origins="*")

# ── MongoDB ───────────────────────────────────────────────────────
from pymongo import MongoClient

MONGO_URI = os.getenv("MONGODB_CONNECTION_STRING", "")
MONGO_DB  = os.getenv("MONGODB_DATABASE_NAME", "IDSN")
mongo_client = None
mongo_db = None
alerts_collection = None
rules_collection = None


def init_mongo():
    global mongo_client, mongo_db, alerts_collection, rules_collection
    if not MONGO_URI:
        logging.warning("MONGODB_CONNECTION_STRING not set — MongoDB disabled")
        return False
    try:
        mongo_client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
        mongo_client.admin.command('ping')
        mongo_db = mongo_client[MONGO_DB]
        alerts_collection = mongo_db["phantom_alerts"]
        alerts_collection.create_index([("timestamp", -1)])
        alerts_collection.create_index([("detection_source", 1)])
        rules_collection = mongo_db["Rules"]
        rc = rules_collection.count_documents({})
        logging.info(f"MongoDB OK: {MONGO_DB} | rules={rc}")
        return True
    except Exception as e:
        logging.error(f"MongoDB failed: {e}")
        return False


def save_alert_to_db(doc):
    if alerts_collection is None:
        return
    try:
        alerts_collection.insert_one(doc)
    except Exception:
        pass


# ── IPS Blocker ───────────────────────────────────────────────────
WHITELIST_FILE = f"{PROJECT_ROOT}/db/whitelist.txt"
BLOCKLIST_FILE = f"{PROJECT_ROOT}/db/active_blocks.json"
BLOCK_DURATION = 300
BRIDGE_IFACE = "br0"
active_blocks = {}
blocks_lock = Lock()
whitelist_ips = set()
iptables_available = False


def _run_iptables(args):
    """Run an iptables command with sudo. Returns (success, stderr)."""
    cmd = ['sudo', '-n', 'iptables'] + args
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        if result.returncode != 0:
            return False, result.stderr.strip()
        return True, ""
    except subprocess.TimeoutExpired:
        return False, "timeout"
    except FileNotFoundError:
        return False, "sudo or iptables not found"
    except Exception as e:
        return False, str(e)


def check_iptables():
    """Test that sudo iptables works without a password."""
    global iptables_available
    ok, err = _run_iptables(['-L', 'FORWARD', '-n', '--line-numbers'])
    iptables_available = ok
    if not ok:
        logging.error(f"[IPS] iptables NOT available: {err}")
        logging.error("[IPS] Fix: echo 'kali ALL=(ALL) NOPASSWD: /usr/sbin/iptables' | sudo tee /etc/sudoers.d/iptables")
    else:
        logging.info("[IPS] iptables OK (sudo nopasswd)")
    return ok


def _validate_ip(ip):
    """Basic IPv4 validation to prevent injection."""
    return bool(re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', ip))


def load_whitelist():
    global whitelist_ips
    whitelist_ips = {'192.168.10.1', '192.168.10.50', '192.168.10.20', '127.0.0.1'}
    try:
        if os.path.exists(WHITELIST_FILE):
            with open(WHITELIST_FILE) as f:
                for line in f:
                    ip = line.strip()
                    if ip and not ip.startswith('#'):
                        whitelist_ips.add(ip)
    except Exception:
        pass


def ips_block_ip(ip, reason="auto"):
    if not _validate_ip(ip):
        logging.warning(f"[IPS] Invalid IP rejected: {ip}")
        return False
    if ip in whitelist_ips:
        return False
    if not iptables_available:
        logging.error(f"[IPS] Cannot block {ip} — iptables not available")
        return False
    with blocks_lock:
        if ip in active_blocks or len(active_blocks) >= 500:
            return False
        ok, err = _run_iptables(['-I', 'FORWARD', '-i', BRIDGE_IFACE, '-s', ip, '-j', 'DROP'])
        if ok:
            active_blocks[ip] = {'blocked_at': time.time(), 'reason': reason}
            _save_blocks()
            logging.warning(f"[IPS] BLOCKED {ip} | {reason}")
            socketio.emit("ip_blocked", {"ip": ip, "reason": reason})
            return True
        else:
            logging.error(f"[IPS] Block failed {ip}: {err}")
            return False


def ips_unblock_ip(ip):
    if not _validate_ip(ip):
        return False
    with blocks_lock:
        if ip not in active_blocks:
            return False
        _run_iptables(['-D', 'FORWARD', '-i', BRIDGE_IFACE, '-s', ip, '-j', 'DROP'])
        del active_blocks[ip]
        _save_blocks()
        logging.info(f"[IPS] UNBLOCKED {ip}")
        socketio.emit("ip_unblocked", {"ip": ip})
        return True


def _save_blocks():
    try:
        os.makedirs(os.path.dirname(BLOCKLIST_FILE), exist_ok=True)
        with open(BLOCKLIST_FILE, 'w') as f:
            json.dump(active_blocks, f, indent=2)
    except Exception:
        pass


def _restore_blocks():
    global active_blocks
    if not os.path.exists(BLOCKLIST_FILE):
        return
    if not iptables_available:
        return
    try:
        with open(BLOCKLIST_FILE) as f:
            data = json.load(f)
        now = time.time()
        for ip, info in data.items():
            if ip in whitelist_ips or not _validate_ip(ip):
                continue
            if now - info.get('blocked_at', 0) < BLOCK_DURATION:
                ok, _ = _run_iptables(['-I', 'FORWARD', '-i', BRIDGE_IFACE, '-s', ip, '-j', 'DROP'])
                if ok:
                    active_blocks[ip] = info
    except Exception:
        pass


def _unblock_daemon():
    while True:
        time.sleep(30)
        now = time.time()
        expired = []
        with blocks_lock:
            for ip, info in active_blocks.items():
                if now - info['blocked_at'] >= BLOCK_DURATION:
                    expired.append(ip)
        for ip in expired:
            ips_unblock_ip(ip)


# ── State ─────────────────────────────────────────────────────────
MAX_LOG_ENTRIES = 500
log_store = deque(maxlen=MAX_LOG_ENTRIES)
last_attack_time = 0
_dashboard_showing_attack = False   # tracks whether dashboard is in attack state

stats = {
    'total_alerts': 0, 'signature_alerts': 0, 'ml_alerts': 0,
    'dos_detections': 0, 'ips_blocks': 0,
    'by_type': {'NORMAL': 0, 'DOS': 0, 'RECON': 0, 'BRUTE': 0, 'ARP': 0, 'SIGNATURE': 0},
    'by_source': {'Signature': 0, 'ML': 0},
}

CONFIG_PATH = f"{PROJECT_ROOT}/config/ids_config.yaml"
LOG_FILE = f"{PROJECT_ROOT}/logs/dashboard.log"

os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
os.makedirs(f"{PROJECT_ROOT}/db", exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [DASHBOARD] %(levelname)s %(message)s',
    handlers=[logging.StreamHandler(), logging.FileHandler(LOG_FILE, mode='a')]
)
log = logging.getLogger('dashboard')


def add_log_entry(**kw):
    entry = {'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S"), **kw}
    log_store.appendleft(entry)
    return entry


def parse_json_body():
    try:
        data = request.get_json(force=True, silent=True)
        if data:
            return data
    except Exception:
        pass
    try:
        raw = request.get_data(as_text=True)
        if raw and raw.strip():
            return json.loads(raw)
    except Exception:
        pass
    return {}


# ═════════════════════════════════════════════════════════════════
# ROUTES
# ═════════════════════════════════════════════════════════════════
@app.route('/')
def index():
    return render_template("index.html")


@app.route('/alert', methods=['POST'])
def alert_route():
    global last_attack_time
    data = parse_json_body()

    detection_source = data.get('detectionSource', data.get('detection_source', 'Unknown'))
    msg = data.get('msg', data.get('attack_type', 'UNKNOWN'))
    src_ip = data.get('srcIp', data.get('src_ip', '?'))
    dst_ip = data.get('dstIp', data.get('dst_ip', '?'))
    src_port = data.get('srcPort', data.get('src_port'))
    dst_port = data.get('dstPort', data.get('dst_port'))
    protocol = data.get('protocol', '?')
    sid = data.get('sid')
    priority = data.get('priority')
    class_desc = data.get('classDescription', data.get('class_description', ''))
    attack_subtype = data.get('attackSubtype', data.get('attack_subtype'))
    confidence = data.get('confidence', 0)
    flow_count = data.get('flow_count', data.get('flowCount', 0))
    votes = data.get('votes', {})

    # ── NORMAL → clear dashboard ────────────────────────────────
    if msg.upper() == 'NORMAL':
        if _dashboard_showing_attack:
            socketio.emit("clear_alert")
            _dashboard_showing_attack = False
            log.info(f"[CLEAR] {detection_source}: attack ended — dashboard idle")
        return jsonify(success=True)

    # ── Attack detected ───────────────────────────────────────
    last_attack_time = time.time()
    _dashboard_showing_attack = True

    stats['total_alerts'] += 1
    if detection_source == 'Signature':
        stats['signature_alerts'] += 1
        stats['by_source']['Signature'] += 1
    elif detection_source == 'ML':
        stats['ml_alerts'] += 1
        stats['by_source']['ML'] += 1

    attack_type = msg.upper() if detection_source == 'ML' else 'SIGNATURE'
    if attack_type in stats['by_type']:
        stats['by_type'][attack_type] += 1

    server_ts = datetime.now().strftime("%m/%d/%Y %I:%M:%S %p")
    severity = 'CRITICAL' if priority == 1 else 'HIGH' if priority == 2 else 'MEDIUM'

    log.info(f"[{detection_source}] {msg} | {src_ip}->{dst_ip}:{dst_port} | "
             f"proto={protocol} | sid={sid} | pri={priority} | sub={attack_subtype}")

    add_log_entry(source=detection_source, alert_type=msg, subtype=attack_subtype or '',
                  src_ip=src_ip or '?', dst_ip=dst_ip or '?', dst_port=dst_port,
                  severity=severity, details=class_desc or (f"SID:{sid}" if sid else ''),
                  detection_source=detection_source)

    save_alert_to_db({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "detection_source": detection_source, "attack_type": msg,
        "attack_subtype": attack_subtype, "src_ip": src_ip, "dst_ip": dst_ip,
        "src_port": src_port, "dst_port": dst_port, "protocol": protocol,
        "sid": sid, "priority": priority, "severity": severity,
        "class_description": class_desc, "confidence": confidence,
    })

    # ── IPS auto-block ────────────────────────────────────────
    if _read_mode() == 'ips' and severity in ('CRITICAL', 'HIGH') and src_ip and src_ip != '?':
        if ips_block_ip(src_ip, f"{detection_source}:{msg}"):
            stats['ips_blocks'] += 1

    socketio.emit("new_alert", {
        "attack": msg, "timestamp": server_ts, "confidence": confidence,
        "flow_count": flow_count, "votes": votes,
        "detection_source": detection_source,
        "src_ip": src_ip, "dst_ip": dst_ip, "src_port": src_port, "dst_port": dst_port,
        "protocol": protocol, "sid": sid, "priority": priority,
        "class_description": class_desc, "attack_subtype": attack_subtype,
    })

    if attack_type == 'DOS' and attack_subtype:
        stats['dos_detections'] += 1
        socketio.emit("detection_alert", {
            "alert_type": "DOS_DETECT", "subtype": attack_subtype,
            "src_ip": src_ip, "dst_ip": dst_ip, "dst_port": dst_port,
            "severity": severity,
            "details": f"DoS {attack_subtype} | {src_ip}->{dst_ip}:{dst_port}",
            "timestamp": server_ts,
        })

    return jsonify(success=True)


@app.route('/detection_alert', methods=['POST'])
def detection_alert():
    data = parse_json_body()
    stats['dos_detections'] += 1
    server_ts = datetime.now().strftime("%m/%d/%Y %I:%M:%S %p")
    socketio.emit("detection_alert", {
        "alert_type": data.get("alert_type", "UNKNOWN"),
        "subtype": data.get("subtype", ""), "src_ip": data.get("src_ip", "?"),
        "dst_ip": data.get("dst_ip", "?"), "dst_port": data.get("dst_port"),
        "severity": data.get("severity", "MEDIUM"), "details": data.get("details", ""),
        "timestamp": server_ts,
    })
    return jsonify(success=True)


@app.route('/clear', methods=['POST'])
def clear():
    global _dashboard_showing_attack
    _dashboard_showing_attack = False
    socketio.emit("clear_alert")
    return jsonify(success=True)


@app.route('/api/stats', methods=['GET'])
def get_stats():
    stats['ips_blocks'] = len(active_blocks)
    return jsonify(stats)


@app.route('/api/logs', methods=['GET'])
def get_logs():
    return jsonify(list(log_store)[:int(request.args.get('limit', 100))])


@app.route('/api/alerts/history', methods=['GET'])
def get_alert_history():
    if alerts_collection is None:
        return jsonify([])
    try:
        return jsonify(list(alerts_collection.find({}, {"_id": 0}).sort("timestamp", -1).limit(
            int(request.args.get('limit', 100)))))
    except Exception:
        return jsonify([])


@app.route('/api/rules/count', methods=['GET'])
def get_rules_count():
    if rules_collection is None:
        return jsonify({"count": 0, "source": "unavailable"})
    try:
        total = rules_collection.count_documents({})
        enabled = rules_collection.count_documents({"Enable": True})
        return jsonify({"count": enabled, "total": total, "source": "mongodb",
                        "database": MONGO_DB})
    except Exception as e:
        return jsonify({"count": 0, "source": "error", "error": str(e)})


@app.route('/api/mode', methods=['GET', 'POST'])
def mode_api():
    if request.method == 'GET':
        return jsonify({"mode": _read_mode(), "iptables": iptables_available})
    data = parse_json_body()
    new_mode = data.get("mode", "").lower().strip()
    if new_mode not in ("ids", "ips"):
        return jsonify({"error": "Invalid mode"}), 400
    if new_mode == 'ips' and not iptables_available:
        return jsonify({"error": "IPS unavailable — iptables requires sudo nopasswd. "
                        "Run: echo 'kali ALL=(ALL) NOPASSWD: /usr/sbin/iptables' | sudo tee /etc/sudoers.d/iptables"}), 503
    _write_mode(new_mode)
    log.warning(f"Mode → {new_mode.upper()}")
    socketio.emit("mode_changed", {"mode": new_mode})
    if new_mode == 'ids':
        for ip in list(active_blocks.keys()):
            ips_unblock_ip(ip)
    return jsonify({"mode": new_mode, "iptables": iptables_available})


@app.route('/api/blocks', methods=['GET'])
def get_blocks():
    with blocks_lock:
        return jsonify({"blocks": dict(active_blocks), "iptables": iptables_available})


@app.route('/api/block', methods=['POST'])
def manual_block():
    data = parse_json_body()
    ip = data.get("ip", "").strip()
    if not ip:
        return jsonify({"error": "No IP"}), 400
    if _read_mode() != 'ips':
        return jsonify({"error": "Not in IPS mode"}), 400
    ok = ips_block_ip(ip, "manual")
    return jsonify({"success": ok, "ip": ip})


@app.route('/api/unblock', methods=['POST'])
def unblock_route():
    data = parse_json_body()
    ip = data.get("ip", "").strip()
    if not ip:
        return jsonify({"error": "No IP"}), 400
    ok = ips_unblock_ip(ip)
    return jsonify({"success": ok, "ip": ip}) if ok else (jsonify({"error": "Not found"}), 404)


@app.route('/status', methods=['GET'])
def status():
    rc = 0
    if rules_collection is not None:
        try:
            rc = rules_collection.count_documents({})
        except Exception:
            pass
    return jsonify({
        "status": "running", "mode": _read_mode(),
        "total_alerts": stats['total_alerts'], "active_blocks": len(active_blocks),
        "mongo": "connected" if alerts_collection is not None else "disconnected",
        "database": MONGO_DB, "signature_rules": rc,
        "iptables": iptables_available,
    })


def _read_mode():
    try:
        if os.path.exists(CONFIG_PATH):
            with open(CONFIG_PATH) as f:
                data = yaml.safe_load(f) or {}
            return data.get('mode', {}).get('current_mode', 'ids')
    except Exception:
        pass
    return 'ids'


def _write_mode(new_mode):
    try:
        data = {}
        if os.path.exists(CONFIG_PATH):
            with open(CONFIG_PATH) as f:
                data = yaml.safe_load(f) or {}
        if 'mode' not in data:
            data['mode'] = {}
        data['mode']['current_mode'] = new_mode
        os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
        with open(CONFIG_PATH, 'w') as f:
            yaml.dump(data, f, default_flow_style=False, sort_keys=False)
    except Exception:
        pass


@socketio.on("connect")
def handle_connect():
    socketio.emit("mode_changed", {"mode": _read_mode()})
    socketio.emit("stats_update", stats)


@socketio.on("switch_mode")
def handle_switch_mode(data):
    new_mode = data.get("mode", "ids").lower()
    if new_mode in ("ids", "ips"):
        if new_mode == 'ips' and not iptables_available:
            socketio.emit("ips_error", {"msg": "iptables not available — run sudoers fix"})
            return
        _write_mode(new_mode)
        socketio.emit("mode_changed", {"mode": new_mode})
        if new_mode == 'ids':
            for ip in list(active_blocks.keys()):
                ips_unblock_ip(ip)


if __name__ == '__main__':
    mongo_ok = init_mongo()
    load_whitelist()
    ipt_ok = check_iptables()
    _restore_blocks()
    Thread(target=_unblock_daemon, daemon=True).start()

    # ── Auto-clear daemon ─────────────────────────────────────
    # Monitors last_attack_time. If the dashboard is showing an
    # attack but no new alerts arrive within AUTO_CLEAR_TIMEOUT,
    # automatically clear the dashboard back to MONITORING.
    # This handles Signature-only attacks (SQL injection etc.)
    # where the .NET worker fires alerts but never sends CLEAR
    # because Signature detection has no concept of "attack ended".
    AUTO_CLEAR_TIMEOUT = 20  # seconds

    def _auto_clear_daemon():
        global _dashboard_showing_attack
        while True:
            time.sleep(5)
            if (_dashboard_showing_attack
                    and last_attack_time > 0
                    and time.time() - last_attack_time > AUTO_CLEAR_TIMEOUT):
                _dashboard_showing_attack = False
                socketio.emit("clear_alert")
                logging.info(f"[AUTO-CLEAR] No alerts for {AUTO_CLEAR_TIMEOUT}s — dashboard cleared")

    Thread(target=_auto_clear_daemon, daemon=True).start()

    rc = 0
    if rules_collection is not None:
        try:
            rc = rules_collection.count_documents({})
        except Exception:
            pass

    print("=" * 60)
    print("  PHANTOM IDS — Unified Dashboard")
    print(f"  http://0.0.0.0:5000")
    print(f"  Mode:     {_read_mode().upper()}")
    print(f"  MongoDB:  {'OK' if mongo_ok else 'OFF'} → {MONGO_DB}")
    print(f"  Rules:    {rc}")
    print(f"  iptables: {'OK' if ipt_ok else 'UNAVAILABLE'}")
    print(f"  IPS:      wl={len(whitelist_ips)} blocks={len(active_blocks)} TTL={BLOCK_DURATION}s")
    if not ipt_ok:
        print("  ⚠ IPS mode disabled until iptables fixed:")
        print("    echo 'kali ALL=(ALL) NOPASSWD: /usr/sbin/iptables' | sudo tee /etc/sudoers.d/iptables")
    print("=" * 60)
    socketio.run(app, host="0.0.0.0", port=5000, debug=False, allow_unsafe_werkzeug=True)


