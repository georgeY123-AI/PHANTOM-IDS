
#!/bin/bash
# ═══════════════════════════════════════════════════════════════
# PHANTOM IDS — Full Integrated Pipeline Startup
# ═══════════════════════════════════════════════════════════════
# Starts ALL components in correct order:
#   1. Bridge + iptables
#   2. Flask-SocketIO Dashboard    (port 5000)
#   3. ML Predictor API            (port 5001)
#   4. SignatureIDS .NET Worker     (Docker — signatures + ML forwarding)
#   5. dd3.py                      (Python flow extraction + DoS detection)
#
# Usage:  sudo bash start_ids.sh
# Stop:   sudo bash stop_ids.sh
# ═══════════════════════════════════════════════════════════════

set -euo pipefail

PROJECT="/home/kali/IDS_Project"
SIG_ENGINE="$PROJECT/signature_engine"
LOG_DIR="$PROJECT/logs"
OUTPUT_DIR="$PROJECT/output"

# ── Colors ───────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

ok()   { echo -e "  ${GREEN}[✓]${NC} $1"; }
warn() { echo -e "  ${YELLOW}[!]${NC} $1"; }
fail() { echo -e "  ${RED}[✗]${NC} $1"; }
info() { echo -e "  ${CYAN}[~]${NC} $1"; }

# ── Helper: wait for HTTP endpoint (retries every 1s up to $2 seconds) ─
wait_for_http() {
    local url="$1"
    local timeout="${2:-15}"
    for i in $(seq 1 "$timeout"); do
        if curl -s -o /dev/null -w "%{http_code}" "$url" 2>/dev/null | grep -qE "200|302"; then
            return 0
        fi
        sleep 1
    done
    return 1
}

# ── Root check ───────────────────────────────────────────────
if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}[!] Run as root: sudo bash $0${NC}"
    exit 1
fi

cd "$PROJECT"
mkdir -p "$LOG_DIR" "$OUTPUT_DIR"

echo ""
echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}  PHANTOM IDS — Starting Full Pipeline${NC}"
echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
echo ""

# ═════════════════════════════════════════════════════════════
# STEP 0: Kill any leftover processes from a previous run
# ═════════════════════════════════════════════════════════════
echo -e "${YELLOW}[0/8] Cleaning up previous run...${NC}"
pkill -f "dd3.py"               2>/dev/null && warn "Killed old dd3.py"           || true
pkill -f "realtime_predictor"   2>/dev/null && warn "Killed old predictor"        || true
pkill -f "dashboard/app.py"     2>/dev/null && warn "Killed old dashboard"        || true
fuser -k 5000/tcp               2>/dev/null || true
fuser -k 5001/tcp               2>/dev/null || true
sleep 1
ok "Cleanup done"

# ═════════════════════════════════════════════════════════════
# STEP 1: Bridge setup
# ═════════════════════════════════════════════════════════════
echo -e "${YELLOW}[1/8] Bridge setup...${NC}"
if python3 scripts/setup_bridge.py 2>&1 | tail -3; then
    ok "Bridge configured"
else
    warn "Bridge setup had warnings (may already be up)"
fi
sleep 2

# ═════════════════════════════════════════════════════════════
# STEP 2: OS noise filter
# ═════════════════════════════════════════════════════════════
echo -e "${YELLOW}[2/8] OS noise filter...${NC}"
if bash scripts/block_os_traffic-ids.sh 2>/dev/null; then
    ok "Noise filter applied"
else
    warn "Noise filter skipped (may already be set)"
fi
sleep 1

# ═════════════════════════════════════════════════════════════
# STEP 3: iptables FORWARD + port 5000/5001 access
# ═════════════════════════════════════════════════════════════
echo -e "${YELLOW}[3/8] iptables rules...${NC}"
iptables -P FORWARD ACCEPT
# Ensure dashboard and ML API ports are open (noise filter may block OUTPUT)
iptables -C INPUT  -p tcp --dport 5000 -j ACCEPT 2>/dev/null || iptables -I INPUT  -p tcp --dport 5000 -j ACCEPT
iptables -C OUTPUT -p tcp --sport 5000 -j ACCEPT 2>/dev/null || iptables -I OUTPUT -p tcp --sport 5000 -j ACCEPT
iptables -C INPUT  -p tcp --dport 5001 -j ACCEPT 2>/dev/null || iptables -I INPUT  -p tcp --dport 5001 -j ACCEPT
iptables -C OUTPUT -p tcp --sport 5001 -j ACCEPT 2>/dev/null || iptables -I OUTPUT -p tcp --sport 5001 -j ACCEPT
ok "FORWARD ACCEPT + ports 5000/5001 open"

# ═════════════════════════════════════════════════════════════
# STEP 4: Clear old data
# ═════════════════════════════════════════════════════════════
echo -e "${YELLOW}[4/8] Clearing old data...${NC}"
rm -f "$OUTPUT_DIR"/*.csv
ok "Old CSVs cleared"
python3 scripts/clear_db.py 2>/dev/null && ok "MongoDB alerts cleared" || warn "MongoDB clear skipped"

# ═════════════════════════════════════════════════════════════
# STEP 5: Start Flask-SocketIO Dashboard (port 5000)
# ═════════════════════════════════════════════════════════════
echo -e "${YELLOW}[5/8] Starting dashboard (port 5000)...${NC}"
cd "$PROJECT/dashboard"
python3 app.py > "$LOG_DIR/dashboard.log" 2>&1 &
DASH_PID=$!
cd "$PROJECT"

if wait_for_http "http://127.0.0.1:5000/" 15; then
    ok "Dashboard running (PID $DASH_PID)"
else
    if kill -0 $DASH_PID 2>/dev/null; then
        warn "Dashboard process alive but slow to respond (PID $DASH_PID) — continuing"
    else
        fail "Dashboard crashed — check $LOG_DIR/dashboard.log"
        tail -5 "$LOG_DIR/dashboard.log" 2>/dev/null
    fi
fi

# ═════════════════════════════════════════════════════════════
# STEP 6: Start ML Predictor API (port 5001)
# ═════════════════════════════════════════════════════════════
echo -e "${YELLOW}[6/8] Starting ML predictor (port 5001)...${NC}"
if [ -f "$PROJECT/models/lightgbm_pipeline.pkl" ]; then
    python3 core/realtime_predictor.py > "$LOG_DIR/predictor.log" 2>&1 &
    PRED_PID=$!

    if wait_for_http "http://127.0.0.1:5001/health" 20; then
        ok "ML predictor running (PID $PRED_PID)"
    else
        if kill -0 $PRED_PID 2>/dev/null; then
            warn "ML predictor process alive but slow (PID $PRED_PID) — continuing"
        else
            fail "ML predictor crashed — check $LOG_DIR/predictor.log"
            tail -5 "$LOG_DIR/predictor.log" 2>/dev/null
        fi
    fi
else
    warn "No model found at models/lightgbm_pipeline.pkl — ML predictor skipped"
    PRED_PID="N/A"
fi

# ═════════════════════════════════════════════════════════════
# STEP 7: Start SignatureIDS .NET Worker (Docker)
# ═════════════════════════════════════════════════════════════
echo -e "${YELLOW}[7/8] Starting SignatureIDS Worker (Docker)...${NC}"
if [ -d "$SIG_ENGINE" ] && [ -f "$SIG_ENGINE/docker-compose.yml" ]; then
    cd "$SIG_ENGINE"

    # Build if image doesn't exist
    if ! docker image inspect signatureids-worker:latest >/dev/null 2>&1; then
        info "First run — building Docker image (this takes a minute)..."
        docker compose build worker 2>&1 | tail -3
    fi

    # Start the worker (and MongoDB if defined in compose)
    docker compose up -d worker 2>&1 | tail -3
    cd "$PROJECT"

    # Wait for container to be running (up to 30 seconds)
    SIG_READY=false
    for i in $(seq 1 30); do
        if docker compose -f "$SIG_ENGINE/docker-compose.yml" ps --status running 2>/dev/null | grep -q "worker"; then
            SIG_READY=true
            break
        fi
        sleep 1
    done

    if [ "$SIG_READY" = true ]; then
        ok "SignatureIDS Worker running (Docker)"
        sleep 3
        info "Worker log tail:"
        docker compose -f "$SIG_ENGINE/docker-compose.yml" logs --tail 5 worker 2>/dev/null | while read line; do
            echo -e "    ${CYAN}$line${NC}"
        done
    else
        fail "SignatureIDS Worker failed to start"
        docker compose -f "$SIG_ENGINE/docker-compose.yml" logs --tail 10 worker 2>/dev/null
    fi
else
    warn "Signature engine not found at $SIG_ENGINE — skipping"
    warn "SQL injection and other signature-based detection will NOT work"
fi

# ═════════════════════════════════════════════════════════════
# STEP 8: Start dd3.py (Python flow extraction + DoS detection)
# ═════════════════════════════════════════════════════════════
echo -e "${YELLOW}[8/8] Starting dd3.py (flow extraction + DoS detection)...${NC}"
python3 core/dd3.py -i eth1 --mode live > "$LOG_DIR/dd3.log" 2>&1 &
DD3_PID=$!
sleep 3

if kill -0 $DD3_PID 2>/dev/null; then
    ok "dd3.py running (PID $DD3_PID)"
else
    fail "dd3.py failed — check $LOG_DIR/dd3.log"
    tail -5 "$LOG_DIR/dd3.log" 2>/dev/null
fi

# ═════════════════════════════════════════════════════════════
# STATUS SUMMARY
# ═════════════════════════════════════════════════════════════
echo ""
echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}  PHANTOM IDS — RUNNING${NC}"
echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
echo -e "  Dashboard       : ${GREEN}http://192.168.10.50:5000${NC}  (PID $DASH_PID)"
echo -e "  ML Predictor    : ${GREEN}http://192.168.10.50:5001${NC}  (PID ${PRED_PID})"
echo -e "  SignatureIDS    : ${GREEN}Docker container${NC}"
echo -e "  dd3.py          : ${GREEN}PID $DD3_PID${NC}"
echo ""
echo -e "  Logs directory  : $LOG_DIR/"
echo -e "  Sig engine logs : docker compose -f $SIG_ENGINE/docker-compose.yml logs -f worker"
echo ""
echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
echo -e "  Stop with: ${YELLOW}sudo bash scripts/stop_ids.sh${NC}"
echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
echo ""

# ── Wait for background processes ────────────────────────────
trap 'echo -e "\n${RED}[!] Caught interrupt — use stop_ids.sh for clean shutdown${NC}"; exit 0' INT TERM
wait


