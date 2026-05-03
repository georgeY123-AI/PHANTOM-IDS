#!/bin/bash
# ═══════════════════════════════════════════════════════════════
# PHANTOM IDS — Clean Shutdown
# ═══════════════════════════════════════════════════════════════
# Stops ALL components:
#   1. dd3.py (Python flow extraction)
#   2. ML Predictor (port 5001)
#   3. Flask-SocketIO Dashboard (port 5000)
#   4. SignatureIDS .NET Worker (Docker)
#   5. Cleanup (CSVs, iptables)
#
# Usage: sudo bash stop_ids.sh
#   Flags:
#     --rebuild   Force rebuild the Docker image before next start
#     --bridge    Also tear down br0 bridge
# ═══════════════════════════════════════════════════════════════

PROJECT="/home/kali/IDS_Project"
SIG_ENGINE="$PROJECT/signature_engine"

# ── Colors ───────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

ok()   { echo -e "  ${GREEN}[✓]${NC} $1"; }
warn() { echo -e "  ${YELLOW}[–]${NC} $1"; }
info() { echo -e "  ${CYAN}[~]${NC} $1"; }

# ── Parse flags ──────────────────────────────────────────────
REBUILD=false
TEARDOWN_BRIDGE=false
for arg in "$@"; do
    case "$arg" in
        --rebuild) REBUILD=true ;;
        --bridge)  TEARDOWN_BRIDGE=true ;;
    esac
done

echo ""
echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}  PHANTOM IDS — Shutting Down${NC}"
echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
echo ""

# ═════════════════════════════════════════════════════════════
# STEP 1: Stop Python processes
# ═════════════════════════════════════════════════════════════
echo -e "${YELLOW}[1/5] Stopping Python processes...${NC}"

pkill -f "dd3.py"               2>/dev/null && ok "dd3.py stopped"            || warn "dd3.py not running"
pkill -f "realtime_predictor"   2>/dev/null && ok "ML predictor stopped"      || warn "ML predictor not running"
pkill -f "dashboard/app.py"     2>/dev/null && ok "Dashboard stopped"         || warn "Dashboard not running"

sleep 2

# Force kill stragglers
pkill -9 -f "dd3.py"               2>/dev/null || true
pkill -9 -f "realtime_predictor"   2>/dev/null || true
pkill -9 -f "dashboard/app.py"     2>/dev/null || true

# Free ports in case orphaned processes hold them
fuser -k 5000/tcp 2>/dev/null || true
fuser -k 5001/tcp 2>/dev/null || true
ok "Ports 5000/5001 freed"

# ═════════════════════════════════════════════════════════════
# STEP 2: Stop SignatureIDS Docker container
# ═════════════════════════════════════════════════════════════
echo -e "${YELLOW}[2/5] Stopping SignatureIDS Worker (Docker)...${NC}"

if [ -d "$SIG_ENGINE" ] && [ -f "$SIG_ENGINE/docker-compose.yml" ]; then
    cd "$SIG_ENGINE"

    if docker compose ps --status running 2>/dev/null | grep -q "worker"; then
        docker compose down 2>&1 | tail -3
        ok "SignatureIDS Worker stopped"
    else
        warn "SignatureIDS Worker not running"
    fi

    if [ "$REBUILD" = true ]; then
        info "Rebuilding Docker image (--rebuild flag)..."
        docker compose build worker --no-cache 2>&1 | tail -5
        ok "Docker image rebuilt — will use new image on next start"
    fi

    cd "$PROJECT"
else
    warn "Signature engine directory not found at $SIG_ENGINE"
fi

# ═════════════════════════════════════════════════════════════
# STEP 3: Clear output CSVs
# ═════════════════════════════════════════════════════════════
echo -e "${YELLOW}[3/5] Clearing output CSVs...${NC}"
rm -f "$PROJECT/output/"*.csv
ok "output/ cleared"

# ═════════════════════════════════════════════════════════════
# STEP 4: Flush iptables IPS rules
# ═════════════════════════════════════════════════════════════
echo -e "${YELLOW}[4/5] Flushing IPS iptables rules...${NC}"
iptables -F FORWARD 2>/dev/null || true
iptables -P FORWARD ACCEPT 2>/dev/null || true
ok "FORWARD chain flushed"

# ═════════════════════════════════════════════════════════════
# STEP 5: Bridge
# ═════════════════════════════════════════════════════════════
echo -e "${YELLOW}[5/5] Bridge...${NC}"
if [ "$TEARDOWN_BRIDGE" = true ]; then
    ip link set br0 down       2>/dev/null || true
    brctl delbr br0            2>/dev/null || true
    ok "Bridge br0 torn down (--bridge flag)"
else
    warn "Bridge kept (use --bridge to tear it down)"
fi

# ═════════════════════════════════════════════════════════════
# VERIFICATION
# ═════════════════════════════════════════════════════════════
echo ""
echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}  PHANTOM IDS — Stopped${NC}"
echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
echo ""

# Quick verification
REMAINING=$(pgrep -f "dd3.py|realtime_predictor|dashboard/app.py" 2>/dev/null | wc -l)
if [ "$REMAINING" -gt 0 ]; then
    echo -e "  ${RED}Warning: $REMAINING orphan process(es) still running:${NC}"
    pgrep -af "dd3.py|realtime_predictor|dashboard/app.py" 2>/dev/null | while read line; do
        echo -e "    ${RED}$line${NC}"
    done
    echo ""
else
    ok "All processes confirmed stopped"
    echo ""
fi


