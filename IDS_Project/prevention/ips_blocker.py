"""
ips_blocker.py — IPS Auto-Blocking Engine
============================================
IDS/IPS Project · /home/kali/IDS_Project/prevention/ips_blocker.py

PURPOSE:
    Manage iptables blocking rules on the FORWARD chain for br0.
    In IPS mode, automatically blocks source IPs that trigger
    HIGH or CRITICAL severity alerts from any detector.

FEATURES:
    - Auto-block:   Inserts iptables DROP rule for src_ip on FORWARD chain
    - Auto-unblock: Background thread removes blocks after configurable TTL
    - Whitelist:    Trusted IPs (gateway, IDS, victim) are NEVER blocked
    - Persistence:  Active blocks saved to JSON file, restored on restart
    - Manual API:   block_ip() / unblock_ip() / list_blocks() for dashboard

INTEGRATION:
    Called by dd3.py whenever a detector produces an alert with
    severity HIGH or CRITICAL, AND mode_controller reports IPS mode.

    alert → mode_controller.is_ips_mode() → ips_blocker.handle_alert(alert)

CONFIG (from config/ids_config.yaml, section: ips_blocker):
    chain:            FORWARD     # iptables chain
    interface:        br0         # bridge interface
    block_duration:   300         # seconds before auto-unblock (0 = permanent)
    min_severity:     HIGH        # minimum severity to trigger block
    whitelist_file:   db/whitelist.txt
    blocklist_file:   db/active_blocks.json
    max_blocks:       500         # hard cap on simultaneous blocks

IPTABLES RULES MANAGED:
    Block:   iptables -I FORWARD -i br0 -s <ip> -j DROP
    Unblock: iptables -D FORWARD -i br0 -s <ip> -j DROP
"""

import os
import json
import time
import logging
import subprocess
import threading
from typing import Optional
from threading import Lock

logger = logging.getLogger('ids.ips_blocker')


# ══════════════════════════════════════════════════════════════════════
# DEFAULT CONFIGURATION
# ══════════════════════════════════════════════════════════════════════

DEFAULT_IPS_CONFIG = {
    'chain':            'FORWARD',
    'interface':        'br0',
    'block_duration':   300,
    'min_severity':     'HIGH',
    'whitelist_file':   '/home/kali/IDS_Project/db/whitelist.txt',
    'blocklist_file':   '/home/kali/IDS_Project/db/active_blocks.json',
    'max_blocks':       500,
}

# Severity ranking for comparison
SEVERITY_RANK = {
    'LOW': 0,
    'MEDIUM': 1,
    'HIGH': 2,
    'CRITICAL': 3,
}


# ══════════════════════════════════════════════════════════════════════
# IPS BLOCKER
# ══════════════════════════════════════════════════════════════════════

class IPSBlocker:
    """
    iptables-based auto-blocking engine.

    Lifecycle:
        1. __init__() → loads whitelist + restores persisted blocks
        2. handle_alert(alert) → called on every HIGH/CRITICAL alert
        3. _unblock_daemon thread → runs every 30s, removes expired blocks
        4. shutdown() → saves state, removes all iptables rules cleanly
    """

    def __init__(self, config: dict = None):
        cfg = dict(DEFAULT_IPS_CONFIG)
        if config:
            cfg.update(config)

        self.chain          = cfg['chain']
        self.interface      = cfg['interface']
        self.block_duration = cfg['block_duration']
        self.min_severity   = cfg['min_severity']
        self.max_blocks     = cfg['max_blocks']
        self.whitelist_file = cfg['whitelist_file']
        self.blocklist_file = cfg['blocklist_file']

        # ── State ─────────────────────────────────────────────────
        # Active blocks: {ip: {'blocked_at': float, 'reason': str, 'severity': str}}
        self._blocks = {}
        self._lock   = Lock()

        # ── Whitelist ─────────────────────────────────────────────
        self._whitelist = self._load_whitelist()

        # ── Restore persisted blocks ──────────────────────────────
        self._restore_blocks()

        # ── Auto-unblock daemon ───────────────────────────────────
        self._daemon_running = True
        self._daemon = threading.Thread(
            target=self._unblock_daemon,
            daemon=True,
            name='ips_unblock_daemon'
        )
        self._daemon.start()

        # ── Counters ──────────────────────────────────────────────
        self._total_blocks   = 0
        self._total_unblocks = 0

        logger.info(
            f'[IPS] Blocker initialized | chain={self.chain} | '
            f'iface={self.interface} | duration={self.block_duration}s | '
            f'whitelist={len(self._whitelist)} IPs | '
            f'restored_blocks={len(self._blocks)}'
        )

    # ══════════════════════════════════════════════════════════════
    # MAIN ENTRY POINT
    # ══════════════════════════════════════════════════════════════

    def handle_alert(self, alert: dict) -> bool:
        """
        Process an alert and block the source IP if appropriate.

        Args:
            alert: Alert dict from any detector. Must have:
                   'src_ip', 'severity', 'type', 'details'

        Returns:
            bool: True if IP was blocked, False otherwise.
        """
        src_ip   = alert.get('src_ip')
        severity = alert.get('severity', 'LOW')

        if not src_ip:
            return False

        # Check severity threshold
        if SEVERITY_RANK.get(severity, 0) < SEVERITY_RANK.get(self.min_severity, 0):
            return False

        # Check whitelist
        if src_ip in self._whitelist:
            logger.debug(f'[IPS] Skipping whitelisted IP: {src_ip}')
            return False

        # Check if already blocked
        with self._lock:
            if src_ip in self._blocks:
                return False

        # Block it
        reason = f"{alert.get('type', 'UNKNOWN')}: {alert.get('details', '')}"
        return self.block_ip(src_ip, reason, severity)

    # ══════════════════════════════════════════════════════════════
    # PUBLIC API
    # ══════════════════════════════════════════════════════════════

    def block_ip(self, ip: str, reason: str = 'manual',
                 severity: str = 'HIGH') -> bool:
        """
        Block an IP address via iptables.

        Args:
            ip:       IP address to block.
            reason:   Why it was blocked (for logging).
            severity: Alert severity that triggered the block.

        Returns:
            bool: True if successfully blocked, False on error.
        """
        if ip in self._whitelist:
            logger.warning(f'[IPS] Refusing to block whitelisted IP: {ip}')
            return False

        with self._lock:
            if ip in self._blocks:
                return False

            if len(self._blocks) >= self.max_blocks:
                logger.error(f'[IPS] Block limit reached ({self.max_blocks}). '
                             f'Cannot block {ip}')
                return False

            # Insert iptables rule
            if not self._iptables_add(ip):
                return False

            self._blocks[ip] = {
                'blocked_at': time.time(),
                'reason':     reason,
                'severity':   severity,
            }
            self._total_blocks += 1

        self._persist_blocks()
        logger.warning(f'[IPS] BLOCKED {ip} | reason: {reason} | '
                       f'severity: {severity} | '
                       f'duration: {self.block_duration}s')
        return True

    def unblock_ip(self, ip: str) -> bool:
        """
        Unblock an IP address — removes iptables rule.

        Returns:
            bool: True if successfully unblocked, False if not blocked.
        """
        with self._lock:
            if ip not in self._blocks:
                return False

            self._iptables_remove(ip)
            del self._blocks[ip]
            self._total_unblocks += 1

        self._persist_blocks()
        logger.info(f'[IPS] UNBLOCKED {ip}')
        return True

    def list_blocks(self) -> list:
        """
        Return list of currently blocked IPs with metadata.

        Returns:
            List of dicts: [{'ip': str, 'blocked_at': float,
                             'reason': str, 'severity': str,
                             'remaining_sec': float}]
        """
        now = time.time()
        with self._lock:
            result = []
            for ip, info in self._blocks.items():
                elapsed = now - info['blocked_at']
                remaining = max(0, self.block_duration - elapsed) if self.block_duration > 0 else -1
                result.append({
                    'ip':            ip,
                    'blocked_at':    info['blocked_at'],
                    'reason':        info['reason'],
                    'severity':      info['severity'],
                    'remaining_sec': round(remaining, 1),
                })
            return result

    def is_blocked(self, ip: str) -> bool:
        """Check if an IP is currently blocked."""
        with self._lock:
            return ip in self._blocks

    def get_stats(self) -> dict:
        """Return diagnostic stats."""
        with self._lock:
            return {
                'active_blocks':   len(self._blocks),
                'max_blocks':      self.max_blocks,
                'total_blocks':    self._total_blocks,
                'total_unblocks':  self._total_unblocks,
                'whitelist_size':  len(self._whitelist),
                'block_duration':  self.block_duration,
            }

    def flush_all(self):
        """Remove ALL active blocks (emergency reset)."""
        with self._lock:
            for ip in list(self._blocks.keys()):
                self._iptables_remove(ip)
            count = len(self._blocks)
            self._blocks.clear()
        self._persist_blocks()
        logger.warning(f'[IPS] FLUSHED all {count} active blocks')

    def shutdown(self):
        """Clean shutdown — save state and stop daemon."""
        self._daemon_running = False
        self._persist_blocks()
        logger.info('[IPS] Blocker shutdown complete. '
                    'Active blocks preserved in blocklist file.')

    # ══════════════════════════════════════════════════════════════
    # WHITELIST MANAGEMENT
    # ══════════════════════════════════════════════════════════════

    def _load_whitelist(self) -> set:
        """
        Load whitelist from file. Always includes critical IPs.
        File format: one IP per line, # comments allowed.
        """
        # Always-whitelisted IPs (never block these regardless of file)
        always_safe = {
            '192.168.10.1',    # Gateway
            '192.168.10.50',   # IDS machine itself
            '127.0.0.1',
        }

        if not os.path.exists(self.whitelist_file):
            logger.warning(f'[IPS] Whitelist not found: {self.whitelist_file}. '
                           f'Using built-in safe IPs only.')
            return always_safe

        try:
            with open(self.whitelist_file, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        always_safe.add(line)
        except Exception as e:
            logger.error(f'[IPS] Error loading whitelist: {e}')

        logger.info(f'[IPS] Whitelist loaded: {len(always_safe)} IPs')
        return always_safe

    def add_to_whitelist(self, ip: str):
        """Add an IP to the runtime whitelist (does not persist to file)."""
        self._whitelist.add(ip)
        # If currently blocked, unblock immediately
        if self.is_blocked(ip):
            self.unblock_ip(ip)

    # ══════════════════════════════════════════════════════════════
    # IPTABLES INTERFACE
    # ══════════════════════════════════════════════════════════════

    def _iptables_add(self, ip: str) -> bool:
        """Insert a DROP rule for ip on the FORWARD chain."""
        cmd = [
            'iptables', '-I', self.chain,
            '-i', self.interface,
            '-s', ip,
            '-j', 'DROP'
        ]
        return self._run_cmd(cmd, f'block {ip}')

    def _iptables_remove(self, ip: str) -> bool:
        """Delete the DROP rule for ip from the FORWARD chain."""
        cmd = [
            'iptables', '-D', self.chain,
            '-i', self.interface,
            '-s', ip,
            '-j', 'DROP'
        ]
        return self._run_cmd(cmd, f'unblock {ip}')

    def _run_cmd(self, cmd: list, description: str) -> bool:
        """Execute an iptables command. Returns True on success."""
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=5
            )
            if result.returncode != 0:
                logger.error(f'[IPS] iptables {description} failed: '
                             f'{result.stderr.strip()}')
                return False
            return True
        except subprocess.TimeoutExpired:
            logger.error(f'[IPS] iptables {description} timed out')
            return False
        except FileNotFoundError:
            logger.error('[IPS] iptables not found — is it installed?')
            return False
        except Exception as e:
            logger.error(f'[IPS] iptables {description} error: {e}')
            return False

    # ══════════════════════════════════════════════════════════════
    # PERSISTENCE
    # ══════════════════════════════════════════════════════════════

    def _persist_blocks(self):
        """Save active blocks to JSON file for restart recovery."""
        try:
            os.makedirs(os.path.dirname(self.blocklist_file), exist_ok=True)
            with self._lock:
                data = dict(self._blocks)
            with open(self.blocklist_file, 'w') as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            logger.error(f'[IPS] Failed to persist blocks: {e}')

    def _restore_blocks(self):
        """Restore blocks from JSON file and re-apply iptables rules."""
        if not os.path.exists(self.blocklist_file):
            return

        try:
            with open(self.blocklist_file, 'r') as f:
                data = json.load(f)

            now = time.time()
            restored = 0
            for ip, info in data.items():
                if ip in self._whitelist:
                    continue
                # Skip expired blocks
                if self.block_duration > 0:
                    elapsed = now - info.get('blocked_at', 0)
                    if elapsed >= self.block_duration:
                        continue

                # Re-apply iptables rule
                if self._iptables_add(ip):
                    self._blocks[ip] = info
                    restored += 1

            if restored:
                logger.info(f'[IPS] Restored {restored} blocks from {self.blocklist_file}')
        except Exception as e:
            logger.error(f'[IPS] Failed to restore blocks: {e}')

    # ══════════════════════════════════════════════════════════════
    # AUTO-UNBLOCK DAEMON
    # ══════════════════════════════════════════════════════════════

    def _unblock_daemon(self):
        """
        Background thread that periodically removes expired blocks.
        Runs every 30 seconds.
        """
        while self._daemon_running:
            time.sleep(30)

            if self.block_duration <= 0:
                continue  # permanent blocks — never auto-unblock

            now = time.time()
            to_unblock = []

            with self._lock:
                for ip, info in self._blocks.items():
                    elapsed = now - info['blocked_at']
                    if elapsed >= self.block_duration:
                        to_unblock.append(ip)

            for ip in to_unblock:
                self.unblock_ip(ip)
                logger.info(f'[IPS] Auto-unblocked {ip} (TTL expired)')
