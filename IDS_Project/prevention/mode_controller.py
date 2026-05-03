"""
mode_controller.py — IDS/IPS Mode State Manager
==================================================
IDS/IPS Project · /home/kali/IDS_Project/prevention/mode_controller.py

PURPOSE:
    Centralized mode state for the entire IDS/IPS system.

SWITCHING METHODS:
    1. Dashboard button → writes to YAML → file watcher picks it up (< 3s)
    2. REST API:   POST /api/mode {"mode": "ips"} → writes YAML
    3. Signal:     kill -SIGUSR1 <pid>  → toggles in-memory immediately
    4. Startup:    Reads initial mode from config/ids_config.yaml

FILE WATCHER:
    A background daemon thread polls ids_config.yaml every 3 seconds.
    When the dashboard changes the mode, dd3.py picks it up automatically
    without restart.
"""

import os
import signal
import logging
import threading
import yaml
from typing import Optional, Callable

logger = logging.getLogger('ids.mode_controller')


class ModeController:

    VALID_MODES = ('ids', 'ips')
    POLL_INTERVAL = 3

    def __init__(self, config_path: str = None):
        self._config_path = config_path or '/home/kali/IDS_Project/config/ids_config.yaml'
        self._lock = threading.Lock()
        self._mode = 'ids'
        self._callbacks = []

        self._load_mode()
        self._register_signal_handler()

        # Start config file watcher daemon
        self._watcher_running = True
        self._watcher = threading.Thread(
            target=self._config_watcher_loop,
            daemon=True,
            name='mode_config_watcher'
        )
        self._watcher.start()

        logger.info(f'[MODE] Controller initialized | mode={self._mode} | '
                    f'file_watcher=ON (every {self.POLL_INTERVAL}s)')

    # ── Core API ──────────────────────────────────────────────────

    def get_mode(self) -> str:
        with self._lock:
            return self._mode

    def is_ids_mode(self) -> bool:
        return self.get_mode() == 'ids'

    def is_ips_mode(self) -> bool:
        return self.get_mode() == 'ips'

    def set_mode(self, new_mode: str, save: bool = True) -> dict:
        new_mode = new_mode.lower().strip()
        if new_mode not in self.VALID_MODES:
            return {'mode': self.get_mode(), 'changed': False,
                    'error': f'Invalid mode: {new_mode}'}

        with self._lock:
            old_mode = self._mode
            if old_mode == new_mode:
                return {'mode': new_mode, 'changed': False, 'error': None}
            self._mode = new_mode

        if save:
            self._save_mode()
        self._fire_callbacks(new_mode)
        logger.warning(f'[MODE] Switched: {old_mode.upper()} → {new_mode.upper()}')
        return {'mode': new_mode, 'changed': True, 'error': None}

    def toggle(self) -> dict:
        current = self.get_mode()
        return self.set_mode('ips' if current == 'ids' else 'ids')

    # ── Config File Watcher ───────────────────────────────────────

    def _config_watcher_loop(self):
        """
        Polls the config YAML every 3 seconds.
        When the dashboard writes a new mode, dd3.py detects it here
        and updates in-memory — no restart needed.
        """
        while self._watcher_running:
            try:
                threading.Event().wait(self.POLL_INTERVAL)
                if not os.path.exists(self._config_path):
                    continue
                with open(self._config_path, 'r') as f:
                    data = yaml.safe_load(f) or {}
                file_mode = data.get('mode', {}).get('current_mode', 'ids').lower()
                if file_mode not in self.VALID_MODES:
                    continue
                current = self.get_mode()
                if file_mode != current:
                    logger.info(f'[MODE] Config file change detected: '
                                f'{current.upper()} → {file_mode.upper()}')
                    self.set_mode(file_mode, save=False)
            except Exception as e:
                logger.debug(f'[MODE] Watcher error: {e}')

    # ── Callbacks ─────────────────────────────────────────────────

    def on_mode_change(self, callback: Callable):
        self._callbacks.append(callback)

    def _fire_callbacks(self, new_mode: str):
        for cb in self._callbacks:
            try:
                cb(new_mode)
            except Exception as e:
                logger.error(f'[MODE] Callback error: {e}')

    # ── Signal Handler ────────────────────────────────────────────

    def _register_signal_handler(self):
        try:
            signal.signal(signal.SIGUSR1, self._signal_toggle)
            logger.info('[MODE] SIGUSR1 handler registered')
        except (ValueError, OSError):
            pass

    def _signal_toggle(self, signum, frame):
        result = self.toggle()
        logger.info(f'[MODE] SIGUSR1 → {result["mode"].upper()}')

    # ── Persistence ───────────────────────────────────────────────

    def _load_mode(self):
        if not os.path.exists(self._config_path):
            return
        try:
            with open(self._config_path, 'r') as f:
                data = yaml.safe_load(f) or {}
            saved = data.get('mode', {}).get('current_mode', 'ids').lower()
            if saved in self.VALID_MODES:
                self._mode = saved
                logger.info(f'[MODE] Loaded from config: {saved.upper()}')
        except Exception as e:
            logger.error(f'[MODE] Load error: {e}')

    def _save_mode(self):
        try:
            os.makedirs(os.path.dirname(self._config_path), exist_ok=True)
            data = {}
            if os.path.exists(self._config_path):
                with open(self._config_path, 'r') as f:
                    data = yaml.safe_load(f) or {}
            if 'mode' not in data:
                data['mode'] = {}
            data['mode']['current_mode'] = self.get_mode()
            with open(self._config_path, 'w') as f:
                yaml.dump(data, f, default_flow_style=False, sort_keys=False)
        except Exception as e:
            logger.error(f'[MODE] Save error: {e}')

    # ── Shutdown ──────────────────────────────────────────────────

    def shutdown(self):
        self._watcher_running = False

    def get_status(self) -> dict:
        return {
            'mode': self.get_mode(),
            'is_ips': self.is_ips_mode(),
            'config_path': self._config_path,
            'file_watcher': self._watcher_running,
        }
