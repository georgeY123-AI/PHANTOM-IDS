"""
sliding_window.py — Phase 6: Sliding Window Rate Monitor
=========================================================
IDS/IPS Project · /home/kali/IDS_Project/detection/sliding_window.py

PURPOSE:
    Reusable, thread-safe sliding window engine shared by all detectors.
    Provides two classes:
      - SlidingWindow:         basic event rate counter per key
      - AdaptiveSlidingWindow: extends with z-score anomaly detection

USED BY:
    detection/syn_detector.py   → SYN rate per src_ip (window=5s)
    detection/ack_detector.py   → ACK rate per src_ip (window=5s)
    detection/frag_analyzer.py  → fragment rate per src_ip (window=30s)
    core/dd3.py                 → connection attempt counting
    dashboard/app.py            → top_keys() for live rate charts

DESIGN:
    - Each key (e.g., src_ip) has its own deque of timestamps
    - Expired timestamps are lazily pruned on every add()/count() call
    - Thread-safe via threading.Lock (safe for multi-threaded sniffing)
    - AdaptiveSlidingWindow learns a rolling baseline (mean/std) and
      alerts when current rate exceeds mean + alert_sigma * std

CONFIG (from config/ids_config.yaml, section: sliding_window):
    syn_window:        5       # seconds — SYN rate window
    ack_window:        5       # seconds — ACK rate window
    frag_window:       30      # seconds — fragment rate window
    baseline_period:   300     # seconds — history for z-score baseline
    alert_sigma:       3.0     # z-score threshold for anomaly alert
    max_keys:          50000   # hard cap on tracked keys (memory guard)
"""

import time
import math
from collections import defaultdict, deque
from threading import Lock
from typing import Optional


# ══════════════════════════════════════════════════════════════════════
# 1. SLIDING WINDOW — Basic Rate Counter
# ══════════════════════════════════════════════════════════════════════

class SlidingWindow:
    """
    Thread-safe sliding window counter.
    Tracks event timestamps per key (e.g., source IP).
    Reports the count of events within the last `window_sec` seconds.

    Usage:
        sw = SlidingWindow(5.0)          # 5-second window
        count = sw.add('192.168.10.10')  # record event, returns current count
        rate  = sw.rate('192.168.10.10') # events per second in window
    """

    def __init__(self, window_sec: float, max_keys: int = 50000):
        """
        Args:
            window_sec: Size of the sliding window in seconds.
            max_keys:   Maximum number of distinct keys to track.
                        When exceeded, oldest keys are evicted.
                        Prevents memory exhaustion from spoofed IPs.
        """
        self.window   = window_sec
        self.max_keys = max_keys
        self._data    = defaultdict(deque)   # key → deque of timestamps
        self._lock    = Lock()

    # ── Core Operations ───────────────────────────────────────────

    def add(self, key: str, timestamp: float = None) -> int:
        """
        Record an event for `key` at `timestamp`.
        Returns the current event count within the window.

        Args:
            key:       Identifier (e.g., source IP, dst_port).
            timestamp: Event time (float). Defaults to time.time().

        Returns:
            int: Number of events for this key in the current window.
        """
        if timestamp is None:
            timestamp = time.time()

        with self._lock:
            # Memory guard: if too many keys, evict the oldest
            if key not in self._data and len(self._data) >= self.max_keys:
                self._evict_oldest()

            dq = self._data[key]
            dq.append(timestamp)
            self._prune(dq, timestamp)
            return len(dq)

    def count(self, key: str, timestamp: float = None) -> int:
        """
        Return the current event count for `key` without adding an event.
        """
        if timestamp is None:
            timestamp = time.time()

        with self._lock:
            dq = self._data.get(key)
            if dq is None:
                return 0
            self._prune(dq, timestamp)
            return len(dq)

    def rate(self, key: str, timestamp: float = None) -> float:
        """
        Return events per second for `key` within the window.
        """
        c = self.count(key, timestamp)
        return c / self.window if self.window > 0 else 0.0

    def remove_key(self, key: str):
        """Remove all data for a key (e.g., after blocking an IP)."""
        with self._lock:
            self._data.pop(key, None)

    # ── Bulk Queries ──────────────────────────────────────────────

    def top_keys(self, n: int = 10) -> list:
        """
        Return the top N keys by current event count.
        Useful for dashboard: "Top 10 source IPs by SYN rate".

        Returns:
            List of (key, count) tuples, descending by count.
        """
        with self._lock:
            now = time.time()
            counts = {}
            for k, dq in self._data.items():
                self._prune(dq, now)
                if len(dq) > 0:
                    counts[k] = len(dq)
            return sorted(counts.items(), key=lambda x: -x[1])[:n]

    def all_counts(self) -> dict:
        """Return {key: count} for all active keys."""
        with self._lock:
            now = time.time()
            result = {}
            for k, dq in self._data.items():
                self._prune(dq, now)
                if len(dq) > 0:
                    result[k] = len(dq)
            return result

    def total_events(self) -> int:
        """Total events across all keys in the current window."""
        with self._lock:
            now = time.time()
            total = 0
            for dq in self._data.values():
                self._prune(dq, now)
                total += len(dq)
            return total

    # ── Stats ─────────────────────────────────────────────────────

    def get_stats(self) -> dict:
        """Return diagnostic stats for monitoring."""
        with self._lock:
            return {
                'window_sec':   self.window,
                'active_keys':  len(self._data),
                'max_keys':     self.max_keys,
                'total_events': sum(len(dq) for dq in self._data.values()),
            }

    def reset(self):
        """Clear all tracked data."""
        with self._lock:
            self._data.clear()

    # ── Internal ──────────────────────────────────────────────────

    def _prune(self, dq: deque, now: float):
        """Remove timestamps older than the window. Called inside lock."""
        cutoff = now - self.window
        while dq and dq[0] < cutoff:
            dq.popleft()

    def _evict_oldest(self):
        """
        Evict the key with the oldest most-recent timestamp.
        Called inside lock when max_keys is reached.
        """
        oldest_key = None
        oldest_time = float('inf')
        for k, dq in self._data.items():
            if dq and dq[-1] < oldest_time:
                oldest_time = dq[-1]
                oldest_key = k
        if oldest_key is not None:
            del self._data[oldest_key]


# ══════════════════════════════════════════════════════════════════════
# 2. ADAPTIVE SLIDING WINDOW — Z-Score Anomaly Detection
# ══════════════════════════════════════════════════════════════════════

class AdaptiveSlidingWindow(SlidingWindow):
    """
    Extends SlidingWindow with adaptive anomaly detection.
    Learns a rolling baseline (mean + std) from recent rate history,
    then flags when the current rate deviates beyond `alert_sigma` σ.

    This is the core of rate-based anomaly detection for:
      - SYN flood detection (sudden spike in SYN rate)
      - ACK flood detection (sudden spike in ACK rate)
      - Traffic burst detection (any metric)

    Usage:
        asw = AdaptiveSlidingWindow(
            window_sec=5.0,
            baseline_period=300.0,
            alert_sigma=3.0
        )
        count = asw.add('192.168.10.10')
        result = asw.check_anomaly('192.168.10.10')
        # result = {'alert': True, 'current_rate': 150.2,
        #           'baseline_mean': 12.5, 'baseline_std': 8.3,
        #           'z_score': 16.6}
    """

    def __init__(self, window_sec: float, baseline_period: float = 300.0,
                 alert_sigma: float = 3.0, max_keys: int = 50000):
        """
        Args:
            window_sec:      Event counting window (seconds).
            baseline_period: How many seconds of rate history to keep
                             for computing mean and std.
            alert_sigma:     Z-score threshold for triggering an alert.
            max_keys:        Maximum tracked keys (memory guard).
        """
        super().__init__(window_sec, max_keys)
        self.baseline_period = baseline_period
        self.alert_sigma     = alert_sigma

        # Per-key rolling rate history: deque of (timestamp, rate) tuples
        self._history = defaultdict(deque)  # key → deque of (ts, rate)
        self._last_sample = defaultdict(float)  # key → last sample time

        # How often to sample rate into history (seconds)
        # Sampling every window_sec ensures independent rate samples
        self._sample_interval = max(window_sec, 1.0)

    def add(self, key: str, timestamp: float = None) -> int:
        """Record event and update baseline history if due."""
        if timestamp is None:
            timestamp = time.time()

        count = super().add(key, timestamp)

        # Sample rate into history at regular intervals
        with self._lock:
            last = self._last_sample.get(key, 0.0)
            if timestamp - last >= self._sample_interval:
                current_rate = count / self.window if self.window > 0 else 0.0
                hist = self._history[key]
                hist.append((timestamp, current_rate))
                # Prune old history
                cutoff = timestamp - self.baseline_period
                while hist and hist[0][0] < cutoff:
                    hist.popleft()
                self._last_sample[key] = timestamp

        return count

    def check_anomaly(self, key: str, timestamp: float = None) -> dict:
        """
        Check if the current rate for `key` is anomalous.

        Returns:
            dict with fields:
                alert:         bool — True if z_score > alert_sigma
                current_rate:  float — events/sec right now
                baseline_mean: float — average rate over baseline_period
                baseline_std:  float — std dev of rate over baseline_period
                z_score:       float — (current - mean) / std
        """
        if timestamp is None:
            timestamp = time.time()

        current_rate = self.rate(key, timestamp)

        with self._lock:
            hist = self._history.get(key)
            if not hist or len(hist) < 3:
                # Not enough history — cannot compute z-score
                # Default: alert only if rate exceeds a basic threshold
                return {
                    'alert':         False,
                    'current_rate':  round(current_rate, 2),
                    'baseline_mean': 0.0,
                    'baseline_std':  0.0,
                    'z_score':       0.0,
                    'samples':       len(hist) if hist else 0,
                }

            rates = [r for _, r in hist]
            mean  = sum(rates) / len(rates)
            variance = sum((r - mean) ** 2 for r in rates) / len(rates)
            std = math.sqrt(variance) if variance > 0 else 0.0

            if std < 1e-9:
                # Near-zero std — all samples identical
                # Alert if current rate is meaningfully above mean
                z = (current_rate - mean) * 100 if current_rate > mean else 0.0
            else:
                z = (current_rate - mean) / std

            return {
                'alert':         z > self.alert_sigma,
                'current_rate':  round(current_rate, 2),
                'baseline_mean': round(mean, 2),
                'baseline_std':  round(std, 2),
                'z_score':       round(z, 2),
                'samples':       len(rates),
            }

    def get_baseline(self, key: str) -> dict:
        """Return the current baseline stats for a key (for debugging)."""
        with self._lock:
            hist = self._history.get(key)
            if not hist:
                return {'mean': 0.0, 'std': 0.0, 'samples': 0}
            rates = [r for _, r in hist]
            mean = sum(rates) / len(rates)
            variance = sum((r - mean) ** 2 for r in rates) / len(rates)
            return {
                'mean':    round(mean, 2),
                'std':     round(math.sqrt(variance), 2),
                'samples': len(rates),
            }

    def reset(self):
        """Clear all data including baseline history."""
        super().reset()
        with self._lock:
            self._history.clear()
            self._last_sample.clear()
