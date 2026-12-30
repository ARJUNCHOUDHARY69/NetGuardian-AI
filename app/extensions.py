"""Shared Flask extensions and in-memory SSE event broker."""

from __future__ import annotations

import queue
import threading
from typing import Dict, List, Any

from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()
login_manager = LoginManager()
login_manager.login_view = 'auth.login'
login_manager.login_message_category = 'warning'


class ScanEventBroker:
    """Thread-safe pub/sub broker for real-time scan progress via SSE."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: Dict[int, List[queue.Queue]] = {}
        self._latest_state: Dict[int, Dict[str, Any]] = {}
        self._cancel_flags: Dict[int, threading.Event] = {}

    def subscribe(self, scan_id: int) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=200)
        with self._lock:
            self._subscribers.setdefault(scan_id, []).append(q)
            if scan_id in self._latest_state:
                try:
                    q.put_nowait(self._latest_state[scan_id])
                except queue.Full:
                    pass
        return q

    def unsubscribe(self, scan_id: int, q: queue.Queue) -> None:
        with self._lock:
            subs = self._subscribers.get(scan_id, [])
            if q in subs:
                subs.remove(q)
            if not subs and scan_id in self._subscribers:
                self._subscribers.pop(scan_id, None)

    def publish(self, scan_id: int, event: Dict[str, Any]) -> None:
        with self._lock:
            self._latest_state[scan_id] = event
            subs = list(self._subscribers.get(scan_id, []))
        for q in subs:
            try:
                q.put_nowait(event)
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait(event)
                except queue.Empty:
                    pass

    def get_latest(self, scan_id: int) -> Dict[str, Any] | None:
        with self._lock:
            return self._latest_state.get(scan_id)

    def register_cancel_flag(self, scan_id: int) -> threading.Event:
        flag = threading.Event()
        with self._lock:
            self._cancel_flags[scan_id] = flag
        return flag

    def request_cancel(self, scan_id: int) -> bool:
        with self._lock:
            flag = self._cancel_flags.get(scan_id)
            if flag:
                flag.set()
                return True
        return False

    def is_cancelled(self, scan_id: int) -> bool:
        with self._lock:
            flag = self._cancel_flags.get(scan_id)
            return bool(flag and flag.is_set())

    def clear_scan(self, scan_id: int) -> None:
        with self._lock:
            self._cancel_flags.pop(scan_id, None)


event_broker = ScanEventBroker()
