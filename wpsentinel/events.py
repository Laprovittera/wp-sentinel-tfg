"""Internal event bus.

The whole system communicates through events (``scan.started``,
``engine.started``, ``finding.created`` ...). The web layer subscribes to the
bus and streams events over Server-Sent Events so the UI updates in real
time without polling.

``emit()`` is safe to call from any thread (scan worker threads included);
subscriber queues are filled via ``loop.call_soon_threadsafe``.
"""

from __future__ import annotations

import asyncio
import itertools
import json
import threading
import time
from typing import Any, Dict, List, Optional

EVENT_TYPES = {
    "scan.started", "scan.finished", "scan.failed", "scan.cancelled",
    "engine.started", "engine.finished", "engine.failed", "engine.skipped",
    "engine.not_installed", "engine.partial",
    "finding.created", "finding.updated", "finding.verified",
    "evidence.created", "progress.updated", "log.created",
    "technology.created", "endpoint.created", "scan.state",
}


class EventBus:
    def __init__(self, history_size: int = 5000) -> None:
        self._history: List[Dict[str, Any]] = []
        self._history_size = history_size
        self._subscribers: Dict[int, Dict[str, Any]] = {}
        self._counter = itertools.count(1)
        self._last_event_id = 0
        self._lock = threading.Lock()

    def subscribe(self, loop: Optional[asyncio.AbstractEventLoop] = None) -> int:
        """Register a subscriber. Returns a subscriber id.

        The subscriber is represented by an ``asyncio.Queue`` lazily created
        on first access inside the given (or current) event loop.
        """
        with self._lock:
            sid = next(self._counter)
            q: asyncio.Queue = asyncio.Queue()
            self._subscribers[sid] = {"queue": q, "loop": loop}
            return sid

    def unsubscribe(self, sid: int) -> None:
        with self._lock:
            self._subscribers.pop(sid, None)

    def emit(self, event_type: str, **payload: Any) -> None:
        with self._lock:
            # Monotonic millisecond IDs: events emitted in the same millisecond
            # must not collide, otherwise the browser's seen-id set drops them.
            self._last_event_id = max(int(time.time() * 1000),
                                      self._last_event_id + 1)
            event = {
                "id": str(self._last_event_id),
                "type": event_type,
                "time": time.time(),
                "payload": payload,
            }
            self._history.append(event)
            if len(self._history) > self._history_size:
                del self._history[: len(self._history) - self._history_size]
            subs = list(self._subscribers.items())
        for sid, sub in subs:
            loop = sub["loop"]
            q = sub["queue"]
            try:
                if loop is None:
                    q.put_nowait(event)
                else:
                    loop.call_soon_threadsafe(q.put_nowait, event)
            except Exception:
                pass

    def snapshot(self, limit: int = 500) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._history[-limit:])

    async def stream(self, since: float = 0.0, history: bool = True,
                     scan_id: Optional[str] = None,
                     after_id: Optional[int] = None):
        """Async generator of SSE-formatted events.

        When ``history`` is True, recent events are replayed first so a
        freshly connected client immediately sees the current state. When
        ``scan_id`` is given, only events belonging to that scan are yielded.
        ``after_id`` replays strictly newer event IDs (SSE Last-Event-ID).
        """
        loop = asyncio.get_event_loop()
        sid = self.subscribe(loop)
        try:
            def matches(ev: Dict[str, Any]) -> bool:
                if scan_id is None:
                    return True
                return ev.get("payload", {}).get("scan_id") == scan_id

            if history:
                for ev in self.snapshot():
                    if not matches(ev):
                        continue
                    if after_id is not None:
                        try:
                            if int(ev.get("id", 0)) <= int(after_id):
                                continue
                        except (TypeError, ValueError):
                            continue
                    elif ev["time"] < since:
                        continue
                    yield self._format(ev)
            q = self._subscribers[sid]["queue"]
            while True:
                try:
                    event = await asyncio.wait_for(q.get(), timeout=15.0)
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
                    continue
                if matches(event):
                    yield self._format(event)
        finally:
            self.unsubscribe(sid)

    @staticmethod
    def _format(event: Dict[str, Any]) -> str:
        return f"id: {event['id']}\ndata: {json.dumps(event)}\n\n"

    def history(self, limit: int = 200) -> List[Dict[str, Any]]:
        return self.snapshot(limit=limit)


bus = EventBus()


def emit(event_type: str, **payload: Any) -> None:
    bus.emit(event_type, **payload)
