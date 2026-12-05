"""Real-time event broadcaster (Server-Sent Events) for instant dashboard updates."""

from __future__ import annotations

import asyncio
import json
from collections import deque
from datetime import datetime, timezone
from typing import Any, AsyncGenerator


class RealtimeBroadcaster:
    """In-memory pub/sub fan-out for SSE streams (mirrors Supabase Realtime locally)."""

    def __init__(self, history_limit: int = 50) -> None:
        self._subscribers: set[asyncio.Queue[str]] = set()
        self._recent_events: deque[dict[str, Any]] = deque(maxlen=history_limit)

    def publish(self, event_type: str, payload: dict[str, Any]) -> None:
        event = {
            "type": event_type,
            "ts": datetime.now(timezone.utc).isoformat(),
            "payload": payload,
        }
        self._recent_events.append(event)
        encoded = f"event: {event_type}\ndata: {json.dumps(event)}\n\n"
        stale: list[asyncio.Queue[str]] = []
        for q in list(self._subscribers):
            try:
                q.put_nowait(encoded)
            except asyncio.QueueFull:
                stale.append(q)
        for q in stale:
            self._subscribers.discard(q)

    def recent(self) -> list[dict[str, Any]]:
        return list(self._recent_events)

    async def subscribe(self) -> AsyncGenerator[str, None]:
        queue: asyncio.Queue[str] = asyncio.Queue(maxsize=200)
        self._subscribers.add(queue)
        try:
            yield f"event: connected\ndata: {json.dumps({'status': 'connected'})}\n\n"
            while True:
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield msg
                except asyncio.TimeoutError:
                    yield ": heartbeat\n\n"
        finally:
            self._subscribers.discard(queue)


broadcaster = RealtimeBroadcaster()
