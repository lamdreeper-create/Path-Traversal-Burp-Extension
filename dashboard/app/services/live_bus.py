import asyncio
import threading
from dataclasses import dataclass
from typing import Any

from ..database import utc_now_iso


def _put_nonblocking(queue: asyncio.Queue[dict[str, Any]], item: dict[str, Any]) -> None:
    if queue.full():
        try:
            queue.get_nowait()
        except asyncio.QueueEmpty:
            pass
    try:
        queue.put_nowait(item)
    except asyncio.QueueFull:
        pass


@dataclass(eq=False)
class _Subscriber:
    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue[dict[str, Any]]
    role: str
    user_id: int
    allowed_project_ids: set[int] | None


class LiveEventBus:
    """In-memory pub/sub event bus powering SSE streams with strict RBAC filtering."""

    DEV_BLOCKED_EVENTS = frozenset(
        {"operational_alert", "security_alert", "run_started", "run_progress", "finding_ingested"}
    )
    ADMIN_BLOCKED_EVENTS = frozenset(
        {"operational_alert", "run_started", "run_progress", "finding_ingested"}
    )

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: set[_Subscriber] = set()

    def subscribe(
        self,
        role: str,
        user_id: int,
        allowed_project_ids: set[int] | None,
    ) -> _Subscriber:
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=100)
        sub = _Subscriber(
            loop=loop,
            queue=queue,
            role=role,
            user_id=int(user_id),
            allowed_project_ids=set(allowed_project_ids) if allowed_project_ids is not None else None,
        )
        with self._lock:
            self._subscribers.add(sub)
        return sub

    def unsubscribe(self, sub: _Subscriber) -> None:
        with self._lock:
            self._subscribers.discard(sub)

    def sync_project_members(self, project_id: int, member_user_ids: set[int]) -> None:
        pid = int(project_id)
        with self._lock:
            for sub in self._subscribers:
                if sub.role == "ADMIN_LEAD":
                    continue
                if sub.allowed_project_ids is None:
                    sub.allowed_project_ids = set()
                if sub.user_id in member_user_ids:
                    sub.allowed_project_ids.add(pid)
                else:
                    sub.allowed_project_ids.discard(pid)

    def remove_project(self, project_id: int) -> None:
        pid = int(project_id)
        with self._lock:
            for sub in self._subscribers:
                if sub.allowed_project_ids is not None:
                    sub.allowed_project_ids.discard(pid)

    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    def publish(
        self,
        project_id: int,
        event_type: str,
        data: dict[str, Any],
        target_roles: tuple[str, ...] | None = None,
        target_user_id: int | None = None,
    ) -> int:
        envelope = {
            "type": event_type,
            "project_id": int(project_id),
            "timestamp": utc_now_iso(),
            "data": data,
        }
        with self._lock:
            snapshot = list(self._subscribers)

        delivered = 0
        for sub in snapshot:
            if sub.role != "ADMIN_LEAD":
                if sub.allowed_project_ids is None or int(project_id) not in sub.allowed_project_ids:
                    continue
            if sub.role == "DEVELOPER" and event_type in self.DEV_BLOCKED_EVENTS:
                continue
            if sub.role == "ADMIN_LEAD" and event_type in self.ADMIN_BLOCKED_EVENTS:
                continue
            if target_roles is not None and sub.role not in target_roles:
                continue
            if target_user_id is not None and sub.role != "ADMIN_LEAD" and sub.user_id != int(target_user_id):
                continue

            try:
                sub.loop.call_soon_threadsafe(_put_nonblocking, sub.queue, envelope)
                delivered += 1
            except RuntimeError:
                self.unsubscribe(sub)
        return delivered


live_bus = LiveEventBus()
