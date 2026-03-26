"""Буфер сырых событий от TCG-плагина и агента, хранит в памяти по session_id."""
import asyncio
from collections import defaultdict

_store: dict[str, list[dict]] = defaultdict(list)
_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)


async def append_events(session_id: str, events: list[dict]) -> None:
    async with _locks[session_id]:
        _store[session_id].extend(events)


async def get_events(session_id: str) -> list[dict]:
    async with _locks[session_id]:
        return list(_store[session_id])


async def clear_events(session_id: str) -> None:
    async with _locks[session_id]:
        _store[session_id].clear()


def session_stats(session_id: str) -> dict:
    events = _store.get(session_id, [])
    counts: dict[str, int] = {}
    for e in events:
        k = e.get("kind", "unknown")
        counts[k] = counts.get(k, 0) + 1
    return {"total": len(events), "by_kind": counts}
