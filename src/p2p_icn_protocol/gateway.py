from __future__ import annotations

import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass(slots=True)
class FIBRoute:
    """Single upstream producer endpoint learned for a 28-byte content hash."""

    endpoint: tuple[str, int]
    rtt_ms: float
    expires_at: float


@dataclass
class FIBTable:
    """Bounded LRU Forwarding Information Base with TTL expiry and lowest-RTT selection."""

    max_entries: int = 1024
    default_ttl_s: float = 300.0
    _entries: OrderedDict[bytes, list[FIBRoute]] = field(default_factory=OrderedDict)
    evictions: int = 0

    def register(
        self,
        content_hash: bytes,
        endpoint: tuple[str, int],
        *,
        rtt_ms: float = 1.0,
        ttl_s: float | None = None,
        now: float | None = None,
    ) -> None:
        if len(content_hash) != 28:
            raise ValueError(f"FIB key must be 28-byte Blake2b-224 digest, got {len(content_hash)}")
        ts = time.monotonic() if now is None else now
        exp = ts + (self.default_ttl_s if ttl_s is None else ttl_s)

        routes = self._entries.get(content_hash)
        if routes is None:
            if len(self._entries) >= self.max_entries:
                self._entries.popitem(last=False)
                self.evictions += 1
            self._entries[content_hash] = [FIBRoute(endpoint=endpoint, rtt_ms=rtt_ms, expires_at=exp)]
            return

        self._entries.move_to_end(content_hash)
        updated = False
        for r in routes:
            if r.endpoint == endpoint:
                r.rtt_ms = rtt_ms
                r.expires_at = exp
                updated = True
                break
        if not updated:
            routes.append(FIBRoute(endpoint=endpoint, rtt_ms=rtt_ms, expires_at=exp))

    def lookup(self, content_hash: bytes, *, now: float | None = None) -> list[FIBRoute]:
        ts = time.monotonic() if now is None else now
        routes = self._entries.get(content_hash)
        if not routes:
            return []
        active = [r for r in routes if r.expires_at > ts]
        if not active:
            del self._entries[content_hash]
            return []
        self._entries[content_hash] = active
        self._entries.move_to_end(content_hash)
        return sorted(active, key=lambda r: (r.rtt_ms, r.endpoint))

    def best_endpoint(self, content_hash: bytes, *, now: float | None = None) -> tuple[str, int] | None:
        routes = self.lookup(content_hash, now=now)
        return routes[0].endpoint if routes else None

    def __len__(self) -> int:
        return len(self._entries)


@dataclass(slots=True)
class CacheEntry:
    """Cached named content payload inside a node's Content Store."""

    payload: dict[str, Any]
    stored_at: float
    expires_at: float


@dataclass
class ContentStore:
    """Bounded LRU Content Store (CS) keyed by 28-byte Blake2b-224 content hash."""

    max_entries: int = 64
    default_ttl_s: float = 30.0
    _cache: OrderedDict[bytes, CacheEntry] = field(default_factory=OrderedDict)
    hits: int = 0
    misses: int = 0
    evictions: int = 0

    def get(self, content_hash: bytes, *, now: float | None = None) -> dict[str, Any] | None:
        if self.max_entries <= 0:
            self.misses += 1
            return None
        ts = time.monotonic() if now is None else now
        entry = self._cache.get(content_hash)
        if entry is None:
            self.misses += 1
            return None
        if entry.expires_at <= ts:
            del self._cache[content_hash]
            self.misses += 1
            return None
        self._cache.move_to_end(content_hash)
        self.hits += 1
        return dict(entry.payload)

    def put(
        self,
        content_hash: bytes,
        payload: dict[str, Any],
        *,
        ttl_s: float | None = None,
        now: float | None = None,
    ) -> None:
        if self.max_entries <= 0:
            return
        if len(content_hash) != 28:
            raise ValueError(f"CS key must be 28-byte Blake2b-224 digest, got {len(content_hash)}")
        ts = time.monotonic() if now is None else now
        exp = ts + (self.default_ttl_s if ttl_s is None else ttl_s)
        if content_hash in self._cache:
            self._cache.move_to_end(content_hash)
        elif len(self._cache) >= self.max_entries:
            self._cache.popitem(last=False)
            self.evictions += 1
        self._cache[content_hash] = CacheEntry(payload=dict(payload), stored_at=ts, expires_at=exp)

    @property
    def hit_ratio(self) -> float:
        total = self.hits + self.misses
        return (self.hits / total) if total > 0 else 0.0

    def __len__(self) -> int:
        return len(self._cache)


@dataclass
class PoolGateway:
    """Class-2 Pool Gateway combining FIB routing with bounded LRU Content Store caching."""

    fib: FIBTable = field(default_factory=FIBTable)
    cs: ContentStore = field(default_factory=ContentStore)
    upstream_fetches: int = 0
    served_from_cache: int = 0

    def resolve_or_fetch(
        self,
        content_hash: bytes,
        fetcher: Callable[[tuple[str, int], bytes], dict[str, Any]],
        *,
        now: float | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Return (payload, from_cache). Satisfies from CS on hit; forwards via FIB on miss."""
        cached = self.cs.get(content_hash, now=now)
        if cached is not None:
            self.served_from_cache += 1
            return cached, True

        endpoint = self.fib.best_endpoint(content_hash, now=now)
        if endpoint is None:
            raise KeyError("No active FIB route for requested content hash")

        payload = fetcher(endpoint, content_hash)
        self.upstream_fetches += 1
        self.cs.put(content_hash, payload, now=now)
        return payload, False
