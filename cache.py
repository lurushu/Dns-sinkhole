"""TTL süreli, LRU sınırlı, RAM içi DNS yanıt önbelleği."""

from __future__ import annotations

import asyncio
import contextlib
import struct
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass

from dns_packet import FLAG_CD, HEADER, TYPE_OPT, DNSParseError, DNSQuery, DNSResponse

CacheKey = tuple[str, int, int, bool, bool, bool]


@dataclass(frozen=True)
class _Entry:
    wire: bytes
    ttls: tuple[tuple[int, int], ...]  # (paket içi konum, özgün TTL)
    stored_at: float
    expires_at: float


class DNSCache:
    def __init__(
        self,
        max_size: int = 10000,
        max_ttl: int = 86400,
        clock: Callable[[], float] = time.monotonic,
        cleanup_interval: float = 30.0,
    ) -> None:
        self.max_size = max_size
        self.max_ttl = max_ttl
        self.cleanup_interval = cleanup_interval
        self._clock = clock
        self._entries: OrderedDict[CacheKey, _Entry] = OrderedDict()
        self._task: asyncio.Task | None = None

    def __len__(self) -> int:
        return len(self._entries)

    @staticmethod
    def key(query: DNSQuery) -> CacheKey:
        question = query.question
        return (
            question.name.lower(), question.qtype, question.qclass,
            query.opt is not None, query.dnssec_ok, bool(query.flags & FLAG_CD),
        )

    def put(self, query: DNSQuery, wire: bytes) -> bool:
        if self.max_size <= 0:
            return False
        try:
            response = DNSResponse.parse(wire)
        except DNSParseError:
            return False
        ttl = response.cache_ttl()
        if ttl is None:
            return False

        now = self._clock()
        records = (*response.answers, *response.authorities, *response.additionals)
        key = self.key(query)
        self._entries[key] = _Entry(
            wire=bytes(wire),
            ttls=tuple((r.ttl_offset, min(r.ttl, self.max_ttl)) for r in records if r.rtype != TYPE_OPT),
            stored_at=now,
            expires_at=now + min(ttl, self.max_ttl),
        )
        self._entries.move_to_end(key)
        while len(self._entries) > self.max_size:
            self._entries.popitem(last=False)
        return True

    def get(self, query: DNSQuery) -> bytes | None:
        """Süresi geçmemiş yanıtı, istemcinin ID'si ve azaltılmış TTL'lerle döndürür."""
        key = self.key(query)
        entry = self._entries.get(key)
        if entry is None:
            return None
        now = self._clock()
        if now >= entry.expires_at:
            del self._entries[key]
            return None
        self._entries.move_to_end(key)

        wire = bytearray(entry.wire)
        struct.pack_into("!H", wire, 0, query.id)
        # İstemcinin büyük/küçük harf düzeni korunur (DNS 0x20)
        end = HEADER.size + len(query.question_wire)
        if wire[HEADER.size:end].lower() == query.question_wire.lower():
            wire[HEADER.size:end] = query.question_wire
        elapsed = int(now - entry.stored_at)
        for offset, ttl in entry.ttls:
            struct.pack_into("!I", wire, offset, max(ttl - elapsed, 0))
        return bytes(wire)

    def purge_expired(self) -> int:
        now = self._clock()
        expired = [key for key, entry in self._entries.items() if now >= entry.expires_at]
        for key in expired:
            del self._entries[key]
        return len(expired)

    async def _cleanup_loop(self) -> None:
        while True:
            await asyncio.sleep(self.cleanup_interval)
            self.purge_expired()

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._cleanup_loop())

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
