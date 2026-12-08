"""Sorgu kayıtlarını kuyruk üzerinden toplu halde SQLite'a yazar."""

from __future__ import annotations

import asyncio
import logging
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import astuple, dataclass, field
from datetime import datetime
from pathlib import Path

log = logging.getLogger(__name__)

STATUS_WHITELISTED = "WHITELISTED"
STATUS_BLOCKED = "BLOCKED"
STATUS_CACHED = "CACHED"
STATUS_FORWARDED = "FORWARDED"
STATUS_LOCAL = "LOCAL"  # ağa çıkmadan yanıtlanan geri döngü sorguları

SCHEMA = """
CREATE TABLE IF NOT EXISTS queries (
    id          INTEGER PRIMARY KEY,
    timestamp   TEXT    NOT NULL,
    client_ip   TEXT    NOT NULL,
    domain      TEXT    NOT NULL,
    query_type  TEXT    NOT NULL,
    status      TEXT    NOT NULL,
    latency_ms  REAL    NOT NULL,
    cached      INTEGER NOT NULL DEFAULT 0,
    rcode       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_queries_status_domain ON queries (status, domain);
"""

INSERT = (
    "INSERT INTO queries (client_ip, domain, query_type, status, latency_ms, cached, rcode, timestamp) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
)


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="milliseconds")


@dataclass(frozen=True)
class QueryLog:
    client_ip: str
    domain: str
    query_type: str
    status: str
    latency_ms: float
    cached: bool = False
    rcode: int = 0
    timestamp: str = field(default_factory=_now)


class QueryStorage:
    def __init__(self, path: Path, max_queue: int = 10000) -> None:
        self.path = Path(path)
        self.dropped = 0
        self._queue: asyncio.Queue[QueryLog | None] = asyncio.Queue(max_queue)
        # SQLite bağlantısı tek bir iş parçacığında kullanılır
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sqlite")
        self._connection: sqlite3.Connection | None = None
        self._task: asyncio.Task | None = None

    def _open(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(self.path)
        self._connection.execute("PRAGMA journal_mode=WAL")
        self._connection.execute("PRAGMA synchronous=NORMAL")
        self._connection.executescript(SCHEMA)

    def _write(self, batch: list[QueryLog]) -> None:
        with self._connection:
            self._connection.executemany(INSERT, [astuple(entry) for entry in batch])

    async def start(self) -> None:
        await asyncio.get_running_loop().run_in_executor(self._executor, self._open)
        self._task = asyncio.create_task(self._writer())

    def log(self, entry: QueryLog) -> None:
        """Beklemez; kuyruk doluysa kayıt atılır, DNS yanıtı asla gecikmez."""
        try:
            self._queue.put_nowait(entry)
        except asyncio.QueueFull:
            self.dropped += 1

    async def _writer(self) -> None:
        loop = asyncio.get_running_loop()
        stopping = False
        while not stopping:
            batch = [await self._queue.get()]
            while len(batch) < 500 and not self._queue.empty():
                batch.append(self._queue.get_nowait())
            stopping = None in batch
            entries = [entry for entry in batch if entry is not None]
            if entries:
                try:
                    await loop.run_in_executor(self._executor, self._write, entries)
                except sqlite3.Error:
                    log.exception("%d sorgu kaydı yazılamadı", len(entries))

    async def close(self) -> None:
        """Kuyrukta kalanları yazıp veritabanını kapatır."""
        if self._task is not None:
            await self._queue.put(None)
            await self._task
            self._task = None
        if self._connection is not None:
            await asyncio.get_running_loop().run_in_executor(self._executor, self._connection.close)
            self._connection = None
        self._executor.shutdown()
