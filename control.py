"""Yalnızca bu bilgisayardan erişilen küçük kontrol API'si ve web paneli (stdlib, asyncio).

Güvenlik: yalnızca geri döngü adresinde dinler, Host başlığını denetler (DNS rebinding)
ve durum değiştiren isteklerde özel bir başlık ister (başka bir sitenin tarayıcınız
üzerinden engellemeyi kapatmasını önler; tarayıcı bu başlığı çapraz kaynaktan gönderemez).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import sqlite3
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from stats import collect

log = logging.getLogger(__name__)

PAGE = Path(__file__).resolve().parent / "web" / "index.html"
GUARD_HEADER = "x-sinkhole"
MAX_HEAD = 8192
MAX_PAUSE_MINUTES = 120


class ControlServer:
    def __init__(self, resolver, database: Path, port: int = 8053, host: str = "127.0.0.1") -> None:
        self.resolver = resolver
        self.database = Path(database)
        self.host = host
        self.port = port
        self._server: asyncio.Server | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._client, self.host, self.port, limit=MAX_HEAD)
        self.port = self._server.sockets[0].getsockname()[1]
        log.info("Kontrol paneli: http://%s:%d", self.host, self.port)

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            with contextlib.suppress(Exception):
                await self._server.wait_closed()

    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            async with asyncio.timeout(5):
                head = await reader.readuntil(b"\r\n\r\n")
            status, content_type, body = await self._route(head.decode("latin-1"))
            writer.write(
                f"HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {len(body)}\r\n"
                "Cache-Control: no-store\r\nX-Frame-Options: DENY\r\nConnection: close\r\n\r\n".encode() + body
            )
            await writer.drain()
        except (OSError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as error:
            log.debug("Panel bağlantısı sonlandı: %r", error)
        finally:
            writer.close()

    async def _route(self, head: str) -> tuple[str, str, bytes]:
        lines = head.split("\r\n")
        try:
            method, target, _ = lines[0].split(" ", 2)
        except ValueError:
            return _text("400 Bad Request")
        headers = {name.strip().lower(): value.strip() for name, _, value in
                   (line.partition(":") for line in lines[1:] if line)}
        if headers.get("host", "").lower() not in {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}:
            return _text("403 Forbidden")
        url = urlsplit(target)

        if method == "GET" and url.path == "/":
            if not PAGE.is_file():
                return _text("404 Not Found")
            return "200 OK", "text/html; charset=utf-8", PAGE.read_bytes()
        if method == "GET" and url.path == "/api/status":
            return _json(await self._status())
        if method == "POST" and url.path in ("/api/pause", "/api/resume"):
            if GUARD_HEADER not in headers:
                return _text("403 Forbidden")
            if url.path == "/api/resume":
                self.resolver.resume()
                log.info("Engelleme yeniden açıldı")
            else:
                try:
                    minutes = int(parse_qs(url.query).get("minutes", ["5"])[0])
                except ValueError:
                    return _text("400 Bad Request")
                if not 1 <= minutes <= MAX_PAUSE_MINUTES:
                    return _text("400 Bad Request")
                self.resolver.pause(minutes * 60)
                log.info("Engelleme %d dakika duraklatıldı", minutes)
            return _json(await self._status())
        return _text("404 Not Found")

    async def _status(self) -> dict:
        stats = None
        if self.database.is_file():
            try:
                stats = await asyncio.get_running_loop().run_in_executor(None, collect, self.database, 10)
            except sqlite3.Error as error:
                log.debug("İstatistik okunamadı: %r", error)
        return {"paused_for": round(self.resolver.paused_for()), "stats": stats}


def _text(status: str) -> tuple[str, str, bytes]:
    return status, "text/plain; charset=utf-8", status.encode()


def _json(payload: dict) -> tuple[str, str, bytes]:
    return "200 OK", "application/json", json.dumps(payload).encode()
