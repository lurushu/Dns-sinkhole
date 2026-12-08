"""Sorguları önce UDP ile, olmazsa DNS-over-HTTPS (RFC 8484) ile çözen iletici."""

from __future__ import annotations

import asyncio
import contextlib
import http.client
import logging
import secrets
import socket
import ssl
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from dns_packet import DNSMessage, DNSParseError, DNSResponse

log = logging.getLogger(__name__)

MAX_MESSAGE = 65535


class UpstreamError(Exception):
    """Hiçbir üst sunucudan geçerli yanıt alınamadı."""


def _matches(query: DNSMessage, data: bytes, txid: int) -> bool:
    """Yanıtın bu sorguya ait olduğunu doğrular (sahte/gecikmiş paketlere karşı)."""
    try:
        response = DNSResponse.parse(data)
    except DNSParseError:
        return False
    if response.id != txid:
        return False
    if not response.questions:
        return response.rcode != 0
    asked, got = query.question, response.question
    return (asked.name.lower(), asked.qtype, asked.qclass) == (got.name.lower(), got.qtype, got.qclass)


class _UDPExchange(asyncio.DatagramProtocol):
    def __init__(self, payload: bytes, query: DNSMessage, txid: int) -> None:
        self.payload = payload
        self.query = query
        self.txid = txid
        self.result: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        transport.sendto(self.payload)

    def datagram_received(self, data: bytes, addr) -> None:
        if not self.result.done() and _matches(self.query, data, self.txid):
            self.result.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.result.done():
            self.result.set_exception(exc)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Verilen IP'ye bağlanır; TLS doğrulaması ve Host başlığı asıl isimle yapılır."""

    def __init__(self, host: str, port: int, address: str, timeout: float, context: ssl.SSLContext) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._address = address
        self._tls = context

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._tls.wrap_socket(sock, server_hostname=self.host)


class Forwarder:
    FAILURE_LIMIT = 3  # art arda bu kadar UDP hatasından sonra...
    COOLDOWN = 30.0  # ...bu süre boyunca doğrudan DoH kullanılır

    def __init__(
        self,
        host: str = "1.1.1.1",
        port: int = 53,
        doh_url: str = "https://cloudflare-dns.com/dns-query",
        bootstrap_ips: tuple[str, ...] = ("1.1.1.1", "1.0.0.1"),
        udp_timeout: float = 1.5,
        doh_timeout: float = 4.0,
        max_concurrent: int = 200,
    ) -> None:
        url = urlsplit(doh_url)
        if url.scheme != "https" or not url.hostname:
            raise ValueError(f"DoH adresi https olmalı: {doh_url}")
        self.host = host
        self.port = port
        self.udp_timeout = udp_timeout
        self.doh_timeout = doh_timeout
        self._doh_host = url.hostname
        self._doh_port = url.port or 443
        self._doh_path = url.path or "/dns-query"
        self._addresses = tuple(bootstrap_ips) or (url.hostname,)
        self._tls = ssl.create_default_context()
        self._executor = ThreadPoolExecutor(max_workers=16, thread_name_prefix="doh")
        # Windows'ta select() 512 soketle sınırlıdır
        self._slots = asyncio.Semaphore(max_concurrent)
        self._failures = 0
        self._skip_udp_until = 0.0

    async def resolve(self, wire: bytes) -> bytes:
        """Sorguyu çözer; yanıt istemcinin özgün ID'sini taşır."""
        query = DNSMessage.parse(wire)
        async with self._slots:
            if time.monotonic() >= self._skip_udp_until:
                try:
                    response = await self._resolve_udp(query, wire)
                    self._failures = 0
                    return response
                except (OSError, TimeoutError, asyncio.IncompleteReadError) as error:
                    self._failures += 1
                    if self._failures >= self.FAILURE_LIMIT:
                        self._skip_udp_until = time.monotonic() + self.COOLDOWN
                    log.debug("UDP upstream başarısız, DoH deneniyor: %r", error)
            try:
                return await self._resolve_doh(query, wire)
            except (OSError, TimeoutError, http.client.HTTPException) as error:
                raise UpstreamError(f"UDP ve DoH başarısız: {error!r}") from error

    async def _resolve_udp(self, query: DNSMessage, wire: bytes) -> bytes:
        txid = secrets.randbits(16)
        payload = struct.pack("!H", txid) + wire[2:]
        loop = asyncio.get_running_loop()
        async with asyncio.timeout(self.udp_timeout):
            transport, protocol = await loop.create_datagram_endpoint(
                lambda: _UDPExchange(payload, query, txid), remote_addr=(self.host, self.port)
            )
            try:
                data = await protocol.result
            finally:
                transport.close()
        if DNSResponse.parse(data).truncated:
            data = await self._resolve_tcp(query, payload, txid)
        return wire[:2] + data[2:]

    async def _resolve_tcp(self, query: DNSMessage, payload: bytes, txid: int) -> bytes:
        async with asyncio.timeout(self.udp_timeout * 2):
            reader, writer = await asyncio.open_connection(self.host, self.port)
            try:
                writer.write(struct.pack("!H", len(payload)) + payload)
                await writer.drain()
                (length,) = struct.unpack("!H", await reader.readexactly(2))
                data = await reader.readexactly(length)
            finally:
                writer.close()
                with contextlib.suppress(OSError):
                    await writer.wait_closed()
        if not _matches(query, data, txid):
            raise OSError("TCP yanıtı sorguyla eşleşmiyor")
        return data

    async def _resolve_doh(self, query: DNSMessage, wire: bytes) -> bytes:
        payload = b"\x00\x00" + wire[2:]  # RFC 8484: ID 0 olmalı
        loop = asyncio.get_running_loop()
        async with asyncio.timeout(self.doh_timeout * len(self._addresses) + 1):
            data = await loop.run_in_executor(self._executor, self._post, payload)
        if not _matches(query, data, 0):
            raise OSError("DoH yanıtı sorguyla eşleşmiyor")
        return wire[:2] + data[2:]

    def _post(self, payload: bytes) -> bytes:
        last_error: Exception | None = None
        for address in self._addresses:
            connection = _PinnedHTTPSConnection(
                self._doh_host, self._doh_port, address, self.doh_timeout, self._tls
            )
            try:
                connection.request("POST", self._doh_path, body=payload, headers={
                    "Content-Type": "application/dns-message",
                    "Accept": "application/dns-message",
                })
                response = connection.getresponse()
                if response.status != 200:
                    raise OSError(f"DoH HTTP {response.status}")
                return response.read(MAX_MESSAGE)
            except (OSError, http.client.HTTPException) as error:
                last_error = error
            finally:
                connection.close()
        raise OSError(f"DoH sunucusuna ulaşılamadı: {last_error!r}")

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)
