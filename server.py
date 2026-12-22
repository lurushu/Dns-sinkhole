"""UDP/TCP DNS sunucusu: filtre → önbellek → upstream akışı."""

from __future__ import annotations

import asyncio
import logging
import struct
import time

from blocklist import DomainFilter
from cache import DNSCache
from dns_packet import (
    HEADER, MIN_UDP_SIZE, RCODE_FORMERR, RCODE_NOTIMP, RCODE_NXDOMAIN, RCODE_SERVFAIL,
    DNSParseError, DNSQuery, DNSResponse, header_only_error, type_name,
)
from storage import (
    STATUS_BLOCKED, STATUS_CACHED, STATUS_FORWARDED, STATUS_LOCAL, STATUS_WHITELISTED,
    QueryLog, QueryStorage,
)
from upstream import Forwarder, UpstreamError

log = logging.getLogger(__name__)

MAX_PENDING = 2000
MAX_TCP_CLIENTS = 100
TCP_IDLE_TIMEOUT = 10.0
# 127.0.0.0/8 ve ::1 için geri (PTR) sorgu bölgeleri; üst sunucuya sorulmaz (RFC 6303)
LOOPBACK_ZONES = ("127.in-addr.arpa", "1." + "0." * 31 + "ip6.arpa")


def _is_loopback_reverse(name: str) -> bool:
    return any(name == zone or name.endswith("." + zone) for zone in LOOPBACK_ZONES)


def _servfail(data: bytes) -> bytes | None:
    """Beklenmeyen hatada istemci zaman aşımına bırakılmaz."""
    if len(data) < HEADER.size or data[2] & 0x80:
        return None
    return header_only_error(data, RCODE_SERVFAIL)


class Resolver:
    def __init__(
        self,
        domain_filter: DomainFilter,
        cache: DNSCache,
        forwarder: Forwarder,
        storage: QueryStorage | None = None,
        sinkhole_ttl: int = 60,
    ) -> None:
        self.filter = domain_filter
        self.cache = cache
        self.forwarder = forwarder
        self.storage = storage
        self.sinkhole_ttl = sinkhole_ttl
        self._paused_until = 0.0

    def pause(self, seconds: float) -> None:
        """Engellemeyi belirtilen süre için kapatır; süre dolunca kendiliğinden açılır."""
        self._paused_until = time.monotonic() + seconds

    def resume(self) -> None:
        self._paused_until = 0.0

    def paused_for(self) -> float:
        """Duraklamanın kalan süresi (saniye); engelleme açıksa 0."""
        return max(0.0, self._paused_until - time.monotonic())

    async def handle(self, data: bytes, client_ip: str) -> bytes | None:
        """Ham sorguya ham yanıt üretir; None ise paket sessizce atılır."""
        if len(data) < HEADER.size or data[2] & 0x80:
            return None  # çok kısa ya da zaten bir yanıt (döngü koruması)
        started = time.perf_counter()
        try:
            query = DNSQuery.parse(data)
        except DNSParseError as error:
            log.debug("Bozuk sorgu (%s): %s", client_ip, error)
            return header_only_error(data, RCODE_FORMERR)
        if query.opcode != 0:
            return header_only_error(data, RCODE_NOTIMP)
        if len(query.questions) != 1:
            return header_only_error(data, RCODE_FORMERR)

        question = query.question
        name = question.name.lower()
        whitelisted = self.filter.is_whitelisted(name)
        cached = False

        if _is_loopback_reverse(name):
            # nslookup'ın ilk sorusu: 1.0.0.127.in-addr.arpa PTR
            status = STATUS_LOCAL
            response = DNSResponse.error(query, RCODE_NXDOMAIN)
        elif not whitelisted and not self.paused_for() and self.filter.is_blocked(name):
            status = STATUS_BLOCKED
            response = DNSResponse.sinkhole(query, self.sinkhole_ttl)
        else:
            response = self.cache.get(query)
            cached = response is not None
            if not cached:
                try:
                    response = await self.forwarder.resolve(data)
                    self.cache.put(query, response)
                except UpstreamError as error:
                    log.warning("%s çözülemedi: %s", name, error)
                    response = DNSResponse.error(query, RCODE_SERVFAIL)
                except Exception:
                    log.exception("%s çözülürken beklenmeyen hata", name)
                    response = DNSResponse.error(query, RCODE_SERVFAIL)
            status = STATUS_WHITELISTED if whitelisted else STATUS_CACHED if cached else STATUS_FORWARDED

        if self.storage is not None:
            self.storage.log(QueryLog(
                client_ip=client_ip,
                domain=name or ".",
                query_type=type_name(question.qtype),
                status=status,
                latency_ms=(time.perf_counter() - started) * 1000,
                cached=cached,
                rcode=response[3] & 0x0F,
            ))
        return response


def fit_udp(query_data: bytes, response: bytes) -> bytes:
    """İstemcinin kabul ettiği UDP boyutunu aşan yanıtı TC bayrağıyla keser."""
    if len(response) <= MIN_UDP_SIZE:
        return response
    query = DNSQuery.parse(query_data)
    if len(response) <= query.udp_payload_size:
        return response
    return DNSResponse.truncated_reply(query)


class _UDPServer(asyncio.DatagramProtocol):
    def __init__(self, resolver: Resolver) -> None:
        self.resolver = resolver
        self.transport: asyncio.DatagramTransport | None = None
        self._tasks: set[asyncio.Task] = set()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        try:
            if len(self._tasks) >= MAX_PENDING:
                self._send(_servfail(data), addr)
                return
            task = asyncio.create_task(self._respond(data, addr))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        except Exception:
            log.exception("UDP paketi alınamadı (%s)", addr[0])

    def error_received(self, exc: Exception) -> None:
        # Windows: istemci portunu kapattıysa ConnectionResetError (WinError 10054)
        # gelir. Yalnızca kaydedilir; soket dinlemeye devam eder.
        log.debug("UDP soket hatası: %r", exc)

    def _send(self, response: bytes | None, addr) -> None:
        if response is not None and not self.transport.is_closing():
            self.transport.sendto(response, addr)

    async def _respond(self, data: bytes, addr) -> None:
        try:
            response = await self.resolver.handle(data, addr[0])
            if response is not None:
                self._send(fit_udp(data, response), addr)
        except Exception:
            log.exception("Sorgu işlenemedi (%s)", addr[0])
            self._send(_servfail(data), addr)


class DNSServer:
    def __init__(self, resolver: Resolver, hosts: tuple[str, ...], port: int) -> None:
        self.resolver = resolver
        self.hosts = hosts
        self.port = port
        self._udp: list[asyncio.DatagramTransport] = []
        self._tcp: list[asyncio.Server] = []
        self._clients: set[asyncio.StreamWriter] = set()

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        try:
            for host in self.hosts:
                transport, _ = await loop.create_datagram_endpoint(
                    lambda: _UDPServer(self.resolver), local_addr=(host, self.port)
                )
                self._udp.append(transport)
                if self.port == 0:  # testler: işletim sistemi port seçsin
                    self.port = transport.get_extra_info("sockname")[1]
                self._tcp.append(await asyncio.start_server(self._serve_tcp, host, self.port))
                log.info("Dinleniyor: %s port %d (UDP+TCP)", host, self.port)
        except OSError:
            await self.stop()
            raise

    async def _serve_tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if len(self._clients) >= MAX_TCP_CLIENTS:
            writer.close()
            return
        self._clients.add(writer)
        client_ip = writer.get_extra_info("peername")[0]
        try:
            while True:
                async with asyncio.timeout(TCP_IDLE_TIMEOUT):
                    (length,) = struct.unpack("!H", await reader.readexactly(2))
                    data = await reader.readexactly(length)
                response = await self.resolver.handle(data, client_ip)
                if response is None:
                    break
                writer.write(struct.pack("!H", len(response)) + response)
                await writer.drain()
        except (asyncio.IncompleteReadError, TimeoutError, OSError):
            pass
        except Exception:
            log.exception("TCP sorgusu işlenemedi (%s)", client_ip)
        finally:
            self._clients.discard(writer)
            writer.close()

    async def stop(self) -> None:
        for transport in self._udp:
            transport.close()
        for server in self._tcp:
            server.close()
        for writer in list(self._clients):
            writer.close()
        for server in self._tcp:
            await server.wait_closed()
        self._udp.clear()
        self._tcp.clear()
