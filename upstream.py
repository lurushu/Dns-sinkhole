"""Sorguları önce UDP ile, olmazsa DNS-over-HTTPS (RFC 8484) ile çözen iletici."""

from __future__ import annotations

import asyncio
import contextlib
import http.client
import ipaddress
import logging
import secrets
import socket
import ssl
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from dns_packet import TYPE_A, TYPE_OPT, DNSMessage, DNSParseError, DNSResponse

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


def _has_answers(data: bytes) -> bool:
    try:
        response = DNSResponse.parse(data)
    except DNSParseError:
        return False
    return response.rcode == 0 and bool(response.answers)


def _cap_ttl(data: bytes, cap: int) -> bytes:
    """Cevap ve yetki bölümlerindeki TTL'leri en çok `cap` saniyeye indirir (OPT hariç)."""
    try:
        response = DNSResponse.parse(data)
    except DNSParseError:
        return data
    buffer = bytearray(data)
    for record in (*response.answers, *response.authorities):
        if record.rtype != TYPE_OPT and record.ttl > cap:
            struct.pack_into("!I", buffer, record.ttl_offset, cap)
    return bytes(buffer)


def discover_local_dns() -> list[str]:
    """Ağın DHCP ile verdiği DNS sunucuları; en son bağlanılan ağınki başta.

    Windows'ta sistem DNS'i elle değiştirilse bile DHCP'nin verdiği değer kayıt defterinde kalır.
    """
    found: list[tuple[int, str]] = []
    if sys.platform == "win32":
        import winreg

        base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as root:
                for index in range(winreg.QueryInfoKey(root)[0]):
                    try:
                        with winreg.OpenKey(root, winreg.EnumKey(root, index)) as key:
                            names = winreg.QueryValueEx(key, "DhcpNameServer")[0]
                            try:
                                obtained = int(winreg.QueryValueEx(key, "LeaseObtainedTime")[0])
                            except (OSError, ValueError, TypeError):
                                obtained = 0
                    except OSError:
                        continue
                    found.extend((obtained, name) for name in str(names).replace(",", " ").split())
        except OSError:
            return []
    else:
        try:
            with open("/etc/resolv.conf", encoding="utf-8") as handle:
                for line in handle:
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] == "nameserver":
                        found.append((0, parts[1]))
        except OSError:
            return []

    servers: list[str] = []
    for _, name in sorted(found, key=lambda item: item[0], reverse=True):
        try:
            address = ipaddress.ip_address(name)
        except ValueError:
            continue
        if address.version == 4 and not address.is_loopback and not address.is_unspecified and name not in servers:
            servers.append(name)
    return servers[:3]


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
    DOH_COOLDOWN = 15.0  # art arda 2 DoH hatasından sonra bu süre DoH atlanır (kapalı ağlarda bekleme olmasın)
    LOCAL_TTL_CAP = 30  # yerel ağdan gelen yanıtlar (giriş sayfası IP'leri) önbellekte uzun kalmasın

    def __init__(
        self,
        host: str = "1.1.1.1",
        port: int = 53,
        doh_url: str = "https://cloudflare-dns.com/dns-query",
        bootstrap_ips: tuple[str, ...] = ("1.1.1.1", "1.0.0.1"),
        udp_timeout: float = 1.0,
        doh_timeout: float = 4.0,
        max_concurrent: int = 200,
        doh_first: bool = False,
        hijack_ips: tuple[str, ...] = (),
        local_fallback: bool = False,
        local_timeout: float = 1.0,
        local_discover=None,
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
        self.doh_first = doh_first
        self.hijack_ips = frozenset(hijack_ips)
        self._local = threading.local()  # her iş parçacığı kendi DoH bağlantısını tutar
        self._doh_failures = 0
        self._skip_doh_until = 0.0
        self.local_fallback = local_fallback
        self.local_timeout = local_timeout
        self._discover = local_discover or discover_local_dns
        self._local_cache: list[str] = []
        self._local_cache_until = 0.0

    def _hijacked(self, data: bytes) -> bool:
        """Yanıt, bilinen bir operatör engel sayfası IP'sini içeriyor mu?"""
        if not self.hijack_ips:
            return False
        try:
            response = DNSResponse.parse(data)
        except DNSParseError:
            return False
        return any(r.rtype == TYPE_A and r.value in self.hijack_ips for r in response.answers)

    async def resolve(self, wire: bytes) -> bytes:
        """Sorguyu çözer; yanıt istemcinin özgün ID'sini taşır.

        Önce genel (şifreli/UDP) yollar denenir. Hepsi başarısız olursa ya da genel yanıt
        "böyle bir alan adı yok" ise ve yerel yedek açıksa, ağın kendi DNS'ine sorulur.
        """
        query = DNSMessage.parse(wire)
        async with self._slots:
            try:
                response = await self._resolve_public(query, wire)
            except UpstreamError:
                if not self.local_fallback:
                    raise
                local = await self._resolve_local(query, wire)
                if local is None:
                    raise
                return local
            if self.local_fallback and DNSResponse.parse(response).rcode == 3:  # NXDOMAIN
                local = await self._resolve_local(query, wire)
                if local is not None and _has_answers(local):
                    return local
            return response

    async def _resolve_public(self, query: DNSMessage, wire: bytes) -> bytes:
        if self.doh_first:
            if time.monotonic() >= self._skip_doh_until:
                try:
                    response = await self._resolve_doh(query, wire)
                    self._doh_failures = 0
                    return response
                except (OSError, TimeoutError, http.client.HTTPException) as error:
                    self._doh_failures += 1
                    if self._doh_failures >= 2:
                        self._skip_doh_until = time.monotonic() + self.DOH_COOLDOWN
                    log.debug("DoH başarısız, UDP deneniyor: %r", error)
            try:
                return await self._resolve_udp(query, wire)
            except (OSError, TimeoutError, asyncio.IncompleteReadError) as error:
                raise UpstreamError(f"DoH ve UDP başarısız: {error!r}") from error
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

    async def _resolve_local(self, query: DNSMessage, wire: bytes) -> bytes | None:
        """Ağın DHCP ile verdiği DNS sunucularına (giriş sayfası, kampüs içi adlar) sorar."""
        loop = asyncio.get_running_loop()
        for server in await loop.run_in_executor(None, self._local_servers):
            txid = secrets.randbits(16)
            payload = struct.pack("!H", txid) + wire[2:]
            try:
                async with asyncio.timeout(self.local_timeout):
                    transport, protocol = await loop.create_datagram_endpoint(
                        lambda: _UDPExchange(payload, query, txid), remote_addr=(server, 53)
                    )
                    try:
                        data = await protocol.result
                    finally:
                        transport.close()
            except (OSError, TimeoutError):
                continue
            log.info("Yerel ağ DNS'i kullanıldı: %s (%s)", server, query.question.name)
            return wire[:2] + _cap_ttl(data, self.LOCAL_TTL_CAP)[2:]
        return None

    def _local_servers(self) -> list[str]:
        now = time.monotonic()
        if now >= self._local_cache_until:
            self._local_cache = self._discover()
            self._local_cache_until = now + 30.0  # ağ değişince yeni DNS'ler 30 sn içinde görülür
        return self._local_cache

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
        if self._hijacked(data):
            raise OSError("UDP yanıtı operatör engel sayfasına işaret ediyor")
        return wire[:2] + data[2:]

    async def _resolve_tcp(self, query: DNSMessage, payload: bytes, txid: int) -> bytes:
        async with asyncio.timeout(self.udp_timeout):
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
        connections: dict[str, _PinnedHTTPSConnection] = self._local.__dict__.setdefault("connections", {})
        for address in self._addresses:
            # Açık bağlantı yeniden kullanılır (TLS el sıkışması her sorguda tekrarlanmaz);
            # sunucu onu kapatmışsa bir kez yeni bağlantıyla denenir.
            for _ in range(2):
                connection = connections.get(address)
                fresh = connection is None
                if connection is None:
                    connection = connections[address] = _PinnedHTTPSConnection(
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
                    connection.close()
                    connections.pop(address, None)
                    if fresh:
                        break
        raise OSError(f"DoH sunucusuna ulaşılamadı: {last_error!r}")

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)
