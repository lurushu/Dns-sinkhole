"""Yerel HTTP/HTTPS proxy: TLS el sıkışmasındaki site adını (SNI) parçalara bölerek gönderir.

Operatörün DPI sistemi ilk pakette site adını arar. ClientHello iki parçaya bölününce
ad hiçbir parçada tam görünmez ve bağlantı kesilmez. Alan adları, sistem DNS'i yerine
bu projenin kendi çözücüsüyle (engel listesi, önbellek, 1.1.1.1/DoH) çözülür.

IP seviyesinde engellenen siteleri açamaz; onlar için VPN gerekir.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import socket
import weakref
from urllib.parse import urlsplit

from dns_packet import TYPE_A, TYPE_AAAA, DNSParseError, DNSQuery, DNSResponse

log = logging.getLogger(__name__)

MAX_HEAD = 65536
CONNECT_TIMEOUT = 8.0
DIRECT_TIMEOUT_WITH_TUNNEL = 4.0  # tünel yedeği varken doğrudan bağlantıya tanınan süre
RETRY_WAIT = 4.0  # ClientHello'dan sonra sunucudan ilk yanıtı beklerken tanınan süre
HEAD_TIMEOUT = 15.0
IDLE_TIMEOUT = 300.0
MAX_CONNECTIONS = 200  # Windows'ta select() 512 soketle sınırlıdır; her bağlantı 2 soket kullanır
SPLIT_DELAY = 0.02  # iki parçanın ayrı TCP segmenti olarak gitmesi için kısa bekleme


def find_sni(record: bytes) -> tuple[int, int] | None:
    """TLS ClientHello kaydında SNI adının (başlangıç, uzunluk) konumunu döndürür."""
    try:
        if len(record) < 44 or record[0] != 0x16 or record[5] != 0x01:
            return None
        pos = 5 + 4 + 2 + 32  # kayıt başlığı, el sıkışma başlığı, sürüm, random
        pos += 1 + record[pos]  # session id
        pos += 2 + int.from_bytes(record[pos:pos + 2], "big")  # cipher suites
        pos += 1 + record[pos]  # sıkıştırma yöntemleri
        end = pos + 2 + int.from_bytes(record[pos:pos + 2], "big")
        pos += 2
        while pos + 4 <= min(end, len(record)):
            ext_type = int.from_bytes(record[pos:pos + 2], "big")
            ext_len = int.from_bytes(record[pos + 2:pos + 4], "big")
            if ext_type == 0 and ext_len >= 5:
                name_len = int.from_bytes(record[pos + 7:pos + 9], "big")
                start = pos + 9
                if start + name_len <= len(record):
                    return start, name_len
                return None
            pos += 4 + ext_len
    except IndexError:
        pass
    return None


def split_client_hello(record: bytes, mode: str = "tcp") -> list[bytes]:
    """ClientHello'yu SNI adının ortasından böler.

    mode="tcp": aynı TLS kaydı iki TCP parçası olarak gider.
    mode="record": iki ayrı TLS kaydı olarak gider (el sıkışma mesajı kayıtlara bölünebilir).
    """
    sni = find_sni(record)
    cut = sni[0] + max(1, sni[1] // 2) if sni else 2
    cut = min(max(cut, 6), len(record) - 1) if len(record) > 6 else 1
    if mode == "record" and cut > 5:
        header = record[:3]
        body = record[5:]
        point = cut - 5
        first, second = body[:point], body[point:]
        return [header + len(first).to_bytes(2, "big") + first,
                header + len(second).to_bytes(2, "big") + second]
    return [record[:cut], record[cut:]]


def split_http_head(head: bytes) -> list[bytes]:
    """HTTP isteğini Host başlığındaki adın ortasından böler."""
    marker = head.lower().find(b"\r\nhost:")
    if marker < 0:
        return [head]
    value = marker + len(b"\r\nhost:")
    while value < len(head) and head[value] == 0x20:
        value += 1
    line_end = head.find(b"\r\n", value)
    cut = value + max(1, (line_end - value) // 2)
    return [head[:cut], head[cut:]]


def _parse_authority(authority: str, default_port: int) -> tuple[str, int]:
    if authority.startswith("["):
        host, _, rest = authority[1:].partition("]")
        return host, int(rest.lstrip(":") or default_port)
    if authority.count(":") == 1:
        host, port = authority.split(":")
        return host, int(port)
    return authority, default_port


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


async def socks5_connect(proxy: tuple[str, int], host: str, port: int, timeout: float = CONNECT_TIMEOUT):
    """SOCKS5 (kimlik doğrulamasız, RFC 1928) üzerinden host:port'a bağlanır.

    Alan adı, proxy'ye adıyla verilir; böylece çözümleme tünelin öbür ucunda yapılır.
    """
    async with asyncio.timeout(timeout):
        reader, writer = await asyncio.open_connection(*proxy)
        try:
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            if await reader.readexactly(2) != b"\x05\x00":
                raise OSError("SOCKS5 sunucusu kimlik doğrulamasız bağlantıyı kabul etmedi")
            if _is_ip(host):
                ip = ipaddress.ip_address(host)
                target = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
            else:
                name = host.encode("idna")
                target = b"\x03" + bytes([len(name)]) + name
            writer.write(b"\x05\x01\x00" + target + port.to_bytes(2, "big"))
            await writer.drain()
            head = await reader.readexactly(4)
            if head[0] != 5 or head[1] != 0:
                raise OSError(f"SOCKS5 bağlantı hatası (kod {head[1]})")
            if head[3] == 3:
                skip = (await reader.readexactly(1))[0]
            else:
                skip = {1: 4, 4: 16}.get(head[3], 0)
            await reader.readexactly(skip + 2)  # sunucunun bağlı adresi ve portu
        except BaseException:
            writer.close()
            raise
    return reader, writer


class DPIProxy:
    def __init__(
        self,
        resolver,
        host: str = "127.0.0.1",
        port: int = 8080,
        mode: str = "tcp",
        socks5: tuple[str, int] | None = None,
        socks5_domains: tuple[str, ...] = (),
    ) -> None:
        if mode not in ("tcp", "record"):
            raise ValueError(f"bilinmeyen bölme modu: {mode}")
        self.resolver = resolver
        self.host = host
        self.port = port
        self.mode = mode
        self.socks5 = socks5
        self.socks5_domains = tuple(d.lower().lstrip("*.") for d in socks5_domains if d.strip())
        self._via_socks5: weakref.WeakSet = weakref.WeakSet()  # tünelden açılmış bağlantılar
        # Tünel yedeği varsa doğrudan bağlantıya daha kısa süre tanınır
        self._direct_timeout = DIRECT_TIMEOUT_WITH_TUNNEL if socks5 else CONNECT_TIMEOUT
        self._server: asyncio.Server | None = None
        self._slots = asyncio.Semaphore(MAX_CONNECTIONS)
        self._tasks: set[asyncio.Task] = set()

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._client, self.host, self.port)
        log.info("DPI proxy dinleniyor: %s port %d (mod: %s)", self.host, self.port, self.mode)

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            with contextlib.suppress(Exception):
                await self._server.wait_closed()
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)

    # -- bağlantı işleme -------------------------------------------------------------

    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        self._tasks.add(task)
        try:
            async with self._slots:
                await self._handle(reader, writer)
        except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError,
                TimeoutError, ValueError, asyncio.CancelledError) as error:
            log.debug("Proxy bağlantısı sonlandı: %r", error)
        finally:
            self._tasks.discard(task)
            await _close(writer)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        async with asyncio.timeout(HEAD_TIMEOUT):
            head = await reader.readuntil(b"\r\n\r\n")
        if len(head) > MAX_HEAD:
            return
        request_line, _, header_block = head.partition(b"\r\n")
        try:
            method, target, version = request_line.decode("latin-1").split(" ", 2)
        except ValueError:
            await _reply(writer, 400, "Bad Request")
            return

        if method.upper() == "CONNECT":
            host, port = _parse_authority(target, 443)
            upstream = await self._dial(host, port, writer)
            if upstream is None:
                return
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await self._tunnel_tls(reader, writer, *upstream, host=host, port=port)
            return

        url = urlsplit(target)
        if url.scheme != "http" or not url.hostname:
            await _reply(writer, 400, "Bad Request")
            return
        host, port = url.hostname, url.port or 80
        upstream = await self._dial(host, port, writer)
        if upstream is None:
            return
        path = (url.path or "/") + (f"?{url.query}" if url.query else "")
        lines = [f"{method} {path} {version}".encode("latin-1")]
        for line in header_block.split(b"\r\n"):
            name = line.split(b":", 1)[0].strip().lower()
            if line and name not in (b"proxy-connection", b"proxy-authorization", b"connection"):
                lines.append(line)
        lines.append(b"Connection: close")
        rewritten = b"\r\n".join(lines) + b"\r\n\r\n"
        up_reader, up_writer = upstream
        await self._send_parts(up_writer, split_http_head(rewritten))
        await _relay(reader, writer, up_reader, up_writer)

    async def _tunnel_tls(self, reader, writer, up_reader, up_writer, host: str = "", port: int = 443) -> None:
        async with asyncio.timeout(HEAD_TIMEOUT):
            first = await reader.read(MAX_HEAD)
            if not first:
                await _close(up_writer)
                return
            if len(first) >= 5 and first[0] == 0x16 and first[1] == 0x03:
                total = 5 + int.from_bytes(first[3:5], "big")
                while len(first) < total:
                    chunk = await reader.read(total - len(first))
                    if not chunk:
                        break
                    first += chunk
                parts = split_client_hello(first[:total], self.mode) + ([first[total:]] if len(first) > total else [])
            else:
                parts = [first]  # TLS değil (ör. CONNECT ile başka protokol): olduğu gibi geçir
        retryable = bool(self.socks5 and host and up_writer not in self._via_socks5
                         and parts and parts[0][:1] == b"\x16")
        try:
            await self._send_parts(up_writer, parts)
        except OSError:
            if not retryable:
                raise
        if retryable:
            # Engel bağlantı kurulduktan sonra devreye giriyorsa (SNI engeli) sunucudan yanıt gelmez
            # ya da bağlantı kopar; aynı ClientHello'yu tünel üzerinden yeniden gönder.
            try:
                async with asyncio.timeout(RETRY_WAIT):
                    answer = await up_reader.read(65536)
            except (OSError, TimeoutError):
                answer = b""
            if answer:
                writer.write(answer)
                await writer.drain()
            else:
                await _close(up_writer)
                tunnel = await self._dial_socks5(host, port)
                if tunnel is None:
                    return
                up_reader, up_writer = tunnel
                await self._send_parts(up_writer, [b"".join(parts)])
        await _relay(reader, writer, up_reader, up_writer)

    @staticmethod
    async def _send_parts(writer: asyncio.StreamWriter, parts: list[bytes]) -> None:
        for index, part in enumerate(parts):
            if not part:
                continue
            writer.write(part)
            await writer.drain()
            if index < len(parts) - 1:
                await asyncio.sleep(SPLIT_DELAY)

    # -- ad çözme ve bağlanma ---------------------------------------------------------

    async def _dial(self, host: str, port: int, client: asyncio.StreamWriter):
        addresses = await self._lookup(host)
        if addresses is None:
            log.info("Engellendi: %s", host)
            await _reply(client, 403, "Blocked by DNS sinkhole")
            return None
        if self.socks5 and self._wants_socks5(host):
            connection = await self._dial_socks5(host, port)
            if connection:
                return connection
        for address in addresses:
            try:
                async with asyncio.timeout(self._direct_timeout):
                    reader, writer = await asyncio.open_connection(address, port)
            except (OSError, TimeoutError):
                continue
            sock = writer.get_extra_info("socket")
            if sock is not None:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return reader, writer
        if self.socks5 and not self._wants_socks5(host):
            connection = await self._dial_socks5(host, port)  # doğrudan bağlanılamadı: tünel yedeği
            if connection:
                return connection
        log.info("Bağlanılamadı: %s:%d", host, port)
        await _reply(client, 502, "Bad Gateway")
        return None

    def _wants_socks5(self, host: str) -> bool:
        """Alan adı, her zaman tünelden geçirilecekler listesinde mi?"""
        host = host.lower().rstrip(".")
        return any(host == d or host.endswith("." + d) for d in self.socks5_domains)

    async def _dial_socks5(self, host: str, port: int):
        try:
            connection = await socks5_connect(self.socks5, host, port)
        except (OSError, TimeoutError, asyncio.IncompleteReadError, UnicodeError) as error:
            log.info("SOCKS5 tüneli başarısız %s:%d: %r", host, port, error)
            return None
        log.info("SOCKS5 tüneli kullanıldı: %s:%d", host, port)
        self._via_socks5.add(connection[1])
        return connection

    async def _lookup(self, host: str) -> list[str] | None:
        """Adresleri döndürür; alan adı engelliyse None. IPv4 önce denenir."""
        if _is_ip(host):
            return [host]
        if host.lower() == "localhost":
            return ["127.0.0.1"]
        found: list[str] = []
        for qtype, sinkhole in ((TYPE_A, "0.0.0.0"), (TYPE_AAAA, "::")):
            wire = DNSQuery.create(host, qtype).build()
            try:
                answer = await self.resolver.handle(wire, "127.0.0.1")
                response = DNSResponse.parse(answer) if answer else None
            except (DNSParseError, OSError, TimeoutError) as error:
                log.debug("Çözülemedi %s: %r", host, error)
                continue
            if response is None:
                continue
            values = [str(record.value) for record in response.answers if record.rtype == qtype and record.value]
            if sinkhole in values:
                return None
            found.extend(values)
        return found


# -- yardımcılar --------------------------------------------------------------------------

async def _reply(writer: asyncio.StreamWriter, status: int, text: str) -> None:
    body = text.encode()
    with contextlib.suppress(OSError):
        writer.write(f"HTTP/1.1 {status} {text}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
        await writer.drain()


async def _close(writer: asyncio.StreamWriter) -> None:
    with contextlib.suppress(OSError, RuntimeError):
        writer.close()
        await writer.wait_closed()


async def _pump(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            async with asyncio.timeout(IDLE_TIMEOUT):
                data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (OSError, TimeoutError, asyncio.IncompleteReadError):
        pass
    finally:
        with contextlib.suppress(OSError, RuntimeError):
            if writer.can_write_eof():
                writer.write_eof()


async def _relay(reader, writer, up_reader, up_writer) -> None:
    """İki yönlü aktarım; biri bitince diğeri de kapanır."""
    tasks = [asyncio.ensure_future(_pump(reader, up_writer)), asyncio.ensure_future(_pump(up_reader, writer))]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        # Yarı kapanışta diğer yönün kalan verisini boşaltmak için kısa süre tanı
        await asyncio.wait(tasks, timeout=2.0)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await _close(up_writer)
