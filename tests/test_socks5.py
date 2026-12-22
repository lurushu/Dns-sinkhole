"""SOCKS5 tüneli: istemci el sıkışması, yedek olarak kullanım ve alan adı listesi."""

import asyncio
import sys

import pytest

from dpi_proxy import DPIProxy, socks5_connect


def run(coroutine):
    loop_factory = asyncio.SelectorEventLoop if sys.platform == "win32" else None
    with asyncio.Runner(loop_factory=loop_factory) as runner:
        return runner.run(coroutine)


async def fake_socks_server(requests: list, reply_code: int = 0):
    """Kimlik doğrulamasız SOCKS5 sunucusu: istekleri kaydeder, ardından gelen veriyi geri yollar."""

    async def handler(reader, writer):
        await reader.readexactly(3)  # sürüm, yöntem sayısı, yöntem
        writer.write(b"\x05\x00")
        head = await reader.readexactly(4)
        if head[3] == 3:
            host = (await reader.readexactly((await reader.readexactly(1))[0])).decode()
        elif head[3] == 1:
            host = ".".join(str(b) for b in await reader.readexactly(4))
        else:
            host = (await reader.readexactly(16)).hex()
        port = int.from_bytes(await reader.readexactly(2), "big")
        requests.append((head[3], host, port))
        writer.write(bytes([5, reply_code, 0, 1]) + b"\x00\x00\x00\x00\x00\x00")
        await writer.drain()
        if reply_code == 0:
            writer.write(b"tunnel:" + await reader.read(100))
            await writer.drain()
        writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


def make_proxy(socks_port: int, domains=()) -> DPIProxy:
    proxy = DPIProxy(None, socks5=("127.0.0.1", socks_port), socks5_domains=domains)

    async def lookup(host):
        return ["127.0.0.1"]

    proxy._lookup = lookup
    return proxy


async def closed_port() -> int:
    server = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    server.close()
    await server.wait_closed()
    return port


def test_socks5_connect_sends_domain_name_and_relays_data():
    async def scenario():
        requests: list = []
        server, port = await fake_socks_server(requests)
        reader, writer = await socks5_connect(("127.0.0.1", port), "blocked.example", 443)
        writer.write(b"hello")
        data = await reader.read(100)
        writer.close()
        server.close()
        return requests, data

    requests, data = run(scenario())
    assert requests == [(3, "blocked.example", 443)] and data == b"tunnel:hello"


def test_socks5_connect_sends_ip_as_address():
    async def scenario():
        requests: list = []
        server, port = await fake_socks_server(requests)
        _, writer = await socks5_connect(("127.0.0.1", port), "203.0.113.5", 80)
        writer.close()
        server.close()
        return requests

    assert run(scenario()) == [(1, "203.0.113.5", 80)]


def test_socks5_connect_raises_on_refusal():
    async def scenario():
        server, port = await fake_socks_server([], reply_code=5)
        try:
            await socks5_connect(("127.0.0.1", port), "blocked.example", 443)
        finally:
            server.close()

    with pytest.raises(OSError, match="kod 5"):
        run(scenario())


def test_unreachable_site_falls_back_to_tunnel():
    async def scenario():
        requests: list = []
        server, socks_port = await fake_socks_server(requests)
        direct_port = await closed_port()
        proxy = make_proxy(socks_port)
        reader, writer = await proxy._dial("blocked.example", direct_port, None)
        writer.close()
        server.close()
        return requests, direct_port

    requests, direct_port = run(scenario())
    assert requests == [(3, "blocked.example", direct_port)]


def test_reachable_site_connects_directly_without_tunnel():
    async def scenario():
        requests: list = []
        socks, socks_port = await fake_socks_server(requests)
        direct = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
        proxy = make_proxy(socks_port)
        _, writer = await proxy._dial("fine.example", direct.sockets[0].getsockname()[1], None)
        writer.close()
        socks.close()
        direct.close()
        return requests

    assert run(scenario()) == []


def test_listed_domain_and_subdomain_always_use_tunnel():
    async def scenario():
        requests: list = []
        socks, socks_port = await fake_socks_server(requests)
        direct = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
        direct_port = direct.sockets[0].getsockname()[1]
        proxy = make_proxy(socks_port, domains=("*.blocked.example",))
        for host in ("blocked.example", "cdn.blocked.example", "notblocked.example"):
            _, writer = await proxy._dial(host, direct_port, None)
            writer.close()
        socks.close()
        direct.close()
        return [host for _, host, _ in requests]

    assert run(scenario()) == ["blocked.example", "cdn.blocked.example"]


def _client_hello(name: str) -> bytes:
    import ssl

    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ssl.create_default_context().wrap_bio(incoming, outgoing, server_hostname=name)
    with pytest.raises(ssl.SSLWantReadError):
        tls.do_handshake()
    return outgoing.read()


def test_silent_server_after_handshake_retries_through_tunnel(monkeypatch):
    """Bağlantı kurulur ama ClientHello'ya yanıt gelmez (SNI engeli): tünelden yeniden denenir."""
    import dpi_proxy

    monkeypatch.setattr(dpi_proxy, "RETRY_WAIT", 0.3)

    async def scenario():
        requests: list = []
        socks, socks_port = await fake_socks_server(requests)
        async def silent(reader, writer):
            await asyncio.sleep(30)  # bağlantıyı açık tutar ama hiç yanıt vermez

        blackhole = await asyncio.start_server(silent, "127.0.0.1", 0)
        proxy = make_proxy(socks_port)
        proxy.host, proxy.port = "127.0.0.1", 0
        await proxy.start()
        proxy_port = proxy._server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
        target = blackhole.sockets[0].getsockname()[1]
        writer.write(f"CONNECT blocked.example:{target} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        await writer.drain()
        await reader.readuntil(b"\r\n\r\n")
        hello = _client_hello("blocked.example")
        writer.write(hello)
        await writer.drain()
        data = await asyncio.wait_for(reader.read(len(hello) + 100), 5)
        writer.close()
        await proxy.stop()
        socks.close()
        blackhole.close()
        return requests, data, hello, target

    requests, data, hello, target = run(scenario())
    assert requests == [(3, "blocked.example", target)]
    assert data.startswith(b"tunnel:") and hello.startswith(data[len(b"tunnel:"):])  # sahte sunucu ilk 100 baytı yankılar


def test_reset_after_handshake_retries_through_tunnel(monkeypatch):
    """Sunucu (ya da araya giren DPI) bağlantıyı koparırsa da tünelden yeniden denenir."""
    import dpi_proxy

    monkeypatch.setattr(dpi_proxy, "RETRY_WAIT", 0.3)

    async def scenario():
        requests: list = []
        socks, socks_port = await fake_socks_server(requests)

        async def dropper(reader, writer):
            writer.close()  # kabul eder, hemen keser

        dropped = await asyncio.start_server(dropper, "127.0.0.1", 0)
        proxy = make_proxy(socks_port)
        proxy.host, proxy.port = "127.0.0.1", 0
        await proxy.start()
        proxy_port = proxy._server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
        target = dropped.sockets[0].getsockname()[1]
        writer.write(f"CONNECT blocked.example:{target} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        await writer.drain()
        await reader.readuntil(b"\r\n\r\n")
        writer.write(_client_hello("blocked.example"))
        await writer.drain()
        data = await asyncio.wait_for(reader.read(1000), 5)
        writer.close()
        await proxy.stop()
        socks.close()
        dropped.close()
        return requests, data, target

    requests, data, target = run(scenario())
    assert requests == [(3, "blocked.example", target)] and data.startswith(b"tunnel:")
