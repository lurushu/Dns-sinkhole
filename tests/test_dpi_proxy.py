"""DPI proxy: SNI bulma/bölme, uçtan uca CONNECT ve HTTP, sistem proxy yedekle/geri al."""

import asyncio
import ssl

import pytest

import dpi_proxy
import system_proxy
from dpi_proxy import DPIProxy, find_sni, split_client_hello, split_http_head
from dns_packet import DNSQuery, DNSResponse
from system_proxy import SystemProxy


def client_hello(name: str = "blocked-example.org") -> bytes:
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    context = ssl.create_default_context()
    tls = context.wrap_bio(incoming, outgoing, server_hostname=name)
    with pytest.raises(ssl.SSLWantReadError):
        tls.do_handshake()
    return outgoing.read()


def test_find_sni_locates_hostname():
    record = client_hello("blocked-example.org")
    start, length = find_sni(record)
    assert record[start:start + length] == b"blocked-example.org"


def test_find_sni_rejects_non_tls():
    assert find_sni(b"GET / HTTP/1.1\r\n\r\n" + b"x" * 60) is None


@pytest.mark.parametrize("mode", ["tcp", "record"])
def test_split_hides_hostname_from_every_part(mode):
    record = client_hello("blocked-example.org")
    parts = split_client_hello(record, mode)
    assert len(parts) == 2
    assert all(b"blocked-example.org" not in part for part in parts)
    if mode == "tcp":
        assert b"".join(parts) == record
    else:
        # iki geçerli TLS kaydı; gövdeler birleşince özgün el sıkışma mesajı oluşur
        bodies = b""
        for part in parts:
            assert part[0] == 0x16 and int.from_bytes(part[3:5], "big") == len(part) - 5
            bodies += part[5:]
        assert bodies == record[5:]


def test_split_http_head_cuts_inside_host_value():
    head = b"GET / HTTP/1.1\r\nHost: blocked-example.org\r\nAccept: */*\r\n\r\n"
    first, second = split_http_head(head)
    assert first + second == head
    assert b"blocked-example.org" not in first and b"blocked-example.org" not in second


class FakeResolver:
    """Sorguları yanıtlar: 'sinkholed.test' engelli, diğerleri 127.0.0.1."""

    async def handle(self, data, client_ip):
        query = DNSQuery.parse(data)
        name = query.question.name
        address = "0.0.0.0" if name.startswith("sinkholed") else "127.0.0.1"
        if query.question.qtype == 1:
            return DNSResponse.sinkhole(query) if address == "0.0.0.0" else _a_response(query, address)
        return DNSResponse.error(query, 0)


def _a_response(query, address):
    import socket
    from dns_packet import _reply
    rdata = socket.inet_aton(address)
    name = b"\xc0\x0c"
    record = name + b"\x00\x01\x00\x01" + (60).to_bytes(4, "big") + b"\x00\x04" + rdata
    return _reply(query, 0, [record])


async def run_proxy(mode, scenario):
    proxy = DPIProxy(FakeResolver(), "127.0.0.1", 0, mode)
    await proxy.start()
    port = proxy._server.sockets[0].getsockname()[1]
    try:
        await asyncio.wait_for(scenario(port), 20)
    finally:
        await proxy.stop()


@pytest.mark.parametrize("mode", ["tcp", "record"])
def test_connect_tunnel_delivers_split_client_hello(mode):
    record = client_hello("blocked-example.org")
    received: list[bytes] = []

    async def origin(reader, writer):
        data = b""
        while len(data) < len(record) and (chunk := await reader.read(65536)):
            data += chunk
            received.append(chunk)
        writer.write(b"pong")
        await writer.drain()
        writer.close()

    async def scenario(port):
        server = await asyncio.start_server(origin, "127.0.0.1", 0)
        origin_port = server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(f"CONNECT origin.test:{origin_port} HTTP/1.1\r\nHost: origin.test\r\n\r\n".encode())
        assert b"200" in await reader.readuntil(b"\r\n\r\n")
        writer.write(record)
        await writer.drain()
        assert await asyncio.wait_for(reader.read(4), 5) == b"pong"
        writer.close()
        server.close()

    asyncio.run(run_proxy(mode, scenario))
    assert len(received) >= 2, "ClientHello tek parça olarak gitti"
    assert all(b"blocked-example.org" not in chunk for chunk in received)
    if mode == "tcp":
        assert b"".join(received) == record


def test_blocked_domain_gets_403():
    async def scenario(port):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"CONNECT sinkholed.test:443 HTTP/1.1\r\n\r\n")
        assert b"403" in await reader.readuntil(b"\r\n\r\n")
        writer.close()

    asyncio.run(run_proxy("tcp", scenario))


def test_plain_http_is_forwarded_in_origin_form():
    seen: list[bytes] = []

    async def origin(reader, writer):
        seen.append(await reader.readuntil(b"\r\n\r\n"))
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        await writer.drain()
        writer.close()

    async def scenario(port):
        server = await asyncio.start_server(origin, "127.0.0.1", 0)
        origin_port = server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(f"GET http://origin.test:{origin_port}/a?b=1 HTTP/1.1\r\nHost: origin.test:{origin_port}\r\n"
                     f"Proxy-Connection: keep-alive\r\n\r\n".encode())
        response = await asyncio.wait_for(reader.read(), 5)
        assert response.endswith(b"ok")
        server.close()

    asyncio.run(run_proxy("tcp", scenario))
    head = seen[0]
    assert head.startswith(b"GET /a?b=1 HTTP/1.1\r\n")
    assert b"proxy-connection" not in head.lower()


# -- sistem proxy ----------------------------------------------------------------------------

class FakeRegistry:
    def __init__(self, values):
        self.values = dict(values)
        self.notified = 0

    def read(self, name):
        return self.values.get(name)

    def write(self, name, kind, value):
        self.values[name] = [kind, value]

    def delete(self, name):
        self.values.pop(name, None)

    def notify(self):
        self.notified += 1


ORIGINAL = {
    "ProxyEnable": [4, 0],
    "AutoConfigURL": [1, "http://pac.example/proxy.pac"],
}


def test_enable_then_restore_returns_original_values(tmp_path):
    registry = FakeRegistry(ORIGINAL)
    proxy = SystemProxy(tmp_path / "backup.json", registry)
    proxy.enable("127.0.0.1:8080")
    assert registry.values["ProxyEnable"] == [4, 1]
    assert registry.values["ProxyServer"] == [1, "127.0.0.1:8080"]
    assert "AutoConfigURL" not in registry.values

    assert proxy.restore() is True
    assert registry.values == ORIGINAL  # sonradan eklenenler silindi, eskiler geri geldi
    assert not (tmp_path / "backup.json").exists()
    assert proxy.restore() is False  # art arda çağrı zararsız


def test_crashed_session_does_not_overwrite_original_backup(tmp_path):
    registry = FakeRegistry(ORIGINAL)
    SystemProxy(tmp_path / "backup.json", registry).enable("127.0.0.1:8080")
    # program çöktü; yedek duruyor, kayıt defterinde bizim proxy var
    again = SystemProxy(tmp_path / "backup.json", registry)
    again.enable("127.0.0.1:8080")
    again.restore()
    assert registry.values == ORIGINAL


def test_restore_without_backup_does_nothing(tmp_path):
    registry = FakeRegistry(ORIGINAL)
    assert SystemProxy(tmp_path / "none.json", registry).restore() is False
    assert registry.values == ORIGINAL and registry.notified == 0
