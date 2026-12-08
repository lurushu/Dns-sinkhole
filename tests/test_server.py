"""Ağ gerektirmeyen uçtan uca testler: sahte upstream, gerçek yerel soketler."""

import asyncio
import struct
import sys
from pathlib import Path

from blocklist import DomainFilter
from cache import DNSCache
from dns_packet import TYPE_A, DNSQuery, DNSRecord, DNSResponse
from server import DNSServer, Resolver, fit_udp
from stats import collect, report
from storage import QueryStorage
from upstream import Forwarder


def make_answer(wire: bytes, count: int = 1) -> bytes:
    query = DNSQuery.parse(wire)
    response = DNSResponse(id=query.id, flags=0x8180, questions=list(query.questions))
    response.answers = [DNSRecord(query.question.name, TYPE_A, 1, 120, value="192.0.2.7")] * count
    return response.build()


class FakeForwarder:
    async def resolve(self, wire):
        return make_answer(wire)


def run(coroutine):
    loop_factory = asyncio.SelectorEventLoop if sys.platform == "win32" else None
    with asyncio.Runner(loop_factory=loop_factory) as runner:
        return runner.run(coroutine)


class Client(asyncio.DatagramProtocol):
    def __init__(self):
        self.replies = asyncio.Queue()

    def datagram_received(self, data, addr):
        self.replies.put_nowait(data)


def test_udp_tcp_flow_and_logging(tmp_path: Path):
    async def scenario():
        storage = QueryStorage(tmp_path / "logs.db")
        domain_filter = DomainFilter(blocked=["ads.test", "github.com"], allowed=["github.com"])
        server = DNSServer(Resolver(domain_filter, DNSCache(), FakeForwarder(), storage), ("127.0.0.1",), 0)
        await storage.start()
        await server.start()
        transport, client = await asyncio.get_running_loop().create_datagram_endpoint(
            Client, remote_addr=("127.0.0.1", server.port))

        async def ask(name):
            transport.sendto(DNSQuery.create(name).build())
            async with asyncio.timeout(3):
                return DNSResponse.parse(await client.replies.get()).answers[0].value

        results = [await ask(n) for n in ("x.ads.test", "example.test", "example.test", "github.com")]

        reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
        payload = DNSQuery.create("ads.test").build()
        writer.write(struct.pack("!H", len(payload)) + payload)
        (length,) = struct.unpack("!H", await reader.readexactly(2))
        results.append(DNSResponse.parse(await reader.readexactly(length)).answers[0].value)
        writer.close()

        transport.close()
        await server.stop()
        await storage.close()
        return results

    assert run(scenario()) == ["0.0.0.0", "192.0.2.7", "192.0.2.7", "192.0.2.7", "0.0.0.0"]
    data = collect(tmp_path / "logs.db")
    assert dict(data["statuses"]) == {"BLOCKED": 2, "FORWARDED": 1, "CACHED": 1, "WHITELISTED": 1}
    assert data["total"] == 5 and data["block_rate"] == 40.0
    assert round(data["cache_hit_rate"], 1) == 33.3
    assert data["top_blocked"] == [("ads.test", 1), ("x.ads.test", 1)]
    assert "x.ads.test" in report(data)


def test_oversized_udp_reply_is_truncated():
    query = DNSQuery.create("big.test").build()
    reply = DNSResponse.parse(fit_udp(query, make_answer(query, count=60)))
    assert reply.truncated and reply.answers == []


def test_forwarder_falls_back_to_doh_when_udp_is_silent(monkeypatch):
    async def scenario():
        loop = asyncio.get_running_loop()
        # Yanıt vermeyen sahte UDP sunucusu
        silent, _ = await loop.create_datagram_endpoint(asyncio.DatagramProtocol, local_addr=("127.0.0.1", 0))
        forwarder = Forwarder("127.0.0.1", silent.get_extra_info("sockname")[1], udp_timeout=0.2)
        monkeypatch.setattr(forwarder, "_post", make_answer)
        query = DNSQuery.create("example.test", txid=4242).build()
        response = DNSResponse.parse(await forwarder.resolve(query))
        forwarder.close()
        silent.close()
        return response

    response = run(scenario())
    assert response.id == 4242 and response.answers[0].value == "192.0.2.7"
