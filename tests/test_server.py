"""Ağ gerektirmeyen uçtan uca testler: sahte upstream, gerçek yerel soketler."""

import asyncio

import pytest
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


class _FakeUDPServer(asyncio.DatagramProtocol):
    """Her sorguya sabit bir A yanıtı döndüren sahte UDP DNS sunucusu."""

    def __init__(self, address: str) -> None:
        self.address = address

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        query = DNSQuery.parse(data)
        response = DNSResponse(id=query.id, flags=0x8180, questions=list(query.questions))
        response.answers = [DNSRecord(query.question.name, TYPE_A, 1, 120, value=self.address)]
        self.transport.sendto(response.build(), addr)


def _resolve_with(forwarder_kwargs: dict, udp_answer: str, post):
    async def scenario():
        loop = asyncio.get_running_loop()
        fake, _ = await loop.create_datagram_endpoint(
            lambda: _FakeUDPServer(udp_answer), local_addr=("127.0.0.1", 0)
        )
        forwarder = Forwarder("127.0.0.1", fake.get_extra_info("sockname")[1], udp_timeout=0.5, **forwarder_kwargs)
        forwarder._post = post
        try:
            return DNSResponse.parse(await forwarder.resolve(DNSQuery.create("blocked.test").build()))
        finally:
            forwarder.close()
            fake.close()

    return run(scenario())


def test_hijacked_udp_answer_is_replaced_by_doh():
    response = _resolve_with({"hijack_ips": ("203.0.113.9",)}, "203.0.113.9", make_answer)
    assert response.answers[0].value == "192.0.2.7"


def test_unlisted_udp_answer_is_kept():
    response = _resolve_with({"hijack_ips": ("203.0.113.9",)}, "198.51.100.5", make_answer)
    assert response.answers[0].value == "198.51.100.5"


def test_doh_first_prefers_doh_over_udp():
    response = _resolve_with({"doh_first": True}, "198.51.100.5", make_answer)
    assert response.answers[0].value == "192.0.2.7"


def test_doh_first_falls_back_to_udp_when_doh_fails():
    def broken(payload):
        raise OSError("DoH engelli")

    response = _resolve_with({"doh_first": True}, "198.51.100.5", broken)
    assert response.answers[0].value == "198.51.100.5"


class _AnswerServer(asyncio.DatagramProtocol):
    """Sabit rcode/adres dönen sahte UDP DNS sunucusu (yerel ağ DNS'i rolünde)."""

    def __init__(self, address: str | None, rcode: int = 0) -> None:
        self.address, self.rcode = address, rcode

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        query = DNSQuery.parse(data)
        response = DNSResponse(id=query.id, flags=0x8180 | self.rcode, questions=list(query.questions))
        if self.address:
            response.answers = [DNSRecord(query.question.name, TYPE_A, 1, 3600, value=self.address)]
        self.transport.sendto(response.build(), addr)


def _fallback_scenario(public_post, local_address, local_rcode=0, public_udp_port=1, use_fallback=True):
    """Genel yollar `public_post` ve ölü UDP ile, yerel ağ DNS'i 127.0.0.1'de simüle edilir."""
    import upstream

    async def scenario():
        loop = asyncio.get_running_loop()
        local, _ = await loop.create_datagram_endpoint(
            lambda: _AnswerServer(local_address, local_rcode), local_addr=("127.0.0.1", 0)
        )
        local_port = local.get_extra_info("sockname")[1]
        forwarder = Forwarder("127.0.0.1", public_udp_port, udp_timeout=0.2, doh_first=True,
                              local_fallback=use_fallback, local_timeout=0.5,
                              local_discover=lambda: ["127.0.0.1"])
        forwarder._post = public_post
        # Yerel DNS sahte olarak 127.0.0.1:53 yerine rastgele porta bağlı; adresi oraya yönlendir
        original = loop.create_datagram_endpoint

        async def redirect(factory, remote_addr=None, **kwargs):
            if remote_addr == ("127.0.0.1", 53):
                remote_addr = ("127.0.0.1", local_port)
            return await original(factory, remote_addr=remote_addr, **kwargs)

        loop.create_datagram_endpoint = redirect
        try:
            return DNSResponse.parse(await forwarder.resolve(DNSQuery.create("portal.test", txid=9).build()))
        finally:
            loop.create_datagram_endpoint = original
            forwarder.close()
            local.close()

    return run(scenario())


def _broken(payload):
    raise OSError("ağ kapalı")


def test_local_dns_is_used_when_public_paths_fail():
    response = _fallback_scenario(_broken, "10.0.0.1")
    assert response.answers[0].value == "10.0.0.1"
    assert response.answers[0].ttl <= Forwarder.LOCAL_TTL_CAP  # giriş sayfası IP'si uzun süre saklanmaz


def test_failure_without_fallback_raises():
    from upstream import UpstreamError

    with pytest.raises(UpstreamError):
        _fallback_scenario(_broken, "10.0.0.1", use_fallback=False)


def test_local_dns_resolves_names_public_dns_says_do_not_exist():
    def nxdomain(payload):
        query = DNSQuery.parse(payload)
        reply = DNSResponse(id=0, flags=0x8180 | 3, questions=list(query.questions))
        return reply.build()

    response = _fallback_scenario(nxdomain, "10.9.9.9")
    assert response.rcode == 0 and response.answers[0].value == "10.9.9.9"


def test_nxdomain_stays_nxdomain_when_local_dns_also_does_not_know():
    def nxdomain(payload):
        query = DNSQuery.parse(payload)
        return DNSResponse(id=0, flags=0x8180 | 3, questions=list(query.questions)).build()

    response = _fallback_scenario(nxdomain, None, local_rcode=3)
    assert response.rcode == 3
