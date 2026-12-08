"""Windows nslookup uyumluluğu: EDNS0, PTR, hata yanıtları, kapanan istemci, hızlı DoH geçişi."""

import asyncio
import socket
import time

from blocklist import DomainFilter
from cache import DNSCache
from config import BASE_DIR, load_config
from dns_packet import TYPE_A, TYPE_OPT, TYPE_PTR, DNSQuery, DNSResponse
from server import DNSServer, Resolver
from test_server import Client, FakeForwarder, make_answer, run
from upstream import Forwarder

# 1.0.0.127.in-addr.arpa PTR, ARCOUNT=1 (EDNS0 OPT, 4096 bayt, 12 baytlık COOKIE seçeneği)
PTR_EDNS_QUERY = bytes.fromhex(
    "0001 0100 0001 0000 0000 0001"
    "01 31 01 30 01 30 03 313237 07 696e2d61646472 04 61727061 00 000c 0001"
    "00 0029 1000 00000000 000c 000a 0008 0102030405060708"
)


class ExplodingForwarder:
    async def resolve(self, wire):
        raise RuntimeError("beklenmeyen")


def resolver(forwarder=None, blocked=()):
    return Resolver(DomainFilter(blocked=blocked), DNSCache(), forwarder or FakeForwarder())


def test_edns_opt_record_is_parsed():
    query = DNSQuery.parse(PTR_EDNS_QUERY)
    assert (query.question.name, query.question.qtype) == ("1.0.0.127.in-addr.arpa", TYPE_PTR)
    assert query.udp_payload_size == 4096
    assert [r.rtype for r in query.additionals] == [TYPE_OPT]


def test_loopback_ptr_is_answered_locally_with_same_id():
    reply = DNSResponse.parse(run(resolver(ExplodingForwarder()).handle(PTR_EDNS_QUERY, "127.0.0.1")))
    assert (reply.id, reply.rcode) == (1, 3)  # NXDOMAIN
    assert reply.question.qtype == TYPE_PTR
    assert [r.rtype for r in reply.additionals] == [TYPE_OPT]


def test_unknown_qtype_and_blocked_edns_query_get_answers():
    engine = resolver(blocked=["doubleclick.net"])
    unknown = DNSQuery.create("example.test", 65280, txid=9).build()
    assert DNSResponse.parse(run(engine.handle(unknown, "127.0.0.1"))).id == 9
    blocked = DNSQuery.create("doubleclick.net", TYPE_A, edns=True).build()
    assert DNSResponse.parse(run(engine.handle(blocked, "127.0.0.1"))).answers[0].value == "0.0.0.0"


def test_unexpected_error_returns_servfail():
    query = DNSQuery.create("example.test", txid=77).build()
    reply = DNSResponse.parse(run(resolver(ExplodingForwarder()).handle(query, "127.0.0.1")))
    assert (reply.id, reply.rcode) == (77, 2)


def test_server_survives_client_that_closed_its_port():
    class SlowForwarder:
        async def resolve(self, wire):
            await asyncio.sleep(0.2)
            return make_answer(wire)

    async def scenario():
        server = DNSServer(resolver(SlowForwarder()), ("127.0.0.1",), 0)
        await server.start()
        for index in range(3):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as gone:
                gone.sendto(DNSQuery.create(f"gone{index}.test").build(), ("127.0.0.1", server.port))
        await asyncio.sleep(0.5)  # yanıtlar kapalı portlara gider (Windows'ta 10054)
        transport, client = await asyncio.get_running_loop().create_datagram_endpoint(
            Client, remote_addr=("127.0.0.1", server.port))
        transport.sendto(DNSQuery.create("alive.test").build())
        async with asyncio.timeout(3):
            data = await client.replies.get()
        transport.close()
        await server.stop()
        return DNSResponse.parse(data)

    assert run(scenario()).answers[0].value == "192.0.2.7"


def test_doh_answers_before_nslookup_gives_up(monkeypatch):
    config = load_config(BASE_DIR / "config.yaml")
    assert config.port == 5354 and config.udp_timeout == 1.0

    async def scenario():
        silent, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            asyncio.DatagramProtocol, local_addr=("127.0.0.1", 0))
        forwarder = Forwarder("127.0.0.1", silent.get_extra_info("sockname")[1],
                              udp_timeout=config.udp_timeout)
        monkeypatch.setattr(forwarder, "_post", make_answer)
        started = time.perf_counter()
        await forwarder.resolve(DNSQuery.create("example.test").build())
        elapsed = time.perf_counter() - started
        forwarder.close()
        silent.close()
        return elapsed

    assert 0.9 <= run(scenario()) < 1.9
