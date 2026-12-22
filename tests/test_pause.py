"""Engellemeyi duraklatma ve sürdürme."""

import asyncio

from blocklist import DomainFilter
from cache import DNSCache
from dns_packet import TYPE_A, DNSQuery, DNSRecord, DNSResponse
from server import Resolver


class FakeForwarder:
    async def resolve(self, wire):
        query = DNSQuery.parse(wire)
        response = DNSResponse(id=query.id, flags=0x8180, questions=list(query.questions))
        response.answers = [DNSRecord(query.question.name, TYPE_A, 1, 0, value="192.0.2.7")]
        return response.build()


def ask(resolver: Resolver) -> str:
    wire = DNSQuery.create("ads.test").build()
    return DNSResponse.parse(asyncio.run(resolver.handle(wire, "127.0.0.1"))).answers[0].value


def make_resolver() -> Resolver:
    return Resolver(DomainFilter(blocked={"ads.test"}), DNSCache(), FakeForwarder())


def test_pause_lets_blocked_names_through_and_resume_blocks_again():
    resolver = make_resolver()
    assert ask(resolver) == "0.0.0.0"
    resolver.pause(60)
    assert 0 < resolver.paused_for() <= 60
    assert ask(resolver) == "192.0.2.7"
    resolver.resume()
    assert resolver.paused_for() == 0 and ask(resolver) == "0.0.0.0"


def test_pause_expires_by_itself(monkeypatch):
    import server

    now = [1000.0]
    monkeypatch.setattr(server.time, "monotonic", lambda: now[0])
    resolver = make_resolver()
    resolver.pause(30)
    now[0] += 31
    assert resolver.paused_for() == 0
