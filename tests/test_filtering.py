from pathlib import Path

import pytest

from blocklist import DomainFilter, parse_line
from cache import DNSCache
from config import BASE_DIR
from dns_packet import TYPE_A, DNSQuery, DNSRecord, DNSResponse
from update_lists import remove_redundant


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def answer_for(query: DNSQuery, *ttls: int) -> bytes:
    response = DNSResponse(id=query.id, flags=0x8180, questions=list(query.questions))
    response.answers = [DNSRecord(query.question.name, TYPE_A, 1, ttl, value="192.0.2.1") for ttl in ttls]
    return response.build()


@pytest.mark.parametrize("line,expected", [
    ("0.0.0.0 Ads.Example.com", ["ads.example.com"]),
    ("127.0.0.1 a.example.com b.example.com # yorum", ["a.example.com", "b.example.com"]),
    ("example.com", ["example.com"]),
    ("*.example.com", ["example.com"]),
    ("example.com.", ["example.com"]),
    ("# yorum", []),
    ("! adblock yorumu", []),
    ("127.0.0.1 localhost", []),
    ("192.168.1.10 nas.example.com", []),
    ("0.0.0.0", []),
    ("", []),
])
def test_parse_line(line, expected):
    assert parse_line(line) == expected


def test_subdomains_are_covered_but_lookalikes_are_not():
    domain_filter = DomainFilter(blocked=["tracker.com"])
    assert domain_filter.is_blocked("tracker.com")
    assert domain_filter.is_blocked("A.B.Tracker.COM")
    assert not domain_filter.is_blocked("nottracker.com")
    assert not domain_filter.is_blocked("tracker.com.example.org")


def test_whitelist_file_overrides_blocklist(tmp_path: Path):
    block = tmp_path / "block.txt"
    allow = tmp_path / "whitelist.txt"
    block.write_text("0.0.0.0 steampowered.com\ncdn.github.com\n*.ads.net\n", encoding="utf-8")
    allow.write_text("steampowered.com\ngithub.com\ngood.ads.net\n", encoding="utf-8")
    domain_filter = DomainFilter.from_files([block], [allow])

    for name in ("steampowered.com", "store.steampowered.com", "cdn.github.com", "x.good.ads.net"):
        assert domain_filter.is_whitelisted(name)
        assert not domain_filter.is_blocked(name)
    assert domain_filter.is_blocked("bad.ads.net")


def test_shipped_whitelist_has_default_entries():
    domain_filter = DomainFilter.from_files([], [BASE_DIR / "whitelist.txt"])
    for name in ("steampowered.com", "steamcommunity.com", "riotgames.com",
                 "epicgames.com", "battle.net", "github.com"):
        assert domain_filter.is_whitelisted(name)


def test_remove_redundant():
    assert remove_redundant({"a.com", "x.a.com", "y.x.a.com", "b.org"}) == ["a.com", "b.org"]


def test_cache_entry_expires_with_lowest_ttl():
    clock = FakeClock()
    cache = DNSCache(clock=clock)
    query = DNSQuery.create("example.com", txid=1)
    assert cache.put(query, answer_for(query, 300, 30))

    clock.now += 29
    assert cache.get(query) is not None
    clock.now += 1
    assert cache.get(query) is None
    assert len(cache) == 0


def test_cache_rewrites_id_case_and_ttl():
    clock = FakeClock()
    cache = DNSCache(clock=clock)
    first = DNSQuery.create("example.com", txid=1)
    cache.put(first, answer_for(first, 100))

    clock.now += 40
    second = DNSQuery.create("ExAmPle.com", txid=2)
    response = DNSResponse.parse(cache.get(second))
    assert response.id == 2
    assert response.question.name == "ExAmPle.com"
    assert response.answers[0].ttl == 60


def test_cache_purge_zero_ttl_errors_and_size_limit():
    clock = FakeClock()
    cache = DNSCache(max_size=2, clock=clock)
    queries = [DNSQuery.create(f"h{i}.example.com") for i in range(3)]

    assert not cache.put(queries[0], answer_for(queries[0], 0))
    assert not cache.put(queries[0], DNSResponse.error(queries[0], 2))
    for query in queries:
        cache.put(query, answer_for(query, 10))
    assert len(cache) == 2 and cache.get(queries[0]) is None  # en eski atıldı

    clock.now += 11
    assert cache.purge_expired() == 2
