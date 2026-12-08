import pytest

from dns_packet import (
    TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_HTTPS, TYPE_OPT,
    DNSParseError, DNSQuery, DNSResponse, read_name,
)

# example.com A sorgusu
QUERY = bytes.fromhex(
    "1a2b 0100 0001 0000 0000 0000"
    "07 6578616d706c65 03 636f6d 00 0001 0001"
)

# example.com → 93.184.216.34; cevap ismi 0xC00C ile question'ı gösterir
RESPONSE = bytes.fromhex(
    "1a2b 8180 0001 0001 0000 0000"
    "07 6578616d706c65 03 636f6d 00 0001 0001"
    "c00c 0001 0001 00000e10 0004 5db8d822"
)

# www.github.com CNAME github.com (rdata içinde işaretçi) ve ardından A kaydı
CNAME_RESPONSE = bytes.fromhex(
    "beef 8180 0001 0002 0000 0000"
    "03 777777 06 676974687562 03 636f6d 00 0001 0001"
    "c00c 0005 0001 00000e10 0002 c010"
    "c010 0001 0001 0000003c 0004 8c527903"
)


def test_parse_plain_query():
    query = DNSQuery.parse(QUERY)
    assert query.id == 0x1A2B
    assert (query.question.name, query.question.qtype, query.question.qclass) == ("example.com", TYPE_A, 1)
    assert query.question_wire == QUERY[12:]


def test_parse_compressed_answer():
    response = DNSResponse.parse(RESPONSE)
    (answer,) = response.answers
    assert answer.name == "example.com"
    assert answer.value == "93.184.216.34"
    assert answer.ttl == 3600


def test_parse_pointer_inside_rdata():
    response = DNSResponse.parse(CNAME_RESPONSE)
    cname, address = response.answers
    assert (cname.name, cname.rtype, cname.value) == ("www.github.com", TYPE_CNAME, "github.com")
    assert (address.name, address.value) == ("github.com", "140.82.121.3")
    assert response.cache_ttl() == 60  # en düşük TTL


def test_partial_pointer_label_then_pointer():
    data = bytes(12) + b"\x03com\x00" + b"\x07example\xc0\x0c"
    assert read_name(data, 17) == ("example.com", len(data))


@pytest.mark.parametrize("payload", [
    b"\xc0\x0c",  # kendini gösteren işaretçi
    b"\xc0\x0e\xc0\x0c",  # karşılıklı döngü
    b"\x01a\xc0\x0c",  # kendi isminin başına dönen işaretçi
    b"\x05ab",  # yarım etiket
    b"\xc0",  # yarım işaretçi
    b"\x40a",  # ayrılmış etiket tipi
    (b"\x3f" + b"a" * 63) * 4 + b"\x00",  # 255 bayttan uzun isim
])
def test_malformed_names(payload):
    with pytest.raises(DNSParseError):
        read_name(bytes(12) + payload, 12)


def test_truncated_packet_rejected():
    for length in (0, 11, len(RESPONSE) - 1):
        with pytest.raises(DNSParseError):
            DNSResponse.parse(RESPONSE[:length])


def test_build_applies_compression_and_round_trips():
    original = DNSResponse.parse(CNAME_RESPONSE)
    rebuilt = original.build()
    assert rebuilt == CNAME_RESPONSE
    assert b"\xc0\x0c" in rebuilt and b"\xc0\x10" in rebuilt
    assert rebuilt.count(b"github") == 1


@pytest.mark.parametrize("qtype,expected", [(TYPE_A, "0.0.0.0"), (TYPE_AAAA, "::")])
def test_sinkhole_addresses(qtype, expected):
    query = DNSQuery.create("ads.example.com", qtype, txid=7)
    wire = DNSResponse.sinkhole(query, ttl=60)
    response = DNSResponse.parse(wire)
    assert response.id == 7 and response.rcode == 0
    assert response.question.name == "ads.example.com"
    assert (response.answers[0].name, response.answers[0].value) == ("ads.example.com", expected)
    assert wire[12 + len(query.question_wire):][:2] == b"\xc0\x0c"


def test_sinkhole_other_types_are_empty_and_keep_edns():
    query = DNSQuery.create("ads.example.com", TYPE_HTTPS, edns=True)
    response = DNSResponse.parse(DNSResponse.sinkhole(DNSQuery.parse(query.build())))
    assert response.answers == [] and response.rcode == 0
    assert [r.rtype for r in response.additionals] == [TYPE_OPT]
