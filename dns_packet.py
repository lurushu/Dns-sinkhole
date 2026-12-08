"""Ham DNS paketlerini yalnızca `struct` ve `socket` ile ayrıştırır ve üretir (RFC 1035).

Paket düzeni: 12 baytlık header | question | answer | authority | additional
"""

from __future__ import annotations

import secrets
import socket
import struct
from dataclasses import dataclass, field

HEADER = struct.Struct("!6H")  # id, flags, qdcount, ancount, nscount, arcount
QUESTION_FIXED = struct.Struct("!2H")  # qtype, qclass
RECORD_FIXED = struct.Struct("!HHIH")  # type, class, ttl, rdlength

TYPE_A = 1
TYPE_NS = 2
TYPE_CNAME = 5
TYPE_SOA = 6
TYPE_PTR = 12
TYPE_MX = 15
TYPE_TXT = 16
TYPE_AAAA = 28
TYPE_SRV = 33
TYPE_OPT = 41
TYPE_SVCB = 64
TYPE_HTTPS = 65
TYPE_ANY = 255
CLASS_IN = 1

TYPE_NAMES = {
    TYPE_A: "A", TYPE_NS: "NS", TYPE_CNAME: "CNAME", TYPE_SOA: "SOA", TYPE_PTR: "PTR",
    TYPE_MX: "MX", TYPE_TXT: "TXT", TYPE_AAAA: "AAAA", TYPE_SRV: "SRV", TYPE_OPT: "OPT",
    TYPE_SVCB: "SVCB", TYPE_HTTPS: "HTTPS", TYPE_ANY: "ANY",
}

FLAG_QR = 0x8000
FLAG_TC = 0x0200
FLAG_RD = 0x0100
FLAG_RA = 0x0080
FLAG_CD = 0x0010
OPCODE_MASK = 0x7800

RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
RCODE_NOTIMP = 4

MIN_UDP_SIZE = 512
EDNS_UDP_SIZE = 1232
EDNS_DO = 0x8000


class DNSParseError(ValueError):
    """Bozuk ya da eksik DNS paketi."""


def type_name(rtype: int) -> str:
    return TYPE_NAMES.get(rtype, f"TYPE{rtype}")


# --------------------------------------------------------------------------- isimler

def _label_to_text(label: bytes) -> str:
    if all(0x21 <= b <= 0x7E and b not in (0x2E, 0x5C) for b in label):
        return label.decode("ascii")
    # Etiket içindeki nokta, ters bölü ve yazdırılamayan baytlar \DDD olarak kaçırılır
    return "".join(
        chr(b) if 0x21 <= b <= 0x7E and b not in (0x2E, 0x5C) else f"\\{b:03d}" for b in label
    )


def _text_to_labels(name: str) -> list[bytes]:
    labels: list[bytes] = []
    current = bytearray()
    index = 0
    while index < len(name):
        char = name[index]
        if char == "\\" and name[index + 1:index + 4].isdigit():
            current.append(int(name[index + 1:index + 4]))
            index += 4
            continue
        if char == ".":
            labels.append(bytes(current))
            current.clear()
        else:
            current += char.encode("utf-8")
        index += 1
    if current:
        labels.append(bytes(current))
    if any(not label or len(label) > 63 for label in labels):
        raise DNSParseError(f"geçersiz alan adı: {name!r}")
    return labels


def read_name(data: bytes, offset: int) -> tuple[str, int]:
    """`offset` konumundaki ismi okur; 0xC0 sıkıştırma işaretçilerini izler.

    Dönüş: (isim, ismin asıl akışta bittiği konum). İşaretçiler yalnızca geriye
    gidebilir; bu kural sonsuz döngüleri kesin olarak engeller.
    """
    labels: list[str] = []
    position = offset
    lowest = offset
    end: int | None = None
    wire_length = 1

    while True:
        if position >= len(data):
            raise DNSParseError("isim paket sınırını aşıyor")
        length = data[position]

        if length & 0xC0 == 0xC0:
            if position + 1 >= len(data):
                raise DNSParseError("yarım sıkıştırma işaretçisi")
            target = ((length & 0x3F) << 8) | data[position + 1]
            if target >= lowest:
                raise DNSParseError("ileriye ya da döngüye giden sıkıştırma işaretçisi")
            if end is None:
                end = position + 2
            position = lowest = target
            continue

        if length & 0xC0:
            raise DNSParseError("desteklenmeyen etiket tipi")
        position += 1
        if length == 0:
            break
        if position + length > len(data):
            raise DNSParseError("etiket paket sınırını aşıyor")
        wire_length += length + 1
        if wire_length > 255:
            raise DNSParseError("alan adı 255 bayttan uzun")
        labels.append(_label_to_text(data[position:position + length]))
        position += length

    return ".".join(labels), position if end is None else end


def write_name(buffer: bytearray, name: str, offsets: dict[tuple[bytes, ...], int] | None = None) -> None:
    """İsmi `buffer` sonuna yazar. `offsets` verilirse tekrar eden sonekler 0xC0 ile sıkıştırılır."""
    labels = _text_to_labels(name)
    for index, label in enumerate(labels):
        if offsets is not None:
            suffix = tuple(part.lower() for part in labels[index:])
            if suffix in offsets:
                buffer += struct.pack("!H", 0xC000 | offsets[suffix])
                return
            if len(buffer) <= 0x3FFF:  # işaretçi yalnızca 14 bit taşır
                offsets[suffix] = len(buffer)
        buffer.append(len(label))
        buffer += label
    buffer.append(0)


def encode_name(name: str) -> bytes:
    buffer = bytearray()
    write_name(buffer, name)
    return bytes(buffer)


# --------------------------------------------------------------------------- kayıtlar

@dataclass
class DNSQuestion:
    name: str
    qtype: int
    qclass: int = CLASS_IN


@dataclass
class DNSRecord:
    name: str
    rtype: int
    rclass: int
    ttl: int
    rdata: bytes = b""
    value: object = None  # çözümlenmiş rdata (A/AAAA metni, hedef isim, SOA demeti ...)
    ttl_offset: int = 0  # TTL alanının paket içindeki konumu (önbellek TTL düşürmek için)


def _decode_rdata(data: bytes, rtype: int, start: int, length: int) -> object:
    end = start + length
    rdata = data[start:end]
    if rtype == TYPE_A:
        if length != 4:
            raise DNSParseError("A kaydı 4 bayt olmalı")
        return socket.inet_ntop(socket.AF_INET, rdata)
    if rtype == TYPE_AAAA:
        if length != 16:
            raise DNSParseError("AAAA kaydı 16 bayt olmalı")
        return socket.inet_ntop(socket.AF_INET6, rdata)
    if rtype in (TYPE_CNAME, TYPE_NS, TYPE_PTR):
        return read_name(data, start)[0]
    if rtype == TYPE_MX:
        if length < 3:
            raise DNSParseError("MX kaydı çok kısa")
        return struct.unpack_from("!H", data, start)[0], read_name(data, start + 2)[0]
    if rtype == TYPE_SOA:
        mname, position = read_name(data, start)
        rname, position = read_name(data, position)
        if position + 20 > end:
            raise DNSParseError("SOA kaydı çok kısa")
        return (mname, rname, *struct.unpack_from("!5I", data, position))
    return None


def _write_record(buffer: bytearray, record: DNSRecord, offsets: dict[tuple[bytes, ...], int]) -> None:
    write_name(buffer, record.name, offsets)
    header_at = len(buffer)
    buffer += RECORD_FIXED.pack(record.rtype, record.rclass, record.ttl, 0)
    start = len(buffer)

    # İsim içeren rdata, paket taşınınca eski işaretçiler bozulacağı için yeniden yazılır
    if record.value is not None and record.rtype in (TYPE_CNAME, TYPE_NS, TYPE_PTR):
        write_name(buffer, record.value, offsets)
    elif record.value is not None and record.rtype == TYPE_MX:
        buffer += struct.pack("!H", record.value[0])
        write_name(buffer, record.value[1], offsets)
    elif record.value is not None and record.rtype == TYPE_SOA:
        write_name(buffer, record.value[0], offsets)
        write_name(buffer, record.value[1], offsets)
        buffer += struct.pack("!5I", *record.value[2:])
    elif record.value is not None and record.rtype == TYPE_A:
        buffer += socket.inet_pton(socket.AF_INET, record.value)
    elif record.value is not None and record.rtype == TYPE_AAAA:
        buffer += socket.inet_pton(socket.AF_INET6, record.value)
    else:
        buffer += record.rdata

    struct.pack_into("!H", buffer, header_at + 8, len(buffer) - start)


# --------------------------------------------------------------------------- mesajlar

@dataclass
class DNSMessage:
    id: int = 0
    flags: int = 0
    questions: list[DNSQuestion] = field(default_factory=list)
    answers: list[DNSRecord] = field(default_factory=list)
    authorities: list[DNSRecord] = field(default_factory=list)
    additionals: list[DNSRecord] = field(default_factory=list)
    question_wire: bytes = b""  # question bölümünün ham hali (yanıtta aynen yankılanır)

    @property
    def is_response(self) -> bool:
        return bool(self.flags & FLAG_QR)

    @property
    def opcode(self) -> int:
        return (self.flags & OPCODE_MASK) >> 11

    @property
    def rcode(self) -> int:
        return self.flags & 0x000F

    @property
    def truncated(self) -> bool:
        return bool(self.flags & FLAG_TC)

    @property
    def question(self) -> DNSQuestion:
        if not self.questions:
            raise DNSParseError("pakette question yok")
        return self.questions[0]

    @property
    def opt(self) -> DNSRecord | None:
        return next((r for r in self.additionals if r.rtype == TYPE_OPT), None)

    @classmethod
    def parse(cls, data: bytes):
        if len(data) < HEADER.size:
            raise DNSParseError("paket 12 bayttan kısa")
        ident, flags, qdcount, ancount, nscount, arcount = HEADER.unpack_from(data)
        message = cls(id=ident, flags=flags)
        position = HEADER.size

        for _ in range(qdcount):
            name, position = read_name(data, position)
            if position + QUESTION_FIXED.size > len(data):
                raise DNSParseError("yarım question")
            qtype, qclass = QUESTION_FIXED.unpack_from(data, position)
            position += QUESTION_FIXED.size
            message.questions.append(DNSQuestion(name, qtype, qclass))
        message.question_wire = bytes(data[HEADER.size:position])

        for section, count in (
            (message.answers, ancount),
            (message.authorities, nscount),
            (message.additionals, arcount),
        ):
            for _ in range(count):
                name, position = read_name(data, position)
                if position + RECORD_FIXED.size > len(data):
                    raise DNSParseError("yarım kaynak kaydı")
                rtype, rclass, ttl, length = RECORD_FIXED.unpack_from(data, position)
                ttl_offset = position + 4
                position += RECORD_FIXED.size
                if position + length > len(data):
                    raise DNSParseError("rdata paket sınırını aşıyor")
                section.append(DNSRecord(
                    name, rtype, rclass, ttl,
                    rdata=bytes(data[position:position + length]),
                    value=_decode_rdata(data, rtype, position, length),
                    ttl_offset=ttl_offset,
                ))
                position += length

        return message

    def build(self) -> bytes:
        """Mesajı isim sıkıştırması uygulayarak tel biçimine çevirir."""
        buffer = bytearray(HEADER.pack(
            self.id, self.flags, len(self.questions),
            len(self.answers), len(self.authorities), len(self.additionals),
        ))
        offsets: dict[tuple[bytes, ...], int] = {}
        for question in self.questions:
            write_name(buffer, question.name, offsets)
            buffer += QUESTION_FIXED.pack(question.qtype, question.qclass)
        for record in (*self.answers, *self.authorities, *self.additionals):
            _write_record(buffer, record, offsets)
        return bytes(buffer)


class DNSQuery(DNSMessage):
    @classmethod
    def parse(cls, data: bytes) -> DNSQuery:
        query = super().parse(data)
        if query.is_response:
            raise DNSParseError("sorgu beklenirken yanıt geldi")
        return query

    @classmethod
    def create(cls, name: str, qtype: int = TYPE_A, txid: int | None = None, edns: bool = False) -> DNSQuery:
        query = cls(
            id=secrets.randbits(16) if txid is None else txid,
            flags=FLAG_RD,
            questions=[DNSQuestion(name, qtype)],
        )
        if edns:
            query.additionals.append(DNSRecord("", TYPE_OPT, EDNS_UDP_SIZE, 0))
        query.question_wire = encode_name(name) + QUESTION_FIXED.pack(qtype, CLASS_IN)
        return query

    @property
    def udp_payload_size(self) -> int:
        opt = self.opt
        return max(opt.rclass, MIN_UDP_SIZE) if opt else MIN_UDP_SIZE

    @property
    def dnssec_ok(self) -> bool:
        opt = self.opt
        return bool(opt and opt.ttl & EDNS_DO)


def _reply(query: DNSQuery, rcode: int, answers: list[bytes], extra_flags: int = 0) -> bytes:
    """Sorgunun question bölümünü aynen yankılayan bir yanıt kurar."""
    flags = FLAG_QR | FLAG_RA | (query.flags & (OPCODE_MASK | FLAG_RD | FLAG_CD)) | extra_flags | rcode
    opt = query.opt
    buffer = bytearray(HEADER.pack(
        query.id, flags, len(query.questions), len(answers), 0, 1 if opt else 0,
    ))
    buffer += query.question_wire
    for answer in answers:
        buffer += answer
    if opt:
        buffer.append(0)  # kök isim
        buffer += RECORD_FIXED.pack(TYPE_OPT, EDNS_UDP_SIZE, opt.ttl & EDNS_DO, 0)
    return bytes(buffer)


class DNSResponse(DNSMessage):
    @classmethod
    def parse(cls, data: bytes) -> DNSResponse:
        response = super().parse(data)
        if not response.is_response:
            raise DNSParseError("yanıt beklenirken sorgu geldi")
        return response

    def cache_ttl(self) -> int | None:
        """Yanıtın önbellekte tutulabileceği süre; önbelleklenemiyorsa None."""
        if self.truncated or self.rcode not in (RCODE_NOERROR, RCODE_NXDOMAIN):
            return None
        records = [r for r in (*self.answers, *self.authorities, *self.additionals) if r.rtype != TYPE_OPT]
        ttls = [r.ttl for r in records]
        if self.rcode == RCODE_NXDOMAIN or not self.answers:
            # Olumsuz yanıt: süreyi SOA belirler (RFC 2308), SOA yoksa saklanmaz
            soa = [r for r in self.authorities if r.rtype == TYPE_SOA]
            if not soa:
                return None
            ttls += [r.value[-1] for r in soa]
        return min(ttls) if ttls and min(ttls) > 0 else None

    @classmethod
    def sinkhole(cls, query: DNSQuery, ttl: int = 60) -> bytes:
        """Engellenen sorgu yanıtı: A → 0.0.0.0, AAAA → ::, diğer tipler → boş NOERROR."""
        question = query.question
        address = {
            TYPE_A: socket.inet_pton(socket.AF_INET, "0.0.0.0"),
            TYPE_AAAA: socket.inet_pton(socket.AF_INET6, "::"),
        }.get(question.qtype)
        answers = []
        if address is not None:
            # 0xC00C: ofset 12'deki question ismine sıkıştırma işaretçisi
            answers.append(
                struct.pack("!H", 0xC000 | HEADER.size)
                + RECORD_FIXED.pack(question.qtype, question.qclass, ttl, len(address))
                + address
            )
        return _reply(query, RCODE_NOERROR, answers)

    @classmethod
    def error(cls, query: DNSQuery, rcode: int) -> bytes:
        return _reply(query, rcode, [])

    @classmethod
    def truncated_reply(cls, query: DNSQuery) -> bytes:
        """UDP'ye sığmayan yanıt yerine: istemci TCP ile yeniden sorar."""
        return _reply(query, RCODE_NOERROR, [], extra_flags=FLAG_TC)


def header_only_error(data: bytes, rcode: int) -> bytes:
    """Ayrıştırılamayan sorgulara yalnızca header'dan oluşan hata yanıtı."""
    ident, flags = struct.unpack_from("!2H", data)
    return HEADER.pack(ident, FLAG_QR | FLAG_RA | (flags & (OPCODE_MASK | FLAG_RD)) | rcode, 0, 0, 0, 0)
