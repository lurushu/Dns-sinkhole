"""`set` tabanlı sonek araması yapan alan adı filtreleme motoru."""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from pathlib import Path

log = logging.getLogger(__name__)

# hosts biçiminde yalnızca bu adreslere yönlendirilen satırlar "engelle" demektir
SINKHOLE_IPS = frozenset({"0.0.0.0", "127.0.0.1", "::", "::1"})
_DOMAIN = re.compile(r"(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}")


def normalize_domain(value: str) -> str | None:
    """Küçük harfli, sondaki noktasız alan adı; geçersizse None."""
    value = value.strip().lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    if not value.isascii():
        try:
            value = value.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    if not _DOMAIN.fullmatch(value) or value.rsplit(".", 1)[1].isdigit():
        return None  # tek etiketli isimler (localhost) ve IP adresleri elenir
    if value in ("localhost.localdomain", "ip6-localhost.localdomain"):
        return None
    return value


def parse_line(line: str) -> list[str]:
    """`0.0.0.0 domain.com`, `domain.com` ve `*.domain.com` satırlarını okur."""
    parts = line.split("#", 1)[0].split()
    if not parts or parts[0].startswith("!"):
        return []
    if len(parts) > 1:
        if parts[0] not in SINKHOLE_IPS:
            return []
        parts = parts[1:]
    return [domain for part in parts if (domain := normalize_domain(part))]


def load_domain_file(path: Path) -> set[str]:
    domains: set[str] = set()
    if not path.is_file():
        log.warning("Liste dosyası bulunamadı: %s", path)
        return domains
    with path.open(encoding="utf-8-sig", errors="replace") as handle:
        for line in handle:
            domains.update(parse_line(line))
    return domains


def _suffix_match(domains: set[str], name: str) -> bool:
    """a.b.example.com için sırayla kendisini ve tüm üst alanlarını arar."""
    while True:
        if name in domains:
            return True
        dot = name.find(".")
        if dot < 0:
            return False
        name = name[dot + 1:]


class DomainFilter:
    """Beyaz liste her zaman engel listesini ezer. Girdiler alt alan adlarını da kapsar."""

    def __init__(self, blocked: Iterable[str] = (), allowed: Iterable[str] = ()) -> None:
        self.blocked = {d for item in blocked if (d := normalize_domain(item))}
        self.allowed = {d for item in allowed if (d := normalize_domain(item))}

    @classmethod
    def from_files(cls, block_paths: Iterable[Path], allow_paths: Iterable[Path]) -> DomainFilter:
        instance = cls()
        for path in block_paths:
            instance.blocked |= load_domain_file(path)
        for path in allow_paths:
            instance.allowed |= load_domain_file(path)
        return instance

    def is_whitelisted(self, name: str) -> bool:
        return _suffix_match(self.allowed, name.lower().rstrip("."))

    def is_blocked(self, name: str) -> bool:
        name = name.lower().rstrip(".")
        return not _suffix_match(self.allowed, name) and _suffix_match(self.blocked, name)
