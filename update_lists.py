"""Engel listelerini indirir, temizler ve tek bir dosyada birleştirir."""

from __future__ import annotations

import argparse
import logging
import os
import sys
import urllib.request
from pathlib import Path

from blocklist import parse_line
from config import DEFAULT_CONFIG, Config, load_config

log = logging.getLogger("update_lists")

MAX_DOWNLOAD = 64 * 1024 * 1024


def download(url: str, timeout: float = 30.0) -> str:
    if not url.startswith("https://"):
        raise ValueError("yalnızca https kaynakları kabul edilir")
    request = urllib.request.Request(url, headers={"User-Agent": "dns-sinkhole-updater/1.0"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = response.read(MAX_DOWNLOAD + 1)
    if len(body) > MAX_DOWNLOAD:
        raise ValueError("liste beklenenden büyük")
    return body.decode("utf-8", errors="replace")


def remove_redundant(domains: set[str]) -> list[str]:
    """Üst alanı zaten listede olan alt alanları atar (sonek araması onları kapsar)."""
    def covered(name: str) -> bool:
        while "." in (name := name.partition(".")[2]):
            if name in domains:
                return True
        return False

    return sorted(d for d in domains if not covered(d))


def update(config: Config) -> bool:
    """Tüm kaynaklar başarılıysa True. Hata varsa mevcut liste korunur."""
    domains: set[str] = set()
    failed = 0
    for url in config.blocklist_sources:
        try:
            found = {d for line in download(url).splitlines() for d in parse_line(line)}
            if not found:
                raise ValueError("listede alan adı bulunamadı")
        except (OSError, ValueError) as error:
            log.error("İndirilemedi: %s (%s)", url, error)
            failed += 1
            continue
        log.info("%7d alan adı: %s", len(found), url)
        domains |= found

    target: Path = config.compiled_blocklist_path
    if not domains or (failed and target.exists()):
        log.error("Engel listesi güncellenmedi; mevcut dosya korunuyor.")
        return False

    cleaned = remove_redundant(domains)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_suffix(".tmp")
    temporary.write_text("\n".join(cleaned) + "\n", encoding="utf-8")
    os.replace(temporary, target)  # yarım dosya asla görünmez
    log.info("%d alan adı yazıldı: %s", len(cleaned), target)
    return failed == 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Engel listelerini günceller.")
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="config.yaml yolu")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    return 0 if update(load_config(args.config)) else 1


if __name__ == "__main__":
    sys.exit(main())
