"""DNS sinkhole giriş noktası."""

from __future__ import annotations

import argparse
import asyncio
import logging
import logging.handlers
import signal
import sys

import update_lists
from blocklist import DomainFilter
from cache import DNSCache
from config import DEFAULT_CONFIG, Config, load_config
from server import DNSServer, Resolver
from storage import QueryStorage
from upstream import Forwarder

log = logging.getLogger("dns-sinkhole")


def setup_logging(config: Config, verbose: bool) -> None:
    config.log_path.parent.mkdir(parents=True, exist_ok=True)
    handlers: list[logging.Handler] = [logging.handlers.RotatingFileHandler(
        config.log_path, maxBytes=1_000_000, backupCount=3, encoding="utf-8"
    )]
    if sys.stderr is not None:  # pythonw.exe altında konsol yoktur
        handlers.append(logging.StreamHandler())
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=handlers,
    )


async def serve(config: Config, hosts: tuple[str, ...], port: int) -> None:
    domain_filter = DomainFilter.from_files(
        block_paths=(config.compiled_blocklist_path, config.custom_blocklist_path),
        allow_paths=(config.whitelist_path,),
    )
    log.info("%d engelli, %d izinli alan adı yüklendi", len(domain_filter.blocked), len(domain_filter.allowed))

    cache = DNSCache(config.cache_size, config.cache_max_ttl)
    forwarder = Forwarder(
        config.upstream_host, config.upstream_port, config.doh_url, config.doh_bootstrap_ips,
        config.udp_timeout, config.doh_timeout,
    )
    storage = QueryStorage(config.database_path)
    resolver = Resolver(domain_filter, cache, forwarder, storage, config.sinkhole_ttl)
    server = DNSServer(resolver, hosts, port)

    stop = asyncio.Event()
    if sys.platform != "win32":
        for signum in (signal.SIGINT, signal.SIGTERM):
            asyncio.get_running_loop().add_signal_handler(signum, stop.set)
    else:
        # Ctrl+Break (CTRL_BREAK_EVENT) de temiz kapatır
        signal.signal(signal.SIGBREAK, lambda *_: stop.set())

    try:
        await storage.start()
        await server.start()
        cache.start()
        while not stop.is_set():
            # Windows'ta select() Ctrl+C ile uyanmaz; kısa aralıklarla uyanılır
            try:
                async with asyncio.timeout(0.5):
                    await stop.wait()
            except TimeoutError:
                pass
    finally:
        log.info("Sunucu kapatılıyor")
        await server.stop()
        await cache.stop()
        forwarder.close()
        await storage.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Yerel DNS sunucusu ve reklam engelleyici.")
    parser.add_argument("--host", action="append",
                        help="dinlenecek adres, tekrarlanabilir (varsayılan: config.yaml, 127.0.0.1)")
    parser.add_argument("--port", type=int, help="dinlenecek port (config.yaml değerini ezer)")
    parser.add_argument("--update", action="store_true", help="başlamadan önce engel listelerini güncelle")
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="config.yaml yolu")
    parser.add_argument("--verbose", action="store_true", help="ayrıntılı günlük")
    args = parser.parse_args()

    config = load_config(args.config)
    setup_logging(config, args.verbose)
    port = config.port if args.port is None else args.port
    if not 1 <= port <= 65535:
        parser.error("port 1-65535 aralığında olmalı")

    if args.update and not update_lists.update(config):
        log.warning("Güncelleme tamamlanamadı; eldeki listeyle devam ediliyor")

    # Windows'un varsayılan Proactor döngüsü, ICMP "port kapalı" sonrasında
    # UDP almayı bırakabildiği için Selector döngüsü kullanılır.
    loop_factory = asyncio.SelectorEventLoop if sys.platform == "win32" else None
    try:
        with asyncio.Runner(loop_factory=loop_factory) as runner:
            runner.run(serve(config, tuple(args.host or config.hosts), port))
    except KeyboardInterrupt:
        pass
    except OSError as error:
        log.error("Port %d açılamadı: %s", port, error)
        if port == 5353:
            log.error("5353, mDNS portudur (Windows, tarayıcılar, Spotify kullanır). Varsayılan 5354'ü kullanın.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
