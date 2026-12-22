"""config.yaml dosyasını okuyup doğrulanmış bir Config nesnesine çevirir."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import yaml

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG = BASE_DIR / "config.yaml"


@dataclass(frozen=True)
class Config:
    hosts: tuple[str, ...]
    port: int
    upstream_host: str
    upstream_port: int
    doh_url: str
    doh_bootstrap_ips: tuple[str, ...]
    udp_timeout: float
    doh_timeout: float
    cache_size: int
    cache_max_ttl: int
    sinkhole_ttl: int
    blocklist_sources: tuple[str, ...]
    whitelist_path: Path
    custom_blocklist_path: Path
    compiled_blocklist_path: Path
    database_path: Path
    log_path: Path
    dpi_enabled: bool = False
    dpi_host: str = "127.0.0.1"
    dpi_port: int = 8080
    dpi_mode: str = "tcp"
    dpi_set_system_proxy: bool = True
    proxy_backup_path: Path = BASE_DIR / "data" / "proxy_backup.json"
    doh_first: bool = False
    hijack_ips: tuple[str, ...] = ()
    local_fallback: bool = True
    panel_enabled: bool = False
    panel_port: int = 8053
    warp_enabled: bool = False
    warp_command: Path = BASE_DIR / "tools" / "wireproxy" / "wireproxy.exe"
    warp_config: Path | None = None
    dpi_socks5: tuple[str, int] | None = None
    dpi_socks5_domains: tuple[str, ...] = ()


def _split_host_port(value: str, default_port: int) -> tuple[str, int]:
    """'1.1.1.1:53', '1.1.1.1', '[::1]:53' ve '::1' biçimlerini ayırır."""
    value = value.strip()
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        return host, int(rest.lstrip(":") or default_port)
    if value.count(":") == 1:
        host, port = value.split(":")
        return host, int(port)
    return value, default_port


def _expand(value: str, base: Path) -> Path:
    """Ortam değişkenlerini (%LOCALAPPDATA%, $HOME) açar; göreli yollar config.yaml'a göredir."""
    return base / os.path.expandvars(os.path.expanduser(str(value)))


def load_config(path: Path | str = DEFAULT_CONFIG) -> Config:
    path = Path(path).resolve()
    with path.open(encoding="utf-8") as handle:
        raw = yaml.safe_load(handle) or {}

    server = raw.get("server") or {}
    upstream = raw.get("upstream") or {}
    cache = raw.get("cache") or {}
    blocking = raw.get("blocking") or {}
    files = raw.get("files") or {}
    dpi = raw.get("dpi_proxy") or {}
    warp = raw.get("warp") or {}
    panel = raw.get("panel") or {}

    hosts = server.get("host", "127.0.0.1")
    if isinstance(hosts, str):
        hosts = [hosts]
    upstream_host, upstream_port = _split_host_port(str(upstream.get("primary", "1.1.1.1:53")), 53)

    def file_path(key: str, default: str) -> Path:
        return path.parent / files.get(key, default)

    return Config(
        hosts=tuple(hosts),
        port=int(server.get("port", 5354)),
        upstream_host=upstream_host,
        upstream_port=upstream_port,
        doh_url=upstream.get("doh_url", "https://cloudflare-dns.com/dns-query"),
        doh_bootstrap_ips=tuple(upstream.get("doh_bootstrap_ips") or ()),
        udp_timeout=float(upstream.get("udp_timeout", 1.0)),
        doh_timeout=float(upstream.get("doh_timeout", 4.0)),
        cache_size=int(cache.get("size", 10000)),
        cache_max_ttl=int(cache.get("max_ttl", 86400)),
        sinkhole_ttl=int(blocking.get("sinkhole_ttl", 60)),
        blocklist_sources=tuple(raw.get("blocklist_sources") or ()),
        whitelist_path=file_path("whitelist", "whitelist.txt"),
        custom_blocklist_path=file_path("custom_blocklist", "custom_blocklist.txt"),
        compiled_blocklist_path=file_path("compiled_blocklist", "data/compiled_blocklist.txt"),
        database_path=file_path("database", "data/dns_logs.db"),
        log_path=file_path("log_file", "data/server.log"),
        dpi_enabled=bool(dpi.get("enabled", False)),
        dpi_host=str(dpi.get("host", "127.0.0.1")),
        dpi_port=int(dpi.get("port", 8080)),
        dpi_mode=str(dpi.get("mode", "tcp")),
        dpi_set_system_proxy=bool(dpi.get("set_system_proxy", True)),
        proxy_backup_path=file_path("proxy_backup", "data/proxy_backup.json"),
        doh_first=str(upstream.get("mode", "udp")).lower() == "doh",
        hijack_ips=tuple(str(ip) for ip in upstream.get("hijack_ips") or ()),
        panel_enabled=bool(panel.get("enabled", False)),
        panel_port=int(panel.get("port", 8053)),
        local_fallback=bool(upstream.get("local_fallback", True)),
        warp_enabled=bool(warp.get("enabled", False)),
        warp_command=_expand(warp.get("command", "tools/wireproxy/wireproxy.exe"), path.parent),
        warp_config=_expand(warp["config"], path.parent) if warp.get("config") else None,
        dpi_socks5=_split_host_port(str(dpi["socks5"]), 1080) if dpi.get("socks5") else None,
        dpi_socks5_domains=tuple(str(d) for d in dpi.get("socks5_domains") or ()),
    )
