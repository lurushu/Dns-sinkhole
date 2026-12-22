"""Kontrol API'si: durum, duraklatma ve korumalar."""

import asyncio
import json
import sys

from blocklist import DomainFilter
from cache import DNSCache
from control import ControlServer
from server import Resolver


def run(coroutine):
    loop_factory = asyncio.SelectorEventLoop if sys.platform == "win32" else None
    with asyncio.Runner(loop_factory=loop_factory) as runner:
        return runner.run(coroutine)


def call(requests, tmp_path):
    """Her (satır, ek başlıklar, host) için isteği gönderip (durum kodu, gövde) listesi döndürür."""

    async def scenario():
        resolver = Resolver(DomainFilter(), DNSCache(), None)
        panel = ControlServer(resolver, tmp_path / "yok.db", port=0)
        await panel.start()
        results = []
        for line, extra, host in requests:
            reader, writer = await asyncio.open_connection("127.0.0.1", panel.port)
            host = host or f"127.0.0.1:{panel.port}"
            writer.write(f"{line} HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n".encode())
            head, _, body = (await reader.read()).partition(b"\r\n\r\n")
            writer.close()
            results.append((int(head.split()[1]), body))
        await panel.stop()
        return results, resolver.paused_for()

    return run(scenario())


def test_pause_resume_and_status(tmp_path):
    results, paused = call([
        ("POST /api/pause?minutes=5", "X-Sinkhole: 1\r\n", None),
        ("GET /api/status", "", None),
        ("POST /api/resume", "X-Sinkhole: 1\r\n", None),
    ], tmp_path)
    assert [code for code, _ in results] == [200, 200, 200]
    assert 290 <= json.loads(results[1][1])["paused_for"] <= 300
    assert paused == 0


def test_state_change_requires_guard_header_and_local_host(tmp_path):
    results, paused = call([
        ("POST /api/pause?minutes=5", "", None),
        ("POST /api/pause?minutes=5", "X-Sinkhole: 1\r\n", "evil.example:8053"),
        ("GET /api/status", "", "evil.example"),
        ("POST /api/pause?minutes=9999", "X-Sinkhole: 1\r\n", None),
    ], tmp_path)
    assert [code for code, _ in results] == [403, 403, 403, 400]
    assert paused == 0
