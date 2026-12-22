"""WARP denetleyicisi: başlatma, mevcut tüneli yeniden kullanma, çökünce yeniden başlatma, kapatma."""

import asyncio
import socket
import sys
from pathlib import Path

from warp import WarpSupervisor

FAKE = "import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); " \
       "s.bind(('127.0.0.1', {port})); s.listen(); time.sleep(120)"


def run(coroutine):
    loop_factory = asyncio.SelectorEventLoop if sys.platform == "win32" else None
    with asyncio.Runner(loop_factory=loop_factory) as runner:
        return runner.run(coroutine)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def supervisor(port: int, tmp_path: Path) -> WarpSupervisor:
    return WarpSupervisor(Path(sys.executable), ["-c", FAKE.format(port=port)], ("127.0.0.1", port),
                          log_path=tmp_path / "wp.log", interval=0.1)


async def wait_for(condition, timeout=8.0):
    async with asyncio.timeout(timeout):
        while not await condition():
            await asyncio.sleep(0.1)


def test_starts_tunnel_and_stops_it_on_shutdown(tmp_path):
    async def scenario():
        port = free_port()
        warp = supervisor(port, tmp_path)
        await warp.start()
        await wait_for(warp._listening)
        process = warp._process
        await warp.stop()
        return process.poll() is not None, await warp._listening()

    exited, still_listening = run(scenario())
    assert exited and not still_listening


def test_reuses_tunnel_that_is_already_listening(tmp_path):
    async def scenario():
        server = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        warp = supervisor(port, tmp_path)
        await warp.start()
        await asyncio.sleep(0.5)
        spawned = warp._process
        await warp.stop()
        server.close()
        return spawned

    assert run(scenario()) is None


def test_restarts_tunnel_after_it_dies(tmp_path):
    async def scenario():
        port = free_port()
        warp = supervisor(port, tmp_path)
        await warp.start()
        await wait_for(warp._listening)
        first = warp._process
        first.kill()
        first.wait()
        await wait_for(lambda: _restarted(warp, first), timeout=15)
        second = warp._process
        await wait_for(warp._listening)
        await warp.stop()
        return first.pid != second.pid

    assert run(scenario())


async def _restarted(warp, old):
    return warp._process is not None and warp._process is not old and await warp._listening()


def test_missing_binary_is_skipped(tmp_path):
    async def scenario():
        warp = WarpSupervisor(tmp_path / "yok.exe", [], ("127.0.0.1", free_port()))
        await warp.start()
        await warp.stop()
        return warp._task

    assert run(scenario()) is None
