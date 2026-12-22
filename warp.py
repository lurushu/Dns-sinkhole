"""wireproxy (WARP tüneli) alt sürecini sinkhole ile birlikte başlatır, izler ve kapatır.

Tünelin SOCKS5 portu zaten dinleniyorsa (başka bir görev ya da elle açılmış bir süreç)
yeni süreç başlatılmaz; o kullanılır. Süreç çökerse üstel bekleme ile yeniden başlatılır.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import subprocess
import sys
import time
from pathlib import Path

log = logging.getLogger(__name__)

HEALTHY_AFTER = 10.0  # bu kadar süre ayakta kalan süreç "sağlıklı" sayılır; bekleme sıfırlanır
MAX_BACKOFF = 60.0


def _kill_on_close_job():
    """Windows: kapanınca içindeki süreçleri öldüren bir job nesnesi. Sinkhole zorla
    sonlandırılsa bile wireproxy artık süreç olarak kalmaz. Başarısız olursa None."""
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes

    class IoCounters(ctypes.Structure):
        _fields_ = [(name, ctypes.c_ulonglong) for name in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class BasicLimits(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
                    ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD)]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [("BasicLimitInformation", BasicLimits), ("IoInfo", IoCounters),
                    ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        return None
    limits = ExtendedLimits()
    limits.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not kernel32.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
        return None
    return job, kernel32


class WarpSupervisor:
    def __init__(
        self,
        command: Path,
        args: list[str],
        address: tuple[str, int],
        log_path: Path | None = None,
        interval: float = 3.0,
    ) -> None:
        self.command = Path(command)
        self.args = [str(a) for a in args]
        self.address = address
        self.log_path = log_path
        self.interval = interval
        self._process: subprocess.Popen | None = None
        self._task: asyncio.Task | None = None
        self._started_at = 0.0
        self._backoff = 2.0
        self._retry_at = 0.0
        self._job = None  # Windows job nesnesi; sinkhole ölünce wireproxy'yi de öldürür

    async def start(self) -> None:
        if not self.command.is_file():
            log.warning("wireproxy bulunamadı, tünel başlatılmayacak: %s", self.command)
            return
        self._task = asyncio.create_task(self._watch())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None
        process = self._process
        if process and process.poll() is None:
            with contextlib.suppress(OSError):
                process.terminate()
            try:
                await asyncio.get_running_loop().run_in_executor(None, process.wait, 3)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(OSError):
                    process.kill()
                    process.wait(2)
            log.info("WARP tüneli durduruldu")
        self._process = None

    async def _listening(self) -> bool:
        try:
            async with asyncio.timeout(0.5):
                _, writer = await asyncio.open_connection(*self.address)
        except (OSError, TimeoutError):
            return False
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()
        return True

    async def _watch(self) -> None:
        while True:
            try:
                await self._tick()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("WARP denetleyicisi hata verdi")
            await asyncio.sleep(self.interval)

    async def _tick(self) -> None:
        process = self._process
        if process and process.poll() is None:
            return  # kendi başlattığımız süreç çalışıyor
        if process:  # beklenmedik kapanış
            lived = time.monotonic() - self._started_at
            self._backoff = 2.0 if lived >= HEALTHY_AFTER else min(self._backoff * 2, MAX_BACKOFF)
            self._retry_at = time.monotonic() + self._backoff
            log.warning("WARP tüneli kapandı (kod %s), %.0f sn sonra yeniden denenecek",
                        process.returncode, self._backoff)
            self._process = None
        if time.monotonic() < self._retry_at or await self._listening():
            return  # bekleme sürüyor ya da tünel başka bir süreçten zaten sunuluyor
        await self._spawn()

    async def _spawn(self) -> None:
        output = None
        if self.log_path:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            output = open(self.log_path, "ab")  # noqa: SIM115 — alt süreç boyunca açık kalır
        try:
            # asyncio alt süreçleri Windows'taki SelectorEventLoop'ta çalışmaz; Popen yeterlidir
            flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
            self._process = subprocess.Popen(
                [str(self.command), *self.args],
                stdin=subprocess.DEVNULL, stdout=output or subprocess.DEVNULL, stderr=subprocess.STDOUT,
                cwd=self.command.parent, creationflags=flags,
            )
        except OSError as error:
            log.error("wireproxy başlatılamadı: %s", error)
            self._retry_at = time.monotonic() + MAX_BACKOFF
            return
        finally:
            if output:
                output.close()  # alt süreç kendi kopyasını tutar
        self._started_at = time.monotonic()
        self._attach_to_job()
        log.info("WARP tüneli başlatıldı (pid %d)", self._process.pid)

    def _attach_to_job(self) -> None:
        try:
            if self._job is None:
                self._job = _kill_on_close_job() or False
            if self._job:
                job, kernel32 = self._job
                if not kernel32.AssignProcessToJobObject(job, int(self._process._handle)):
                    log.debug("wireproxy job nesnesine eklenemedi")
        except (OSError, AttributeError, ValueError) as error:
            log.debug("job nesnesi kullanılamadı: %r", error)
