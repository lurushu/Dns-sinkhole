"""Windows sistem proxy ayarını açar; kapanışta eski haline getirir.

Eski değerler önce data/proxy_backup.json dosyasına yazılır. Program çökse bile
bir sonraki açılışta (ya da `main.py --restore-proxy` ile) ayar geri alınır.
"""

from __future__ import annotations

import atexit
import ctypes
import json
import logging
import sys
import threading
from pathlib import Path

log = logging.getLogger(__name__)

KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
# AutoConfigURL (PAC) elle girilen proxy'den önce işlendiği için geçici olarak kaldırılır
NAMES = ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL")
DEFAULT_OVERRIDE = "<local>;localhost;127.*"

CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT = 2, 5, 6
REG_SZ, REG_DWORD = 1, 4


class WindowsRegistry:
    """HKCU Internet Settings anahtarına erişim (testlerde taklit edilebilir)."""

    def read(self, name: str) -> list | None:
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY) as key:
                value, kind = winreg.QueryValueEx(key, name)
        except FileNotFoundError:
            return None
        return [kind, value]

    def write(self, name: str, kind: int, value) -> None:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, name, 0, kind, value)

    def delete(self, name: str) -> None:
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, name)
        except FileNotFoundError:
            pass

    def notify(self) -> None:
        """Çalışan programlara (tarayıcılar vb.) ayarın değiştiğini bildirir."""
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, 39, 0, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
        wininet.InternetSetOptionW(0, 37, 0, 0)  # INTERNET_OPTION_REFRESH


class SystemProxy:
    def __init__(self, backup_path: Path, registry=None) -> None:
        self.backup_path = Path(backup_path)
        self.registry = registry or WindowsRegistry()
        self._lock = threading.Lock()

    def enable(self, server: str, override: str = DEFAULT_OVERRIDE) -> None:
        with self._lock:
            if self.backup_path.exists():
                # Önceki çalışma düzgün kapanmamış: yedek asıl ayarları tutuyor
                log.warning("Önceki oturumdan kalan proxy ayarı geri alınıyor")
                self._restore_locked()
            backup = {name: self.registry.read(name) for name in NAMES}
            self.backup_path.parent.mkdir(parents=True, exist_ok=True)
            self.backup_path.write_text(json.dumps(backup), encoding="utf-8")
            self.registry.delete("AutoConfigURL")
            self.registry.write("ProxyServer", REG_SZ, server)
            self.registry.write("ProxyOverride", REG_SZ, override)
            self.registry.write("ProxyEnable", REG_DWORD, 1)
            self.registry.notify()
        log.info("Sistem proxy ayarı açıldı: %s", server)

    def restore(self) -> bool:
        """Eski ayarı geri yükler. Yedek yoksa hiçbir şey yapmaz; art arda çağrılabilir."""
        with self._lock:
            return self._restore_locked()

    def _restore_locked(self) -> bool:
        if not self.backup_path.exists():
            return False
        try:
            backup = json.loads(self.backup_path.read_text(encoding="utf-8"))
            for name in NAMES:
                saved = backup.get(name)
                if saved is None:
                    self.registry.delete(name)
                else:
                    self.registry.write(name, saved[0], saved[1])
            self.registry.notify()
            self.backup_path.unlink()
        except (OSError, ValueError) as error:
            log.error("Proxy ayarı geri alınamadı: %s (yedek: %s)", error, self.backup_path)
            return False
        log.info("Sistem proxy ayarı eski haline getirildi")
        return True


_handler_ref = None  # ctypes geri çağrısı çöp toplanmasın


def install_exit_hooks(proxy: SystemProxy) -> None:
    """Normal çıkış, konsol penceresinin kapatılması, oturum kapanışı ve kapatma için geri alma."""
    atexit.register(proxy.restore)
    if sys.platform != "win32":
        return

    @ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_uint)
    def handler(event):
        if event in (CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT):
            proxy.restore()
        return 0  # diğer işleyiciler (Python'un kendisi) çalışmaya devam eder

    global _handler_ref
    _handler_ref = handler
    ctypes.windll.kernel32.SetConsoleCtrlHandler(handler, True)
