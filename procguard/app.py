"""Desktop window (pywebview) + Windows system tray (pystray) host for ProcGuard."""

from __future__ import annotations

import argparse
import os
import sys
import threading
import webbrowser
from typing import Any, Dict, Optional

from PIL import Image, ImageDraw
import pystray

from .server import ProcGuardServer


def create_tray_icon_image(status: str = "safe") -> Image.Image:
    """Draw a crisp 64x64 cybersecurity shield icon for the Windows tray."""
    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    palette = {
        "safe": ((16, 185, 129, 255), (6, 95, 70, 255)),      # Emerald
        "medium": ((245, 158, 11, 255), (146, 64, 14, 255)),  # Amber
        "high": ((239, 68, 68, 255), (153, 27, 27, 255)),     # Crimson
    }
    fill, border = palette.get(status, palette["safe"])

    # Shield polygon
    shield = [
        (32, 4),
        (56, 14),
        (54, 34),
        (46, 48),
        (32, 60),
        (18, 48),
        (10, 34),
        (8, 14),
    ]
    draw.polygon(shield, fill=fill, outline=border)

    # Inner dark radar circle
    draw.ellipse((19, 19, 45, 45), fill=(11, 16, 27, 235), outline=(255, 255, 255, 190), width=2)
    # Center pulse dot
    draw.ellipse((28, 28, 36, 36), fill=(255, 255, 255, 255))
    return img


class ProcGuardApp:
    def __init__(self, start_minimized: bool = False, browser_only: bool = False) -> None:
        self.start_minimized = start_minimized
        self.browser_only = browser_only
        self._quit_requested = False
        self._window: Any = None
        self._tray: Optional[pystray.Icon] = None
        self._current_tray_state = "safe"
        self._tray_icons = {
            "safe": create_tray_icon_image("safe"),
            "medium": create_tray_icon_image("medium"),
            "high": create_tray_icon_image("high"),
        }
        self.server = ProcGuardServer(scan_interval=2.0, on_snapshot=self._on_snapshot)
        self.url = ""

    def _on_snapshot(self, snap: Dict[str, Any]) -> None:
        if not self._tray:
            return
        sys_info = snap.get("system", {})
        high = sys_info.get("high_risk_count", 0)
        med = sys_info.get("medium_risk_count", 0)
        cpu = sys_info.get("cpu_percent", 0.0)
        mem = sys_info.get("mem_percent", 0.0)

        new_state = "high" if high > 0 else ("medium" if med > 0 else "safe")
        if new_state != self._current_tray_state:
            self._current_tray_state = new_state
            try:
                self._tray.icon = self._tray_icons[new_state]
            except Exception:
                pass

        risk_txt = f"高危:{high} 可疑:{med}" if (high or med) else "状态正常"
        try:
            self._tray.title = f"ProcGuard | CPU {cpu:.0f}% 内存 {mem:.0f}% | {risk_txt}"
        except Exception:
            pass

    def _show_window(self, *_args: Any) -> None:
        if self.browser_only:
            webbrowser.open(self.url)
            return
        if self._window is not None:
            try:
                self._window.show()
                self._window.restore()
            except Exception:
                webbrowser.open(self.url)

    def _open_in_browser(self, *_args: Any) -> None:
        if self.url:
            webbrowser.open(self.url)

    def _quit_app(self, *_args: Any) -> None:
        self._quit_requested = True
        if self._tray:
            try:
                self._tray.stop()
            except Exception:
                pass
        if self._window is not None:
            try:
                self._window.destroy()
            except Exception:
                pass
        self.server.stop()
        os._exit(0)

    def _start_tray(self) -> None:
        menu = pystray.Menu(
            pystray.MenuItem("打开 ProcGuard 主面板", self._show_window, default=True),
            pystray.MenuItem("在默认浏览器中打开", self._open_in_browser),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("退出 ProcGuard", self._quit_app),
        )
        self._tray = pystray.Icon(
            "ProcGuard",
            self._tray_icons["safe"],
            "ProcGuard — 实时进程与安全监控",
            menu,
        )
        if self.browser_only:
            self._tray.run()
        else:
            t = threading.Thread(target=self._tray.run, name="ProcGuardTray", daemon=True)
            t.start()

    def run(self) -> None:
        port = self.server.start()
        self.url = f"http://127.0.0.1:{port}/"

        if self.browser_only:
            if not self.start_minimized:
                webbrowser.open(self.url)
            self._start_tray()
            return

        try:
            import webview
        except Exception:
            # Fallback to browser + tray if pywebview fails to load
            self.browser_only = True
            if not self.start_minimized:
                webbrowser.open(self.url)
            self._start_tray()
            return

        self._start_tray()

        self._window = webview.create_window(
            title="ProcGuard — 实时进程监控与恶意软件排查",
            url=self.url,
            width=1280,
            height=820,
            min_size=(960, 620),
            background_color="#0b101b",
            hidden=self.start_minimized,
        )

        def on_closing() -> bool:
            if self._quit_requested:
                return True
            try:
                self._window.hide()
            except Exception:
                pass
            return False

        self._window.events.closing += on_closing
        webview.start(debug=False)


def main() -> None:
    parser = argparse.ArgumentParser(description="ProcGuard 实时进程监控与恶意软件排查")
    parser.add_argument("--tray", action="store_true", help="启动时最小化到系统托盘")
    parser.add_argument("--browser", action="store_true", help="仅使用浏览器界面 + 系统托盘")
    args = parser.parse_args()

    app = ProcGuardApp(start_minimized=args.tray, browser_only=args.browser)
    app.run()


if __name__ == "__main__":
    main()
