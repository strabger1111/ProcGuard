"""Local threaded HTTP server and JSON API for ProcGuard."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
import sys
import threading
import time
from typing import Any, Callable, Dict, Optional
from urllib.parse import urlparse

from . import actions
from .scanner import ProcessScanner


def _resolve_ui_dir() -> str:
    base = getattr(sys, "_MEIPASS", None)
    if base:
        cand = os.path.join(base, "procguard", "ui")
        if os.path.isdir(cand):
            return cand
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui")


UI_DIR = _resolve_ui_dir()

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
}


class ProcGuardServer:
    """Runs background scanning loop + localhost HTTP server."""

    def __init__(
        self,
        scan_interval: float = 2.0,
        on_snapshot: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> None:
        self.scanner = ProcessScanner()
        self.scan_interval = scan_interval
        self.on_snapshot = on_snapshot
        self.api_token = secrets.token_hex(16)
        self._stop_event = threading.Event()
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._server_thread: Optional[threading.Thread] = None
        self._scan_thread: Optional[threading.Thread] = None
        self.port: int = 0

    def _scan_loop(self) -> None:
        # Short initial delay so cpu_percent deltas are meaningful
        time.sleep(0.35)
        while not self._stop_event.is_set():
            try:
                snap = self.scanner.scan()
                if self.on_snapshot:
                    self.on_snapshot(snap)
            except Exception:
                pass
            self._stop_event.wait(self.scan_interval)

    def start(self) -> int:
        server_ref = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return  # Silence console access logs

            def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def _read_json_body(self) -> Dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length <= 0 or length > 1024 * 1024:
                    return {}
                raw = self.rfile.read(length)
                try:
                    return json.loads(raw.decode("utf-8"))
                except Exception:
                    return {}

            def _check_token(self) -> bool:
                tok = self.headers.get("X-ProcGuard-Token", "")
                return secrets.compare_digest(tok, server_ref.api_token)

            def do_GET(self) -> None:
                path = urlparse(self.path).path
                if path == "/api/snapshot":
                    snap = server_ref.scanner.get_latest()
                    self._send_json(200, snap)
                    return

                if path == "/api/health":
                    self._send_json(200, {"ok": True})
                    return

                # Static UI assets
                rel = "index.html" if path in ("/", "") else path.lstrip("/")
                if ".." in rel or "/" in rel or "\\" in rel:
                    self.send_error(403)
                    return

                file_path = os.path.join(UI_DIR, rel)
                if not os.path.isfile(file_path):
                    self.send_error(404)
                    return

                ext = os.path.splitext(file_path)[1].lower()
                ctype = CONTENT_TYPES.get(ext, "application/octet-stream")

                try:
                    with open(file_path, "rb") as f:
                        content = f.read()
                    if rel == "index.html":
                        text = content.decode("utf-8").replace(
                            "{{API_TOKEN}}", server_ref.api_token
                        )
                        content = text.encode("utf-8")
                except OSError:
                    self.send_error(500)
                    return

                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(content)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(content)

            def do_POST(self) -> None:
                path = urlparse(self.path).path
                if not self._check_token():
                    self._send_json(403, {"ok": False, "message": "无效的会话令牌"})
                    return

                body = self._read_json_body()

                if path == "/api/scan":
                    snap = server_ref.scanner.scan()
                    if server_ref.on_snapshot:
                        server_ref.on_snapshot(snap)
                    self._send_json(200, snap)
                    return

                if path == "/api/action/kill":
                    pid = int(body.get("pid", 0) or 0)
                    force = bool(body.get("force", False))
                    ok, msg = actions.terminate_process(pid, force=force)
                    self._send_json(200, {"ok": ok, "message": msg})
                    return

                if path == "/api/action/suspend":
                    pid = int(body.get("pid", 0) or 0)
                    ok, msg = actions.suspend_process(pid)
                    self._send_json(200, {"ok": ok, "message": msg})
                    return

                if path == "/api/action/resume":
                    pid = int(body.get("pid", 0) or 0)
                    ok, msg = actions.resume_process(pid)
                    self._send_json(200, {"ok": ok, "message": msg})
                    return

                if path == "/api/action/locate":
                    exe = str(body.get("exe", "") or "")
                    ok, msg = actions.open_file_location(exe)
                    self._send_json(200, {"ok": ok, "message": msg})
                    return

                if path == "/api/action/hash":
                    exe = str(body.get("exe", "") or "")
                    ok, res = actions.compute_sha256(exe)
                    self._send_json(
                        200,
                        {"ok": ok, "sha256": res if ok else "", "message": "计算完成" if ok else res},
                    )
                    return

                if path == "/api/action/virustotal":
                    exe = str(body.get("exe", "") or "")
                    ok, msg, sha = actions.open_virustotal(exe)
                    self._send_json(200, {"ok": ok, "message": msg, "sha256": sha})
                    return

                if path == "/api/action/trust":
                    exe = str(body.get("exe", "") or "")
                    trusted = bool(body.get("trusted", True))
                    ok, msg = actions.toggle_trust_path(exe, trusted)
                    if ok:
                        server_ref.scanner.scan()
                    self._send_json(200, {"ok": ok, "message": msg})
                    return

                self._send_json(404, {"ok": False, "message": "未知接口"})

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]

        self._server_thread = threading.Thread(
            target=self._httpd.serve_forever, name="ProcGuardHTTP", daemon=True
        )
        self._server_thread.start()

        self._scan_thread = threading.Thread(
            target=self._scan_loop, name="ProcGuardScanner", daemon=True
        )
        self._scan_thread.start()
        return self.port

    def stop(self) -> None:
        self._stop_event.set()
        if self._httpd:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
