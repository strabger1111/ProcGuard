"""Quick response actions for process inspection and remediation."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import threading
import webbrowser
from typing import Dict, Set, Tuple

import psutil

# Critical Windows processes that should never be killed accidentally
PROTECTED_PROCESS_NAMES: Set[str] = {
    "system",
    "system idle process",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "memory compression",
}

_HASH_CACHE: Dict[Tuple[str, int, int], str] = {}
_HASH_LOCK = threading.Lock()

def _resolve_trust_file() -> str:
    if getattr(sys, "frozen", False):
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        cand = os.path.join(exe_dir, "trusted_paths.json")
        try:
            # Verify directory is writable; otherwise fall back to LocalAppData
            test_path = os.path.join(exe_dir, ".pg_write_test")
            with open(test_path, "w", encoding="utf-8") as f:
                f.write("")
            os.remove(test_path)
            return cand
        except OSError:
            app_dir = os.path.join(
                os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),
                "ProcGuard",
            )
            os.makedirs(app_dir, exist_ok=True)
            return os.path.join(app_dir, "trusted_paths.json")
    return os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "trusted_paths.json",
    )


_TRUST_FILE = _resolve_trust_file()
_TRUST_LOCK = threading.Lock()


def load_trusted_paths() -> Set[str]:
    with _TRUST_LOCK:
        if not os.path.isfile(_TRUST_FILE):
            return set()
        try:
            with open(_TRUST_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                return {os.path.normcase(p) for p in data if isinstance(p, str)}
        except Exception:
            pass
        return set()


def save_trusted_paths(paths: Set[str]) -> None:
    with _TRUST_LOCK:
        try:
            with open(_TRUST_FILE, "w", encoding="utf-8") as f:
                json.dump(sorted(paths), f, ensure_ascii=False, indent=2)
        except Exception:
            pass


def toggle_trust_path(exe_path: str, trusted: bool) -> Tuple[bool, str]:
    if not exe_path:
        return False, "该进程没有可读的可执行文件路径"
    norm = os.path.normcase(os.path.abspath(exe_path))
    paths = load_trusted_paths()
    if trusted:
        paths.add(norm)
        save_trusted_paths(paths)
        return True, "已加入本地信任白名单"
    else:
        paths.discard(norm)
        save_trusted_paths(paths)
        return True, "已移出信任白名单"


def compute_sha256(path: str) -> Tuple[bool, str]:
    if not path or not os.path.isfile(path):
        return False, "无法读取可执行文件"
    try:
        st = os.stat(path)
        key = (os.path.normcase(os.path.abspath(path)), st.st_mtime_ns, st.st_size)
    except OSError as e:
        return False, f"文件访问失败: {e}"

    with _HASH_LOCK:
        if key in _HASH_CACHE:
            return True, _HASH_CACHE[key]

    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
        digest = h.hexdigest()
    except OSError as e:
        return False, f"计算哈希失败: {e}"

    with _HASH_LOCK:
        if len(_HASH_CACHE) > 2048:
            _HASH_CACHE.clear()
        _HASH_CACHE[key] = digest
    return True, digest


def open_file_location(path: str) -> Tuple[bool, str]:
    if not path or not os.path.exists(path):
        return False, "文件不存在或无权限访问"
    try:
        subprocess.Popen(["explorer.exe", f"/select,{os.path.normpath(path)}"])
        return True, "已在资源管理器中定位文件"
    except Exception as e:
        return False, f"打开文件位置失败: {e}"


def open_virustotal(path: str) -> Tuple[bool, str, str]:
    ok, res = compute_sha256(path)
    if not ok:
        return False, res, ""
    url = f"https://www.virustotal.com/gui/file/{res}"
    try:
        webbrowser.open(url)
        return True, "已在浏览器打开 VirusTotal 查毒页面", res
    except Exception as e:
        return False, f"打开浏览器失败: {e}", res


def _is_protected(proc: psutil.Process) -> bool:
    if proc.pid in (0, 4, os.getpid()):
        return True
    try:
        name = (proc.name() or "").lower()
    except Exception:
        name = ""
    return name in PROTECTED_PROCESS_NAMES


def terminate_process(pid: int, force: bool = False) -> Tuple[bool, str]:
    if pid in (0, 4):
        return False, "禁止结束系统核心进程"
    if pid == os.getpid():
        return False, "不能在此处结束 ProcGuard 自身"
    try:
        proc = psutil.Process(pid)
        if _is_protected(proc):
            return False, f"安全保护：禁止结束关键系统进程 ({proc.name()})"
        if force:
            proc.kill()
        else:
            proc.terminate()
            try:
                proc.wait(timeout=1.5)
            except psutil.TimeoutExpired:
                proc.kill()
        return True, f"已结束进程 PID {pid}"
    except psutil.NoSuchProcess:
        return True, f"进程 PID {pid} 已退出"
    except psutil.AccessDenied:
        return False, "权限不足（请尝试以管理员身份运行 ProcGuard）"
    except Exception as e:
        return False, f"结束进程失败: {e}"


def suspend_process(pid: int) -> Tuple[bool, str]:
    try:
        proc = psutil.Process(pid)
        if _is_protected(proc):
            return False, f"安全保护：禁止暂停关键系统进程 ({proc.name()})"
        proc.suspend()
        return True, f"已暂停进程 PID {pid}"
    except psutil.NoSuchProcess:
        return False, f"进程 PID {pid} 不存在"
    except psutil.AccessDenied:
        return False, "权限不足，无法暂停该进程"
    except Exception as e:
        return False, f"暂停失败: {e}"


def resume_process(pid: int) -> Tuple[bool, str]:
    try:
        proc = psutil.Process(pid)
        proc.resume()
        return True, f"已恢复进程 PID {pid}"
    except psutil.NoSuchProcess:
        return False, f"进程 PID {pid} 不存在"
    except psutil.AccessDenied:
        return False, "权限不足，无法恢复该进程"
    except Exception as e:
        return False, f"恢复失败: {e}"
