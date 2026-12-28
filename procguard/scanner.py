"""Real-time Windows process, network, and malware heuristic scanner."""

from __future__ import annotations

from collections import deque
import datetime
import ipaddress
import os
import re
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

import psutil

from .actions import load_trusted_paths
from .wintrust import verify_file_signature

# System binaries that must live in Windows system directories
SYSTEM_BINARY_DIRS: Dict[str, Tuple[str, ...]] = {
    "svchost.exe": (r"\windows\system32", r"\windows\syswow64"),
    "lsass.exe": (r"\windows\system32",),
    "csrss.exe": (r"\windows\system32",),
    "smss.exe": (r"\windows\system32",),
    "services.exe": (r"\windows\system32",),
    "wininit.exe": (r"\windows\system32",),
    "winlogon.exe": (r"\windows\system32",),
    "explorer.exe": (r"\windows", r"\windows\syswow64"),
    "taskhostw.exe": (r"\windows\system32",),
    "dwm.exe": (r"\windows\system32",),
    "spoolsv.exe": (r"\windows\system32",),
    "rundll32.exe": (r"\windows\system32", r"\windows\syswow64"),
    "conhost.exe": (r"\windows\system32",),
    "dllhost.exe": (r"\windows\system32", r"\windows\syswow64"),
    "sihost.exe": (r"\windows\system32",),
    "runtimebroker.exe": (r"\windows\system32",),
    "searchindexer.exe": (r"\windows\system32",),
    "wmiprvse.exe": (r"\windows\system32\wbem", r"\windows\syswow64\wbem"),
}

# Common typosquatting / lookalike names used by malware
TYPOSQUAT_NAMES: Set[str] = {
    "svch0st.exe",
    "scvhost.exe",
    "svhost.exe",
    "svchosts.exe",
    "svchost32.exe",
    "svchost64.exe",
    "lsas.exe",
    "lssas.exe",
    "lsasss.exe",
    "csrs.exe",
    "cssrs.exe",
    "crss.exe",
    "expl0rer.exe",
    "expiorer.exe",
    "explorerr.exe",
    "taskh0st.exe",
    "taskhost32.exe",
    "winlog0n.exe",
    "winloggon.exe",
    "smsss.exe",
    "servicess.exe",
    "spoolsrv.exe",
}

MINER_PATTERNS = re.compile(
    r"(xmrig|stratum\+tcp|stratum\+ssl|cryptonight|randomx|ethminer|t-rex|"
    r"nbminer|gminer|lolminer|phoenixminer|cgminer|bfgminer|cpuminer|minerd|"
    r"--donate-level|kawpow|moneroocean|nicehash|kryptex|unmineable|rx/0|"
    r"pool\.supportxmr|nanopool|f2pool|2miners)",
    re.IGNORECASE,
)

LOLBIN_NAMES: Set[str] = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "msiexec.exe",
}

SUSPICIOUS_CLI_PATTERNS = re.compile(
    r"(-enc\b|-encodedcommand\b|frombase64string|downloadstring|"
    r"invoke-expression|\biex\s*\(|-windowstyle\s+hidden|-w\s+hidden|"
    r"-ep\s+bypass|-executionpolicy\s+bypass|-urlcache|-split\s+-f|"
    r"mshta\s+https?://|regsvr32.*/i:http|scrobj\.dll)",
    re.IGNORECASE,
)

SUSPICIOUS_PORTS: Set[int] = {
    1337,
    3333,
    4444,
    5555,
    6666,
    6667,
    7777,
    8888,
    9050,
    9999,
    14433,
    14444,
    31337,
}

TEMP_PATH_MARKERS = (
    r"\appdata\local\temp\\",
    r"\windows\temp\\",
    r"\temp\\",
    r"\tmp\\",
    r"\users\public\\",
    r"\$recycle.bin\\",
    r"\downloads\\",
)

SAFE_INSTALL_MARKERS = (
    r"\program files\\",
    r"\program files (x86)\\",
    r"\windows\\system32\\",
    r"\windows\\syswow64\\",
    r"\windows\\systemapps\\",
    r"\windows\\immersivecontrolpanel\\",
)


def _classify_ip(ip_str: str) -> str:
    if not ip_str:
        return "none"
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_loopback or ip.is_unspecified:
            return "loopback"
        if ip.is_private or ip.is_link_local or ip.is_multicast:
            return "lan"
        return "external"
    except ValueError:
        return "unknown"


def _format_time(ts: float) -> str:
    if not ts:
        return "-"
    try:
        return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return "-"


class ProcessScanner:
    """Thread-safe real-time system, process, and network scanner."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proc_cache: Dict[Tuple[int, float], psutil.Process] = {}
        self._meta_cache: Dict[Tuple[int, float], Tuple[str, str, str]] = {}
        self._cpu_count = max(1, psutil.cpu_count(logical=True) or 1)
        self._last_net = psutil.net_io_counters()
        self._last_disk = psutil.disk_io_counters()
        self._last_ts = time.monotonic()

        # History for sparklines (last 60 ticks)
        self._history_cpu: Deque[float] = deque(maxlen=60)
        self._history_mem: Deque[float] = deque(maxlen=60)
        self._history_net_up: Deque[float] = deque(maxlen=60)
        self._history_net_down: Deque[float] = deque(maxlen=60)

        # Latest snapshot cache
        self._latest_snapshot: Optional[Dict[str, Any]] = None

        # Prime cpu_percent counters once so the very first real scan has deltas
        psutil.cpu_percent(interval=None)
        for p in psutil.process_iter(["pid", "create_time"]):
            try:
                ct = p.info.get("create_time") or 0.0
                p.cpu_percent(interval=None)
                self._proc_cache[(p.pid, ct)] = p
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

    def _collect_connections(self) -> Tuple[Dict[int, List[Dict[str, Any]]], List[Dict[str, Any]]]:
        by_pid: Dict[int, List[Dict[str, Any]]] = {}
        all_conns: List[Dict[str, Any]] = []
        try:
            conns = psutil.net_connections(kind="inet")
        except Exception:
            return by_pid, all_conns

        for c in conns:
            pid = c.pid or 0
            laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "-"
            r_ip = c.raddr.ip if c.raddr else ""
            r_port = c.raddr.port if c.raddr else 0
            raddr = f"{r_ip}:{r_port}" if c.raddr else "-"
            scope = _classify_ip(r_ip) if r_ip else "listen"
            proto = "TCP" if c.type == 1 else "UDP"
            item = {
                "pid": pid,
                "proto": proto,
                "local": laddr,
                "remote": raddr,
                "remote_ip": r_ip,
                "remote_port": r_port,
                "status": c.status or "-",
                "scope": scope,
                "suspicious_port": r_port in SUSPICIOUS_PORTS if r_port else False,
            }
            by_pid.setdefault(pid, []).append(item)
            all_conns.append(item)
        return by_pid, all_conns

    def _evaluate_risk(
        self,
        name: str,
        exe: str,
        cmdline: str,
        cpu_pct: float,
        mem_mb: float,
        sig_status: str,
        conns: List[Dict[str, Any]],
        trusted_paths: Set[str],
    ) -> Tuple[int, str, List[Dict[str, Any]], bool]:
        """Return (score, level, reasons, is_trusted)."""
        exe_norm = os.path.normcase(os.path.abspath(exe)) if exe else ""
        if exe_norm and exe_norm in trusted_paths:
            return (
                0,
                "safe",
                [{"tag": "已信任", "detail": "该路径已被你加入本地信任白名单", "weight": 0}],
                True,
            )

        name_l = (name or "").lower()
        exe_l = (exe or "").lower()
        cmd_l = (cmdline or "").lower()
        reasons: List[Dict[str, Any]] = []
        score = 0

        # 1. Typosquatting system process name
        if name_l in TYPOSQUAT_NAMES:
            score += 55
            reasons.append(
                {
                    "tag": "仿冒系统名",
                    "detail": f"进程名 {name} 高度疑似仿冒 Windows 系统进程",
                    "weight": 55,
                }
            )

        # 2. System process masquerading (wrong directory)
        if name_l in SYSTEM_BINARY_DIRS and exe_l:
            expected_dirs = SYSTEM_BINARY_DIRS[name_l]
            dir_l = os.path.dirname(exe_l)
            if not any(dir_l.endswith(d) for d in expected_dirs):
                score += 60
                reasons.append(
                    {
                        "tag": "系统进程伪装",
                        "detail": f"{name} 位于非系统目录 ({exe})",
                        "weight": 60,
                    }
                )

        # 3. Cryptominer signatures
        miner_hit = MINER_PATTERNS.search(name_l) or MINER_PATTERNS.search(cmd_l) or MINER_PATTERNS.search(exe_l)
        if miner_hit:
            score += 65
            reasons.append(
                {
                    "tag": "疑似挖矿特征",
                    "detail": f"命中挖矿特征关键词: {miner_hit.group(0)}",
                    "weight": 65,
                }
            )

        # 4. Suspicious CLI / Living-off-the-land obfuscation
        cli_hit = SUSPICIOUS_CLI_PATTERNS.search(cmd_l)
        if cli_hit:
            score += 42
            reasons.append(
                {
                    "tag": "可疑命令行",
                    "detail": f"命令行包含隐藏/编码/远程下载执行特征: {cli_hit.group(0)}",
                    "weight": 42,
                }
            )

        # 5. Executable path checks
        in_temp = any(m in exe_l for m in TEMP_PATH_MARKERS) if exe_l else False
        in_safe_install = any(m in exe_l for m in SAFE_INSTALL_MARKERS) if exe_l else False
        if in_temp:
            w = 12 if sig_status in ("signed", "signed_catalog") else 30
            score += w
            reasons.append(
                {
                    "tag": "临时/高危目录",
                    "detail": "程序在 Temp / Downloads / Public 等高风险目录运行",
                    "weight": w,
                }
            )

        # 6. Digital signature check
        if sig_status == "untrusted":
            score += 38
            reasons.append(
                {
                    "tag": "签名无效",
                    "detail": "数字签名校验失败或证书不受信任，可能被篡改",
                    "weight": 38,
                }
            )
        elif sig_status == "unsigned" and exe_l:
            w = 8 if in_safe_install else 18
            score += w
            reasons.append(
                {
                    "tag": "无数字签名",
                    "detail": "可执行文件未包含有效的 Authenticode 数字签名",
                    "weight": w,
                }
            )

        # 7. Network connections analysis
        ext_conns = [c for c in conns if c["scope"] == "external"]
        sus_port_conns = [c for c in ext_conns if c["suspicious_port"]]
        if sus_port_conns:
            ports = sorted({c["remote_port"] for c in sus_port_conns})
            score += 40
            reasons.append(
                {
                    "tag": "高危外联端口",
                    "detail": f"连接了常见矿池/木马端口: {', '.join(map(str, ports))}",
                    "weight": 40,
                }
            )

        if ext_conns:
            if name_l in LOLBIN_NAMES:
                score += 26
                reasons.append(
                    {
                        "tag": "系统工具外联",
                        "detail": f"{name} 正在建立 {len(ext_conns)} 条公网外联连接",
                        "weight": 26,
                    }
                )
            elif sig_status in ("unsigned", "untrusted"):
                score += 20
                reasons.append(
                    {
                        "tag": "无签名外联",
                        "detail": f"无有效签名程序正在连接 {len(ext_conns)} 个公网地址",
                        "weight": 20,
                    }
                )

        # 8. High resource usage heuristic
        if cpu_pct >= 30.0 and (sig_status in ("unsigned", "untrusted") or in_temp):
            score += 22
            reasons.append(
                {
                    "tag": "异常高CPU占用",
                    "detail": f"未签名/可疑路径进程持续占用 {cpu_pct:.1f}% CPU",
                    "weight": 22,
                }
            )
        elif cpu_pct >= 65.0 and name_l not in ("system idle process",):
            score += 12
            reasons.append(
                {
                    "tag": "极高CPU占用",
                    "detail": f"当前 CPU 占用高达 {cpu_pct:.1f}%，建议核查是否为预期任务",
                    "weight": 12,
                }
            )

        score = min(100, score)
        if score >= 60:
            level = "high"
        elif score >= 35:
            level = "medium"
        elif score >= 18:
            level = "low"
        else:
            level = "safe"

        return score, level, reasons, False

    def scan(self) -> Dict[str, Any]:
        with self._lock:
            now = time.monotonic()
            dt = max(0.2, now - self._last_ts)

            # System-level metrics
            sys_cpu = psutil.cpu_percent(interval=None)
            vm = psutil.virtual_memory()
            net_now = psutil.net_io_counters()
            disk_now = psutil.disk_io_counters()

            net_up_bps = max(0.0, (net_now.bytes_sent - self._last_net.bytes_sent) / dt)
            net_down_bps = max(0.0, (net_now.bytes_recv - self._last_net.bytes_recv) / dt)
            disk_read_bps = max(0.0, (disk_now.read_bytes - self._last_disk.read_bytes) / dt) if disk_now and self._last_disk else 0.0
            disk_write_bps = max(0.0, (disk_now.write_bytes - self._last_disk.write_bytes) / dt) if disk_now and self._last_disk else 0.0

            self._last_net = net_now
            self._last_disk = disk_now
            self._last_ts = now

            self._history_cpu.append(round(sys_cpu, 1))
            self._history_mem.append(round(vm.percent, 1))
            self._history_net_up.append(round(net_up_bps / 1024.0, 1))
            self._history_net_down.append(round(net_down_bps / 1024.0, 1))

            conns_by_pid, all_conns = self._collect_connections()
            trusted_paths = load_trusted_paths()

            # Build PID -> name map for parent lookup
            pid_names: Dict[int, str] = {}
            alive_keys: Set[Tuple[int, float]] = set()
            raw_procs: List[Tuple[psutil.Process, Dict[str, Any]]] = []

            for p in psutil.process_iter(
                ["pid", "ppid", "name", "status", "create_time", "num_threads", "memory_info"]
            ):
                try:
                    info = p.info
                    pid = info["pid"]
                    if pid == 0:
                        continue
                    ct = info.get("create_time") or 0.0
                    key = (pid, ct)
                    alive_keys.add(key)

                    cached_p = self._proc_cache.get(key)
                    if cached_p is None:
                        p.cpu_percent(interval=None)
                        self._proc_cache[key] = p
                        cached_p = p

                    pid_names[pid] = info.get("name") or f"PID {pid}"
                    raw_procs.append((cached_p, info))
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue

            # Prune dead processes from cache
            for old_key in list(self._proc_cache.keys()):
                if old_key not in alive_keys:
                    self._proc_cache.pop(old_key, None)
                    self._meta_cache.pop(old_key, None)

            processes: List[Dict[str, Any]] = []
            high_count = 0
            medium_count = 0
            unsigned_count = 0

            for cached_p, info in raw_procs:
                pid = info["pid"]
                name = info.get("name") or "Unknown"
                ppid = info.get("ppid") or 0
                status = info.get("status") or "unknown"
                threads = info.get("num_threads") or 0
                ct = info.get("create_time") or 0.0

                try:
                    raw_cpu = cached_p.cpu_percent(interval=None)
                    cpu_pct = min(100.0, round(raw_cpu / self._cpu_count, 1))
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    cpu_pct = 0.0

                mem_info = info.get("memory_info")
                mem_mb = round((mem_info.rss / (1024 * 1024)), 1) if mem_info else 0.0
                mem_pct = round((mem_info.rss / vm.total) * 100.0, 2) if mem_info and vm.total else 0.0

                key = (pid, ct)
                cached_meta = self._meta_cache.get(key)
                if cached_meta is not None:
                    exe, cmdline, user = cached_meta
                else:
                    try:
                        exe = cached_p.exe() or ""
                    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                        exe = ""

                    try:
                        cmdline_list = cached_p.cmdline()
                        cmdline = " ".join(cmdline_list) if cmdline_list else ""
                    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                        cmdline = ""

                    try:
                        user = cached_p.username() or "-"
                    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                        user = "-"

                    self._meta_cache[key] = (exe, cmdline, user)

                if pid == 4 or name.lower() in ("system", "registry", "memory compression"):
                    sig_status, sig_label = ("signed_catalog", "Windows 内核")
                else:
                    sig_status, sig_label = verify_file_signature(exe, non_blocking=True)

                if sig_status in ("unsigned", "untrusted"):
                    unsigned_count += 1

                p_conns = conns_by_pid.get(pid, [])
                ext_count = sum(1 for c in p_conns if c["scope"] == "external")

                risk_score, risk_level, reasons, is_trusted = self._evaluate_risk(
                    name=name,
                    exe=exe,
                    cmdline=cmdline,
                    cpu_pct=cpu_pct,
                    mem_mb=mem_mb,
                    sig_status=sig_status,
                    conns=p_conns,
                    trusted_paths=trusted_paths,
                )

                if risk_level == "high":
                    high_count += 1
                elif risk_level == "medium":
                    medium_count += 1

                processes.append(
                    {
                        "pid": pid,
                        "ppid": ppid,
                        "parent_name": pid_names.get(ppid, "-"),
                        "name": name,
                        "user": user,
                        "status": status,
                        "threads": threads,
                        "cpu": cpu_pct,
                        "mem_mb": mem_mb,
                        "mem_pct": mem_pct,
                        "exe": exe,
                        "cmdline": cmdline,
                        "create_time": _format_time(ct),
                        "sig_status": sig_status,
                        "sig_label": sig_label,
                        "risk_score": risk_score,
                        "risk_level": risk_level,
                        "reasons": reasons,
                        "trusted": is_trusted,
                        "conn_count": len(p_conns),
                        "ext_conn_count": ext_count,
                        "connections": p_conns,
                    }
                )

            # Enrich global connections list with process name & risk
            proc_map = {p["pid"]: p for p in processes}
            enriched_conns: List[Dict[str, Any]] = []
            for c in all_conns:
                p_obj = proc_map.get(c["pid"])
                enriched_conns.append(
                    {
                        **c,
                        "proc_name": p_obj["name"] if p_obj else f"PID {c['pid']}",
                        "risk_level": p_obj["risk_level"] if p_obj else "safe",
                        "risk_score": p_obj["risk_score"] if p_obj else 0,
                        "sig_label": p_obj["sig_label"] if p_obj else "-",
                        "exe": p_obj["exe"] if p_obj else "",
                    }
                )

            # Default sort: risk_score desc, then cpu desc
            processes.sort(key=lambda x: (-x["risk_score"], -x["cpu"], -x["mem_mb"]))
            enriched_conns.sort(
                key=lambda x: (
                    0 if x["suspicious_port"] else (1 if x["scope"] == "external" else 2),
                    -x["risk_score"],
                    x["proc_name"].lower(),
                )
            )

            snapshot = {
                "timestamp": datetime.datetime.now().strftime("%H:%M:%S"),
                "system": {
                    "cpu_percent": round(sys_cpu, 1),
                    "cpu_cores": self._cpu_count,
                    "mem_percent": round(vm.percent, 1),
                    "mem_used_gb": round(vm.used / (1024**3), 2),
                    "mem_total_gb": round(vm.total / (1024**3), 2),
                    "net_up_kbps": round(net_up_bps / 1024.0, 1),
                    "net_down_kbps": round(net_down_bps / 1024.0, 1),
                    "disk_read_mbps": round(disk_read_bps / (1024 * 1024), 2),
                    "disk_write_mbps": round(disk_write_bps / (1024 * 1024), 2),
                    "process_count": len(processes),
                    "high_risk_count": high_count,
                    "medium_risk_count": medium_count,
                    "unsigned_count": unsigned_count,
                    "external_conn_count": sum(1 for c in enriched_conns if c["scope"] == "external"),
                    "history": {
                        "cpu": list(self._history_cpu),
                        "mem": list(self._history_mem),
                        "net_up": list(self._history_net_up),
                        "net_down": list(self._history_net_down),
                    },
                },
                "processes": processes,
                "connections": enriched_conns,
            }
            self._latest_snapshot = snapshot
            return snapshot

    def get_latest(self) -> Dict[str, Any]:
        if self._latest_snapshot is None:
            return self.scan()
        return self._latest_snapshot
