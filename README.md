# ProcGuard — 实时进程占用监控与恶意软件排查工具

<p align="center">
  <b>中文说明</b> | <a href="README_EN.md">English Documentation</a>
</p>

<p align="center">
  一款轻量级 Windows 桌面安全监控应用（独立窗口 + 系统托盘常驻），实时查看电脑 CPU、内存、磁盘、网络占用，并通过启发式安全引擎快速排查挖矿木马、伪装系统进程与异常公网外联。
</p>

---

## 界面预览

### 1. 实时监控主面板（大矩形负载条 + 全进程风险评分）
![ProcGuard 实时监控主面板](docs/images/dashboard-main.png)

### 2. 安全体检雷达（启发式恶意特征与外联排查）
![ProcGuard 安全体检雷达](docs/images/threat-radar.png)

---

## 核心功能

- **直观实时资源监控**：大矩形 CPU / 内存实时占用条（带 25%/50%/75% 刻度与动态负载变色）、实时网络上传/下载速率与磁盘读写监控。
- **恶意软件启发式风险评分（0–100 分）**：
  - **Windows 原生数字签名校验**：调用 `WinVerifyTrust` 与系统安全目录（Catalog）异步校验，精准区分有效数字签名、系统目录签名、无签名与签名无效/被篡改。
  - **系统进程伪装与仿冒检测**：识别位于非系统目录的 `svchost.exe`、`lsass.exe`、`csrss.exe` 等进程，以及 `svch0st.exe`、`scvhost.exe` 等仿冒进程名。
  - **挖矿与无文件攻击特征**：匹配常见挖矿关键词、矿池/后门高危端口，以及 PowerShell / mshta / certutil 的编码隐藏执行命令行。
  - **高危目录与异常外联识别**：标记在 `Temp`、`Downloads`、`Users\Public` 等目录运行的未签名程序及无签名公网外联进程。
- **实时网络外联追踪**：按进程列出全部公网外联、局域网与监听连接，高亮高危端口与无签名外联。
- **一键快捷处置**：点击任意进程打开右侧排查抽屉，支持 **自动计算 SHA-256 并跳转 VirusTotal 查毒**、**打开文件位置**、**暂停/恢复进程**、**结束进程**（内置系统关键进程防误杀保护）以及 **本地信任白名单**。
- **系统托盘常驻**：关闭窗口自动最小化到右下角系统托盘，托盘盾牌图标随风险等级自动变色（绿=正常 / 黄=可疑 / 红=高危），双击随时呼出。

---

## 快速开始

### 方式一：直接下载预编译单文件（推荐）
1. 前往本仓库右侧的 **Releases** 页面下载 `ProcGuard-v1.0.0-win64.zip` 或 `ProcGuard.exe`。
2. 双击 `ProcGuard.exe` 即可启动（无需安装 Python）。
3. 如需完整读取所有系统级进程的路径与启动命令行，建议右键选择 **「以管理员身份运行」**。
4. 支持命令行参数 `ProcGuard.exe --tray`（启动后直接最小化至托盘，适合加入开机自启）。

### 方式二：从源码运行 / 自行打包 EXE
```powershell
# 1. 创建虚拟环境并安装依赖
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 2. 直接运行
.\.venv\Scripts\python.exe main.py

# 3. 打包为单文件 EXE（需先安装 pyinstaller）
.\.venv\Scripts\python.exe -m pip install pyinstaller
.\.venv\Scripts\pyinstaller.exe --noconfirm ProcGuard.spec
```
打包产物位于 `dist\ProcGuard.exe`。

---

## 使用时的注意事项（必读）

1. **启发式评分仅供参考，切勿盲目结束未知进程**
   - 风险评分基于数字签名、路径、外联与行为特征综合计算。部分开源工具、绿色便携软件、开发者自编译程序可能没有数字签名而被标记为「注意 / 可疑」。
   - **正确排查流程**：点击该进程 → 查看可执行文件路径与命令行 → 点击 **「VirusTotal 查毒」** 核验文件 SHA-256 → 确认属于自己的正常软件后，可点击 **「加入本地信任白名单」**。
2. **管理员权限与可见范围**
   - 普通用户权限启动时，部分高权限系统服务进程的「可执行路径」和「命令行」可能受 Windows 权限保护无法读取。右键 **以管理员身份运行** 可获得最完整的检测视图。
3. **杀毒软件误报说明**
   - 本工具使用 PyInstaller 打包为单文件 `.exe` 且包含读取进程/网络信息的系统调用，极少数杀毒软件（如 Windows Defender）可能会产生启发式误报。
   - 如遇拦截，可自行核对本仓库全部开源代码并按上方步骤从源码自行打包编译。
4. **关键系统进程保护**
   - 程序内置了对 `System`、`csrss.exe`、`lsass.exe`、`smss.exe`、`wininit.exe`、`winlogon.exe`、`services.exe`、`dwm.exe` 等 Windows 核心进程的防误杀保护，避免误操作导致系统蓝屏或注销。
5. **隐私与本地安全**
   - ProcGuard 为纯本地监控工具，**不会主动上传任何进程数据或文件**（仅在你主动点击「VirusTotal 查毒」时在浏览器打开对应 SHA-256 的查询链接）。
   - 本地界面服务仅绑定 `127.0.0.1` 回环地址，并启用每次启动随机生成的 `X-ProcGuard-Token` 校验，防止外部网页跨站调用。
6. **白名单文件保存位置**
   - 单文件 EXE 运行时，信任白名单默认保存在 `ProcGuard.exe` 同级目录的 `trusted_paths.json` 中；若程序所在目录只读，则自动回退保存至 `%LOCALAPPDATA%\ProcGuard\trusted_paths.json`。

---

## 开源协议
本项目基于 [MIT License](LICENSE) 开源。
