# ProcGuard — Real-Time Process Monitor & Malware Inspector

<p align="center">
  <a href="README.md">中文说明</a> | <b>English Documentation</b>
</p>

<p align="center">
  A lightweight Windows desktop security monitor (native window + system tray resident) that lets you inspect real-time CPU, memory, disk, and network usage while heuristically detecting cryptominers, masquerading system processes, and suspicious outbound connections.
</p>

---

## Screenshots

### 1. Real-Time Monitoring Dashboard (Rectangular Load Meters + Process Risk Scoring)
![ProcGuard Dashboard](docs/images/dashboard-main.png)

### 2. Threat Radar (Heuristic Malware & Outbound Connection Analysis)
![ProcGuard Threat Radar](docs/images/threat-radar.png)

---

## Key Features

- **Real-Time Resource Visualization**: Large animated rectangular occupancy meters for CPU & Memory (with 25%/50%/75% reference ticks and dynamic load color transitions), live network upload/download throughput, and disk I/O.
- **Heuristic Malware Risk Engine (0–100 Score)**:
  - **Native Windows Signature Verification**: Uses `WinVerifyTrust` and Windows Security Catalog (`CryptCATAdmin*`) checks asynchronously to distinguish valid Authenticode signatures, OS catalog signatures, unsigned binaries, and tampered/untrusted signatures.
  - **System Process Masquerading & Typosquatting**: Flags core Windows binary names (`svchost.exe`, `lsass.exe`, `csrss.exe`, etc.) running outside system directories as well as lookalike names (`svch0st.exe`, `scvhost.exe`, etc.).
  - **Cryptominer & Fileless Attack Heuristics**: Detects common miner keywords, mining/backdoor ports, and obfuscated PowerShell / `mshta` / `certutil` command lines.
  - **High-Risk Directories & External Connections**: Highlights unsigned executables running from `Temp`, `Downloads`, or `Users\Public` and unsigned processes making public internet connections.
- **Live Outbound Network Monitor**: Maps active external, LAN, and listening sockets to their owning processes, highlighting high-risk ports and unsigned outbound traffic.
- **One-Click Incident Response**: Click any process to open the Inspector Drawer with **automatic SHA-256 hashing & VirusTotal lookup**, **Open File Location**, **Suspend / Resume**, **Terminate Process** (with built-in critical Windows process protection), and **Local Trust Whitelist**.
- **System Tray Resident**: Closing the window minimizes ProcGuard to the Windows notification area. The tray shield icon automatically changes color based on threat level (Green = Safe / Amber = Suspicious / Red = High Risk). Double-click to restore anytime.

---

## Quick Start

### Option 1: Download Pre-Built Executable (Recommended)
1. Download `ProcGuard-v1.0.0-win64.zip` or `ProcGuard.exe` from the **Releases** page.
2. Double-click `ProcGuard.exe` to launch (no Python installation required).
3. For complete visibility into system service paths and command lines, right-click and choose **"Run as administrator"**.
4. Optional CLI flag: `ProcGuard.exe --tray` starts minimized directly in the system tray.

### Option 2: Run from Source / Build Yourself
```powershell
# 1. Create virtual environment and install dependencies
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 2. Run directly
.\.venv\Scripts\python.exe main.py

# 3. Build single-file EXE (requires pyinstaller)
.\.venv\Scripts\python.exe -m pip install pyinstaller
.\.venv\Scripts\pyinstaller.exe --noconfirm ProcGuard.spec
```
The compiled binary will be generated at `dist\ProcGuard.exe`.

---

## Important Precautions & Notes

1. **Heuristic Scores Are Indicators — Verify Before Terminating**
   - Risk scores combine signature status, directory, command line, resource usage, and network activity. Legitimate open-source tools, portable apps, or locally compiled binaries may lack a digital signature and appear as *Low* or *Medium* risk.
   - **Recommended workflow**: Click the process → inspect its executable path and command line → click **"VirusTotal 查毒"** to check its SHA-256 hash → if you trust the software, add it to the **Local Trust Whitelist**.
2. **Administrator Privileges**
   - When launched as a standard user, Windows restricts reading the executable path and command line of elevated/system processes. Running as Administrator unlocks full inspection.
3. **Antivirus False Positives**
   - Because `ProcGuard.exe` is bundled with PyInstaller and inspects running processes and network sockets, some antivirus engines may occasionally flag it heuristically. All source code is open in this repository so you can audit and compile it yourself.
4. **Protected Windows System Processes**
   - ProcGuard blocks terminating critical OS processes (`System`, `csrss.exe`, `lsass.exe`, `smss.exe`, `wininit.exe`, `winlogon.exe`, `services.exe`, `dwm.exe`, etc.) to prevent accidental crashes or BSODs.
5. **Privacy & Local-Only Architecture**
   - ProcGuard runs 100% locally and **never uploads files or telemetry**. VirusTotal is only opened in your default browser with the file's SHA-256 hash when you explicitly click the button.
   - The embedded API binds strictly to `127.0.0.1` and enforces a per-session random `X-ProcGuard-Token` header against local CSRF.
6. **Whitelist Storage Location**
   - When running as a standalone `.exe`, your trust whitelist is saved to `trusted_paths.json` next to `ProcGuard.exe` (falling back to `%LOCALAPPDATA%\ProcGuard\trusted_paths.json` if the folder is read-only).

---

## License
Released under the [MIT License](LICENSE).
