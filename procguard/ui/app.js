(() => {
  const API_TOKEN = document.querySelector('meta[name="pg-token"]')?.content || "";

  const state = {
    snapshot: null,
    paused: false,
    activeTab: "processes",
    procFilter: "all",
    procSearch: "",
    sortKey: "risk_score",
    sortDir: -1,
    netFilter: "external",
    netSearch: "",
    selectedPid: null,
    currentHash: "",
    tweenValues: {},
  };

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  /* Smooth RAF Number Tweening */
  function tweenNumber(key, target, duration, onUpdate) {
    const startVal = state.tweenValues[key] ?? target;
    if (Math.abs(target - startVal) < 0.05) {
      state.tweenValues[key] = target;
      onUpdate(target);
      return;
    }
    const startTime = performance.now();
    const token = Symbol();
    state.tweenValues[`${key}_tok`] = token;

    function step(now) {
      if (state.tweenValues[`${key}_tok`] !== token) return;
      const t = Math.min(1, (now - startTime) / duration);
      // easeOutQuart
      const eased = 1 - Math.pow(1 - t, 4);
      const val = startVal + (target - startVal) * eased;
      state.tweenValues[key] = val;
      onUpdate(val);
      if (t < 1) requestAnimationFrame(step);
      else state.tweenValues[key] = target;
    }
    requestAnimationFrame(step);
  }

  /* Top Laser Scan Pulse */
  function triggerScanBeam() {
    const beam = $("scanBeam");
    if (!beam) return;
    beam.classList.remove("pulse");
    void beam.offsetWidth;
    beam.classList.add("pulse");
  }

  /* Sliding Tab Glider */
  function updateTabGlider() {
    const glider = $("tabGlider");
    const activeBtn = document.querySelector(".tab.active");
    const container = $("tabsContainer");
    if (!glider || !activeBtn || !container) return;
    const cRect = container.getBoundingClientRect();
    const bRect = activeBtn.getBoundingClientRect();
    glider.style.width = `${bRect.width}px`;
    glider.style.transform = `translateX(${bRect.left - cRect.left - 3}px)`;
  }

  function showToast(msg, ok = true) {
    const el = document.createElement("div");
    el.className = `toast ${ok ? "ok" : "err"}`;
    el.textContent = msg;
    $("toastContainer").appendChild(el);
    setTimeout(() => {
      el.classList.add("out");
      setTimeout(() => el.remove(), 260);
    }, 3200);
  }

  async function apiPost(url, payload = {}) {
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-ProcGuard-Token": API_TOKEN,
      },
      body: JSON.stringify(payload),
    });
    return await res.json();
  }

  /* HiDPI Smooth Bezier Gradient Sparkline with Glowing Tip */
  function drawSparkline(canvasId, data, strokeColor, fillTop, fixedMax = 100) {
    const canvas = $(canvasId);
    if (!canvas || !data || data.length < 2) return;

    const dpr = window.devicePixelRatio || 1;
    const cssW = canvas.clientWidth || 96;
    const cssH = canvas.clientHeight || 32;
    if (canvas.width !== Math.round(cssW * dpr) || canvas.height !== Math.round(cssH * dpr)) {
      canvas.width = Math.round(cssW * dpr);
      canvas.height = Math.round(cssH * dpr);
    }

    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cssW, cssH);

    const max = fixedMax ? Math.max(fixedMax, ...data) : Math.max(10, ...data) * 1.15;
    const padY = 4;
    const padX = 4;
    const plotW = cssW - padX * 2;
    const plotH = cssH - padY * 2;

    const pts = data.map((v, i) => ({
      x: padX + (i / (data.length - 1)) * plotW,
      y: padY + plotH - (Math.min(v, max) / max) * plotH,
    }));

    ctx.beginPath();
    ctx.moveTo(pts[0].x, pts[0].y);
    for (let i = 0; i < pts.length - 1; i++) {
      const xc = (pts[i].x + pts[i + 1].x) / 2;
      const yc = (pts[i].y + pts[i + 1].y) / 2;
      ctx.quadraticCurveTo(pts[i].x, pts[i].y, xc, yc);
    }
    const last = pts[pts.length - 1];
    ctx.lineTo(last.x, last.y);

    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = 2;
    ctx.lineCap = "round";
    ctx.stroke();

    // Soft vertical gradient fill
    ctx.lineTo(last.x, cssH);
    ctx.lineTo(pts[0].x, cssH);
    ctx.closePath();
    const grad = ctx.createLinearGradient(0, 0, 0, cssH);
    grad.addColorStop(0, fillTop);
    grad.addColorStop(1, "rgba(0, 0, 0, 0)");
    ctx.fillStyle = grad;
    ctx.fill();

    // Glowing live endpoint dot
    ctx.beginPath();
    ctx.arc(last.x, last.y, 3, 0, Math.PI * 2);
    ctx.fillStyle = strokeColor;
    ctx.shadowColor = strokeColor;
    ctx.shadowBlur = 8;
    ctx.fill();
    ctx.shadowBlur = 0;
  }

  function riskBadgeHtml(level, score, trusted) {
    if (trusted) {
      return `<span class="risk-badge risk-safe">已信任</span>`;
    }
    const labels = {
      high: "高危",
      medium: "可疑",
      low: "注意",
      safe: "正常",
    };
    return `<span class="risk-badge risk-${level}">${labels[level] || "正常"} ${score}</span>`;
  }

  function formatSpeed(kbps) {
    if (kbps >= 1024) return `${(kbps / 1024).toFixed(2)} MB/s`;
    return `${kbps.toFixed(1)} KB/s`;
  }

  function renderKPIs(snap) {
    const s = snap.system;
    $("lastUpdate").textContent = snap.timestamp;
    $("kpiCpuCores").textContent = `${s.cpu_cores} 逻辑核心`;
    $("kpiMemDetail").textContent = `${s.mem_used_gb} / ${s.mem_total_gb} GB`;
    $("kpiExtConns").textContent = `公网外联: ${s.external_conn_count}`;
    $("kpiUnsigned").textContent = `无签名: ${s.unsigned_count}`;
    $("kpiDiskIo").textContent = `磁盘 R ${s.disk_read_mbps} / W ${s.disk_write_mbps} MB/s`;

    tweenNumber("cpu", s.cpu_percent, 480, (v) => {
      $("kpiCpu").textContent = `${v.toFixed(1)}%`;
    });
    tweenNumber("mem", s.mem_percent, 480, (v) => {
      $("kpiMem").textContent = `${v.toFixed(1)}%`;
    });

    // Update large rectangular occupancy meters for CPU & Memory
    const updateRectMeter = (fillId, tagId, pct, labels) => {
      const fill = $(fillId);
      const tag = $(tagId);
      const clamped = Math.max(0, Math.min(100, pct));
      if (fill) {
        fill.style.width = `${clamped.toFixed(1)}%`;
        fill.classList.remove("level-mid", "level-hot");
        if (clamped >= 85) fill.classList.add("level-hot");
        else if (clamped >= 60) fill.classList.add("level-mid");
      }
      if (tag) {
        tag.classList.remove("mid", "hot");
        if (clamped >= 85) {
          tag.classList.add("hot");
          tag.textContent = labels[2];
        } else if (clamped >= 60) {
          tag.classList.add("mid");
          tag.textContent = labels[1];
        } else {
          tag.textContent = labels[0];
        }
      }
    };

    updateRectMeter("rectCpuFill", "kpiCpuTag", s.cpu_percent, ["低负载", "中高负载", "高负载预警"]);
    updateRectMeter("rectMemFill", "kpiMemTag", s.mem_percent, ["内存充足", "占用偏高", "内存紧张"]);
    tweenNumber("netDown", s.net_down_kbps, 420, (v) => {
      $("kpiNetDown").textContent = formatSpeed(Math.max(0, v));
    });
    tweenNumber("netUp", s.net_up_kbps, 420, (v) => {
      $("kpiNetUp").textContent = formatSpeed(Math.max(0, v));
    });
    tweenNumber("procs", s.process_count, 380, (v) => {
      $("kpiProcs").textContent = Math.round(v);
    });

    const riskTotal = s.high_risk_count + s.medium_risk_count;
    tweenNumber("risk", riskTotal, 380, (v) => {
      $("kpiRiskCount").textContent = Math.round(v);
    });
    $("kpiRiskBreakdown").textContent = `高危 ${s.high_risk_count} · 可疑 ${s.medium_risk_count}`;

    const riskCard = $("kpiRiskCard");
    riskCard.classList.remove("state-safe", "state-medium", "state-high");
    if (s.high_risk_count > 0) {
      riskCard.classList.add("state-high");
      $("kpiRiskStatus").textContent = "发现高危进程";
    } else if (s.medium_risk_count > 0) {
      riskCard.classList.add("state-medium");
      $("kpiRiskStatus").textContent = "建议核查";
    } else {
      riskCard.classList.add("state-safe");
      $("kpiRiskStatus").textContent = "未发现明显异常";
    }

    $("tabProcCount").textContent = s.process_count;
    $("tabThreatCount").textContent = riskTotal;
    $("tabNetCount").textContent = snap.connections.filter((c) => c.scope === "external").length;

    const netCombined = (s.history.net_down || []).map((d, i) => d + ((s.history.net_up || [])[i] || 0));
    drawSparkline("sparkNet", netCombined, "#34d399", "rgba(52, 211, 153, 0.28)", 0);
  }

  function renderProcesses(snap) {
    const q = state.procSearch.trim().toLowerCase();
    let list = snap.processes.filter((p) => {
      if (state.procFilter === "risk" && !["high", "medium"].includes(p.risk_level)) return false;
      if (state.procFilter === "heavy" && p.cpu < 10 && p.mem_mb < 300) return false;
      if (state.procFilter === "unsigned" && !["unsigned", "untrusted"].includes(p.sig_status)) return false;
      if (state.procFilter === "external" && p.ext_conn_count <= 0) return false;
      if (q) {
        const hay = `${p.name} ${p.pid} ${p.exe} ${p.cmdline}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const key = state.sortKey;
    const dir = state.sortDir;
    list.sort((a, b) => {
      const va = a[key];
      const vb = b[key];
      if (typeof va === "string") return va.localeCompare(vb) * dir;
      if (va === vb) return b.cpu - a.cpu;
      return (va > vb ? 1 : -1) * dir;
    });

    document.querySelectorAll("#procTable th.sortable").forEach((th) => {
      th.classList.toggle("sort-active", th.dataset.sort === key);
    });

    const tbody = $("procTbody");
    if (list.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">没有符合筛选条件的进程</td></tr>`;
      return;
    }

    const rows = list.slice(0, 300).map((p) => {
      const clsList = [];
      if (p.risk_level === "high") clsList.push("row-high");
      else if (p.risk_level === "medium") clsList.push("row-medium");
      if (state.selectedPid === p.pid) clsList.push("row-selected");

      const summary = p.reasons.length
        ? p.reasons.map((r) => `[${r.tag}]`).join(" ") + (p.exe ? ` · ${p.exe}` : "")
        : (p.exe || "系统内核/无可读路径");
      const cpuHot = p.cpu >= 25 ? "hot" : "";
      const memHot = p.mem_mb >= 1024 ? "hot" : "";
      const memWidth = Math.min(100, (p.mem_pct || 0) * 3);

      return `
        <tr class="${clsList.join(" ")}" data-pid="${p.pid}">
          <td>${riskBadgeHtml(p.risk_level, p.risk_score, p.trusted)}</td>
          <td>
            <div class="proc-name">${esc(p.name)}</div>
            <div class="proc-pid">PID ${p.pid} · ${esc(p.status)}</div>
          </td>
          <td class="num">
            <div class="mini-bar-wrap">
              <span>${p.cpu.toFixed(1)}%</span>
              <div class="mini-bar"><div class="mini-bar-fill ${cpuHot}" style="width:${Math.min(100, p.cpu)}%"></div></div>
            </div>
          </td>
          <td class="num">
            <div class="mini-bar-wrap">
              <span>${p.mem_mb.toFixed(0)} MB</span>
              <div class="mini-bar"><div class="mini-bar-fill ${memHot}" style="width:${memWidth}%"></div></div>
            </div>
          </td>
          <td><span class="sig-pill sig-${p.sig_status}">${esc(p.sig_label)}</span></td>
          <td class="num">${p.ext_conn_count > 0 ? `<span class="scope-external">${p.ext_conn_count}</span>` : `<span style="color:var(--text-muted)">0</span>`}</td>
          <td class="path-sub" title="${esc(p.exe || p.cmdline)}">${esc(summary)}</td>
          <td>
            <div class="row-actions">
              <button class="row-btn" data-act="locate" data-pid="${p.pid}" title="打开文件位置">定位</button>
              <button class="row-btn" data-act="vt" data-pid="${p.pid}" title="VirusTotal 查毒">查毒</button>
              <button class="row-btn kill" data-act="kill" data-pid="${p.pid}" title="结束进程">结束</button>
            </div>
          </td>
        </tr>
      `;
    });

    tbody.innerHTML = rows.join("");
  }

  function renderThreats(snap) {
    const flagged = snap.processes.filter((p) => ["high", "medium", "low"].includes(p.risk_level) && !p.trusted);
    const container = $("threatCards");

    if (flagged.length === 0) {
      container.innerHTML = `
        <div class="threat-clean">
          <h3>当前未检测到明显恶意或高危进程</h3>
          <p style="color:var(--text-dim)">所有运行中的进程均通过了签名、路径、挖矿特征与外联端口基础排查。</p>
        </div>
      `;
      return;
    }

    container.innerHTML = flagged.map((p) => `
      <div class="threat-card ${p.risk_level}">
        <div class="threat-card-head">
          <div>
            <div class="proc-name">${esc(p.name)} <span class="proc-pid">(PID ${p.pid})</span></div>
            <div class="proc-pid" style="margin-top:2px">CPU ${p.cpu.toFixed(1)}% · 内存 ${p.mem_mb.toFixed(0)} MB · 外联 ${p.ext_conn_count} · ${esc(p.sig_label)}</div>
          </div>
          ${riskBadgeHtml(p.risk_level, p.risk_score, p.trusted)}
        </div>
        <div class="reason-list">
          ${p.reasons.map((r) => `<div class="reason-item"><span class="reason-tag">[${esc(r.tag)} +${r.weight}]</span>${esc(r.detail)}</div>`).join("")}
        </div>
        <div class="path-sub mono" style="font-size:11px;word-break:break-all">${esc(p.exe || "无可读文件路径")}</div>
        <div class="row-actions" style="opacity:1;margin-top:4px">
          <button class="btn btn-sm btn-primary" data-act="inspect" data-pid="${p.pid}">详情排查</button>
          <button class="btn btn-sm btn-vt" data-act="vt" data-pid="${p.pid}">VirusTotal 查毒</button>
          <button class="btn btn-sm btn-ghost" data-act="locate" data-pid="${p.pid}">定位文件</button>
          <button class="btn btn-sm btn-danger" data-act="kill" data-pid="${p.pid}">结束进程</button>
        </div>
      </div>
    `).join("");
  }

  function renderNetwork(snap) {
    const q = state.netSearch.trim().toLowerCase();
    const list = snap.connections.filter((c) => {
      if (state.netFilter === "external" && c.scope !== "external") return false;
      if (state.netFilter === "suspicious" && !c.suspicious_port) return false;
      if (q) {
        const hay = `${c.proc_name} ${c.pid} ${c.remote} ${c.local} ${c.status}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const tbody = $("netTbody");
    if (list.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">当前筛选下没有网络连接</td></tr>`;
      return;
    }

    const scopeLabels = {
      external: "公网外联",
      lan: "局域网",
      loopback: "本机回环",
      listen: "监听中",
    };

    tbody.innerHTML = list.slice(0, 300).map((c) => {
      const scopeCls = c.suspicious_port ? "scope-sus" : `scope-${c.scope}`;
      const scopeText = c.suspicious_port ? "⚠ 高危端口外联" : (scopeLabels[c.scope] || c.scope);
      return `
        <tr data-pid="${c.pid}">
          <td>${riskBadgeHtml(c.risk_level, c.risk_score, false)}</td>
          <td><div class="proc-name">${esc(c.proc_name)}</div><div class="proc-pid">PID ${c.pid}</div></td>
          <td>${esc(c.proto)}</td>
          <td class="mono">${esc(c.local)}</td>
          <td class="mono ${scopeCls}">${esc(c.remote)}</td>
          <td class="${scopeCls}">${scopeText}</td>
          <td>${esc(c.status)}</td>
          <td>${esc(c.sig_label)}</td>
        </tr>
      `;
    }).join("");
  }

  function findProcess(pid) {
    if (!state.snapshot) return null;
    return state.snapshot.processes.find((p) => p.pid === pid) || null;
  }

  async function openInspector(pid) {
    const p = findProcess(pid);
    if (!p) return;
    state.selectedPid = pid;
    state.currentHash = "";

    $("drawerBackdrop").classList.add("open");
    $("inspectorDrawer").classList.add("open");
    updateInspectorContent(p);
    renderProcesses(state.snapshot);

    if (p.exe) {
      $("inspHash").textContent = "正在计算 SHA-256...";
      try {
        const res = await apiPost("/api/action/hash", { exe: p.exe });
        if (state.selectedPid === pid) {
          state.currentHash = res.ok ? res.sha256 : "";
          $("inspHash").textContent = res.ok ? res.sha256 : res.message;
        }
      } catch {
        $("inspHash").textContent = "哈希计算失败";
      }
    } else {
      $("inspHash").textContent = "该进程没有可读的可执行文件路径";
    }
  }

  function updateInspectorContent(p) {
    $("inspName").textContent = p.name;
    $("inspPidLine").textContent = `PID ${p.pid} · 父进程: ${p.parent_name} (${p.ppid}) · 状态: ${p.status}`;
    $("inspScore").innerHTML = riskBadgeHtml(p.risk_level, p.risk_score, p.trusted);

    // Animated SVG circular gauge
    const score = p.trusted ? 0 : p.risk_score;
    const circumference = 2 * Math.PI * 34; // ~213.6
    const offset = circumference * (1 - Math.min(100, score) / 100);
    const arc = $("inspGaugeArc");
    const colorMap = {
      high: "#ef4444",
      medium: "#f59e0b",
      low: "#38bdf8",
      safe: "#10b981",
    };
    const strokeCol = p.trusted ? "#10b981" : (colorMap[p.risk_level] || "#10b981");
    arc.style.stroke = strokeCol;
    arc.style.strokeDashoffset = `${offset}`;
    $("inspGaugeNum").textContent = score;
    $("inspGaugeNum").style.color = strokeCol;

    $("inspReasons").innerHTML = p.reasons.length
      ? p.reasons.map((r) => `<div class="reason-item" style="margin-top:4px"><span class="reason-tag">[${esc(r.tag)}]</span>${esc(r.detail)}</div>`).join("")
      : `<div style="color:var(--safe);font-size:12px">未触发异常风险规则，表现正常</div>`;

    $("inspMeta").innerHTML = `
      <div class="kv-item"><span>CPU 占用</span>${p.cpu.toFixed(1)}%</div>
      <div class="kv-item"><span>内存占用</span>${p.mem_mb.toFixed(1)} MB (${p.mem_pct}%)</div>
      <div class="kv-item"><span>数字签名</span>${esc(p.sig_label)}</div>
      <div class="kv-item"><span>线程数</span>${p.threads}</div>
      <div class="kv-item"><span>启动时间</span>${esc(p.create_time)}</div>
      <div class="kv-item"><span>所属用户</span>${esc(p.user)}</div>
    `;

    $("inspExe").textContent = p.exe || "（无权限读取或内核进程）";
    $("inspCmd").textContent = p.cmdline || "（无命令行参数）";
    $("inspConnCount").textContent = p.connections.length;

    $("inspConns").innerHTML = p.connections.length
      ? p.connections.map((c) => `
          <div class="insp-conn-row mono">
            <span>${esc(c.proto)} ${esc(c.local)} → <strong class="${c.suspicious_port ? "scope-sus" : (c.scope === "external" ? "scope-external" : "")}">${esc(c.remote)}</strong></span>
            <span>${esc(c.status)}</span>
          </div>
        `).join("")
      : `<div style="color:var(--text-muted);font-size:12px">当前无活跃网络连接</div>`;

    $("btnInspSuspend").textContent = p.status === "stopped" ? "恢复进程" : "暂停进程";
    $("btnInspTrust").textContent = p.trusted ? "移出信任白名单" : "加入本地信任白名单";
  }

  function closeInspector() {
    state.selectedPid = null;
    $("drawerBackdrop").classList.remove("open");
    $("inspectorDrawer").classList.remove("open");
    if (state.snapshot) renderProcesses(state.snapshot);
  }

  async function handleAction(act, pid) {
    const p = findProcess(pid);
    if (!p) return;

    if (act === "inspect") {
      openInspector(pid);
      return;
    }
    if (act === "locate") {
      const r = await apiPost("/api/action/locate", { exe: p.exe });
      showToast(r.message, r.ok);
      return;
    }
    if (act === "vt") {
      showToast("正在计算 SHA-256 并打开 VirusTotal...", true);
      const r = await apiPost("/api/action/virustotal", { exe: p.exe });
      showToast(r.message, r.ok);
      return;
    }
    if (act === "kill") {
      if (!confirm(`确定要立即结束进程「${p.name}」(PID ${p.pid}) 吗？`)) return;
      const r = await apiPost("/api/action/kill", { pid: p.pid });
      showToast(r.message, r.ok);
      if (r.ok) {
        if (state.selectedPid === p.pid) closeInspector();
        await fetchSnapshot(true);
      }
      return;
    }
  }

  function renderAll() {
    if (!state.snapshot) return;
    renderKPIs(state.snapshot);
    renderProcesses(state.snapshot);
    renderThreats(state.snapshot);
    renderNetwork(state.snapshot);
    if (state.selectedPid !== null) {
      const p = findProcess(state.selectedPid);
      if (p) updateInspectorContent(p);
    }
  }

  async function fetchSnapshot(force = false) {
    try {
      const data = force
        ? await apiPost("/api/scan")
        : await (await fetch("/api/snapshot")).json();
      const changed = !state.snapshot || state.snapshot.timestamp !== data.timestamp;
      state.snapshot = data;
      renderAll();
      if (changed || force) triggerScanBeam();
    } catch (err) {
      console.error(err);
    }
  }

  // Event bindings
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
      btn.classList.add("active");
      state.activeTab = btn.dataset.tab;
      $(`view-${state.activeTab}`).classList.add("active");
      updateTabGlider();
    });
  });

  window.addEventListener("resize", updateTabGlider);

  $("kpiRiskCard").addEventListener("click", () => {
    document.querySelector('.tab[data-tab="threats"]').click();
  });

  $("procSearch").addEventListener("input", (e) => {
    state.procSearch = e.target.value;
    renderAll();
  });

  $("netSearch").addEventListener("input", (e) => {
    state.netSearch = e.target.value;
    renderAll();
  });

  $("procFilters").addEventListener("click", (e) => {
    const pill = e.target.closest(".pill");
    if (!pill) return;
    $("procFilters").querySelectorAll(".pill").forEach((p) => p.classList.remove("active"));
    pill.classList.add("active");
    state.procFilter = pill.dataset.filter;
    renderAll();
  });

  $("netFilters").addEventListener("click", (e) => {
    const pill = e.target.closest(".pill");
    if (!pill) return;
    $("netFilters").querySelectorAll(".pill").forEach((p) => p.classList.remove("active"));
    pill.classList.add("active");
    state.netFilter = pill.dataset.netfilter;
    renderAll();
  });

  document.querySelectorAll("#procTable th.sortable").forEach((th) => {
    th.addEventListener("click", () => {
      const k = th.dataset.sort;
      if (state.sortKey === k) state.sortDir *= -1;
      else {
        state.sortKey = k;
        state.sortDir = k === "name" ? 1 : -1;
      }
      renderAll();
    });
  });

  $("procTbody").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-act]");
    if (btn) {
      e.stopPropagation();
      handleAction(btn.dataset.act, Number(btn.dataset.pid));
      return;
    }
    const tr = e.target.closest("tr[data-pid]");
    if (tr) openInspector(Number(tr.dataset.pid));
  });

  $("threatCards").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-act]");
    if (btn) handleAction(btn.dataset.act, Number(btn.dataset.pid));
  });

  $("netTbody").addEventListener("click", (e) => {
    const tr = e.target.closest("tr[data-pid]");
    if (tr) openInspector(Number(tr.dataset.pid));
  });

  $("btnCloseDrawer").addEventListener("click", closeInspector);
  $("drawerBackdrop").addEventListener("click", closeInspector);

  $("btnInspVT").addEventListener("click", () => state.selectedPid && handleAction("vt", state.selectedPid));
  $("btnInspLocate").addEventListener("click", () => state.selectedPid && handleAction("locate", state.selectedPid));
  $("btnInspKill").addEventListener("click", () => state.selectedPid && handleAction("kill", state.selectedPid));

  $("btnInspSuspend").addEventListener("click", async () => {
    const p = findProcess(state.selectedPid);
    if (!p) return;
    const ep = p.status === "stopped" ? "/api/action/resume" : "/api/action/suspend";
    const r = await apiPost(ep, { pid: p.pid });
    showToast(r.message, r.ok);
    if (r.ok) fetchSnapshot(true);
  });

  $("btnInspTrust").addEventListener("click", async () => {
    const p = findProcess(state.selectedPid);
    if (!p) return;
    const r = await apiPost("/api/action/trust", { exe: p.exe, trusted: !p.trusted });
    showToast(r.message, r.ok);
    if (r.ok) fetchSnapshot(true);
  });

  $("btnInspCopyHash").addEventListener("click", async () => {
    if (!state.currentHash) {
      showToast("当前没有可复制的 SHA-256 哈希", false);
      return;
    }
    try {
      await navigator.clipboard.writeText(state.currentHash);
      showToast("已复制 SHA-256 到剪贴板", true);
    } catch {
      showToast("复制失败，请手动选中复制", false);
    }
  });

  $("btnTogglePause").addEventListener("click", () => {
    state.paused = !state.paused;
    $("btnTogglePause").textContent = state.paused ? "恢复刷新" : "暂停刷新";
    $("liveText").textContent = state.paused ? "已暂停刷新" : "实时监控中";
    $("liveIndicator").classList.toggle("paused", state.paused);
  });

  $("btnForceScan").addEventListener("click", async () => {
    const btn = $("btnForceScan");
    btn.classList.add("scanning");
    $("scanBtnText").textContent = "深度扫描中...";
    await fetchSnapshot(true);
    btn.classList.remove("scanning");
    $("scanBtnText").textContent = "立即深度扫描";
    showToast("全量深度扫描完成", true);
  });

  // Support optional URL hash (e.g. #tab=threats or #tab=network)
  const hashMatch = location.hash.match(/tab=(processes|threats|network)/);
  if (hashMatch) {
    const targetBtn = document.querySelector(`.tab[data-tab="${hashMatch[1]}"]`);
    if (targetBtn) targetBtn.click();
  }

  // Initialize glider position & start polling
  requestAnimationFrame(updateTabGlider);
  fetchSnapshot(false);
  setInterval(() => {
    if (!state.paused) fetchSnapshot(false);
  }, 2000);
})();
