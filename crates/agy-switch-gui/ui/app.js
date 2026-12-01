const tauriCore = window.__TAURI__?.core;
const tauriEvent = window.__TAURI__?.event;

const state = {
  data: null,
  probes: {},
  busy: false,
  aliasTarget: null,
  aliasMode: "rename", // "rename" | "promote_stash"
  wslInitDistro: null,
};

function invoke(cmd, args = {}) {
  if (!tauriCore) {
    return Promise.reject(new Error("Tauri runtime unavailable"));
  }
  return tauriCore.invoke(cmd, args);
}

function setBusy(busy, message = "处理中...") {
  state.busy = busy;
  const el = document.getElementById("busy-banner");
  const txt = document.getElementById("busy-text");
  txt.textContent = message;
  el.classList.toggle("hidden", !busy);
}

function toast(message, kind = "ok") {
  const container = document.getElementById("toast-container");
  const div = document.createElement("div");
  div.className = `toast ${kind}`;
  div.textContent = message;
  container.appendChild(div);
  setTimeout(() => div.remove(), 4200);
}

function setReceipt(title, obj) {
  const pre = document.getElementById("receipt-output");
  const ts = new Date().toLocaleTimeString();
  const body = typeof obj === "string" ? obj : JSON.stringify(obj, null, 2);
  pre.textContent = `[${ts}] ${title}\n${body}`;
}

function openModal(id) {
  document.getElementById(id).classList.remove("hidden");
}

function closeModal(id) {
  document.getElementById(id).classList.add("hidden");
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatTime(iso) {
  if (!iso) return "从未";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

async function refreshStatus(silent = false) {
  try {
    if (!silent) setBusy(true, "正在读取本地凭据与进程状态...");
    state.data = await invoke("get_status");
    renderAll();
  } catch (err) {
    toast(`读取状态失败: ${err}`, "err");
  } finally {
    if (!silent) setBusy(false);
  }
}

function renderAll() {
  if (!state.data) return;
  const { status, config } = state.data;

  // Helper badge
  const helperBadge = document.getElementById("badge-helper");
  if (status.embedded_wsl_helper_x86_64) {
    helperBadge.textContent = "WSL Helper: 已内嵌 (x86_64)";
    helperBadge.className = "pill pill-safe";
  } else {
    helperBadge.textContent = "WSL Helper: 未内嵌";
    helperBadge.className = "pill pill-warn";
  }

  // Hero card
  const titleEl = document.getElementById("active-account-title");
  const metaEl = document.getElementById("active-account-meta");
  if (status.active_host_identity) {
    const ident = status.active_host_identity;
    const matched = status.accounts.find((a) => a.id === status.active_vault_id);
    titleEl.textContent = matched
      ? matched.label
      : ident.email || ident.id;
    metaEl.textContent = `ID: ${ident.id} · 来源: ${ident.source} · Vault: ${
      matched ? "已收录" : "未收录（建议点击导入）"
    }`;
  } else {
    titleEl.textContent = "当前未登录";
    metaEl.textContent = "Windows 凭据管理器中未找到 gemini:antigravity";
  }

  // Alerts
  renderAlerts(status);

  // Accounts list
  renderAccounts(status);

  // Host adapter info
  const hostDot = document.getElementById("dot-host");
  hostDot.className = status.active_host_identity ? "status-dot ok" : "status-dot";
  const hostInfo = document.getElementById("host-info");
  hostInfo.innerHTML = `
    <div class="kv-item"><span class="kv-key">agy.exe</span><span class="kv-val" title="${escapeHtml(status.agy_exe || "")}">${escapeHtml(status.agy_exe || "未检测到")}</span></div>
    <div class="kv-item"><span class="kv-key">Antigravity.exe</span><span class="kv-val" title="${escapeHtml(status.desktop_exe || "")}">${escapeHtml(status.desktop_exe || "未检测到")}</span></div>
    <div class="kv-item"><span class="kv-key">Desktop 运行中</span><span class="kv-val">${status.processes.desktop_instances.length} 实例</span></div>
    <div class="kv-item"><span class="kv-key">数据目录</span><span class="kv-val" title="${escapeHtml(status.data_dir)}">${escapeHtml(status.data_dir)}</span></div>
  `;

  // IDE adapter
  document.getElementById("cfg-manage-ide").checked = !!config.manage_ide_on_switch;
  document.getElementById("ide-count-pill").textContent = `${status.processes.ide_instances.length} 窗口 · ${status.processes.hub_daemons.length} hub`;
  renderIdeProcesses(status.processes);

  // WSL adapter
  document.getElementById("cfg-sync-wsl").checked = !!config.sync_wsl_on_switch;
  document.getElementById("cfg-auto-ide-wsl").checked = !!config.auto_include_ide_wsl_distro;
  renderWslDistros(status.wsl_distros, config.wsl_distros || []);
}

function renderAlerts(status) {
  const area = document.getElementById("alerts-area");
  const parts = [];

  if (status.switch_incomplete) {
    parts.push(`
      <div class="alert-banner">
        <div>
          <strong>检测到上次切号事务未完成</strong> — 目标 <code>${escapeHtml(status.switch_incomplete.target_account_id)}</code>（开始于 ${escapeHtml(formatTime(status.switch_incomplete.started_at))}）
        </div>
        <button class="btn btn-primary btn-xs" id="btn-recover-switch">恢复并重试切换</button>
      </div>
    `);
  }

  if (status.login_stashes && status.login_stashes.length > 0) {
    for (const s of status.login_stashes) {
      const label = s.email || s.id;
      parts.push(`
        <div class="alert-banner">
          <div>
            <strong>login_stashes 备份</strong> — ${escapeHtml(label)}（来源: <code>${escapeHtml(s.source)}</code>，${escapeHtml(formatTime(s.stashed_at))}）
          </div>
          <button class="btn btn-secondary btn-xs" data-promote-stash="${escapeHtml(s.id)}">收录到 Vault</button>
        </div>
      `);
    }
  }

  if (parts.length === 0) {
    area.classList.add("hidden");
    area.innerHTML = "";
    return;
  }

  area.classList.remove("hidden");
  area.innerHTML = parts.join("");

  const recBtn = document.getElementById("btn-recover-switch");
  if (recBtn) {
    recBtn.addEventListener("click", handleRecoverSwitch);
  }
  area.querySelectorAll("[data-promote-stash]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.aliasMode = "promote_stash";
      state.aliasTarget = btn.dataset.promoteStash;
      document.getElementById("alias-modal-title").textContent = "收录 Stash 备份到 Vault";
      document.getElementById("alias-input").value = "";
      openModal("modal-alias");
    });
  });
}

function renderAccounts(status) {
  const list = document.getElementById("accounts-list");
  document.getElementById("vault-count-label").textContent = `${status.accounts.length} 个已收录账号`;

  if (status.accounts.length === 0) {
    list.innerHTML = `<div class="empty-state">Vault 暂无账号。点击上方「导入当前登录」收录现有账号，或点击「+ 添加账号」通过官方客户端登录新号。</div>`;
    return;
  }

  list.innerHTML = status.accounts
    .map((acc) => {
      const quotaText = acc.quota_snapshot
        ? `额度快照 (${formatTime(acc.quota_snapshot.captured_at)}): ${acc.quota_snapshot.summary || "已缓存 JSON"}`
        : "尚无额度快照";
      const lastSwitched = acc.last_switched_at
        ? `上次切换: ${formatTime(acc.last_switched_at)}`
        : "尚未切换过";
      const shortId = acc.id.length > 26 ? `${acc.id.slice(0, 24)}…` : acc.id;

      return `
        <div class="account-row ${acc.is_active ? "is-active" : ""}">
          <div class="account-main">
            <div class="account-title-line">
              <span class="account-label">${escapeHtml(acc.label)}</span>
              ${acc.is_active ? `<span class="pill pill-active">当前使用中</span>` : ""}
              <span class="account-id" title="${escapeHtml(acc.id)}">${escapeHtml(shortId)}</span>
            </div>
            <div class="account-sub">${escapeHtml(quotaText)} · ${escapeHtml(lastSwitched)}</div>
          </div>
          <div class="account-actions">
            <button class="btn ${acc.is_active ? "btn-secondary" : "btn-primary"} btn-sm" data-action="switch" data-id="${escapeHtml(acc.id)}">${acc.is_active ? "重新同步" : "切换"}</button>
            <button class="btn btn-ghost btn-sm" data-action="alias" data-id="${escapeHtml(acc.id)}" data-alias="${escapeHtml(acc.alias || "")}">别名</button>
            <button class="btn btn-danger btn-sm" data-action="remove" data-id="${escapeHtml(acc.id)}" data-label="${escapeHtml(acc.label)}">删除</button>
          </div>
        </div>
      `;
    })
    .join("");
}

function renderIdeProcesses(procs) {
  const container = document.getElementById("ide-processes-list");
  const items = [];

  for (const inst of procs.ide_instances) {
    const wslBadge = inst.wsl_distro
      ? `<span class="pill pill-safe">WSL: ${escapeHtml(inst.wsl_distro)}</span>`
      : `<span class="pill pill-neutral">本地窗口</span>`;
    const argsStr = inst.relaunch_args.length > 0 ? inst.relaunch_args.join(" ") : "(无附加参数)";
    items.push(`
      <div class="proc-item">
        <div class="wsl-item-top">
          <strong>IDE PID ${inst.pid}</strong>
          ${wslBadge}
        </div>
        <div class="muted-small">参数: <code>${escapeHtml(argsStr)}</code></div>
      </div>
    `);
  }

  for (const hub of procs.hub_daemons) {
    items.push(`
      <div class="proc-item">
        <strong>agy --hub (PID ${hub.pid})</strong>
        <div class="muted-small"><code>${escapeHtml(hub.command_line)}</code></div>
      </div>
    `);
  }

  if (items.length === 0) {
    container.innerHTML = `<div class="muted-small">当前未检测到运行中的 Antigravity IDE 2.6.0+ 或 agy --hub。</div>`;
  } else {
    container.innerHTML = items.join("");
  }
}

function renderWslDistros(distros, configured) {
  const container = document.getElementById("wsl-distros-list");
  if (!distros || distros.length === 0) {
    container.innerHTML = `<div class="muted-small">未检测到可用的 WSL 发行版。</div>`;
    return;
  }

  container.innerHTML = distros
    .map((d) => {
      const checked = configured.includes(d.name);
      const probe = state.probes[d.name];
      let probeHtml = "";
      if (probe) {
        const badge = probe.ok
          ? `<span class="pill pill-safe">Keyring 就绪</span>`
          : `<span class="pill pill-warn">未就绪</span>`;
        probeHtml = `
          <div class="wsl-probe-box">
            ${badge}
            <div>D-Bus: ${escapeHtml(probe.dbus_address || "<无>")} | systemd=${probe.has_systemd}</div>
            <div>后端: ${escapeHtml((probe.available_backends || []).join(", ") || "无")} | 集合: ${(probe.collections || []).length}</div>
            <div>当前 WSL 凭据: ${escapeHtml(probe.current_credential_present ? (probe.current_email || "存在") : "无")}</div>
            ${probe.message ? `<div>说明: ${escapeHtml(probe.message)}</div>` : ""}
          </div>
        `;
      }

      return `
        <div class="wsl-item">
          <div class="wsl-item-top">
            <label class="switch-label">
              <input type="checkbox" class="wsl-distro-check" data-distro="${escapeHtml(d.name)}" ${checked ? "checked" : ""} />
              <strong>${escapeHtml(d.name)}</strong>
              <span class="muted-small">WSL${d.version} · ${escapeHtml(d.state)}</span>
            </label>
          </div>
          <div class="wsl-item-actions">
            <button class="btn btn-secondary btn-xs" data-wsl-action="probe" data-distro="${escapeHtml(d.name)}">探测 Keyring</button>
            <button class="btn btn-secondary btn-xs" data-wsl-action="init" data-distro="${escapeHtml(d.name)}">初始化 Keyring</button>
            <button class="btn btn-ghost btn-xs" data-wsl-action="sync" data-distro="${escapeHtml(d.name)}">立即同步</button>
          </div>
          ${probeHtml}
        </div>
      `;
    })
    .join("");
}

async function handleSwitch(accountId) {
  if (state.busy) return;
  try {
    setBusy(true, "正在执行事务化三端切换 (Host → IDE → WSL2)...");
    const forceIde = document.getElementById("opt-force-ide").checked;
    const restartDesktop = document.getElementById("opt-restart-desktop").checked;
    const report = await invoke("switch_account", {
      req: {
        selector: accountId,
        forceIde,
        restartDesktop,
      },
    });
    setReceipt(`切换完成 → ${report.target_label}`, report);
    if (report.transaction_completed) {
      toast(`已切换至 ${report.target_label}`, "ok");
    } else {
      toast(`已切换 Host，但部分 WSL 同步失败（请查看回执）`, "err");
    }
    await refreshStatus(true);
  } catch (err) {
    setReceipt("切换失败", String(err));
    toast(`切换失败: ${err}`, "err");
  } finally {
    setBusy(false);
  }
}

async function handleImportCurrent() {
  if (state.busy) return;
  try {
    setBusy(true, "正在导入当前 Windows 凭据到 DPAPI Vault...");
    const acc = await invoke("import_current", { alias: null });
    setReceipt("已导入当前账号", acc);
    toast(`已导入 ${acc.label}`, "ok");
    await refreshStatus(true);
  } catch (err) {
    toast(`导入失败: ${err}`, "err");
  } finally {
    setBusy(false);
  }
}

async function handleRefreshQuota() {
  if (state.busy) return;
  try {
    setBusy(true, "正在通过本地官方 agy -p /usage --output-format json 获取额度...");
    const res = await invoke("refresh_quota");
    setReceipt(`额度快照更新 (${res.account.label})`, res.snapshot);
    toast(`已刷新 ${res.account.label} 的额度快照`, "ok");
    await refreshStatus(true);
  } catch (err) {
    setReceipt("获取额度失败", String(err));
    toast(`获取额度失败: ${err}`, "err");
  } finally {
    setBusy(false);
  }
}

async function handleAddAccount() {
  if (state.busy) return;
  const alias = document.getElementById("add-alias").value.trim() || null;
  const launcher = document.getElementById("add-launcher").value;
  const timeoutSecs = parseInt(document.getElementById("add-timeout").value, 10) || 300;
  const syncWslAfter = document.getElementById("add-sync-wsl").checked;
  const captureQuota = document.getElementById("add-capture-quota").checked;

  closeModal("modal-add");
  try {
    setBusy(true, `已拉起官方客户端，等待完成 OAuth 登录（超时 ${timeoutSecs}s）...`);
    const report = await invoke("add_account", {
      req: {
        alias,
        launcher,
        timeoutSecs,
        captureQuota,
        syncWslAfter,
      },
    });
    setReceipt(`新账号已收录 → ${report.account.label}`, report);
    toast(`成功收录新账号: ${report.account.label}`, "ok");
    await refreshStatus(true);
  } catch (err) {
    setReceipt("添加账号失败（已尝试自动恢复原凭据）", String(err));
    toast(`添加账号失败: ${err}`, "err");
    await refreshStatus(true);
  } finally {
    setBusy(false);
  }
}

async function handleSaveAlias() {
  const val = document.getElementById("alias-input").value.trim() || null;
  closeModal("modal-alias");
  try {
    setBusy(true, "正在更新 DPAPI Vault...");
    if (state.aliasMode === "promote_stash") {
      const acc = await invoke("promote_login_stash", {
        selector: state.aliasTarget || null,
        alias: val,
      });
      setReceipt("已收录 Stash 备份", acc);
      toast(`已收录 ${acc.label}`, "ok");
    } else if (state.aliasTarget) {
      const acc = await invoke("set_alias", {
        selector: state.aliasTarget,
        alias: val,
      });
      toast(`已更新别名: ${acc.label}`, "ok");
    }
    await refreshStatus(true);
  } catch (err) {
    toast(`操作失败: ${err}`, "err");
  } finally {
    setBusy(false);
  }
}

async function handleRemoveAccount(id, label) {
  if (!window.confirm(`确定从加密 Vault 中移除账号「${label}」吗？（不会注销当前已登录的客户端）`)) {
    return;
  }
  try {
    setBusy(true, "正在移除账号...");
    const removed = await invoke("remove_account", { selector: id });
    setReceipt("已移除账号", removed);
    toast(`已移除 ${removed.label}`, "ok");
    await refreshStatus(true);
  } catch (err) {
    toast(`移除失败: ${err}`, "err");
  } finally {
    setBusy(false);
  }
}

async function handleRecoverSwitch() {
  try {
    setBusy(true, "正在恢复上次未完成的切换事务...");
    const rep = await invoke("recover_incomplete_switch");
    setReceipt("恢复切换结果", rep);
    toast("切换事务已恢复", "ok");
    await refreshStatus(true);
  } catch (err) {
    toast(`恢复失败: ${err}`, "err");
  } finally {
    setBusy(false);
  }
}

async function handleWslProbe(distro) {
  try {
    setBusy(true, `正在探测 WSL (${distro}) Secret Service...`);
    const res = await invoke("wsl_probe", { distro });
    state.probes[distro] = res;
    setReceipt(`WSL Probe (${distro})`, res);
    renderAll();
    toast(`${distro}: ${res.ok ? "Secret Service 就绪" : "Secret Service 未就绪"}`, res.ok ? "ok" : "err");
  } catch (err) {
    setReceipt(`WSL Probe 失败 (${distro})`, String(err));
    toast(`探测失败: ${err}`, "err");
  } finally {
    setBusy(false);
  }
}

async function handleWslInitConfirm() {
  const distro = state.wslInitDistro;
  if (!distro) return;
  const backend = document.getElementById("wsl-init-backend").value;
  const installPackages = document.getElementById("wsl-init-install").checked;
  closeModal("modal-wsl-init");

  try {
    setBusy(true, `正在初始化 WSL (${distro}) Keyring (${backend})...`);
    const rep = await invoke("wsl_init", { distro, backend, installPackages });
    state.probes[distro] = rep.probe_after;
    setReceipt(`WSL Init (${distro})`, rep);
    renderAll();
    if (rep.probe_after.ok) {
      toast(`${distro} Keyring 初始化成功并就绪！`, "ok");
    } else {
      toast(`${distro} 需执行前置安装命令（已显示在下方回执）`, "err");
    }
  } catch (err) {
    setReceipt(`WSL Init 失败 (${distro})`, String(err));
    toast(`初始化失败: ${err}`, "err");
  } finally {
    setBusy(false);
  }
}

async function handleWslSync(distros) {
  try {
    setBusy(true, "正在通过 stdin 管道同步当前凭据到 WSL...");
    const outcomes = await invoke("wsl_sync_now", { distros });
    setReceipt("WSL 同步结果", outcomes);
    if (outcomes.length === 0) {
      toast("未勾选任何 WSL 发行版", "err");
    } else {
      const okCount = outcomes.filter((o) => o.ok).length;
      toast(`WSL 同步: ${okCount}/${outcomes.length} 成功`, okCount === outcomes.length ? "ok" : "err");
    }
  } catch (err) {
    toast(`WSL 同步失败: ${err}`, "err");
  } finally {
    setBusy(false);
  }
}

async function saveConfigPatch(patch) {
  try {
    const updated = await invoke("update_config", { patch });
    if (state.data) state.data.config = updated;
    toast("配置已保存", "ok");
  } catch (err) {
    toast(`保存配置失败: ${err}`, "err");
  }
}

function bindEvents() {
  document.getElementById("btn-refresh").addEventListener("click", () => refreshStatus());
  document.getElementById("btn-import-current").addEventListener("click", handleImportCurrent);
  document.getElementById("btn-refresh-quota").addEventListener("click", handleRefreshQuota);
  document.getElementById("btn-open-add").addEventListener("click", () => {
    document.getElementById("add-alias").value = "";
    openModal("modal-add");
  });
  document.getElementById("btn-confirm-add").addEventListener("click", handleAddAccount);
  document.getElementById("btn-confirm-alias").addEventListener("click", handleSaveAlias);
  document.getElementById("btn-confirm-wsl-init").addEventListener("click", handleWslInitConfirm);
  document.getElementById("btn-clear-receipt").addEventListener("click", () => {
    document.getElementById("receipt-output").textContent = "回执已清空。";
  });
  document.getElementById("btn-wsl-sync-all").addEventListener("click", () => handleWslSync([]));

  // Modal close buttons
  document.querySelectorAll("[data-close-modal]").forEach((btn) => {
    btn.addEventListener("click", () => closeModal(btn.dataset.closeModal));
  });

  // Config toggles
  document.getElementById("cfg-manage-ide").addEventListener("change", (e) => {
    saveConfigPatch({ manageIdeOnSwitch: e.target.checked });
  });
  document.getElementById("cfg-sync-wsl").addEventListener("change", (e) => {
    saveConfigPatch({ syncWslOnSwitch: e.target.checked });
  });
  document.getElementById("cfg-auto-ide-wsl").addEventListener("change", (e) => {
    saveConfigPatch({ autoIncludeIdeWslDistro: e.target.checked });
  });

  // Delegated account actions
  document.getElementById("accounts-list").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-action]");
    if (!btn) return;
    const action = btn.dataset.action;
    const id = btn.dataset.id;
    if (action === "switch") {
      handleSwitch(id);
    } else if (action === "alias") {
      state.aliasMode = "rename";
      state.aliasTarget = id;
      document.getElementById("alias-modal-title").textContent = "设置账号别名";
      document.getElementById("alias-input").value = btn.dataset.alias || "";
      openModal("modal-alias");
    } else if (action === "remove") {
      handleRemoveAccount(id, btn.dataset.label || id);
    }
  });

  // Delegated WSL actions & checkboxes
  document.getElementById("wsl-distros-list").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-wsl-action]");
    if (!btn) return;
    const action = btn.dataset.wslAction;
    const distro = btn.dataset.distro;
    if (action === "probe") {
      handleWslProbe(distro);
    } else if (action === "init") {
      state.wslInitDistro = distro;
      document.getElementById("wsl-init-title").textContent = `初始化 WSL Keyring (${distro})`;
      openModal("modal-wsl-init");
    } else if (action === "sync") {
      handleWslSync([distro]);
    }
  });

  document.getElementById("wsl-distros-list").addEventListener("change", (e) => {
    if (!e.target.classList.contains("wsl-distro-check")) return;
    const checked = Array.from(document.querySelectorAll(".wsl-distro-check:checked")).map(
      (el) => el.dataset.distro
    );
    saveConfigPatch({ wslDistros: checked });
  });

  // Tray events
  if (tauriEvent) {
    tauriEvent.listen("agy:state-changed", () => refreshStatus(true));
    tauriEvent.listen("agy:tray-action", (event) => {
      const p = event.payload;
      if (p?.message) {
        toast(p.message, p.ok ? "ok" : "err");
        setReceipt(`托盘操作 (${p.kind})`, p.message);
      }
    });
  }
}

document.addEventListener("DOMContentLoaded", () => {
  bindEvents();
  refreshStatus();
});
