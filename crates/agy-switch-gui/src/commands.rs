use agy_switch_core::adapters::wsl_bridge::{WslInitReport, WslKeyringBackend};
use agy_switch_core::agy_cli::LoginLauncher;
use agy_switch_core::vault::QuotaSnapshot;
use agy_switch_core::{
    AccountSummary, AddAccountOptions, AddAccountReport, AppConfig, SwitchOptions,
    SwitchOrchestrator, SwitchReport, SystemStatus, WslDistroSyncOutcome,
};
use agy_switch_protocol::HelperProbeResult;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State};

use crate::tray::{refresh_tray_menu, OpLock};

#[derive(Debug, Clone, Serialize)]
pub struct GuiStatusPayload {
    pub status: SystemStatus,
    pub config: AppConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SwitchAccountDto {
    pub selector: String,
    pub sync_wsl: Option<bool>,
    pub extra_wsl_distros: Option<Vec<String>>,
    pub manage_ide: Option<bool>,
    pub force_ide: Option<bool>,
    pub restart_desktop: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddAccountDto {
    pub alias: Option<String>,
    pub launcher: Option<String>,
    pub timeout_secs: Option<u64>,
    pub capture_quota: Option<bool>,
    pub sync_wsl_after: Option<bool>,
    pub clear_jetski_before_login: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigPatchDto {
    pub sync_wsl_on_switch: Option<bool>,
    pub wsl_distros: Option<Vec<String>>,
    pub auto_include_ide_wsl_distro: Option<bool>,
    pub manage_ide_on_switch: Option<bool>,
    pub ide_shutdown_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct QuotaRefreshDto {
    pub account: AccountSummary,
    pub snapshot: QuotaSnapshot,
}

#[tauri::command]
pub async fn get_status() -> Result<GuiStatusPayload, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let orch = SwitchOrchestrator::open_default().map_err(|e| e.to_string())?;
        let status = orch.status().map_err(|e| e.to_string())?;
        let config = orch.config().clone();
        Ok(GuiStatusPayload { status, config })
    })
    .await
    .map_err(|e| format!("task join error: {e}"))?
}

#[tauri::command]
pub async fn import_current(
    app: AppHandle,
    lock: State<'_, OpLock>,
    alias: Option<String>,
) -> Result<AccountSummary, String> {
    let _guard = lock.0.lock().await;
    let res = tauri::async_runtime::spawn_blocking(move || {
        let orch = SwitchOrchestrator::open_default().map_err(|e| e.to_string())?;
        orch.import_current(alias).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task join error: {e}"))??;

    refresh_tray_menu(&app);
    Ok(res)
}

#[tauri::command]
pub async fn add_account(
    app: AppHandle,
    lock: State<'_, OpLock>,
    req: AddAccountDto,
) -> Result<AddAccountReport, String> {
    let _guard = lock.0.lock().await;
    let launcher = match req.launcher.as_deref() {
        Some("desktop") => LoginLauncher::DesktopApp,
        _ => LoginLauncher::AgyCli,
    };
    let opts = AddAccountOptions {
        alias: req.alias,
        launcher,
        timeout_secs: req.timeout_secs.unwrap_or(300),
        capture_quota: req.capture_quota.unwrap_or(false),
        sync_wsl_after: req.sync_wsl_after.unwrap_or(true),
        clear_jetski_before_login: req.clear_jetski_before_login.unwrap_or(false),
    };

    let res = tauri::async_runtime::spawn_blocking(move || {
        let orch = SwitchOrchestrator::open_default().map_err(|e| e.to_string())?;
        orch.add_account(opts).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task join error: {e}"))??;

    refresh_tray_menu(&app);
    Ok(res)
}

#[tauri::command]
pub async fn switch_account(
    app: AppHandle,
    lock: State<'_, OpLock>,
    req: SwitchAccountDto,
) -> Result<SwitchReport, String> {
    let _guard = lock.0.lock().await;
    let selector = req.selector;
    let opts = SwitchOptions {
        sync_wsl: req.sync_wsl,
        extra_wsl_distros: req.extra_wsl_distros.unwrap_or_default(),
        manage_ide: req.manage_ide,
        force_ide: req.force_ide.unwrap_or(false),
        restart_desktop: req.restart_desktop.unwrap_or(false),
    };

    let res = tauri::async_runtime::spawn_blocking(move || {
        let orch = SwitchOrchestrator::open_default().map_err(|e| e.to_string())?;
        orch.switch_account(&selector, opts)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task join error: {e}"))??;

    refresh_tray_menu(&app);
    Ok(res)
}

#[tauri::command]
pub async fn set_alias(
    app: AppHandle,
    lock: State<'_, OpLock>,
    selector: String,
    alias: Option<String>,
) -> Result<AccountSummary, String> {
    let _guard = lock.0.lock().await;
    let res = tauri::async_runtime::spawn_blocking(move || {
        let orch = SwitchOrchestrator::open_default().map_err(|e| e.to_string())?;
        orch.set_alias(&selector, alias).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task join error: {e}"))??;

    refresh_tray_menu(&app);
    Ok(res)
}

#[tauri::command]
pub async fn remove_account(
    app: AppHandle,
    lock: State<'_, OpLock>,
    selector: String,
) -> Result<AccountSummary, String> {
    let _guard = lock.0.lock().await;
    let res = tauri::async_runtime::spawn_blocking(move || {
        let orch = SwitchOrchestrator::open_default().map_err(|e| e.to_string())?;
        orch.remove_account(&selector).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task join error: {e}"))??;

    refresh_tray_menu(&app);
    Ok(res)
}

#[tauri::command]
pub async fn refresh_quota(
    app: AppHandle,
    lock: State<'_, OpLock>,
) -> Result<QuotaRefreshDto, String> {
    let _guard = lock.0.lock().await;
    let (account, snapshot) = tauri::async_runtime::spawn_blocking(|| {
        let orch = SwitchOrchestrator::open_default().map_err(|e| e.to_string())?;
        orch.refresh_active_quota().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task join error: {e}"))??;

    refresh_tray_menu(&app);
    Ok(QuotaRefreshDto { account, snapshot })
}

#[tauri::command]
pub async fn update_config(
    lock: State<'_, OpLock>,
    patch: ConfigPatchDto,
) -> Result<AppConfig, String> {
    let _guard = lock.0.lock().await;
    tauri::async_runtime::spawn_blocking(move || {
        let mut orch = SwitchOrchestrator::open_default().map_err(|e| e.to_string())?;
        if let Some(v) = patch.sync_wsl_on_switch {
            orch.config_mut().sync_wsl_on_switch = v;
        }
        if let Some(v) = patch.wsl_distros {
            orch.config_mut().wsl_distros = v;
        }
        if let Some(v) = patch.auto_include_ide_wsl_distro {
            orch.config_mut().auto_include_ide_wsl_distro = v;
        }
        if let Some(v) = patch.manage_ide_on_switch {
            orch.config_mut().manage_ide_on_switch = v;
        }
        if let Some(v) = patch.ide_shutdown_timeout_ms {
            orch.config_mut().ide_shutdown_timeout_ms = v.max(1_000);
        }
        orch.save_config().map_err(|e| e.to_string())?;
        Ok(orch.config().clone())
    })
    .await
    .map_err(|e| format!("task join error: {e}"))?
}

#[tauri::command]
pub async fn wsl_probe(distro: String) -> Result<HelperProbeResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let orch = SwitchOrchestrator::open_default().map_err(|e| e.to_string())?;
        orch.wsl_bridge().probe(&distro).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task join error: {e}"))?
}

#[tauri::command]
pub async fn wsl_init(
    lock: State<'_, OpLock>,
    distro: String,
    backend: String,
    install_packages: bool,
) -> Result<WslInitReport, String> {
    let _guard = lock.0.lock().await;
    let backend_enum = match backend.as_str() {
        "gnome" => WslKeyringBackend::GnomeKeyring,
        _ => WslKeyringBackend::PassSecretService,
    };

    tauri::async_runtime::spawn_blocking(move || {
        let orch = SwitchOrchestrator::open_default().map_err(|e| e.to_string())?;
        orch.wsl_bridge()
            .init_keyring(&distro, backend_enum, install_packages)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task join error: {e}"))?
}

#[tauri::command]
pub async fn wsl_sync_now(
    lock: State<'_, OpLock>,
    distros: Vec<String>,
) -> Result<Vec<WslDistroSyncOutcome>, String> {
    let _guard = lock.0.lock().await;
    tauri::async_runtime::spawn_blocking(move || {
        let orch = SwitchOrchestrator::open_default().map_err(|e| e.to_string())?;
        orch.sync_wsl_now(&distros).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task join error: {e}"))?
}

#[tauri::command]
pub async fn recover_incomplete_switch(
    app: AppHandle,
    lock: State<'_, OpLock>,
) -> Result<Option<SwitchReport>, String> {
    let _guard = lock.0.lock().await;
    let res = tauri::async_runtime::spawn_blocking(|| {
        let orch = SwitchOrchestrator::open_default().map_err(|e| e.to_string())?;
        orch.recover_incomplete_switch().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task join error: {e}"))??;

    refresh_tray_menu(&app);
    Ok(res)
}

#[tauri::command]
pub async fn promote_login_stash(
    app: AppHandle,
    lock: State<'_, OpLock>,
    selector: Option<String>,
    alias: Option<String>,
) -> Result<AccountSummary, String> {
    let _guard = lock.0.lock().await;
    let res = tauri::async_runtime::spawn_blocking(move || {
        let orch = SwitchOrchestrator::open_default().map_err(|e| e.to_string())?;
        orch.promote_login_stash(selector.as_deref(), alias)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task join error: {e}"))??;

    refresh_tray_menu(&app);
    Ok(res)
}
