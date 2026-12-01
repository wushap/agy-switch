use std::sync::Arc;

use agy_switch_core::{SwitchOptions, SwitchOrchestrator};
use serde::Serialize;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Wry};
use tokio::sync::Mutex;
use tracing::{error, info};

pub const TRAY_ID: &str = "agy-switch-tray";

#[derive(Debug, Clone, Serialize)]
pub struct TrayActionEvent {
    pub kind: String,
    pub ok: bool,
    pub message: String,
}

pub struct OpLock(pub Arc<Mutex<()>>);

pub fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let menu = build_tray_menu(app.handle())?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("agy-switch — Antigravity 离线多端账号切换")
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .on_menu_event(|app, event| {
            handle_tray_menu_event(app, event.id().as_ref());
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    builder.build(app)?;
    Ok(())
}

pub fn refresh_tray_menu(app: &AppHandle) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        match build_tray_menu(app) {
            Ok(menu) => {
                if let Err(e) = tray.set_menu(Some(menu)) {
                    error!("Failed to update tray menu: {e}");
                }
            }
            Err(e) => error!("Failed to rebuild tray menu: {e}"),
        }
    }
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn build_tray_menu(app: &AppHandle) -> tauri::Result<Menu<Wry>> {
    let menu = Menu::new(app)?;

    let status_opt = SwitchOrchestrator::open_default()
        .and_then(|o| o.status())
        .ok();

    let header_text = match status_opt
        .as_ref()
        .and_then(|s| s.active_host_identity.as_ref())
    {
        Some(ident) => format!(
            "当前账号: {}",
            ident.email.as_deref().unwrap_or(&ident.id)
        ),
        None => "当前账号: 未登录".to_string(),
    };

    let header = MenuItem::with_id(app, "info:header", header_text, false, None::<&str>)?;
    menu.append(&header)?;
    menu.append(&PredefinedMenuItem::separator(app)?)?;

    if let Some(ref st) = status_opt {
        if st.accounts.is_empty() {
            let empty = MenuItem::with_id(app, "info:empty", "Vault 暂无已收录账号", false, None::<&str>)?;
            menu.append(&empty)?;
        } else {
            for acc in &st.accounts {
                let prefix = if acc.is_active { "✓ " } else { "   " };
                let label = format!("{prefix}{}", acc.label);
                let id = format!("switch:{}", acc.id);
                let item = MenuItem::with_id(app, id, label, true, None::<&str>)?;
                menu.append(&item)?;
            }
        }
    }

    menu.append(&PredefinedMenuItem::separator(app)?)?;
    menu.append(&MenuItem::with_id(
        app,
        "action:sync_wsl",
        "同步当前号到 WSL",
        true,
        None::<&str>,
    )?)?;
    menu.append(&MenuItem::with_id(
        app,
        "action:refresh_quota",
        "刷新当前账号额度",
        true,
        None::<&str>,
    )?)?;
    menu.append(&MenuItem::with_id(
        app,
        "action:show",
        "打开主界面",
        true,
        None::<&str>,
    )?)?;
    menu.append(&PredefinedMenuItem::separator(app)?)?;
    menu.append(&MenuItem::with_id(
        app,
        "action:quit",
        "退出 agy-switch",
        true,
        None::<&str>,
    )?)?;

    Ok(menu)
}

fn handle_tray_menu_event(app: &AppHandle, id: &str) {
    if id == "action:show" {
        show_main_window(app);
        return;
    }

    if id == "action:quit" {
        app.exit(0);
        return;
    }

    let app_handle = app.clone();
    let lock = app.state::<OpLock>().0.clone();

    if let Some(account_id) = id.strip_prefix("switch:").map(ToOwned::to_owned) {
        tauri::async_runtime::spawn(async move {
            let _guard = lock.lock().await;
            info!(account = %account_id, "Tray quick-switch triggered");
            let res = tauri::async_runtime::spawn_blocking(move || {
                let orch = SwitchOrchestrator::open_default()?;
                orch.switch_account(&account_id, SwitchOptions::default())
            })
            .await;

            let event = match res {
                Ok(Ok(report)) => TrayActionEvent {
                    kind: "switch".into(),
                    ok: report.transaction_completed,
                    message: format!("已切换至 {}", report.target_label),
                },
                Ok(Err(e)) => TrayActionEvent {
                    kind: "switch".into(),
                    ok: false,
                    message: format!("切换失败: {e}"),
                },
                Err(e) => TrayActionEvent {
                    kind: "switch".into(),
                    ok: false,
                    message: format!("切换任务异常: {e}"),
                },
            };

            refresh_tray_menu(&app_handle);
            let _ = app_handle.emit("agy:tray-action", &event);
            let _ = app_handle.emit("agy:state-changed", ());
        });
        return;
    }

    if id == "action:sync_wsl" {
        tauri::async_runtime::spawn(async move {
            let _guard = lock.lock().await;
            let res = tauri::async_runtime::spawn_blocking(|| {
                let orch = SwitchOrchestrator::open_default()?;
                orch.sync_wsl_now(&[])
            })
            .await;

            let event = match res {
                Ok(Ok(outcomes)) => {
                    let ok_count = outcomes.iter().filter(|o| o.ok).count();
                    TrayActionEvent {
                        kind: "wsl_sync".into(),
                        ok: ok_count == outcomes.len(),
                        message: if outcomes.is_empty() {
                            "未配置需要同步的 WSL 发行版".into()
                        } else {
                            format!("WSL 同步完成: {ok_count}/{} 成功", outcomes.len())
                        },
                    }
                }
                Ok(Err(e)) => TrayActionEvent {
                    kind: "wsl_sync".into(),
                    ok: false,
                    message: format!("WSL 同步失败: {e}"),
                },
                Err(e) => TrayActionEvent {
                    kind: "wsl_sync".into(),
                    ok: false,
                    message: format!("WSL 同步任务异常: {e}"),
                },
            };
            let _ = app_handle.emit("agy:tray-action", &event);
            let _ = app_handle.emit("agy:state-changed", ());
        });
        return;
    }

    if id == "action:refresh_quota" {
        tauri::async_runtime::spawn(async move {
            let _guard = lock.lock().await;
            let res = tauri::async_runtime::spawn_blocking(|| {
                let orch = SwitchOrchestrator::open_default()?;
                orch.refresh_active_quota()
            })
            .await;

            let event = match res {
                Ok(Ok((acc, _snap))) => TrayActionEvent {
                    kind: "quota".into(),
                    ok: true,
                    message: format!("已更新 {} 的额度快照", acc.label),
                },
                Ok(Err(e)) => TrayActionEvent {
                    kind: "quota".into(),
                    ok: false,
                    message: format!("获取额度失败: {e}"),
                },
                Err(e) => TrayActionEvent {
                    kind: "quota".into(),
                    ok: false,
                    message: format!("额度任务异常: {e}"),
                },
            };
            let _ = app_handle.emit("agy:tray-action", &event);
            let _ = app_handle.emit("agy:state-changed", ());
        });
    }
}
