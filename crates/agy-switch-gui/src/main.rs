#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod tray;

use std::sync::Arc;

use tauri::WindowEvent;
use tokio::sync::Mutex;
use tracing_subscriber::EnvFilter;

use tray::OpLock;

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    tauri::Builder::default()
        .manage(OpLock(Arc::new(Mutex::new(()))))
        .setup(|app| {
            tray::setup_tray(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            // Minimize to system tray instead of quitting when clicking X on the main window.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_status,
            commands::import_current,
            commands::add_account,
            commands::switch_account,
            commands::set_alias,
            commands::remove_account,
            commands::refresh_quota,
            commands::update_config,
            commands::wsl_probe,
            commands::wsl_init,
            commands::wsl_sync_now,
            commands::recover_incomplete_switch,
            commands::promote_login_stash,
        ])
        .run(tauri::generate_context!())
        .expect("error while running agy-switch GUI");
}
