use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

/// Persistent non-secret configuration for `agy-switch`.
/// Designed to be shared directly by both the CLI and a future Tauri GUI/tray app.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    /// Whether switching accounts also syncs selected WSL2 distros.
    pub sync_wsl_on_switch: bool,
    /// Explicitly selected WSL2 distros to sync on every switch.
    pub wsl_distros: Vec<String>,
    /// Automatically include any WSL distro currently connected by a running Antigravity IDE (`--remote wsl+<distro>`).
    pub auto_include_ide_wsl_distro: bool,
    /// Whether switching accounts gracefully restarts running Antigravity IDE 2.6.0+ instances.
    pub manage_ide_on_switch: bool,
    /// Timeout (ms) waiting for IDE processes to exit cleanly after WM_CLOSE.
    pub ide_shutdown_timeout_ms: u64,
    /// Optional explicit path to `agy.exe`.
    pub agy_cli_path: Option<PathBuf>,
    /// Optional explicit path to `Antigravity.exe` (2.0 Desktop).
    pub desktop_exe_path: Option<PathBuf>,
    /// Optional explicit path to `Antigravity IDE.exe`.
    pub ide_exe_path: Option<PathBuf>,
    /// Optional external Linux helper binary path (overrides embedded helper).
    pub wsl_helper_override_path: Option<PathBuf>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            sync_wsl_on_switch: true,
            wsl_distros: Vec::new(),
            auto_include_ide_wsl_distro: true,
            manage_ide_on_switch: true,
            ide_shutdown_timeout_ms: 8_000,
            agy_cli_path: None,
            desktop_exe_path: None,
            ide_exe_path: None,
            wsl_helper_override_path: None,
        }
    }
}

/// Resolves the application data directory (`%APPDATA%\agy-switch` or `AGY_SWITCH_DATA_DIR`).
pub fn data_dir() -> Result<PathBuf> {
    if let Ok(override_dir) = std::env::var("AGY_SWITCH_DATA_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let base = dirs::config_dir()
        .or_else(dirs::data_local_dir)
        .ok_or_else(|| {
            CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "cannot resolve %APPDATA% directory",
            ))
        })?;
    Ok(base.join("agy-switch"))
}

pub fn config_path_in(dir: &Path) -> PathBuf {
    dir.join("config.json")
}

pub fn vault_path_in(dir: &Path) -> PathBuf {
    dir.join("vault.dpapi")
}

impl AppConfig {
    pub fn load() -> Result<Self> {
        let dir = data_dir()?;
        Self::load_from_dir(&dir)
    }

    pub fn load_from_dir(dir: &Path) -> Result<Self> {
        let path = config_path_in(dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&path)?;
        let cfg: Self = serde_json::from_str(&raw)?;
        Ok(cfg)
    }

    pub fn save(&self) -> Result<()> {
        let dir = data_dir()?;
        self.save_to_dir(&dir)
    }

    pub fn save_to_dir(&self, dir: &Path) -> Result<()> {
        fs::create_dir_all(dir)?;
        let path = config_path_in(dir);
        let bytes = serde_json::to_vec_pretty(self)?;
        crate::vault::atomic_write_bytes(&path, &bytes)
    }
}
