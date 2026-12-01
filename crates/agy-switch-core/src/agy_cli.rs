use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{debug, info};

use crate::config::AppConfig;
use crate::error::{CoreError, Result};
use crate::process_util::run_command_with_timeout;
use crate::vault::QuotaSnapshot;

const QUOTA_CMD_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum LoginLauncher {
    AgyCli,
    DesktopApp,
}

/// Locate official `agy.exe` binary on Windows.
pub fn find_agy_exe(config: &AppConfig) -> Option<PathBuf> {
    if let Some(ref p) = config.agy_cli_path {
        if p.is_file() {
            return Some(p.clone());
        }
    }

    // Check %USERPROFILE%\.gemini\bin\agy.exe (standard installer location)
    if let Some(home) = dirs::home_dir() {
        let candidate = home.join(".gemini").join("bin").join("agy.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    // Check %LOCALAPPDATA%\agy\bin\agy.exe (official install.ps1 default path)
    if let Some(local) = dirs::data_local_dir() {
        let candidate = local.join("agy").join("bin").join("agy.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    // Check %APPDATA%\Antigravity\bin\agy.exe
    if let Some(cfg_dir) = dirs::config_dir() {
        let candidate = cfg_dir.join("Antigravity").join("bin").join("agy.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    // Check PATH (on Windows strictly look for `agy.exe` to avoid non-exe shims/remnants)
    #[cfg(windows)]
    {
        find_in_path("agy.exe")
    }
    #[cfg(not(windows))]
    {
        find_in_path("agy")
    }
}

/// Locate official `Antigravity.exe` (2.0 Desktop) on Windows.
pub fn find_desktop_exe(config: &AppConfig) -> Option<PathBuf> {
    if let Some(ref p) = config.desktop_exe_path {
        if p.is_file() {
            return Some(p.clone());
        }
    }

    if let Some(local) = dirs::data_local_dir() {
        let candidate = local
            .join("Programs")
            .join("antigravity")
            .join("Antigravity.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Locate official `Antigravity IDE.exe` on Windows.
pub fn find_ide_exe(config: &AppConfig) -> Option<PathBuf> {
    if let Some(ref p) = config.ide_exe_path {
        if p.is_file() {
            return Some(p.clone());
        }
    }

    if let Some(local) = dirs::data_local_dir() {
        let candidate = local
            .join("Programs")
            .join("Antigravity IDE")
            .join("Antigravity IDE.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Fetch quota strictly through official local `agy -p /usage --output-format json`.
/// Never issues any direct HTTP requests from `agy-switch`.
pub fn fetch_quota_via_official_agy(config: &AppConfig) -> Result<QuotaSnapshot> {
    let agy = find_agy_exe(config).ok_or_else(|| {
        CoreError::ClientNotFound(
            "agy.exe not found in %USERPROFILE%\\.gemini\\bin or PATH".to_string(),
        )
    })?;

    debug!(exe = %agy.display(), "Invoking official `agy -p /usage --output-format json`");
    let mut cmd = Command::new(&agy);
    cmd.args(["-p", "/usage", "--output-format", "json"]);
    let output = run_command_with_timeout(
        &mut cmd,
        None,
        QUOTA_CMD_TIMEOUT,
        "agy -p /usage --output-format json",
    )?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

    if !output.status.success() && stdout.is_empty() {
        return Err(CoreError::Io(std::io::Error::other(format!(
            "official agy /usage failed (code {:?}): {stderr}",
            output.status.code()
        ))));
    }

    let raw = parse_json_from_cli_output(&stdout).unwrap_or_else(|| {
        serde_json::json!({
            "raw_stdout": stdout,
            "raw_stderr": stderr,
            "exit_code": output.status.code(),
        })
    });

    let summary = summarize_usage_json(&raw);

    Ok(QuotaSnapshot {
        captured_at: Utc::now(),
        raw,
        summary,
    })
}

/// Spawn the official Antigravity client (`agy.exe` or `Antigravity.exe`) so the user can
/// complete native Google OAuth login directly inside the official software.
pub fn spawn_official_login(config: &AppConfig, launcher: LoginLauncher) -> Result<(PathBuf, Child)> {
    match launcher {
        LoginLauncher::AgyCli => {
            let exe = find_agy_exe(config).ok_or_else(|| {
                CoreError::ClientNotFound(
                    "agy.exe not found; set config `agy_cli_path` or install Antigravity CLI"
                        .to_string(),
                )
            })?;
            info!(exe = %exe.display(), "Launching official agy.exe for native OAuth login");
            let mut cmd = Command::new(&exe);
            // Ensure an interactive console window opens even when launched from the GUI app.
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(crate::process_util::CREATE_NEW_CONSOLE);
            }
            let child = cmd.spawn()?;
            Ok((exe, child))
        }
        LoginLauncher::DesktopApp => {
            let exe = find_desktop_exe(config).ok_or_else(|| {
                CoreError::ClientNotFound(
                    "Antigravity.exe not found; set config `desktop_exe_path`".to_string(),
                )
            })?;
            info!(exe = %exe.display(), "Launching official Antigravity.exe for native OAuth login");
            let child = Command::new(&exe).spawn()?;
            Ok((exe, child))
        }
    }
}

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn parse_json_from_cli_output(stdout: &str) -> Option<Value> {
    if let Ok(v) = serde_json::from_str::<Value>(stdout) {
        return Some(v);
    }
    // Fallback: locate the first `{` and last `}` in case CLI printed banner lines.
    let start = stdout.find('{')?;
    let end = stdout.rfind('}')?;
    if end > start {
        serde_json::from_str::<Value>(&stdout[start..=end]).ok()
    } else {
        None
    }
}

fn summarize_usage_json(raw: &Value) -> Option<String> {
    if let Some(obj) = raw.as_object() {
        for key in ["result", "response", "text", "summary", "message"] {
            if let Some(s) = obj.get(key).and_then(Value::as_str) {
                let compact = s.lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join(" | ");
                if !compact.is_empty() {
                    let truncated: String = compact.chars().take(160).collect();
                    return Some(truncated);
                }
            }
        }
        if let Some(stats) = obj.get("usage").or_else(|| obj.get("quota")) {
            let s = stats.to_string();
            return Some(s.chars().take(160).collect());
        }
    }
    None
}
