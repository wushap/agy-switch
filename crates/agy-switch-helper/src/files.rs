use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use agy_switch_protocol::{CREDENTIAL_USER_SCOPE_FILENAME, JETSKI_TOKEN_FILENAME};
use anyhow::{Context, Result};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

pub fn home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .context("HOME environment variable is not set")
}

pub fn jetski_token_path() -> Result<PathBuf> {
    Ok(home_dir()?.join(".gemini").join(JETSKI_TOKEN_FILENAME))
}

pub fn candidate_user_scope_paths() -> Result<Vec<PathBuf>> {
    let home = home_dir()?;
    Ok(vec![
        home.join(".config")
            .join("Antigravity")
            .join(CREDENTIAL_USER_SCOPE_FILENAME),
        home.join(".gemini").join(CREDENTIAL_USER_SCOPE_FILENAME),
        home.join(".antigravity-server")
            .join(CREDENTIAL_USER_SCOPE_FILENAME),
    ])
}

/// If `~/.gemini/jetski-standalone-oauth-token` already exists, atomically overwrite it
/// with mode `0600`. Does nothing if the file does not exist.
pub fn sync_jetski_if_exists(raw_json: &str) -> Result<bool> {
    let path = jetski_token_path()?;
    if !path.is_file() {
        return Ok(false);
    }
    atomic_write_0600(&path, raw_json.as_bytes())?;
    Ok(true)
}

/// Remove `~/.gemini/jetski-standalone-oauth-token` if it exists.
pub fn remove_jetski_if_exists() -> Result<bool> {
    let path = jetski_token_path()?;
    if !path.exists() {
        return Ok(false);
    }
    fs::remove_file(&path)?;
    Ok(true)
}

/// Remove any existing `credential-user-scope` cache files inside WSL.
pub fn clean_user_scope_caches() -> Result<Vec<String>> {
    let mut removed = Vec::new();
    for path in candidate_user_scope_paths()? {
        if path.exists() {
            fs::remove_file(&path)
                .with_context(|| format!("failed to remove {}", path.display()))?;
            removed.push(path.display().to_string());
        }
    }
    Ok(removed)
}

pub fn existing_user_scope_caches() -> Vec<String> {
    candidate_user_scope_paths()
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.exists())
        .map(|p| p.display().to_string())
        .collect()
}

fn atomic_write_0600(target: &Path, bytes: &[u8]) -> Result<()> {
    let parent = target.parent().context("target path has no parent")?;
    fs::create_dir_all(parent)?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("token");
    let pid = std::process::id();
    let tmp_path = parent.join(format!(".{file_name}.{pid}.tmp"));

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);

    {
        let mut f = opts
            .open(&tmp_path)
            .with_context(|| format!("failed to create temp file {}", tmp_path.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }

    fs::rename(&tmp_path, target)
        .with_context(|| format!("failed to atomically replace {}", target.display()))?;
    Ok(())
}
