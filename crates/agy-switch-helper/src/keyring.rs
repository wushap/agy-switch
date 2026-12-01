use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Command;

use agy_switch_protocol::{
    CollectionStatus, CredentialPayload, HelperApplyResult, HelperClearResult, HelperProbeResult,
    HelperReadResult, LINUX_SECRET_LABEL, LINUX_SECRET_SERVICE, LINUX_SECRET_USERNAME,
};
use anyhow::{anyhow, Context, Result};
use secret_service::{Collection, EncryptionType, SecretService};

use crate::files;

/// Ensure `DBUS_SESSION_BUS_ADDRESS` is set for non-interactive `wsl.exe -d <distro> -- ...` calls
/// by falling back to the systemd user bus at `/run/user/<uid>/bus` when available.
pub fn ensure_dbus_env() -> Option<String> {
    if let Ok(addr) = std::env::var("DBUS_SESSION_BUS_ADDRESS") {
        let trimmed = addr.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let candidate = Path::new(xdg.trim()).join("bus");
        if candidate.exists() {
            let addr = format!("unix:path={}", candidate.display());
            std::env::set_var("DBUS_SESSION_BUS_ADDRESS", &addr);
            return Some(addr);
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata("/proc/self") {
            let uid = meta.uid();
            let runtime_dir = format!("/run/user/{uid}");
            let bus_path = format!("{runtime_dir}/bus");
            if Path::new(&bus_path).exists() {
                if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
                    std::env::set_var("XDG_RUNTIME_DIR", &runtime_dir);
                }
                let addr = format!("unix:path={bus_path}");
                std::env::set_var("DBUS_SESSION_BUS_ADDRESS", &addr);
                return Some(addr);
            }
        }
    }

    None
}

fn secret_attributes() -> HashMap<&'static str, &'static str> {
    let mut map = HashMap::with_capacity(2);
    map.insert("service", LINUX_SECRET_SERVICE);
    map.insert("username", LINUX_SECRET_USERNAME);
    map
}

fn detect_installed_backends() -> Vec<String> {
    let candidates = [
        "pass",
        "pass-secret-service",
        "gnome-keyring-daemon",
        "secret-tool",
        "dbus-daemon",
    ];
    let mut found = Vec::new();
    for bin in candidates {
        if Command::new("sh")
            .args(["-c", &format!("command -v {bin} >/dev/null 2>&1")])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            found.push(bin.to_string());
        }
    }
    found
}

fn has_systemd_running() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

pub async fn probe() -> HelperProbeResult {
    let dbus_address = ensure_dbus_env();
    let available_backends = detect_installed_backends();
    let has_systemd = has_systemd_running();
    let jetski_file_exists = files::jetski_token_path()
        .map(|p| p.is_file())
        .unwrap_or(false);
    let user_scope_caches = files::existing_user_scope_caches();

    let ss = match SecretService::connect(EncryptionType::Dh).await {
        Ok(ss) => ss,
        Err(e) => {
            return HelperProbeResult {
                ok: false,
                dbus_address,
                dbus_reachable: false,
                secret_service_available: false,
                collections: Vec::new(),
                available_backends,
                has_systemd,
                jetski_file_exists,
                user_scope_caches,
                current_credential_present: false,
                current_email: None,
                message: Some(format!(
                    "Cannot reach org.freedesktop.secrets over D-Bus: {e}"
                )),
            };
        }
    };

    let mut collections = Vec::new();
    let mut any_writable = false;

    if let Ok(all) = ss.get_all_collections().await {
        for col in all {
            let label = col
                .get_label()
                .await
                .unwrap_or_else(|_| "unknown".to_string());
            let locked_before = col.is_locked().await.unwrap_or(true);
            let locked = if locked_before {
                let _ = col.unlock().await;
                col.is_locked().await.unwrap_or(true)
            } else {
                false
            };
            let writable = !locked;
            if writable {
                any_writable = true;
            }
            collections.push(CollectionStatus {
                name: label,
                path: col.collection_path.as_str().to_string(),
                locked,
                writable,
            });
        }
    }

    let read_res = read_with_service(&ss).await;
    let current_credential_present = read_res.found;
    let current_email = read_res.payload.as_ref().and_then(|p| p.email());

    let message = if !any_writable {
        Some("Secret Service reached, but no unlocked/writable collection is available".to_string())
    } else {
        None
    };

    HelperProbeResult {
        ok: any_writable,
        dbus_address,
        dbus_reachable: true,
        secret_service_available: true,
        collections,
        available_backends,
        has_systemd,
        jetski_file_exists,
        user_scope_caches,
        current_credential_present,
        current_email,
        message,
    }
}

pub async fn read() -> HelperReadResult {
    let _ = ensure_dbus_env();
    let ss = match SecretService::connect(EncryptionType::Dh).await {
        Ok(ss) => ss,
        Err(e) => {
            return HelperReadResult {
                found: false,
                source_collection: None,
                payload: None,
                message: Some(format!("Secret Service unavailable: {e}")),
            };
        }
    };
    read_with_service(&ss).await
}

async fn read_with_service(ss: &SecretService<'_>) -> HelperReadResult {
    let targets = collect_target_collections(ss).await;
    let attrs = secret_attributes();

    for (name, col) in targets {
        if col.is_locked().await.unwrap_or(false) {
            let _ = col.unlock().await;
        }
        if let Ok(items) = col.search_items(attrs.clone()).await {
            for item in items {
                if let Ok(secret) = item.get_secret().await {
                    if let Ok(payload) = CredentialPayload::from_json_bytes(&secret) {
                        if !payload.has_auth_tokens() {
                            continue;
                        }
                        return HelperReadResult {
                            found: true,
                            source_collection: Some(name),
                            payload: Some(payload),
                            message: None,
                        };
                    }
                }
            }
        }
    }

    HelperReadResult {
        found: false,
        source_collection: None,
        payload: None,
        message: None,
    }
}

/// Apply credential to BOTH `login` and `default` collections (deduplicating if they share
/// the same D-Bus object path), sync `~/.gemini/jetski-standalone-oauth-token` if present (0600),
/// clean `credential-user-scope` caches, and read-back verify `refresh_token`.
pub async fn apply(payload: &CredentialPayload) -> HelperApplyResult {
    let _ = ensure_dbus_env();
    let raw_json = match payload.to_compact_json() {
        Ok(j) => j,
        Err(e) => {
            return HelperApplyResult {
                ok: false,
                written_collections: Vec::new(),
                verified: false,
                jetski_updated: false,
                cleaned_cache_paths: Vec::new(),
                warnings: Vec::new(),
                error: Some(format!("failed to serialize credential JSON: {e}")),
            };
        }
    };

    let ss = match SecretService::connect(EncryptionType::Dh).await {
        Ok(ss) => ss,
        Err(e) => {
            return HelperApplyResult {
                ok: false,
                written_collections: Vec::new(),
                verified: false,
                jetski_updated: false,
                cleaned_cache_paths: Vec::new(),
                warnings: Vec::new(),
                error: Some(format!(
                    "D-Bus org.freedesktop.secrets connection failed: {e}"
                )),
            };
        }
    };

    let targets = collect_target_collections(&ss).await;
    if targets.is_empty() {
        return HelperApplyResult {
            ok: false,
            written_collections: Vec::new(),
            verified: false,
            jetski_updated: false,
            cleaned_cache_paths: Vec::new(),
            warnings: Vec::new(),
            error: Some(
                "No Secret Service collections (default/login) found; run `agy-switch wsl init`"
                    .to_string(),
            ),
        };
    }

    let attrs = secret_attributes();
    let mut written_collections = Vec::new();
    let mut warnings = Vec::new();

    for (name, col) in &targets {
        if col.is_locked().await.unwrap_or(false) {
            if let Err(e) = col.unlock().await {
                warnings.push(format!("failed to unlock collection '{name}': {e}"));
                continue;
            }
        }
        match col
            .create_item(
                LINUX_SECRET_LABEL,
                attrs.clone(),
                raw_json.as_bytes(),
                true,
                "text/plain",
            )
            .await
        {
            Ok(_) => written_collections.push(name.clone()),
            Err(e) => warnings.push(format!("failed to write collection '{name}': {e}")),
        }
    }

    if written_collections.is_empty() {
        return HelperApplyResult {
            ok: false,
            written_collections,
            verified: false,
            jetski_updated: false,
            cleaned_cache_paths: Vec::new(),
            warnings,
            error: Some("Failed to write credential to any Secret Service collection".to_string()),
        };
    }

    // Sync `~/.gemini/jetski-standalone-oauth-token` (only if it already exists, mode 0600)
    let jetski_updated = match files::sync_jetski_if_exists(&raw_json) {
        Ok(updated) => updated,
        Err(e) => {
            warnings.push(format!("jetski file sync failed: {e}"));
            false
        }
    };

    // Clean WSL `credential-user-scope` caches if present
    let cleaned_cache_paths = match files::clean_user_scope_caches() {
        Ok(paths) => paths,
        Err(e) => {
            warnings.push(format!("cache cleanup failed: {e}"));
            Vec::new()
        }
    };

    // Read-back verification of `refresh_token`
    let expected_rt = payload.refresh_token();
    let verified = match verify_written(&ss, expected_rt).await {
        Ok(v) => v,
        Err(e) => {
            warnings.push(format!("verification read error: {e}"));
            false
        }
    };

    let error = if !verified {
        Some("Read-back verification failed: refresh_token mismatch in Secret Service".to_string())
    } else {
        None
    };

    HelperApplyResult {
        ok: verified,
        written_collections,
        verified,
        jetski_updated,
        cleaned_cache_paths,
        warnings,
        error,
    }
}

pub async fn clear(clear_jetski_file: bool) -> HelperClearResult {
    let _ = ensure_dbus_env();
    let mut cleared_collections = Vec::new();
    let mut error = None;

    match SecretService::connect(EncryptionType::Dh).await {
        Ok(ss) => {
            let targets = collect_target_collections(&ss).await;
            let attrs = secret_attributes();
            for (name, col) in targets {
                if col.is_locked().await.unwrap_or(false) {
                    let _ = col.unlock().await;
                }
                if let Ok(items) = col.search_items(attrs.clone()).await {
                    let mut deleted_any = false;
                    for item in items {
                        if item.delete().await.is_ok() {
                            deleted_any = true;
                        }
                    }
                    if deleted_any {
                        cleared_collections.push(name);
                    }
                }
            }
        }
        Err(e) => {
            error = Some(format!("Secret Service unavailable: {e}"));
        }
    }

    let cleaned_cache_paths = files::clean_user_scope_caches().unwrap_or_default();
    let jetski_cleared = if clear_jetski_file {
        files::remove_jetski_if_exists().unwrap_or(false)
    } else {
        false
    };

    HelperClearResult {
        ok: error.is_none(),
        cleared_collections,
        cleaned_cache_paths,
        jetski_cleared,
        error,
    }
}

async fn verify_written(ss: &SecretService<'_>, expected_rt: Option<&str>) -> Result<bool> {
    let read_res = read_with_service(ss).await;
    let payload = read_res
        .payload
        .ok_or_else(|| anyhow!("no credential found during read-back verification"))?;
    Ok(payload.refresh_token() == expected_rt)
}

/// Collect both `default` and `login` collections (deduplicated by D-Bus object path).
async fn collect_target_collections<'a>(
    ss: &'a SecretService<'a>,
) -> Vec<(String, Collection<'a>)> {
    let mut seen_paths = HashSet::new();
    let mut out = Vec::new();

    // 1. Default collection
    if let Ok(def) = ss.get_default_collection().await {
        let path = def.collection_path.as_str().to_string();
        if seen_paths.insert(path) {
            let label = def
                .get_label()
                .await
                .unwrap_or_else(|_| "default".to_string());
            out.push((format!("default({label})"), def));
        }
    }

    // 2. Explicit `login` collection by alias or label
    if let Ok(login_col) = ss.get_collection_by_alias("login").await {
        let path = login_col.collection_path.as_str().to_string();
        if seen_paths.insert(path) {
            out.push(("login".to_string(), login_col));
        }
    }

    // 3. Scan all collections for any collection labeled "login" or "default"
    if let Ok(all) = ss.get_all_collections().await {
        for col in all {
            let path = col.collection_path.as_str().to_string();
            if seen_paths.contains(&path) {
                continue;
            }
            let label = col.get_label().await.unwrap_or_default();
            let lower = label.to_ascii_lowercase();
            if lower == "login"
                || lower == "default"
                || path.ends_with("/login")
                || path.ends_with("/default")
            {
                seen_paths.insert(path);
                out.push((label, col));
            }
        }
    }

    out
}

pub fn read_stdin_json<T: serde::de::DeserializeOwned>() -> Result<T> {
    use std::io::Read;
    let mut buf = String::new();
    std::io::stdin()
        .read_to_string(&mut buf)
        .context("failed to read JSON request from stdin")?;
    serde_json::from_str(&buf).context("failed to parse JSON request from stdin")
}
