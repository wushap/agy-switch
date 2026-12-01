pub mod dpapi;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use agy_switch_protocol::{AccountIdentity, CredentialPayload};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{data_dir, vault_path_in};
use crate::error::{CoreError, Result};

const VAULT_SCHEMA_VERSION: u32 = 1;

/// Offline quota snapshot captured exclusively from official local `agy -p /usage --output-format json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotaSnapshot {
    pub captured_at: DateTime<Utc>,
    /// Raw JSON returned by official `agy -p /usage --output-format json`.
    pub raw: Value,
    /// Human-readable one-line summary extracted best-effort from `raw`.
    pub summary: Option<String>,
}

/// Single account stored inside the encrypted Account Vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountRecord {
    /// Deterministic offline ID (`sub:...`, `rt:...`, or `email:...`).
    pub id: String,
    pub identity: AccountIdentity,
    /// Optional user-assigned friendly name / alias (e.g. "work", "personal").
    pub alias: Option<String>,
    /// Full raw `gemini:antigravity` JSON credential snapshot (unstripped).
    pub keyring_payload: CredentialPayload,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_switched_at: Option<DateTime<Utc>>,
    pub quota_snapshot: Option<QuotaSnapshot>,
}

impl AccountRecord {
    pub fn display_label(&self) -> String {
        if let Some(ref alias) = self.alias {
            if let Some(ref email) = self.identity.email {
                return format!("{alias} ({email})");
            }
            return alias.clone();
        }
        if let Some(ref email) = self.identity.email {
            return email.clone();
        }
        self.id.clone()
    }
}

/// Unrecognized active credential backed up verbatim before switching or adding an account,
/// preventing accidental account loss.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginStash {
    pub stashed_at: DateTime<Utc>,
    pub source: String,
    pub identity: AccountIdentity,
    pub payload: CredentialPayload,
}

/// Persistent transaction marker set before mutating host/IDE/WSL targets and cleared only
/// after verification succeeds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwitchIncompleteMarker {
    pub target_account_id: String,
    pub previous_account_id: Option<String>,
    pub started_at: DateTime<Utc>,
    pub host_written: bool,
    pub wsl_distros_synced: Vec<String>,
    pub wsl_distros_failed: Vec<String>,
}

/// Encrypted local Account Vault (`vault.dpapi`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountVault {
    pub schema_version: u32,
    pub active_account_id: Option<String>,
    pub accounts: BTreeMap<String, AccountRecord>,
    pub switch_incomplete: Option<SwitchIncompleteMarker>,
    /// Multi-slot stash keyed by canonical account ID so multiple unrecognized accounts
    /// (across consecutive switches or divergent Windows/WSL states) never overwrite each other.
    #[serde(default)]
    pub login_stashes: BTreeMap<String, LoginStash>,
    /// Legacy single-slot stash kept only for seamless backward-compatible deserialization.
    #[serde(default, skip_serializing, rename = "login_stash")]
    legacy_login_stash: Option<LoginStash>,
}

impl Default for AccountVault {
    fn default() -> Self {
        Self {
            schema_version: VAULT_SCHEMA_VERSION,
            active_account_id: None,
            accounts: BTreeMap::new(),
            switch_incomplete: None,
            login_stashes: BTreeMap::new(),
            legacy_login_stash: None,
        }
    }
}

/// Persistent store backed by DPAPI-encrypted file on Windows.
#[derive(Debug, Clone)]
pub struct VaultStore {
    path: PathBuf,
}

impl VaultStore {
    pub fn open_default() -> Result<Self> {
        let dir = data_dir()?;
        Ok(Self::from_dir(&dir))
    }

    pub fn from_dir(dir: &Path) -> Self {
        Self {
            path: vault_path_in(dir),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<AccountVault> {
        if !self.path.exists() {
            return Ok(AccountVault::default());
        }
        let ciphertext = fs::read(&self.path)?;
        if ciphertext.is_empty() {
            return Ok(AccountVault::default());
        }
        let plaintext = dpapi::unprotect(&ciphertext)?;
        let mut vault: AccountVault = serde_json::from_slice(&plaintext)?;
        vault.migrate_legacy_stash();
        Ok(vault)
    }

    pub fn save(&self, vault: &AccountVault) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let plaintext = serde_json::to_vec(vault)?;
        let ciphertext = dpapi::protect(&plaintext)?;
        atomic_write_bytes(&self.path, &ciphertext)
    }
}

impl AccountVault {
    /// Insert or update an account from a `CredentialPayload`, merging fresher tokens
    /// without losing rich metadata (`id_token` / `alias` / `quota_snapshot`).
    pub fn upsert_credential(
        &mut self,
        payload: CredentialPayload,
        alias: Option<String>,
    ) -> Result<&AccountRecord> {
        let identity = payload.compute_identity()?;
        let now = Utc::now();

        // Check if an existing account matches by ID, refresh_token, or email
        let existing_id = self.find_matching_id(&identity, &payload);
        let key = existing_id.unwrap_or_else(|| identity.id.clone());

        if let Some(existing) = self.accounts.get_mut(&key) {
            let merged = if payload.is_fresher_than(&existing.keyring_payload)
                || existing.keyring_payload.refresh_token() != payload.refresh_token()
            {
                existing.keyring_payload.merge_fresher(&payload)
            } else {
                payload.merge_fresher(&existing.keyring_payload)
            };
            existing.keyring_payload = merged;
            if let Ok(new_ident) = existing.keyring_payload.compute_identity() {
                if existing.identity.email.is_none() {
                    existing.identity.email = new_ident.email;
                }
                if existing.identity.sub.is_none() {
                    existing.identity.sub = new_ident.sub;
                }
                if existing.identity.display_name.is_none() {
                    existing.identity.display_name = new_ident.display_name;
                }
            }
            if let Some(a) = alias.filter(|s| !s.trim().is_empty()) {
                existing.alias = Some(a.trim().to_string());
            }
            existing.updated_at = now;
        } else {
            let record = AccountRecord {
                id: key.clone(),
                identity,
                alias: alias.filter(|s| !s.trim().is_empty()).map(|s| s.trim().to_string()),
                keyring_payload: payload,
                created_at: now,
                updated_at: now,
                last_switched_at: None,
                quota_snapshot: None,
            };
            self.accounts.insert(key.clone(), record);
        }

        Ok(self.accounts.get(&key).expect("just inserted"))
    }

    /// Match an incoming credential against stored accounts by canonical ID, refresh_token,
    /// OIDC `sub`, or lowercase email.
    pub fn find_matching_id(
        &self,
        identity: &AccountIdentity,
        payload: &CredentialPayload,
    ) -> Option<String> {
        if self.accounts.contains_key(&identity.id) {
            return Some(identity.id.clone());
        }

        if let Some(sub) = identity.sub.as_deref() {
            if let Some((id, _)) = self
                .accounts
                .iter()
                .find(|(_, rec)| rec.identity.sub.as_deref() == Some(sub))
            {
                return Some(id.clone());
            }
        }

        if let Some(rt) = payload.refresh_token() {
            if let Some((id, _)) = self
                .accounts
                .iter()
                .find(|(_, rec)| rec.keyring_payload.refresh_token() == Some(rt))
            {
                return Some(id.clone());
            }
        }

        if let Some(email) = identity.email.as_deref() {
            if let Some((id, _)) = self
                .accounts
                .iter()
                .find(|(_, rec)| rec.identity.email.as_deref() == Some(email))
            {
                return Some(id.clone());
            }
        }

        None
    }

    /// Resolve a user-supplied selector (exact ID, alias, email, or unique prefix).
    pub fn resolve_selector(&self, selector: &str) -> Result<&AccountRecord> {
        let needle = selector.trim();
        let needle_lower = needle.to_lowercase();

        // 1. Exact ID match
        if let Some(rec) = self.accounts.get(needle) {
            return Ok(rec);
        }

        // 2. Exact alias or email match (case-insensitive)
        let exact: Vec<&AccountRecord> = self
            .accounts
            .values()
            .filter(|rec| {
                rec.alias
                    .as_deref()
                    .map(|a| a.eq_ignore_ascii_case(needle))
                    .unwrap_or(false)
                    || rec
                        .identity
                        .email
                        .as_deref()
                        .map(|e| e.eq_ignore_ascii_case(needle))
                        .unwrap_or(false)
            })
            .collect();

        if exact.len() == 1 {
            return Ok(exact[0]);
        }
        if exact.len() > 1 {
            return Err(CoreError::AmbiguousAccount {
                selector: needle.to_string(),
                matches: exact.iter().map(|r| r.display_label()).collect(),
            });
        }

        // 3. Unique prefix / substring match on ID, alias, or email
        let partial: Vec<&AccountRecord> = self
            .accounts
            .values()
            .filter(|rec| {
                rec.id.to_lowercase().starts_with(&needle_lower)
                    || rec
                        .alias
                        .as_deref()
                        .map(|a| a.to_lowercase().contains(&needle_lower))
                        .unwrap_or(false)
                    || rec
                        .identity
                        .email
                        .as_deref()
                        .map(|e| e.to_lowercase().contains(&needle_lower))
                        .unwrap_or(false)
            })
            .collect();

        match partial.len() {
            0 => Err(CoreError::AccountNotFound(needle.to_string())),
            1 => Ok(partial[0]),
            _ => Err(CoreError::AmbiguousAccount {
                selector: needle.to_string(),
                matches: partial.iter().map(|r| r.display_label()).collect(),
            }),
        }
    }

    /// Migrate legacy single-slot `login_stash` field (if present in older vault files)
    /// into the multi-slot `login_stashes` map.
    pub fn migrate_legacy_stash(&mut self) {
        if let Some(old) = self.legacy_login_stash.take() {
            let key = old.identity.id.clone();
            self.login_stashes.entry(key).or_insert(old);
        }
    }

    /// Stash an unrecognized active credential keyed by canonical account ID so consecutive
    /// switches or divergent Windows/WSL logins never overwrite previous backups.
    pub fn stash_unrecognized(
        &mut self,
        payload: CredentialPayload,
        source: impl Into<String>,
    ) -> Result<String> {
        let identity = payload.compute_identity()?;
        let source_str = source.into();
        let existing_key = self.find_matching_stash_id(&identity, &payload);
        let key = existing_key.unwrap_or_else(|| identity.id.clone());

        if let Some(existing) = self.login_stashes.get_mut(&key) {
            let merged = if payload.is_fresher_than(&existing.payload)
                || existing.payload.refresh_token() != payload.refresh_token()
            {
                existing.payload.merge_fresher(&payload)
            } else {
                payload.merge_fresher(&existing.payload)
            };
            existing.payload = merged;
            existing.stashed_at = Utc::now();
            existing.source = source_str;
            if existing.identity.email.is_none() {
                existing.identity.email = identity.email;
            }
            if existing.identity.sub.is_none() {
                existing.identity.sub = identity.sub;
            }
        } else {
            self.login_stashes.insert(
                key.clone(),
                LoginStash {
                    stashed_at: Utc::now(),
                    source: source_str,
                    identity,
                    payload,
                },
            );
        }

        Ok(key)
    }

    pub fn find_matching_stash_id(
        &self,
        identity: &AccountIdentity,
        payload: &CredentialPayload,
    ) -> Option<String> {
        if self.login_stashes.contains_key(&identity.id) {
            return Some(identity.id.clone());
        }
        if let Some(sub) = identity.sub.as_deref() {
            if let Some((id, _)) = self
                .login_stashes
                .iter()
                .find(|(_, s)| s.identity.sub.as_deref() == Some(sub))
            {
                return Some(id.clone());
            }
        }
        if let Some(rt) = payload.refresh_token() {
            if let Some((id, _)) = self
                .login_stashes
                .iter()
                .find(|(_, s)| s.payload.refresh_token() == Some(rt))
            {
                return Some(id.clone());
            }
        }
        if let Some(email) = identity.email.as_deref() {
            if let Some((id, _)) = self
                .login_stashes
                .iter()
                .find(|(_, s)| s.identity.email.as_deref() == Some(email))
            {
                return Some(id.clone());
            }
        }
        None
    }

    /// Resolve a stashed account by optional selector (exact ID, email, or unique prefix).
    /// When `selector` is `None`: returns the sole stash if 1 exists, or an ambiguity error if >1.
    pub fn resolve_stash_id(&self, selector: Option<&str>) -> Result<String> {
        if self.login_stashes.is_empty() {
            return Err(CoreError::AccountNotFound(
                "login_stashes is empty".to_string(),
            ));
        }

        let Some(raw) = selector.map(str::trim).filter(|s| !s.is_empty()) else {
            if self.login_stashes.len() == 1 {
                return Ok(self.login_stashes.keys().next().unwrap().clone());
            }
            return Err(CoreError::AmbiguousAccount {
                selector: "<unspecified stash>".to_string(),
                matches: self
                    .login_stashes
                    .values()
                    .map(|s| {
                        s.identity
                            .email
                            .clone()
                            .unwrap_or_else(|| s.identity.id.clone())
                    })
                    .collect(),
            });
        };

        if self.login_stashes.contains_key(raw) {
            return Ok(raw.to_string());
        }

        let needle = raw.to_lowercase();
        let matches: Vec<&LoginStash> = self
            .login_stashes
            .values()
            .filter(|s| {
                s.identity.id.to_lowercase().starts_with(&needle)
                    || s.identity
                        .email
                        .as_deref()
                        .map(|e| e.to_lowercase().contains(&needle))
                        .unwrap_or(false)
            })
            .collect();

        match matches.len() {
            0 => Err(CoreError::AccountNotFound(format!("stash '{raw}'"))),
            1 => Ok(matches[0].identity.id.clone()),
            _ => Err(CoreError::AmbiguousAccount {
                selector: raw.to_string(),
                matches: matches
                    .iter()
                    .map(|s| {
                        s.identity
                            .email
                            .clone()
                            .unwrap_or_else(|| s.identity.id.clone())
                    })
                    .collect(),
            }),
        }
    }

    pub fn remove_account(&mut self, selector: &str) -> Result<AccountRecord> {
        let id = self.resolve_selector(selector)?.id.clone();
        let removed = self
            .accounts
            .remove(&id)
            .ok_or_else(|| CoreError::AccountNotFound(selector.to_string()))?;
        if self.active_account_id.as_deref() == Some(id.as_str()) {
            self.active_account_id = None;
        }
        Ok(removed)
    }
}

/// Atomically write bytes to `target` using a sibling temporary file + atomic replace,
/// with brief retry backoff for transient Windows file-lock / AV contention.
pub fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<()> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let pid = std::process::id();
    let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tmp_path = parent.join(format!(".{file_name}.{pid}.{nanos}.tmp"));

    fs::write(&tmp_path, bytes)?;

    let mut last_err = None;
    for attempt in 0..5 {
        match replace_file(&tmp_path, target) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                thread::sleep(Duration::from_millis(30 * (attempt + 1)));
            }
        }
    }

    let _ = fs::remove_file(&tmp_path);
    Err(CoreError::Io(last_err.unwrap_or_else(|| {
        std::io::Error::other("atomic replace failed")
    })))
}

#[cfg(windows)]
fn replace_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(Some(0)).collect();
    let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();

    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn replace_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::rename(src, dst)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn vault_dpapi_persistence_and_selector_resolution() {
        let dir = tempdir().unwrap();
        let store = VaultStore::from_dir(dir.path());

        let mut vault = store.load().unwrap();
        assert!(vault.accounts.is_empty());

        let p1 = CredentialPayload::from_json_str(
            r#"{"access_token":"a1","refresh_token":"1//rt-work","id_token_email":"work@acme.com","expiry_date":1700000000000}"#,
        )
        .unwrap();
        let p2 = CredentialPayload::from_json_str(
            r#"{"access_token":"a2","refresh_token":"1//rt-home","id_token_email":"home@gmail.com","expiry_date":1700000005000}"#,
        )
        .unwrap();

        vault
            .upsert_credential(p1, Some("work".to_string()))
            .unwrap();
        vault
            .upsert_credential(p2, Some("personal".to_string()))
            .unwrap();
        store.save(&vault).unwrap();

        let reloaded = store.load().unwrap();
        assert_eq!(reloaded.accounts.len(), 2);
        assert_eq!(
            reloaded.resolve_selector("work").unwrap().identity.email.as_deref(),
            Some("work@acme.com")
        );
        assert_eq!(
            reloaded
                .resolve_selector("home@gmail.com")
                .unwrap()
                .alias
                .as_deref(),
            Some("personal")
        );
    }

    #[test]
    fn multi_slot_login_stashes_preserve_distinct_accounts() {
        let mut vault = AccountVault::default();
        let s1 = CredentialPayload::from_json_str(
            r#"{"access_token":"a1","refresh_token":"1//rt-untracked-1","id_token_email":"u1@example.com"}"#,
        )
        .unwrap();
        let s2 = CredentialPayload::from_json_str(
            r#"{"access_token":"a2","refresh_token":"1//rt-untracked-2","id_token_email":"u2@example.com"}"#,
        )
        .unwrap();

        vault.stash_unrecognized(s1, "win_host").unwrap();
        vault.stash_unrecognized(s2, "wsl:Ubuntu-24.04").unwrap();

        assert_eq!(vault.login_stashes.len(), 2);
        assert!(vault.resolve_stash_id(Some("u1@example.com")).is_ok());
        assert!(vault.resolve_stash_id(Some("u2@example.com")).is_ok());
        assert!(matches!(
            vault.resolve_stash_id(None),
            Err(CoreError::AmbiguousAccount { .. })
        ));
    }
}
