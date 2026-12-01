use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use agy_switch_protocol::{
    CredentialPayload, CREDENTIAL_USER_SCOPE_FILENAME, JETSKI_TOKEN_FILENAME, WIN_CRED_TARGET,
    WIN_CRED_USERNAME,
};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

use crate::error::{CoreError, Result};
use crate::vault::atomic_write_bytes;

const MAX_READ_VERIFY_ATTEMPTS: usize = 2;

/// Report returned after applying a credential to the Windows host (`Antigravity.exe` + `agy.exe`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WinHostApplyReport {
    pub bytes_written: usize,
    pub id_token_stripped: bool,
    pub verify_attempts: usize,
    pub jetski_file_updated: bool,
    pub user_scope_deleted: bool,
}

/// Report returned after clearing the active Windows credential slot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WinHostClearReport {
    pub credential_deleted: bool,
    pub jetski_file_deleted: bool,
    pub user_scope_deleted: bool,
}

/// Windows host adapter managing:
/// - Win32 Generic Credential (`gemini:antigravity`, user `antigravity`, `CRED_PERSIST_LOCAL_MACHINE`)
/// - `%USERPROFILE%\.gemini\jetski-standalone-oauth-token` (overwrite only if already exists)
/// - `%APPDATA%\Antigravity\credential-user-scope` (delete cache on switch/clear)
#[derive(Debug, Clone)]
pub struct WinHostAdapter {
    target_name: String,
    username: String,
    jetski_path: Option<PathBuf>,
    user_scope_path: Option<PathBuf>,
}

impl Default for WinHostAdapter {
    fn default() -> Self {
        let jetski_path = dirs::home_dir().map(|h| h.join(".gemini").join(JETSKI_TOKEN_FILENAME));
        let user_scope_path =
            dirs::config_dir().map(|c| c.join("Antigravity").join(CREDENTIAL_USER_SCOPE_FILENAME));
        Self {
            target_name: WIN_CRED_TARGET.to_string(),
            username: WIN_CRED_USERNAME.to_string(),
            jetski_path,
            user_scope_path,
        }
    }
}

impl WinHostAdapter {
    pub fn with_paths(
        target_name: impl Into<String>,
        username: impl Into<String>,
        jetski_path: Option<PathBuf>,
        user_scope_path: Option<PathBuf>,
    ) -> Self {
        Self {
            target_name: target_name.into(),
            username: username.into(),
            jetski_path,
            user_scope_path,
        }
    }

    pub fn jetski_path(&self) -> Option<&PathBuf> {
        self.jetski_path.as_ref()
    }

    pub fn user_scope_path(&self) -> Option<&PathBuf> {
        self.user_scope_path.as_ref()
    }

    /// Read current credential from Windows Credential Manager (`CredReadW`).
    /// Returns `Ok(None)` if the slot is empty OR only contains tokenless `/logout`
    /// metadata remnants (missing both `refresh_token` and `access_token`).
    pub fn read_current(&self) -> Result<Option<CredentialPayload>> {
        let Some(raw_bytes) = cred_read_raw(&self.target_name)? else {
            return Ok(None);
        };
        let payload = decode_credential_blob(&raw_bytes)?;
        if !payload.has_auth_tokens() {
            debug!(
                target = %self.target_name,
                "Ignoring tokenless credential remnant left after /logout"
            );
            return Ok(None);
        }
        Ok(Some(payload))
    }

    /// Write target credential to Windows Credential Manager (`CredWriteW`), perform up to 2
    /// read-only verification reads (never rewriting on verification failure), sync
    /// `jetski-standalone-oauth-token` if it already exists, and remove `credential-user-scope`.
    pub fn apply(&self, payload: &CredentialPayload) -> Result<WinHostApplyReport> {
        let (blob, id_token_stripped) = payload.prepare_for_win_cred_blob()?;
        let expected_rt = payload.refresh_token().map(ToOwned::to_owned);

        cred_write_raw(&self.target_name, &self.username, &blob)?;
        debug!(
            bytes = blob.len(),
            stripped = id_token_stripped,
            "CredWriteW succeeded for {}",
            self.target_name
        );

        // Strict double read-only verification: max 2 reads, NEVER rewrite on mismatch.
        let mut verify_attempts = 0;
        let mut last_reason = String::new();
        let mut verified = false;

        for attempt in 1..=MAX_READ_VERIFY_ATTEMPTS {
            verify_attempts = attempt;
            match self.read_current() {
                Ok(Some(read_back)) => match (&expected_rt, read_back.refresh_token()) {
                    (Some(exp), Some(actual)) if exp == actual => {
                        verified = true;
                        break;
                    }
                    (None, None) => {
                        verified = true;
                        break;
                    }
                    (exp, actual) => {
                        last_reason = format!(
                            "refresh_token mismatch (expected present={}, actual present={})",
                            exp.is_some(),
                            actual.is_some()
                        );
                    }
                },
                Ok(None) => {
                    last_reason = "CredReadW returned not found after write".to_string();
                }
                Err(e) => {
                    last_reason = format!("CredReadW error: {e}");
                }
            }

            if attempt < MAX_READ_VERIFY_ATTEMPTS {
                thread::sleep(Duration::from_millis(60));
            }
        }

        if !verified {
            return Err(CoreError::VerificationFailed {
                attempts: verify_attempts,
                reason: last_reason,
            });
        }

        // Sync `%USERPROFILE%\.gemini\jetski-standalone-oauth-token` ONLY if it already exists.
        let mut jetski_file_updated = false;
        if let Some(ref jetski) = self.jetski_path {
            if jetski.is_file() {
                let raw_json = payload.to_compact_json()?;
                atomic_write_bytes(jetski, raw_json.as_bytes())?;
                jetski_file_updated = true;
                info!("Atomically synced existing {}", jetski.display());
            }
        }

        // Delete `%APPDATA%\Antigravity\credential-user-scope` cache if present.
        let mut user_scope_deleted = false;
        if let Some(ref scope_file) = self.user_scope_path {
            if scope_file.exists() {
                match fs::remove_file(scope_file) {
                    Ok(()) => {
                        user_scope_deleted = true;
                        info!("Removed Desktop cache {}", scope_file.display());
                    }
                    Err(e) => {
                        warn!(
                            "Failed to remove Desktop cache {}: {e}",
                            scope_file.display()
                        );
                    }
                }
            }
        }

        Ok(WinHostApplyReport {
            bytes_written: blob.len(),
            id_token_stripped,
            verify_attempts,
            jetski_file_updated,
            user_scope_deleted,
        })
    }

    /// Clear the active Windows credential slot prior to launching official `agy.exe` login.
    pub fn clear_slot(&self, remove_jetski: bool) -> Result<WinHostClearReport> {
        let credential_deleted = cred_delete_raw(&self.target_name)?;

        let mut user_scope_deleted = false;
        if let Some(ref scope_file) = self.user_scope_path {
            if scope_file.exists() {
                fs::remove_file(scope_file)?;
                user_scope_deleted = true;
            }
        }

        let mut jetski_file_deleted = false;
        if remove_jetski {
            if let Some(ref jetski) = self.jetski_path {
                if jetski.is_file() {
                    fs::remove_file(jetski)?;
                    jetski_file_deleted = true;
                }
            }
        }

        Ok(WinHostClearReport {
            credential_deleted,
            jetski_file_deleted,
            user_scope_deleted,
        })
    }
}

/// Decode raw Windows CredentialBlob bytes (primarily UTF-8 JSON, with UTF-16LE fallback).
fn decode_credential_blob(raw: &[u8]) -> Result<CredentialPayload> {
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim_matches('\0').trim();
        if !trimmed.is_empty() && !trimmed.contains('\0') {
            if let Ok(payload) = CredentialPayload::from_json_str(trimmed) {
                return Ok(payload);
            }
        }
    }

    // Fallback: some Windows tools store generic secrets as UTF-16LE.
    if raw.len() >= 2 && raw.len() % 2 == 0 {
        let u16s: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        if let Ok(text) = String::from_utf16(&u16s) {
            let trimmed = text.trim_matches('\0').trim();
            if trimmed.starts_with('{') {
                return Ok(CredentialPayload::from_json_str(trimmed)?);
            }
        }
    }

    Err(CoreError::WinCred(
        "stored credential blob is neither valid UTF-8 nor UTF-16LE JSON".to_string(),
    ))
}

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn cred_read_raw(target_name: &str) -> Result<Option<Vec<u8>>> {
    use std::ptr;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_FOUND};
    use windows_sys::Win32::Security::Credentials::{
        CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
    };

    let target_w = to_wide_null(target_name);
    let mut cred_ptr: *mut CREDENTIALW = ptr::null_mut();

    let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err == ERROR_NOT_FOUND {
            return Ok(None);
        }
        return Err(CoreError::WinCred(format!(
            "CredReadW({target_name}) failed with Win32 error {err}"
        )));
    }

    let bytes = unsafe {
        let cred = &*cred_ptr;
        let out = if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize)
                .to_vec()
        };
        CredFree(cred_ptr as _);
        out
    };

    Ok(Some(bytes))
}

#[cfg(windows)]
fn cred_write_raw(target_name: &str, username: &str, blob: &[u8]) -> Result<()> {
    use std::ptr;
    use windows_sys::Win32::Foundation::{GetLastError, FILETIME};
    use windows_sys::Win32::Security::Credentials::{
        CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    };

    let mut target_w = to_wide_null(target_name);
    let mut user_w = to_wide_null(username);
    let mut blob_buf = blob.to_vec();

    let cred = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: target_w.as_mut_ptr(),
        Comment: ptr::null_mut(),
        LastWritten: FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        },
        CredentialBlobSize: u32::try_from(blob_buf.len())
            .map_err(|_| CoreError::WinCred("blob size overflow".into()))?,
        CredentialBlob: blob_buf.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        AttributeCount: 0,
        Attributes: ptr::null_mut(),
        TargetAlias: ptr::null_mut(),
        UserName: user_w.as_mut_ptr(),
    };

    let ok = unsafe { CredWriteW(&cred, 0) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(CoreError::WinCred(format!(
            "CredWriteW({target_name}) failed with Win32 error {err}"
        )));
    }

    Ok(())
}

#[cfg(windows)]
fn cred_delete_raw(target_name: &str) -> Result<bool> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_FOUND};
    use windows_sys::Win32::Security::Credentials::{CredDeleteW, CRED_TYPE_GENERIC};

    let target_w = to_wide_null(target_name);
    let ok = unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err == ERROR_NOT_FOUND {
            return Ok(false);
        }
        return Err(CoreError::WinCred(format!(
            "CredDeleteW({target_name}) failed with Win32 error {err}"
        )));
    }
    Ok(true)
}

#[cfg(not(windows))]
fn cred_read_raw(_target_name: &str) -> Result<Option<Vec<u8>>> {
    Err(CoreError::WinCred(
        "Windows Credential Manager is only available on Windows".into(),
    ))
}

#[cfg(not(windows))]
fn cred_write_raw(_target_name: &str, _username: &str, _blob: &[u8]) -> Result<()> {
    Err(CoreError::WinCred(
        "Windows Credential Manager is only available on Windows".into(),
    ))
}

#[cfg(not(windows))]
fn cred_delete_raw(_target_name: &str) -> Result<bool> {
    Err(CoreError::WinCred(
        "Windows Credential Manager is only available on Windows".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn decode_utf8_and_utf16le_blobs() {
        let json = r#"{"access_token":"a","refresh_token":"1//r"}"#;
        let p1 = decode_credential_blob(json.as_bytes()).unwrap();
        assert_eq!(p1.refresh_token(), Some("1//r"));

        let utf16: Vec<u8> = json
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let p2 = decode_credential_blob(&utf16).unwrap();
        assert_eq!(p2.refresh_token(), Some("1//r"));
    }

    #[cfg(windows)]
    #[test]
    fn win_cred_roundtrip_on_isolated_test_target() {
        let dir = tempdir().unwrap();
        let jetski = dir.path().join(JETSKI_TOKEN_FILENAME);
        let scope = dir.path().join(CREDENTIAL_USER_SCOPE_FILENAME);
        fs::write(&jetski, b"{}").unwrap();
        fs::write(&scope, b"cached").unwrap();

        let test_target = format!("agy-switch:unit-test:{}", std::process::id());
        let adapter =
            WinHostAdapter::with_paths(&test_target, "antigravity", Some(jetski.clone()), Some(scope.clone()));

        let payload = CredentialPayload::from_json_str(
            r#"{"access_token":"ya29.test","refresh_token":"1//test-rt","id_token_email":"test@example.com"}"#,
        )
        .unwrap();

        let report = adapter.apply(&payload).unwrap();
        assert_eq!(report.verify_attempts, 1);
        assert!(!report.id_token_stripped);
        assert!(report.jetski_file_updated);
        assert!(report.user_scope_deleted);
        assert!(!scope.exists());

        let jetski_text = fs::read_to_string(&jetski).unwrap();
        assert!(jetski_text.contains("1//test-rt"));

        let read_back = adapter.read_current().unwrap().unwrap();
        assert_eq!(read_back.refresh_token(), Some("1//test-rt"));

        let cleared = adapter.clear_slot(true).unwrap();
        assert!(cleared.credential_deleted);
        assert!(cleared.jetski_file_deleted);
        assert!(adapter.read_current().unwrap().is_none());

        // Verify tokenless /logout remnant is treated as logged out (None)
        let remnant = br#"{"id_token_email":"loggedout@example.com","writer_id":"agy-1.5"}"#;
        cred_write_raw(&test_target, "antigravity", remnant).unwrap();
        assert!(adapter.read_current().unwrap().is_none());
        let _ = cred_delete_raw(&test_target);
    }
}
