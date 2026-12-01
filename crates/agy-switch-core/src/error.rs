use agy_switch_protocol::ProtocolError;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, CoreError>;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("DPAPI encryption/decryption failed: {0}")]
    Dpapi(String),

    #[error("Windows Credential Manager error: {0}")]
    WinCred(String),

    #[error("credential write verification failed after {attempts} read attempts: {reason}")]
    VerificationFailed { attempts: usize, reason: String },

    #[error("account not found: {0}")]
    AccountNotFound(String),

    #[error("ambiguous account selector '{selector}', matched: {matches:?}")]
    AmbiguousAccount {
        selector: String,
        matches: Vec<String>,
    },

    #[error("no active credential found in Windows Credential Manager")]
    NoActiveCredential,

    #[error("official Antigravity client not found: {0}")]
    ClientNotFound(String),

    #[error("IDE operation failed: {0}")]
    Ide(String),

    #[error("WSL bridge error ({distro}): {message}")]
    Wsl { distro: String, message: String },

    #[error("embedded WSL helper binary not available for architecture '{arch}'; run scripts/build-wsl-helper.ps1 or provide --helper-path")]
    MissingWslHelper { arch: String },

    #[error("login polling timed out after {timeout_secs}s")]
    LoginTimeout { timeout_secs: u64 },

    #[error("subprocess '{command}' timed out after {timeout_secs}s")]
    ProcessTimeout { command: String, timeout_secs: u64 },

    #[error("another agy-switch process holds the vault lock (timed out after {timeout_secs}s)")]
    LockBusy { timeout_secs: u64 },

    #[error("switch transaction interrupted: {0}")]
    SwitchIncomplete(String),

    #[error("operation cancelled")]
    Cancelled,
}
