pub mod identity;

pub use identity::{
    decode_jwt_payload_offline, sha256_hex, AccountIdentity, CredentialPayload, IdentitySource,
    JwtClaims, ProtocolError,
};

use serde::{Deserialize, Serialize};

/// Windows Credential Manager target name for Antigravity (`agy.exe`, Desktop 2.0, IDE 2.6.0+).
pub const WIN_CRED_TARGET: &str = "gemini:antigravity";

/// Windows Credential Manager username for Antigravity.
pub const WIN_CRED_USERNAME: &str = "antigravity";

/// Windows `CRED_MAX_CREDENTIAL_BLOB_SIZE` hard limit in UTF-8 bytes.
pub const WIN_CRED_MAX_BYTES: usize = 2560;

/// Linux D-Bus Secret Service attributes used by `antigravity-cli` / Antigravity inside WSL.
pub const LINUX_SECRET_SERVICE: &str = "gemini";
pub const LINUX_SECRET_USERNAME: &str = "antigravity";
pub const LINUX_SECRET_LABEL: &str = "gemini:antigravity";

/// Sidecar credential / cache file names synced or cleaned during switches.
pub const JETSKI_TOKEN_FILENAME: &str = "jetski-standalone-oauth-token";
pub const CREDENTIAL_USER_SCOPE_FILENAME: &str = "credential-user-scope";

/// Remote helper install path relative to `$HOME` inside WSL2.
pub const WSL_HELPER_REL_PATH: &str = ".local/bin/agy-switch-helper";

/// Stdin JSON request for `agy-switch-helper apply`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperApplyRequest {
    pub payload: CredentialPayload,
}

/// Stdin JSON request for `agy-switch-helper clear`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HelperClearRequest {
    /// Whether to also clear `~/.gemini/jetski-standalone-oauth-token` if present.
    pub clear_jetski_file: bool,
}

/// Stdout JSON response for `agy-switch-helper probe`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperProbeResult {
    pub ok: bool,
    pub dbus_address: Option<String>,
    pub dbus_reachable: bool,
    pub secret_service_available: bool,
    pub collections: Vec<CollectionStatus>,
    pub available_backends: Vec<String>,
    pub has_systemd: bool,
    pub jetski_file_exists: bool,
    pub user_scope_caches: Vec<String>,
    pub current_credential_present: bool,
    pub current_email: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionStatus {
    pub name: String,
    pub path: String,
    pub locked: bool,
    pub writable: bool,
}

/// Stdout JSON response for `agy-switch-helper read`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperReadResult {
    pub found: bool,
    pub source_collection: Option<String>,
    pub payload: Option<CredentialPayload>,
    pub message: Option<String>,
}

/// Stdout JSON response for `agy-switch-helper apply`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperApplyResult {
    pub ok: bool,
    pub written_collections: Vec<String>,
    pub verified: bool,
    pub jetski_updated: bool,
    pub cleaned_cache_paths: Vec<String>,
    pub warnings: Vec<String>,
    pub error: Option<String>,
}

/// Stdout JSON response for `agy-switch-helper clear`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperClearResult {
    pub ok: bool,
    pub cleared_collections: Vec<String>,
    pub cleaned_cache_paths: Vec<String>,
    pub jetski_cleared: bool,
    pub error: Option<String>,
}

/// Stdout JSON response for `agy-switch-helper version`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperVersionInfo {
    pub version: String,
    pub arch: String,
}
