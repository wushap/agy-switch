use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::WIN_CRED_MAX_BYTES;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("credential payload must be a valid JSON object: {0}")]
    InvalidJson(String),

    #[error("unable to compute account identity: missing id_token.sub, refresh_token, and email")]
    MissingIdentity,

    #[error(
        "credential UTF-8 blob ({actual} bytes) exceeds Windows limit ({limit} bytes) even after stripping id_token"
    )]
    CredentialTooLarge { actual: usize, limit: usize },
}

/// Offline-decoded claims from an OIDC `id_token` JWT payload (segment 1).
/// Never performs signature verification or network calls.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct JwtClaims {
    pub sub: Option<String>,
    pub email: Option<String>,
    pub name: Option<String>,
    pub picture: Option<String>,
    pub exp: Option<i64>,
    pub iat: Option<i64>,
}

/// Deterministic account identity computed strictly offline.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct AccountIdentity {
    /// Canonical stable ID (e.g. `sub:102938...`, `rt:<sha256_hex>`, or `email:user@example.com`).
    pub id: String,
    /// Which priority source yielded the ID.
    pub source: IdentitySource,
    /// Best-effort extracted lowercase email for display/matching.
    pub email: Option<String>,
    /// Best-effort extracted OIDC `sub`.
    pub sub: Option<String>,
    /// Best-effort display name from JWT `name`.
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum IdentitySource {
    IdTokenSub,
    RefreshToken,
    Email,
}

/// Lossless wrapper around the raw `gemini:antigravity` JSON credential object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(transparent)]
pub struct CredentialPayload {
    pub fields: Map<String, Value>,
}

impl CredentialPayload {
    pub fn from_json_str(raw: &str) -> Result<Self, ProtocolError> {
        let value: Value = serde_json::from_str(raw.trim())
            .map_err(|e| ProtocolError::InvalidJson(e.to_string()))?;
        match value {
            Value::Object(fields) => Ok(Self { fields }),
            _ => Err(ProtocolError::InvalidJson(
                "expected top-level JSON object".to_string(),
            )),
        }
    }

    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let text = std::str::from_utf8(bytes)
            .map_err(|e| ProtocolError::InvalidJson(format!("invalid UTF-8: {e}")))?;
        Self::from_json_str(text)
    }

    pub fn to_compact_json(&self) -> Result<String, ProtocolError> {
        serde_json::to_string(&self.fields)
            .map_err(|e| ProtocolError::InvalidJson(e.to_string()))
    }

    fn nested_token_obj(&self) -> Option<&Map<String, Value>> {
        self.fields.get("token").and_then(Value::as_object)
    }

    fn lookup_str_field(&self, keys: &[&str]) -> Option<&str> {
        for &k in keys {
            if let Some(s) = self
                .fields
                .get(k)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(s);
            }
        }
        if let Some(tok) = self.nested_token_obj() {
            for &k in keys {
                if let Some(s) = tok
                    .get(k)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return Some(s);
                }
            }
        }
        None
    }

    pub fn refresh_token(&self) -> Option<&str> {
        self.lookup_str_field(&["refresh_token", "refreshToken"])
    }

    pub fn access_token(&self) -> Option<&str> {
        self.lookup_str_field(&["access_token", "accessToken"])
    }

    /// Returns `true` if this credential contains at least one usable auth token
    /// (`refresh_token` or `access_token`, either top-level or nested under `token`).
    /// Filters out tokenless metadata remnants left behind by `agy 1.5 /logout`.
    pub fn has_auth_tokens(&self) -> bool {
        self.refresh_token().is_some() || self.access_token().is_some()
    }

    pub fn id_token(&self) -> Option<&str> {
        self.lookup_str_field(&["id_token", "idToken"])
    }

    pub fn id_token_email(&self) -> Option<&str> {
        self.lookup_str_field(&["id_token_email", "idTokenEmail"])
    }

    pub fn decoded_jwt_claims(&self) -> Option<JwtClaims> {
        self.id_token().and_then(decode_jwt_payload_offline)
    }

    pub fn sub(&self) -> Option<String> {
        self.decoded_jwt_claims()
            .and_then(|c| c.sub)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn email(&self) -> Option<String> {
        let jwt_email = self.decoded_jwt_claims().and_then(|c| c.email);
        let raw_email = jwt_email
            .or_else(|| self.id_token_email().map(ToOwned::to_owned))
            .or_else(|| {
                self.fields
                    .get("email")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            });

        raw_email
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
    }

    pub fn display_name(&self) -> Option<String> {
        self.decoded_jwt_claims()
            .and_then(|c| c.name)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// Best-effort extraction of access token expiration time in Unix epoch milliseconds
    /// (supports both top-level fields and nested `token.*` fields).
    pub fn expiry_epoch_ms(&self) -> Option<i64> {
        let keys = ["expiry_date", "expires_at", "expiry", "exp"];
        for key in keys {
            if let Some(val) = self.fields.get(key) {
                if let Some(ms) = parse_timestamp_ms(val) {
                    return Some(ms);
                }
            }
        }
        if let Some(tok) = self.nested_token_obj() {
            for key in keys {
                if let Some(val) = tok.get(key) {
                    if let Some(ms) = parse_timestamp_ms(val) {
                        return Some(ms);
                    }
                }
            }
        }
        None
    }

    /// Compute canonical offline account identity in strict priority order:
    /// 1. `id_token.sub`
    /// 2. `refresh_token` (SHA-256 hex digest so secret material never appears in IDs/logs)
    /// 3. `email:<lowercase>`
    pub fn compute_identity(&self) -> Result<AccountIdentity, ProtocolError> {
        let claims = self.decoded_jwt_claims();
        let sub = claims
            .as_ref()
            .and_then(|c| c.sub.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let email = self.email();
        let display_name = claims
            .as_ref()
            .and_then(|c| c.name.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        if let Some(ref sub_val) = sub {
            return Ok(AccountIdentity {
                id: format!("sub:{sub_val}"),
                source: IdentitySource::IdTokenSub,
                email,
                sub,
                display_name,
            });
        }

        if let Some(rt) = self.refresh_token() {
            let digest = sha256_hex(rt.as_bytes());
            return Ok(AccountIdentity {
                id: format!("rt:{digest}"),
                source: IdentitySource::RefreshToken,
                email,
                sub: None,
                display_name,
            });
        }

        if let Some(ref mail) = email {
            return Ok(AccountIdentity {
                id: format!("email:{mail}"),
                source: IdentitySource::Email,
                email: Some(mail.clone()),
                sub: None,
                display_name,
            });
        }

        Err(ProtocolError::MissingIdentity)
    }

    /// Prepare UTF-8 credential blob for Windows Credential Manager (`CredWriteW`).
    /// Enforces `<= 2560` UTF-8 bytes. If exceeded, removes `id_token` while preserving
    /// `id_token_email` so Antigravity CLI/Desktop can still identify the account.
    ///
    /// Returns `(utf8_bytes, id_token_was_stripped)`.
    pub fn prepare_for_win_cred_blob(&self) -> Result<(Vec<u8>, bool), ProtocolError> {
        let compact = self.to_compact_json()?;
        let bytes = compact.into_bytes();
        if bytes.len() <= WIN_CRED_MAX_BYTES {
            return Ok((bytes, false));
        }

        let mut trimmed = self.clone();
        let preserved_email = self.email();
        trimmed.fields.remove("id_token");
        trimmed.fields.remove("idToken");
        if let Some(Value::Object(ref mut tok)) = trimmed.fields.get_mut("token") {
            tok.remove("id_token");
            tok.remove("idToken");
        }
        if let Some(email) = preserved_email {
            trimmed
                .fields
                .entry("id_token_email".to_string())
                .or_insert(Value::String(email));
        }

        let trimmed_bytes = trimmed.to_compact_json()?.into_bytes();
        if trimmed_bytes.len() <= WIN_CRED_MAX_BYTES {
            Ok((trimmed_bytes, true))
        } else {
            Err(ProtocolError::CredentialTooLarge {
                actual: trimmed_bytes.len(),
                limit: WIN_CRED_MAX_BYTES,
            })
        }
    }

    /// Returns `true` if `self` has a fresher `access_token` than `other`.
    /// Used when harvesting credentials from both Windows Host and WSL2.
    pub fn is_fresher_than(&self, other: &Self) -> bool {
        match (self.expiry_epoch_ms(), other.expiry_epoch_ms()) {
            (Some(a), Some(b)) => {
                if a != b {
                    return a > b;
                }
            }
            (Some(_), None) => return true,
            (None, Some(_)) => return false,
            (None, None) => {}
        }

        // Tie-breaker: prefer payload that has an access_token or richer metadata (id_token)
        match (self.access_token().is_some(), other.access_token().is_some()) {
            (true, false) => true,
            (false, true) => false,
            _ => self.id_token().is_some() && other.id_token().is_none(),
        }
    }

    /// Merge fresher token fields from `newer` into `self` while preserving non-empty
    /// metadata (like `id_token` or `id_token_email`) if the newer payload omitted them
    /// (e.g., Windows stripped `id_token` to fit 2560 bytes).
    pub fn merge_fresher(&self, newer: &Self) -> Self {
        let mut merged = newer.clone();
        if merged.id_token().is_none() {
            if let Some(tok) = self.id_token() {
                merged
                    .fields
                    .insert("id_token".to_string(), Value::String(tok.to_string()));
            }
        }
        if merged.id_token_email().is_none() {
            if let Some(email) = self.email() {
                merged
                    .fields
                    .insert("id_token_email".to_string(), Value::String(email));
            }
        }
        merged
    }
}

/// Decode the payload (second dot-separated segment) of a JWT purely offline.
pub fn decode_jwt_payload_offline(jwt: &str) -> Option<JwtClaims> {
    let mut parts = jwt.split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    if payload_b64.is_empty() {
        return None;
    }

    let decoded = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .or_else(|_| URL_SAFE.decode(payload_b64))
        .ok()?;
    serde_json::from_slice::<JwtClaims>(&decoded).ok()
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn parse_timestamp_ms(val: &Value) -> Option<i64> {
    match val {
        Value::Number(n) => {
            let raw = n.as_i64().or_else(|| n.as_f64().map(|f| f as i64))?;
            if raw <= 0 {
                return None;
            }
            // Values under 10^11 are Unix seconds; convert to milliseconds.
            if raw < 100_000_000_000 {
                Some(raw.saturating_mul(1000))
            } else {
                Some(raw)
            }
        }
        Value::String(s) => {
            if let Ok(n) = s.trim().parse::<i64>() {
                return parse_timestamp_ms(&Value::Number(n.into()));
            }
            DateTime::parse_from_rfc3339(s.trim())
                .ok()
                .map(|dt| dt.with_timezone(&Utc).timestamp_millis())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_fake_jwt(payload_json: &str) -> String {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
        format!("{header}.{payload}.signature")
    }

    #[test]
    fn identity_priority_sub_first() {
        let jwt = make_fake_jwt(r#"{"sub":"11223344","email":"Alice@Example.COM","name":"Alice"}"#);
        let raw = serde_json::json!({
            "access_token": "ya29.abc",
            "refresh_token": "1//refresh-xyz",
            "id_token": jwt
        })
        .to_string();

        let payload = CredentialPayload::from_json_str(&raw).unwrap();
        let ident = payload.compute_identity().unwrap();
        assert_eq!(ident.id, "sub:11223344");
        assert_eq!(ident.source, IdentitySource::IdTokenSub);
        assert_eq!(ident.email.as_deref(), Some("alice@example.com"));
        assert_eq!(ident.display_name.as_deref(), Some("Alice"));
    }

    #[test]
    fn identity_priority_refresh_token_fallback() {
        let raw = serde_json::json!({
            "access_token": "ya29.abc",
            "refresh_token": "1//refresh-xyz",
            "id_token_email": "Bob@Example.com"
        })
        .to_string();

        let payload = CredentialPayload::from_json_str(&raw).unwrap();
        let ident = payload.compute_identity().unwrap();
        assert!(ident.id.starts_with("rt:"));
        assert_eq!(ident.source, IdentitySource::RefreshToken);
        assert_eq!(ident.email.as_deref(), Some("bob@example.com"));
    }

    #[test]
    fn identity_priority_email_fallback() {
        let raw = serde_json::json!({
            "access_token": "ya29.abc",
            "id_token_email": "Carol@Example.com"
        })
        .to_string();

        let payload = CredentialPayload::from_json_str(&raw).unwrap();
        let ident = payload.compute_identity().unwrap();
        assert_eq!(ident.id, "email:carol@example.com");
        assert_eq!(ident.source, IdentitySource::Email);
    }

    #[test]
    fn win_blob_strips_id_token_when_exceeding_2560_bytes() {
        let big_padding = "x".repeat(2600);
        let jwt = make_fake_jwt(&format!(
            r#"{{"sub":"999","email":"Big@Example.com","pad":"{big_padding}"}}"#
        ));
        let raw = serde_json::json!({
            "access_token": "ya29.short",
            "refresh_token": "1//rt",
            "id_token": jwt
        })
        .to_string();

        let payload = CredentialPayload::from_json_str(&raw).unwrap();
        assert!(payload.to_compact_json().unwrap().len() > WIN_CRED_MAX_BYTES);

        let (blob, stripped) = payload.prepare_for_win_cred_blob().unwrap();
        assert!(stripped);
        assert!(blob.len() <= WIN_CRED_MAX_BYTES);

        let parsed = CredentialPayload::from_json_bytes(&blob).unwrap();
        assert!(parsed.id_token().is_none());
        assert_eq!(parsed.id_token_email(), Some("big@example.com"));
        assert_eq!(parsed.refresh_token(), Some("1//rt"));
    }

    #[test]
    fn fresher_comparison_prefers_newer_expiry() {
        let older = CredentialPayload::from_json_str(
            r#"{"access_token":"a1","refresh_token":"r1","expiry_date":1700000000000}"#,
        )
        .unwrap();
        let newer = CredentialPayload::from_json_str(
            r#"{"access_token":"a2","refresh_token":"r1","expiry_date":1800000000000}"#,
        )
        .unwrap();

        assert!(newer.is_fresher_than(&older));
        assert!(!older.is_fresher_than(&newer));
    }

    #[test]
    fn nested_token_object_schema_works_end_to_end() {
        let raw = serde_json::json!({
            "token": {
                "access_token": "ya29.nested-access",
                "token_type": "Bearer",
                "refresh_token": "1//nested-refresh",
                "expiry": "2026-12-01T19:00:00.123456789Z",
                "expires_in": 3599
            },
            "auth_method": "oauth",
            "id_token_email": "User@Gmail.com",
            "writer_id": "writer-123"
        })
        .to_string();

        let payload = CredentialPayload::from_json_str(&raw).unwrap();
        assert!(payload.has_auth_tokens());
        assert_eq!(payload.access_token(), Some("ya29.nested-access"));
        assert_eq!(payload.refresh_token(), Some("1//nested-refresh"));
        assert_eq!(payload.email().as_deref(), Some("user@gmail.com"));
        assert!(payload.expiry_epoch_ms().is_some());

        let ident = payload.compute_identity().unwrap();
        assert_eq!(ident.source, IdentitySource::RefreshToken);
        assert!(ident.id.starts_with("rt:"));
    }

    #[test]
    fn tokenless_logout_remnant_is_detected() {
        let remnant = CredentialPayload::from_json_str(
            r#"{"id_token_email":"user@example.com","writer_id":"agy-cli-1.5"}"#,
        )
        .unwrap();
        assert!(!remnant.has_auth_tokens());

        let valid = CredentialPayload::from_json_str(
            r#"{"refresh_token":"1//rt","id_token_email":"user@example.com"}"#,
        )
        .unwrap();
        assert!(valid.has_auth_tokens());
    }
}
