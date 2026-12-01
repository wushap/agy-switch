use std::collections::BTreeSet;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use agy_switch_protocol::{AccountIdentity, CredentialPayload, HelperApplyResult};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::adapters::win_host::{WinHostAdapter, WinHostApplyReport};
use crate::adapters::win_ide::{
    IdeRelaunchReport, IdeShutdownReport, ProcessInspection, WinIdeAdapter,
};
use crate::adapters::wsl_bridge::{WslBridgeAdapter, WslDistroInfo};
use crate::agy_cli::{
    fetch_quota_via_official_agy, find_agy_exe, find_desktop_exe, find_ide_exe,
    spawn_official_login, LoginLauncher,
};
use crate::config::{data_dir, AppConfig};
use crate::error::{CoreError, Result};
use crate::vault::{
    AccountRecord, LoginStash, QuotaSnapshot, SwitchIncompleteMarker, VaultStore,
};

/// Options controlling a transactional account switch.
#[derive(Debug, Clone)]
pub struct SwitchOptions {
    /// Override whether to sync WSL distros (defaults to `AppConfig::sync_wsl_on_switch`).
    pub sync_wsl: Option<bool>,
    /// Explicit extra WSL distros to sync in addition to config / active IDE distros.
    pub extra_wsl_distros: Vec<String>,
    /// Override whether to gracefully close & relaunch running Antigravity IDE 2.6.0+.
    pub manage_ide: Option<bool>,
    /// Force-terminate IDE processes if they do not exit cleanly before timeout.
    pub force_ide: bool,
    /// Restart Antigravity 2.0 Desktop if running (otherwise only emit a reminder).
    pub restart_desktop: bool,
}

impl Default for SwitchOptions {
    fn default() -> Self {
        Self {
            sync_wsl: None,
            extra_wsl_distros: Vec::new(),
            manage_ide: None,
            force_ide: false,
            restart_desktop: false,
        }
    }
}

/// Options for adding a new account via official `agy.exe` or `Antigravity.exe`.
#[derive(Debug, Clone)]
pub struct AddAccountOptions {
    pub alias: Option<String>,
    pub launcher: LoginLauncher,
    pub timeout_secs: u64,
    pub capture_quota: bool,
    pub sync_wsl_after: bool,
    pub clear_jetski_before_login: bool,
}

impl Default for AddAccountOptions {
    fn default() -> Self {
        Self {
            alias: None,
            launcher: LoginLauncher::AgyCli,
            timeout_secs: 300,
            capture_quota: false,
            sync_wsl_after: true,
            clear_jetski_before_login: false,
        }
    }
}

/// Summary view of a stored account (safe for CLI/UI display, never exposes refresh_token).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSummary {
    pub id: String,
    pub label: String,
    pub alias: Option<String>,
    pub email: Option<String>,
    pub is_active: bool,
    pub has_id_token: bool,
    pub expiry_epoch_ms: Option<i64>,
    pub last_switched_at: Option<chrono::DateTime<Utc>>,
    pub quota_snapshot: Option<QuotaSnapshot>,
}

impl AccountSummary {
    pub fn from_record(rec: &AccountRecord, active_id: Option<&str>) -> Self {
        Self {
            id: rec.id.clone(),
            label: rec.display_label(),
            alias: rec.alias.clone(),
            email: rec.identity.email.clone(),
            is_active: active_id == Some(rec.id.as_str()),
            has_id_token: rec.keyring_payload.id_token().is_some(),
            expiry_epoch_ms: rec.keyring_payload.expiry_epoch_ms(),
            last_switched_at: rec.last_switched_at,
            quota_snapshot: rec.quota_snapshot.clone(),
        }
    }
}

/// Full local status snapshot for CLI `status` and future Tauri UI dashboard.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemStatus {
    pub data_dir: PathBuf,
    pub active_host_identity: Option<AccountIdentity>,
    pub active_vault_id: Option<String>,
    pub accounts: Vec<AccountSummary>,
    pub switch_incomplete: Option<SwitchIncompleteMarker>,
    pub has_login_stash: bool,
    pub login_stash_email: Option<String>,
    pub processes: ProcessInspection,
    pub wsl_distros: Vec<WslDistroInfo>,
    pub configured_wsl_distros: Vec<String>,
    pub agy_exe: Option<PathBuf>,
    pub desktop_exe: Option<PathBuf>,
    pub ide_exe: Option<PathBuf>,
    pub embedded_wsl_helper_x86_64: bool,
    pub embedded_wsl_helper_aarch64: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WslDistroSyncOutcome {
    pub distro: String,
    pub ok: bool,
    pub result: Option<HelperApplyResult>,
    pub error: Option<String>,
}

/// Detailed result of a unified host + IDE + WSL2 switch transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwitchReport {
    pub target_account_id: String,
    pub target_label: String,
    pub harvested_updated_account: Option<String>,
    pub stashed_unrecognized_account: Option<String>,
    pub host_report: WinHostApplyReport,
    pub ide_shutdown: Option<IdeShutdownReport>,
    pub ide_relaunch: Option<IdeRelaunchReport>,
    pub wsl_outcomes: Vec<WslDistroSyncOutcome>,
    pub desktop_running_warning: bool,
    pub desktop_restarted: bool,
    pub transaction_completed: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddAccountReport {
    pub account: AccountSummary,
    pub stashed_previous: Option<String>,
    pub quota_captured: bool,
    pub wsl_outcomes: Vec<WslDistroSyncOutcome>,
}

/// Central transactional orchestrator shared by the CLI and future Tauri GUI/tray app.
pub struct SwitchOrchestrator {
    data_dir: PathBuf,
    vault_store: VaultStore,
    config: AppConfig,
    win_host: WinHostAdapter,
    win_ide: WinIdeAdapter,
    wsl_bridge: WslBridgeAdapter,
}

impl SwitchOrchestrator {
    pub fn open_default() -> Result<Self> {
        let dir = data_dir()?;
        Self::open_in_dir(dir)
    }

    pub fn open_in_dir(dir: PathBuf) -> Result<Self> {
        let config = AppConfig::load_from_dir(&dir)?;
        let vault_store = VaultStore::from_dir(&dir);
        let win_host = WinHostAdapter::default();
        let win_ide = WinIdeAdapter::with_timeout_ms(config.ide_shutdown_timeout_ms);
        let wsl_bridge = WslBridgeAdapter::new(config.wsl_helper_override_path.clone());
        Ok(Self {
            data_dir: dir,
            vault_store,
            config,
            win_host,
            win_ide,
            wsl_bridge,
        })
    }

    pub fn config(&self) -> &AppConfig {
        &self.config
    }

    pub fn config_mut(&mut self) -> &mut AppConfig {
        &mut self.config
    }

    pub fn save_config(&self) -> Result<()> {
        self.config.save_to_dir(&self.data_dir)
    }

    pub fn win_host(&self) -> &WinHostAdapter {
        &self.win_host
    }

    pub fn win_ide(&self) -> &WinIdeAdapter {
        &self.win_ide
    }

    pub fn wsl_bridge(&self) -> &WslBridgeAdapter {
        &self.wsl_bridge
    }

    pub fn status(&self) -> Result<SystemStatus> {
        let vault = self.vault_store.load()?;
        let active_host_cred = self.win_host.read_current().ok().flatten();
        let active_host_identity = active_host_cred
            .as_ref()
            .and_then(|c| c.compute_identity().ok());

        let matched_active_id = active_host_cred
            .as_ref()
            .and_then(|cred| {
                active_host_identity
                    .as_ref()
                    .and_then(|id| vault.find_matching_id(id, cred))
            })
            .or_else(|| vault.active_account_id.clone());

        let accounts: Vec<AccountSummary> = vault
            .accounts
            .values()
            .map(|r| AccountSummary::from_record(r, matched_active_id.as_deref()))
            .collect();

        let processes = self.win_ide.inspect_processes().unwrap_or_default();
        let wsl_distros = self.wsl_bridge.list_user_distros().unwrap_or_default();

        Ok(SystemStatus {
            data_dir: self.data_dir.clone(),
            active_host_identity,
            active_vault_id: matched_active_id,
            accounts,
            switch_incomplete: vault.switch_incomplete,
            has_login_stash: vault.login_stash.is_some(),
            login_stash_email: vault
                .login_stash
                .as_ref()
                .and_then(|s| s.identity.email.clone()),
            processes,
            wsl_distros,
            configured_wsl_distros: self.config.wsl_distros.clone(),
            agy_exe: find_agy_exe(&self.config),
            desktop_exe: find_desktop_exe(&self.config),
            ide_exe: find_ide_exe(&self.config),
            embedded_wsl_helper_x86_64: WslBridgeAdapter::has_embedded_helper("x86_64"),
            embedded_wsl_helper_aarch64: WslBridgeAdapter::has_embedded_helper("aarch64"),
        })
    }

    pub fn list_accounts(&self) -> Result<Vec<AccountSummary>> {
        let st = self.status()?;
        Ok(st.accounts)
    }

    /// Import the currently logged-in Windows Credential Manager account into the DPAPI Vault.
    pub fn import_current(&self, alias: Option<String>) -> Result<AccountSummary> {
        let mut vault = self.vault_store.load()?;
        let host_payload = self
            .win_host
            .read_current()?
            .ok_or(CoreError::NoActiveCredential)?;

        let id = {
            let rec = vault.upsert_credential(host_payload, alias)?;
            rec.id.clone()
        };
        vault.active_account_id = Some(id.clone());
        self.vault_store.save(&vault)?;

        let rec = vault.accounts.get(&id).expect("present");
        Ok(AccountSummary::from_record(rec, Some(&id)))
    }

    /// Rename / set alias for a vaulted account.
    pub fn set_alias(&self, selector: &str, alias: Option<String>) -> Result<AccountSummary> {
        let mut vault = self.vault_store.load()?;
        let id = vault.resolve_selector(selector)?.id.clone();
        if let Some(rec) = vault.accounts.get_mut(&id) {
            rec.alias = alias.filter(|s| !s.trim().is_empty()).map(|s| s.trim().to_string());
            rec.updated_at = Utc::now();
        }
        let active_id = vault.active_account_id.clone();
        self.vault_store.save(&vault)?;
        let rec = vault.accounts.get(&id).expect("present");
        Ok(AccountSummary::from_record(rec, active_id.as_deref()))
    }

    /// Remove an account from the encrypted Vault.
    pub fn remove_account(&self, selector: &str) -> Result<AccountSummary> {
        let mut vault = self.vault_store.load()?;
        let removed = vault.remove_account(selector)?;
        self.vault_store.save(&vault)?;
        Ok(AccountSummary::from_record(&removed, None))
    }

    /// Refresh quota snapshot for the currently logged-in account using ONLY official local
    /// `agy -p /usage --output-format json`.
    pub fn refresh_active_quota(&self) -> Result<(AccountSummary, QuotaSnapshot)> {
        let mut vault = self.vault_store.load()?;
        let current_payload = self
            .win_host
            .read_current()?
            .ok_or(CoreError::NoActiveCredential)?;
        let current_ident = current_payload.compute_identity()?;

        let active_id = match vault.find_matching_id(&current_ident, &current_payload) {
            Some(id) => id,
            None => vault.upsert_credential(current_payload, None)?.id.clone(),
        };

        let snapshot = fetch_quota_via_official_agy(&self.config)?;
        if let Some(rec) = vault.accounts.get_mut(&active_id) {
            rec.quota_snapshot = Some(snapshot.clone());
            rec.updated_at = Utc::now();
        }
        vault.active_account_id = Some(active_id.clone());
        self.vault_store.save(&vault)?;

        let rec = vault.accounts.get(&active_id).expect("present");
        Ok((AccountSummary::from_record(rec, Some(&active_id)), snapshot))
    }

    /// Add a new account by:
    /// 1. Harvesting/preserving the current account (updating Vault or backing up to `login_stash`).
    /// 2. Clearing the active Windows credential slot.
    /// 3. Launching official `agy.exe` (or `Antigravity.exe`) for native Google OAuth login.
    /// 4. Polling `CredReadW` until the new credential lands, then enrolling it into the DPAPI Vault.
    /// If login times out or fails, automatically restores the previous credential.
    pub fn add_account(&self, opts: AddAccountOptions) -> Result<AddAccountReport> {
        let mut vault = self.vault_store.load()?;
        let previous_payload = self.win_host.read_current()?;
        let mut stashed_previous = None;

        if let Some(ref prev) = previous_payload {
            let prev_ident = prev.compute_identity()?;
            if let Some(existing_id) = vault.find_matching_id(&prev_ident, prev) {
                let _ = vault.upsert_credential(prev.clone(), None);
                info!(id = %existing_id, "Preserved current vaulted account before login");
            } else {
                let label = prev_ident
                    .email
                    .clone()
                    .unwrap_or_else(|| prev_ident.id.clone());
                vault.stash_unrecognized(prev.clone(), "win_host_before_add")?;
                stashed_previous = Some(label);
                info!("Stashed unrecognized active account in login_stash before login");
            }
            self.vault_store.save(&vault)?;
        }

        // Clear current Windows credential slot
        self.win_host.clear_slot(opts.clear_jetski_before_login)?;

        // Launch official client
        let (exe_path, mut child) = match spawn_official_login(&self.config, opts.launcher) {
            Ok(pair) => pair,
            Err(e) => {
                // Restore previous credential so user isn't left logged out
                if let Some(ref prev) = previous_payload {
                    let _ = self.win_host.apply(prev);
                }
                return Err(e);
            }
        };

        info!(
            exe = %exe_path.display(),
            timeout_secs = opts.timeout_secs,
            "Waiting for official client OAuth login to populate Windows Credential Manager..."
        );

        // Poll CredReadW until a valid credential appears
        let deadline = Instant::now() + Duration::from_secs(opts.timeout_secs.max(15));
        let mut acquired: Option<CredentialPayload> = None;

        while Instant::now() < deadline {
            if let Ok(Some(cred)) = self.win_host.read_current() {
                if cred.refresh_token().is_some() || cred.access_token().is_some() {
                    acquired = Some(cred);
                    break;
                }
            }
            thread::sleep(Duration::from_secs(1));
        }

        let _ = child.try_wait();

        let Some(new_payload) = acquired else {
            warn!("Official login polling timed out; restoring previous credential if present");
            if let Some(ref prev) = previous_payload {
                let _ = self.win_host.apply(prev);
            }
            return Err(CoreError::LoginTimeout {
                timeout_secs: opts.timeout_secs,
            });
        };

        let new_id = {
            let rec = vault.upsert_credential(new_payload.clone(), opts.alias.clone())?;
            rec.id.clone()
        };
        vault.active_account_id = Some(new_id.clone());

        let mut quota_captured = false;
        if opts.capture_quota {
            if let Ok(snap) = fetch_quota_via_official_agy(&self.config) {
                if let Some(rec) = vault.accounts.get_mut(&new_id) {
                    rec.quota_snapshot = Some(snap);
                    quota_captured = true;
                }
            }
        }
        self.vault_store.save(&vault)?;

        let mut wsl_outcomes = Vec::new();
        if opts.sync_wsl_after && self.config.sync_wsl_on_switch {
            let distros = self.resolve_target_wsl_distros(&[], None);
            for distro in distros {
                match self.wsl_bridge.apply(&distro, &new_payload) {
                    Ok(res) => wsl_outcomes.push(WslDistroSyncOutcome {
                        distro,
                        ok: true,
                        result: Some(res),
                        error: None,
                    }),
                    Err(e) => wsl_outcomes.push(WslDistroSyncOutcome {
                        distro,
                        ok: false,
                        result: None,
                        error: Some(e.to_string()),
                    }),
                }
            }
        }

        let rec = vault.accounts.get(&new_id).expect("present");
        Ok(AddAccountReport {
            account: AccountSummary::from_record(rec, Some(&new_id)),
            stashed_previous,
            quota_captured,
            wsl_outcomes,
        })
    }

    /// Execute the unified transactional switch across Windows Host, Antigravity IDE 2.6.0+,
    /// and selected WSL2 distributions.
    pub fn switch_account(&self, selector: &str, opts: SwitchOptions) -> Result<SwitchReport> {
        let mut vault = self.vault_store.load()?;
        let mut warnings = Vec::new();

        if let Some(ref prev_marker) = vault.switch_incomplete {
            warnings.push(format!(
                "Previous switch to '{}' (started {}) did not finish cleanly; proceeding to overwrite with new transaction.",
                prev_marker.target_account_id, prev_marker.started_at
            ));
        }

        let target_id = vault.resolve_selector(selector)?.id.clone();
        let sync_wsl = opts.sync_wsl.unwrap_or(self.config.sync_wsl_on_switch);
        let manage_ide = opts.manage_ide.unwrap_or(self.config.manage_ide_on_switch);

        // Inspect running processes first so we know which WSL distros the IDE is connected to
        let inspection = self.win_ide.inspect_processes().unwrap_or_default();
        let target_wsl_distros = if sync_wsl {
            self.resolve_target_wsl_distros(&opts.extra_wsl_distros, Some(&inspection))
        } else {
            Vec::new()
        };

        // Step 1: Harvest current credentials from Windows Host + target WSL distros,
        // preferring the freshest access_token/expiry so renewed tokens are never lost.
        let (harvested_updated_account, stashed_unrecognized_account) =
            self.harvest_current_credentials(&mut vault, &target_wsl_distros, &mut warnings)?;

        let target_record = vault
            .accounts
            .get(&target_id)
            .ok_or_else(|| CoreError::AccountNotFound(target_id.clone()))?
            .clone();
        let target_payload = target_record.keyring_payload.clone();
        let target_label = target_record.display_label();

        // Step 2: Persist `switch_incomplete` marker BEFORE mutating any external state.
        let previous_active_id = vault.active_account_id.clone();
        vault.switch_incomplete = Some(SwitchIncompleteMarker {
            target_account_id: target_id.clone(),
            previous_account_id: previous_active_id,
            started_at: Utc::now(),
            host_written: false,
            wsl_distros_synced: Vec::new(),
            wsl_distros_failed: Vec::new(),
        });
        self.vault_store.save(&vault)?;

        // Step 3: Gracefully close running Antigravity IDE 2.6.0+ and `agy --hub` daemon.
        let ide_shutdown = if manage_ide
            && (!inspection.ide_all_pids.is_empty() || !inspection.hub_daemons.is_empty())
        {
            Some(self.win_ide.shutdown_ide_and_hub(opts.force_ide)?)
        } else {
            None
        };

        // Step 4: Write Windows Credential Manager + double read-only verify + Desktop cache clean.
        let host_report = self.win_host.apply(&target_payload)?;
        if let Some(ref mut marker) = vault.switch_incomplete {
            marker.host_written = true;
        }
        self.vault_store.save(&vault)?;

        // Step 5: Sync selected WSL2 distributions via stdin pipe + read-back verification.
        let mut wsl_outcomes = Vec::new();
        for distro in &target_wsl_distros {
            match self.wsl_bridge.apply(distro, &target_payload) {
                Ok(res) => {
                    if let Some(ref mut marker) = vault.switch_incomplete {
                        marker.wsl_distros_synced.push(distro.clone());
                    }
                    wsl_outcomes.push(WslDistroSyncOutcome {
                        distro: distro.clone(),
                        ok: true,
                        result: Some(res),
                        error: None,
                    });
                }
                Err(e) => {
                    let msg = e.to_string();
                    warn!(distro, error = %msg, "WSL sync failed during switch");
                    if let Some(ref mut marker) = vault.switch_incomplete {
                        marker.wsl_distros_failed.push(distro.clone());
                    }
                    warnings.push(format!("WSL distro '{distro}' sync failed: {msg}"));
                    wsl_outcomes.push(WslDistroSyncOutcome {
                        distro: distro.clone(),
                        ok: false,
                        result: None,
                        error: Some(msg),
                    });
                }
            }
        }

        // Step 6: Clear `switch_incomplete` if all targets succeeded; otherwise retain marker for recovery.
        let all_wsl_ok = wsl_outcomes.iter().all(|o| o.ok);
        if all_wsl_ok {
            vault.switch_incomplete = None;
        }
        vault.active_account_id = Some(target_id.clone());
        if let Some(rec) = vault.accounts.get_mut(&target_id) {
            rec.last_switched_at = Some(Utc::now());
        }
        self.vault_store.save(&vault)?;

        // Step 7: Relaunch previously captured IDE instances (preserving `--remote wsl+<distro> ...`).
        let ide_relaunch = ide_shutdown
            .as_ref()
            .filter(|s| !s.captured_instances.is_empty())
            .map(|s| self.win_ide.relaunch_instances(&s.captured_instances));

        // Step 8: Desktop 2.0 handling (relaunch if opted in, else warn if running).
        let mut desktop_restarted = false;
        let desktop_running_warning = !inspection.desktop_instances.is_empty();
        if desktop_running_warning && opts.restart_desktop {
            match self.win_ide.restart_desktop_if_running() {
                Ok(restarted) => desktop_restarted = restarted,
                Err(e) => warnings.push(e.to_string()),
            }
        }

        Ok(SwitchReport {
            target_account_id: target_id,
            target_label,
            harvested_updated_account,
            stashed_unrecognized_account,
            host_report,
            ide_shutdown,
            ide_relaunch,
            wsl_outcomes,
            desktop_running_warning: desktop_running_warning && !desktop_restarted,
            desktop_restarted,
            transaction_completed: all_wsl_ok,
            warnings,
        })
    }

    /// Sync the currently active Windows credential directly to WSL distros without switching.
    pub fn sync_wsl_now(&self, explicit_distros: &[String]) -> Result<Vec<WslDistroSyncOutcome>> {
        let vault = self.vault_store.load()?;
        let payload = if let Some(ref active_id) = vault.active_account_id {
            if let Some(rec) = vault.accounts.get(active_id) {
                // Prefer fresher host credential if same account, merged with vault metadata
                match self.win_host.read_current()? {
                    Some(host)
                        if host.refresh_token() == rec.keyring_payload.refresh_token()
                            && host.is_fresher_than(&rec.keyring_payload) =>
                    {
                        rec.keyring_payload.merge_fresher(&host)
                    }
                    _ => rec.keyring_payload.clone(),
                }
            } else {
                self.win_host
                    .read_current()?
                    .ok_or(CoreError::NoActiveCredential)?
            }
        } else {
            self.win_host
                .read_current()?
                .ok_or(CoreError::NoActiveCredential)?
        };

        let inspection = self.win_ide.inspect_processes().ok();
        let distros = self.resolve_target_wsl_distros(explicit_distros, inspection.as_ref());
        let mut outcomes = Vec::new();
        for distro in distros {
            match self.wsl_bridge.apply(&distro, &payload) {
                Ok(res) => outcomes.push(WslDistroSyncOutcome {
                    distro,
                    ok: true,
                    result: Some(res),
                    error: None,
                }),
                Err(e) => outcomes.push(WslDistroSyncOutcome {
                    distro,
                    ok: false,
                    result: None,
                    error: Some(e.to_string()),
                }),
            }
        }
        Ok(outcomes)
    }

    /// Recover an incomplete switch transaction (re-apply target account) or promote a stashed login.
    pub fn recover_incomplete_switch(&self) -> Result<Option<SwitchReport>> {
        let vault = self.vault_store.load()?;
        let Some(marker) = vault.switch_incomplete else {
            return Ok(None);
        };
        let report = self.switch_account(&marker.target_account_id, SwitchOptions::default())?;
        Ok(Some(report))
    }

    /// Promote the backup in `login_stash` into the Vault as a first-class account.
    pub fn promote_login_stash(&self, alias: Option<String>) -> Result<AccountSummary> {
        let mut vault = self.vault_store.load()?;
        let stash: LoginStash = vault.login_stash.take().ok_or_else(|| {
            CoreError::AccountNotFound("login_stash is empty".to_string())
        })?;
        let id = {
            let rec = vault.upsert_credential(stash.payload, alias)?;
            rec.id.clone()
        };
        let active_id = vault.active_account_id.clone();
        self.vault_store.save(&vault)?;
        let rec = vault.accounts.get(&id).expect("present");
        Ok(AccountSummary::from_record(rec, active_id.as_deref()))
    }

    fn resolve_target_wsl_distros(
        &self,
        explicit: &[String],
        inspection: Option<&ProcessInspection>,
    ) -> Vec<String> {
        let mut set = BTreeSet::new();
        for d in explicit {
            let trimmed = d.trim();
            if !trimmed.is_empty() {
                set.insert(trimmed.to_string());
            }
        }
        for d in &self.config.wsl_distros {
            let trimmed = d.trim();
            if !trimmed.is_empty() {
                set.insert(trimmed.to_string());
            }
        }
        if self.config.auto_include_ide_wsl_distro {
            if let Some(insp) = inspection {
                for d in insp.connected_wsl_distros() {
                    set.insert(d);
                }
            }
        }
        set.into_iter().collect()
    }

    fn harvest_current_credentials(
        &self,
        vault: &mut crate::vault::AccountVault,
        wsl_distros: &[String],
        warnings: &mut Vec<String>,
    ) -> Result<(Option<String>, Option<String>)> {
        let mut candidates: Vec<(String, CredentialPayload)> = Vec::new();

        if let Some(host_cred) = self.win_host.read_current()? {
            candidates.push(("win_host".to_string(), host_cred));
        }

        for distro in wsl_distros {
            match self.wsl_bridge.read(distro) {
                Ok(read_res) if read_res.found => {
                    if let Some(payload) = read_res.payload {
                        candidates.push((format!("wsl:{distro}"), payload));
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    warnings.push(format!(
                        "Skipped harvesting current credential from WSL '{distro}': {e}"
                    ));
                }
            }
        }

        if candidates.is_empty() {
            return Ok((None, None));
        }

        // Pick the freshest candidate per identity (preferring newer access_token / expiry)
        let mut best_source = candidates[0].0.clone();
        let mut best_payload = candidates[0].1.clone();
        for (src, cand) in candidates.into_iter().skip(1) {
            let same_account = cand.refresh_token().is_some()
                && cand.refresh_token() == best_payload.refresh_token()
                || (cand.email().is_some() && cand.email() == best_payload.email());
            if same_account && cand.is_fresher_than(&best_payload) {
                best_payload = best_payload.merge_fresher(&cand);
                best_source = src;
            }
        }

        let ident = match best_payload.compute_identity() {
            Ok(id) => id,
            Err(_) => return Ok((None, None)),
        };

        if let Some(existing_id) = vault.find_matching_id(&ident, &best_payload) {
            let _ = vault.upsert_credential(best_payload, None);
            info!(id = %existing_id, source = %best_source, "Harvested fresher token into vault");
            Ok((Some(existing_id), None))
        } else {
            let label = ident.email.clone().unwrap_or_else(|| ident.id.clone());
            vault.stash_unrecognized(best_payload, best_source)?;
            info!(account = %label, "Stashed unrecognized current credential in login_stash");
            Ok((None, Some(label)))
        }
    }
}
