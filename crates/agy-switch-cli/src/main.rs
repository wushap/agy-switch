use anyhow::Result;
use clap::{Args, Parser, Subcommand, ValueEnum};
use tracing_subscriber::EnvFilter;

use agy_switch_core::adapters::wsl_bridge::WslKeyringBackend;
use agy_switch_core::agy_cli::LoginLauncher;
use agy_switch_core::{AddAccountOptions, SwitchOptions, SwitchOrchestrator};

#[derive(Debug, Parser)]
#[command(
    name = "agy-switch",
    version,
    about = "Offline, zero-network account switcher for Antigravity Desktop 2.0, agy CLI, Antigravity IDE 2.6.0+, and WSL2"
)]
struct Cli {
    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    json: bool,

    /// Enable verbose diagnostic logging to stderr
    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Show full status (active credential, vault accounts, IDE/Desktop processes, WSL2 status)
    Status,

    /// List vaulted accounts and their cached quota snapshots
    #[command(visible_alias = "ls")]
    List,

    /// Import the currently logged-in Windows credential into the DPAPI-encrypted vault
    #[command(visible_alias = "import-current")]
    Import {
        /// Optional friendly alias (e.g. work, personal)
        #[arg(short, long)]
        alias: Option<String>,
    },

    /// Clear active slot and launch official agy.exe / Antigravity.exe to log in and enroll a new account
    Add {
        /// Optional friendly alias for the new account
        #[arg(short, long)]
        alias: Option<String>,

        /// Launch Antigravity.exe (2.0 Desktop) instead of agy.exe
        #[arg(long)]
        desktop: bool,

        /// Seconds to wait for OAuth login to populate Windows Credential Manager
        #[arg(long, default_value_t = 300)]
        timeout: u64,

        /// Capture initial quota snapshot via official `agy -p /usage --output-format json` after login
        #[arg(long)]
        quota: bool,

        /// Skip syncing the newly added account to configured WSL distros
        #[arg(long)]
        no_wsl: bool,

        /// Also remove ~/.gemini/jetski-standalone-oauth-token before launching login
        #[arg(long)]
        clear_jetski: bool,
    },

    /// Transactionally switch account across Windows Host, IDE 2.6.0+, and WSL2
    #[command(visible_alias = "use")]
    Switch {
        /// Account selector: alias, email, ID, or unique prefix
        account: String,

        /// Do not sync WSL2 distros during this switch
        #[arg(long)]
        no_wsl: bool,

        /// Extra WSL2 distro(s) to sync during this switch
        #[arg(short = 'd', long = "distro")]
        distros: Vec<String>,

        /// Do not shut down / relaunch running Antigravity IDE 2.6.0+
        #[arg(long)]
        no_ide: bool,

        /// Force-terminate IDE processes if graceful WM_CLOSE times out
        #[arg(long)]
        force_ide: bool,

        /// Also restart Antigravity 2.0 Desktop if currently running
        #[arg(long)]
        restart_desktop: bool,
    },

    /// Set or clear a friendly alias on a vaulted account
    Alias {
        account: String,
        new_alias: Option<String>,
        #[arg(long)]
        clear: bool,
    },

    /// Remove an account from the encrypted vault
    #[command(visible_alias = "rm")]
    Remove { account: String },

    /// Refresh quota snapshot for the currently active account via official `agy -p /usage --output-format json`
    Quota,

    /// Inspect running Antigravity IDE 2.6.0+ / agy --hub / Desktop 2.0 processes
    Ide {
        #[command(subcommand)]
        action: IdeCommands,
    },

    /// Manage WSL2 bridge helper, headless Secret Service keyring, and syncing
    Wsl {
        #[command(subcommand)]
        action: WslCommands,
    },

    /// Recover an incomplete switch transaction or promote a stashed login from `login_stashes`
    Recover {
        /// Promote a stashed unrecognized account into the vault instead of retrying an incomplete switch
        #[arg(long)]
        promote_stash: bool,

        /// Optional stash selector (ID, email, or prefix) when multiple stashes exist
        #[arg(long)]
        stash: Option<String>,

        /// Alias to assign when promoting a stashed account
        #[arg(short, long)]
        alias: Option<String>,
    },

    /// View or update persistent configuration
    Config {
        #[command(subcommand)]
        action: ConfigCommands,
    },
}

#[derive(Debug, Subcommand)]
enum IdeCommands {
    /// Inspect running IDE 2.6.0+ instances, captured `--remote wsl+...` args, hubs, and Desktop 2.0
    Inspect,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum BackendArg {
    Pass,
    Gnome,
}

impl From<BackendArg> for WslKeyringBackend {
    fn from(b: BackendArg) -> Self {
        match b {
            BackendArg::Pass => WslKeyringBackend::PassSecretService,
            BackendArg::Gnome => WslKeyringBackend::GnomeKeyring,
        }
    }
}

#[derive(Debug, Subcommand)]
enum WslCommands {
    /// List installed WSL distributions
    List {
        /// Include internal docker-desktop distros
        #[arg(long)]
        all: bool,
    },

    /// Deploy or update ~/.local/bin/agy-switch-helper inside a WSL distro
    Deploy(DistroArg),

    /// Probe D-Bus org.freedesktop.secrets health and unlocked collections inside WSL
    Probe(DistroArg),

    /// One-click check & headless Secret Service initialization inside WSL
    Init {
        #[arg(short, long)]
        distro: String,

        /// Secret Service backend to configure (pass = pass-secret-service, gnome = gnome-keyring-daemon)
        #[arg(long, value_enum, default_value_t = BackendArg::Pass)]
        backend: BackendArg,

        /// Run `sudo apt-get install` automatically if required packages are missing
        #[arg(long)]
        install_packages: bool,
    },

    /// Sync the currently active Windows credential to WSL distro(s) via stdin pipe
    Sync {
        #[arg(short = 'd', long = "distro")]
        distros: Vec<String>,
    },
}

#[derive(Debug, Args)]
struct DistroArg {
    #[arg(short, long)]
    distro: String,
}

#[derive(Debug, Subcommand)]
enum ConfigCommands {
    /// Print current configuration
    Show,
    /// Enable or disable WSL sync during account switch
    SetWslSync { enabled: bool },
    /// Enable or disable automatic IDE 2.6.0+ graceful restart during account switch
    SetIdeSync { enabled: bool },
    /// Add a WSL distro to the default sync list
    AddDistro { distro: String },
    /// Remove a WSL distro from the default sync list
    RemoveDistro { distro: String },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let default_level = if cli.verbose { "debug" } else { "warn" };
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level)),
        )
        .with_writer(std::io::stderr)
        .init();

    let mut orch = SwitchOrchestrator::open_default()?;

    match cli.command {
        Commands::Status => {
            let st = orch.status()?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!("Data dir: {}", st.data_dir.display());
                println!(
                    "Host credential: {}",
                    st.active_host_identity
                        .as_ref()
                        .map(|i| i.email.clone().unwrap_or_else(|| i.id.clone()))
                        .unwrap_or_else(|| "<none>".to_string())
                );
                println!(
                    "Official binaries: agy={} | Desktop={} | IDE={}",
                    path_state(&st.agy_exe),
                    path_state(&st.desktop_exe),
                    path_state(&st.ide_exe),
                );
                println!(
                    "Embedded WSL helper: x86_64={} | aarch64={}",
                    st.embedded_wsl_helper_x86_64, st.embedded_wsl_helper_aarch64
                );
                if let Some(ref marker) = st.switch_incomplete {
                    println!(
                        "[!] Incomplete switch detected -> target={} (started {})",
                        marker.target_account_id, marker.started_at
                    );
                }
                if !st.login_stashes.is_empty() {
                    println!(
                        "[!] login_stashes contains {} unrecognized account backup(s):",
                        st.login_stashes.len()
                    );
                    for s in &st.login_stashes {
                        println!(
                            "    - {} [{}] (source={}, at={})",
                            s.email.as_deref().unwrap_or("<unknown>"),
                            s.id,
                            s.source,
                            s.stashed_at
                        );
                    }
                }
                println!("\nVault accounts ({}):", st.accounts.len());
                print_accounts(&st.accounts);
                println!(
                    "\nRunning processes: IDE={} | agy --hub={} | Desktop 2.0={}",
                    st.processes.ide_instances.len(),
                    st.processes.hub_daemons.len(),
                    st.processes.desktop_instances.len()
                );
                for inst in &st.processes.ide_instances {
                    println!(
                        "  IDE PID={} wsl={:?} args={:?}",
                        inst.pid, inst.wsl_distro, inst.relaunch_args
                    );
                }
                println!("\nWSL distros (configured={:?}):", st.configured_wsl_distros);
                for d in &st.wsl_distros {
                    println!(
                        "  {} {} (WSL{}, state={})",
                        if d.is_default { "*" } else { " " },
                        d.name,
                        d.version,
                        d.state
                    );
                }
            }
        }
        Commands::List => {
            let accounts = orch.list_accounts()?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&accounts)?);
            } else if accounts.is_empty() {
                println!("Vault is empty. Run `agy-switch import` to import the current login, or `agy-switch add`.");
            } else {
                print_accounts(&accounts);
            }
        }
        Commands::Import { alias } => {
            let acc = orch.import_current(alias)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&acc)?);
            } else {
                println!("Imported active account into DPAPI vault: {} [{}]", acc.label, acc.id);
            }
        }
        Commands::Add {
            alias,
            desktop,
            timeout,
            quota,
            no_wsl,
            clear_jetski,
        } => {
            let launcher = if desktop {
                LoginLauncher::DesktopApp
            } else {
                LoginLauncher::AgyCli
            };
            if !cli.json {
                println!("Preserving current credential, clearing slot, and launching official client...");
                println!("Complete OAuth login in the official window (timeout: {timeout}s).");
            }
            let report = orch.add_account(AddAccountOptions {
                alias,
                launcher,
                timeout_secs: timeout,
                capture_quota: quota,
                sync_wsl_after: !no_wsl,
                clear_jetski_before_login: clear_jetski,
            })?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("Added account: {} [{}]", report.account.label, report.account.id);
                if let Some(stashed) = report.stashed_previous {
                    println!("  Previous unrecognized account backed up to login_stash: {stashed}");
                }
                for w in &report.wsl_outcomes {
                    println!(
                        "  WSL {}: {}",
                        w.distro,
                        if w.ok { "synced".into() } else { format!("FAILED ({})", w.error.as_deref().unwrap_or("unknown")) }
                    );
                }
            }
        }
        Commands::Switch {
            account,
            no_wsl,
            distros,
            no_ide,
            force_ide,
            restart_desktop,
        } => {
            let report = orch.switch_account(
                &account,
                SwitchOptions {
                    sync_wsl: if no_wsl { Some(false) } else { None },
                    extra_wsl_distros: distros,
                    manage_ide: if no_ide { Some(false) } else { None },
                    force_ide,
                    restart_desktop,
                },
            )?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Switched active account -> {} [{}]",
                    report.target_label, report.target_account_id
                );
                println!(
                    "  Windows CredWriteW: {} bytes (stripped_id_token={}, verified in {} read(s), jetski_synced={}, user_scope_cleaned={})",
                    report.host_report.bytes_written,
                    report.host_report.id_token_stripped,
                    report.host_report.verify_attempts,
                    report.host_report.jetski_file_updated,
                    report.host_report.user_scope_deleted
                );
                if let Some(ref sd) = report.ide_shutdown {
                    println!(
                        "  IDE shutdown: stopped {} IDE PID(s), {} hub PID(s) in {}ms",
                        sd.ide_pids_stopped.len(),
                        sd.hub_pids_stopped.len(),
                        sd.elapsed_ms
                    );
                }
                if let Some(ref rl) = report.ide_relaunch {
                    println!(
                        "  IDE relaunch: restored {} window(s) (PIDs={:?})",
                        rl.relaunched_count, rl.relaunched_pids
                    );
                }
                for w in &report.wsl_outcomes {
                    if w.ok {
                        let cols = w
                            .result
                            .as_ref()
                            .map(|r| r.written_collections.join(", "))
                            .unwrap_or_default();
                        println!("  WSL {}: OK (collections=[{cols}], verified=true)", w.distro);
                    } else {
                        println!(
                            "  WSL {}: FAILED ({})",
                            w.distro,
                            w.error.as_deref().unwrap_or("unknown")
                        );
                    }
                }
                if report.desktop_running_warning {
                    println!("  [Notice] Antigravity 2.0 Desktop is running — restart it (or pass --restart-desktop) to pick up the new account.");
                }
                if !report.stashed_unrecognized_accounts.is_empty() {
                    println!(
                        "  [Notice] Unrecognized previous account(s) backed up to login_stashes: {}",
                        report.stashed_unrecognized_accounts.join(", ")
                    );
                }
                for warn in &report.warnings {
                    println!("  [Warning] {warn}");
                }
            }
        }
        Commands::Alias {
            account,
            new_alias,
            clear,
        } => {
            let alias = if clear { None } else { new_alias };
            let updated = orch.set_alias(&account, alias)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&updated)?);
            } else {
                println!("Updated account: {} [{}]", updated.label, updated.id);
            }
        }
        Commands::Remove { account } => {
            let removed = orch.remove_account(&account)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&removed)?);
            } else {
                println!("Removed account from vault: {} [{}]", removed.label, removed.id);
            }
        }
        Commands::Quota => {
            let (acc, snap) = orch.refresh_active_quota()?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "account": acc,
                        "quota": snap
                    }))?
                );
            } else {
                println!("Quota snapshot for {} (captured {}):", acc.label, snap.captured_at);
                if let Some(ref summary) = snap.summary {
                    println!("  {summary}");
                } else {
                    println!("{}", serde_json::to_string_pretty(&snap.raw)?);
                }
            }
        }
        Commands::Ide { action } => match action {
            IdeCommands::Inspect => {
                let insp = orch.win_ide().inspect_processes()?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&insp)?);
                } else {
                    println!(
                        "IDE 2.6.0+ main windows: {} (total IDE PIDs: {})",
                        insp.ide_instances.len(),
                        insp.ide_all_pids.len()
                    );
                    for inst in &insp.ide_instances {
                        println!(
                            "  PID={} exe={} wsl={:?} args={:?}",
                            inst.pid,
                            inst.exe_path.display(),
                            inst.wsl_distro,
                            inst.relaunch_args
                        );
                    }
                    println!("agy --hub daemons: {}", insp.hub_daemons.len());
                    for h in &insp.hub_daemons {
                        println!("  PID={} cmd={}", h.pid, h.command_line);
                    }
                    println!("Antigravity 2.0 Desktop: {}", insp.desktop_instances.len());
                    for d in &insp.desktop_instances {
                        println!("  PID={} exe={}", d.pid, d.exe_path.display());
                    }
                }
            }
        },
        Commands::Wsl { action } => match action {
            WslCommands::List { all } => {
                let distros = if all {
                    orch.wsl_bridge().list_distros()?
                } else {
                    orch.wsl_bridge().list_user_distros()?
                };
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&distros)?);
                } else {
                    for d in distros {
                        println!(
                            "{} {:<24} WSL{}  state={}",
                            if d.is_default { "*" } else { " " },
                            d.name,
                            d.version,
                            d.state
                        );
                    }
                }
            }
            WslCommands::Deploy(arg) => {
                let rep = orch.wsl_bridge().ensure_helper_deployed(&arg.distro)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "WSL '{}' ({}): {} (sha256={})",
                        rep.distro,
                        rep.arch,
                        if rep.deployed { "deployed" } else { "already up-to-date" },
                        &rep.sha256[..12]
                    );
                }
            }
            WslCommands::Probe(arg) => {
                let rep = orch.wsl_bridge().probe(&arg.distro)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!("WSL '{}' Secret Service probe: {}", arg.distro, if rep.ok { "READY" } else { "NOT READY" });
                    println!("  D-Bus address: {}", rep.dbus_address.as_deref().unwrap_or("<none>"));
                    println!("  Systemd: {} | Backends: {:?}", rep.has_systemd, rep.available_backends);
                    println!("  Collections ({}):", rep.collections.len());
                    for c in &rep.collections {
                        println!("    - {} ({}) locked={} writable={}", c.name, c.path, c.locked, c.writable);
                    }
                    println!(
                        "  Current WSL credential: {}",
                        if rep.current_credential_present {
                            rep.current_email.as_deref().unwrap_or("<present>")
                        } else {
                            "<none>"
                        }
                    );
                    if let Some(msg) = rep.message {
                        println!("  Message: {msg}");
                    }
                }
            }
            WslCommands::Init {
                distro,
                backend,
                install_packages,
            } => {
                let rep = orch
                    .wsl_bridge()
                    .init_keyring(&distro, backend.into(), install_packages)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "WSL '{}' init ({:?}): ready={}",
                        rep.distro, rep.backend, rep.probe_after.ok
                    );
                    if !rep.log.is_empty() {
                        println!("{}", rep.log);
                    }
                    for step in &rep.manual_steps {
                        println!("\n[Action Required]\n{step}");
                    }
                }
            }
            WslCommands::Sync { distros } => {
                let outcomes = orch.sync_wsl_now(&distros)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&outcomes)?);
                } else if outcomes.is_empty() {
                    println!("No target WSL distros specified or configured. Pass --distro <name> or run `agy-switch config add-distro <name>`.");
                } else {
                    for o in outcomes {
                        if o.ok {
                            println!("WSL {}: synced & verified", o.distro);
                        } else {
                            println!(
                                "WSL {}: FAILED ({})",
                                o.distro,
                                o.error.as_deref().unwrap_or("unknown")
                            );
                        }
                    }
                }
            }
        },
        Commands::Recover {
            promote_stash,
            stash,
            alias,
        } => {
            if promote_stash {
                let acc = orch.promote_login_stash(stash.as_deref(), alias)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&acc)?);
                } else {
                    println!("Promoted stashed account into vault: {} [{}]", acc.label, acc.id);
                }
            } else {
                let rep = orch.recover_incomplete_switch()?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else if let Some(r) = rep {
                    println!(
                        "Recovered switch to {} (completed={})",
                        r.target_label, r.transaction_completed
                    );
                } else {
                    println!("No incomplete switch transaction pending.");
                }
            }
        }
        Commands::Config { action } => match action {
            ConfigCommands::Show => {
                println!("{}", serde_json::to_string_pretty(orch.config())?);
            }
            ConfigCommands::SetWslSync { enabled } => {
                orch.config_mut().sync_wsl_on_switch = enabled;
                orch.save_config()?;
                println!("sync_wsl_on_switch = {enabled}");
            }
            ConfigCommands::SetIdeSync { enabled } => {
                orch.config_mut().manage_ide_on_switch = enabled;
                orch.save_config()?;
                println!("manage_ide_on_switch = {enabled}");
            }
            ConfigCommands::AddDistro { distro } => {
                if !orch.config().wsl_distros.contains(&distro) {
                    orch.config_mut().wsl_distros.push(distro.clone());
                    orch.save_config()?;
                }
                println!("wsl_distros = {:?}", orch.config().wsl_distros);
            }
            ConfigCommands::RemoveDistro { distro } => {
                orch.config_mut().wsl_distros.retain(|d| d != &distro);
                orch.save_config()?;
                println!("wsl_distros = {:?}", orch.config().wsl_distros);
            }
        },
    }

    Ok(())
}

fn path_state(p: &Option<std::path::PathBuf>) -> String {
    match p {
        Some(path) => path.display().to_string(),
        None => "<not found>".to_string(),
    }
}

fn print_accounts(accounts: &[agy_switch_core::AccountSummary]) {
    for acc in accounts {
        let marker = if acc.is_active { "*" } else { " " };
        let quota = acc
            .quota_snapshot
            .as_ref()
            .and_then(|q| q.summary.as_deref())
            .unwrap_or("no quota snapshot");
        println!("  {marker} {:<32} [{}] | {quota}", acc.label, acc.id);
    }
}
