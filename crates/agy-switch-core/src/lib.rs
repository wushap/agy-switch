pub mod adapters;
pub mod agy_cli;
pub mod config;
pub mod error;
pub mod lock;
pub mod orchestrator;
pub mod process_util;
pub mod vault;

pub use agy_switch_protocol::{AccountIdentity, CredentialPayload, IdentitySource};
pub use config::AppConfig;
pub use error::{CoreError, Result};
pub use orchestrator::{
    AccountSummary, AddAccountOptions, AddAccountReport, LoginStashSummary, SwitchOptions,
    SwitchOrchestrator, SwitchReport, SystemStatus, WslDistroSyncOutcome,
};
