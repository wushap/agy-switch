mod files;
mod keyring;

use std::process::ExitCode;

use agy_switch_protocol::{HelperApplyRequest, HelperClearRequest, HelperVersionInfo};

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cmd = std::env::args().nth(1).unwrap_or_else(|| "help".to_string());

    match cmd.as_str() {
        "probe" => {
            let res = keyring::probe().await;
            print_json(&res);
            if res.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        "read" => {
            let res = keyring::read().await;
            print_json(&res);
            ExitCode::SUCCESS
        }
        "apply" => {
            let req: HelperApplyRequest = match keyring::read_stdin_json() {
                Ok(r) => r,
                Err(e) => {
                    let err_res = agy_switch_protocol::HelperApplyResult {
                        ok: false,
                        written_collections: Vec::new(),
                        verified: false,
                        jetski_updated: false,
                        cleaned_cache_paths: Vec::new(),
                        warnings: Vec::new(),
                        error: Some(format!("invalid stdin request: {e}")),
                    };
                    print_json(&err_res);
                    return ExitCode::FAILURE;
                }
            };
            let res = keyring::apply(&req.payload).await;
            print_json(&res);
            if res.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        "clear" => {
            let req: HelperClearRequest = keyring::read_stdin_json().unwrap_or_default();
            let res = keyring::clear(req.clear_jetski_file).await;
            print_json(&res);
            if res.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        "version" => {
            let info = HelperVersionInfo {
                version: env!("CARGO_PKG_VERSION").to_string(),
                arch: std::env::consts::ARCH.to_string(),
            };
            print_json(&info);
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("Usage: agy-switch-helper <probe|read|apply|clear|version>");
            ExitCode::from(64)
        }
    }
}

fn print_json<T: serde::Serialize>(value: &T) {
    match serde_json::to_string(value) {
        Ok(s) => println!("{s}"),
        Err(e) => eprintln!("{{\"error\":\"serialization failed: {e}\"}}"),
    }
}
