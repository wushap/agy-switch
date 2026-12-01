use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use agy_switch_protocol::{
    sha256_hex, CredentialPayload, HelperApplyRequest, HelperApplyResult, HelperClearRequest,
    HelperClearResult, HelperProbeResult, HelperReadResult, WSL_HELPER_REL_PATH,
};
use serde::{Deserialize, Serialize};
use tracing::{debug, info};

use crate::error::{CoreError, Result};

#[cfg(has_embedded_wsl_helper_x86_64)]
const EMBEDDED_HELPER_X86_64: Option<&[u8]> =
    Some(include_bytes!(env!("AGY_EMBEDDED_WSL_HELPER_X86_64")));
#[cfg(not(has_embedded_wsl_helper_x86_64))]
const EMBEDDED_HELPER_X86_64: Option<&[u8]> = None;

#[cfg(has_embedded_wsl_helper_aarch64)]
const EMBEDDED_HELPER_AARCH64: Option<&[u8]> =
    Some(include_bytes!(env!("AGY_EMBEDDED_WSL_HELPER_AARCH64")));
#[cfg(not(has_embedded_wsl_helper_aarch64))]
const EMBEDDED_HELPER_AARCH64: Option<&[u8]> = None;

/// Information about an installed WSL distribution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WslDistroInfo {
    pub name: String,
    pub is_default: bool,
    pub state: String,
    pub version: u8,
    pub is_internal_docker: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperDeployReport {
    pub distro: String,
    pub arch: String,
    pub deployed: bool,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum WslKeyringBackend {
    PassSecretService,
    GnomeKeyring,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WslInitReport {
    pub distro: String,
    pub backend: WslKeyringBackend,
    pub already_ready: bool,
    pub setup_applied: bool,
    pub probe_after: HelperProbeResult,
    pub manual_steps: Vec<String>,
    pub log: String,
}

/// Windows-side bridge adapter communicating with `agy-switch-helper` inside WSL2 distros.
/// Strictly transmits credentials via stdin pipes only (never CLI arguments or temp files).
#[derive(Debug, Clone, Default)]
pub struct WslBridgeAdapter {
    override_helper_path: Option<PathBuf>,
}

impl WslBridgeAdapter {
    pub fn new(override_helper_path: Option<PathBuf>) -> Self {
        Self {
            override_helper_path,
        }
    }

    pub fn has_embedded_helper(arch: &str) -> bool {
        match normalize_arch(arch) {
            "x86_64" => EMBEDDED_HELPER_X86_64.is_some(),
            "aarch64" => EMBEDDED_HELPER_AARCH64.is_some(),
            _ => false,
        }
    }

    /// List all WSL distributions via `wsl.exe -l -v` (with `wsl.exe -l -q` fallback).
    pub fn list_distros(&self) -> Result<Vec<WslDistroInfo>> {
        let out_v = run_wsl_raw(&["-l", "-v"])?;
        if out_v.status.success() {
            let text = decode_wsl_output(&out_v.stdout);
            let parsed = parse_wsl_list_verbose(&text);
            if !parsed.is_empty() {
                return Ok(parsed);
            }
        }

        let out_q = run_wsl_raw(&["-l", "-q"])?;
        if !out_q.status.success() {
            let stderr = decode_wsl_output(&out_q.stderr);
            return Err(CoreError::Wsl {
                distro: "*".into(),
                message: format!("wsl.exe -l -q failed: {}", stderr.trim()),
            });
        }
        let text = decode_wsl_output(&out_q.stdout);
        Ok(parse_wsl_list_quiet(&text))
    }

    /// List user-facing WSL2 distributions (excluding internal Docker Desktop helper distros).
    pub fn list_user_distros(&self) -> Result<Vec<WslDistroInfo>> {
        Ok(self
            .list_distros()?
            .into_iter()
            .filter(|d| !d.is_internal_docker)
            .collect())
    }

    /// Detect CPU architecture inside a WSL distro (`x86_64` or `aarch64`).
    pub fn detect_arch(&self, distro: &str) -> Result<String> {
        let out = run_wsl_raw(&["-d", distro, "-e", "uname", "-m"])?;
        if !out.status.success() {
            let stderr = decode_wsl_output(&out.stderr);
            return Err(CoreError::Wsl {
                distro: distro.to_string(),
                message: format!("uname -m failed: {}", stderr.trim()),
            });
        }
        let raw = decode_wsl_output(&out.stdout).trim().to_string();
        Ok(normalize_arch(&raw).to_string())
    }

    /// Ensure the matching `agy-switch-helper` Linux binary is deployed to `~/.local/bin/agy-switch-helper`
    /// inside `distro` with mode `0700`, streaming bytes via stdin (avoiding 9P temp file issues).
    pub fn ensure_helper_deployed(&self, distro: &str) -> Result<HelperDeployReport> {
        let arch = self.detect_arch(distro)?;
        let helper_bytes = self.resolve_helper_bytes(&arch)?;
        let local_hash = sha256_hex(&helper_bytes);

        // Check remote SHA-256 to avoid redundant uploads
        let check_cmd = format!(
            "if [ -x \"$HOME/{WSL_HELPER_REL_PATH}\" ]; then sha256sum \"$HOME/{WSL_HELPER_REL_PATH}\" 2>/dev/null | awk '{{print $1}}'; fi"
        );
        let check_out = run_wsl_raw(&["-d", distro, "-e", "sh", "-c", &check_cmd])?;
        if check_out.status.success() {
            let remote_hash = decode_wsl_output(&check_out.stdout).trim().to_string();
            if remote_hash.eq_ignore_ascii_case(&local_hash) {
                debug!(distro, arch, "WSL helper already up-to-date");
                return Ok(HelperDeployReport {
                    distro: distro.to_string(),
                    arch,
                    deployed: false,
                    sha256: local_hash,
                });
            }
        }

        info!(
            distro,
            arch,
            bytes = helper_bytes.len(),
            "Deploying agy-switch-helper into WSL via stdin stream"
        );

        let install_script = format!(
            "set -e; dir=\"$HOME/.local/bin\"; mkdir -p \"$dir\"; tmp=$(mktemp \"$dir/.agy-switch-helper.XXXXXX\"); cat > \"$tmp\"; chmod 0700 \"$tmp\"; mv -f \"$tmp\" \"$HOME/{WSL_HELPER_REL_PATH}\""
        );

        let mut child = Command::new("wsl.exe")
            .env("WSL_UTF8", "1")
            .args(["-d", distro, "-e", "sh", "-c", &install_script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| CoreError::Wsl {
                distro: distro.to_string(),
                message: format!("failed to spawn wsl.exe for helper deploy: {e}"),
            })?;

        let write_err = if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(&helper_bytes).err()
        } else {
            None
        };

        let output = child.wait_with_output().map_err(|e| CoreError::Wsl {
            distro: distro.to_string(),
            message: format!("helper deploy wait failed: {e}"),
        })?;

        if write_err.is_some() || !output.status.success() {
            let stderr = decode_wsl_output(&output.stderr);
            let detail = match write_err {
                Some(e) if !stderr.trim().is_empty() => format!("{e}; stderr={}", stderr.trim()),
                Some(e) => e.to_string(),
                None => stderr.trim().to_string(),
            };
            return Err(CoreError::Wsl {
                distro: distro.to_string(),
                message: format!("helper installation failed: {detail}"),
            });
        }

        Ok(HelperDeployReport {
            distro: distro.to_string(),
            arch,
            deployed: true,
            sha256: local_hash,
        })
    }

    /// Probe D-Bus Secret Service health and keyring status inside a WSL distro.
    pub fn probe(&self, distro: &str) -> Result<HelperProbeResult> {
        self.ensure_helper_deployed(distro)?;
        let (stdout, _stderr, _success) = self.invoke_helper(distro, "probe", None)?;
        serde_json::from_str::<HelperProbeResult>(stdout.trim()).map_err(|e| CoreError::Wsl {
            distro: distro.to_string(),
            message: format!("invalid probe JSON from helper: {e}; raw={stdout}"),
        })
    }

    /// Read current credential stored inside WSL's Secret Service.
    pub fn read(&self, distro: &str) -> Result<HelperReadResult> {
        self.ensure_helper_deployed(distro)?;
        let (stdout, _stderr, _success) = self.invoke_helper(distro, "read", None)?;
        serde_json::from_str::<HelperReadResult>(stdout.trim()).map_err(|e| CoreError::Wsl {
            distro: distro.to_string(),
            message: format!("invalid read JSON from helper: {e}; raw={stdout}"),
        })
    }

    /// Apply target credential inside WSL by piping JSON strictly over stdin
    /// (never CLI args or temp files) and verifying the helper's read-back check.
    pub fn apply(&self, distro: &str, payload: &CredentialPayload) -> Result<HelperApplyResult> {
        self.ensure_helper_deployed(distro)?;
        let req = HelperApplyRequest {
            payload: payload.clone(),
        };
        let stdin_json = serde_json::to_vec(&req)?;
        let (stdout, stderr, _success) =
            self.invoke_helper(distro, "apply", Some(&stdin_json))?;

        let result: HelperApplyResult =
            serde_json::from_str(stdout.trim()).map_err(|e| CoreError::Wsl {
                distro: distro.to_string(),
                message: format!(
                    "invalid apply JSON from helper: {e}; stdout={stdout}; stderr={stderr}"
                ),
            })?;

        if !result.ok || !result.verified {
            return Err(CoreError::Wsl {
                distro: distro.to_string(),
                message: result
                    .error
                    .clone()
                    .unwrap_or_else(|| "helper apply/verification failed".to_string()),
            });
        }

        Ok(result)
    }

    /// Clear Antigravity credentials and cache files inside WSL.
    pub fn clear(&self, distro: &str, clear_jetski_file: bool) -> Result<HelperClearResult> {
        self.ensure_helper_deployed(distro)?;
        let req = HelperClearRequest { clear_jetski_file };
        let stdin_json = serde_json::to_vec(&req)?;
        let (stdout, stderr, _success) =
            self.invoke_helper(distro, "clear", Some(&stdin_json))?;

        serde_json::from_str(stdout.trim()).map_err(|e| CoreError::Wsl {
            distro: distro.to_string(),
            message: format!(
                "invalid clear JSON from helper: {e}; stdout={stdout}; stderr={stderr}"
            ),
        })
    }

    /// One-click headless WSL Secret Service check & initialization.
    pub fn init_keyring(
        &self,
        distro: &str,
        backend: WslKeyringBackend,
        install_packages: bool,
    ) -> Result<WslInitReport> {
        let initial_probe = self.probe(distro)?;
        if initial_probe.ok {
            return Ok(WslInitReport {
                distro: distro.to_string(),
                backend,
                already_ready: true,
                setup_applied: false,
                probe_after: initial_probe,
                manual_steps: Vec::new(),
                log: "WSL Secret Service is already reachable and unlocked.".to_string(),
            });
        }

        let mut manual_steps = Vec::new();
        if !initial_probe.has_systemd {
            manual_steps.push(
                "Enable systemd in /etc/wsl.conf: add `[boot]\\nsystemd=true`, then run `wsl --shutdown` on Windows."
                    .to_string(),
            );
        }

        let needed_bins: &[&str] = match backend {
            WslKeyringBackend::PassSecretService => &["pass", "pass-secret-service"],
            WslKeyringBackend::GnomeKeyring => &["gnome-keyring-daemon"],
        };

        let missing: Vec<&str> = needed_bins
            .iter()
            .copied()
            .filter(|b| !initial_probe.available_backends.iter().any(|x| x == b))
            .collect();

        if !missing.is_empty() && !install_packages {
            let pkg_cmd = match backend {
                WslKeyringBackend::PassSecretService => {
                    "sudo apt-get update && sudo apt-get install -y pass pass-secret-service gnupg"
                }
                WslKeyringBackend::GnomeKeyring => {
                    "sudo apt-get update && sudo apt-get install -y gnome-keyring libsecret-tools dbus-user-session"
                }
            };
            manual_steps.push(format!(
                "Missing packages ({:?}) in '{distro}'. Install them inside WSL:\n  wsl -d {distro} -- {pkg_cmd}\nThen re-run: agy-switch wsl init --distro {distro}",
                missing
            ));
            return Ok(WslInitReport {
                distro: distro.to_string(),
                backend,
                already_ready: false,
                setup_applied: false,
                probe_after: initial_probe,
                manual_steps,
                log: "Prerequisite packages are missing; skipped automatic sudo install (re-run with --install-packages or install manually).".to_string(),
            });
        }

        let script = match backend {
            WslKeyringBackend::PassSecretService => build_pass_secret_service_init_script(install_packages),
            WslKeyringBackend::GnomeKeyring => build_gnome_keyring_init_script(install_packages),
        };

        let out = run_wsl_raw(&["-d", distro, "-e", "bash", "-lc", &script])?;
        let log = format!(
            "{}\n{}",
            decode_wsl_output(&out.stdout),
            decode_wsl_output(&out.stderr)
        )
        .trim()
        .to_string();

        let probe_after = self.probe(distro)?;
        if !probe_after.ok {
            manual_steps.push(format!(
                "Secret Service still unreachable after setup. Check `systemctl --user status` inside `wsl -d {distro}`."
            ));
        }

        Ok(WslInitReport {
            distro: distro.to_string(),
            backend,
            already_ready: false,
            setup_applied: out.status.success(),
            probe_after,
            manual_steps,
            log,
        })
    }

    fn invoke_helper(
        &self,
        distro: &str,
        subcommand: &str,
        stdin_payload: Option<&[u8]>,
    ) -> Result<(String, String, bool)> {
        let exec_cmd = format!("exec \"$HOME/{WSL_HELPER_REL_PATH}\" {subcommand}");
        let mut child = Command::new("wsl.exe")
            .env("WSL_UTF8", "1")
            .args(["-d", distro, "-e", "sh", "-c", &exec_cmd])
            .stdin(if stdin_payload.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| CoreError::Wsl {
                distro: distro.to_string(),
                message: format!("failed to spawn wsl.exe for helper '{subcommand}': {e}"),
            })?;

        let write_err = if let Some(bytes) = stdin_payload {
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(bytes).err()
            } else {
                None
            }
        } else {
            None
        };

        let output = child.wait_with_output().map_err(|e| CoreError::Wsl {
            distro: distro.to_string(),
            message: format!("helper '{subcommand}' wait failed: {e}"),
        })?;

        let stdout = decode_wsl_output(&output.stdout);
        let stderr = decode_wsl_output(&output.stderr);
        if let Some(e) = write_err {
            return Err(CoreError::Wsl {
                distro: distro.to_string(),
                message: format!(
                    "failed writing stdin to helper '{subcommand}': {e}; stderr={}",
                    stderr.trim()
                ),
            });
        }
        Ok((stdout, stderr, output.status.success()))
    }

    fn resolve_helper_bytes(&self, arch: &str) -> Result<Vec<u8>> {
        let norm = normalize_arch(arch);

        // 1. Explicit user/config override path
        if let Some(ref custom) = self.override_helper_path {
            if custom.is_file() {
                return Ok(fs::read(custom)?);
            }
        }

        // 2. Sibling file next to current executable (`agy-switch-helper-linux-<arch>`)
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let candidate = dir.join(format!("agy-switch-helper-linux-{norm}"));
                if candidate.is_file() {
                    return Ok(fs::read(candidate)?);
                }
            }
        }

        // 3. Workspace `assets/` fallback when running via `cargo run`
        let workspace_candidate = Path::new("assets").join(format!("agy-switch-helper-linux-{norm}"));
        if workspace_candidate.is_file() {
            return Ok(fs::read(workspace_candidate)?);
        }

        // 4. Embedded binary compiled into `agy-switch-core`
        let embedded = match norm {
            "x86_64" => EMBEDDED_HELPER_X86_64,
            "aarch64" => EMBEDDED_HELPER_AARCH64,
            _ => None,
        };
        if let Some(bytes) = embedded {
            return Ok(bytes.to_vec());
        }

        Err(CoreError::MissingWslHelper {
            arch: norm.to_string(),
        })
    }
}

fn build_pass_secret_service_init_script(install_packages: bool) -> String {
    let install_block = if install_packages {
        "sudo apt-get update && sudo apt-get install -y pass pass-secret-service gnupg dbus-user-session\n"
    } else {
        ""
    };

    format!(
        r#"set -euo pipefail
{install_block}
if [ ! -d "$HOME/.password-store" ]; then
  if ! gpg --list-secret-keys --with-colons 2>/dev/null | grep -q '^sec:'; then
    gpg --batch --generate-key <<'EOF'
%no-protection
Key-Type: eddsa
Key-Curve: ed25519
Name-Real: agy-switch-local
Name-Email: agy-switch@localhost
Expire-Date: 0
%commit
EOF
  fi
  KEY_FPR=$(gpg --list-secret-keys --with-colons | awk -F: '$1 == "fpr" {{print $10; exit}}')
  pass init "$KEY_FPR"
fi

mkdir -p "$HOME/.config/systemd/user" "$HOME/.local/share/dbus-1/services"
PASS_SS_BIN=$(command -v pass-secret-service)

cat > "$HOME/.local/share/dbus-1/services/org.freedesktop.secrets.service" <<EOF
[D-BUS Service]
Name=org.freedesktop.secrets
Exec=$PASS_SS_BIN --path $HOME/.password-store
EOF

cat > "$HOME/.config/systemd/user/pass-secret-service.service" <<EOF
[Unit]
Description=Pass Secret Service (headless WSL keyring for agy-switch)
After=dbus.socket

[Service]
Type=simple
ExecStart=$PASS_SS_BIN --path $HOME/.password-store
Restart=on-failure

[Install]
WantedBy=default.target
EOF

if [ -d /run/systemd/system ]; then
  export XDG_RUNTIME_DIR="${{XDG_RUNTIME_DIR:-/run/user/$(id -u)}}"
  export DBUS_SESSION_BUS_ADDRESS="${{DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}}"
  systemctl --user daemon-reload
  systemctl --user enable --now pass-secret-service.service
fi
echo "pass-secret-service initialized"
"#
    )
}

fn build_gnome_keyring_init_script(install_packages: bool) -> String {
    let install_block = if install_packages {
        "sudo apt-get update && sudo apt-get install -y gnome-keyring libsecret-tools dbus-user-session\n"
    } else {
        ""
    };

    format!(
        r#"set -euo pipefail
{install_block}
mkdir -p "$HOME/.config/systemd/user" "$HOME/.local/share/keyrings"
GKD_BIN=$(command -v gnome-keyring-daemon)

cat > "$HOME/.config/systemd/user/agy-gnome-keyring.service" <<EOF
[Unit]
Description=Headless GNOME Keyring Secret Service (agy-switch)
After=dbus.socket

[Service]
Type=simple
ExecStart=$GKD_BIN --foreground --components=secrets --unlock
Restart=on-failure

[Install]
WantedBy=default.target
EOF

if [ -d /run/systemd/system ]; then
  export XDG_RUNTIME_DIR="${{XDG_RUNTIME_DIR:-/run/user/$(id -u)}}"
  export DBUS_SESSION_BUS_ADDRESS="${{DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}}"
  systemctl --user daemon-reload
  systemctl --user enable --now agy-gnome-keyring.service
fi
echo "gnome-keyring-daemon initialized"
"#
    )
}

fn run_wsl_raw(args: &[&str]) -> Result<std::process::Output> {
    Command::new("wsl.exe")
        .env("WSL_UTF8", "1")
        .args(args)
        .output()
        .map_err(|e| CoreError::Wsl {
            distro: "*".into(),
            message: format!("failed to execute wsl.exe {:?}: {e}", args),
        })
}

fn normalize_arch(raw: &str) -> &str {
    match raw.trim() {
        "x86_64" | "amd64" => "x86_64",
        "aarch64" | "arm64" => "aarch64",
        other => other,
    }
}

/// Decode `wsl.exe` stdout/stderr which may be UTF-8 (when `WSL_UTF8=1`) or UTF-16LE.
pub fn decode_wsl_output(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }

    // Heuristic: UTF-16LE has BOM 0xFF 0xFE or frequent NUL bytes at odd positions.
    let looks_utf16le = (bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        || (bytes.len() >= 4
            && bytes.len() % 2 == 0
            && bytes.iter().skip(1).step_by(2).filter(|&&b| b == 0).count() > bytes.len() / 6);

    if looks_utf16le {
        let start = if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
            2
        } else {
            0
        };
        let u16s: Vec<u16> = bytes[start..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
            .trim_start_matches('\u{feff}')
            .to_string()
    } else {
        String::from_utf8_lossy(bytes)
            .trim_start_matches('\u{feff}')
            .to_string()
    }
}

fn is_docker_internal_distro(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "docker-desktop" || lower == "docker-desktop-data"
}

fn parse_wsl_list_verbose(text: &str) -> Vec<WslDistroInfo> {
    let mut out = Vec::new();
    for line in text.lines() {
        let clean = line.replace('\0', "");
        let trimmed = clean.trim();
        if trimmed.is_empty() || trimmed.to_ascii_uppercase().starts_with("NAME") {
            continue;
        }
        let (is_default, rest) = if let Some(r) = trimmed.strip_prefix('*') {
            (true, r.trim())
        } else {
            (false, trimmed)
        };
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() >= 3 {
            let version = cols.last().and_then(|v| v.parse::<u8>().ok()).unwrap_or(2);
            let state = cols[cols.len() - 2].to_string();
            let name = cols[..cols.len() - 2].join(" ");
            let is_internal_docker = is_docker_internal_distro(&name);
            out.push(WslDistroInfo {
                name,
                is_default,
                state,
                version,
                is_internal_docker,
            });
        }
    }
    out
}

fn parse_wsl_list_quiet(text: &str) -> Vec<WslDistroInfo> {
    text.lines()
        .map(|l| l.replace('\0', "").trim().to_string())
        .filter(|name| !name.is_empty())
        .enumerate()
        .map(|(idx, name)| {
            let is_internal_docker = is_docker_internal_distro(&name);
            WslDistroInfo {
                name,
                is_default: idx == 0,
                state: "Unknown".to_string(),
                version: 2,
                is_internal_docker,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wsl_verbose_output() {
        let sample = "  NAME                   STATE           VERSION\r\n* Ubuntu-24.04           Running         2\r\n  docker-desktop         Stopped         2\r\n";
        let distros = parse_wsl_list_verbose(sample);
        assert_eq!(distros.len(), 2);
        assert_eq!(distros[0].name, "Ubuntu-24.04");
        assert!(distros[0].is_default);
        assert!(!distros[0].is_internal_docker);
        assert_eq!(distros[1].name, "docker-desktop");
        assert!(distros[1].is_internal_docker);
    }

    #[test]
    fn decodes_utf16le_wsl_output() {
        let text = "Ubuntu-24.04\r\n";
        let bytes: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(decode_wsl_output(&bytes), "Ubuntu-24.04\r\n");
    }
}
