# agy-switch

Offline, zero-network transactional account switcher for:
- **Windows Antigravity 2.0 Desktop (`Antigravity.exe`) & CLI (`agy.exe`)**
- **Windows Antigravity IDE 2.6.0+ (`Antigravity IDE.exe`)** (with automatic `--remote wsl+<distro>` capture & relaunch)
- **WSL2 Linux environments** (via embedded Rust `agy-switch-helper` communicating strictly over `stdin` pipes and D-Bus `org.freedesktop.secrets`)

## Security & Compliance Red Lines
1. **Zero external network requests**: No HTTP client crate exists in the dependency tree. JWT `id_token` claims (`sub`, `email`) are decoded purely offline.
2. **Official login & token refresh only**: Adding an account clears the active slot and launches official `agy.exe` (or `Antigravity.exe`) for native OAuth. Expired `access_token` values are refreshed by the official client.
3. **Official local quota only**: Quota snapshots are captured solely via `agy -p /usage --output-format json`.
4. **Encrypted vault & zero-leak IPC**: Stored credentials are encrypted at rest with Windows DPAPI (`CryptProtectData`). WSL2 credential transfers pass JSON strictly over `stdin` pipes (never CLI arguments or temporary files).

## Workspace Architecture
- `crates/agy-switch-protocol`: Pure-Rust shared credential schema, offline JWT/identity computation, 2560-byte Windows blob trimming, and WSL helper IPC types.
- `crates/agy-switch-core`: Reusable core library (ready for both CLI and a future Tauri desktop tray GUI) containing DPAPI Account Vault, Windows Host Adapter, Windows IDE 2.6.0+ Adapter, WSL2 Bridge Adapter, and `SwitchOrchestrator`.
- `crates/agy-switch-cli`: Full-featured `agy-switch.exe` CLI.
- `crates/agy-switch-gui`: Native Tauri v2 desktop & Windows system tray app (`agy-switch-gui.exe`, zero Node bundler required at build time).
- `crates/agy-switch-helper`: Standalone Linux binary embedded into `agy-switch-core` and auto-deployed to `~/.local/bin/agy-switch-helper` inside WSL2.

## Building

```powershell
# 1. Build the Linux WSL2 helper inside WSL and place it into assets/
.\scripts\build-wsl-helper.ps1

# 2. Build the entire Windows workspace (CLI + Tauri v2 GUI, automatically embedding the Linux helper)
cargo build --release --workspace
```

Outputs:
- CLI: `target\release\agy-switch.exe`
- Desktop + System Tray GUI: `target\release\agy-switch-gui.exe`

## Quick Usage

```powershell
# Check status (active credential, vault, IDE/Desktop processes, WSL distros)
agy-switch status

# Import the currently logged-in account into the DPAPI vault
agy-switch import --alias work

# Add a second account via official agy.exe
agy-switch add --alias personal

# Configure default WSL2 distro(s) and initialize headless Secret Service
agy-switch config add-distro Ubuntu-24.04
agy-switch wsl probe --distro Ubuntu-24.04
agy-switch wsl init --distro Ubuntu-24.04 --backend pass

# Switch across Windows Host + IDE 2.6.0+ + WSL2 transactionally
agy-switch switch personal

# Refresh quota snapshot via official `agy -p /usage --output-format json`
agy-switch quota
```
