use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

use crate::error::{CoreError, Result};

/// Snapshot of a running Antigravity IDE 2.6.0+ main instance captured prior to switching.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedIdeInstance {
    pub pid: u32,
    pub exe_path: PathBuf,
    pub raw_command_line: String,
    /// Arguments to pass when relaunching the IDE (preserves `--remote wsl+<distro> <linux_path>`).
    pub relaunch_args: Vec<String>,
    /// WSL2 distro name extracted from `--remote wsl+<distro>` or `--folder-uri vscode-remote://wsl+<distro>/...`.
    pub wsl_distro: Option<String>,
}

/// Snapshot of a running `agy --hub` background daemon process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunningHubProcess {
    pub pid: u32,
    pub exe_path: PathBuf,
    pub command_line: String,
}

/// Snapshot of a running Antigravity 2.0 Desktop (`Antigravity.exe`) instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunningDesktopProcess {
    pub pid: u32,
    pub exe_path: PathBuf,
}

/// Combined inspection result of local Windows Antigravity processes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessInspection {
    pub ide_instances: Vec<CapturedIdeInstance>,
    pub ide_all_pids: Vec<u32>,
    pub hub_daemons: Vec<RunningHubProcess>,
    pub desktop_instances: Vec<RunningDesktopProcess>,
}

impl ProcessInspection {
    /// Collect all unique WSL distro names actively connected by running IDE windows.
    pub fn connected_wsl_distros(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for inst in &self.ide_instances {
            if let Some(ref distro) = inst.wsl_distro {
                set.insert(distro.clone());
            }
        }
        set.into_iter().collect()
    }
}

/// Result of gracefully shutting down Antigravity IDE and associated `agy --hub` processes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdeShutdownReport {
    pub captured_instances: Vec<CapturedIdeInstance>,
    pub ide_pids_stopped: Vec<u32>,
    pub hub_pids_stopped: Vec<u32>,
    pub force_killed: bool,
    pub elapsed_ms: u64,
}

/// Result of relaunching previously captured Antigravity IDE instances.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdeRelaunchReport {
    pub relaunched_count: usize,
    pub relaunched_pids: Vec<u32>,
    pub errors: Vec<String>,
}

/// Adapter for Windows Antigravity IDE 2.6.0+ (VS Code fork, excludes legacy <= 2.5.5 `state.vscdb`).
#[derive(Debug, Clone)]
pub struct WinIdeAdapter {
    shutdown_timeout: Duration,
}

impl Default for WinIdeAdapter {
    fn default() -> Self {
        Self {
            shutdown_timeout: Duration::from_millis(8_000),
        }
    }
}

impl WinIdeAdapter {
    pub fn with_timeout_ms(timeout_ms: u64) -> Self {
        Self {
            shutdown_timeout: Duration::from_millis(timeout_ms.max(1_000)),
        }
    }

    /// Check whether an executable path belongs to Antigravity IDE (VS Code fork)
    /// rather than Antigravity 2.0 Desktop, by verifying `resources/app/product.json`.
    pub fn is_ide_executable(exe_path: &Path) -> bool {
        let Some(dir) = exe_path.parent() else {
            return false;
        };
        dir.join("resources")
            .join("app")
            .join("product.json")
            .is_file()
    }

    /// Inspect running Antigravity IDE 2.6.0+, `agy --hub`, and Antigravity 2.0 Desktop processes.
    pub fn inspect_processes(&self) -> Result<ProcessInspection> {
        let procs = enumerate_processes()?;
        let mut out = ProcessInspection::default();

        // Pre-collect all IDE & Desktop PIDs so child processes spawned by an IDE/Desktop
        // process (renderer, gpu, tsserver, typingsInstaller, extension workers) are reliably excluded.
        let mut ide_pid_set = BTreeSet::new();
        let mut desktop_pid_set = BTreeSet::new();
        for p in &procs {
            let file_name = p
                .exe_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if file_name == "antigravity ide.exe" || file_name == "antigravity.exe" {
                if Self::is_ide_executable(&p.exe_path) {
                    ide_pid_set.insert(p.pid);
                } else {
                    desktop_pid_set.insert(p.pid);
                }
            }
        }

        for proc_info in procs {
            let file_name = proc_info
                .exe_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();

            // 1. Detect `agy --hub` daemon
            if (file_name == "agy.exe" || file_name == "agy")
                && contains_hub_flag(&proc_info.command_line)
            {
                out.hub_daemons.push(RunningHubProcess {
                    pid: proc_info.pid,
                    exe_path: proc_info.exe_path,
                    command_line: proc_info.command_line,
                });
                continue;
            }

            // 2. Detect Antigravity IDE vs Antigravity 2.0 Desktop
            if file_name == "antigravity ide.exe" || file_name == "antigravity.exe" {
                let is_child_by_flag = is_electron_child_process(&proc_info.command_line);

                if Self::is_ide_executable(&proc_info.exe_path) {
                    out.ide_all_pids.push(proc_info.pid);
                    let is_child_by_parent = ide_pid_set.contains(&proc_info.parent_pid);
                    if !is_child_by_flag && !is_child_by_parent {
                        let parsed = parse_ide_command_line(&proc_info.command_line);
                        out.ide_instances.push(CapturedIdeInstance {
                            pid: proc_info.pid,
                            exe_path: proc_info.exe_path,
                            raw_command_line: proc_info.command_line,
                            relaunch_args: parsed.relaunch_args,
                            wsl_distro: parsed.wsl_distro,
                        });
                    }
                } else {
                    let is_child_by_parent = desktop_pid_set.contains(&proc_info.parent_pid);
                    if !is_child_by_flag && !is_child_by_parent {
                        out.desktop_instances.push(RunningDesktopProcess {
                            pid: proc_info.pid,
                            exe_path: proc_info.exe_path,
                        });
                    }
                }
            }
        }

        Ok(out)
    }

    /// Gracefully stop running Antigravity IDE instances (via `WM_CLOSE`) and associated
    /// `agy --hub` background daemons, waiting with backoff until handles are released.
    pub fn shutdown_ide_and_hub(&self, force: bool) -> Result<IdeShutdownReport> {
        let start = Instant::now();
        let snapshot = self.inspect_processes()?;

        if snapshot.ide_all_pids.is_empty() && snapshot.hub_daemons.is_empty() {
            return Ok(IdeShutdownReport {
                captured_instances: Vec::new(),
                ide_pids_stopped: Vec::new(),
                hub_pids_stopped: Vec::new(),
                force_killed: false,
                elapsed_ms: start.elapsed().as_millis() as u64,
            });
        }

        info!(
            ide_main = snapshot.ide_instances.len(),
            ide_total = snapshot.ide_all_pids.len(),
            hubs = snapshot.hub_daemons.len(),
            "Requesting graceful shutdown of Antigravity IDE and agy --hub"
        );

        // 1. Send WM_CLOSE to main IDE window PIDs first
        for inst in &snapshot.ide_instances {
            let posted = post_wm_close_to_pid(inst.pid);
            debug!(pid = inst.pid, windows = posted, "Sent WM_CLOSE to IDE");
        }

        // 2. Wait with backoff for all IDE processes to exit cleanly
        let mut remaining_ide = snapshot.ide_all_pids.clone();
        let deadline = Instant::now() + self.shutdown_timeout;
        let mut sleep_ms = 100u64;

        while !remaining_ide.is_empty() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(sleep_ms));
            remaining_ide.retain(|&pid| is_process_alive(pid));
            sleep_ms = (sleep_ms + 75).min(400);
        }

        let mut force_killed = false;
        if !remaining_ide.is_empty() {
            if force {
                warn!(
                    pids = ?remaining_ide,
                    "IDE did not exit within timeout; terminating remaining PIDs"
                );
                for &pid in &remaining_ide {
                    let _ = terminate_pid(pid);
                }
                force_killed = true;
                wait_pids_exit(&remaining_ide, Duration::from_secs(3));
            } else {
                return Err(CoreError::Ide(format!(
                    "Antigravity IDE did not close within {}ms (remaining PIDs: {:?}). Save/close windows or pass --force-ide.",
                    self.shutdown_timeout.as_millis(),
                    remaining_ide
                )));
            }
        }

        // 3. Stop associated `agy --hub` daemon(s) if still alive
        let mut hub_pids: Vec<u32> = snapshot.hub_daemons.iter().map(|h| h.pid).collect();
        // Give IDE shutdown a brief moment to naturally tear down its hub
        wait_pids_exit(&hub_pids, Duration::from_millis(1_200));
        hub_pids.retain(|&pid| is_process_alive(pid));

        for &pid in &hub_pids {
            debug!(pid, "Terminating lingering agy --hub daemon");
            let _ = terminate_pid(pid);
        }
        if !hub_pids.is_empty() {
            wait_pids_exit(&hub_pids, Duration::from_secs(3));
        }

        // 4. Wait briefly for IDE `code.lock` to clear if present
        if let Some(lock_path) = dirs::config_dir().map(|c| c.join("Antigravity IDE").join("code.lock")) {
            let lock_deadline = Instant::now() + Duration::from_secs(2);
            while lock_path.exists() && Instant::now() < lock_deadline {
                thread::sleep(Duration::from_millis(100));
            }
        }

        Ok(IdeShutdownReport {
            captured_instances: snapshot.ide_instances,
            ide_pids_stopped: snapshot.ide_all_pids,
            hub_pids_stopped: snapshot.hub_daemons.into_iter().map(|h| h.pid).collect(),
            force_killed,
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }

    /// Relaunch previously captured Antigravity IDE instances with their original arguments
    /// (preserving `--remote wsl+<distro> <linux_path>`).
    pub fn relaunch_instances(&self, instances: &[CapturedIdeInstance]) -> IdeRelaunchReport {
        let mut relaunched_pids = Vec::new();
        let mut errors = Vec::new();

        for inst in instances {
            match spawn_detached(&inst.exe_path, &inst.relaunch_args) {
                Ok(pid) => {
                    info!(
                        pid,
                        exe = %inst.exe_path.display(),
                        args = ?inst.relaunch_args,
                        "Relaunched Antigravity IDE"
                    );
                    relaunched_pids.push(pid);
                }
                Err(e) => {
                    warn!(
                        exe = %inst.exe_path.display(),
                        "Failed to relaunch Antigravity IDE: {e}"
                    );
                    errors.push(format!("{}: {e}", inst.exe_path.display()));
                }
            }
        }

        IdeRelaunchReport {
            relaunched_count: relaunched_pids.len(),
            relaunched_pids,
            errors,
        }
    }

    /// Optionally restart running Antigravity 2.0 Desktop processes if explicitly requested.
    pub fn restart_desktop_if_running(&self) -> Result<bool> {
        let snapshot = self.inspect_processes()?;
        if snapshot.desktop_instances.is_empty() {
            return Ok(false);
        }

        let exe_path = snapshot.desktop_instances[0].exe_path.clone();
        let pids: Vec<u32> = snapshot.desktop_instances.iter().map(|d| d.pid).collect();
        for &pid in &pids {
            let _ = post_wm_close_to_pid(pid);
        }
        wait_pids_exit(&pids, Duration::from_secs(5));

        let still_alive: Vec<u32> = pids.into_iter().filter(|&p| is_process_alive(p)).collect();
        if !still_alive.is_empty() {
            return Err(CoreError::Ide(format!(
                "Antigravity Desktop did not exit cleanly (PIDs: {still_alive:?}); please restart it manually"
            )));
        }

        let _ = spawn_detached(&exe_path, &[])?;
        Ok(true)
    }
}

#[derive(Debug, Clone)]
struct RawProcessInfo {
    pid: u32,
    parent_pid: u32,
    exe_path: PathBuf,
    command_line: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedIdeArgs {
    relaunch_args: Vec<String>,
    wsl_distro: Option<String>,
}

fn contains_hub_flag(cmd: &str) -> bool {
    let tokens = split_windows_cmdline(cmd);
    tokens
        .iter()
        .skip(1)
        .any(|t| t == "--hub" || t.starts_with("--hub="))
}

fn is_electron_child_process(cmd: &str) -> bool {
    let tokens = split_windows_cmdline(cmd);
    tokens.iter().skip(1).any(|t| {
        t.starts_with("--type=")
            || t == "--type"
            || t == "--node-ipc"
            || t == "--useNodeIpc"
            || t == "--ms-enable-electron-run-as-node"
            || t.starts_with("--clientProcessId=")
            || t.starts_with("--inspect-port=")
            || t.starts_with("--crash-reporter-id=")
            || t.starts_with("--max-old-space-size=")
            || t.ends_with("tsserver.js")
            || t.ends_with("typingsInstaller.js")
    })
}

/// Parse an IDE main process command line into clean relaunch arguments and extract
/// any WSL remote distro (`--remote wsl+<distro>` or `vscode-remote://wsl+<distro>/...`).
fn parse_ide_command_line(cmd: &str) -> ParsedIdeArgs {
    let tokens = split_windows_cmdline(cmd);
    let mut relaunch_args = Vec::new();
    let mut wsl_distro = None;

    let mut i = 1usize; // skip argv[0] (executable path)
    while i < tokens.len() {
        let tok = &tokens[i];

        // Skip transient internal Electron / VS Code bootstrap flags that should not be replayed
        if tok == "--ms-enable-electron-run-as-node"
            || tok.starts_with("--original-process-start-time")
            || tok.starts_with("--crash-reporter-id")
            || tok.starts_with("--vscode-window-config")
        {
            i += 1;
            continue;
        }

        if tok == "--remote" {
            relaunch_args.push(tok.clone());
            if let Some(next) = tokens.get(i + 1) {
                relaunch_args.push(next.clone());
                if wsl_distro.is_none() {
                    wsl_distro = extract_wsl_distro_from_authority(next);
                }
                i += 2;
                continue;
            }
        } else if let Some(val) = tok.strip_prefix("--remote=") {
            relaunch_args.push(tok.clone());
            if wsl_distro.is_none() {
                wsl_distro = extract_wsl_distro_from_authority(val);
            }
        } else if tok == "--folder-uri" || tok == "--file-uri" {
            relaunch_args.push(tok.clone());
            if let Some(next) = tokens.get(i + 1) {
                relaunch_args.push(next.clone());
                if wsl_distro.is_none() {
                    wsl_distro = extract_wsl_distro_from_uri(next);
                }
                i += 2;
                continue;
            }
        } else if let Some(uri) = tok
            .strip_prefix("--folder-uri=")
            .or_else(|| tok.strip_prefix("--file-uri="))
        {
            relaunch_args.push(tok.clone());
            if wsl_distro.is_none() {
                wsl_distro = extract_wsl_distro_from_uri(uri);
            }
        } else {
            if wsl_distro.is_none() && tok.contains("vscode-remote://") {
                wsl_distro = extract_wsl_distro_from_uri(tok);
            }
            relaunch_args.push(tok.clone());
        }

        i += 1;
    }

    ParsedIdeArgs {
        relaunch_args,
        wsl_distro,
    }
}

fn extract_wsl_distro_from_authority(val: &str) -> Option<String> {
    let trimmed = val.trim();
    let rest = trimmed
        .strip_prefix("wsl+")
        .or_else(|| trimmed.strip_prefix("wsl%2B"))
        .or_else(|| trimmed.strip_prefix("wsl%2b"))?;
    let distro = rest.split('/').next()?.trim();
    if distro.is_empty() {
        None
    } else {
        Some(percent_decode_simple(distro))
    }
}

fn extract_wsl_distro_from_uri(uri: &str) -> Option<String> {
    let rest = uri.trim().strip_prefix("vscode-remote://")?;
    let authority = rest.split('/').next()?;
    extract_wsl_distro_from_authority(authority)
}

fn percent_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Split a Windows command-line string into argv tokens respecting double quotes and escapes.
pub fn split_windows_cmdline(cmd: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = cmd.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let mut slashes = 1usize;
                while chars.peek() == Some(&'\\') {
                    chars.next();
                    slashes += 1;
                }
                if chars.peek() == Some(&'"') {
                    for _ in 0..(slashes / 2) {
                        current.push('\\');
                    }
                    if slashes % 2 == 1 {
                        chars.next();
                        current.push('"');
                    }
                } else {
                    for _ in 0..slashes {
                        current.push('\\');
                    }
                }
            }
            '"' => {
                in_quotes = !in_quotes;
            }
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    args.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(c),
        }
    }

    if !current.is_empty() {
        args.push(current);
    }
    args
}

fn wait_pids_exit(pids: &[u32], timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pids.iter().all(|&pid| !is_process_alive(pid)) {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn spawn_detached(exe: &Path, args: &[String]) -> Result<u32> {
    let mut cmd = Command::new(exe);
    cmd.args(args);

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
    }

    let child = cmd.spawn().map_err(|e| {
        CoreError::Ide(format!("failed to spawn {}: {e}", exe.display()))
    })?;
    Ok(child.id())
}

#[cfg(windows)]
fn enumerate_processes() -> Result<Vec<RawProcessInfo>> {
    use std::mem::size_of;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(CoreError::Ide(format!(
            "CreateToolhelp32Snapshot failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

    let mut candidate_pids = Vec::new();
    let mut ok = unsafe { Process32FirstW(snapshot, &mut entry) };
    while ok != 0 {
        let len = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase();

        if name == "antigravity ide.exe" || name == "antigravity.exe" || name == "agy.exe" {
            candidate_pids.push((entry.th32ProcessID, entry.th32ParentProcessID));
        }

        ok = unsafe { Process32NextW(snapshot, &mut entry) };
    }
    unsafe {
        CloseHandle(snapshot);
    }

    let mut results = Vec::new();
    for (pid, parent_pid) in candidate_pids {
        if let Some(exe_path) = query_process_image_path(pid) {
            let command_line = query_process_command_line(pid).unwrap_or_default();
            results.push(RawProcessInfo {
                pid,
                parent_pid,
                exe_path,
                command_line,
            });
        }
    }

    Ok(results)
}

#[cfg(windows)]
fn query_process_image_path(pid: u32) -> Option<PathBuf> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }

    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        return None;
    }

    Some(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
}

#[cfg(windows)]
fn query_process_command_line(pid: u32) -> Option<String> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, NTSTATUS};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(
            process_handle: HANDLE,
            process_information_class: u32,
            process_information: *mut c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> NTSTATUS;
    }

    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }

    let mut buf_size: u32 = 4096;
    let mut buf: Vec<u8> = vec![0u8; buf_size as usize];
    let mut ret_len: u32 = 0;

    let mut status = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr() as *mut c_void,
            buf_size,
            &mut ret_len,
        )
    };

    if status < 0 && ret_len > buf_size && ret_len <= 1024 * 1024 {
        buf_size = ret_len;
        buf.resize(buf_size as usize, 0);
        status = unsafe {
            NtQueryInformationProcess(
                handle,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr() as *mut c_void,
                buf_size,
                &mut ret_len,
            )
        };
    }

    unsafe {
        CloseHandle(handle);
    }

    if status < 0 {
        return None;
    }

    let us = unsafe { &*(buf.as_ptr() as *const UnicodeString) };
    if us.buffer.is_null() || us.length == 0 {
        return Some(String::new());
    }

    let u16_len = (us.length / 2) as usize;
    let slice = unsafe { std::slice::from_raw_parts(us.buffer, u16_len) };
    Some(String::from_utf16_lossy(slice))
}

#[cfg(windows)]
fn post_wm_close_to_pid(target_pid: u32) -> usize {
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
    };

    struct Ctx {
        target_pid: u32,
        posted: usize,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &mut *(lparam as *mut Ctx);
        let mut win_pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut win_pid);
        if win_pid == ctx.target_pid {
            if PostMessageW(hwnd, WM_CLOSE, 0, 0) != 0 {
                ctx.posted += 1;
            }
        }
        1
    }

    let mut ctx = Ctx {
        target_pid,
        posted: 0,
    };
    unsafe {
        EnumWindows(Some(enum_cb), &mut ctx as *mut Ctx as LPARAM);
    }
    ctx.posted
}

#[cfg(windows)]
fn is_process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return false;
    }
    let mut exit_code: u32 = 0;
    let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
    unsafe {
        CloseHandle(handle);
    }
    ok != 0 && exit_code == STILL_ACTIVE as u32
}

#[cfg(windows)]
fn terminate_pid(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if handle.is_null() {
        return false;
    }
    let ok = unsafe { TerminateProcess(handle, 0) };
    unsafe {
        CloseHandle(handle);
    }
    ok != 0
}

#[cfg(not(windows))]
fn enumerate_processes() -> Result<Vec<RawProcessInfo>> {
    Ok(Vec::new())
}

#[cfg(not(windows))]
fn post_wm_close_to_pid(_target_pid: u32) -> usize {
    0
}

#[cfg(not(windows))]
fn is_process_alive(_pid: u32) -> bool {
    false
}

#[cfg(not(windows))]
fn terminate_pid(_pid: u32) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_wsl_remote_ide_cmdline() {
        let cmd = r#""C:\Users\lank9\AppData\Local\Programs\Antigravity IDE\Antigravity IDE.exe" --remote wsl+Ubuntu-24.04 /home/lan/project --original-process-start-time=12345"#;
        let parsed = parse_ide_command_line(cmd);
        assert_eq!(parsed.wsl_distro.as_deref(), Some("Ubuntu-24.04"));
        assert_eq!(
            parsed.relaunch_args,
            vec!["--remote", "wsl+Ubuntu-24.04", "/home/lan/project"]
        );
    }

    #[test]
    fn parse_folder_uri_wsl_cmdline() {
        let cmd = r#""C:\Program Files\Antigravity IDE\Antigravity IDE.exe" --folder-uri vscode-remote://wsl%2BUbuntu-24.04/home/lan/app"#;
        let parsed = parse_ide_command_line(cmd);
        assert_eq!(parsed.wsl_distro.as_deref(), Some("Ubuntu-24.04"));
        assert_eq!(
            parsed.relaunch_args,
            vec![
                "--folder-uri",
                "vscode-remote://wsl%2BUbuntu-24.04/home/lan/app"
            ]
        );
    }

    #[test]
    fn detects_electron_child_and_hub_flags() {
        assert!(is_electron_child_process(
            r#""Antigravity IDE.exe" --type=renderer --enable-crashpad"#
        ));
        assert!(is_electron_child_process(
            r#""Antigravity IDE.exe" "c:\Users\me\resources\app\extensions\markdown-language-features\dist\serverWorkerMain" --node-ipc --clientProcessId=52168"#
        ));
        assert!(!is_electron_child_process(
            r#""Antigravity IDE.exe" --remote wsl+Ubuntu-24.04 /workspace"#
        ));
        assert!(contains_hub_flag(r#""C:\Users\me\.gemini\bin\agy.exe" --hub --port 4321"#));
        assert!(!contains_hub_flag(r#""C:\Users\me\.gemini\bin\agy.exe" -p /usage"#));
    }
}
