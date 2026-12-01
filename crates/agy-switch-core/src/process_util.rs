use std::io::{Read, Write};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::{CoreError, Result};

#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
pub const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;

/// Hide console window on Windows for background subprocesses (`wsl.exe`, `agy -p /usage`).
pub fn configure_no_window(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
    }
}

/// Output returned by `run_command_with_timeout`.
pub struct TimedOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub write_err: Option<std::io::Error>,
}

/// Run a background command with `CREATE_NO_WINDOW`, optional stdin payload, concurrent pipe
/// draining (prevents pipe-buffer deadlocks), and a hard timeout that kills hung children.
pub fn run_command_with_timeout(
    cmd: &mut Command,
    stdin_payload: Option<&[u8]>,
    timeout: Duration,
    label: &str,
) -> Result<TimedOutput> {
    configure_no_window(cmd);
    cmd.stdin(if stdin_payload.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;

    let stdout_handle = child.stdout.take().map(|mut pipe| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|mut pipe| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });

    let write_err = if let Some(bytes) = stdin_payload {
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(bytes).err()
        } else {
            None
        }
    } else {
        None
    };

    let deadline = Instant::now() + timeout;
    let mut sleep_ms = 20u64;
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(CoreError::ProcessTimeout {
                        command: label.to_string(),
                        timeout_secs: timeout.as_secs().max(1),
                    });
                }
                thread::sleep(Duration::from_millis(sleep_ms));
                sleep_ms = (sleep_ms + 15).min(60);
            }
        }
    };

    let stdout = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    Ok(TimedOutput {
        status,
        stdout,
        stderr,
        write_err,
    })
}
