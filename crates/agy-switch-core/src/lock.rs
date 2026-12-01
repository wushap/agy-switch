use std::fs::{self, File, OpenOptions};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use crate::error::{CoreError, Result};

const LOCK_FILE_NAME: &str = "vault.lock";

/// Cross-process exclusive file lock guarding Vault & Windows Credential Manager mutations
/// across concurrent CLI, Tauri GUI, and System Tray invocations.
pub struct CrossProcessLock {
    file: File,
}

impl CrossProcessLock {
    pub fn acquire(data_dir: &Path, timeout: Duration) -> Result<Self> {
        fs::create_dir_all(data_dir)?;
        let lock_path = data_dir.join(LOCK_FILE_NAME);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&lock_path)?;

        let deadline = Instant::now() + timeout;
        let mut backoff_ms = 25u64;

        loop {
            match try_lock_exclusive(&file) {
                Ok(true) => return Ok(Self { file }),
                Ok(false) => {
                    if Instant::now() >= deadline {
                        return Err(CoreError::LockBusy {
                            timeout_secs: timeout.as_secs().max(1),
                        });
                    }
                    thread::sleep(Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms + 25).min(200);
                }
                Err(e) => return Err(CoreError::Io(e)),
            }
        }
    }
}

impl Drop for CrossProcessLock {
    fn drop(&mut self) {
        let _ = unlock_exclusive(&self.file);
    }
}

#[cfg(windows)]
fn try_lock_exclusive(file: &File) -> std::io::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_LOCK_VIOLATION, HANDLE};
    use windows_sys::Win32::Storage::FileSystem::{
        LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let handle = file.as_raw_handle() as HANDLE;
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };

    let ok = unsafe {
        LockFileEx(
            handle,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut overlapped,
        )
    };
    if ok != 0 {
        return Ok(true);
    }

    let code = unsafe { GetLastError() };
    if code == ERROR_LOCK_VIOLATION {
        Ok(false)
    } else {
        Err(std::io::Error::from_raw_os_error(code as i32))
    }
}

#[cfg(windows)]
fn unlock_exclusive(file: &File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let handle = file.as_raw_handle() as HANDLE;
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    let ok = unsafe { UnlockFileEx(handle, 0, 1, 0, &mut overlapped) };
    if ok != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(windows))]
fn try_lock_exclusive(_file: &File) -> std::io::Result<bool> {
    Ok(true)
}

#[cfg(not(windows))]
fn unlock_exclusive(_file: &File) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[cfg(windows)]
    #[test]
    fn exclusive_lock_blocks_second_acquirer_until_dropped() {
        let dir = tempdir().unwrap();
        let guard1 = CrossProcessLock::acquire(dir.path(), Duration::from_millis(500)).unwrap();

        let err = CrossProcessLock::acquire(dir.path(), Duration::from_millis(120))
            .err()
            .expect("second lock must fail while first is held");
        assert!(matches!(err, CoreError::LockBusy { .. }));

        drop(guard1);

        let _guard2 = CrossProcessLock::acquire(dir.path(), Duration::from_millis(500))
            .expect("lock should succeed after drop");
    }
}
