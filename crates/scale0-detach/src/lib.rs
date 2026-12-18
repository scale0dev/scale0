// SPDX-License-Identifier: Apache-2.0
//! Spawning a long-lived background process from a CLI whose stdout may be a pipe.
//!
//! On Windows, `CreateProcess` hands the child *every* inheritable handle, including the pipe the
//! caller's own stdout is connected to, even when the child's stdio is redirected elsewhere. A
//! reader waiting for end-of-file on that pipe (`scale0 up --json | jq`, a CI step, an agent
//! capturing output) would then block until the background process exits. [`spawn_detached`]
//! marks the standard handles non-inheritable around the spawn so the child gets only the
//! stdio the caller configured.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io;
use std::process::{Child, Command};

/// Spawn `cmd` so it does not inherit this process's standard handles.
///
/// The caller configures the child's own stdio (typically null and a log file).
///
/// # Errors
/// Whatever [`Command::spawn`] returns.
pub fn spawn_detached(cmd: &mut Command) -> io::Result<Child> {
    #[cfg(windows)]
    {
        windows::with_std_handles_not_inheritable(|| cmd.spawn())
    }
    #[cfg(not(windows))]
    {
        cmd.spawn()
    }
}

#[cfg(windows)]
mod windows {
    use windows_sys::Win32::Foundation::{
        GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
        SetHandleInformation,
    };
    use windows_sys::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };

    /// Clear the inherit flag of the std handles, run `f`, then put the flags back.
    pub fn with_std_handles_not_inheritable<T>(f: impl FnOnce() -> T) -> T {
        let mut saved: Vec<(HANDLE, u32)> = Vec::new();
        for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            // SAFETY: GetStdHandle takes a constant selector and returns a handle or a sentinel;
            // it has no memory-safety preconditions.
            let h = unsafe { GetStdHandle(which) };
            if h.is_null() || h == INVALID_HANDLE_VALUE || saved.iter().any(|(s, _)| *s == h) {
                continue;
            }
            let mut flags: u32 = 0;
            // SAFETY: `h` is a handle owned by this process and `flags` is a valid out pointer.
            if unsafe { GetHandleInformation(h, &mut flags) } == 0 {
                continue;
            }
            if flags & HANDLE_FLAG_INHERIT != 0 {
                // SAFETY: same handle; only the inherit flag is changed.
                if unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) } != 0 {
                    saved.push((h, flags));
                }
            }
        }
        let out = f();
        for (h, flags) in saved {
            // SAFETY: restoring the flag on a handle we did not close.
            unsafe {
                SetHandleInformation(h, HANDLE_FLAG_INHERIT, flags & HANDLE_FLAG_INHERIT);
            }
        }
        out
    }
}
