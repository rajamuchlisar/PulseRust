//! Safe RAII Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) for isolating
//! potentially uninterruptible helper child processes.
//! Requirements: PORT-003, HAL-002, LIF-003, F-08.

use std::process::{Child, Command};

use crate::contracts::CommandError;

#[cfg(windows)]
mod win_job {
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    use crate::contracts::CommandError;

    /// RAII Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    /// When dropped or explicitly terminated, all assigned child processes are guaranteed
    /// to be terminated by the Windows kernel — preventing any orphan/daemonized helper.
    pub struct KillOnCloseJob {
        handle: HANDLE,
    }

    // SAFETY: Windows Job Object HANDLEs can be safely sent across threads and closed
    // from any thread; all mutating methods require `&mut self` or take `&self` for
    // thread-safe kernel calls.
    unsafe impl Send for KillOnCloseJob {}
    unsafe impl Sync for KillOnCloseJob {}

    impl KillOnCloseJob {
        pub fn new() -> Result<Self, CommandError> {
            // SAFETY: Creating an anonymous Windows Job Object with null security attrs and name.
            let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if handle.is_null() {
                return Err(CommandError::internal("CreateJobObjectW failed"));
            }

            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            // SAFETY: `info` is validly initialized and sized as `JOBOBJECT_EXTENDED_LIMIT_INFORMATION`.
            let ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                unsafe { CloseHandle(handle) };
                return Err(CommandError::internal("SetInformationJobObject failed"));
            }

            Ok(Self { handle })
        }

        pub fn assign_child(&self, child: &Child) -> Result<(), CommandError> {
            let raw = child.as_raw_handle() as HANDLE;
            // SAFETY: `self.handle` is a valid Job Object and `raw` is a live child process HANDLE.
            let ok = unsafe { AssignProcessToJobObject(self.handle, raw) };
            if ok == 0 {
                return Err(CommandError::internal("AssignProcessToJobObject failed"));
            }
            Ok(())
        }

        pub fn terminate_all(&self, exit_code: u32) {
            // SAFETY: `self.handle` is valid; TerminateJobObject kills every process in the job.
            unsafe {
                let _ = TerminateJobObject(self.handle, exit_code);
            }
        }
    }

    impl Drop for KillOnCloseJob {
        fn drop(&mut self) {
            // Terminate explicitly first, then close handle (which also triggers KILL_ON_JOB_CLOSE).
            self.terminate_all(1);
            // SAFETY: `self.handle` is exclusively owned by this RAII guard.
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(windows)]
pub use win_job::KillOnCloseJob;

#[cfg(not(windows))]
pub struct KillOnCloseJob;

#[cfg(not(windows))]
impl KillOnCloseJob {
    pub fn new() -> Result<Self, CommandError> {
        Ok(Self)
    }
    pub fn assign_child(&self, _child: &Child) -> Result<(), CommandError> {
        Ok(())
    }
    pub fn terminate_all(&self, _exit_code: u32) {}
}

/// Spawns a bounded, non-detached helper child process assigned to a `KillOnCloseJob`.
/// If assigning fails, the child is immediately killed and reaped.
pub fn spawn_isolated_child(cmd: &mut Command) -> Result<(KillOnCloseJob, Child), CommandError> {
    let job = KillOnCloseJob::new()?;
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| CommandError::internal(format!("failed to spawn bounded helper: {e}")))?;
    if let Err(e) = job.assign_child(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    Ok((job, child))
}
