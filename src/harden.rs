//! Windows calls that protect the helper and tie a command's processes together.

use std::io;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, SetKernelObjectSecurity, SetTokenInformation, TOKEN_ADJUST_DEFAULT,
    TOKEN_DEFAULT_DACL, TokenDefaultDacl,
};
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, OpenProcessToken, OpenThread,
};

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Stops programs of the same user from opening this process or its threads.
/// The owner-rights entry (OW) matters: without it the owner could rewrite the
/// list. Allowed: see that it runs, wait for it, end it. Call before any key is
/// loaded. New threads get the same list from the token.
pub fn close_to_same_user() -> io::Result<()> {
    const RULES: &str = "D:P(A;;GA;;;SY)(A;;0x101001;;;OW)\0";
    let text: Vec<u16> = RULES.encode_utf16().collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: plain Windows calls on our own process with valid pointers; the
    // descriptor is freed after its last use.
    unsafe {
        check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        ))?;
        let result = (|| {
            let mut acl = null_mut();
            let (mut present, mut defaulted) = (0, 0);
            check(GetSecurityDescriptorDacl(
                descriptor,
                &mut present,
                &mut acl,
                &mut defaulted,
            ))?;
            let mut token: HANDLE = null_mut();
            check(OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_DEFAULT,
                &mut token,
            ))?;
            let default = TOKEN_DEFAULT_DACL { DefaultDacl: acl };
            let set = check(SetTokenInformation(
                token,
                TokenDefaultDacl,
                (&raw const default).cast(),
                size_of::<TOKEN_DEFAULT_DACL>() as u32,
            ));
            CloseHandle(token);
            set?;
            let what = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
            // Windows starts loader threads before `main`, so close every one.
            for id in own_threads()? {
                let thread = OpenThread(THREAD_WRITE_DAC, 0, id);
                if !thread.is_null() {
                    let closed = check(SetKernelObjectSecurity(thread, what, descriptor));
                    CloseHandle(thread);
                    closed?;
                }
            }
            check(SetKernelObjectSecurity(
                GetCurrentProcess(),
                what,
                descriptor,
            ))
        })();
        LocalFree(descriptor);
        result
    }
}

const THREAD_WRITE_DAC: u32 = 0x0004_0000;

fn own_threads() -> io::Result<Vec<u32>> {
    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    let mut ids = Vec::new();
    // SAFETY: `entry` has its size set and the snapshot is closed once.
    unsafe {
        let own = GetCurrentProcessId();
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let mut more = Thread32First(snapshot, &mut entry);
        while more != 0 {
            if entry.th32OwnerProcessID == own {
                ids.push(entry.th32ThreadID);
            }
            more = Thread32Next(snapshot, &mut entry);
        }
        CloseHandle(snapshot);
    }
    Ok(ids)
}

/// While this lives, ending `hushkey` ends everything the command started.
pub struct Together(HANDLE);

impl Together {
    /// Puts this process in a job, so children join it before they can run.
    pub fn new() -> io::Result<Self> {
        // SAFETY: the handle is ours until the process ends.
        unsafe {
            let job = CreateJobObjectW(null(), null());
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }
            let this = Self(job);
            this.limit(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)?;
            check(AssignProcessToJobObject(job, GetCurrentProcess()))?;
            Ok(this)
        }
    }

    /// The command ended normally: background programs may stay, without a key.
    pub fn release(self) -> io::Result<()> {
        self.limit(0)
    }

    fn limit(&self, flags: u32) -> io::Result<()> {
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = flags;
        // SAFETY: the pointer and size describe `info`.
        check(unsafe {
            SetInformationJobObject(
                self.0,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                size_of_val(&info) as u32,
            )
        })
    }
}

/// Leaves Ctrl+C to the command, so `hushkey` is there to pass on its exit code.
pub fn leave_ctrl_c_to_command() {
    unsafe extern "system" fn handled(event: u32) -> i32 {
        i32::from(event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT)
    }
    // SAFETY: the handler only compares a number.
    unsafe { SetConsoleCtrlHandler(Some(handled), 1) };
}
