//! Windows calls that protect the helper and tie a command's processes together.

use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    SetKernelObjectSecurity, SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_DEFAULT_DACL,
    TOKEN_USER, TokenDefaultDacl, TokenUser,
};
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
};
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
    PROCESS_MITIGATION_POLICY, ProcessExtensionPointDisablePolicy, ProcessSignaturePolicy,
    SetProcessMitigationPolicy, TerminateProcess,
};

use crate::who::wide;

/// Windows itself may do everything. The owner may see that the process runs,
/// wait for it, and end it. The owner entry (OW) matters: without it the owner
/// could rewrite the list.
const CLOSED: &str = "D:P(A;;GA;;;SY)(A;;0x101001;;;OW)";

fn check(ok: i32) -> io::Result<()> {
    match ok {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// An access list in the form Windows calls take.
pub struct AccessList(PSECURITY_DESCRIPTOR);

impl AccessList {
    pub fn parse(text: &str) -> io::Result<Self> {
        let mut list = Self(null_mut());
        // SAFETY: the text ends with a zero, and the result is freed once.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(text.as_ref()).as_ptr(),
                SDDL_REVISION_1,
                &mut list.0,
                null_mut(),
            )
        })?;
        Ok(list)
    }

    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for AccessList {
    fn drop(&mut self) {
        // SAFETY: Windows allocated it with LocalAlloc.
        unsafe { LocalFree(self.0) };
    }
}

/// This process's own token, for reading. A program that was born closed may not
/// open its token, and this handle needs no opening.
pub const OWN_TOKEN: HANDLE = -4isize as HANDLE;

fn own_token(access: u32) -> io::Result<OwnedHandle> {
    let mut token: HANDLE = null_mut();
    // SAFETY: the token is owned once the call has worked.
    unsafe {
        check(OpenProcessToken(GetCurrentProcess(), access, &mut token))?;
        Ok(OwnedHandle::from_raw_handle(token))
    }
}

/// What new processes and threads of this process get when nobody says
/// otherwise.
fn set_default_list(list: *mut ACL) -> io::Result<()> {
    let token = own_token(TOKEN_ADJUST_DEFAULT)?;
    let default = TOKEN_DEFAULT_DACL { DefaultDacl: list };
    // SAFETY: the pointer and size describe `default`.
    check(unsafe {
        SetTokenInformation(
            token.as_raw_handle(),
            TokenDefaultDacl,
            (&raw const default).cast(),
            size_of_val(&default) as u32,
        )
    })
}

fn closed_default() -> io::Result<()> {
    let closed = AccessList::parse(CLOSED)?;
    let (mut present, mut defaulted, mut list) = (0, 0, null_mut());
    // SAFETY: `list` points into `closed`, which outlives its use.
    check(unsafe { GetSecurityDescriptorDacl(closed.0, &mut present, &mut list, &mut defaulted) })?;
    set_default_list(list)
}

/// Windows builds a process it starts for us from our token. So while `work`
/// runs, anything it makes Windows start is closed from its first moment.
pub fn while_births_are_closed<T>(work: impl FnOnce() -> T) -> io::Result<T> {
    let mut before = [0usize; 512];
    // SAFETY: the aligned buffer is large enough for any default list.
    check(unsafe {
        GetTokenInformation(
            OWN_TOKEN,
            TokenDefaultDacl,
            before.as_mut_ptr().cast(),
            size_of_val(&before) as u32,
            &mut 0,
        )
    })?;
    closed_default()?;
    let result = work();
    // SAFETY: Windows wrote this structure above.
    set_default_list(unsafe { (*before.as_ptr().cast::<TOKEN_DEFAULT_DACL>()).DefaultDacl })?;
    Ok(result)
}

/// Whether other programs of this user were kept out from the first moment.
pub fn is_closed() -> bool {
    let mut list = AccessList(null_mut());
    let mut text = null_mut();
    // SAFETY: Windows allocates both results, and both are freed.
    unsafe {
        let status = GetSecurityInfo(
            GetCurrentProcess(),
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut list.0,
        );
        let read = status == 0
            && ConvertSecurityDescriptorToStringSecurityDescriptorW(
                list.0,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                null_mut(),
            ) != 0;
        if !read {
            return false;
        }
        // Windows writes "everything" as a number once a process exists.
        let list = take_text(text).replace("0x1fffff", "GA");
        let same = list.trim_start_matches(['D', ':', 'P']) == CLOSED.trim_start_matches("D:P");
        same
    }
}

/// Copies and frees a text that Windows allocated.
unsafe fn take_text(text: *mut u16) -> String {
    let mut length = 0;
    // SAFETY: the caller passes a text that ends with a zero and is ours to free.
    unsafe {
        while *text.add(length) != 0 {
            length += 1;
        }
        let copy = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        copy
    }
}

/// The current user in the form access lists use.
pub fn user() -> io::Result<String> {
    let mut data = [0usize; 64];
    let mut text = null_mut();
    // SAFETY: the aligned buffer holds the structure and the name it points to.
    unsafe {
        check(GetTokenInformation(
            OWN_TOKEN,
            TokenUser,
            data.as_mut_ptr().cast(),
            size_of_val(&data) as u32,
            &mut 0,
        ))?;
        let user = &*data.as_ptr().cast::<TOKEN_USER>();
        check(ConvertSidToStringSidW(user.User.Sid, &mut text))?;
        Ok(take_text(text))
    }
}

/// Keeps other programs of this user out of this process. Call it before any
/// key is loaded.
pub fn harden() -> io::Result<()> {
    write_no_memory_to_disk();
    // Programs of this user can ask Windows to load their code into others, and
    // can put a library where a program looks for one.
    forbid(ProcessExtensionPointDisablePolicy, 1)?;
    const ONLY_MICROSOFT: u32 = 1;
    forbid(ProcessSignaturePolicy, ONLY_MICROSOFT)?;

    // Born closed, this process already makes closed things and may not say so again.
    if !is_closed() {
        closed_default()?;
    }
    let closed = AccessList::parse(CLOSED)?;
    let what = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    // Windows starts loader threads before `main`, so close every one.
    for id in own_threads()? {
        const WRITE_DAC: u32 = 0x0004_0000;
        // SAFETY: a thread that has ended gives no handle. Others are owned.
        unsafe {
            let thread = OpenThread(WRITE_DAC, 0, id);
            if !thread.is_null() {
                let thread = OwnedHandle::from_raw_handle(thread);
                check(SetKernelObjectSecurity(
                    thread.as_raw_handle(),
                    what,
                    closed.0,
                ))?;
            }
        }
    }
    // SAFETY: plain call on our own process.
    check(unsafe { SetKernelObjectSecurity(GetCurrentProcess(), what, closed.0) })
}

fn forbid(policy: PROCESS_MITIGATION_POLICY, flags: u32) -> io::Result<()> {
    // SAFETY: both policies are one 32-bit set of flags.
    check(unsafe {
        SetProcessMitigationPolicy(
            policy,
            (&raw const flags).cast::<c_void>(),
            size_of::<u32>(),
        )
    })
}

/// A crash would let Windows save this process's memory in a report.
fn write_no_memory_to_disk() {
    // SAFETY: plain calls. Ending at once is what the hook is for.
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX) };
    std::panic::set_hook(Box::new(|_| unsafe {
        TerminateProcess(GetCurrentProcess(), PANICKED);
    }));
}

/// The exit code after a panic in the helper.
pub const PANICKED: u32 = 70;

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
        let snapshot = OwnedHandle::from_raw_handle(snapshot);
        let mut more = Thread32First(snapshot.as_raw_handle(), &mut entry);
        while more != 0 {
            if entry.th32OwnerProcessID == own {
                ids.push(entry.th32ThreadID);
            }
            more = Thread32Next(snapshot.as_raw_handle(), &mut entry);
        }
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

    /// The number of the job's handle. The helper copies the handle to see who
    /// belongs to the run.
    pub fn number(&self) -> u64 {
        self.0 as usize as u64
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
