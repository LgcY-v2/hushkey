//! Windows calls that protect the helper and tie a command's processes together.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};

use windows_sys::Wdk::System::Threading::ProcessAccessToken;
use windows_sys::Win32::Foundation::{
    HANDLE, HANDLE_FLAG_INHERIT, LocalFree, SetHandleInformation,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, DuplicateTokenEx, GetSecurityDescriptorDacl,
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SecurityImpersonation,
    SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ALL_ACCESS, TOKEN_DEFAULT_DACL,
    TOKEN_DUPLICATE, TOKEN_QUERY, TOKEN_USER, TokenDefaultDacl, TokenPrimary, TokenUser,
};
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CreateProcessAsUserW, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
    InitializeProcThreadAttributeList, OpenProcessToken, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, PROCESS_INFORMATION, ResumeThread,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute,
};

use crate::who::{Process, wide};

/// Windows itself may do everything. The owner may see that the process runs,
/// wait for it, and end it. The owner entry (OW) matters: without it the owner
/// could rewrite the list.
const CLOSED: &str = "D:P(A;;GA;;;SY)(A;;0x101001;;;OW)";

/// The same entries on a process, in the words of Windows.
const CLOSED_PROCESS: &str = "(A;;0x1fffff;;;SY)(A;;0x101001;;;OW)";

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

impl AccessList {
    fn list(&self) -> io::Result<*mut ACL> {
        let (mut present, mut defaulted, mut list) = (0, 0, null_mut());
        // SAFETY: the list points into `self`.
        check(unsafe {
            GetSecurityDescriptorDacl(self.0, &mut present, &mut list, &mut defaulted)
        })?;
        Ok(list)
    }
}

impl Drop for AccessList {
    fn drop(&mut self) {
        // SAFETY: Windows allocated it with LocalAlloc.
        unsafe { LocalFree(self.0) };
    }
}

/// This process's token, for questions only. It needs no right to the token,
/// which in a helper is as closed as the process.
pub const OWN_TOKEN: HANDLE = -4isize as HANDLE;

/// What new processes and threads get from this token when nobody says otherwise.
fn set_default_list(token: &OwnedHandle, list: *mut ACL) -> io::Result<()> {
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

/// The token of a process of this user, to give to a new one.
pub fn token_of(process: &Process) -> io::Result<OwnedHandle> {
    open_token(process.raw(), TOKEN_DUPLICATE | TOKEN_QUERY)
}

pub fn own_token() -> io::Result<OwnedHandle> {
    // SAFETY: plain call on our own process.
    open_token(
        unsafe { GetCurrentProcess() },
        TOKEN_DUPLICATE | TOKEN_QUERY,
    )
}

fn open_token(process: HANDLE, access: u32) -> io::Result<OwnedHandle> {
    let mut token = null_mut();
    // SAFETY: the token is owned once the call has worked.
    unsafe {
        check(OpenProcessToken(process, access, &mut token))?;
        Ok(OwnedHandle::from_raw_handle(token))
    }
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
    // SAFETY: plain call on our own process.
    let token = open_token(unsafe { GetCurrentProcess() }, TOKEN_ADJUST_DEFAULT)?;
    set_default_list(&token, AccessList::parse(CLOSED)?.list()?)?;
    let result = work();
    // SAFETY: Windows wrote this structure above.
    let before = unsafe { (*before.as_ptr().cast::<TOKEN_DEFAULT_DACL>()).DefaultDacl };
    set_default_list(&token, before)?;
    Ok(result)
}

/// A pipe between this process and one that it starts. It has a list of its own,
/// because the usual one here is closed, also to whoever makes the pipe.
pub fn pipe() -> io::Result<(File, File)> {
    let own = AccessList::parse("D:P(A;;GA;;;SY)(A;;GA;;;OW)")?;
    let (mut read, mut write) = (null_mut(), null_mut());
    // SAFETY: both ends are owned once the call has worked.
    unsafe {
        check(CreatePipe(
            &mut read,
            &mut write,
            &own.attributes(),
            64 * 1024,
        ))?;
        Ok((File::from_raw_handle(read), File::from_raw_handle(write)))
    }
}

/// Starts this exe so that no program of this user can open it. `ends` become
/// its standard input and output, and it gets no other handle. The exe's
/// manifest keeps it from having a console.
pub fn start_closed(
    arguments: &str,
    like: &OwnedHandle,
    ends: Option<[HANDLE; 2]>,
) -> io::Result<OwnedHandle> {
    let closed = AccessList::parse(CLOSED)?;
    let token = healthy_copy(like)?;
    let exe = std::env::current_exe()?;
    let mut line = wide(format!("\"{}\" {arguments}", exe.display()).as_ref());
    // Windows Management has no desktop to pass on.
    let mut desktop = wide(r"winsta0\default".as_ref());
    // Programs of this user can ask Windows to load their code into others, and
    // can put a library where a program looks for one.
    let policy = NO_EXTENSION_POINTS | ONLY_MICROSOFT_LIBRARIES;
    let mut size = 0;
    // SAFETY: every pointer outlives the calls, and every handle is owned.
    unsafe {
        InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut size);
        let mut attributes = vec![0usize; size.div_ceil(size_of::<usize>())];
        let list = attributes.as_mut_ptr().cast();
        check(InitializeProcThreadAttributeList(list, 2, 0, &mut size))?;
        let set = |what: u32, value: *const c_void, size: usize| {
            check(UpdateProcThreadAttribute(
                list,
                0,
                what as usize,
                value,
                size,
                null_mut(),
                null(),
            ))
        };
        set(
            PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            (&raw const policy).cast(),
            size_of_val(&policy),
        )?;
        let mut start = STARTUPINFOEXW::default();
        start.StartupInfo.cb = size_of_val(&start) as u32;
        start.StartupInfo.lpDesktop = desktop.as_mut_ptr();
        start.lpAttributeList = list;
        if let Some(ends) = &ends {
            for end in ends {
                check(SetHandleInformation(
                    *end,
                    HANDLE_FLAG_INHERIT,
                    HANDLE_FLAG_INHERIT,
                ))?;
            }
            set(
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                ends.as_ptr().cast(),
                size_of_val(ends),
            )?;
            start.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            start.StartupInfo.hStdInput = ends[0];
            start.StartupInfo.hStdOutput = ends[1];
        }
        let mut made = PROCESS_INFORMATION::default();
        check(CreateProcessAsUserW(
            token.as_raw_handle(),
            null(),
            line.as_mut_ptr(),
            &closed.attributes(),
            &closed.attributes(),
            i32::from(ends.is_some()),
            EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED,
            null(),
            null(),
            &start.StartupInfo,
            &mut made,
        ))?;
        let process = OwnedHandle::from_raw_handle(made.hProcess);
        let thread = OwnedHandle::from_raw_handle(made.hThread);
        let given = give_token(&process, healthy_copy(like)?);
        if given.is_err() {
            TerminateProcess(process.as_raw_handle(), PANICKED);
        }
        given?;
        ResumeThread(thread.as_raw_handle());
        Ok(process)
    }
}

/// Gives a process that has not begun to run a token it can work with. Windows
/// protects the token of a new process with the list for its threads. When that
/// list is closed, the process may not read its own token, and without it
/// Windows encrypts nothing, knows no Windows Hello, and starts no other
/// program.
fn give_token(process: &OwnedHandle, token: OwnedHandle) -> io::Result<()> {
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSetInformationProcess(of: HANDLE, what: i32, new: *const c_void, size: u32) -> i32;
    }
    #[repr(C)]
    struct New {
        token: HANDLE,
        thread: HANDLE,
    }
    let new = New {
        token: token.as_raw_handle(),
        thread: null_mut(),
    };
    // SAFETY: the pointer and size describe `new`.
    let status = unsafe {
        NtSetInformationProcess(
            process.as_raw_handle(),
            ProcessAccessToken,
            (&raw const new).cast(),
            size_of_val(&new) as u32,
        )
    };
    match status {
        0 => Ok(()),
        status => Err(io::Error::other(format!(
            "Windows kept the token ({status:08x})."
        ))),
    }
}

/// Threads made with this token are closed. Other programs may read it, as they
/// may read their own, and nobody may change it.
fn healthy_copy(token: &OwnedHandle) -> io::Result<OwnedHandle> {
    let to_read = AccessList::parse("D:P(A;;GA;;;SY)(A;;0x2000E;;;OW)")?;
    let mut copy = null_mut();
    // SAFETY: the copy is owned once the call has worked.
    let copy = unsafe {
        check(DuplicateTokenEx(
            token.as_raw_handle(),
            TOKEN_ALL_ACCESS,
            &to_read.attributes(),
            SecurityImpersonation,
            TokenPrimary,
            &mut copy,
        ))?;
        OwnedHandle::from_raw_handle(copy)
    };
    set_default_list(&copy, AccessList::parse(CLOSED)?.list()?)?;
    Ok(copy)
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
        let text = take_text(text);
        // A list is marked P when it was given and not inherited.
        text.trim_start_matches("D:").trim_start_matches('P') == CLOSED_PROCESS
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

const NO_EXTENSION_POINTS: u64 = 1 << 32;
const ONLY_MICROSOFT_LIBRARIES: u64 = 1 << 44;

/// A crash would let Windows save this process's memory in a report.
pub fn write_no_memory_to_disk() {
    // SAFETY: plain calls. Ending at once is what the hook is for.
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX) };
    std::panic::set_hook(Box::new(|_| unsafe {
        TerminateProcess(GetCurrentProcess(), PANICKED);
    }));
}

/// The exit code after a panic in the helper.
pub const PANICKED: u32 = 70;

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
