//! Finds the helper, or has Windows start it.
//!
//! Whoever starts a process gets a handle that can read its memory, and an agent
//! is what runs `hushkey run`. So Windows Management starts the helper, from a
//! token whose new processes are closed at birth. Explorer, the Task Scheduler,
//! and a COM server for one user all left it open for a moment, and a program
//! that watched for new processes got in every time.

use std::env::current_exe;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
    CoSetProxyBlanket, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::System::Wmi::{
    IWbemClassObject, IWbemLocator, WBEM_GENERIC_FLAG_TYPE, WbemLocator,
};
use windows::core::{BSTR, IUnknown, Interface, w};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_VM_READ};
use windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW;

use crate::harden;
use crate::vault::Fail;
use crate::who::{Process, last_error};

/// Where this user's helper listens.
pub fn pipe() -> Result<String, Fail> {
    Ok(format!(r"\\.\pipe\hushkey-{}", harden::user()?))
}

/// The folder with the vault. Windows names it, so a variable cannot move it.
pub fn home() -> Result<PathBuf, Fail> {
    let mut text = [0u16; 1024];
    let mut length = text.len() as u32;
    // SAFETY: the buffer and its length belong together.
    let ok = unsafe { GetUserProfileDirectoryW(harden::OWN_TOKEN, text.as_mut_ptr(), &mut length) };
    if ok == 0 {
        return Err(last_error("Windows did not name your user folder"));
    }
    let profile = OsString::from_wide(&text[..length as usize - 1]);
    Ok(Path::new(&profile).join(".hushkey"))
}

/// Whether the user's helper runs. Asking does not start it.
pub fn is_running() -> Result<bool, Fail> {
    let door = OpenOptions::new().read(true).write(true).open(pipe()?);
    Ok(!door.is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound))
}

/// Connects to the helper behind `pipe`. Only the user's own helper is started
/// here, and checked. A caller with a pipe of its own knows who is behind it.
pub fn connect(pipe: &str) -> Result<File, Fail> {
    const PATIENCE: Duration = Duration::from_secs(20);
    let begin = Instant::now();
    let is_own = pipe == self::pipe()?;
    let mut started = false;
    loop {
        let error = match OpenOptions::new().read(true).write(true).open(pipe) {
            Ok(file) if is_own => return check_server(&file).map(|()| file),
            Ok(file) => return Ok(file),
            Err(error) => error,
        };
        let waiting = begin.elapsed() < PATIENCE;
        match error.raw_os_error().map(|code| code as u32) {
            Some(ERROR_PIPE_BUSY) if waiting => {}
            Some(ERROR_FILE_NOT_FOUND) if !started && is_own => {
                if session() == 0 {
                    return Err("Nobody is signed in to this PC, so nobody can unlock the \
                                vault. Sign in once, then try again."
                        .into());
                }
                start("helper")?;
                started = true;
            }
            Some(ERROR_FILE_NOT_FOUND) if started && waiting => {}
            _ => return Err(format!("The Hushkey helper did not answer ({error}).").into()),
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A program that took the helper's place would be told new keys. The helper is
/// this same exe, and unlike anything else this user runs, it cannot be opened.
pub fn check_server(pipe: &File) -> Result<(), Fail> {
    let mut id = 0;
    // SAFETY: the pipe is open, and a handle that should not exist is closed.
    let readable = unsafe {
        GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut id);
        let process = OpenProcess(PROCESS_VM_READ, 0, id);
        !process.is_null() && CloseHandle(process) != 0
    };
    if readable || !is_this_program(id) {
        return Err(
            "Another program answers in the place of the Hushkey helper. Nothing was \
                    sent. Sign out of Windows and in again."
                .into(),
        );
    }
    Ok(())
}

pub fn is_this_program(id: u32) -> bool {
    let own = current_exe().ok();
    let path = Process::open(id).and_then(|process| process.path());
    own.is_some() && own == path
}

pub fn session() -> u32 {
    let mut session = 0;
    // SAFETY: writes one number.
    unsafe { ProcessIdToSessionId(std::process::id(), &mut session) };
    session
}

pub const BY_ITSELF: &str = "Windows starts the helper by itself when a command needs it.";

/// Has Windows start this program with `arguments`, so that no other program of
/// this user can open it. It happens in two steps: Windows starts `hatch`, and
/// that starts the rest.
pub fn start(arguments: &str) -> Result<(), Fail> {
    let exe = current_exe()?;
    let own = std::process::id();
    let line = format!("\"{}\" hatch {own} {arguments}", exe.display());
    // A thread of its own, so the caller's COM settings do not matter.
    let started = harden::while_births_are_closed(|| {
        std::thread::scope(|scope| scope.spawn(|| create(&line)).join())
    })?;
    let result = started.map_err(|_| "Windows Management failed.")?;
    result.map_err(|error| {
        format!(
            "Windows did not start the Hushkey helper ({error}). A company rule that blocks \
             programs started through Windows Management (WMI) can cause this."
        )
        .into()
    })
}

/// The first step. `waiting` is the process of the command that needs a helper.
pub fn hatch(waiting: &str, arguments: &[String]) -> Result<(), Fail> {
    if !harden::is_closed() {
        return Err(BY_ITSELF.into());
    }
    let waiting = Process::open(waiting.parse()?).filter(|p| p.path() == current_exe().ok());
    let waiting = waiting.ok_or("The command that needed the helper has ended.")?;
    let arguments: Vec<_> = arguments.iter().map(|a| format!("\"{a}\"")).collect();
    harden::start_closed(&arguments.join(" "), &harden::token_of(&waiting)?, None)?;
    Ok(())
}

fn create(line: &str) -> windows::core::Result<()> {
    let any = WBEM_GENERIC_FLAG_TYPE(0);
    let none = BSTR::new();
    // SAFETY: plain COM calls on this thread with values that outlive them.
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
        let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)?;
        let place = BSTR::from(r"root\cimv2");
        let service = locator.ConnectServer(&place, &none, &none, &none, 0, &none, None)?;
        let (ntlm_or_better, no_name_service) = (10, 0);
        CoSetProxyBlanket(
            &service,
            ntlm_or_better,
            no_name_service,
            None,
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )?;
        let class = |name: &str| -> windows::core::Result<IWbemClassObject> {
            let mut found = None;
            service.GetObject(&BSTR::from(name), any, None, Some(&mut found), None)?;
            found.ok_or_else(windows::core::Error::empty)
        };
        let mut shape = None;
        class("Win32_Process")?.GetMethod(w!("Create"), 0, &mut shape, std::ptr::null_mut())?;
        let input = shape
            .ok_or_else(windows::core::Error::empty)?
            .SpawnInstance(0)?;
        let startup = class("Win32_ProcessStartup")?.SpawnInstance(0)?;
        let hidden = VARIANT::from(0i32);
        startup.Put(w!("ShowWindow"), 0, &hidden, 0)?;
        let startup = VARIANT::from(startup.cast::<IUnknown>()?);
        input.Put(w!("ProcessStartupInformation"), 0, &startup, 0)?;
        let line = VARIANT::from(BSTR::from(line));
        input.Put(w!("CommandLine"), 0, &line, 0)?;
        // A running helper must not keep the folder it was started from in use.
        let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let folder = VARIANT::from(BSTR::from(format!(r"{system}\System32")));
        input.Put(w!("CurrentDirectory"), 0, &folder, 0)?;
        let (class, method) = (BSTR::from("Win32_Process"), BSTR::from("Create"));
        let mut output = None;
        service.ExecMethod(&class, &method, any, None, &input, Some(&mut output), None)?;
        let mut code = VARIANT::default();
        output.ok_or_else(windows::core::Error::empty)?.Get(
            w!("ReturnValue"),
            0,
            &mut code,
            None,
            None,
        )?;
        match i32::try_from(&code)? {
            0 => Ok(()),
            code => Err(windows::core::Error::new(
                windows::core::HRESULT(code),
                format!("Win32_Process.Create returned {code}"),
            )),
        }
    }
}
