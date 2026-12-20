//! The helper as Windows really starts it, and a program that tries to get in.

use std::collections::{HashMap, HashSet};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use hushkey::ask::{AtThisPc, Person, Stop};
use hushkey::harden::{as_ordinary, is_administrator, protect_own, start_ordinary};
use hushkey::helper::{self, Parts};
use hushkey::roads::Roads;
use hushkey::vault::{Fail, Vault, random_text};
use hushkey::window::{Answer, Question};
use hushkey::{hello, start, who};
use windows::Win32::System::LibraryLoader::LoadLibraryW;
use windows::core::PCWSTR;
use windows_sys::Wdk::System::SystemInformation::{
    NtQuerySystemInformation, SystemProcessInformation,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, HWND, LPARAM, STATUS_INFO_LENGTH_MISMATCH, STATUS_SUCCESS,
};
use windows_sys::Win32::System::Console::GetConsoleCP;
use windows_sys::Win32::System::ErrorReporting::WerGetFlags;
use windows_sys::Win32::System::Threading as threads;
use windows_sys::Win32::System::WindowsProgramming::{
    SYSTEM_PROCESS_INFORMATION, SYSTEM_THREAD_INFORMATION,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowThreadProcessId};

use super::{Bench, me, openai, quiet, until};

/// A busy PC takes its time to start a program.
const PATIENCE: Duration = Duration::from_secs(120);

/// A helper in a process of its own, with the vault in `folder`.
pub struct Real {
    pub folder: PathBuf,
    pub pipe: String,
    process: OwnedHandle,
    pub id: u32,
}

/// `how` is "serve" or "panic".
impl Real {
    pub fn start(bench: &Bench, pipe: &str, how: &str) -> Self {
        let folder = bench.temp.0.join(random_text(8).unwrap());
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("site.der"), &bench.site.root).unwrap();
        std::fs::write(folder.join("address"), bench.site.address.to_string()).unwrap();
        std::fs::copy(me(), folder.join("unsigned.dll")).unwrap();
        let arguments = format!("helper \"{}\" {pipe} {how}", folder.display());
        // Like a command, this is a process of its own: for a moment everything
        // it starts is closed, also to itself.
        let begin = quiet(me()).args(["begin", &arguments]).output().unwrap();
        assert!(begin.status.success(), "{begin:?}");
        let id = folder.join("id");
        assert!(until(PATIENCE, || id.exists()), "no helper");
        let id = std::fs::read_to_string(id).unwrap().parse().unwrap();
        let rights = threads::PROCESS_QUERY_LIMITED_INFORMATION
            | threads::PROCESS_SYNCHRONIZE
            | threads::PROCESS_TERMINATE;
        // SAFETY: the handle is checked and owned.
        let process = unsafe {
            let process = threads::OpenProcess(rights, 0, id);
            let error = std::io::Error::last_os_error();
            assert!(!process.is_null(), "the helper cannot be found: {error}");
            OwnedHandle::from_raw_handle(process)
        };
        std::fs::write(folder.join("found"), "").unwrap();
        Self {
            folder,
            pipe: pipe.into(),
            process,
            id,
        }
    }

    pub fn listens(&self) {
        let listens = || hushkey::start::is_running(&self.pipe);
        assert!(until(PATIENCE, listens), "{}", self.note("error"));
    }

    /// What the helper wrote down about itself from inside.
    pub fn note(&self, name: &str) -> String {
        let file = self.folder.join(name);
        until(PATIENCE, || file.exists());
        std::fs::read_to_string(file).unwrap_or_default()
    }

    pub fn exit_code(&self) -> Option<u32> {
        let mut code = 0;
        // SAFETY: the handle is open, and `code` receives a number.
        unsafe {
            // A helper that stays ends with the test.
            let time = PATIENCE.as_millis() as u32;
            let ended = threads::WaitForSingleObject(self.process.as_raw_handle(), time) == 0;
            threads::GetExitCodeProcess(self.process.as_raw_handle(), &mut code);
            ended.then_some(code)
        }
    }
}

impl Drop for Real {
    fn drop(&mut self) {
        // SAFETY: the handle is open. Ending an ended process does nothing.
        unsafe {
            threads::TerminateProcess(self.process.as_raw_handle(), 1);
            threads::WaitForSingleObject(self.process.as_raw_handle(), 5000);
        }
    }
}

struct Yes;

impl Person for Yes {
    /// Starts the window as the product does. `play_window` takes its part.
    fn ask(&self, question: &Question, stop: &Stop) -> Answer {
        AtThisPc::default().ask(question, stop)
    }
    fn account_only(&self) -> Result<bool, Fail> {
        Ok(true)
    }
}

/// What `hushkey helper` does, for a site on this PC.
pub fn play_helper(folder: &str, pipe: &str, how: &str) -> i32 {
    let folder = Path::new(folder);
    // A file appears with all of its text or not at all.
    let note = |name: &str, text: String| {
        let part = folder.join(format!("{name}.part"));
        std::fs::write(&part, text).unwrap();
        std::fs::rename(part, folder.join(name)).unwrap();
    };
    note("id", std::process::id().to_string());
    // One that has nothing to do would be gone before the test found it.
    until(PATIENCE, || folder.join("found").exists());
    let parts = || {
        note("administrator", is_administrator().to_string());
        note("library", load(&folder.join("unsigned.dll")).to_string());
        note(
            "extension-points",
            policy(threads::ProcessExtensionPointDisablePolicy),
        );
        // SAFETY: plain call. Zero means that this process has no console.
        note("console", unsafe { GetConsoleCP() }.to_string());
        note("powers", powers(folder));
        note("dumps", format!("{:x}", dump_flags()));
        if how == "panic" {
            panic!("on purpose");
        }
        let address = std::fs::read_to_string(folder.join("address"))?.parse()?;
        let root = std::fs::read(folder.join("site.der"))?.into();
        let hosts = ["api.openai.com", "api.github.com"];
        Ok(Parts {
            home: folder.join("home"),
            roads: Roads::only(&hosts.map(|host| (host, address)), root)?,
            person: Arc::new(Yes),
            rule: |_, _| Some(openai()),
        })
    };
    match how {
        "only-closed" => protect_own("D:P(A;;GA;;;SY)(A;;0x101001;;;OW)").unwrap(),
        "only-policies" => take_policies(),
        _ => {}
    }
    let done = helper::main(parts, pipe);
    if let Err(error) = &done {
        note("error", error.to_string());
    }
    i32::from(done.is_err())
}

/// No extension points, and only Microsoft's libraries.
fn take_policies() {
    let policies = [
        threads::ProcessExtensionPointDisablePolicy,
        threads::ProcessSignaturePolicy,
    ];
    for policy in policies {
        let on = 1u32;
        // SAFETY: each of these policies is one 32-bit set of flags.
        let ok = unsafe { threads::SetProcessMitigationPolicy(policy, (&raw const on).cast(), 4) };
        assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
    }
}

fn dump_flags() -> u32 {
    let mut flags = 0;
    // SAFETY: writes one number.
    unsafe { WerGetFlags(threads::GetCurrentProcess(), &mut flags) };
    flags
}

/// What `hushkey window` does, without a window: it writes down what this process
/// may do and what it could draw, and says yes.
pub fn play_window() -> i32 {
    use hushkey::window::model::{Frame, Sheet};
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).unwrap();
    let sheet: Sheet = serde_json::from_str(&line).unwrap();
    let Sheet::Ask(question) = &sheet else {
        if let Sheet::Add { add: key }
        | Sheet::Export { export: key, .. }
        | Sheet::Delete { delete: key, .. } = &sheet
        {
            std::fs::write(key, "asked").unwrap();
        }
        // Nobody is there to answer.
        until(PATIENCE, || false);
        return 1;
    };
    let folder = PathBuf::from(&question.folder);
    let graphics = hushkey::window::paint::Graphics::new().unwrap();
    let drawn = hushkey::window::ui::render(&graphics, &sheet, &Frame::default(), true, 96);
    let drawn = drawn.map(|_| ()).map_err(|error| error.to_string());
    let id = std::process::id();
    let rights = rights_over(id, &processes()[&id]);
    let text = format!("{}\ndrawn {drawn:?}\nrights {rights:?}", powers(&folder));
    std::fs::write(folder.join("window"), text).unwrap();
    std::fs::write(folder.join("window-id"), id.to_string()).unwrap();
    // On a busy PC it would be gone before anyone had tried to get in.
    until(PATIENCE, || folder.join("window-tried").exists());
    println!("\"once\"");
    0
}

/// Loads a library into this process and returns the error number of Windows.
pub fn load(library: &Path) -> i32 {
    let path: Vec<u16> = library.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: the path ends with a zero. No code of the library runs, because
    // the exe behind it has no entry point for libraries.
    let loaded = unsafe { LoadLibraryW(PCWSTR(path.as_ptr())) };
    loaded.map_or_else(|error| error.code().0 & 0xFFFF, |_| 0)
}

/// What a helper needs from Windows, as one text. The same text must come out
/// of an ordinary process, although a helper may not open its own token.
pub fn powers(folder: &Path) -> String {
    let said = |error: hushkey::vault::Fail| error.to_string();
    let notepad = Path::new(r"C:\Windows\System32\notepad.exe");
    // No such key exists, so Windows Hello has nothing to ask about.
    let unknown = hello::unwrap("hushkey-test-unknown", &[0; 256], "Test", 1);
    let vault = folder.join(random_text(8).unwrap());
    let mut vault = Vault::at(&vault);
    format!(
        "user {:?}\nhome {:?}\nhello {} {:?}\nvault {:?}\nsigner {:?}\nroots {}",
        start::pipe().map_err(said),
        start::home().map_err(said),
        hello::ready(),
        unknown.map(|_| ()).map_err(said),
        vault.create(&Yes).map_err(said),
        who::signer(notepad),
        Roads::real().map_or(0, |roads| roads.pem.len()),
    )
}

fn policy(which: threads::PROCESS_MITIGATION_POLICY) -> String {
    let mut flags = 0u32;
    // SAFETY: the policy is one 32-bit set of flags.
    unsafe {
        let process = threads::GetCurrentProcess();
        let size = size_of_val(&flags);
        threads::GetProcessMitigationPolicy(process, which, (&raw mut flags).cast(), size);
    }
    flags.to_string()
}

/// Starts this program again with the rest of its arguments, as a normal
/// terminal would, also when an administrator runs the tests.
pub fn run_ordinary() -> i32 {
    let own = who::Process::open(std::process::id()).unwrap();
    let line = own.command_line().unwrap();
    let (_, arguments) = line.split_once(" ordinary ").unwrap();
    let (input, output) = (std::io::stdin(), std::io::stdout());
    let ends = [input.as_raw_handle(), output.as_raw_handle()];
    let process = start_ordinary(arguments, ends).unwrap();
    let mut code = 0;
    // SAFETY: the handle is open, and `code` receives a number.
    unsafe {
        threads::WaitForSingleObject(process.as_raw_handle(), threads::INFINITE);
        threads::GetExitCodeProcess(process.as_raw_handle(), &mut code);
    }
    code as i32
}

/// A program of the same user with ordinary rights that waits for new processes
/// and opens each one the moment it appears.
pub struct Watcher {
    stop: Arc<AtomicBool>,
    seen: Arc<Mutex<HashMap<u32, Seen>>>,
    thread: JoinHandle<()>,
}

#[derive(Default)]
pub struct Seen {
    pub tries: usize,
    pub rights: HashSet<&'static str>,
}

impl Watcher {
    pub fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::<Mutex<HashMap<u32, Seen>>>::default();
        let (ready, is_ready) = std::sync::mpsc::channel();
        let thread = {
            let (stop, seen) = (stop.clone(), seen.clone());
            let watch = move || {
                let old: HashSet<u32> = processes().into_keys().collect();
                ready.send(()).unwrap();
                while !stop.load(Ordering::SeqCst) {
                    for (id, threads) in processes() {
                        let mut seen = seen.lock().unwrap();
                        let seen = seen.entry(id).or_default();
                        // Once it is in, there is nothing left to try.
                        if !old.contains(&id) && seen.rights.is_empty() {
                            seen.tries += 1;
                            seen.rights.extend(rights_over(id, &threads));
                        }
                    }
                }
            };
            std::thread::spawn(move || as_ordinary(watch).unwrap())
        };
        is_ready.recv().unwrap();
        Self { stop, seen, thread }
    }

    pub fn tries(&self, id: u32) -> usize {
        self.seen.lock().unwrap().get(&id).map_or(0, |s| s.tries)
    }

    pub fn end(self) -> HashMap<u32, Seen> {
        self.stop.store(true, Ordering::SeqCst);
        self.thread.join().unwrap();
        std::mem::take(&mut self.seen.lock().unwrap())
    }
}

/// Everything that would let a program read this one or act inside it.
pub fn rights_over(id: u32, its_threads: &[u32]) -> Vec<&'static str> {
    let whole = [
        ("read memory", threads::PROCESS_VM_READ),
        ("write memory", threads::PROCESS_VM_WRITE),
        ("change memory", threads::PROCESS_VM_OPERATION),
        ("start a thread", threads::PROCESS_CREATE_THREAD),
        ("start a child", threads::PROCESS_CREATE_PROCESS),
        ("copy handles", threads::PROCESS_DUP_HANDLE),
        ("ask for details", threads::PROCESS_QUERY_INFORMATION),
        ("change settings", threads::PROCESS_SET_INFORMATION),
        ("change rights", threads::PROCESS_WRITE_DAC),
        ("take it over", threads::PROCESS_WRITE_OWNER),
    ];
    let part = [
        ("change a thread", threads::THREAD_SET_CONTEXT),
        ("read a thread", threads::THREAD_GET_CONTEXT),
        ("stop a thread", threads::THREAD_SUSPEND_RESUME),
        ("act as a thread", threads::THREAD_IMPERSONATE),
        ("change a thread's rights", threads::THREAD_WRITE_DAC),
    ];
    // SAFETY: each handle is only compared with zero and closed.
    let opens = |handle| unsafe { CloseHandle(handle) != 0 };
    let whole = whole.into_iter().filter(|(_, right)| {
        let process = unsafe { threads::OpenProcess(*right, 0, id) };
        !process.is_null() && opens(process)
    });
    let part = part.into_iter().filter(|(_, right)| {
        its_threads.iter().any(|thread| {
            let thread = unsafe { threads::OpenThread(*right, 0, *thread) };
            !thread.is_null() && opens(thread)
        })
    });
    whole.chain(part).map(|(name, _)| name).collect()
}

/// Every process of this exe, with its threads. One call to Windows lists them
/// all, so that a watcher comes back to each one within milliseconds.
pub fn processes() -> HashMap<u32, Vec<u32>> {
    let own = me();
    let own: Vec<u16> = own.file_name().unwrap().encode_wide().collect();
    let mut list = vec![0u64; 1 << 18];
    let mut needed = 0;
    loop {
        let size = size_of_val(&list[..]) as u32;
        let to = list.as_mut_ptr().cast();
        // SAFETY: Windows writes at most `size` bytes into `list`.
        match unsafe { NtQuerySystemInformation(SystemProcessInformation, to, size, &mut needed) } {
            STATUS_SUCCESS => break,
            STATUS_INFO_LENGTH_MISMATCH => list.resize(needed as usize / 8 + (1 << 14), 0),
            status => panic!("no list of processes: {status:#x}"),
        }
    }
    let mut found = HashMap::new();
    let mut at = list.as_ptr().cast::<u8>();
    // SAFETY: each entry is followed by its threads, says where the next one
    // begins, and its name points into `list`.
    unsafe {
        loop {
            let process = &*at.cast::<SYSTEM_PROCESS_INFORMATION>();
            let name = process.ImageName;
            if !name.Buffer.is_null()
                && std::slice::from_raw_parts(name.Buffer, name.Length as usize / 2) == own
            {
                let threads = at.add(size_of::<SYSTEM_PROCESS_INFORMATION>());
                let threads = std::slice::from_raw_parts(
                    threads.cast::<SYSTEM_THREAD_INFORMATION>(),
                    process.NumberOfThreads as usize,
                );
                let threads = threads.iter().map(|t| t.ClientId.UniqueThread as u32);
                found.insert(process.UniqueProcessId as u32, threads.collect());
            }
            if process.NextEntryOffset == 0 {
                return found;
            }
            at = at.add(process.NextEntryOffset as usize);
        }
    }
}

/// Counts the windows of a process, shown or not.
pub fn windows_of(id: u32) -> usize {
    unsafe extern "system" fn one(window: HWND, data: LPARAM) -> i32 {
        // SAFETY: `data` is the pair below, which outlives the call.
        unsafe {
            let (id, count) = &mut *(data as *mut (u32, usize));
            let mut owner = 0;
            GetWindowThreadProcessId(window, &mut owner);
            *count += usize::from(owner == *id);
        }
        1
    }
    let mut found = (id, 0usize);
    // SAFETY: `one` runs only during this call.
    unsafe { EnumWindows(Some(one), (&raw mut found) as LPARAM) };
    found.1
}

/// Puts a broken library beside an exe for every one that the exe names.
pub fn plant_libraries(exe: &Path) -> usize {
    let bytes = std::fs::read(exe).unwrap();
    let is_name = |b: u8| b.is_ascii_alphanumeric() || b"_-.".contains(&b);
    let names: HashSet<String> = bytes
        .split(|b| !is_name(*b))
        .filter_map(|word| std::str::from_utf8(word).ok())
        .map(str::to_ascii_lowercase)
        .filter(|word| word.len() > 4 && word.ends_with(".dll"))
        .collect();
    for name in &names {
        std::fs::write(exe.with_file_name(name), "not a library").unwrap();
    }
    names.len()
}
