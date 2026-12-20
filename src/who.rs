//! Which program is asking, read from Windows. The program supplies no text,
//! except its own arguments, which are cleaned before anyone sees them.

use std::collections::HashMap;
use std::ffi::OsString;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, AsRawSocket, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Wdk::System::Threading::{
    NtQueryInformationProcess, ProcessCommandLineInformation,
};
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, FILETIME, HANDLE, INVALID_HANDLE_VALUE, UNICODE_STRING,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, WSAIoctl};
use windows_sys::Win32::Security::Cryptography::{
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
};
use windows_sys::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvCertFromChain,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::JobObjects::{IsProcessInJob, OpenJobObjectW};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};

use crate::ask::file_name;
use crate::harden::JOB_OBJECT_QUERY;
use crate::providers::known_start;

/// A process that cannot be mistaken for a later one, because the open handle
/// keeps Windows from using its number again.
pub struct Process {
    pub id: u32,
    handle: OwnedHandle,
}

impl Process {
    pub fn open(id: u32) -> Option<Self> {
        // SAFETY: the handle is checked and then owned.
        let handle = unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id);
            (!handle.is_null()).then(|| OwnedHandle::from_raw_handle(handle))?
        };
        Some(Self { id, handle })
    }

    pub fn raw(&self) -> HANDLE {
        self.handle.as_raw_handle()
    }

    pub fn path(&self) -> Option<PathBuf> {
        let mut text = vec![0u16; 32768];
        let mut length = text.len() as u32;
        // SAFETY: the buffer and its length belong together.
        let ok =
            unsafe { QueryFullProcessImageNameW(self.raw(), 0, text.as_mut_ptr(), &mut length) };
        (ok != 0).then(|| OsString::from_wide(&text[..length as usize]).into())
    }

    /// The whole command line, as it was when the program began.
    pub fn command_line(&self) -> Option<String> {
        let mut data = vec![0usize; 9000];
        let size = size_of_val(&*data) as u32;
        // SAFETY: Windows writes a UNICODE_STRING that points into `data`.
        unsafe {
            let status = NtQueryInformationProcess(
                self.raw(),
                ProcessCommandLineInformation,
                data.as_mut_ptr().cast(),
                size,
                null_mut(),
            );
            if status != 0 {
                return None;
            }
            let text = &*data.as_ptr().cast::<UNICODE_STRING>();
            let wide = std::slice::from_raw_parts(text.Buffer, usize::from(text.Length) / 2);
            Some(String::from_utf16_lossy(wide))
        }
    }

    /// None while it runs.
    pub fn exit_code(&self) -> Option<u32> {
        const STILL_ACTIVE: u32 = 259;
        let mut code = 0;
        // SAFETY: writes one number.
        let ok = unsafe { GetExitCodeProcess(self.raw(), &mut code) };
        (ok != 0 && code != STILL_ACTIVE).then_some(code)
    }

    fn born(&self) -> Option<u64> {
        let mut times = [FILETIME::default(); 4];
        let [born, ended, kernel, user] = &mut times;
        // SAFETY: four valid places for four times.
        let ok = unsafe { GetProcessTimes(self.raw(), born, ended, kernel, user) };
        (ok != 0).then(|| u64::from(born.dwHighDateTime) << 32 | u64::from(born.dwLowDateTime))
    }

    /// Windows notes a start to 100 nanoseconds. False when it does not say both.
    fn is_older_than(&self, other: &Self) -> bool {
        let both = self.born().zip(other.born());
        both.is_some_and(|(own, others)| own < others)
    }
}

/// The job that holds every program of one run.
pub struct Job(OwnedHandle);

impl Job {
    pub fn named(name: &str) -> io::Result<Self> {
        // SAFETY: the handle is checked and then owned.
        unsafe {
            let job = OpenJobObjectW(JOB_OBJECT_QUERY, 0, wide(name).as_ptr());
            match job.is_null() {
                true => Err(io::Error::last_os_error()),
                false => Ok(Self(OwnedHandle::from_raw_handle(job))),
            }
        }
    }

    /// Windows takes Store programs, such as the Store's Python, out of the job
    /// of their starter. For these a living ancestor in the run counts.
    pub fn has(&self, process: &Process) -> bool {
        self.holds(process) || lineage(process.id).any(|ancestor| self.holds(&ancestor))
    }

    fn holds(&self, process: &Process) -> bool {
        let mut inside = 0;
        // SAFETY: both handles are open.
        let ok = unsafe { IsProcessInJob(process.raw(), self.0.as_raw_handle(), &mut inside) };
        ok != 0 && inside != 0
    }
}

/// The program at the other end of a connection to this PC's own address. The
/// owner is read again after the process is held, so it cannot be a newer one.
pub fn behind_port(peer: SocketAddr, own: SocketAddr) -> Option<Process> {
    let process = Process::open(port_owner(peer, own)?)?;
    (port_owner(peer, own)? == process.id).then_some(process)
}

fn port_owner(peer: SocketAddr, own: SocketAddr) -> Option<u32> {
    let port = |p: u16| u32::from(p.to_be());
    let home = u32::from(Ipv4Addr::LOCALHOST).to_be();
    let mut table = vec![0u32; 16 * 1024];
    loop {
        let mut size = size_of_val(&*table) as u32;
        // SAFETY: the buffer is aligned for the rows and its size is given.
        let status = unsafe {
            GetExtendedTcpTable(
                table.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET.into(),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        match status {
            0 => break,
            ERROR_INSUFFICIENT_BUFFER => table.resize(size as usize / 4 + 1024, 0),
            _ => return None,
        }
    }
    // SAFETY: the first number counts the rows that follow it.
    let rows = unsafe {
        let first = table.as_ptr().add(1).cast::<MIB_TCPROW_OWNER_PID>();
        std::slice::from_raw_parts(first, table[0] as usize)
    };
    let row = rows.iter().find(|r| {
        (r.dwLocalAddr, r.dwRemoteAddr) == (home, home)
            && (r.dwLocalPort, r.dwRemotePort) == (port(peer.port()), port(own.port()))
    })?;
    Some(row.dwOwningPid)
}

/// The program at the other end of a local socket.
pub fn behind_socket(socket: &impl AsRawSocket) -> Option<Process> {
    const SIO_AF_UNIX_GETPEERPID: u32 = 0x5800_0100;
    let (mut id, mut written) = (0u32, 0);
    // SAFETY: the answer is one number, and its size is given.
    let status = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize,
            SIO_AF_UNIX_GETPEERPID,
            null(),
            0,
            (&raw mut id).cast(),
            size_of::<u32>() as u32,
            &mut written,
            null_mut(),
            None,
        )
    };
    (status == 0).then(|| Process::open(id))?
}

/// A process and those it came from, as far as they still live.
fn lineage(id: u32) -> impl Iterator<Item = Process> {
    let parents = parents();
    let mut next = Process::open(id);
    let one = move || {
        let process = next.take()?;
        let parent = parents.get(&process.id).copied().unwrap_or_default();
        // An older process with this number was the parent. A newer one is not.
        next = Process::open(parent).filter(|parent| parent.is_older_than(&process));
        Some(process)
    };
    std::iter::from_fn(one).take(64)
}

/// The program that `hushkey run` started itself: its first child.
pub fn started_by(run: u32) -> Option<Process> {
    let run = Process::open(run)?;
    let mut children = parents();
    children.retain(|_, parent| *parent == run.id);
    let children = children.into_keys().filter_map(Process::open);
    let children = children.filter(|child| {
        // A console program has a console host of its own beside it.
        let path = child.path();
        run.is_older_than(child) && path.is_some_and(|path| !path.ends_with("conhost.exe"))
    });
    children.min_by_key(Process::born)
}

fn parents() -> HashMap<u32, u32> {
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut parents = HashMap::new();
    // SAFETY: `entry` has its size set, and the snapshot is owned.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return parents;
        }
        let snapshot = OwnedHandle::from_raw_handle(snapshot);
        let mut more = Process32FirstW(snapshot.as_raw_handle(), &mut entry);
        while more != 0 {
            parents.insert(entry.th32ProcessID, entry.th32ParentProcessID);
            more = Process32NextW(snapshot.as_raw_handle(), &mut entry);
        }
    }
    parents
}

/// Who signed a file, if Windows trusts the signature. Files that came with
/// Windows are often signed in a catalog instead. Only an administrator can
/// write where they live, so they are named by their place.
pub fn signer(path: &Path) -> Option<String> {
    embedded_signer(path).or_else(|| is_in_system_folder(path).then(|| "Windows".to_owned()))
}

pub fn is_in_system_folder(path: &Path) -> bool {
    let real = |path: &Path| std::fs::canonicalize(path).ok();
    let both = real(path).zip(real(&system_folder()));
    both.is_some_and(|(path, system)| path.starts_with(system))
}

/// `C:\Windows\System32`, from Windows itself. A variable could say anything.
pub fn system_folder() -> PathBuf {
    let mut text = [0u16; 260];
    // SAFETY: the buffer and its length belong together.
    let length = unsafe { GetSystemDirectoryW(text.as_mut_ptr(), text.len() as u32) };
    OsString::from_wide(&text[..length as usize]).into()
}

fn embedded_signer(path: &Path) -> Option<String> {
    let name = wide(path.as_os_str());
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: name.as_ptr(),
        hFile: null_mut(),
        pgKnownSubject: null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: the structures outlive both calls, and every pointer Windows
    // returns is checked before it is read. The second call frees its state.
    unsafe {
        let verify = |data: &mut WINTRUST_DATA| {
            WinVerifyTrust(INVALID_HANDLE_VALUE, &mut policy, (&raw mut *data).cast())
        };
        let mut verify = verify;
        let trusted = verify(&mut data) == 0;
        let name = trusted.then(|| {
            let state = WTHelperProvDataFromStateData(data.hWVTStateData);
            let signer = WTHelperGetProvSignerFromChain(state.as_mut()?, 0, 0, 0);
            let cert = WTHelperGetProvCertFromChain(signer.as_mut()?, 0).as_ref()?;
            let mut name = [0u16; 256];
            let length = CertGetNameStringW(
                cert.pCert,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                null(),
                name.as_mut_ptr(),
                name.len() as u32,
            );
            // The length counts the zero at the end.
            (length > 1).then(|| String::from_utf16_lossy(&name[..length as usize - 1]))
        });
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        verify(&mut data);
        name.flatten()
    }
}

/// The name people know an agent by, for a file its maker signed.
pub fn agent(path: &Path) -> Option<&'static str> {
    agent_by(path.file_name()?.to_str()?, &embedded_signer(path)?)
}

fn agent_by(file: &str, signer: &str) -> Option<&'static str> {
    const KNOWN: [(&str, &str, &str); 6] = [
        ("claude.exe", "Anthropic, PBC", "Claude Code"),
        ("codex.exe", "OpenAI OpCo, LLC", "Codex"),
        ("cursor.exe", "Anysphere, Inc.", "Cursor"),
        ("code.exe", "Microsoft Corporation", "VS Code"),
        ("windsurf.exe", "Exafunction, Inc.", "Windsurf"),
        ("zed.exe", "Zed Industries, Inc.", "Zed"),
    ];
    let is_it = |known: &&(&str, &str, _)| file.eq_ignore_ascii_case(known.0) && signer == known.1;
    KNOWN.iter().find(is_it).map(|known| known.2)
}

/// The arguments in a command line.
pub fn without_program(line: &str) -> &str {
    let line = line.trim_start();
    let rest = match line.strip_prefix('"') {
        Some(quoted) => quoted.split_once('"'),
        None => line.split_once(char::is_whitespace),
    };
    rest.map_or("", |(_, rest)| rest)
}

/// A program's arguments for a person to read: without anything that looks like
/// a secret, and without characters that could change how the rest looks.
pub fn shown_arguments(arguments: &str) -> String {
    const LONGEST: usize = 300;
    let between = |c: char| c.is_whitespace() || "\"'=:,;()[]{}<>@".contains(c);
    let (mut out, mut after_secret_name) = (String::new(), false);
    let mut before = "";
    for piece in arguments.trim().split_inclusive(between) {
        let word = piece.trim_end_matches(between);
        if !word.is_empty() {
            let in_address = before.ends_with(':') && piece.ends_with('@');
            let hide = in_address || (after_secret_name && word.len() >= 6) || looks_secret(word);
            out.push_str(if hide { "•••" } else { word });
            let names = [
                "key", "apikey", "token", "secret", "password", "passwd", "pass", "pwd", "auth",
                "cookie", "bearer", "basic",
            ];
            let last = word.rsplit(['-', '_']).next().unwrap_or(word);
            after_secret_name = names.iter().any(|n| last.eq_ignore_ascii_case(n));
        }
        out.push_str(&piece[word.len()..]);
        before = piece;
    }
    let out = visible(&out.replace(['\n', '\r', '\t'], " "));
    match out.char_indices().nth(LONGEST) {
        Some((end, _)) => format!("{}…", &out[..end]),
        None => out,
    }
}

/// Whether a person can see this letter. Some others change how the rest looks.
pub fn is_visible(c: char) -> bool {
    !c.is_control()
        && !matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

/// A text with the other letters as their number, such as `[U+200D]` in `👩‍💻`. A
/// backslash there would look like a folder.
pub fn visible(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match is_visible(c) {
            true => out.push(c),
            false => out.push_str(&format!("[U+{:04X}]", u32::from(c))),
        }
    }
    out
}

fn looks_secret(word: &str) -> bool {
    let mixed = |test: fn(&char) -> bool| word.chars().any(|c| test(&c));
    let long = word.len() >= 24
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/_-.~%".contains(&b))
        && mixed(char::is_ascii_digit)
        && mixed(char::is_ascii_alphabetic)
        && !word.contains("://")
        && file_name(word).len() >= 24;
    long || (word.len() >= 16 && !known_start(word).is_empty() && !word.contains("hushkey"))
}

pub fn wide(text: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

pub fn last_error(what: &str) -> crate::vault::Fail {
    format!("{what}: {}", io::Error::last_os_error()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sees_this_process_as_windows_does() {
        let me = Process::open(std::process::id()).unwrap();
        assert_eq!(me.path().unwrap(), std::env::current_exe().unwrap());
        assert!(me.command_line().unwrap().contains("hushkey"));
        assert!(!me.is_older_than(&me));
    }

    #[test]
    fn a_process_of_unknown_age_is_nobodys_parent_or_child() {
        use windows_sys::Win32::System::Threading::PROCESS_SYNCHRONIZE;
        let id = std::process::id();
        let known = Process::open(id).unwrap();
        // This handle may wait for the process and learn nothing about it.
        // SAFETY: the handle is checked and owned.
        let handle = unsafe {
            let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, id);
            assert!(!handle.is_null());
            OwnedHandle::from_raw_handle(handle)
        };
        let unknown = Process { id, handle };
        assert!(!unknown.is_older_than(&known));
        assert!(!known.is_older_than(&unknown));
    }

    #[test]
    fn an_agent_is_known_by_its_whole_signer() {
        assert_eq!(
            agent_by("Claude.exe", "Anthropic, PBC"),
            Some("Claude Code")
        );
        for signer in [
            "Anthropic",
            "Anthropic, PBC and Friends",
            "OpenAI OpCo, LLC",
        ] {
            assert_eq!(agent_by("claude.exe", signer), None);
        }
    }

    #[test]
    fn finds_who_opened_a_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let own = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(own).unwrap();
        let peer = client.local_addr().unwrap();
        assert_eq!(behind_port(peer, own).unwrap().id, std::process::id());
        drop(client);
        let nobody = SocketAddr::from(([127, 0, 0, 1], 1));
        assert!(behind_port(nobody, own).is_none());
    }

    #[test]
    fn a_program_that_left_the_job_belongs_by_its_parent() {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::JobObjects as jobs;
        use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, GetCurrentProcess};
        // SAFETY: the handle is checked and owned, and the size describes `info`.
        let job = unsafe {
            let job = jobs::CreateJobObjectW(null(), null());
            assert!(!job.is_null());
            let mut info = jobs::JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = jobs::JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
            let set = jobs::SetInformationJobObject(
                job,
                jobs::JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                size_of_val(&info) as u32,
            );
            assert_ne!(set, 0);
            assert_ne!(jobs::AssignProcessToJobObject(job, GetCurrentProcess()), 0);
            Job(OwnedHandle::from_raw_handle(job))
        };
        let mut child = std::process::Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let process = Process::open(child.id()).unwrap();
        assert!(!job.holds(&process));
        assert!(job.has(&process));
        child.kill().unwrap();
        child.wait().unwrap();
        // Whoever started this test is older and stands outside.
        let outside = parents()[&std::process::id()];
        assert!(!job.has(&Process::open(outside).unwrap()));
    }

    #[test]
    fn names_a_signer_only_when_windows_trusts_it() {
        assert_eq!(signer(&std::env::current_exe().unwrap()), None);
        let notepad = system_folder().join("notepad.exe");
        assert!(signer(&notepad).unwrap().contains("Windows"));
        let around = system_folder().join(r"..\win.ini");
        assert!(around.exists() && signer(&around).is_none());
        // The name alone makes nobody an agent.
        let folder = std::env::temp_dir().join(format!("hushkey-who-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let fake = folder.join("claude.exe");
        std::fs::copy(&notepad, &fake).unwrap();
        assert_eq!(agent(&fake), None);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn arguments_are_shown_without_secrets_or_tricks() {
        for (line, want) in [
            ("python deploy.py --prod", "deploy.py --prod"),
            ("\"C:\\My Tools\\x.exe\"  a \"b c\"", "a \"b c\""),
            ("x", ""),
            ("\"unfinished", ""),
            (
                "curl -H \"Authorization: Bearer abcdef123\" https://api.openai.com/v1/models",
                "-H \"Authorization: Bearer •••\" https://api.openai.com/v1/models",
            ),
            (
                "x --password=hunter22 --port=8080",
                "--password=••• --port=8080",
            ),
            (
                "psql postgres://shop:hunter22@db.example.com/shop",
                "postgres://shop:•••@db.example.com/shop",
            ),
            ("x --auth letmein22", "--auth •••"),
            ("x sk-proj-abcdefgh12345678", "•••"),
            ("x 8f14e45fceea167a5a36dedd4bea2543", "•••"),
            ("x hushkey:OPENAI_API_KEY", "hushkey:OPENAI_API_KEY"),
            ("x a\u{202e}b\u{7}c\nd", "a[U+202E]b[U+0007]c d"),
        ] {
            assert_eq!(shown_arguments(without_program(line)), want, "{line}");
        }
        let long = shown_arguments(&"word ".repeat(200));
        assert_eq!(long.chars().count(), 301);
    }
}
